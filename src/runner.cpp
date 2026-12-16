#include "sandbox/sandbox.hpp"
#include "internal.hpp"
#include "json.hpp"
#include "protocol.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <set>
#include <thread>
#include <utility>
#ifdef _WIN32
#include <windows.h>
#endif

namespace sandbox {
namespace {
using detail::Json;

class LocalRunner final : public ISandboxRunner {
  public:
    explicit LocalRunner(RunnerConfig config) : config_(std::move(config)) {
        detail::validate_config(config_);
        history_.reserve(config_.max_history);
        profiles_ = load_profiles(config_.profiles_file);
        std::error_code ec;
        std::filesystem::create_directories(detail::path_from_utf8(config_.runs_root), ec);
        if (ec)
            throw Error("cannot create runs root: " + ec.message());
#ifdef _WIN32
        if (config_.require_identity && !config_.allow_system_token)
            detail::ensure_identity(config_.identity, false);
#endif
    }
    RunResult run(const RunRequest &request) override {
#ifdef _WIN32
        auto memory_sequence = detail::memory_run();
        detail::memory_snapshot(memory_sequence, "request");
#endif
        RunResult result;
        result.run_id = request.run_id.empty() || !is_valid_run_id(request.run_id) ? new_run_id() : request.run_id;
        result.profile = request.profile;
        result.stdout_stream.ref = "runs/" + result.run_id + "/stdout.txt";
        result.stderr_stream.ref = "runs/" + result.run_id + "/stderr.txt";
        auto started = detail::Clock::now();
        std::shared_ptr<std::atomic<bool>> token;
        try {
            detail::validate_request(request);
            auto profile = detail::resolve_profile(request, profiles_);
            auto command = detail::validate_command_path(request.command, config_.allowed_roots, !is_windows());
#ifdef _WIN32
            detail::memory_snapshot(memory_sequence, "validated");
#endif
            {
                std::unique_lock<std::mutex> lock(mutex_);
                if (stopping_)
                    throw Error("runner is shutting down");
                if (active_.count(result.run_id) ||
                    std::any_of(history_.begin(), history_.end(),
                                [&](const RunResult &item) { return item.run_id == result.run_id; }))
                    throw Error("duplicate run id");
                token = std::make_shared<std::atomic<bool>>(false);
                active_.emplace(result.run_id, token);
                condition_.wait(lock, [&] { return running_ < config_.max_parallel || token->load(); });
                if (token->load()) {
                    result.reason = Reason::Cancelled;
                    condition_.notify_all();
                } else
                    ++running_;
            }
            if (result.reason != Reason::Cancelled) {
                struct Release {
                    LocalRunner *owner;
                    ~Release() {
                        std::lock_guard<std::mutex> lock(owner->mutex_);
                        --owner->running_;
                        owner->condition_.notify_all();
                    }
                } release{this};
                detail::LaunchContext ctx;
                ctx.command = command;
                ctx.arguments = request.arguments;
                ctx.stdin_data = request.stdin_data;
                ctx.run_id = result.run_id;
                ctx.run_root = detail::path_from_utf8(config_.runs_root) / result.run_id;
                ctx.profile = profile;
                ctx.config = config_;
                ctx.cancelled = token.get();
                ctx.log = [this](const std::string &message) { log(message); };
                log("START run=" + result.run_id + " profile=" + profile.name);
#ifdef _WIN32
                ctx.memory_sequence = memory_sequence;
                detail::memory_snapshot(ctx.memory_sequence, "prepare");
#endif
                detail::prepare_run_directory(ctx.run_root, config_.identity,
                                              config_.require_identity && !config_.allow_system_token);
#ifdef _WIN32
                detail::memory_snapshot(ctx.memory_sequence, "prepared");
#endif
                try {
                    if (token->load())
                        result.reason = Reason::Cancelled;
                    else {
#ifdef _WIN32
                        detail::launch_native(ctx, result);
#else
                        detail::launch_posix(ctx, result);
#endif
                    }
                } catch (const std::exception &e) {
                    result.reason = Reason::InternalError;
                    result.error = e.what();
                    if (request.profile == "strict" && result.error.find("193") != std::string::npos)
                        result.warnings.push_back("strict may reject unsigned/non-Microsoft binaries; use jit-friendly "
                                                  "for custom executables");
                }
                try {
                    std::error_code ec;
                    auto out = ctx.run_root / "out";
                    auto status = std::filesystem::symlink_status(out, ec);
                    if (std::filesystem::is_directory(status) && !std::filesystem::is_symlink(status)) {
                        const std::pair<const char *, StreamResult *> streams[] = {
                            {"stdout.txt", &result.stdout_stream}, {"stderr.txt", &result.stderr_stream}};
                        for (const auto &stream : streams) {
                            auto target = out / stream.first;
                            auto target_status = std::filesystem::symlink_status(target, ec);
                            if (std::filesystem::is_symlink(target_status))
                                throw Error("refusing to write output through a symlink");
                            detail::write_file(detail::path_string(target), stream.second->data);
                        }
                    }
                } catch (const std::exception &e) {
                    result.warnings.push_back(std::string("output artifact could not be written: ") + e.what());
                }
                try {
#ifdef _WIN32
                    detail::memory_snapshot(ctx.memory_sequence, "cleanup");
#endif
                    detail::cleanup_run_directory(ctx.run_root);
#ifdef _WIN32
                    detail::memory_snapshot(ctx.memory_sequence, "cleaned");
#endif
                } catch (const std::exception &e) {
                    result.reason = Reason::InternalError;
                    result.error = e.what();
                }
            }
        } catch (const std::exception &e) {
            result.reason = Reason::InternalError;
            result.error = e.what();
        }
        if (result.metrics.wall_ms == 0)
            result.metrics.wall_ms = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(detail::Clock::now() - started).count());
        if (result.run_id.empty())
            result.run_id = new_run_id();
        result.profile = request.profile;
        if (result.stdout_stream.ref.empty())
            result.stdout_stream.ref = "runs/" + result.run_id + "/stdout.txt";
        if (result.stderr_stream.ref.empty())
            result.stderr_stream.ref = "runs/" + result.run_id + "/stderr.txt";
        if (result.reason == Reason::InternalError && result.error.empty())
            result.error = "internal error";
        if (!is_windows())
            result.warnings.push_back("Linux development backend: no security isolation; do not run untrusted code");

        if (result.reason == Reason::SpawnAttempt &&
            std::none_of(result.security_events.begin(), result.security_events.end(),
                         [](const SecurityEvent &event) { return event.type == SecurityEventType::SpawnAttempt; })) {
            SecurityEvent event;
            event.type = SecurityEventType::SpawnAttempt;
            event.action = "termination_reason";
            event.outcome = SecurityOutcome::Reported;
            event.source = "runner";
            event.detail = "termination reason reported without a more specific source";
            detail::record_security_event(result, event);
        }
        for (const auto &event : result.security_events)
            log("SECURITY run=" + result.run_id + " " + security_event_name(event.type) + " " +
                detail::security_line(event));
        if (result.security_events_dropped)
            log("SECURITY run=" + result.run_id + " security_events_dropped=" +
                std::to_string(result.security_events_dropped));
        log("END run=" + result.run_id + " reason=" + reason_name(result.reason) +
            " exit=" + std::to_string(result.exit_code));
        if (result.reason == Reason::InternalError)
            log("ERROR run=" + result.run_id + " " + result.error);
#ifdef _WIN32
        detail::memory_snapshot(memory_sequence, "logged");
#endif
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (token && active_.count(result.run_id) && active_[result.run_id] == token)
                active_.erase(result.run_id);
            if (history_.size() >= config_.max_history)
                history_.erase(history_.begin());
            history_.push_back(result);
            std::uint64_t retained = 0;
            for (auto it = history_.rbegin(); it != history_.rend(); ++it) {
                auto size = it->stdout_stream.data.size() + it->stderr_stream.data.size();
                if (retained + size > 16ULL * 1024 * 1024) {
                    it->stdout_stream.data.clear();
                    it->stderr_stream.data.clear();
                } else
                    retained += size;
            }
        }
#ifdef _WIN32
        detail::memory_snapshot(memory_sequence, "finished");
#endif
        return result;
    }
    bool cancel(const std::string &run_id) override {
        auto id = sanitize_run_id(run_id);
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = active_.find(id);
        if (it == active_.end())
            return false;
        it->second->store(true);
        condition_.notify_all();
        return true;
    }
    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        stopping_ = true;
        for (auto &entry : active_)
            entry.second->store(true);
        condition_.notify_all();
    }
    std::vector<std::string> profiles() const override {
        std::vector<std::string> names;
        for (const auto &entry : profiles_)
            names.push_back(entry.first);
        return names;
    }
    std::vector<RunResult> history() const override {
        std::lock_guard<std::mutex> lock(mutex_);
        return history_;
    }
    bool clean(const std::string &run_id) override {
        if (!run_id.empty())
            sanitize_run_id(run_id);
        std::lock_guard<std::mutex> lock(mutex_);
        if (!run_id.empty() && active_.count(run_id))
            return false;
        if (run_id.empty()) {
            std::set<std::string> active;
            for (const auto &entry : active_)
                active.insert(entry.first);
            std::string cleanup_error;
            try {
                detail::cleanup_old_runs(config_.runs_root, active);
            } catch (const std::exception &e) {
                cleanup_error = e.what();
            }
#ifdef _WIN32
            try {
                detail::cleanup_stale_run_state(config_);
            } catch (const std::exception &e) {
                if (cleanup_error.empty())
                    cleanup_error = e.what();
                else
                    cleanup_error += std::string("; ") + e.what();
            }
#endif
            if (!cleanup_error.empty())
                throw Error(cleanup_error);
            return true;
        }
        auto path = detail::path_from_utf8(config_.runs_root) / run_id;
        bool existed = std::filesystem::exists(path);
        std::string cleanup_error;
        try {
            if (existed)
                detail::cleanup_run_directory(path);
        } catch (const std::exception &e) {
            cleanup_error = e.what();
        }
#ifdef _WIN32
        try {
            existed = detail::cleanup_run_state(config_, run_id) || existed;
        } catch (const std::exception &e) {
            if (cleanup_error.empty())
                cleanup_error = e.what();
            else
                cleanup_error += std::string("; ") + e.what();
        }
#endif
        if (!cleanup_error.empty())
            throw Error(cleanup_error);
        auto it = std::find_if(history_.begin(), history_.end(),
                               [&](const RunResult &result) { return result.run_id == run_id; });
        if (it != history_.end()) {
            history_.erase(it);
            existed = true;
        }
        return existed;
    }

  private:
    void log(const std::string &message) {
        if (!config_.log_file.empty())
            detail::emit_log(config_.log_file, message);
    }
    RunnerConfig config_;
    std::map<std::string, Profile> profiles_;
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    std::uint32_t running_ = 0;
    bool stopping_ = false;
    std::map<std::string, std::shared_ptr<std::atomic<bool>>> active_;
    std::vector<RunResult> history_;
};

class PipeRunner final : public ISandboxRunner {
  public:
    explicit PipeRunner(std::string name) : name_(name.empty() ? default_pipe_name() : std::move(name)) {}
    RunResult run(const RunRequest &request) override {
        auto j = exchange(detail::pipe_request("run", "", &request));
        return result_from_json(j.at("result").dump());
    }
    bool cancel(const std::string &id) override {
        auto j = exchange(detail::pipe_request("cancel", id));
        return j.at("cancelled").as_bool();
    }
    std::vector<std::string> profiles() const override {
        auto j = exchange(detail::pipe_request("profiles"));
        std::vector<std::string> out;
        for (const auto &entry : j.at("profiles").as_array())
            out.push_back(entry.as_string());
        return out;
    }
    std::vector<RunResult> history() const override {
        auto j = exchange(detail::pipe_request("inspect"));
        std::vector<RunResult> out;
        for (const auto &entry : j.at("results").as_array())
            out.push_back(result_from_json(entry.dump()));
        return out;
    }
    RunResult inspect(const std::string &id) const override {
        auto j = exchange(detail::pipe_request("inspect", id));
        auto results = j.at("results").as_array();
        if (results.empty())
            throw Error("run not found");
        return result_from_json(results.front().dump());
    }
    bool clean(const std::string &id) override {
        auto j = exchange(detail::pipe_request("clean", id));
        return j.at("cleaned").as_bool();
    }

  private:
    Json exchange(const std::string &request) const {
#ifdef _WIN32
        auto response = detail::pipe_exchange(name_, request, 600000);
        auto j = detail::parse_json(response);
        if (!j.at("ok").as_bool())
            throw Error(j.at("error").as_string());
        return j;
#else
        (void)request;
        throw Error("named pipe service is only available on Windows; use --local for Linux development");
#endif
    }
    std::string name_;
};
} // namespace

RunResult ISandboxRunner::inspect(const std::string &run_id) const {
    auto id = sanitize_run_id(run_id);
    for (const auto &result : history())
        if (result.run_id == id)
            return result;
    throw Error("run not found");
}

std::unique_ptr<ISandboxRunner> create_runner(const RunnerConfig &config) {
    return std::make_unique<LocalRunner>(config.runs_root.empty() ? default_config() : config);
}
std::unique_ptr<ISandboxRunner> create_pipe_runner(const std::string &pipe_name) {
    return std::make_unique<PipeRunner>(pipe_name);
}
bool ping_service(const std::string &pipe_name) {
#ifdef _WIN32
    auto response =
        detail::pipe_exchange(pipe_name.empty() ? default_pipe_name() : pipe_name, detail::pipe_request("ping"), 5000);
    auto j = detail::parse_json(response);
    return j.at("ok").as_bool() && j.at("pong").as_bool();
#else
    (void)pipe_name;
    return false;
#endif
}

namespace detail {
#ifndef _WIN32
void cleanup_run_directory(const std::filesystem::path &root) {
    if (root.empty() || !is_valid_run_id(path_string(root.filename())))
        throw Error("refusing to clean invalid run directory");
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    if (ec)
        throw Error("cleanup failed: " + ec.message());
}
#endif
void cleanup_old_runs(const std::filesystem::path &root, const std::set<std::string> &excluded) {
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) {
        if (ec && ec != std::errc::no_such_file_or_directory)
            throw Error("cannot inspect runs root: " + ec.message());
        return;
    }
    std::filesystem::directory_iterator it(root, ec);
    if (ec)
        throw Error("cannot enumerate runs root: " + ec.message());
    std::string cleanup_error;
    for (const auto &entry : it) {
        auto name = path_string(entry.path().filename());
        if (is_valid_run_id(name) && !excluded.count(name)) {
            try {
                cleanup_run_directory(entry.path());
            } catch (const std::exception &e) {
                if (cleanup_error.empty())
                    cleanup_error = e.what();
                else
                    cleanup_error += std::string("; ") + e.what();
            }
        }
    }
    if (!cleanup_error.empty())
        throw Error(cleanup_error);
}
void emit_log(const std::string &path, const std::string &message) {
    static std::mutex log_mutex;
    std::lock_guard<std::mutex> lock(log_mutex);
    std::error_code ec;
    auto file_path = path_from_utf8(path);
    std::filesystem::create_directories(file_path.parent_path(), ec);
    auto size = std::filesystem::file_size(file_path, ec);
    if (!ec && size > 1024 * 1024) {
        std::filesystem::remove(path_from_utf8(path + ".1"), ec);
        std::filesystem::rename(file_path, path_from_utf8(path + ".1"), ec);
    }
    std::ofstream out(file_path, std::ios::binary | std::ios::app);
    if (out)
        out << timestamp() << " " << message << '\n';
#ifdef _WIN32
    if (message.find("SECURITY") != std::string::npos || message.find("SERVICE ERROR") != std::string::npos) {
        auto source = RegisterEventSourceW(nullptr, L"SandboxRunner");
        if (source) {
            auto text = wide_from_utf8(message);
            const wchar_t *strings[] = {text.c_str()};
            ReportEventW(source, EVENTLOG_WARNING_TYPE, 0, 1, nullptr, 1, 0, strings, nullptr);
            DeregisterEventSource(source);
        }
    }
#endif
}
} // namespace detail
} // namespace sandbox
