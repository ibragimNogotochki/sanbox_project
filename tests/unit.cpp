#include "sandbox/sandbox.hpp"
#include "../src/internal.hpp"
#include "../src/json.hpp"
#include "../src/protocol.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <iostream>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using namespace sandbox;
int failures = 0;
void require(bool condition, const std::string &message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}
template <class Fn> void throws(Fn fn, const std::string &message) {
    bool caught = false;
    try {
        fn();
    } catch (const std::exception &) {
        caught = true;
    }
    require(caught, message);
}
class Fake final : public ISandboxRunner {
  public:
    RunResult run(const RunRequest &request) override {
        RunResult r;
        r.run_id = request.run_id.empty() ? new_run_id() : request.run_id;
        r.profile = request.profile;
        r.reason = Reason::Exit;
        r.stdout_stream.data = "ok";
        r.stdout_stream.bytes = 2;
        SecurityEvent event;
        event.type = SecurityEventType::SpawnAttempt;
        event.action = "active_process_limit";
        event.outcome = SecurityOutcome::Blocked;
        event.source = "job_object";
        event.pid = 123;
        detail::record_security_event(r, event);
        stored_ = r;
        return r;
    }
    bool cancel(const std::string &) override {
        return true;
    }
    std::vector<std::string> profiles() const override {
        return {"strict", "jit-friendly", "debug"};
    }
    std::vector<RunResult> history() const override {
        return stored_.run_id.empty() ? std::vector<RunResult>{} : std::vector<RunResult>{stored_};
    }
    bool clean(const std::string &) override {
        return true;
    }

  private:
    RunResult stored_;
};
void unit() {
    auto j = detail::parse_json("{\"a\":[true,null,42,\"\\u041f\\u0440\\u0438\\u0432\\u0435\\u0442\"]}");
    require(j.at("a").as_array()[3].as_string() == "Привет", "Unicode JSON escape");
    require(j.at("a").as_array()[2].as_uint() == 42, "JSON integer");
    throws([] { detail::parse_json("{\"a\":1,\"a\":2}"); }, "duplicate key rejected");
    throws([] { detail::parse_json("{\"a\":01}"); }, "leading zero rejected");
    throws([] { detail::parse_json("{\"a\":18446744073709551616}").at("a").as_uint(); }, "integer overflow rejected");
    throws([] { detail::parse_json(std::string("{\"a\":\"") + static_cast<char>(0xff) + "\"}"); },
           "invalid UTF-8 rejected");
    throws([] { detail::parse_json("{\"a\":\"\\ud800\"}"); }, "unpaired surrogate rejected");
    std::string nested;
    for (int i = 0; i < 40; ++i)
        nested += '[';
    for (int i = 0; i < 40; ++i)
        nested += ']';
    throws([&] { detail::parse_json(nested); }, "nesting limit");
    require(detail::crc32("123456789") == 0xcbf43926U, "CRC32 standard vector");
    auto frame = detail::encode_frame("hello");
    require(detail::decode_frame(frame) == "hello", "frame round trip");
    frame.back() = 'x';
    throws([&] { detail::decode_frame(frame); }, "frame CRC mismatch");
    throws([] { detail::frame_length("XXXX00000000"); }, "frame magic");
    std::string binary;
    binary.push_back('\0');
    binary.push_back(static_cast<char>(255));
    require(detail::base64_decode(detail::base64_encode(binary)) == binary, "base64 binary round trip");
    require(!detail::text_safe(binary), "binary detection");
    throws([] { detail::base64_decode("AA=A"); }, "invalid base64 padding");
    RunRequest request;
    request.command = "demo.exe";
    request.arguments = {"one", "two words", "quote\"", "C:\\path\\"};
    request.stdin_data = binary;
    auto restored = request_from_json(to_json(request));
    require(restored.arguments == request.arguments && restored.stdin_data == binary,
            "request binary/stdin round trip");
    RunResult result;
    result.run_id = new_run_id();
    result.reason = Reason::MemoryLimitCommit;
    result.stdout_stream.data = binary;
    result.stdout_stream.bytes = binary.size();
    result.stderr_stream.data = "hello";
    result.stderr_stream.bytes = 5;
    auto result2 = result_from_json(to_json(result));
    require(result2.stdout_stream.data == binary && result2.stderr_stream.data == "hello" &&
                result2.reason == Reason::MemoryLimitCommit,
            "result binary round trip");
    auto parts = split_command("\"C:\\Program Files\\app.exe\" --flag \"two words\" \"\"");
    require(parts.size() == 4 && parts[0] == "C:\\Program Files\\app.exe" && parts[2] == "two words" &&
                parts[3].empty(),
            "command parsing");
    for (const auto &arg : request.arguments) {
        auto parsed = split_command(quote_argument(arg));
        require(parsed.size() == 1 && parsed[0] == arg, "command quote round trip");
    }
    auto profiles = default_profiles();
    require(profiles.size() == 3 && profiles.at("strict").child_policy && !profiles.at("strict").dynamic_code &&
                profiles.at("jit-friendly").dynamic_code,
            "profile defaults");
    auto p = detail::resolve_profile(request, profiles);
    require(p.name == "strict", "profile resolution");
    for (int i = 0; i < 50; ++i) {
        Profile invalid = profiles.at("strict");
        switch (i % 8) {
        case 0:
            invalid.cpu_rate = 0;
            break;
        case 1:
            invalid.cpu_rate = 10001;
            break;
        case 2:
            invalid.timeout_ms = 0;
            break;
        case 3:
            invalid.cpu_ms = max_timeout_ms + 1;
            break;
        case 4:
            invalid.process_memory = 1024;
            break;
        case 5:
            invalid.job_memory = invalid.process_memory - 1;
            break;
        case 6:
            invalid.output_bytes = max_output_bytes + 1;
            break;
        default:
            invalid.child_policy = false;
            break;
        }
        throws([&] { detail::validate_profile(invalid); }, "invalid profile fuzz case " + std::to_string(i));
    }
    request.timeout_ms = 1;
    require(detail::resolve_profile(request, profiles).timeout_ms == 1, "smaller override");
    request.timeout_ms = 300001;
    throws([&] { detail::resolve_profile(request, profiles); }, "timeout override rejected");
    request.timeout_ms = 0;
    request.profile = "unknown";
    throws([&] { detail::resolve_profile(request, profiles); }, "unknown profile rejected");
    std::set<std::string> ids;
    for (int i = 0; i < 100; ++i) {
        auto id = new_run_id();
        require(is_valid_run_id(id), "UUID shape");
        ids.insert(id);
    }
    require(ids.size() == 100, "UUID uniqueness");
    throws([] { sanitize_run_id("../outside"); }, "run id traversal rejected");
    Fake fake;
    auto ping = detail::parse_json(detail::handle_request(fake, detail::pipe_request("ping")));
    require(ping.at("pong").as_bool(), "protocol ping");
    auto bad = detail::parse_json(detail::handle_request(fake, "{\"op\":\"ping\",\"version\":99}"));
    require(!bad.at("ok").as_bool(), "protocol version rejected");
    auto unknown = detail::parse_json(detail::handle_request(fake, "{\"op\":\"evil\",\"version\":1}"));
    require(!unknown.at("ok").as_bool(), "protocol unknown operation");
    auto config = detail::config_from_json("{\"max_parallel\":4,\"max_history\":100}");
    require(config.max_parallel == 4 && config.max_history == 100, "config defaults");
    throws([] { detail::config_from_json("{\"max_parallel\":0}"); }, "invalid config rejected");
#ifdef _WIN32
    require(config.require_identity && !config.allow_system_token, "Windows config requires dedicated identity");
    throws([] { detail::config_from_json("{\"allow_system_token\":true}"); }, "Windows SYSTEM fallback rejected");
    throws([] { detail::config_from_json("{\"require_identity\":false}"); }, "Windows shared identity rejected");
#endif

    SecurityEvent event;
    event.type = SecurityEventType::AccessDenied;
    event.action = "access_check";
    event.outcome = SecurityOutcome::Blocked;
    event.source = "etw_kernel_general";
    event.pid = 42;
    event.target_pid = 43;
    event.code = 5;
    event.code_kind = "win32";
    event.access_mask = 0x12019f;
    event.target = "C:\\Program Files\\test.exe";
    event.detail = "line1\nline2\r\t\"quoted\"";
    detail::record_security_event(result, event);
    detail::record_security_event(result, event);
    require(result.security_events.size() == 1 && result.security_events[0].count == 2 &&
                result.security_events[0].timestamp_ms > 0 &&
                result.security_events[0].detail.find("\\x0A") != std::string::npos,
            "security events are coalesced and sanitized");
    auto security_json = to_json(result);
    auto security_result = result_from_json(security_json);
    require(security_result.security_events.size() == 1 && security_result.security_events[0].type == event.type &&
                security_result.security_events[0].outcome == event.outcome &&
                security_result.security_events[0].pid == 42 && security_result.security_events[0].target_pid == 43 &&
                security_result.security_events[0].code == 5 && security_result.security_events[0].access_mask == 0x12019f &&
                security_result.security_events[0].count == 2 && security_result.security_events[0].target == event.target,
            "security event JSON round trip");
    auto old = result_from_json("{\"run_id\":\"legacy\",\"termination_reason\":\"exit\"}");
    require(old.security_events.empty() && old.security_events_dropped == 0, "legacy results default to no security events");
    auto line = detail::security_line(result.security_events[0]);
    require(line.find("access_mask=0x0012019F") != std::string::npos && line.find("count=2") != std::string::npos &&
                line.find('\n') == std::string::npos && line.find("\\x22") != std::string::npos,
            "security log line is bounded and safe");
    auto escaped = detail::security_text(std::string(600, 'x'));
    require(escaped.size() == 512 && escaped.find("...") == 509, "security text cap preserves a marker");
    auto controls = detail::security_text("\xc2\x9b\xe2\x80\x8b\xe2\x80\xae" + std::string(1, static_cast<char>(0xff)));
    require(controls == "\\u009B\\u200B\\u202E\\xFF", "security text escapes terminal and bidi controls");
    RunResult capped;
    for (std::size_t i = 0; i < max_security_events + 3; ++i) {
        SecurityEvent distinct;
        distinct.target = std::to_string(i);
        detail::record_security_event(capped, distinct);
    }
    require(capped.security_events.size() == max_security_events && capped.security_events_dropped == 3,
            "security event cap records dropped distinct attempts");
    SecurityEvent overflow;
    overflow.target = std::to_string(max_security_events);
    detail::record_security_event(capped, overflow);
    overflow.count = 2;
    detail::record_security_event(capped, overflow);
    SecurityEvent retained = capped.security_events[0];
    detail::record_security_event(capped, retained);
    require(capped.security_events_dropped == 6 && capped.security_events[0].count == 2,
            "security overflow counts observations including repeats and coalesces retained events");
    auto capped_json = to_json(capped);
    auto capped_result = result_from_json(capped_json);
    require(capped_result.security_events.size() == max_security_events && capped_result.security_events_dropped == 6,
            "security event cap survives JSON");
    capped.security_events_dropped = std::numeric_limits<std::uint64_t>::max();
    detail::record_security_event(capped, overflow);
    require(capped.security_events_dropped == std::numeric_limits<std::uint64_t>::max(),
            "security overflow counter saturates");
    throws([] { result_from_json("{\"security_events\":[{\"type\":\"invalid\"}]}"); }, "unknown security type rejected");
    throws([] { result_from_json("{\"security_events\":[{\"type\":\"spawn_attempt\",\"count\":0}]}"); },
           "zero security count rejected");
    throws([] { result_from_json("{\"security_events\":[{\"type\":\"spawn_attempt\",\"pid\":4294967296}]}"); },
           "security PID range rejected");
    auto fake_request = request;
    fake_request.profile = "strict";
    fake_request.run_id = new_run_id();
    auto response = detail::parse_json(detail::handle_request(fake, detail::pipe_request("run", "", &fake_request)));
    require(response.at("result").at("security_events").as_array().size() == 1, "protocol run includes security events");
    auto history = detail::parse_json(detail::handle_request(fake, detail::pipe_request("inspect")));
    require(history.at("results").as_array()[0].at("security_events").as_array().size() == 1 &&
                history.at("results").as_array()[0].at("stdout").at("data").as_string().empty(),
            "protocol history retains security events without stdout");
    auto inspected = detail::parse_json(detail::handle_request(fake, detail::pipe_request("inspect", fake_request.run_id)));
    require(inspected.at("results").as_array()[0].at("security_events").as_array().size() == 1 &&
                inspected.at("results").as_array()[0].at("stdout").at("data").as_string() == "ok",
            "protocol inspect retains security events and stdout");
}
int integration(const std::string &payload) {
#ifdef _WIN32
    if (!std::getenv("SANDBOX_INTEGRATION")) {
        std::cout << "SKIP: Windows integration requires a VM and running service (set SANDBOX_INTEGRATION=1)\n";
        return 77;
    }
    auto runner = create_pipe_runner();
#else
    auto root = std::filesystem::temp_directory_path() /
                ("sandbox-runner-tests-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    RunnerConfig config = default_config();
    config.runs_root = root.string();
    config.allowed_roots = {std::filesystem::path(payload).parent_path().string(), "/bin", "/usr/bin"};
    config.max_parallel = 1;
    config.max_history = 2;
    auto runner = create_runner(config);
#endif
    RunRequest request;
    request.command = payload;
    request.profile = "jit-friendly";
    request.arguments = {"echo", "hello"};
    auto r = runner->run(request);
    require(r.reason == Reason::Exit && r.stdout_stream.data == "hello\n", "integration stdout");
#ifndef _WIN32
    require(r.security_events.empty(), "Linux development backend reports no security events");
    auto first_history_id = r.run_id;
#endif
    request.arguments = {"stderr"};
    r = runner->run(request);
    require(r.reason == Reason::Exit && r.stderr_stream.data == "error text\n", "integration stderr");
#ifndef _WIN32
    auto second_history_id = r.run_id;
#endif
    request.arguments = {"exit42"};
    r = runner->run(request);
    require(r.reason == Reason::Exit && r.exit_code == 42, "integration exit code");
#ifndef _WIN32
    auto bounded_history = runner->history();
    require(bounded_history.size() == 2 && bounded_history[0].run_id == second_history_id &&
                bounded_history[1].run_id == r.run_id && first_history_id != second_history_id,
            "integration history evicts the oldest result at its configured limit");
#endif
    require(std::none_of(r.security_events.begin(), r.security_events.end(),
                         [](const SecurityEvent &event) { return event.type == SecurityEventType::SpawnAttempt; }),
            "ordinary exit is not a spawn attempt");
#ifdef _WIN32
    request.arguments = {"spawn"};
    request.run_id = new_run_id();
    auto spawn_id = request.run_id;
    r = runner->run(request);
    require(r.reason == Reason::SpawnAttempt &&
                std::any_of(r.security_events.begin(), r.security_events.end(), [](const SecurityEvent &event) {
                    return event.type == SecurityEventType::SpawnAttempt && event.pid &&
                           (event.source == "job_object" || event.source == "process_exit");
                }),
            "Windows child creation reports a structured security attempt");
    auto inspected = runner->inspect(spawn_id);
    require(std::any_of(inspected.security_events.begin(), inspected.security_events.end(),
                        [](const SecurityEvent &event) { return event.type == SecurityEventType::SpawnAttempt; }),
            "Windows inspect retains security attempts");
    request.run_id.clear();
    request.arguments = {"access"};
    r = runner->run(request);
    require(r.reason == Reason::Exit && r.exit_code == 0, "Windows protected file access is denied");
    auto access_found = std::any_of(r.security_events.begin(), r.security_events.end(), [](const SecurityEvent &event) {
        return event.type == SecurityEventType::AccessDenied &&
               (event.source == "etw_kernel_general" || event.source == "etw_kernel_file");
    });
    std::cout << (access_found ? "Windows ETW access check observed\n" : "Windows ETW access check not observed\n");
    for (const auto &warning : r.warnings)
        if (warning.find("ETW") != std::string::npos)
            std::cout << warning << '\n';
    request.arguments = {"registry"};
    r = runner->run(request);
    require(r.reason == Reason::Exit && r.exit_code == 0, "Windows protected registry access is denied");
    auto registry_found = std::any_of(r.security_events.begin(), r.security_events.end(), [](const SecurityEvent &event) {
        return event.type == SecurityEventType::AccessDenied && event.source == "etw_kernel_registry";
    });
    std::cout << (registry_found ? "Windows ETW registry access observed\n" : "Windows ETW registry access not observed\n");
    for (const auto &warning : r.warnings)
        if (warning.find("ETW") != std::string::npos)
            std::cout << warning << '\n';
#endif
    request.arguments = {"stdin"};
    request.stdin_data = "input data";
    r = runner->run(request);
    require(r.reason == Reason::Exit && r.stdout_stream.data == "input data", "integration stdin");
    request.stdin_data.clear();
    request.arguments = {"binary"};
    r = runner->run(request);
    require(r.reason == Reason::Exit && r.stdout_stream.data.size() == 6 &&
                static_cast<unsigned char>(r.stdout_stream.data[5]) == 255,
            "integration binary output");
    request.arguments = {"sleep", "2000"};
    request.timeout_ms = 150;
    r = runner->run(request);
    require(r.reason == Reason::Timeout, "integration timeout");
    request.timeout_ms = 0;
    request.arguments = {"flood"};
    request.max_output_bytes = 4096;
    r = runner->run(request);
    require(r.reason == Reason::OutputLimit && r.stdout_stream.bytes <= 4096 && r.stdout_stream.truncated,
            "integration output limit");
    request.max_output_bytes = 0;
    request.arguments = {"crash"};
    r = runner->run(request);
    require(r.reason == Reason::Crash, "integration crash");
#ifndef _WIN32
    request.arguments = {"cpu"};
    request.cpu_ms = 100;
    request.timeout_ms = 3000;
    r = runner->run(request);
    require(r.reason == Reason::CpuLimit, "integration CPU limit (Linux RLIMIT_CPU)");
    request.cpu_ms = 0;
    request.timeout_ms = 0;
    request.arguments = {"sleep", "400"};
    request.run_id = new_run_id();
    auto first = std::async(std::launch::async, [&] { return runner->run(request); });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    RunRequest queued = request;
    queued.run_id = new_run_id();
    auto second = std::async(std::launch::async, [&] { return runner->run(queued); });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    require(runner->cancel(queued.run_id), "integration queued cancel accepted");
    auto cancelled = second.get();
    require(cancelled.reason == Reason::Cancelled, "integration queued cancel reason");
    first.get();
    std::error_code ec;
    bool empty = true;
    for (const auto &entry : std::filesystem::directory_iterator(root, ec)) {
        (void)entry;
        empty = false;
    }
    require(empty, "integration cleanup removes run directories");
    std::filesystem::remove_all(root, ec);
#endif
    return failures ? 1 : 0;
}
} // namespace
int main(int argc, char **argv) {
    if (argc > 2 && std::string(argv[1]) == "--integration")
        return integration(argv[2]);
    unit();
    if (failures)
        return 1;
    std::cout << "unit tests passed\n";
    return 0;
}
