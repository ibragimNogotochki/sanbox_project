#include "sandbox/sandbox.hpp"
#include "../internal.hpp"
#include "../json.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#include <fcntl.h>
#include <io.h>
#endif

namespace {
using namespace sandbox;
void usage() {
    std::cout << "SandboxRunner C++ / Windows Win32\n"
              << "Usage: sandboxctl [--json] [--local] [--config FILE] [--pipe NAME] COMMAND [options]\n"
              << "  ping                              Check service (Linux: local development mode)\n"
              << "  run [options] -- COMMAND [ARGS]   Run without a shell\n"
              << "      --profile strict|jit-friendly|debug   (default: strict)\n"
              << "      --timeout-ms N --cpu-ms N --cpu-rate N\n"
              << "      --memory-bytes N --job-memory-bytes N --max-output-bytes N\n"
              << "      --stdin FILE|- --run-id UUID\n"
              << "      --exe PATH [--arg ARG ...]    Explicit executable and arguments\n"
              << "  cancel RUN_ID                     Cancel an active or queued run\n"
              << "  inspect [RUN_ID]                  Show bounded in-memory history\n"
              << "  clean [RUN_ID]                    Remove artifacts/history (all stale if omitted)\n"
              << "  profiles                          List configured profiles\n"
              << "  setup|install|start|stop|uninstall (Windows administrator)\n";
}
std::uint64_t number(const std::string &text) {
    if (text.empty())
        throw Error("expected a non-negative integer");
    std::uint64_t value = 0;
    for (char c : text) {
        if (c < '0' || c > '9')
            throw Error("expected a non-negative integer");
        unsigned digit = static_cast<unsigned>(c - '0');
        if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10)
            throw Error("integer overflow");
        value = value * 10 + digit;
    }
    return value;
}
std::string option_value(const std::vector<std::string> &args, std::size_t &index) {
    if (index + 1 >= args.size())
        throw Error("missing value for " + args[index]);
    return args[++index];
}
std::string read_stdin(const std::string &path) {
    if (path == "-") {
        std::string data;
        char buffer[4096];
        while (std::cin) {
            std::cin.read(buffer, sizeof buffer);
            auto n = std::cin.gcount();
            if (data.size() + static_cast<std::size_t>(n) > 1024 * 1024)
                throw Error("stdin exceeds 1 MiB");
            data.append(buffer, static_cast<std::size_t>(n));
        }
        return data;
    }
    return detail::read_file(path, 1024 * 1024);
}
bool ends_exe(const std::string &text) {
    if (text.size() < 4)
        return false;
    std::string end = text.substr(text.size() - 4);
    for (auto &c : end)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return end == ".exe";
}
void command_from_tail(RunRequest &request, const std::vector<std::string> &tail) {
    if (tail.empty())
        throw Error("missing command; use -- COMMAND or --exe PATH");
    if (tail.size() == 1 && !std::filesystem::exists(detail::path_from_utf8(tail[0]))) {
        auto first_space = tail[0].find_first_of(" \t");
        bool whole_exe =
            ends_exe(tail[0]) && (first_space == std::string::npos || !ends_exe(tail[0].substr(0, first_space)));
        if (!whole_exe) {
            auto parts = split_command(tail[0]);
            if (parts.empty())
                throw Error("empty command");
            request.command = parts[0];
            request.arguments.assign(parts.begin() + 1, parts.end());
            return;
        }
    }
    request.command = tail[0];
    request.arguments.assign(tail.begin() + 1, tail.end());
}
int result_exit(const RunResult &result) {
    if (result.reason == Reason::Exit)
        return static_cast<int>(result.exit_code & 255U);
    switch (result.reason) {
    case Reason::Timeout:
        return 124;
    case Reason::InternalError:
        return 125;
    case Reason::OutputLimit:
        return 126;
    case Reason::MemoryLimit:
    case Reason::MemoryLimitCommit:
        return 127;
    case Reason::CpuLimit:
        return 128;
    case Reason::SpawnAttempt:
        return 129;
    case Reason::Crash:
        return 130;
    case Reason::Cancelled:
        return 131;
    case Reason::Exit:
        return 0;
    }
    return 125;
}
void print_result(const RunResult &result, bool json) {
    if (json) {
        std::cout << to_json(result) << '\n';
        return;
    }
    if (!result.stdout_stream.data.empty())
        std::cout.write(result.stdout_stream.data.data(),
                        static_cast<std::streamsize>(result.stdout_stream.data.size()));
    if (!result.stderr_stream.data.empty())
        std::cerr.write(result.stderr_stream.data.data(),
                        static_cast<std::streamsize>(result.stderr_stream.data.size()));
    std::cerr << "run_id=" << result.run_id << " reason=" << reason_name(result.reason)
              << " exit_code=" << result.exit_code << " wall_ms=" << result.metrics.wall_ms << '\n';
    for (const auto &event : result.security_events)
        std::cerr << "security: " << detail::security_line(event) << '\n';
    if (result.security_events_dropped)
        std::cerr << "security: " << result.security_events_dropped << " additional distinct event(s) not retained\n";
    for (const auto &warning : result.warnings)
        std::cerr << "warning: " << warning << '\n';
    if (!result.error.empty())
        std::cerr << "error: " << result.error << '\n';
}
std::string json_error(const std::string &message) {
    return detail::Json::map({{"ok", detail::Json::boolean_value(false)}, {"error", detail::Json::string(message)}})
        .dump();
}
int cli_main(const std::vector<std::string> &args) {
    bool json = false, local = false, explicit_pipe = false;
    std::string config_path, pipe;
    std::size_t index = 1;
    for (; index < args.size(); ++index) {
        const auto &arg = args[index];
        if (arg == "--json")
            json = true;
        else if (arg == "--local")
            local = true;
        else if (arg == "--config")
            config_path = option_value(args, index);
        else if (arg == "--pipe") {
            pipe = option_value(args, index);
            explicit_pipe = true;
        } else if (arg == "--help" || arg == "-h") {
            usage();
            return 0;
        } else if (arg.rfind("--", 0) == 0)
            throw Error("unknown global option: " + arg);
        else
            break;
    }
    if (index == args.size()) {
        usage();
        return 2;
    }
    auto command = args[index++];
    if (command == "help") {
        usage();
        return 0;
    }
    if (command == "setup" || command == "install" || command == "start" || command == "stop" ||
        command == "uninstall") {
        if (!is_windows())
            throw Error("Windows service commands are unavailable on Linux");
        std::vector<std::string> service_args{args[0], command};
        service_args.insert(service_args.end(), args.begin() + static_cast<std::ptrdiff_t>(index), args.end());
        std::vector<char *> argv;
        for (auto &arg : service_args)
            argv.push_back(const_cast<char *>(arg.c_str()));
        argv.push_back(nullptr);
        return service_main(static_cast<int>(argv.size() - 1), argv.data());
    }
    if (local && is_windows())
        throw Error("--local is Linux-only; Windows runs must use the service");
    if (!is_windows() && !explicit_pipe)
        local = true;
    if (explicit_pipe && !is_windows())
        throw Error("named pipe service is only available on Windows; use --local");
    RunnerConfig config = default_config();
    if (!config_path.empty())
        config = detail::config_from_json(detail::read_file(config_path));
    if (local && !is_windows()) {
        config.require_identity = false;
        config.allow_system_token = false;
    }
    if (command == "ping") {
        if (index != args.size())
            throw Error("ping takes no arguments");
        bool pong = local ? true : ping_service(pipe);
        if (!pong)
            throw Error("SandboxRunner service did not respond");
        if (json)
            std::cout << detail::Json::map({{"pong", detail::Json::boolean_value(true)},
                                            {"isolation", detail::Json::boolean_value(is_windows())}})
                             .dump()
                      << '\n';
        else
            std::cout << "pong\n";
        return 0;
    }
    auto runner = local ? create_runner(config) : create_pipe_runner(pipe);
    if (command == "profiles") {
        if (index != args.size())
            throw Error("profiles takes no arguments");
        auto names = runner->profiles();
        if (json) {
            std::vector<detail::Json> values;
            for (const auto &name : names)
                values.push_back(detail::Json::string(name));
            std::cout << detail::Json::map({{"profiles", detail::Json::list(std::move(values))}}).dump() << '\n';
        } else
            for (const auto &name : names)
                std::cout << name << '\n';
        return 0;
    }
    if (command == "inspect") {
        if (index + 1 < args.size())
            throw Error("inspect takes at most one run id");
        std::string id = index < args.size() ? sanitize_run_id(args[index]) : "";
        std::vector<RunResult> history = id.empty() ? runner->history() : std::vector<RunResult>{runner->inspect(id)};
        if (json) {
            std::vector<detail::Json> values;
            for (const auto &result : history)
                values.push_back(detail::parse_json(to_json(result)));
            if (!id.empty())
                std::cout << values.front().dump() << '\n';
            else
                std::cout << detail::Json::list(std::move(values)).dump() << '\n';
        } else
            for (const auto &result : history)
                print_result(result, false);
        return 0;
    }
    if (command == "cancel" || command == "clean") {
        if (command == "cancel" && index == args.size())
            throw Error("cancel requires a run id");
        if (index + 1 < args.size())
            throw Error(command + " takes at most one run id");
        std::string id = index < args.size() ? sanitize_run_id(args[index]) : "";
        bool ok = command == "cancel" ? runner->cancel(id) : runner->clean(id);
        if (json)
            std::cout << detail::Json::map(
                             {{command == "cancel" ? "cancelled" : "cleaned", detail::Json::boolean_value(ok)}})
                             .dump()
                      << '\n';
        else
            std::cout << (ok ? "ok" : "not found") << '\n';
        return ok ? 0 : 1;
    }
    if (command != "run")
        throw Error("unknown command: " + command);
    RunRequest request;
    std::vector<std::string> tail;
    bool explicit_exe = false, saw_tail = false;
    std::string stdin_path;
    for (; index < args.size(); ++index) {
        auto arg = args[index];
        if (arg == "--") {
            saw_tail = true;
            tail.assign(args.begin() + static_cast<std::ptrdiff_t>(index + 1), args.end());
            break;
        }
        if (arg == "--profile")
            request.profile = option_value(args, index);
        else if (arg == "--timeout-ms")
            request.timeout_ms = number(option_value(args, index));
        else if (arg == "--cpu-ms")
            request.cpu_ms = number(option_value(args, index));
        else if (arg == "--cpu-rate") {
            auto n = number(option_value(args, index));
            if (n > 10000)
                throw Error("cpu-rate must be 1..10000");
            request.cpu_rate = static_cast<std::uint32_t>(n);
        } else if (arg == "--memory-bytes")
            request.process_memory = number(option_value(args, index));
        else if (arg == "--job-memory-bytes")
            request.job_memory = number(option_value(args, index));
        else if (arg == "--max-output-bytes")
            request.max_output_bytes = number(option_value(args, index));
        else if (arg == "--stdin")
            stdin_path = option_value(args, index);
        else if (arg == "--run-id")
            request.run_id = sanitize_run_id(option_value(args, index));
        else if (arg == "--exe") {
            explicit_exe = true;
            request.command = option_value(args, index);
        } else if (arg == "--arg")
            request.arguments.push_back(option_value(args, index));
        else if (arg.rfind("--", 0) == 0)
            throw Error("unknown run option: " + arg);
        else
            throw Error("unexpected argument; put command after -- or use --exe");
    }
    if (saw_tail && (explicit_exe || !request.arguments.empty()))
        throw Error("cannot combine -- COMMAND with --exe/--arg");
    if (saw_tail)
        command_from_tail(request, tail);
    if (request.command.empty())
        throw Error("missing command; use -- COMMAND or --exe PATH");
    if (!stdin_path.empty())
        request.stdin_data = read_stdin(stdin_path);
    detail::validate_request(request);
    auto result = runner->run(request);
    print_result(result, json);
    return result_exit(result);
}
} // namespace

int main(int argc, char **argv) {
    std::vector<std::string> args;
    bool json = false;
#ifdef _WIN32
    (void)argc;
    (void)argv;
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
    int wide_count = 0;
    auto wide = CommandLineToArgvW(GetCommandLineW(), &wide_count);
    if (!wide) {
        std::cerr << "[sandbox] cannot parse command line\n";
        return 2;
    }
    for (int i = 0; i < wide_count; ++i)
        args.push_back(sandbox::detail::utf8_from_wide(wide[i]));
    LocalFree(wide);
#else
    for (int i = 0; i < argc; ++i)
        args.emplace_back(argv[i]);
#endif
    for (const auto &arg : args)
        if (arg == "--json")
            json = true;
    try {
        return cli_main(args);
    } catch (const std::exception &e) {
        if (json)
            std::cout << json_error(e.what()) << '\n';
        else
            std::cerr << "[sandbox] " << e.what() << '\n';
        return 2;
    }
}
