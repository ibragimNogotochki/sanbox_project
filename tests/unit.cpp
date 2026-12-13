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
        return r;
    }
    bool cancel(const std::string &) override {
        return true;
    }
    std::vector<std::string> profiles() const override {
        return {"strict", "jit-friendly", "debug"};
    }
    std::vector<RunResult> history() const override {
        return {};
    }
    bool clean(const std::string &) override {
        return true;
    }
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
    auto runner = create_runner(config);
#endif
    RunRequest request;
    request.command = payload;
    request.profile = "jit-friendly";
    request.arguments = {"echo", "hello"};
    auto r = runner->run(request);
    require(r.reason == Reason::Exit && r.stdout_stream.data == "hello\n", "integration stdout");
    request.arguments = {"stderr"};
    r = runner->run(request);
    require(r.reason == Reason::Exit && r.stderr_stream.data == "error text\n", "integration stderr");
    request.arguments = {"exit42"};
    r = runner->run(request);
    require(r.reason == Reason::Exit && r.exit_code == 42, "integration exit code");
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
