#include "sandbox/sandbox.hpp"
#include "../src/gui/model.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {
int failures = 0;
void require(bool condition, const std::string &message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}
} // namespace

int main() {
    using namespace sandbox;
    using namespace sandbox::gui;
    Form form;
    form.arguments = "/c echo \"two words\"";
    form.timeout_ms = "1500";
    form.cpu_percent = "25";
    form.process_memory_mb = "128";
    form.output_kib = "64";
    auto built = build_request(form);
    require(built.ok, "GUI form builds request");
    require(built.request.command == "cmd.exe", "GUI command");
    require(built.request.arguments.size() == 3 && built.request.arguments[2] == "two words", "GUI argument quoting");
    require(built.request.timeout_ms == 1500 && built.request.cpu_rate == 2500, "GUI numeric limits");
    require(built.request.process_memory == 128ULL * 1024 * 1024 && built.request.max_output_bytes == 64ULL * 1024,
            "GUI unit conversion");
    require(is_valid_run_id(built.request.run_id), "GUI assigns UUID for cancellation");
    form.executable = "  \"C:\\ProgramData\\Sandbox\\payloads\\app name.exe\"  ";
    built = build_request(form);
    require(built.ok && built.request.command == "C:\\ProgramData\\Sandbox\\payloads\\app name.exe",
            "GUI accepts a quoted executable path without passing quotes to the service");
    form.executable = "\"cmd.exe";
    require(!build_request(form).ok, "GUI rejects an unmatched quote in the executable path");
    form.executable = "\"\"";
    require(!build_request(form).ok, "GUI rejects an empty quoted executable path");
    form.executable.clear();
    require(!build_request(form).ok, "GUI rejects empty executable");
    form.executable = "cmd.bat";
    require(!build_request(form).ok, "GUI rejects non-EXE command");
    form.executable = "cmd.exe";
    form.arguments = "\"unterminated";
    require(!build_request(form).ok, "GUI rejects invalid quoting");
    form.arguments.clear();
    form.literal_arguments = true;
    form.arguments = "  leading  \r\n\r\ntrailing \r\n\"quoted\"";
    built = build_request(form);
    require(built.ok && built.request.arguments.size() == 4 && built.request.arguments[0] == "  leading  " &&
                built.request.arguments[1].empty() && built.request.arguments[2] == "trailing " &&
                built.request.arguments[3] == "\"quoted\"",
            "GUI literal arguments preserve spaces, empty entries and quotes like repeated --arg");
    auto encoded = format_arguments({"one two", "", "quote\""}, false);
    auto parsed = parse_arguments(encoded, false);
    require(parsed.size() == 3 && parsed[0] == "one two" && parsed[1].empty() && parsed[2] == "quote\"",
            "GUI command mode round-trips empty and quoted arguments");
    require(parse_arguments(format_arguments({"", "second"}, false), false)[0].empty() &&
                format_arguments({"", "second"}, true) == "\nsecond",
            "GUI argument formatting preserves an empty first argument");
    require(parse_arguments(format_arguments({""}, true), true) == std::vector<std::string>{""} &&
                parse_arguments("\r\n", true) == std::vector<std::string>{""} &&
                parse_arguments("one\r\n", true) == std::vector<std::string>{"one"} &&
                parse_arguments(format_arguments({"one", ""}, true), true) == std::vector<std::string>({"one", ""}) &&
                parse_arguments(format_arguments({"", ""}, true), true) == std::vector<std::string>({"", ""}),
            "GUI literal arguments distinguish a single empty argument and a final empty argument from a line terminator");
    form.literal_arguments = false;
    form.arguments.clear();
    form.cpu_percent = "101";
    require(!build_request(form).ok, "GUI rejects CPU percent above 100");
    form.cpu_percent = "0";
    built = build_request(form);
    require(built.ok && built.request.cpu_rate == 0, "GUI convenience zero uses the profile like CLI");
    form.cpu_percent.clear();
    form.process_memory_mb = "256";
    form.job_memory_mb = "128";
    require(!build_request(form).ok, "GUI rejects job memory below process memory");
    form.process_memory_mb.clear();
    form.job_memory_mb.clear();
    form.stdin_data = std::string(1024U * 1024U + 1, 'x');
    require(!build_request(form).ok, "GUI rejects oversized stdin");
    form.stdin_data.clear();
    form.arguments = std::string(8193, 'x');
    require(!build_request(form).ok, "GUI rejects arguments above CLI/API byte limit");
    form.arguments.clear();
    form.run_id = "12345678-1234-4234-8234-123456789abc";
    built = build_request(form);
    require(built.ok && built.request.run_id == form.run_id, "GUI accepts explicit run UUID");
    form.run_id = "12345678-1234-1234-1234-123456789abc";
    require(!build_request(form).ok, "GUI rejects non-v4 run UUID");
    form.run_id = "12345678-1234-4234-8234-123456789ABC";
    require(!build_request(form).ok, "GUI rejects uppercase UUID like CLI");
    form.run_id.clear();
    form.cpu_percent = "25";
    form.cpu_rate = "1234";
    form.process_memory_mb = "128";
    form.process_memory_bytes = "134217729";
    form.job_memory_mb = "128";
    form.job_memory_bytes = "268435457";
    form.output_kib = "64";
    form.output_bytes = "65537";
    built = build_request(form);
    require(built.ok && built.request.cpu_rate == 1234 && built.request.process_memory == 134217729 &&
                built.request.job_memory == 268435457 && built.request.max_output_bytes == 65537,
            "GUI exact limits preserve CLI precision and override convenience fields");
    form.cpu_rate = "0";
    form.process_memory_bytes = "0";
    form.job_memory_bytes = "0";
    form.output_bytes = "0";
    built = build_request(form);
    require(built.ok && !built.request.cpu_rate && !built.request.process_memory && !built.request.job_memory &&
                !built.request.max_output_bytes,
            "GUI exact zero explicitly restores profile limits");
    form.cpu_rate = "10001";
    require(!build_request(form).ok, "GUI rejects CPU rate above 10000");
    form.cpu_rate.clear();
    require(validate_advanced_limits("10001", "", "", "").find("CPU") != std::string::npos &&
                validate_advanced_limits("", "200", "100", "").find("Job") != std::string::npos &&
                validate_advanced_limits("0", "1", "2", "4194304").empty(),
            "GUI advanced dialog validates standalone limits independently of the executable");
    form.output_bytes = "4194305";
    require(!build_request(form).ok, "GUI rejects exact output above 4 MiB");
    form.output_bytes.clear();
    form.process_memory_bytes.clear();
    form.job_memory_bytes.clear();
    form.process_memory_mb.clear();
    form.job_memory_mb.clear();
    form.cpu_percent.clear();
    form.output_kib.clear();
    auto temporary = std::filesystem::temp_directory_path() / ("sandbox-gui-" + new_run_id());
    std::filesystem::create_directories(temporary);
    auto stdin_path = temporary / "stdin.bin";
    std::ofstream binary(stdin_path, std::ios::binary);
    std::string bytes("A\0B", 3);
    bytes.push_back(static_cast<char>(0xff));
    binary.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    binary.close();
    form.stdin_data = "ignored text";
    form.stdin_file = stdin_path.string();
    built = build_request(form);
    require(built.ok && built.request.stdin_data == bytes, "GUI stdin file preserves binary bytes and overrides text");
    auto oversized = temporary / "oversized.bin";
    std::ofstream large(oversized, std::ios::binary);
    std::string block(1024U * 1024U + 1, 'x');
    large.write(block.data(), static_cast<std::streamsize>(block.size()));
    large.close();
    form.stdin_file = oversized.string();
    require(!build_request(form).ok, "GUI rejects stdin files above 1 MiB");
    form.stdin_file.clear();
    form.stdin_data.clear();
    auto config = temporary / "config.json";
    std::ofstream config_file(config);
    config_file << "{}";
    config_file.close();
    require(config_summary(config.string()).find("sbx_user") != std::string::npos,
            "GUI validates and normalizes a CLI config file");
    std::ofstream invalid(config);
    invalid << "{\"unknown\":true}";
    invalid.close();
    bool config_failed = false;
    try { (void)config_summary(config.string()); } catch (const std::exception &) { config_failed = true; }
    require(config_failed, "GUI rejects invalid CLI config");
    std::filesystem::remove_all(temporary);
    require(normalize_pipe("") == default_pipe_name() && normalize_pipe("SandboxRunner") == default_pipe_name(),
            "GUI supports default and short named pipe names");
    require(normalize_pipe("\\\\.\\pipe\\Custom") == "\\\\.\\pipe\\Custom", "GUI preserves explicit pipe name");
    require(normalize_pipe(std::string(247, 'x')).size() == 256, "GUI counts the pipe prefix in the 256-byte limit");
    bool pipe_failed = false;
    try { (void)normalize_pipe(std::string(248, 'x')); } catch (const std::exception &) { pipe_failed = true; }
    require(pipe_failed, "GUI rejects oversized pipe names");
    require(validate_identity("my_sbx") == "my_sbx", "GUI accepts service identity");
    bool identity_failed = false;
    try { (void)validate_identity("bad-name"); } catch (const std::exception &) { identity_failed = true; }
    require(identity_failed, "GUI rejects invalid service identity");
    auto args = service_arguments(ServiceAction::Setup, "my_sbx", "");
    require(args.size() == 3 && args[0] == "--setup" && args[1] == "--identity" && args[2] == "my_sbx",
            "GUI maps setup and identity to service CLI");
    args = service_arguments(ServiceAction::Console, "", "C:\\config.json");
    require(args.size() == 3 && args[0] == "--console" && args[1] == "--config" && args[2] == "C:\\config.json",
            "GUI maps console config to service CLI");
    require(service_arguments(ServiceAction::Install).front() == "--install" &&
                service_arguments(ServiceAction::Start).front() == "--start" &&
                service_arguments(ServiceAction::Stop).front() == "--stop" &&
                service_arguments(ServiceAction::Uninstall).front() == "--uninstall",
            "GUI maps SCM commands to service CLI");
    require(operation_json("setup", false, "denied").find("\"operation\":\"setup\"") != std::string::npos,
            "GUI service errors retain operation identity");
    require(operation_json("cancel", false).find("\"cancelled\":false") != std::string::npos &&
                operation_json("clean", true).find("\"cleaned\":true") != std::string::npos &&
                operation_json("ping", true).find("\"pong\":true") != std::string::npos,
            "GUI operation JSON matches CLI shapes");
    require(profiles_json_response({"strict", "debug"}).find("\"profiles\"") != std::string::npos &&
                help_text().find("--local") != std::string::npos && help_text().find("--arg") != std::string::npos &&
                help_text().find("--help") != std::string::npos,
            "GUI exposes profiles and CLI parity help");
    StreamResult stream;
    stream.data = std::string("ok\0", 3) + static_cast<char>(0xff);
    auto display = stream_display(stream);
    require(display.find("\\x00") != std::string::npos && display.find("\\xFF") != std::string::npos,
            "GUI safely displays binary output");
    stream.data = "Привет\nмир";
    require(stream_display(stream) == stream.data, "GUI preserves UTF-8 output");
    stream.data = std::string(300, 'x');
    require(stream_display(stream, 100).find("показаны первые") != std::string::npos, "GUI output preview limit");
    require(format_bytes(1024) == "1.0 KiB" && format_duration(1500) == "1.5 s", "GUI metric formatting");
    require(!profile_hint("strict").empty() && reason_label(Reason::Cancelled).find("Отменено") != std::string::npos,
            "GUI localized labels");
    RunResult result;
    result.reason = Reason::Exit;
    result.run_id = "12345678-1234-1234-1234-123456789abc";
    result.profile = "strict";
    result.stdout_stream.data = "not in history JSON";
    auto history = history_json({result});
    require(history.find("not in history JSON") == std::string::npos && history.find(result.run_id) != std::string::npos,
            "GUI history JSON matches CLI summary without stream data");
    result.stdout_stream.data.clear();
    require(security_text(result).find("не зафиксировано") != std::string::npos && security_summary(result) == "—",
            "GUI empty security state");
    result.error = "executable does not exist or is outside allowed roots";
    require(warnings_text(result).find("payloads") != std::string::npos &&
                warnings_text(result).find("администратор") != std::string::npos,
            "GUI explains whitelist errors without changing the service policy");
    result.error = "open SandboxRunner pipe: 5; access requires SYSTEM, Administrators, or membership in the local SandboxRunnerClients group";
    require(warnings_text(result).find("заново войдите") != std::string::npos,
            "GUI explains group access errors");
    result.error.clear();
    SecurityEvent event;
    event.type = SecurityEventType::SpawnAttempt;
    event.action = "active_process_limit";
    event.outcome = SecurityOutcome::Blocked;
    event.source = "job_object";
    event.pid = 42;
    event.target_pid = 43;
    event.count = 2;
    event.target = "C:\\Windows\\System32\\cmd.exe";
    event.detail = "test\nforged";
    result.security_events.push_back(event);
    result.security_events_dropped = 3;
    auto security = security_text(result);
    require(security.find("Попытка запуска процесса") != std::string::npos &&
                security.find("заблокировано") != std::string::npos && security.find("Job Object") != std::string::npos &&
                security.find("PID 42") != std::string::npos && security.find("целевой PID 43") != std::string::npos &&
                security.find("×2") != std::string::npos && security.find("Не сохранено наблюдений: 3") != std::string::npos &&
                security.find("\\x0A") != std::string::npos,
            "GUI security details and dropped count");
    require(security_summary(result) == "2+3" && result_summary(result).find("попыток: 2+3") != std::string::npos &&
                history_label(result).find("попыток: 2+3") != std::string::npos,
            "GUI security summary in result and history");
    result.security_events.clear();
    event.type = SecurityEventType::AccessDenied;
    event.action = "file_open";
    event.source = "etw_kernel_file";
    event.detail = "Windows kernel file operation returned a security denial";
    result.security_events.push_back(event);
    event.action = "registry_open_key";
    event.source = "etw_kernel_registry";
    event.detail = "Windows kernel registry operation returned a security denial";
    result.security_events.push_back(event);
    event.action = "access_check";
    event.source = "etw_kernel_general";
    event.detail = "Windows reported a failed access check; object type: File; mode: AccessCheck";
    result.security_events.push_back(event);
    security = security_text(result);
    require(security.find("открытие файла") != std::string::npos && security.find("ETW: файлы") != std::string::npos &&
                security.find("открытие ключа реестра") != std::string::npos && security.find("ETW: реестр") != std::string::npos &&
                security.find("операция Windows с файлом") != std::string::npos &&
                security.find("тип объекта: File; режим: AccessCheck") != std::string::npos,
            "GUI localizes file and registry access attempts and known details");
    return failures ? 1 : 0;
}
