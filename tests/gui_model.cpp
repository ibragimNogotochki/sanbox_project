#include "sandbox/sandbox.hpp"
#include "../src/gui/model.hpp"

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
    form.cpu_percent = "101";
    require(!build_request(form).ok, "GUI rejects CPU percent above 100");
    form.cpu_percent.clear();
    form.process_memory_mb = "256";
    form.job_memory_mb = "128";
    require(!build_request(form).ok, "GUI rejects job memory below process memory");
    form.process_memory_mb.clear();
    form.job_memory_mb.clear();
    form.stdin_data = std::string(1024U * 1024U + 1, 'x');
    require(!build_request(form).ok, "GUI rejects oversized stdin");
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
