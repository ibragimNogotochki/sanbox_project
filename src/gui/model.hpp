#pragma once

#include "sandbox/sandbox.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace sandbox::gui {

struct Form {
    std::string executable = "cmd.exe";
    std::string arguments = "/c echo \"Hello from SandboxRunner\"";
    bool literal_arguments = false;
    std::string profile = "strict";
    std::string timeout_ms;
    std::string cpu_ms;
    std::string process_memory_mb;
    std::string job_memory_mb;
    std::string cpu_percent;
    std::string output_kib;
    std::string stdin_data;
    std::string stdin_file;
    std::string run_id;
    std::string cpu_rate;
    std::string process_memory_bytes;
    std::string job_memory_bytes;
    std::string output_bytes;
};

struct FormResult {
    bool ok = false;
    std::string error;
    RunRequest request;
};

enum class ServiceAction { Setup, Install, Start, Stop, Uninstall, Console };

FormResult build_request(const Form &form);
std::vector<std::string> parse_arguments(const std::string &text, bool literal);
std::string format_arguments(const std::vector<std::string> &arguments, bool literal);
std::string validate_advanced_limits(const std::string &rate, const std::string &process, const std::string &job,
                                     const std::string &output);
std::string validate_run_id(const std::string &value);
std::string normalize_pipe(const std::string &value);
std::string validate_identity(const std::string &value);
std::string service_action_name(ServiceAction action);
std::vector<std::string> service_arguments(ServiceAction action, const std::string &identity = {},
                                           const std::string &config = {});
std::string config_summary(const std::string &path);
std::string operation_json(const std::string &operation, bool ok, const std::string &error = {});
std::string profiles_json_response(const std::vector<std::string> &profiles);
std::string history_json(const std::vector<RunResult> &history);
std::string help_text();
std::string profile_hint(const std::string &profile);
std::string reason_label(Reason reason);
std::string format_bytes(std::uint64_t bytes);
std::string format_duration(std::uint64_t milliseconds);
std::string stream_display(const StreamResult &stream, std::size_t limit = 256U * 1024U);
std::string warnings_text(const RunResult &result);
std::string security_text(const RunResult &result);
std::string security_summary(const RunResult &result);
std::string metrics_text(const RunResult &result);
std::string result_summary(const RunResult &result);
std::string history_label(const RunResult &result);

} // namespace sandbox::gui
