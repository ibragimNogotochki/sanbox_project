#pragma once

#include "sandbox/sandbox.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace sandbox::gui {

struct Form {
    std::string executable = "cmd.exe";
    std::string arguments = "/c echo \"Hello from SandboxRunner\"";
    std::string profile = "strict";
    std::string timeout_ms;
    std::string cpu_ms;
    std::string process_memory_mb;
    std::string job_memory_mb;
    std::string cpu_percent;
    std::string output_kib;
    std::string stdin_data;
};

struct FormResult {
    bool ok = false;
    std::string error;
    RunRequest request;
};

FormResult build_request(const Form &form);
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
