#pragma once

#include "sandbox/sandbox.hpp"
#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <mutex>
#include <set>

namespace sandbox::detail {

using Clock = std::chrono::steady_clock;

struct LaunchContext {
    std::string command;
    std::vector<std::string> arguments;
    std::string stdin_data;
    std::string run_id;
    std::filesystem::path run_root;
    Profile profile;
    RunnerConfig config;
    std::atomic<bool> *cancelled = nullptr;
    std::function<void(const std::string &)> log;
    std::uint64_t memory_sequence = 0;
};

SANDBOX_API std::string read_file(const std::string &path, std::size_t max = 1024 * 1024);
SANDBOX_API void write_file(const std::string &path, const std::string &content);
SANDBOX_API void validate_profile(const Profile &profile);
SANDBOX_API void validate_config(const RunnerConfig &config);
SANDBOX_API void validate_request(const RunRequest &request);
SANDBOX_API Profile resolve_profile(const RunRequest &request, const std::map<std::string, Profile> &profiles);
SANDBOX_API RunnerConfig config_from_json(const std::string &data);
SANDBOX_API std::string config_to_json(const RunnerConfig &config);
SANDBOX_API std::string validate_command_path(const std::string &command, const std::vector<std::string> &roots,
                                              bool linux_development);
SANDBOX_API void prepare_run_directory(const std::filesystem::path &root, const std::string &identity,
                                       bool separate_identity);
SANDBOX_API void cleanup_run_directory(const std::filesystem::path &root);
SANDBOX_API void cleanup_old_runs(const std::filesystem::path &root, const std::set<std::string> &excluded = {});
SANDBOX_API std::string path_string(const std::filesystem::path &path);
SANDBOX_API std::filesystem::path path_from_utf8(const std::string &path);
SANDBOX_API std::string service_data_root();
SANDBOX_API std::string default_config_path();
void launch_native(const LaunchContext &context, RunResult &result);
void launch_posix(const LaunchContext &context, RunResult &result);
SANDBOX_API void emit_log(const std::string &path, const std::string &message);
SANDBOX_API std::string timestamp();
SANDBOX_API std::string failure(const std::string &message);
SANDBOX_API std::string security_text(const std::string &value);
SANDBOX_API std::string security_line(const SecurityEvent &event);
SANDBOX_API void record_security_event(RunResult &result, SecurityEvent event);
SANDBOX_API std::string utf8_from_wide(const std::wstring &text);
SANDBOX_API std::wstring wide_from_utf8(const std::string &text);

#ifdef _WIN32
struct WindowsIdentity {
    std::string name;
    std::string sid;
};
WindowsIdentity ensure_identity(const std::string &name, bool create);
void provision_identity(const std::string &name);
void cleanup_stale_run_state(const RunnerConfig &config);
bool cleanup_run_state(const RunnerConfig &config, const std::string &run_id);
void install_service(const std::string &executable);
void uninstall_service();
void start_service();
void stop_service();
int run_service(const std::string &config_path, bool console);
void serve_pipe(const RunnerConfig &config, std::atomic<bool> &stopping);
std::string pipe_exchange(const std::string &pipe_name, const std::string &request, std::uint32_t timeout_ms);
std::string process_error(const std::string &operation, unsigned long code);
std::uint64_t memory_run();
void memory_snapshot(std::uint64_t run, const char *phase);
#else
inline bool native_available() {
    return false;
}
#endif

} // namespace sandbox::detail
