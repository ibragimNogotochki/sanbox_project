#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#if defined(_WIN32) && defined(SANDBOX_BUILDING_DLL)
#define SANDBOX_API __declspec(dllexport)
#elif defined(_WIN32) && defined(SANDBOX_SHARED)
#define SANDBOX_API __declspec(dllimport)
#else
#define SANDBOX_API
#endif

namespace sandbox {

constexpr std::uint32_t protocol_version = 1;
constexpr std::uint32_t max_frame_bytes = 16U * 1024U * 1024U;
constexpr std::uint64_t max_output_bytes = 4U * 1024U * 1024U;
constexpr std::uint64_t max_timeout_ms = 300000;
constexpr std::size_t max_security_events = 64;

#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4275)
#endif
struct SANDBOX_API Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

struct Profile {
    std::string name;
    bool dynamic_code = false;
    bool microsoft_only = false;
    bool child_policy = false;
    bool disable_win32k = false;
    std::uint32_t cpu_rate = 2500;
    std::uint64_t timeout_ms = 30000;
    std::uint64_t cpu_ms = 30000;
    std::uint64_t process_memory = 512ULL * 1024 * 1024;
    std::uint64_t job_memory = 768ULL * 1024 * 1024;
    std::uint64_t output_bytes = 1024 * 1024;
};

struct RunRequest {
    std::string command;
    std::vector<std::string> arguments;
    std::string profile = "strict";
    std::uint64_t timeout_ms = 0;
    std::uint64_t cpu_ms = 0;
    std::uint64_t process_memory = 0;
    std::uint64_t job_memory = 0;
    std::uint32_t cpu_rate = 0;
    std::uint64_t max_output_bytes = 0;
    std::string stdin_data;
    std::string run_id; // Optional for the client; the service assigns/validates it.
};

struct StreamResult {
    std::uint64_t bytes = 0;
    bool truncated = false;
    std::string ref;
    std::string data;
};

struct Metrics {
    std::uint64_t wall_ms = 0;
    std::uint64_t user_ms = 0;
    std::uint64_t kernel_ms = 0;
    std::uint64_t peak_process_bytes = 0;
    std::uint64_t peak_job_bytes = 0;
    std::uint64_t processes = 0;
};

enum class Reason {
    Exit,
    Timeout,
    CpuLimit,
    MemoryLimit,
    MemoryLimitCommit,
    OutputLimit,
    SpawnAttempt,
    Crash,
    InternalError,
    Cancelled
};

enum class SecurityEventType { SpawnAttempt, DynamicCode, ImageLoad, Win32k, AccessDenied };
enum class SecurityOutcome { Blocked, Observed, Reported };

struct SecurityEvent {
    SecurityEventType type = SecurityEventType::SpawnAttempt;
    std::string action;
    SecurityOutcome outcome = SecurityOutcome::Observed;
    std::string source;
    std::uint64_t timestamp_ms = 0; // Unix time in milliseconds (UTC).
    std::uint32_t pid = 0;          // Payload process that performed/attempted the action, when known.
    std::uint32_t target_pid = 0;   // Child/target process, when known.
    std::uint64_t code = 0;         // Native code, when available; zero means not supplied.
    std::string code_kind;          // "win32" or "ntstatus", when code is supplied.
    std::uint32_t access_mask = 0;  // Windows object access mask, when supplied by audit.
    std::string target;             // Object/image path, when available (not command-line arguments).
    std::string detail;             // Bounded, single-line explanation.
    std::uint64_t count = 1;        // Identical observations are coalesced.
};

struct RunResult {
    std::string run_id;
    std::uint64_t exit_code = 0;
    Reason reason = Reason::InternalError;
    StreamResult stdout_stream;
    StreamResult stderr_stream;
    Metrics metrics;
    std::string profile;
    std::vector<std::string> warnings;
    std::string error;
    std::vector<SecurityEvent> security_events;
    std::uint64_t security_events_dropped = 0; // Observations not retained after max_security_events (including repeats).
};

struct RunnerConfig {
    std::string runs_root;
    std::vector<std::string> allowed_roots;
    std::string identity = "sbx_user";
    std::string profiles_file;
    std::string log_file;
    bool require_identity = true;
    bool allow_system_token = false; // Legacy field; Windows isolation rejects true (no SYSTEM-token fallback).
    std::uint32_t max_parallel = 4;
    std::uint32_t max_history = 100;
};

class SANDBOX_API ISandboxRunner {
  public:
    virtual ~ISandboxRunner() = default;
    virtual RunResult run(const RunRequest &request) = 0;
    virtual bool cancel(const std::string &run_id) = 0;
    virtual std::vector<std::string> profiles() const = 0;
    virtual std::vector<RunResult> history() const = 0;
    virtual RunResult inspect(const std::string &run_id) const;
    virtual bool clean(const std::string &run_id) = 0;
    virtual void shutdown() {}
};

SANDBOX_API std::unique_ptr<ISandboxRunner> create_runner(const RunnerConfig &config = {});
SANDBOX_API std::unique_ptr<ISandboxRunner> create_pipe_runner(const std::string &pipe_name = "");
SANDBOX_API std::string reason_name(Reason reason);
SANDBOX_API Reason reason_from_string(const std::string &name);
SANDBOX_API std::string security_event_name(SecurityEventType type);
SANDBOX_API SecurityEventType security_event_from_string(const std::string &name);
SANDBOX_API std::string security_outcome_name(SecurityOutcome outcome);
SANDBOX_API SecurityOutcome security_outcome_from_string(const std::string &name);
SANDBOX_API std::string to_json(const RunResult &result);
SANDBOX_API std::string to_json(const RunRequest &request);
SANDBOX_API RunRequest request_from_json(const std::string &data);
SANDBOX_API RunResult result_from_json(const std::string &data);
SANDBOX_API std::map<std::string, Profile> default_profiles();
SANDBOX_API std::map<std::string, Profile> load_profiles(const std::string &path);
SANDBOX_API std::string profiles_json(const std::map<std::string, Profile> &profiles);
SANDBOX_API std::vector<std::string> split_command(const std::string &line);
SANDBOX_API std::string quote_argument(const std::string &argument);
SANDBOX_API std::string new_run_id();
SANDBOX_API std::string sanitize_run_id(const std::string &id);
SANDBOX_API bool is_valid_run_id(const std::string &id);
SANDBOX_API std::string default_pipe_name();
SANDBOX_API RunnerConfig default_config();
SANDBOX_API bool is_windows();
SANDBOX_API bool native_isolation();
SANDBOX_API int service_main(int argc, char **argv);
SANDBOX_API bool ping_service(const std::string &pipe_name = "");

} // namespace sandbox
