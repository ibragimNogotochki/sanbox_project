#include "sandbox/sandbox.hpp"
#include "json.hpp"
#include "internal.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <limits>
#include <random>
#include <set>
#include <sstream>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace sandbox {
namespace {
using detail::Json;
using Object = std::map<std::string, Json>;

std::uint64_t field_uint(const Json &j, const std::string &key, std::uint64_t fallback = 0) {
    if (!j.has(key))
        return fallback;
    return j.at(key).as_uint();
}
std::string field_string(const Json &j, const std::string &key, const std::string &fallback = {}) {
    if (!j.has(key))
        return fallback;
    return j.at(key).as_string();
}
bool field_bool(const Json &j, const std::string &key, bool fallback = false) {
    if (!j.has(key))
        return fallback;
    return j.at(key).as_bool();
}
void whitelist(const Json &j, const std::set<std::string> &keys) {
    for (const auto &entry : j.as_object())
        if (keys.find(entry.first) == keys.end())
            throw Error("unknown field '" + entry.first + "'");
}
std::uint32_t uint32_value(std::uint64_t value, const std::string &field) {
    if (value > std::numeric_limits<std::uint32_t>::max())
        throw Error(field + " exceeds uint32 range");
    return static_cast<std::uint32_t>(value);
}
std::vector<std::string> strings(const Json &j) {
    std::vector<std::string> result;
    for (const auto &entry : j.as_array())
        result.push_back(entry.as_string());
    return result;
}
Json strings(const std::vector<std::string> &input) {
    std::vector<Json> result;
    for (const auto &entry : input)
        result.push_back(Json::string(entry));
    return Json::list(std::move(result));
}
Json security_event(const SecurityEvent &event) {
    return Json::map({{"type", Json::string(security_event_name(event.type))},
                      {"action", Json::string(event.action)},
                      {"outcome", Json::string(security_outcome_name(event.outcome))},
                      {"source", Json::string(event.source)},
                      {"timestamp_ms", Json::number(event.timestamp_ms)},
                      {"pid", Json::number(event.pid)},
                      {"target_pid", Json::number(event.target_pid)},
                      {"code", Json::number(event.code)},
                      {"code_kind", Json::string(event.code_kind)},
                      {"access_mask", Json::number(event.access_mask)},
                      {"target", Json::string(event.target)},
                      {"detail", Json::string(event.detail)},
                      {"count", Json::number(event.count)}});
}
SecurityEvent security_event(const Json &j) {
    whitelist(j, {"type", "action", "outcome", "source", "timestamp_ms", "pid", "target_pid", "code", "code_kind",
                  "access_mask", "target", "detail", "count"});
    SecurityEvent event;
    event.type = security_event_from_string(field_string(j, "type"));
    event.action = detail::security_text(field_string(j, "action"));
    event.outcome = security_outcome_from_string(field_string(j, "outcome", "observed"));
    event.source = detail::security_text(field_string(j, "source"));
    event.timestamp_ms = field_uint(j, "timestamp_ms");
    event.pid = uint32_value(field_uint(j, "pid"), "security event pid");
    event.target_pid = uint32_value(field_uint(j, "target_pid"), "security event target_pid");
    event.code = field_uint(j, "code");
    event.code_kind = detail::security_text(field_string(j, "code_kind"));
    event.access_mask = uint32_value(field_uint(j, "access_mask"), "security event access_mask");
    event.target = detail::security_text(field_string(j, "target"));
    event.detail = detail::security_text(field_string(j, "detail"));
    event.count = field_uint(j, "count", 1);
    if (!event.count)
        throw Error("security event count must be positive");
    return event;
}
Json stream(const StreamResult &value) {
    Object object{{"bytes", Json::number(value.bytes)},
                  {"truncated", Json::boolean_value(value.truncated)},
                  {"ref", Json::string(value.ref)}};
    if (detail::text_safe(value.data))
        object.emplace("data", Json::string(value.data));
    else {
        object.emplace("data", Json::string(""));
        object.emplace("data_base64", Json::string(detail::base64_encode(value.data)));
    }
    return Json::map(std::move(object));
}
StreamResult stream(const Json &j) {
    StreamResult result;
    result.bytes = field_uint(j, "bytes");
    result.truncated = field_bool(j, "truncated");
    result.ref = field_string(j, "ref");
    if (j.has("data_base64"))
        result.data = detail::base64_decode(j.at("data_base64").as_string());
    else
        result.data = field_string(j, "data");
    return result;
}
Json profile(const Profile &p) {
    return Json::map({{"dynamic_code", Json::boolean_value(p.dynamic_code)},
                      {"microsoft_only", Json::boolean_value(p.microsoft_only)},
                      {"child_policy", Json::boolean_value(p.child_policy)},
                      {"disable_win32k", Json::boolean_value(p.disable_win32k)},
                      {"cpu_rate", Json::number(p.cpu_rate)},
                      {"timeout_ms", Json::number(p.timeout_ms)},
                      {"cpu_ms", Json::number(p.cpu_ms)},
                      {"process_memory", Json::number(p.process_memory)},
                      {"job_memory", Json::number(p.job_memory)},
                      {"output_bytes", Json::number(p.output_bytes)}});
}
Profile profile(const std::string &name, const Json &j) {
    whitelist(j, {"dynamic_code", "microsoft_only", "child_policy", "disable_win32k", "cpu_rate", "timeout_ms",
                  "cpu_ms", "process_memory", "job_memory", "output_bytes"});
    Profile p;
    p.name = name;
    p.dynamic_code = field_bool(j, "dynamic_code");
    p.microsoft_only = field_bool(j, "microsoft_only", name == "strict");
    p.child_policy = field_bool(j, "child_policy", name == "strict");
    p.disable_win32k = field_bool(j, "disable_win32k");
    p.cpu_rate = uint32_value(field_uint(j, "cpu_rate", 2500), "cpu_rate");
    p.timeout_ms = field_uint(j, "timeout_ms", 30000);
    p.cpu_ms = field_uint(j, "cpu_ms", 30000);
    p.process_memory = field_uint(j, "process_memory", 512ULL * 1024 * 1024);
    p.job_memory = field_uint(j, "job_memory", 768ULL * 1024 * 1024);
    p.output_bytes = field_uint(j, "output_bytes", 1024 * 1024);
    detail::validate_profile(p);
    return p;
}
} // namespace

std::string reason_name(Reason reason) {
    switch (reason) {
    case Reason::Exit:
        return "exit";
    case Reason::Timeout:
        return "timeout";
    case Reason::CpuLimit:
        return "cpu_limit";
    case Reason::MemoryLimit:
        return "memory_limit";
    case Reason::MemoryLimitCommit:
        return "memory_limit_commit";
    case Reason::OutputLimit:
        return "output_limit";
    case Reason::SpawnAttempt:
        return "spawn_attempt";
    case Reason::Crash:
        return "crash";
    case Reason::InternalError:
        return "internal_error";
    case Reason::Cancelled:
        return "cancelled";
    }
    return "internal_error";
}
Reason reason_from_string(const std::string &name) {
    for (auto value :
         {Reason::Exit, Reason::Timeout, Reason::CpuLimit, Reason::MemoryLimit, Reason::MemoryLimitCommit,
          Reason::OutputLimit, Reason::SpawnAttempt, Reason::Crash, Reason::InternalError, Reason::Cancelled})
        if (name == reason_name(value))
            return value;
    throw Error("unknown termination reason");
}
std::string security_event_name(SecurityEventType type) {
    switch (type) {
    case SecurityEventType::SpawnAttempt:
        return "spawn_attempt";
    case SecurityEventType::DynamicCode:
        return "dynamic_code";
    case SecurityEventType::ImageLoad:
        return "image_load";
    case SecurityEventType::Win32k:
        return "win32k";
    case SecurityEventType::AccessDenied:
        return "access_denied";
    }
    return "access_denied";
}
SecurityEventType security_event_from_string(const std::string &name) {
    for (auto value : {SecurityEventType::SpawnAttempt, SecurityEventType::DynamicCode, SecurityEventType::ImageLoad,
                      SecurityEventType::Win32k, SecurityEventType::AccessDenied})
        if (name == security_event_name(value))
            return value;
    throw Error("unknown security event type");
}
std::string security_outcome_name(SecurityOutcome outcome) {
    switch (outcome) {
    case SecurityOutcome::Blocked:
        return "blocked";
    case SecurityOutcome::Observed:
        return "observed";
    case SecurityOutcome::Reported:
        return "reported";
    }
    return "observed";
}
SecurityOutcome security_outcome_from_string(const std::string &name) {
    for (auto value : {SecurityOutcome::Blocked, SecurityOutcome::Observed, SecurityOutcome::Reported})
        if (name == security_outcome_name(value))
            return value;
    throw Error("unknown security outcome");
}

std::string to_json(const RunRequest &request) {
    Object object{{"command", Json::string(request.command)},
                  {"arguments", strings(request.arguments)},
                  {"profile", Json::string(request.profile)},
                  {"timeout_ms", Json::number(request.timeout_ms)},
                  {"cpu_ms", Json::number(request.cpu_ms)},
                  {"process_memory", Json::number(request.process_memory)},
                  {"job_memory", Json::number(request.job_memory)},
                  {"cpu_rate", Json::number(request.cpu_rate)},
                  {"max_output_bytes", Json::number(request.max_output_bytes)},
                  {"run_id", Json::string(request.run_id)}};
    if (detail::text_safe(request.stdin_data))
        object.emplace("stdin", Json::string(request.stdin_data));
    else {
        object.emplace("stdin", Json::string(""));
        object.emplace("stdin_base64", Json::string(detail::base64_encode(request.stdin_data)));
    }
    return Json::map(std::move(object)).dump();
}
RunRequest request_from_json(const std::string &data) {
    auto j = detail::parse_json(data);
    whitelist(j, {"command", "arguments", "profile", "timeout_ms", "cpu_ms", "process_memory", "job_memory", "cpu_rate",
                  "max_output_bytes", "stdin", "stdin_base64", "run_id"});
    RunRequest r;
    r.command = field_string(j, "command");
    if (j.has("arguments"))
        r.arguments = strings(j.at("arguments"));
    r.profile = field_string(j, "profile", "strict");
    r.timeout_ms = field_uint(j, "timeout_ms");
    r.cpu_ms = field_uint(j, "cpu_ms");
    r.process_memory = field_uint(j, "process_memory");
    r.job_memory = field_uint(j, "job_memory");
    r.cpu_rate = uint32_value(field_uint(j, "cpu_rate"), "cpu_rate");
    r.max_output_bytes = field_uint(j, "max_output_bytes");
    r.stdin_data =
        j.has("stdin_base64") ? detail::base64_decode(j.at("stdin_base64").as_string()) : field_string(j, "stdin");
    r.run_id = field_string(j, "run_id");
    detail::validate_request(r);
    return r;
}
std::string to_json(const RunResult &result) {
    std::vector<Json> events;
    for (const auto &event : result.security_events)
        events.push_back(security_event(event));
    return Json::map({{"run_id", Json::string(result.run_id)},
                      {"exit_code", Json::number(result.exit_code)},
                      {"termination_reason", Json::string(reason_name(result.reason))},
                      {"stdout", stream(result.stdout_stream)},
                      {"stderr", stream(result.stderr_stream)},
                      {"metrics", Json::map({{"wall_ms", Json::number(result.metrics.wall_ms)},
                                             {"user_ms", Json::number(result.metrics.user_ms)},
                                             {"kernel_ms", Json::number(result.metrics.kernel_ms)},
                                             {"peak_process_bytes", Json::number(result.metrics.peak_process_bytes)},
                                             {"peak_job_bytes", Json::number(result.metrics.peak_job_bytes)},
                                             {"processes", Json::number(result.metrics.processes)}})},
                      {"profile", Json::string(result.profile)},
                      {"warnings", strings(result.warnings)},
                      {"error", Json::string(result.error)},
                      {"security_events", Json::list(std::move(events))},
                      {"security_events_dropped", Json::number(result.security_events_dropped)}})
        .dump();
}
RunResult result_from_json(const std::string &data) {
    auto j = detail::parse_json(data);
    RunResult r;
    r.run_id = field_string(j, "run_id");
    r.exit_code = field_uint(j, "exit_code");
    r.reason = reason_from_string(field_string(j, "termination_reason", "internal_error"));
    if (j.has("stdout"))
        r.stdout_stream = stream(j.at("stdout"));
    if (j.has("stderr"))
        r.stderr_stream = stream(j.at("stderr"));
    if (j.has("metrics")) {
        auto m = j.at("metrics");
        r.metrics.wall_ms = field_uint(m, "wall_ms");
        r.metrics.user_ms = field_uint(m, "user_ms");
        r.metrics.kernel_ms = field_uint(m, "kernel_ms");
        r.metrics.peak_process_bytes = field_uint(m, "peak_process_bytes");
        r.metrics.peak_job_bytes = field_uint(m, "peak_job_bytes");
        r.metrics.processes = field_uint(m, "processes");
    }
    r.profile = field_string(j, "profile");
    if (j.has("warnings"))
        r.warnings = strings(j.at("warnings"));
    r.error = field_string(j, "error");
    if (j.has("security_events")) {
        const auto &events = j.at("security_events").as_array();
        if (events.size() > max_security_events)
            throw Error("too many security events");
        for (const auto &event : events)
            r.security_events.push_back(security_event(event));
    }
    r.security_events_dropped = field_uint(j, "security_events_dropped");
    return r;
}

std::map<std::string, Profile> default_profiles() {
    Profile strict;
    strict.name = "strict";
    strict.microsoft_only = true;
    strict.child_policy = true;
    Profile jit;
    jit.name = "jit-friendly";
    jit.dynamic_code = true;
    Profile debug;
    debug.name = "debug";
    debug.dynamic_code = true;
    debug.cpu_rate = 10000;
    debug.timeout_ms = 60000;
    debug.cpu_ms = 60000;
    debug.process_memory = 1024ULL * 1024 * 1024;
    debug.job_memory = 1536ULL * 1024 * 1024;
    debug.output_bytes = 4 * 1024 * 1024;
    return {{strict.name, strict}, {jit.name, jit}, {debug.name, debug}};
}
std::map<std::string, Profile> load_profiles(const std::string &path) {
    if (path.empty())
        return default_profiles();
    auto j = detail::parse_json(detail::read_file(path));
    std::map<std::string, Profile> result;
    if (j.as_object().empty() || j.as_object().size() > 32)
        throw Error("profiles: expected 1-32 entries");
    for (const auto &entry : j.as_object()) {
        if (entry.first != "strict" && entry.first != "jit-friendly" && entry.first != "debug")
            throw Error("profiles: unknown profile '" + entry.first + "'");
        result.emplace(entry.first, profile(entry.first, entry.second));
    }
    if (!result.count("strict") || !result.count("jit-friendly") || !result.count("debug"))
        throw Error("profiles: strict, jit-friendly and debug are required");
    return result;
}
std::string profiles_json(const std::map<std::string, Profile> &profiles) {
    Object o;
    for (const auto &entry : profiles)
        o.emplace(entry.first, profile(entry.second));
    return Json::map(std::move(o)).dump(true);
}

std::vector<std::string> split_command(const std::string &line) {
    std::vector<std::string> parts;
    std::string part;
    bool in_quotes = false;
    bool active = false;
    for (std::size_t i = 0; i < line.size();) {
        char c = line[i++];
        if (c == '\0')
            throw Error("command contains NUL");
        if (c == '"') {
            if (in_quotes && i < line.size() && line[i] == '"') {
                part.push_back('"');
                ++i;
            } else
                in_quotes = !in_quotes;
            active = true;
            continue;
        }
        if (c == '\\') {
            std::size_t n = 1;
            while (i < line.size() && line[i] == '\\') {
                ++i;
                ++n;
            }
            if (i < line.size() && line[i] == '"') {
                part.append(n / 2, '\\');
                if (n % 2) {
                    part.push_back('"');
                    ++i;
                } else {
                    in_quotes = !in_quotes;
                }
                active = true;
            } else {
                part.append(n, '\\');
                active = true;
            }
            continue;
        }
        if (!in_quotes && (c == ' ' || c == '\t' || c == '\n' || c == '\r')) {
            if (active) {
                parts.push_back(part);
                part.clear();
                active = false;
            }
            continue;
        }
        part.push_back(c);
        active = true;
    }
    if (in_quotes)
        throw Error("unterminated quote in command");
    if (active)
        parts.push_back(part);
    return parts;
}
std::string quote_argument(const std::string &argument) {
    if (argument.find('\0') != std::string::npos)
        throw Error("argument contains NUL");
    if (!argument.empty() && argument.find_first_of(" \t\n\r\"") == std::string::npos)
        return argument;
    std::string out = "\"";
    std::size_t slashes = 0;
    for (char c : argument) {
        if (c == '\\') {
            ++slashes;
            continue;
        }
        if (c == '"') {
            out.append(slashes * 2 + 1, '\\');
            out.push_back('"');
        } else {
            out.append(slashes, '\\');
            out.push_back(c);
        }
        slashes = 0;
    }
    out.append(slashes * 2, '\\');
    out.push_back('"');
    return out;
}

bool is_valid_run_id(const std::string &id) {
    if (id.size() != 36)
        return false;
    for (std::size_t i = 0; i < id.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (id[i] != '-')
                return false;
        } else if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f')))
            return false;
    }
    return id[14] == '4' && (id[19] == '8' || id[19] == '9' || id[19] == 'a' || id[19] == 'b');
}
std::string sanitize_run_id(const std::string &id) {
    if (!is_valid_run_id(id))
        throw Error("invalid run id");
    return id;
}
std::string new_run_id() {
    std::random_device random;
    std::array<unsigned char, 16> bytes{};
    // Use the entire OS random word. The old per-nibble calls invoked Windows rand_s 31 times per UUID.
    for (std::size_t i = 0; i < bytes.size();) {
        auto value = random();
        for (std::size_t j = 0; j < sizeof(value) && i < bytes.size(); ++j, value >>= 8)
            bytes[i++] = static_cast<unsigned char>(value & 0xffU);
    }
    bytes[6] = static_cast<unsigned char>((bytes[6] & 0x0fU) | 0x40U);
    bytes[8] = static_cast<unsigned char>((bytes[8] & 0x3fU) | 0x80U);
    static const char hex[] = "0123456789abcdef";
    std::string id;
    id.reserve(36);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            id.push_back('-');
        id.push_back(hex[bytes[i] >> 4]);
        id.push_back(hex[bytes[i] & 0x0fU]);
    }
    return id;
}
std::string default_pipe_name() {
    return "\\\\.\\pipe\\SandboxRunner";
}
bool is_windows() {
#ifdef _WIN32
    return true;
#else
    return false;
#endif
}
bool native_isolation() {
    return is_windows();
}
RunnerConfig default_config() {
    RunnerConfig c;
#ifdef _WIN32
    c.runs_root = "C:\\ProgramData\\Sandbox\\runs";
    c.allowed_roots = {"C:\\ProgramData\\Sandbox\\payloads", "C:\\Windows\\System32"};
    c.profiles_file = "C:\\ProgramData\\Sandbox\\profiles.json";
    c.log_file = "C:\\ProgramData\\Sandbox\\sandbox.log";
#else
    const char *tmp = std::getenv("TMPDIR");
    c.runs_root = (std::filesystem::path(tmp ? tmp : "/tmp") / "sandbox-runner-dev" / "runs").string();
    c.allowed_roots = {"/bin", "/usr/bin", "/usr/local/bin", std::filesystem::current_path().string()};
    c.require_identity = false;
    c.allow_system_token = false;
#endif
    return c;
}

namespace detail {
void validate_profile(const Profile &p) {
    if (p.name != "strict" && p.name != "jit-friendly" && p.name != "debug")
        throw Error("invalid profile name");
    if (p.cpu_rate == 0 || p.cpu_rate > 10000)
        throw Error("cpu_rate must be 1..10000");
    if (p.timeout_ms == 0 || p.timeout_ms > max_timeout_ms)
        throw Error("timeout_ms must be 1..300000");
    if (p.cpu_ms == 0 || p.cpu_ms > max_timeout_ms)
        throw Error("cpu_ms must be 1..300000");
    if (p.process_memory < 1024 * 1024 || p.process_memory > 4ULL * 1024 * 1024 * 1024)
        throw Error("process_memory must be 1 MiB..4 GiB");
    if (p.job_memory < p.process_memory || p.job_memory > 4ULL * 1024 * 1024 * 1024)
        throw Error("job_memory must be >= process_memory and <= 4 GiB");
    if (p.output_bytes == 0 || p.output_bytes > max_output_bytes)
        throw Error("output_bytes must be 1..4194304");
    if (p.name == "strict" && p.dynamic_code)
        throw Error("strict profile cannot allow dynamic code");
    if (p.name == "strict" && !p.child_policy)
        throw Error("strict profile requires child policy");
    // microsoft_only defaults to true; an administrator may explicitly disable it in a lab config to test custom
    // binaries with dynamic-code protection.
}
void validate_config(const RunnerConfig &c) {
    if (is_windows() && (!c.require_identity || c.allow_system_token))
        throw Error("Windows isolation requires require_identity=true and allow_system_token=false");
    if (c.max_parallel == 0 || c.max_parallel > 32)
        throw Error("max_parallel must be 1..32");
    if (c.max_history == 0 || c.max_history > 1000)
        throw Error("max_history must be 1..1000");
    if (c.runs_root.empty() || c.runs_root.size() > 240 || c.runs_root.find('\0') != std::string::npos)
        throw Error("invalid runs_root");
    if (c.allowed_roots.empty() || c.allowed_roots.size() > 32)
        throw Error("allowed_roots must contain 1..32 entries");
    for (const auto &root : c.allowed_roots)
        if (root.empty() || root.size() > 240 || root.find('\0') != std::string::npos)
            throw Error("invalid allowed root");
    if (c.identity.empty() || c.identity.size() > 20)
        throw Error("invalid identity name");
    for (char ch : c.identity)
        if (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '_')
            throw Error("invalid identity name");
}
void validate_request(const RunRequest &r) {
    if (r.command.empty() || r.command.size() > 32767 || r.command.find('\0') != std::string::npos)
        throw Error("command must be 1..32767 bytes and contain no NUL");
    if (r.arguments.size() > 128)
        throw Error("too many arguments (maximum 128)");
    std::size_t total = r.command.size();
    for (const auto &arg : r.arguments) {
        if (arg.size() > 8192 || arg.find('\0') != std::string::npos)
            throw Error("invalid argument (max 8192 bytes, no NUL)");
        total += arg.size() + 3;
    }
    if (total > 32767)
        throw Error("command line exceeds 32767 bytes");
    if (r.profile != "strict" && r.profile != "jit-friendly" && r.profile != "debug")
        throw Error("unknown profile");
    if (r.timeout_ms > max_timeout_ms || r.cpu_ms > max_timeout_ms)
        throw Error("timeout/cpu limit exceeds 300000 ms");
    if (r.cpu_rate > 10000)
        throw Error("cpu_rate must be 1..10000");
    if (r.process_memory > 4ULL * 1024 * 1024 * 1024 || r.job_memory > 4ULL * 1024 * 1024 * 1024)
        throw Error("memory limit exceeds 4 GiB");
    if (r.max_output_bytes > max_output_bytes)
        throw Error("output limit exceeds 4 MiB");
    if (r.stdin_data.size() > 1024 * 1024)
        throw Error("stdin exceeds 1 MiB");
    if (!r.run_id.empty())
        sanitize_run_id(r.run_id);
}
Profile resolve_profile(const RunRequest &r, const std::map<std::string, Profile> &profiles) {
    validate_request(r);
    auto it = profiles.find(r.profile);
    if (it == profiles.end())
        throw Error("profile not configured: " + r.profile);
    Profile p = it->second;
    auto lower = [](std::uint64_t requested, std::uint64_t default_value, const std::string &field) {
        if (!requested)
            return default_value;
        if (requested > default_value)
            throw Error(field + " cannot exceed the profile limit");
        return requested;
    };
    p.timeout_ms = lower(r.timeout_ms, p.timeout_ms, "timeout_ms");
    p.cpu_ms = lower(r.cpu_ms, p.cpu_ms, "cpu_ms");
    p.process_memory = lower(r.process_memory, p.process_memory, "process_memory");
    p.job_memory = lower(r.job_memory, p.job_memory, "job_memory");
    p.cpu_rate = static_cast<std::uint32_t>(lower(r.cpu_rate, p.cpu_rate, "cpu_rate"));
    p.output_bytes = lower(r.max_output_bytes, p.output_bytes, "max_output_bytes");
    validate_profile(p);
    return p;
}
RunnerConfig config_from_json(const std::string &data) {
    auto j = parse_json(data);
    whitelist(j, {"runs_root", "allowed_roots", "identity", "profiles_file", "log_file", "require_identity",
                  "allow_system_token", "max_parallel", "max_history"});
    RunnerConfig c = default_config();
    c.runs_root = field_string(j, "runs_root", c.runs_root);
    if (j.has("allowed_roots"))
        c.allowed_roots = strings(j.at("allowed_roots"));
    c.identity = field_string(j, "identity", c.identity);
    c.profiles_file = field_string(j, "profiles_file", c.profiles_file);
    c.log_file = field_string(j, "log_file", c.log_file);
    c.require_identity = field_bool(j, "require_identity", c.require_identity);
    c.allow_system_token = field_bool(j, "allow_system_token", c.allow_system_token);
    c.max_parallel = uint32_value(field_uint(j, "max_parallel", c.max_parallel), "max_parallel");
    c.max_history = uint32_value(field_uint(j, "max_history", c.max_history), "max_history");
    validate_config(c);
    return c;
}
std::string config_to_json(const RunnerConfig &c) {
    return Json::map({{"runs_root", Json::string(c.runs_root)},
                      {"allowed_roots", strings(c.allowed_roots)},
                      {"identity", Json::string(c.identity)},
                      {"profiles_file", Json::string(c.profiles_file)},
                      {"log_file", Json::string(c.log_file)},
                      {"require_identity", Json::boolean_value(c.require_identity)},
                      {"allow_system_token", Json::boolean_value(c.allow_system_token)},
                      {"max_parallel", Json::number(c.max_parallel)},
                      {"max_history", Json::number(c.max_history)}})
        .dump(true);
}
std::string read_file(const std::string &path, std::size_t max) {
    std::ifstream in(path_from_utf8(path), std::ios::binary);
    if (!in)
        throw Error("cannot read file: " + path);
    std::string data;
    char buffer[8192];
    while (in) {
        in.read(buffer, sizeof buffer);
        auto n = in.gcount();
        if (data.size() + static_cast<std::size_t>(n) > max)
            throw Error("file too large: " + path);
        data.append(buffer, static_cast<std::size_t>(n));
    }
    if (in.bad())
        throw Error("failed reading file: " + path);
    return data;
}
void write_file(const std::string &path, const std::string &content) {
    std::ofstream out(path_from_utf8(path), std::ios::binary | std::ios::trunc);
    if (!out)
        throw Error("cannot write file: " + path);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!out)
        throw Error("failed writing file: " + path);
}
std::string path_string(const std::filesystem::path &path) {
    auto value = path.u8string();
    return std::string(value.begin(), value.end());
}
std::filesystem::path path_from_utf8(const std::string &path) {
#ifdef _WIN32
    return std::filesystem::path(wide_from_utf8(path));
#else
    return std::filesystem::path(path);
#endif
}
std::string service_data_root() {
    return is_windows() ? "C:\\ProgramData\\Sandbox" : "/tmp/sandbox-runner-dev";
}
std::string default_config_path() {
    return (std::filesystem::path(service_data_root()) / "config.json").string();
}
std::string timestamp() {
    auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    char buffer[32];
    std::strftime(buffer, sizeof buffer, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buffer;
}
std::string failure(const std::string &message) {
    return "[sandbox] " + message;
}
std::string utf8_from_wide(const std::wstring &text) {
#ifdef _WIN32
    if (text.empty())
        return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (!n)
        throw Error("UTF-8 conversion failed");
    std::string result(static_cast<std::size_t>(n), '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), n, nullptr,
                             nullptr))
        throw Error("UTF-8 conversion failed");
    return result;
#else
    return std::string(text.begin(), text.end());
#endif
}
std::wstring wide_from_utf8(const std::string &text) {
#ifdef _WIN32
    if (text.empty())
        return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (!n)
        throw Error("invalid UTF-8");
    std::wstring result(static_cast<std::size_t>(n), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(),
                             n))
        throw Error("invalid UTF-8");
    return result;
#else
    return std::wstring(text.begin(), text.end());
#endif
}
} // namespace detail
} // namespace sandbox
