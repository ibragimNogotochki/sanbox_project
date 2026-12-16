#pragma once
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace sandbox::detail {
class Handle {
  public:
    explicit Handle(HANDLE h = nullptr) : h_(h) {}
    ~Handle() {
        reset();
    }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    Handle(Handle &&other) noexcept : h_(other.release()) {}
    Handle &operator=(Handle &&other) noexcept {
        if (this != &other)
            reset(other.release());
        return *this;
    }
    HANDLE get() const {
        return h_;
    }
    HANDLE *address() {
        return &h_;
    }
    HANDLE release() {
        HANDLE h = h_;
        h_ = nullptr;
        return h;
    }
    void reset(HANDLE h = nullptr) {
        if (h_ && h_ != INVALID_HANDLE_VALUE)
            CloseHandle(h_);
        h_ = h;
    }

  private:
    HANDLE h_;
};
class LocalMemory {
  public:
    explicit LocalMemory(void *p = nullptr) : p_(p) {}
    ~LocalMemory() {
        reset();
    }
    LocalMemory(const LocalMemory &) = delete;
    LocalMemory &operator=(const LocalMemory &) = delete;
    void reset(void *p = nullptr) {
        if (p_)
            LocalFree(p_);
        p_ = p;
    }
    void *get() const {
        return p_;
    }

  private:
    void *p_;
};
class SecureString {
  public:
    std::wstring value;
    SecureString() = default;
    SecureString(const SecureString &) = delete;
    SecureString &operator=(const SecureString &) = delete;
    SecureString(SecureString &&other) noexcept : value(std::move(other.value)) {}
    SecureString &operator=(SecureString &&other) noexcept {
        if (this != &other) {
            if (!value.empty())
                SecureZeroMemory(value.data(), value.size() * sizeof(wchar_t));
            value = std::move(other.value);
        }
        return *this;
    }
    ~SecureString() {
        if (!value.empty())
            SecureZeroMemory(value.data(), value.size() * sizeof(wchar_t));
    }
};
void win_check(bool value, const std::string &operation);
void enable_privilege(const wchar_t *name);
std::string sid_string(PSID sid);
std::vector<unsigned char> sid_bytes(const std::string &sid);
std::string account_sid(const std::string &name);
std::string client_group_sid();
std::string execution_group_sid(const std::string &identity);
void secure_named_object(const std::wstring &path, const std::wstring &sddl, bool file = false);
std::wstring security_descriptor(const std::string &sid, bool pipe, bool directory, bool traverse_only = false,
                                  const std::string &package = "");
std::wstring security_descriptor_admin();
void grant_run_traversal(const std::filesystem::path &path, const std::string &identity);
std::wstring identity_local_appdata(HANDLE logon);
std::wstring environment_block(const LaunchContext &context, const std::string &identity,
                               const std::wstring &launch_local_appdata = {});
std::wstring windows_command_line(const std::string &executable, const std::vector<std::string> &args);
std::string copy_payload(const std::string &executable, const std::filesystem::path &work, const std::string &sid,
                          const std::string &package = "", const std::string &group = "");
Handle identity_logon(const std::string &name, std::uint64_t memory_sequence = 0);
Handle restricted_token(const RunnerConfig &config, HANDLE logon);
bool is_system();
void verify_low_integrity(HANDLE token);
std::string run_package_sid(const std::string &run_id);
void verify_appcontainer(HANDLE token, const std::string &package);
class RunState {
  public:
    RunState(const RunnerConfig &config, const std::string &run_id, RunResult &result, std::uint64_t memory_sequence = 0);
    ~RunState();
    RunState(const RunState &) = delete;
    RunState &operator=(const RunState &) = delete;
    HANDLE logon() const;
    const std::string &package_sid() const;
    PSID package() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    RunResult &result_;
};
class NetworkPolicy {
  public:
    NetworkPolicy(const std::string &run_id, const std::string &package, RunResult &result,
                  std::uint64_t memory_sequence = 0);
    ~NetworkPolicy();
    NetworkPolicy(const NetworkPolicy &) = delete;
    NetworkPolicy &operator=(const NetworkPolicy &) = delete;
    unsigned short sublayer_weight() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    RunResult &result_;
};
class SecurityTraceSubscription {
  public:
    SecurityTraceSubscription(DWORD pid, const Profile &profile, bool win32k, RunResult &result,
                              std::uint64_t memory_sequence = 0);
    ~SecurityTraceSubscription();
    SecurityTraceSubscription(const SecurityTraceSubscription &) = delete;
    SecurityTraceSubscription &operator=(const SecurityTraceSubscription &) = delete;
    void track(DWORD pid);

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
void shutdown_security_trace();

enum class MemoryCounter { Mitigation, MitigationTdh, Registry, RegistryTdh, FileStart, FileEnd, FileTdh, General, GeneralTdh, Event, Count };
void memory_counter(MemoryCounter counter);
void memory_trace_state(std::uint32_t state);
void memory_trace_flush(std::uint32_t code);
void memory_trace_buffers(std::uint64_t count);
} // namespace sandbox::detail
#endif
