#ifdef _WIN32
#include "sandbox/sandbox.hpp"
#include "../internal.hpp"
#include "windows_internal.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <sstream>
#include <thread>
#include <vector>

#include <userenv.h>

namespace sandbox::detail {
namespace {
std::wstring package_name(const std::string &run_id) {
    sanitize_run_id(run_id);
    return L"SandboxRunner-" + wide_from_utf8(run_id);
}
std::string normalized_identity(const std::string &identity) {
    std::string value = identity;
    for (auto &ch : value)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return value;
}
std::filesystem::path state_directory(const std::string &identity) {
    return path_from_utf8(service_data_root()) / L"state" / normalized_identity(identity);
}
std::filesystem::path state_marker(const std::string &identity, const std::string &run_id) {
    sanitize_run_id(run_id);
    return state_directory(identity) / run_id;
}
void secure_state_directory(const std::string &identity) {
    auto root = path_from_utf8(service_data_root()) / L"state";
    auto directory = state_directory(identity);
    std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    if (ec)
        throw Error("cannot create run state directory: " + ec.message());
    secure_named_object(root.wstring(), security_descriptor_admin(), false);
    secure_named_object(directory.wstring(), security_descriptor_admin(), false);
}
std::string hresult_error(const std::string &operation, HRESULT hr) {
    auto value = static_cast<DWORD>(hr);
    if ((value >> 16 & 0x1fff) == FACILITY_WIN32)
        return process_error(operation, value & 0xffff);
    std::ostringstream out;
    out << operation << ": HRESULT 0x" << std::hex << value;
    return out.str();
}
bool missing_profile(HRESULT hr) {
    return hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) ||
           hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND) || hr == HRESULT_FROM_WIN32(ERROR_NO_SUCH_PACKAGE);
}
void delete_profile(const std::wstring &name);
void create_profile(const std::wstring &name, const std::string &expected) {
    PSID created = nullptr;
    auto hr = CreateAppContainerProfile(name.c_str(), L"SandboxRunner per-run state", L"Disposable SandboxRunner run",
                                        nullptr, 0, &created);
    if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) {
        // Never reuse a profile, including when a caller explicitly reuses a UUID after a crash.
        if (created) {
            FreeSid(created);
            created = nullptr;
        }
        delete_profile(name);
        hr = CreateAppContainerProfile(name.c_str(), L"SandboxRunner per-run state", L"Disposable SandboxRunner run",
                                       nullptr, 0, &created);
    }
    struct SidGuard {
        PSID sid;
        ~SidGuard() { if (sid) FreeSid(sid); }
    } guard{created};
    if (FAILED(hr))
        throw Error(hresult_error("CreateAppContainerProfile", hr));
    if (!created || sid_string(created) != expected)
        throw Error("AppContainer SID does not match the run ID");
}
void delete_profile(const std::wstring &name) {
    HRESULT hr = E_FAIL;
    for (int attempt = 0; attempt < 8; ++attempt) {
        hr = DeleteAppContainerProfile(name.c_str());
        if (SUCCEEDED(hr) || missing_profile(hr))
            return;
        if (hr != HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION) && hr != HRESULT_FROM_WIN32(ERROR_BUSY) &&
            hr != HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) && hr != E_FAIL)
            break;
        if (attempt < 7)
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    throw Error(hresult_error("DeleteAppContainerProfile", hr));
}
std::string process_user_sid() {
    Handle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token.address()))
        win_check(false, "OpenProcessToken AppContainer caller");
    DWORD size = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    if (!size)
        win_check(false, "GetTokenInformation AppContainer caller size");
    std::vector<unsigned char> data(size);
    if (!GetTokenInformation(token.get(), TokenUser, data.data(), size, &size))
        win_check(false, "GetTokenInformation AppContainer caller");
    return sid_string(reinterpret_cast<TOKEN_USER *>(data.data())->User.Sid);
}
bool caller_distinct(const std::string &identity) {
    return process_user_sid() != account_sid(identity);
}
class Impersonation {
  public:
    explicit Impersonation(HANDLE token) {
        if (!ImpersonateLoggedOnUser(token))
            win_check(false, "ImpersonateLoggedOnUser run state");
    }
    ~Impersonation() {
        if (active_)
            RevertToSelf();
    }
    void restore() {
        if (active_) {
            if (!RevertToSelf())
                win_check(false, "RevertToSelf run state");
            active_ = false;
        }
    }

  private:
    bool active_ = true;
};
class IdentitySession {
  public:
    explicit IdentitySession(const std::string &identity, std::uint64_t memory_sequence = 0) : user_(wide_from_utf8(identity)) {
        token_ = identity_logon(identity, memory_sequence);
        memory_snapshot(memory_sequence, "state-logon");
        enable_privilege(SE_BACKUP_NAME);
        enable_privilege(SE_RESTORE_NAME);
        enable_privilege(SE_IMPERSONATE_NAME);
        profile_.dwSize = sizeof(profile_);
        profile_.dwFlags = PI_NOUI;
        profile_.lpUserName = user_.data();
        if (!LoadUserProfileW(token_.get(), &profile_))
            win_check(false, "LoadUserProfile sandbox identity");
        loaded_ = true;
        memory_snapshot(memory_sequence, "state-profile");
    }
    ~IdentitySession() {
        if (loaded_) {
            try {
                unload();
            } catch (const std::exception &) {
                // Explicit cleanup reports failures; destructors must not terminate the service.
            }
        }
    }
    HANDLE token() const {
        return token_.get();
    }
    void remove(const std::wstring &name) {
        Impersonation impersonation(token_.get());
        delete_profile(name);
        impersonation.restore();
    }
    void create(const std::wstring &name, const std::string &expected) {
        Impersonation impersonation(token_.get());
        create_profile(name, expected);
        impersonation.restore();
    }
    void unload() {
        if (!loaded_)
            return;
        DWORD code = ERROR_SUCCESS;
        for (int attempt = 0; attempt < 8; ++attempt) {
            if (UnloadUserProfile(token_.get(), profile_.hProfile)) {
                loaded_ = false;
                return;
            }
            code = GetLastError();
            if (code != ERROR_SHARING_VIOLATION && code != ERROR_BUSY && code != ERROR_ACCESS_DENIED)
                break;
            if (attempt < 7)
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
        throw Error(process_error("UnloadUserProfile sandbox identity", code ? code : ERROR_GEN_FAILURE));
    }

  private:
    std::wstring user_;
    Handle token_;
    PROFILEINFOW profile_{};
    bool loaded_ = false;
};
void remove_profiles(IdentitySession &session, const std::wstring &name, bool caller) {
    std::string error;
    try {
        session.remove(name);
    } catch (const std::exception &e) {
        error = e.what();
    }
    if (caller) {
        try {
            delete_profile(name);
        } catch (const std::exception &e) {
            if (!error.empty())
                error += "; ";
            error += e.what();
        }
    }
    if (!error.empty())
        throw Error(error);
}
class RunMutex {
  public:
    RunMutex(const std::string &identity, const std::string &run_id) {
        auto name = L"Global\\SandboxRunner-" + wide_from_utf8(normalized_identity(identity)) + L"-" + wide_from_utf8(run_id);
        auto sddl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr))
            win_check(false, "run state mutex security descriptor");
        LocalMemory memory(descriptor);
        SECURITY_ATTRIBUTES attributes{};
        attributes.nLength = sizeof(attributes);
        attributes.lpSecurityDescriptor = descriptor;
        handle_.reset(CreateMutexW(&attributes, FALSE, name.c_str()));
        if (!handle_.get())
            win_check(false, "CreateMutex run state");
        auto wait = WaitForSingleObject(handle_.get(), 0);
        if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED)
            owned_ = true;
        else if (wait != WAIT_TIMEOUT)
            win_check(false, "WaitForSingleObject run state mutex");
    }
    ~RunMutex() {
        if (owned_)
            ReleaseMutex(handle_.get());
    }
    bool owned() const {
        return owned_;
    }

  private:
    Handle handle_;
    bool owned_ = false;
};
void remove_marker(const std::filesystem::path &path) {
    if (!DeleteFileW(path.wstring().c_str())) {
        auto code = GetLastError();
        if (code != ERROR_FILE_NOT_FOUND && code != ERROR_PATH_NOT_FOUND)
            throw Error(process_error("DeleteFile run state marker", code));
    }
}
bool marker_exists(const std::filesystem::path &path) {
    std::error_code ec;
    auto status = std::filesystem::symlink_status(path, ec);
    if (ec && ec != std::errc::no_such_file_or_directory)
        throw Error("cannot inspect run state marker: " + ec.message());
    if (std::filesystem::is_symlink(status))
        throw Error("refusing symlink run state marker");
    if (std::filesystem::exists(status) && !std::filesystem::is_regular_file(status))
        throw Error("refusing non-file run state marker");
    return std::filesystem::exists(status);
}
void create_marker(const std::filesystem::path &path) {
    if (marker_exists(path))
        return;
    Handle file(CreateFileW(path.wstring().c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
                            nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) {
        auto code = GetLastError();
        if (code != ERROR_FILE_EXISTS && code != ERROR_ALREADY_EXISTS)
            throw Error(process_error("CreateFile run state marker", code));
        if (!marker_exists(path))
            throw Error("run state marker disappeared during creation");
        return;
    }
    secure_named_object(path.wstring(), security_descriptor_admin(), true);
}
void cleanup_error(RunResult &result, const std::string &message) {
    result.reason = Reason::InternalError;
    if (result.error.empty())
        result.error = message;
    else if (result.error.find(message) == std::string::npos)
        result.error += "; " + message;
}
} // namespace

std::string run_package_sid(const std::string &run_id) {
    auto name = package_name(run_id);
    PSID sid = nullptr;
    auto hr = DeriveAppContainerSidFromAppContainerName(name.c_str(), &sid);
    if (FAILED(hr))
        throw Error(hresult_error("DeriveAppContainerSidFromAppContainerName", hr));
    struct SidGuard {
        PSID sid;
        ~SidGuard() {
            if (sid)
                FreeSid(sid);
        }
    } guard{sid};
    if (!sid)
        throw Error("DeriveAppContainerSidFromAppContainerName returned no SID");
    return sid_string(sid);
}
void verify_appcontainer(HANDLE token, const std::string &package) {
    DWORD enabled = 0, size = sizeof(enabled);
    if (!GetTokenInformation(token, TokenIsAppContainer, &enabled, size, &size))
        win_check(false, "GetTokenInformation TokenIsAppContainer");
    if (!enabled)
        throw Error("payload token is not an AppContainer");
    size = 0;
    GetTokenInformation(token, TokenAppContainerSid, nullptr, 0, &size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || !size)
        win_check(false, "GetTokenInformation TokenAppContainerSid size");
    std::vector<unsigned char> data(size);
    if (!GetTokenInformation(token, TokenAppContainerSid, data.data(), size, &size))
        win_check(false, "GetTokenInformation TokenAppContainerSid");
    auto info = reinterpret_cast<TOKEN_APPCONTAINER_INFORMATION *>(data.data());
    if (!info->TokenAppContainer || sid_string(info->TokenAppContainer) != package)
        throw Error("payload AppContainer SID does not match the run ID");
}

struct RunState::Impl {
    Impl(const RunnerConfig &config, const std::string &run_id, std::uint64_t sequence) : identity(config.identity), id(run_id), name(package_name(run_id)),
        marker(state_marker(config.identity, run_id)), sid(run_package_sid(run_id)), bytes(sid_bytes(sid)), memory_sequence(sequence) {}
    void initialize() {
        if (identity.empty())
            throw Error("Windows run state requires a dedicated identity");
        mutex = std::make_unique<RunMutex>(identity, id);
        if (!mutex->owned())
            throw Error("run state is already active for this UUID");
        secure_state_directory(identity);
        memory_snapshot(memory_sequence, "state-mutex");
        session = std::make_unique<IdentitySession>(identity, memory_sequence);
        memory_snapshot(memory_sequence, "state-session");
        caller = caller_distinct(identity);
        memory_snapshot(memory_sequence, "state-caller-check");
        bool stale = marker_exists(marker);
        if (stale)
            remove_profiles(*session, name, caller);
        create_marker(marker);
        marked = true;
        memory_snapshot(memory_sequence, "state-marker");
        session->create(name, sid);
        created = true;
        memory_snapshot(memory_sequence, "state-package");
        if (caller) {
            // CreateProcessAsUser resolves the AppContainer registration in the caller's user context,
            // even when hToken belongs to the dedicated account. Register the same SID for both users.
            try {
                create_profile(name, sid);
            } catch (const std::exception &e) {
                throw Error(std::string("caller AppContainer registration: ") + e.what());
            }
            caller_created = true;
        }
        memory_snapshot(memory_sequence, "state-caller");
    }
    void cleanup() {
        if (!mutex || !mutex->owned())
            return;
        std::string error;
        if (session && (marked || created || caller_created)) {
            try {
                remove_profiles(*session, name, caller);
            } catch (const std::exception &e) {
                error = e.what();
            }
        }
        if (session) {
            try {
                session->unload();
            } catch (const std::exception &e) {
                if (error.empty())
                    error = e.what();
                else
                    error += std::string("; ") + e.what();
            }
        }
        if (error.empty() && marked) {
            try {
                remove_marker(marker);
                marked = false;
            } catch (const std::exception &e) {
                error = e.what();
            }
        }
        if (!error.empty())
            throw Error(error);
    }
    std::string identity;
    std::string id;
    std::wstring name;
    std::filesystem::path marker;
    std::string sid;
    std::vector<unsigned char> bytes;
    std::uint64_t memory_sequence;
    std::unique_ptr<RunMutex> mutex;
    std::unique_ptr<IdentitySession> session;
    bool marked = false;
    bool created = false;
    bool caller = false;
    bool caller_created = false;
};
RunState::RunState(const RunnerConfig &config, const std::string &run_id, RunResult &result, std::uint64_t memory_sequence)
    : impl_(std::make_unique<Impl>(config, run_id, memory_sequence)), result_(result) {
    if (!config.require_identity || config.allow_system_token)
        throw Error("Windows run state requires a dedicated identity; SYSTEM-token fallback is disabled");
    try {
        impl_->initialize();
    } catch (const std::exception &e) {
        std::string error = e.what();
        try {
            impl_->cleanup();
        } catch (const std::exception &cleanup) {
            error += std::string("; ") + cleanup.what();
        }
        throw Error(error);
    }
}
RunState::~RunState() {
    try {
        impl_->cleanup();
    } catch (const std::exception &e) {
        cleanup_error(result_, std::string("run state cleanup failed: ") + e.what());
    }
}
HANDLE RunState::logon() const {
    return impl_->session ? impl_->session->token() : nullptr;
}
const std::string &RunState::package_sid() const {
    return impl_->sid;
}
PSID RunState::package() const {
    return impl_->bytes.data();
}

bool cleanup_run_state(const RunnerConfig &config, const std::string &run_id) {
    sanitize_run_id(run_id);
    auto marker = state_marker(config.identity, run_id);
    if (!marker_exists(marker))
        return false;
    RunMutex mutex(config.identity, run_id);
    if (!mutex.owned())
        return false;
    IdentitySession session(config.identity);
    remove_profiles(session, package_name(run_id), caller_distinct(config.identity));
    session.unload();
    remove_marker(marker);
    return true;
}
void cleanup_stale_run_state(const RunnerConfig &config) {
    auto directory = state_directory(config.identity);
    std::error_code ec;
    bool exists = std::filesystem::exists(directory, ec);
    if (ec && ec != std::errc::no_such_file_or_directory)
        throw Error("cannot inspect run state directory: " + ec.message());
    if (!exists)
        return;
    std::vector<std::string> ids;
    for (const auto &entry : std::filesystem::directory_iterator(directory, ec)) {
        auto name = path_string(entry.path().filename());
        if (is_valid_run_id(name) && !entry.is_symlink(ec))
            ids.push_back(name);
    }
    if (ec)
        throw Error("cannot enumerate run state directory: " + ec.message());
    if (ids.empty())
        return;
    IdentitySession session(config.identity);
    auto caller = caller_distinct(config.identity);
    for (const auto &id : ids) {
        RunMutex mutex(config.identity, id);
        if (!mutex.owned())
            continue;
        remove_profiles(session, package_name(id), caller);
        remove_marker(state_marker(config.identity, id));
    }
    session.unload();
}
} // namespace sandbox::detail
#endif
