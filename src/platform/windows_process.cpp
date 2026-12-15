#ifdef _WIN32
#include "sandbox/sandbox.hpp"
#include "../internal.hpp"
#include "windows_internal.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <future>
#include <limits>
#include <memory>
#include <thread>
#include <vector>

#include <jobapi.h>
#include <objbase.h>
#include <userenv.h>

namespace sandbox::detail {
namespace {
struct AttributeList {
    std::vector<unsigned char> memory;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    ~AttributeList() {
        if (list)
            DeleteProcThreadAttributeList(list);
    }
    void init(DWORD count) {
        SIZE_T size = 0;
        if (!InitializeProcThreadAttributeList(nullptr, count, 0, &size) && GetLastError() != ERROR_INSUFFICIENT_BUFFER)
            win_check(false, "InitializeProcThreadAttributeList size");
        memory.resize(size);
        list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(memory.data());
        if (!InitializeProcThreadAttributeList(list, count, 0, &size))
            win_check(false, "InitializeProcThreadAttributeList");
    }
    bool update(DWORD_PTR attribute, void *value, SIZE_T size) {
        return UpdateProcThreadAttribute(list, 0, attribute, value, size, nullptr, nullptr) != 0;
    }
};
struct PipePair {
    Handle read;
    Handle write;
};
PipePair pipe(const std::wstring &sddl, bool child_read) {
    enable_privilege(SE_SECURITY_NAME);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        win_check(false, "pipe security descriptor");
    LocalMemory memory(descriptor);
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = descriptor;
    sa.bInheritHandle = FALSE;
    HANDLE read = nullptr, write = nullptr;
    if (!CreatePipe(&read, &write, &sa, 65536))
        win_check(false, "CreatePipe");
    PipePair p;
    p.read.reset(read);
    p.write.reset(write);
    // CreatePipe applies the descriptor to the pipe object. Its returned handles are read/write-only and
    // do not grant WRITE_DAC; reapplying the same descriptor with SetSecurityInfo fails with access denied.
    if (!SetHandleInformation(child_read ? p.read.get() : p.write.get(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT))
        win_check(false, "SetHandleInformation pipe");
    return p;
}
std::uint64_t filetime_ms(const FILETIME &value) {
    ULARGE_INTEGER n{};
    n.LowPart = value.dwLowDateTime;
    n.HighPart = value.dwHighDateTime;
    return n.QuadPart / 10000;
}
std::uint64_t large_ms(LARGE_INTEGER value) {
    return static_cast<std::uint64_t>(value.QuadPart) / 10000;
}
void set_reason(RunResult &result, Reason reason) {
    if (result.reason == Reason::Exit)
        result.reason = reason;
}
void warn(RunResult &result, const std::string &message) {
    if (std::find(result.warnings.begin(), result.warnings.end(), message) == result.warnings.end())
        result.warnings.push_back(message);
}
void optional(RunResult &result, const std::string &name, DWORD code) {
    warn(result, name + " not applied: " + std::to_string(code));
}
std::vector<unsigned char> token_information(HANDLE token, TOKEN_INFORMATION_CLASS type) {
    DWORD size = 0;
    GetTokenInformation(token, type, nullptr, 0, &size);
    if (!size)
        return {};
    std::vector<unsigned char> data(size);
    if (!GetTokenInformation(token, type, data.data(), size, &size))
        return {};
    return data;
}
std::string token_summary(HANDLE token, const std::string &identity, const std::string &group,
                           const std::string &package) {
    auto user = token_information(token, TokenUser);
    auto normal = token_information(token, TokenGroups);
    auto restricted = token_information(token, TokenRestrictedSids);
    auto level = token_information(token, TokenIntegrityLevel);
    auto privileges = token_information(token, TokenPrivileges);
    auto session = token_information(token, TokenSessionId);
    auto type = token_information(token, TokenType);
    std::string result;
    if (!user.empty()) {
        auto info = reinterpret_cast<TOKEN_USER *>(user.data());
        result += "user=" + sid_string(info->User.Sid) + "/" + std::to_string(info->User.Attributes);
    }
    if (!level.empty())
        result += "; il=" + sid_string(reinterpret_cast<TOKEN_MANDATORY_LABEL *>(level.data())->Label.Sid);
    if (session.size() >= sizeof(DWORD))
        result += "; session=" + std::to_string(*reinterpret_cast<DWORD *>(session.data()));
    if (type.size() >= sizeof(TOKEN_TYPE))
        result += "; type=" + std::to_string(*reinterpret_cast<TOKEN_TYPE *>(type.data()));
    auto describe = [](const std::vector<unsigned char> &data, const std::string &sid) {
        if (data.empty())
            return std::string("n/a");
        auto groups = reinterpret_cast<const TOKEN_GROUPS *>(data.data());
        auto expected = sid_bytes(sid);
        for (DWORD i = 0; i < groups->GroupCount; ++i)
            if (EqualSid(groups->Groups[i].Sid, expected.data()))
                return std::to_string(groups->Groups[i].Attributes);
        return std::string("no");
    };
    result += "; identity=" + describe(normal, identity) + "/" + describe(restricted, identity) + "; group=" +
              describe(normal, group) + "/" + describe(restricted, group) + "; package=" + describe(normal, package) +
              "/" + describe(restricted, package);
    if (!privileges.empty()) {
        auto data = reinterpret_cast<TOKEN_PRIVILEGES *>(privileges.data());
        LUID traverse{};
        if (LookupPrivilegeValueW(nullptr, SE_CHANGE_NOTIFY_NAME, &traverse)) {
            std::string found = "no";
            for (DWORD i = 0; i < data->PrivilegeCount; ++i)
                if (data->Privileges[i].Luid.HighPart == traverse.HighPart &&
                    data->Privileges[i].Luid.LowPart == traverse.LowPart)
                    found = std::to_string(data->Privileges[i].Attributes);
            result += "; traverse_priv=" + found;
        }
    }
    return result.empty() ? "unavailable" : result;
}
std::string principal_mask(const std::wstring &path, const std::string &sid) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    auto writable = path;
    auto code = GetNamedSecurityInfoW(writable.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl,
                                      nullptr, &descriptor);
    if (code != ERROR_SUCCESS)
        return "error(" + std::to_string(code) + ")";
    LocalMemory memory(descriptor);
    if (!dacl)
        return "null";
    auto principal = sid_bytes(sid);
    DWORD mask = 0;
    for (DWORD index = 0; index < dacl->AceCount; ++index) {
        void *raw = nullptr;
        if (!GetAce(dacl, index, &raw))
            continue;
        auto header = static_cast<ACE_HEADER *>(raw);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || (header->AceFlags & INHERIT_ONLY_ACE))
            continue;
        auto ace = static_cast<ACCESS_ALLOWED_ACE *>(raw);
        if (EqualSid(&ace->SidStart, principal.data()))
            mask |= ace->Mask;
    }
    return std::to_string(mask);
}
std::string object_label(const std::wstring &path) {
    PACL sacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    auto writable = path;
    auto code = GetNamedSecurityInfoW(writable.data(), SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION,
                                      nullptr, nullptr, nullptr, &sacl, &descriptor);
    if (code != ERROR_SUCCESS)
        return "error(" + std::to_string(code) + ")";
    LocalMemory memory(descriptor);
    if (!sacl)
        return "none";
    for (DWORD index = 0; index < sacl->AceCount; ++index) {
        void *raw = nullptr;
        if (!GetAce(sacl, index, &raw))
            continue;
        auto header = static_cast<ACE_HEADER *>(raw);
        if (header->AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE)
            continue;
        auto ace = static_cast<SYSTEM_MANDATORY_LABEL_ACE *>(raw);
        return sid_string(&ace->SidStart) + "/" + std::to_string(ace->Mask);
    }
    return "none";
}
std::string token_path_access(HANDLE token, const std::wstring &path, DWORD access, bool directory) {
    auto attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES)
        return "missing(" + std::to_string(GetLastError()) + ")";
    if (!ImpersonateLoggedOnUser(token))
        return "impersonation(" + std::to_string(GetLastError()) + ")";
    struct Revert {
        ~Revert() { RevertToSelf(); }
    } revert;
    Handle file(CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                            OPEN_EXISTING, directory ? FILE_FLAG_BACKUP_SEMANTICS : 0, nullptr));
    if (file.get() != INVALID_HANDLE_VALUE)
        return "ok";
    return "denied(" + std::to_string(GetLastError()) + ")";
}
std::string package_folder(HANDLE logon, const std::string &package) {
    struct Revert {
        bool active = false;
        ~Revert() { if (active) RevertToSelf(); }
    } revert;
    if (logon) {
        if (!ImpersonateLoggedOnUser(logon))
            return "impersonation(" + std::to_string(GetLastError()) + ")";
        revert.active = true;
    }
    auto sid = wide_from_utf8(package);
    PWSTR raw = nullptr;
    auto hr = GetAppContainerFolderPath(sid.c_str(), &raw);
    if (FAILED(hr))
        return "hr(" + std::to_string(static_cast<unsigned>(hr)) + ")";
    if (!raw)
        return "empty";
    struct Memory {
        PWSTR value;
        ~Memory() { if (value) CoTaskMemFree(value); }
    } memory{raw};
    auto attributes = GetFileAttributesW(raw);
    if (attributes == INVALID_FILE_ATTRIBUTES)
        return "missing(" + std::to_string(GetLastError()) + ")";
    return (attributes & FILE_ATTRIBUTE_DIRECTORY) ? "ok" : "not-directory";
}
std::string launch_failure(DWORD code, HANDLE token, HANDLE logon, const std::string &identity,
                            const std::string &group, const std::string &package, const std::string &executable,
                            const std::wstring &work) {
    auto image = wide_from_utf8(executable);
    auto traverse = token_path_access(token, work, FILE_TRAVERSE | FILE_READ_ATTRIBUTES, true);
    auto list = token_path_access(token, work, FILE_LIST_DIRECTORY, true);
    auto attributes = traverse == "ok" ? "ok" : token_path_access(token, work, FILE_READ_ATTRIBUTES, true);
    std::string parent_status;
    if (traverse != "ok") {
        auto parent = std::filesystem::path(work).parent_path();
        while (parent.has_parent_path() && parent != parent.parent_path()) {
            auto status = token_path_access(token, parent.wstring(), FILE_TRAVERSE | FILE_READ_ATTRIBUTES, true);
            if (status != "ok") {
                parent_status = "; ancestor=" + path_string(parent) + " [" + status + "; identity_mask=" +
                                principal_mask(parent.wstring(), identity) + "; group_mask=" +
                                principal_mask(parent.wstring(), group) + "; package_mask=" +
                                principal_mask(parent.wstring(), package) + "; all_mask=" +
                                principal_mask(parent.wstring(), "S-1-15-2-1") + "; label=" + object_label(parent.wstring()) + "]";
                break;
            }
            parent = parent.parent_path();
        }
        auto run = std::filesystem::path(work).parent_path();
        auto runs = run.parent_path();
        auto root = runs.parent_path();
        parent_status += "; upper=" + token_path_access(token, runs.wstring(), FILE_TRAVERSE | FILE_READ_ATTRIBUTES, true) +
                         "/" + token_path_access(token, root.wstring(), FILE_TRAVERSE | FILE_READ_ATTRIBUTES, true) +
                         "; masks=" + principal_mask(runs.wstring(), group) + "/" + principal_mask(root.wstring(), group) +
                         "; labels=" + object_label(runs.wstring()) + "/" + object_label(root.wstring());
    }
    auto logon_status = logon ? token_path_access(logon, work, FILE_TRAVERSE | FILE_READ_ATTRIBUTES, true) : "none";
    auto volume = std::filesystem::path(work).root_path();
    auto package_ancestors = principal_mask(volume.wstring(), "S-1-15-2-1") + "/" +
                             principal_mask((volume / L"ProgramData").wstring(), "S-1-15-2-1") + "/" +
                             principal_mask((volume / L"Windows").wstring(), "S-1-15-2-1") + "/" +
                             principal_mask((volume / L"Windows" / L"System32").wstring(), "S-1-15-2-1");
    return process_error("CreateProcessAsUser", code) + "; image=" + executable + " [" +
           token_path_access(token, image, FILE_READ_DATA | FILE_EXECUTE, false) + "]; work=" + utf8_from_wide(work) +
           " [traverse=" + traverse + "; list=" + list + "; attributes=" + attributes + "; logon=" + logon_status + "; identity_mask=" +
           principal_mask(work, identity) + "; group_mask=" + principal_mask(work, group) + "; package_mask=" +
           principal_mask(work, package) + "; all_mask=" + principal_mask(work, "S-1-15-2-1") + "; label=" +
           object_label(work) + "]" + parent_status + "; package_ancestors=" + package_ancestors +
           "; package_folder=" + package_folder(logon, package) + "; caller_package_folder=" + package_folder(nullptr, package) +
           "; token=[" + token_summary(token, identity, group, package) + "]";
}
void restore_payload_environment(HANDLE process, const std::wstring &environment) {
    // Windows rewrites LOCALAPPDATA/TEMP/TMP for an AppContainer from the launch block. The launch
    // must name the account's real LocalAppData (where the package is registered); the payload must
    // receive only the service's disposable paths. Restore the block before the initial thread runs.
    static_assert(sizeof(void *) == 8, "the Windows sandbox targets x64");
    struct BasicInformation {
        LONG status;
        void *peb;
        ULONG_PTR affinity;
        LONG priority;
        ULONG_PTR pid;
        ULONG_PTR parent;
    };
    using QueryProcess = LONG(WINAPI *)(HANDLE, DWORD, void *, ULONG, ULONG *);
    auto module = GetModuleHandleW(L"ntdll.dll");
    auto address = module ? GetProcAddress(module, "NtQueryInformationProcess") : nullptr;
    QueryProcess query = nullptr;
    if (address) {
        static_assert(sizeof(query) == sizeof(address), "Windows function pointers must have equal size");
        std::memcpy(&query, &address, sizeof(query));
    }
    if (!query)
        throw Error("NtQueryInformationProcess is unavailable for the AppContainer environment");
    BasicInformation basic{};
    ULONG returned = 0;
    auto status = query(process, 0 /* ProcessBasicInformation */, &basic, sizeof(basic), &returned);
    if (status < 0 || !basic.peb)
        throw Error("NtQueryInformationProcess AppContainer environment: NTSTATUS " + std::to_string(status));
    auto read = [&](std::uintptr_t address, void *value, std::size_t size) {
        SIZE_T transferred = 0;
        if (!address || !ReadProcessMemory(process, reinterpret_cast<void *>(address), value, size, &transferred))
            win_check(false, "ReadProcessMemory AppContainer environment");
        if (transferred != size)
            throw Error(process_error("ReadProcessMemory AppContainer environment", ERROR_PARTIAL_COPY));
    };
    auto write = [&](std::uintptr_t address, const void *value, std::size_t size) {
        SIZE_T transferred = 0;
        if (!address || !WriteProcessMemory(process, reinterpret_cast<void *>(address), value, size, &transferred))
            win_check(false, "WriteProcessMemory AppContainer environment");
        if (transferred != size)
            throw Error(process_error("WriteProcessMemory AppContainer environment", ERROR_PARTIAL_COPY));
    };
    // Native x64 offsets: PEB.ProcessParameters (0x20), RTL_USER_PROCESS_PARAMETERS.Environment
    // (0x80) and EnvironmentSize (0x3f0). These are stable across Windows 10/11 and Server 2019+.
    constexpr std::uintptr_t parameters_offset = 0x20, environment_offset = 0x80, size_offset = 0x3f0;
    std::uintptr_t parameters = 0, old = 0, capacity = 0;
    read(reinterpret_cast<std::uintptr_t>(basic.peb) + parameters_offset, &parameters, sizeof(parameters));
    if (!parameters)
        throw Error("AppContainer process parameters are unavailable");
    read(parameters + environment_offset, &old, sizeof(old));
    read(parameters + size_offset, &capacity, sizeof(capacity));
    auto bytes = environment.size() * sizeof(wchar_t);
    if (environment.size() < 2 || environment[environment.size() - 1] || environment[environment.size() - 2] ||
        bytes > 65536)
        throw Error("invalid service AppContainer environment block");
    if (old && capacity >= bytes && capacity <= 1024 * 1024) {
        std::vector<unsigned char> current(bytes);
        read(old, current.data(), bytes);
        if (std::memcmp(current.data(), environment.data(), bytes) == 0) {
            if (capacity != bytes)
                write(parameters + size_offset, &bytes, sizeof(bytes));
            return;
        }
    }
    if (!old || capacity < bytes || capacity > 1024 * 1024) {
        auto allocation = VirtualAllocEx(process, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!allocation)
            win_check(false, "VirtualAllocEx AppContainer environment");
        old = reinterpret_cast<std::uintptr_t>(allocation);
        write(old, environment.data(), bytes);
        write(parameters + environment_offset, &old, sizeof(old));
    } else {
        write(old, environment.data(), bytes);
    }
    write(parameters + size_offset, &bytes, sizeof(bytes));
    std::vector<unsigned char> current(bytes);
    read(old, current.data(), bytes);
    if (std::memcmp(current.data(), environment.data(), bytes) != 0)
        throw Error("AppContainer environment readback mismatch");
}
std::future<HRESULT> profile_operation(std::wstring name, bool create) {
    std::promise<HRESULT> promise;
    auto future = promise.get_future();
    std::thread([name = std::move(name), create, promise = std::move(promise)]() mutable {
        HRESULT hr;
        if (create) {
            PSID sid = nullptr;
            hr = CreateAppContainerProfile(name.c_str(), L"SandboxRunner diagnostic", L"Temporary caller-context probe",
                                           nullptr, 0, &sid);
            if (sid)
                FreeSid(sid);
        } else
            hr = DeleteAppContainerProfile(name.c_str());
        promise.set_value(hr);
    }).detach();
    return future;
}
std::string system_package_probes(HANDLE token, HANDLE logon, const std::wstring &name, const std::string &package,
                                  const std::wstring &application, const std::wstring &command, const std::wstring &work,
                                  const std::wstring &environment, SECURITY_CAPABILITIES &capabilities,
                                  const std::array<HANDLE, 3> &handles, const std::function<void(const std::string &)> &log) {
    log("APP_DIAGNOSTIC caller profile create start");
    auto creation = profile_operation(name, true);
    if (creation.wait_for(std::chrono::seconds(3)) != std::future_status::ready) {
        log("APP_DIAGNOSTIC caller profile create timeout");
        return "system_profile=timeout";
    }
    auto hr = creation.get();
    log("APP_DIAGNOSTIC caller profile create result=" + std::to_string(static_cast<unsigned>(hr)));
    if (FAILED(hr) && hr != HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS))
        return "system_profile=hr(" + std::to_string(static_cast<unsigned>(hr)) + ")";
    struct Cleanup {
        std::wstring name;
        bool owned, finished = false;
        std::string status = "not-created";
        const std::function<void(const std::string &)> &log;
        void finish() {
            if (!owned || finished)
                return;
            finished = true;
            log("APP_DIAGNOSTIC caller profile delete start");
            auto deletion = profile_operation(name, false);
            if (deletion.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
                status = "timeout";
                log("APP_DIAGNOSTIC caller profile delete timeout");
                return;
            }
            auto result = deletion.get();
            status = std::to_string(static_cast<unsigned>(result));
            log("APP_DIAGNOSTIC caller profile delete result=" + status);
        }
        ~Cleanup() { finish(); }
    } cleanup{name, SUCCEEDED(hr), false, "not-created", log};
    auto probe = [&](HANDLE selected, bool own) {
        AttributeList attrs;
        attrs.init(2);
        if (!attrs.update(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, const_cast<HANDLE *>(handles.data()), sizeof(handles)))
            return std::string("attribute(") + std::to_string(GetLastError()) + ")";
        if (!attrs.update(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities, sizeof(capabilities)))
            return std::string("capability(") + std::to_string(GetLastError()) + ")";
        STARTUPINFOEXW si{};
        si.StartupInfo.cb = sizeof(si);
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = handles[0];
        si.StartupInfo.hStdOutput = handles[1];
        si.StartupInfo.hStdError = handles[2];
        si.lpAttributeList = attrs.list;
        auto line = command;
        PROCESS_INFORMATION pi{};
        auto env = const_cast<wchar_t *>(environment.data());
        BOOL ok = own ? CreateProcessW(application.c_str(), line.data(), nullptr, nullptr, TRUE,
                                       EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS |
                                           CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP,
                                       env, work.c_str(), &si.StartupInfo, &pi)
                      : CreateProcessAsUserW(selected, application.c_str(), line.data(), nullptr, nullptr, TRUE,
                                             EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS |
                                                 CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP,
                                             env, work.c_str(), &si.StartupInfo, &pi);
        if (!ok)
            return std::to_string(GetLastError());
        if (!TerminateProcess(pi.hProcess, 1)) {
            auto code = GetLastError();
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return "terminate(" + std::to_string(code) + ")";
        }
        auto wait = WaitForSingleObject(pi.hProcess, 1000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return wait == WAIT_OBJECT_0 ? std::string("ok") : "wait(" + std::to_string(wait) + ")";
    };
    auto folder = package_folder(nullptr, package);
    log("APP_DIAGNOSTIC caller folder=" + folder);
    auto restricted = probe(token, false);
    log("APP_DIAGNOSTIC caller restricted=" + restricted);
    auto base = probe(logon, false);
    log("APP_DIAGNOSTIC caller base=" + base);
    auto own = probe(nullptr, true);
    log("APP_DIAGNOSTIC caller process=" + own);
    cleanup.finish();
    return "system_profile=" + std::to_string(static_cast<unsigned>(hr)) + "; system_folder=" + folder +
           "; system_restricted=" + restricted + "; system_base=" + base + "; system_process=" + own +
           "; system_cleanup=" + cleanup.status;
}
std::string launch_probes(HANDLE token, HANDLE logon, const std::wstring &application, const std::wstring &command,
                           const std::wstring &environment, const std::wstring &payload_environment,
                           const std::wstring &work, const STARTUPINFOEXW &base, SECURITY_CAPABILITIES &capabilities,
                           const std::array<HANDLE, 3> &handles, const std::wstring &package_name, const std::string &package,
                           const std::function<void(const std::string &)> &log) {
    auto probe = [&](const char *name, HANDLE selected, const wchar_t *directory, void *env, int mode) {
        if (!selected)
            return std::string(name) + "=none";
        struct Revert {
            bool active = false;
            ~Revert() { if (active) RevertToSelf(); }
        } revert;
        if (mode == 9 || mode == 10) {
            if (!ImpersonateLoggedOnUser(mode == 9 ? logon : token))
                return std::string(name) + "=impersonation(" + std::to_string(GetLastError()) + ")";
            revert.active = true;
        }
        STARTUPINFOEXW si = base;
        AttributeList attrs;
        std::wstring desktop = L"Winsta0\\default";
        if (mode == 3 || mode == 4 || mode == 6 || mode == 7 || mode == 8) {
            attrs.init(mode == 4 ? 1 : (mode == 8 ? 3 : 2));
            if (!attrs.update(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, const_cast<HANDLE *>(handles.data()), sizeof(handles)))
                return std::string(name) + "=attribute(" + std::to_string(GetLastError()) + ")";
            if (mode != 4 && !attrs.update(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities, sizeof(capabilities)))
                return std::string(name) + "=capability(" + std::to_string(GetLastError()) + ")";
            if (mode == 8) {
                DWORD64 policy = 0;
                if (!attrs.update(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &policy, sizeof(policy)))
                    return std::string(name) + "=mitigation(" + std::to_string(GetLastError()) + ")";
            }
            si.lpAttributeList = attrs.list;
        }
        if (mode == 5 || mode == 6)
            si.StartupInfo.lpDesktop = desktop.data();
        auto line = command;
        PROCESS_INFORMATION pi{};
        if (CreateProcessAsUserW(selected, application.c_str(), line.data(), nullptr, nullptr, TRUE,
                                 EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS |
                                     CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP,
                                 env, directory, &si.StartupInfo, &pi)) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return std::string(name) + "=ok";
        }
        return std::string(name) + "=" + std::to_string(GetLastError());
    };
    auto env = const_cast<wchar_t *>(environment.data());
    return "; probes=[" + probe("cwd", token, nullptr, env, 0) + "; " +
           probe("env", token, work.c_str(), nullptr, 1) + "; " +
           probe("base", logon, work.c_str(), env, 2) + "; " +
           probe("minimal", token, work.c_str(), env, 3) + "; " +
           probe("no_package", token, work.c_str(), env, 4) + "; " +
           probe("desktop", token, work.c_str(), env, 5) + "; " +
           probe("minimal_desktop", token, work.c_str(), env, 6) + "; " +
           probe("base_minimal", logon, work.c_str(), env, 7) + "; " +
           probe("zero_mitigation", token, work.c_str(), env, 8) + "; " +
           probe("custom_local", token, work.c_str(), const_cast<wchar_t *>(payload_environment.data()), 3) + "; " +
           probe("impersonate", token, work.c_str(), env, 9) + "; " +
           probe("impersonate_restricted", token, work.c_str(), env, 10) + "; " +
           system_package_probes(token, logon, package_name, package, application, command, work, environment,
                                 capabilities, handles, log) + "]";
}
DWORD64 mitigations(const Profile &profile, bool win32k) {
    DWORD64 flags = PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE |
                    PROCESS_CREATION_MITIGATION_POLICY_DEP_ATL_THUNK_ENABLE |
                    PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE |
                    PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON |
                    PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON |
                    PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON |
                    PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON |
                    PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON |
                    PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_ON |
                    PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
                    PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON |
                    PROCESS_CREATION_MITIGATION_POLICY_FONT_DISABLE_ALWAYS_ON;
    flags |= profile.dynamic_code ? PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_OFF
                                  : PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON;
    flags |= profile.microsoft_only ? PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON
                                    : PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_OFF;
    if (win32k && profile.disable_win32k)
        flags |= PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON;
    return flags;
}
void query_policy(HANDLE process, RunResult &result, const Profile &profile) {
    PROCESS_MITIGATION_DEP_POLICY dep{};
    if (GetProcessMitigationPolicy(process, ProcessDEPPolicy, &dep, sizeof(dep))) {
        if (!dep.Enable)
            warn(result, "mitigation DEP not applied");
    } else
        optional(result, "mitigation DEP query", GetLastError());
    PROCESS_MITIGATION_ASLR_POLICY aslr{};
    if (GetProcessMitigationPolicy(process, ProcessASLRPolicy, &aslr, sizeof(aslr))) {
        if (!aslr.EnableBottomUpRandomization || !aslr.EnableHighEntropy || !aslr.EnableForceRelocateImages)
            warn(result, "mitigation ASLR not fully applied");
    } else
        optional(result, "mitigation ASLR query", GetLastError());
    PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY cfg{};
    if (GetProcessMitigationPolicy(process, ProcessControlFlowGuardPolicy, &cfg, sizeof(cfg))) {
        if (!cfg.EnableControlFlowGuard)
            warn(result, "mitigation CFG not applied");
    } else
        optional(result, "mitigation CFG query", GetLastError());
    if (!profile.dynamic_code) {
        PROCESS_MITIGATION_DYNAMIC_CODE_POLICY policy{};
        if (GetProcessMitigationPolicy(process, ProcessDynamicCodePolicy, &policy, sizeof(policy))) {
            if (!policy.ProhibitDynamicCode)
                warn(result, "mitigation dynamic code not applied");
        } else
            optional(result, "mitigation dynamic code query", GetLastError());
    }
    if (profile.microsoft_only) {
        PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY policy{};
        if (GetProcessMitigationPolicy(process, ProcessSignaturePolicy, &policy, sizeof(policy))) {
            if (!policy.MicrosoftSignedOnly)
                warn(result, "mitigation Microsoft signature not applied");
        } else
            optional(result, "mitigation signature query", GetLastError());
    }
    if (profile.child_policy) {
        PROCESS_MITIGATION_CHILD_PROCESS_POLICY policy{};
        if (GetProcessMitigationPolicy(process, ProcessChildProcessPolicy, &policy, sizeof(policy))) {
            if (!policy.NoChildProcessCreation)
                warn(result, "mitigation child process policy not applied");
        } else
            optional(result, "mitigation child process query", GetLastError());
    }
}
void setup_job(HANDLE job, HANDLE iocp, const Profile &profile, RunResult &result) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY |
        JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION |
        JOB_OBJECT_LIMIT_PRIORITY_CLASS | JOB_OBJECT_LIMIT_WORKINGSET;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart = static_cast<LONGLONG>(profile.cpu_ms * 10000);
    limits.BasicLimitInformation.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS;
    limits.BasicLimitInformation.MinimumWorkingSetSize = 1024 * 1024;
    limits.BasicLimitInformation.MaximumWorkingSetSize =
        static_cast<SIZE_T>(std::min<std::uint64_t>(profile.process_memory, 256ULL * 1024 * 1024));
    limits.ProcessMemoryLimit = static_cast<SIZE_T>(profile.process_memory);
    limits.JobMemoryLimit = static_cast<SIZE_T>(profile.job_memory);
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        auto code = GetLastError();
        if (code != ERROR_INVALID_PARAMETER)
            win_check(false, "SetInformationJobObject extended limits");
        limits.BasicLimitInformation.LimitFlags &= ~JOB_OBJECT_LIMIT_WORKINGSET;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
            win_check(false, "SetInformationJobObject extended limits");
        optional(result, "working set soft limit", code);
    }
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpu{};
    cpu.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
    cpu.CpuRate = profile.cpu_rate;
    if (!SetInformationJobObject(job, JobObjectCpuRateControlInformation, &cpu, sizeof(cpu)))
        optional(result, "CPU rate hard cap", GetLastError());
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui{};
    ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD |
                             JOB_OBJECT_UILIMIT_WRITECLIPBOARD | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
                             JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
                             JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS;
    if (!SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui)))
        optional(result, "job UI restrictions", GetLastError());
    JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION notification{};
    notification.LimitFlags = JOB_OBJECT_LIMIT_JOB_MEMORY;
    notification.JobMemoryLimit = profile.job_memory * 9 / 10;
    if (!SetInformationJobObject(job, JobObjectNotificationLimitInformation, &notification, sizeof(notification)))
        optional(result, "memory notification at 90%", GetLastError());
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT port{};
    port.CompletionKey = job;
    port.CompletionPort = iocp;
    if (!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &port, sizeof(port)))
        win_check(false, "associate job completion port");
}
void capture(HANDLE handle, StreamResult &stream, std::uint64_t &total, std::uint64_t limit, RunResult &result,
             bool &closed) {
    if (closed || !handle)
        return;
    char buffer[4096];
    while (true) {
        DWORD available = 0;
        if (!PeekNamedPipe(handle, nullptr, 0, nullptr, &available, nullptr)) {
            auto code = GetLastError();
            if (code == ERROR_BROKEN_PIPE || code == ERROR_NO_DATA) {
                closed = true;
                return;
            }
            throw Error(process_error("PeekNamedPipe", code));
        }
        if (!available)
            return;
        DWORD amount = std::min<DWORD>(available, static_cast<DWORD>(sizeof(buffer)));
        DWORD read = 0;
        if (!ReadFile(handle, buffer, amount, &read, nullptr)) {
            auto code = GetLastError();
            if (code == ERROR_BROKEN_PIPE || code == ERROR_NO_DATA) {
                closed = true;
                return;
            }
            throw Error(process_error("ReadFile stdout/stderr", code));
        }
        if (!read)
            return;
        auto remaining = total < limit ? limit - total : 0;
        auto take = std::min<std::uint64_t>(read, remaining);
        if (take)
            stream.data.append(buffer, static_cast<std::size_t>(take));
        stream.bytes += take;
        total += take;
        if (read > remaining) {
            stream.truncated = true;
            set_reason(result, Reason::OutputLimit);
            return;
        }
    }
}
void drain_job(HANDLE iocp, HANDLE job, DWORD pid, RunResult &result, bool &zero, SecurityTraceSubscription &trace) {
    while (true) {
        DWORD message = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED overlapped = nullptr;
        if (!GetQueuedCompletionStatus(iocp, &message, &key, &overlapped, 0)) {
            auto code = GetLastError();
            if (code == WAIT_TIMEOUT)
                return;
            if (code == ERROR_ABANDONED_WAIT_0)
                throw Error("job completion port abandoned");
            return;
        }
        if (reinterpret_cast<HANDLE>(key) != job)
            continue;
        auto event_pid = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(overlapped));
        switch (message) {
        case JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO:
            zero = true;
            break;
        case JOB_OBJECT_MSG_NEW_PROCESS:
            if (pid && event_pid && event_pid != pid) {
                SecurityEvent event;
                event.type = SecurityEventType::SpawnAttempt;
                event.action = "new_process";
                event.outcome = SecurityOutcome::Observed;
                event.source = "job_object";
                event.pid = pid;
                event.target_pid = event_pid;
                event.detail = "additional process appeared in the job (active process limit is 1)";
                record_security_event(result, event);
                trace.track(event_pid);
                set_reason(result, Reason::SpawnAttempt);
            }
            break;
        case JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT: {
            SecurityEvent event;
            event.type = SecurityEventType::SpawnAttempt;
            event.action = "active_process_limit";
            event.outcome = SecurityOutcome::Blocked;
            event.source = "job_object";
            event.pid = event_pid ? event_pid : pid;
            event.detail = "job rejected an attempt to exceed the active process limit (1)";
            record_security_event(result, event);
            set_reason(result, Reason::SpawnAttempt);
            break;
        }
        case JOB_OBJECT_MSG_END_OF_PROCESS_TIME:
        case JOB_OBJECT_MSG_END_OF_JOB_TIME:
            set_reason(result, Reason::CpuLimit);
            break;
        case JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT:
        case JOB_OBJECT_MSG_JOB_MEMORY_LIMIT:
        case JOB_OBJECT_MSG_NOTIFICATION_LIMIT:
            set_reason(result, Reason::MemoryLimit);
            break;
        case JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS:
            set_reason(result, Reason::Crash);
            break;
        default:
            break;
        }
    }
}
void metrics(HANDLE job, HANDLE process, RunResult &result) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION basic{};
    if (QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &basic, sizeof(basic), nullptr)) {
        result.metrics.user_ms = large_ms(basic.TotalUserTime);
        result.metrics.kernel_ms = large_ms(basic.TotalKernelTime);
        result.metrics.processes = basic.TotalProcesses;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION extended{};
    if (QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &extended, sizeof(extended), nullptr)) {
        result.metrics.peak_process_bytes = extended.PeakProcessMemoryUsed;
        result.metrics.peak_job_bytes = extended.PeakJobMemoryUsed;
    }
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (GetProcessTimes(process, &creation, &exit, &kernel, &user)) {
        if (!result.metrics.user_ms)
            result.metrics.user_ms = filetime_ms(user);
        if (!result.metrics.kernel_ms)
            result.metrics.kernel_ms = filetime_ms(kernel);
    }
    if (!result.metrics.processes)
        result.metrics.processes = 1;
}
void map_exit(RunResult &result, DWORD code, DWORD pid) {
    result.exit_code = code;
    if (code == 0xC0000017U || code == 0xC000012DU || code == 1455U) {
        if (result.reason == Reason::Exit || result.reason == Reason::MemoryLimit)
            result.reason = Reason::MemoryLimitCommit;
    } else if (code == 1816U && result.reason == Reason::Exit) {
        result.reason = Reason::SpawnAttempt;
        if (std::none_of(result.security_events.begin(), result.security_events.end(),
                         [](const SecurityEvent &event) { return event.type == SecurityEventType::SpawnAttempt; })) {
            SecurityEvent event;
            event.type = SecurityEventType::SpawnAttempt;
            event.action = "process_exit_1816";
            event.outcome = SecurityOutcome::Reported;
            event.source = "process_exit";
            event.pid = pid;
            event.code = code;
            event.code_kind = "win32";
            event.detail = "payload returned 1816 (ERROR_NOT_ENOUGH_QUOTA); no Job notification confirmed the attempt";
            record_security_event(result, event);
        }
    } else if ((code & 0xC0000000U) == 0xC0000000U && result.reason == Reason::Exit)
        result.reason = Reason::Crash;
}
} // namespace

void launch_native(const LaunchContext &context, RunResult &result) {
    result.run_id = context.run_id;
    result.profile = context.profile.name;
    result.reason = Reason::Exit;
    result.stdout_stream.ref = "runs/" + context.run_id + "/stdout.txt";
    result.stderr_stream.ref = "runs/" + context.run_id + "/stderr.txt";
    auto start = Clock::now();
    RunState state(context.config, context.run_id, result);
    NetworkPolicy network(context.run_id, state.package_sid(), result);
    context.log("NETWORK run=" + context.run_id + " filters=8 package=" + state.package_sid());
    auto token = restricted_token(context.config, state.logon());
    enable_privilege(SE_ASSIGNPRIMARYTOKEN_NAME);
    enable_privilege(SE_INCREASE_QUOTA_NAME);
    auto identity = account_sid(context.config.identity);
    auto group = execution_group_sid(context.config.identity);
    auto executable = copy_payload(context.command, context.run_root / L"work", identity, state.package_sid(), group);
    auto command = windows_command_line(executable, context.arguments);
    auto environment_identity = context.config.require_identity && !context.config.allow_system_token
                                     ? context.config.identity : "SYSTEM";
    auto payload_environment = environment_block(context, environment_identity);
    auto local_appdata = identity_local_appdata(state.logon());
    auto environment = environment_block(context, environment_identity, local_appdata);
    Handle job(CreateJobObjectW(nullptr, nullptr));
    if (!job.get())
        win_check(false, "CreateJobObject");
    Handle iocp(CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1));
    if (!iocp.get())
        win_check(false, "CreateIoCompletionPort");
    setup_job(job.get(), iocp.get(), context.profile, result);
    auto descriptor = security_descriptor("", true, false, false, state.package_sid());
    auto input = pipe(descriptor, true);
    auto output = pipe(descriptor, false);
    auto errors = pipe(descriptor, false);
    std::array<HANDLE, 3> handles{input.read.get(), output.write.get(), errors.write.get()};
    for (auto handle : handles) {
        DWORD flags = 0;
        if (!GetHandleInformation(handle, &flags))
            win_check(false, "GetHandleInformation payload pipe");
        if (!(flags & HANDLE_FLAG_INHERIT))
            throw Error("payload pipe handle is not inheritable");
    }
    bool job_attribute = true, child_attribute = context.profile.child_policy, win32k = context.profile.disable_win32k;
    SECURITY_CAPABILITIES capabilities{};
    capabilities.AppContainerSid = state.package();
    DWORD last = 0;
    PROCESS_INFORMATION pi{};
    Handle process, thread;
    struct ProcessGuard {
        HANDLE handle = nullptr;
        bool armed = true;
        ~ProcessGuard() {
            if (armed && handle) {
                TerminateProcess(handle, 1);
                WaitForSingleObject(handle, 5000);
            }
        }
    } process_guard;
    for (int attempt = 0; attempt < 4; ++attempt) {
        DWORD count = 3 + (job_attribute ? 1 : 0) + (child_attribute ? 1 : 0);
        AttributeList attrs;
        attrs.init(count);
        DWORD64 policy = mitigations(context.profile, win32k);
        if (!attrs.update(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &policy, sizeof(policy)))
            win_check(false, "mitigation process attribute");
        if (!attrs.update(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.data(), sizeof(handles)))
            win_check(false, "handle list process attribute");
        if (!attrs.update(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities, sizeof(capabilities)))
            win_check(false, "AppContainer security capabilities process attribute");
        if (job_attribute) {
            HANDLE list = job.get();
            if (!attrs.update(PROC_THREAD_ATTRIBUTE_JOB_LIST, &list, sizeof(list))) {
                auto code = GetLastError();
                if (code != ERROR_NOT_SUPPORTED && code != ERROR_INVALID_PARAMETER)
                    win_check(false, "job list process attribute");
                optional(result, "JOB_LIST (fallback AssignProcessToJobObject before ResumeThread)", code);
                job_attribute = false;
                continue;
            }
        }
        if (child_attribute) {
            DWORD child = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
            if (!attrs.update(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child, sizeof(child))) {
                auto code = GetLastError();
                if (code != ERROR_NOT_SUPPORTED && code != ERROR_INVALID_PARAMETER)
                    win_check(false, "child process attribute");
                optional(result, "child process attribute (job active process limit remains)", code);
                child_attribute = false;
                continue;
            }
        }
        STARTUPINFOEXW si{};
        si.StartupInfo.cb = sizeof(si);
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = input.read.get();
        si.StartupInfo.hStdOutput = output.write.get();
        si.StartupInfo.hStdError = errors.write.get();
        si.lpAttributeList = attrs.list;
        auto application = wide_from_utf8(executable);
        auto work = (context.run_root / L"work").wstring();
        if (CreateProcessAsUserW(token.get(), application.c_str(), command.data(), nullptr, nullptr, TRUE,
                                 EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS |
                                     CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP,
                                 environment.data(), work.c_str(), &si.StartupInfo, &pi)) {
            process.reset(pi.hProcess);
            thread.reset(pi.hThread);
            process_guard.handle = pi.hProcess;
            break;
        }
        last = GetLastError();
        if ((last == ERROR_NOT_SUPPORTED || last == ERROR_INVALID_PARAMETER || last == ERROR_INVALID_HANDLE) &&
            job_attribute) {
            optional(result, "JOB_LIST (fallback AssignProcessToJobObject before ResumeThread)", last);
            job_attribute = false;
            continue;
        }
        if ((last == ERROR_NOT_SUPPORTED || last == ERROR_INVALID_PARAMETER || last == ERROR_INVALID_HANDLE) &&
            child_attribute) {
            optional(result, "child process attribute (job active process limit remains)", last);
            child_attribute = false;
            continue;
        }
        if ((last == ERROR_NOT_SUPPORTED || last == ERROR_INVALID_PARAMETER || last == ERROR_INVALID_HANDLE) && win32k) {
            optional(result, "Win32k system call disable", last);
            win32k = false;
            continue;
        }
        if (last == ERROR_FILE_NOT_FOUND) {
            // Some AppContainer hosts resolve the module from the quoted command line rather than
            // lpApplicationName. The command line still starts with the exact validated image path.
            command = windows_command_line(executable, context.arguments);
            if (CreateProcessAsUserW(token.get(), nullptr, command.data(), nullptr, nullptr, TRUE,
                                     EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS |
                                         CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP,
                                     environment.data(), work.c_str(), &si.StartupInfo, &pi)) {
                process.reset(pi.hProcess);
                thread.reset(pi.hThread);
                process_guard.handle = pi.hProcess;
                break;
            }
            auto fallback = GetLastError();
            if (fallback != last)
                optional(result, "CreateProcessAsUser command-line module fallback", fallback);
        }
        std::string probes;
        if (last == ERROR_FILE_NOT_FOUND && std::filesystem::path(application).filename() == L"cmd.exe") {
            command = windows_command_line(executable, context.arguments);
            probes = launch_probes(token.get(), state.logon(), application, command, environment, payload_environment,
                                   work, si, capabilities, handles, L"SandboxRunner-" + wide_from_utf8(context.run_id),
                                   state.package_sid(), context.log);
        }
        throw Error(launch_failure(last, token.get(), state.logon(), identity, group, state.package_sid(), executable, work) +
                    "; local_appdata=" + utf8_from_wide(local_appdata) + probes);
    }
    if (!process.get())
        throw Error(launch_failure(last ? last : ERROR_NOT_SUPPORTED, token.get(), state.logon(), identity, group,
                                    state.package_sid(), executable, (context.run_root / L"work").wstring()));
    BOOL in_job = FALSE;
    if (!IsProcessInJob(process.get(), job.get(), &in_job))
        win_check(false, "IsProcessInJob");
    if (!in_job && !AssignProcessToJobObject(job.get(), process.get()))
        win_check(false, "AssignProcessToJobObject");
    Handle process_token;
    if (!OpenProcessToken(process.get(), TOKEN_QUERY, process_token.address()))
        win_check(false, "OpenProcessToken payload");
    verify_low_integrity(process_token.get());
    verify_appcontainer(process_token.get(), state.package_sid());
    process_token.reset();
    restore_payload_environment(process.get(), payload_environment);
    query_policy(process.get(), result, context.profile);
    auto trace_profile = context.profile;
    trace_profile.child_policy = child_attribute;
    SecurityTraceSubscription trace(pi.dwProcessId, trace_profile, win32k, result);
    input.read.reset();
    output.write.reset();
    errors.write.reset();
    std::unique_ptr<std::thread> writer;
    if (context.stdin_data.empty())
        input.write.reset();
    else
        writer = std::make_unique<std::thread>([&]() {
            std::size_t offset = 0;
            while (offset < context.stdin_data.size()) {
                DWORD amount = static_cast<DWORD>(std::min<std::size_t>(4096, context.stdin_data.size() - offset));
                DWORD written = 0;
                if (!WriteFile(input.write.get(), context.stdin_data.data() + offset, amount, &written, nullptr) ||
                    !written)
                    break;
                offset += written;
            }
            input.write.reset();
        });
    struct WriterGuard {
        std::unique_ptr<std::thread> &thread;
        HANDLE job;
        ~WriterGuard() {
            if (thread && thread->joinable()) {
                // An exception can leave the child running while stdin is blocked; kill the job before joining.
                TerminateJobObject(job, 1);
                thread->join();
            }
        }
    } guard{writer, job.get()};
    if (ResumeThread(thread.get()) == static_cast<DWORD>(-1)) {
        auto code = GetLastError();
        TerminateJobObject(job.get(), 1);
        throw Error(process_error("ResumeThread", code));
    }
    bool zero = false, exited = false, out_closed = false, err_closed = false;
    std::uint64_t total = 0;
    DWORD exit_code = 0;
    bool terminated = false;
    auto terminate = [&]() {
        if (!terminated) {
            if (!TerminateJobObject(job.get(), 1))
                warn(result, process_error("TerminateJobObject", GetLastError()));
            terminated = true;
        }
    };
    while (true) {
        capture(output.read.get(), result.stdout_stream, total, context.profile.output_bytes, result, out_closed);
        capture(errors.read.get(), result.stderr_stream, total, context.profile.output_bytes, result, err_closed);
        if (context.cancelled && context.cancelled->load())
            set_reason(result, Reason::Cancelled);
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
        if (elapsed >= static_cast<long long>(context.profile.timeout_ms))
            set_reason(result, Reason::Timeout);
        if (result.reason != Reason::Exit)
            terminate();
        drain_job(iocp.get(), job.get(), pi.dwProcessId, result, zero, trace);
        if (result.reason != Reason::Exit)
            terminate();
        if (!exited && WaitForSingleObject(process.get(), 0) == WAIT_OBJECT_0) {
            exited = true;
            if (!GetExitCodeProcess(process.get(), &exit_code))
                win_check(false, "GetExitCodeProcess");
            map_exit(result, exit_code, pi.dwProcessId);
        }
        if (exited && zero)
            break;
        if (exited) {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION basic{};
            if (QueryInformationJobObject(job.get(), JobObjectBasicAccountingInformation, &basic, sizeof(basic),
                                          nullptr) &&
                basic.ActiveProcesses == 0) {
                zero = true;
                break;
            }
        }
        HANDLE waits[2] = {process.get(), iocp.get()};
        auto wait = exited ? WaitForSingleObject(iocp.get(), 50) : WaitForMultipleObjects(2, waits, FALSE, 50);
        if (wait == WAIT_FAILED)
            win_check(false, "WaitForMultipleObjects watchdog");
    }
    capture(output.read.get(), result.stdout_stream, total, context.profile.output_bytes, result, out_closed);
    capture(errors.read.get(), result.stderr_stream, total, context.profile.output_bytes, result, err_closed);
    if (result.reason == Reason::OutputLimit && !terminated)
        terminate();
    if (!exited) {
        WaitForSingleObject(process.get(), 5000);
        if (GetExitCodeProcess(process.get(), &exit_code))
            map_exit(result, exit_code, pi.dwProcessId);
    }
    metrics(job.get(), process.get(), result);
    result.metrics.wall_ms =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count());
    if (writer && writer->joinable())
        writer->join();
    input.write.reset();
    output.read.reset();
    errors.read.reset();
    process_guard.armed = false;
    thread.reset();
    process.reset();
}

} // namespace sandbox::detail
#endif
