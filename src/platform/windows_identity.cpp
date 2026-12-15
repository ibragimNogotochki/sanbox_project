#ifdef _WIN32
#include "sandbox/sandbox.hpp"
#include "../internal.hpp"
#include "windows_internal.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <set>
#include <vector>

#include <bcrypt.h>
#include <dpapi.h>
#include <lm.h>
#include <ntsecapi.h>

namespace sandbox::detail {
namespace {
std::string secret_path(const std::string &name) {
    return path_string(path_from_utf8(service_data_root()) / (name + ".identity"));
}
std::string group_name() {
    return "SandboxRunnerClients";
}
std::string identity_group_name(const std::string &identity) {
    return "SandboxRunnerIdentity-" + identity;
}
void nt_check(NTSTATUS status, const std::string &operation) {
    if (status != 0)
        throw Error(process_error(operation, LsaNtStatusToWinError(status)));
}
void net_check(NET_API_STATUS status, const std::string &operation) {
    if (status != NERR_Success)
        throw Error(process_error(operation, status));
}
std::wstring computer_name() {
    wchar_t buffer[256];
    DWORD n = 256;
    if (!GetComputerNameW(buffer, &n))
        win_check(false, "GetComputerName");
    return std::wstring(buffer, n);
}
std::string local_group_sid(const std::string &name) {
    auto qualified = computer_name() + L"\\" + wide_from_utf8(name);
    DWORD size = 0, domain_size = 0;
    SID_NAME_USE use{};
    LookupAccountNameW(nullptr, qualified.c_str(), nullptr, &size, nullptr, &domain_size, &use);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        win_check(false, "LookupAccountName " + name);
    std::vector<unsigned char> sid(size);
    std::wstring domain(domain_size, L'\0');
    if (!LookupAccountNameW(nullptr, qualified.c_str(), sid.data(), &size, domain.data(), &domain_size, &use))
        win_check(false, "LookupAccountName " + name);
    if (use != SidTypeAlias && use != SidTypeGroup && use != SidTypeWellKnownGroup)
        throw Error(name + " is not a local group");
    return sid_string(sid.data());
}
std::wstring alias_name(const std::string &sid) {
    auto bytes = sid_bytes(sid);
    DWORD name_size = 0, domain_size = 0;
    SID_NAME_USE use{};
    LookupAccountSidW(nullptr, bytes.data(), nullptr, &name_size, nullptr, &domain_size, &use);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        win_check(false, "LookupAccountSid");
    std::wstring name(name_size, L'\0'), domain(domain_size, L'\0');
    if (!LookupAccountSidW(nullptr, bytes.data(), name.data(), &name_size, domain.data(), &domain_size, &use))
        win_check(false, "LookupAccountSid");
    return name;
}
void add_group(const std::string &name, const std::wstring &comment_text) {
    LOCALGROUP_INFO_1 info{};
    std::wstring wide = wide_from_utf8(name);
    std::wstring comment = comment_text;
    info.lgrpi1_name = wide.data();
    info.lgrpi1_comment = comment.data();
    DWORD parameter = 0;
    auto status = NetLocalGroupAdd(nullptr, 1, reinterpret_cast<LPBYTE>(&info), &parameter);
    if (status != NERR_Success && status != NERR_GroupExists && status != ERROR_ALIAS_EXISTS)
        net_check(status, "NetLocalGroupAdd");
}
void add_user_to_group(const std::string &name, const std::wstring &group) {
    auto full = computer_name() + L"\\" + wide_from_utf8(name);
    LOCALGROUP_MEMBERS_INFO_3 member{};
    member.lgrmi3_domainandname = full.data();
    auto status = NetLocalGroupAddMembers(nullptr, group.c_str(), 3, reinterpret_cast<LPBYTE>(&member), 1);
    if (status != NERR_Success && status != ERROR_MEMBER_IN_ALIAS && status != 1320)
        net_check(status, "NetLocalGroupAddMembers");
}
void rights(const std::string &sid) {
    LSA_OBJECT_ATTRIBUTES attributes{};
    attributes.Length = sizeof(attributes);
    LSA_HANDLE policy = nullptr;
    nt_check(LsaOpenPolicy(nullptr, &attributes, POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT, &policy),
             "LsaOpenPolicy");
    struct Policy {
        LSA_HANDLE h;
        ~Policy() {
            if (h)
                LsaClose(h);
        }
    } guard{policy};
    auto bytes = sid_bytes(sid);
    auto add = [&](const wchar_t *value) {
        auto len = static_cast<USHORT>(wcslen(value) * sizeof(wchar_t));
        LSA_UNICODE_STRING right{};
        right.Buffer = const_cast<PWSTR>(value);
        right.Length = len;
        right.MaximumLength = len;
        nt_check(LsaAddAccountRights(policy, bytes.data(), &right, 1), "LsaAddAccountRights");
    };
    add(L"SeDenyInteractiveLogonRight");
    add(L"SeDenyRemoteInteractiveLogonRight");
    add(L"SeDenyNetworkLogonRight");
    add(L"SeBatchLogonRight");
}
SecureString generate_password() {
    std::vector<unsigned char> bytes(32);
    auto status =
        BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status != 0)
        throw Error("BCryptGenRandom failed: " + std::to_string(status));
    SecureString password;
    password.value = L"Sb!1";
    static const wchar_t hex[] = L"0123456789abcdef";
    for (auto byte : bytes) {
        password.value.push_back(hex[byte >> 4]);
        password.value.push_back(hex[byte & 15]);
    }
    SecureZeroMemory(bytes.data(), bytes.size());
    return password;
}
void store_password(const std::string &name, const SecureString &password) {
    std::string bytes;
    for (wchar_t c : password.value) {
        bytes.push_back(static_cast<char>(c & 255));
        bytes.push_back(static_cast<char>((c >> 8) & 255));
    }
    DATA_BLOB in{};
    in.cbData = static_cast<DWORD>(bytes.size());
    in.pbData = reinterpret_cast<BYTE *>(bytes.data());
    DATA_BLOB out{};
    if (!CryptProtectData(&in, L"SandboxRunner identity", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out))
        win_check(false, "CryptProtectData");
    LocalMemory memory(out.pbData);
    std::string blob(reinterpret_cast<char *>(out.pbData), out.cbData);
    SecureZeroMemory(bytes.data(), bytes.size());
    auto path = secret_path(name);
    std::ofstream file(path_from_utf8(path), std::ios::binary | std::ios::trunc);
    if (!file)
        throw Error("cannot write identity secret");
    file.write(blob.data(), static_cast<std::streamsize>(blob.size()));
    if (!file)
        throw Error("cannot write identity secret");
    file.close();
    secure_named_object(wide_from_utf8(path), security_descriptor_admin(), true);
}
SecureString load_password(const std::string &name) {
    auto blob = read_file(secret_path(name), 65536);
    DATA_BLOB in{};
    in.cbData = static_cast<DWORD>(blob.size());
    in.pbData = reinterpret_cast<BYTE *>(blob.data());
    DATA_BLOB out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out))
        win_check(false, "CryptUnprotectData");
    LocalMemory memory(out.pbData);
    if (out.cbData % 2 || out.cbData > 512) {
        SecureZeroMemory(out.pbData, out.cbData);
        throw Error("invalid identity secret");
    }
    SecureString password;
    for (DWORD i = 0; i < out.cbData; i += 2)
        password.value.push_back(static_cast<wchar_t>(out.pbData[i] | (static_cast<unsigned>(out.pbData[i + 1]) << 8)));
    SecureZeroMemory(out.pbData, out.cbData);
    return password;
}
void create_data_dirs(const std::string &sid, const std::string &group) {
    auto root = path_from_utf8(service_data_root());
    std::error_code ec;
    std::filesystem::create_directories(root, ec);
    if (ec)
        throw Error("cannot create service data root: " + ec.message());
    auto identity_access = L"(A;;0x1200a9;;;" + wide_from_utf8(sid) + L")(A;;0x1200a9;;;" +
                           wide_from_utf8(group) + L")";
    auto traversal_descriptor = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + identity_access +
                                L"(A;;0x1000a0;;;S-1-15-2-1)S:(ML;;NW;;;LW)";
    secure_named_object(root.wstring(), traversal_descriptor);
    for (const auto *name : {L"runs", L"payloads", L"profile", L"state"}) {
        auto path = root / name;
        std::filesystem::create_directories(path, ec);
        if (ec)
            throw Error("cannot create service data directory: " + ec.message());
        if (std::wstring(name) == L"runs")
            secure_named_object(path.wstring(), traversal_descriptor);
        else
            secure_named_object(path.wstring(), security_descriptor_admin());
    }
}
} // namespace

std::string client_group_sid() {
    return local_group_sid(group_name());
}
std::string execution_group_sid(const std::string &identity) {
    return local_group_sid(identity_group_name(identity));
}

WindowsIdentity ensure_identity(const std::string &name, bool create) {
    if (create)
        provision_identity(name);
    auto sid = account_sid(name);
    if (!std::filesystem::exists(path_from_utf8(secret_path(name))))
        throw Error("sandbox identity secret is missing; run SandboxService.exe --setup as administrator");
    if (!create && is_system()) {
        try {
            execution_group_sid(name);
        } catch (const Error &) {
            // Upgrade an existing installation without requiring recreation of the account or secret.
            auto group = identity_group_name(name);
            add_group(group, L"SandboxRunner execution identity");
            add_user_to_group(name, wide_from_utf8(group));
        }
    }
    return {name, sid};
}
void provision_identity(const std::string &name) {
    if (name.empty() || name.size() > 20)
        throw Error("invalid identity name");
    auto wide = wide_from_utf8(name);
    LPBYTE raw = nullptr;
    auto status = NetUserGetInfo(nullptr, wide.c_str(), 1, &raw);
    bool exists = status == NERR_Success;
    if (raw)
        NetApiBufferFree(raw);
    if (status != NERR_Success && status != NERR_UserNotFound)
        net_check(status, "NetUserGetInfo");
    auto path = secret_path(name);
    if (exists && !std::filesystem::exists(path_from_utf8(path)))
        throw Error("account already exists but identity secret is missing; refusing to reset an existing account");
    SecureString password;
    if (!exists) {
        password = generate_password();
        USER_INFO_1 info{};
        info.usri1_name = wide.data();
        info.usri1_password = password.value.data();
        info.usri1_priv = USER_PRIV_USER;
        info.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;
        std::wstring comment = L"SandboxRunner isolated execution identity";
        info.usri1_comment = comment.data();
        DWORD parameter = 0;
        net_check(NetUserAdd(nullptr, 1, reinterpret_cast<LPBYTE>(&info), &parameter), "NetUserAdd");
    }
    auto sid = account_sid(name);
    auto execution_group = identity_group_name(name);
    add_group(execution_group, L"SandboxRunner execution identity");
    add_user_to_group(name, wide_from_utf8(execution_group));
    create_data_dirs(sid, execution_group_sid(name));
    if (!exists)
        store_password(name, password);
    add_user_to_group(name, alias_name("S-1-5-32-545"));
    rights(sid);
    add_group(group_name(), L"Authorized SandboxRunner pipe clients");
    HKEY key = nullptr;
    auto registry = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                                    L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\SandboxRunner", 0,
                                    nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr);
    if (registry == ERROR_SUCCESS) {
        const wchar_t *message_file = L"%SystemRoot%\\System32\\eventcreate.exe";
        DWORD types = EVENTLOG_ERROR_TYPE | EVENTLOG_WARNING_TYPE | EVENTLOG_INFORMATION_TYPE;
        RegSetValueExW(key, L"EventMessageFile", 0, REG_EXPAND_SZ, reinterpret_cast<const BYTE *>(message_file),
                       static_cast<DWORD>((wcslen(message_file) + 1) * sizeof(wchar_t)));
        RegSetValueExW(key, L"TypesSupported", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&types), sizeof(types));
        RegCloseKey(key);
    }
}

Handle identity_logon(const std::string &name) {
    ensure_identity(name, false);
    auto password = load_password(name);
    Handle logon;
    if (!LogonUserW(wide_from_utf8(name).c_str(), L".", password.value.data(), LOGON32_LOGON_BATCH,
                    LOGON32_PROVIDER_DEFAULT, logon.address()))
        win_check(false, "LogonUser (batch)");
    return logon;
}
Handle restricted_token(const RunnerConfig &config, HANDLE logon, const std::string &package,
                        std::string &warning) {
    Handle primary;
    std::string identity_sid;
    std::string group_sid;
    if (config.require_identity && !config.allow_system_token) {
        auto identity = ensure_identity(config.identity, false);
        identity_sid = identity.sid;
        group_sid = execution_group_sid(config.identity);
        Handle owned;
        if (!logon) {
            owned = identity_logon(config.identity);
            logon = owned.get();
        }
        HANDLE duplicated = nullptr;
        if (!DuplicateTokenEx(logon, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &duplicated))
            win_check(false, "DuplicateTokenEx");
        primary.reset(duplicated);
    } else {
        if (!config.allow_system_token || !is_system())
            throw Error("SYSTEM-token fallback requires LocalSystem and explicit allow_system_token=true");
        HANDLE duplicated = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(),
                              TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &duplicated))
            win_check(false, "OpenProcessToken");
        Handle current(duplicated);
        if (!DuplicateTokenEx(current.get(), MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary,
                              &duplicated))
            win_check(false, "DuplicateTokenEx");
        primary.reset(duplicated);
    }
    std::vector<std::string> values{identity_sid, group_sid, package, "S-1-15-2-1", "S-1-1-0", "S-1-5-11",
                                     "S-1-5-32-545"};
    std::vector<LUID_AND_ATTRIBUTES> privileges;
    for (const auto *name : {L"SeDebugPrivilege", L"SeRestorePrivilege", L"SeBackupPrivilege", L"SeLoadDriverPrivilege",
                             L"SeTcbPrivilege", L"SeSecurityPrivilege", L"SeTakeOwnershipPrivilege"}) {
        LUID luid{};
        if (LookupPrivilegeValueW(nullptr, name, &luid))
            privileges.push_back({luid, 0});
    }
    HANDLE restricted = nullptr;
    DWORD last = ERROR_SUCCESS;
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (attempt == 1)
            values.erase(std::remove(values.begin(), values.end(), "S-1-15-2-1"), values.end());
        if (attempt == 2)
            values.erase(std::remove(values.begin(), values.end(), package), values.end());
        if (attempt == 3)
            values.erase(std::remove(values.begin(), values.end(), group_sid), values.end());
        std::vector<std::vector<unsigned char>> restricted_sids;
        restricted_sids.reserve(values.size());
        std::vector<SID_AND_ATTRIBUTES> restricting;
        std::set<std::string> seen;
        for (const auto &value : values) {
            if (value.empty() || !seen.insert(value).second)
                continue;
            restricted_sids.push_back(sid_bytes(value));
            SID_AND_ATTRIBUTES entry{};
            entry.Sid = restricted_sids.back().data();
            restricting.push_back(entry);
        }
        if (CreateRestrictedToken(primary.get(), DISABLE_MAX_PRIVILEGE | LUA_TOKEN, 0, nullptr,
                                   static_cast<DWORD>(privileges.size()), privileges.empty() ? nullptr : privileges.data(),
                                   static_cast<DWORD>(restricting.size()), restricting.data(), &restricted)) {
            if (attempt)
                warning = "CreateRestrictedToken rejected optional restricting SIDs (87); fallback=" + std::to_string(attempt);
            break;
        }
        last = GetLastError();
        if (last != ERROR_INVALID_PARAMETER)
            break;
    }
    if (!restricted)
        throw Error(process_error("CreateRestrictedToken", last ? last : ERROR_GEN_FAILURE));
    Handle token(restricted);
    auto low = sid_bytes("S-1-16-4096");
    std::vector<unsigned char> label_buffer(sizeof(TOKEN_MANDATORY_LABEL) + low.size());
    auto label = reinterpret_cast<TOKEN_MANDATORY_LABEL *>(label_buffer.data());
    label->Label.Sid = label_buffer.data() + sizeof(TOKEN_MANDATORY_LABEL);
    label->Label.Attributes = SE_GROUP_INTEGRITY;
    std::copy(low.begin(), low.end(),
              label_buffer.begin() + static_cast<std::ptrdiff_t>(sizeof(TOKEN_MANDATORY_LABEL)));
    if (!SetTokenInformation(token.get(), TokenIntegrityLevel, label_buffer.data(),
                             static_cast<DWORD>(label_buffer.size())))
        win_check(false, "SetTokenInformation Low IL");
    verify_low_integrity(token.get());
    return token;
}
void verify_low_integrity(HANDLE token) {
    DWORD size = 0;
    GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        win_check(false, "GetTokenInformation Low IL");
    std::vector<unsigned char> buffer(size);
    if (!GetTokenInformation(token, TokenIntegrityLevel, buffer.data(), size, &size))
        win_check(false, "GetTokenInformation Low IL");
    auto label = reinterpret_cast<TOKEN_MANDATORY_LABEL *>(buffer.data());
    if (sid_string(label->Label.Sid) != "S-1-16-4096")
        throw Error("Low integrity level was not applied");
}
bool is_system() {
    Handle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token.address()))
        return false;
    DWORD size = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    if (!size)
        return false;
    std::vector<unsigned char> buffer(size);
    if (!GetTokenInformation(token.get(), TokenUser, buffer.data(), size, &size))
        return false;
    return sid_string(reinterpret_cast<TOKEN_USER *>(buffer.data())->User.Sid) == "S-1-5-18";
}

} // namespace sandbox::detail
#endif
