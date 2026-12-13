#ifdef _WIN32
#include "sandbox/sandbox.hpp"
#include "../internal.hpp"
#include "windows_internal.hpp"

#include <algorithm>
#include <cwctype>
#include <filesystem>
#include <map>
#include <set>
#include <thread>

#include <lm.h>

namespace sandbox::detail {
namespace {
std::wstring lower(std::wstring value) {
    for (auto &c : value)
        c = static_cast<wchar_t>(towlower(c));
    return value;
}
bool under(const std::wstring &value, const std::wstring &root) {
    auto a = lower(value);
    auto b = lower(root);
    if (a.size() < b.size() || a.compare(0, b.size(), b) != 0)
        return false;
    return a.size() == b.size() || a[b.size()] == L'\\';
}
std::wstring canonical(const std::wstring &path) {
    Handle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE)
        return {};
    std::wstring out(32768, L'\0');
    DWORD n = GetFinalPathNameByHandleW(file.get(), out.data(), static_cast<DWORD>(out.size()),
                                        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!n || n >= out.size())
        return {};
    out.resize(n);
    if (out.rfind(L"\\\\?\\", 0) == 0)
        out.erase(0, 4);
    return out;
}
bool reparse_in_path(std::wstring path) {
    while (!path.empty()) {
        auto attrs = GetFileAttributesW(path.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
            return true;
        auto pos = path.find_last_of(L'\\');
        if (pos == std::wstring::npos || pos == 2)
            break;
        path.resize(pos);
    }
    return false;
}
void clear_readonly(const std::filesystem::path &path) {
    std::error_code ec;
    auto status = std::filesystem::symlink_status(path, ec);
    auto attrs = GetFileAttributesW(path.wstring().c_str());
    if (std::filesystem::is_symlink(status) ||
        (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)))
        return;
    if (std::filesystem::is_directory(status)) {
        for (const auto &entry : std::filesystem::directory_iterator(path, ec))
            clear_readonly(entry.path());
    }
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY))
        SetFileAttributesW(path.wstring().c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
}
} // namespace

std::string process_error(const std::string &operation, unsigned long code) {
    wchar_t *buffer = nullptr;
    auto n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                            nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), reinterpret_cast<LPWSTR>(&buffer),
                            0, nullptr);
    std::wstring text = n && buffer ? std::wstring(buffer, n) : L"unknown Windows error";
    if (buffer)
        LocalFree(buffer);
    while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n'))
        text.pop_back();
    return operation + ": " + std::to_string(code) + " " + utf8_from_wide(text);
}
void win_check(bool value, const std::string &operation) {
    if (!value)
        throw Error(process_error(operation, GetLastError()));
}
void enable_privilege(const wchar_t *name) {
    Handle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, token.address()))
        win_check(false, "OpenProcessToken");
    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueW(nullptr, name, &privileges.Privileges[0].Luid))
        win_check(false, "LookupPrivilegeValue");
    if (!AdjustTokenPrivileges(token.get(), FALSE, &privileges, 0, nullptr, nullptr))
        win_check(false, "AdjustTokenPrivileges");
    auto code = GetLastError();
    if (code == ERROR_NOT_ALL_ASSIGNED)
        throw Error(process_error("privilege not assigned: " + utf8_from_wide(name), code));
}
std::string sid_string(PSID sid) {
    LPWSTR raw = nullptr;
    if (!ConvertSidToStringSidW(sid, &raw))
        win_check(false, "ConvertSidToStringSid");
    LocalMemory memory(raw);
    return utf8_from_wide(raw);
}
std::vector<unsigned char> sid_bytes(const std::string &sid) {
    PSID raw = nullptr;
    if (!ConvertStringSidToSidW(wide_from_utf8(sid).c_str(), &raw))
        win_check(false, "ConvertStringSidToSid");
    LocalMemory memory(raw);
    auto length = GetLengthSid(raw);
    if (!length)
        throw Error("invalid SID");
    auto begin = static_cast<unsigned char *>(raw);
    return std::vector<unsigned char>(begin, begin + length);
}
std::string account_sid(const std::string &name) {
    auto wide = wide_from_utf8(name);
    DWORD size = 0, domain_size = 0;
    SID_NAME_USE use{};
    LookupAccountNameW(nullptr, wide.c_str(), nullptr, &size, nullptr, &domain_size, &use);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        win_check(false, "LookupAccountName");
    std::vector<unsigned char> sid(size);
    std::wstring domain(domain_size, L'\0');
    if (!LookupAccountNameW(nullptr, wide.c_str(), sid.data(), &size, domain.data(), &domain_size, &use))
        win_check(false, "LookupAccountName");
    return sid_string(sid.data());
}
std::wstring security_descriptor_admin() {
    return L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
}
std::wstring security_descriptor(const std::string &sid, bool pipe, bool directory, bool traverse_only) {
    std::wstring base = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    if (directory)
        base = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    if (!sid.empty()) {
        if (traverse_only)
            base += L"(A;;0x1000a0;;;" + wide_from_utf8(sid) + L")";
        else if (pipe)
            base += L"(A;;GA;;;" + wide_from_utf8(sid) + L")";
        else if (directory)
            base += L"(A;OICI;0x1301bf;;;" + wide_from_utf8(sid) + L")";
        else
            base += L"(A;;0x1301bf;;;" + wide_from_utf8(sid) + L")";
    }
    if (directory)
        base += L"S:(ML;OICI;NW;;;LW)";
    else if (pipe)
        base += L"S:(ML;;NW;;;LW)";
    else
        base += L"S:(ML;;NW;;;LW)";
    return base;
}
void secure_named_object(const std::wstring &path, const std::wstring &sddl, bool file) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        win_check(false, "ConvertStringSecurityDescriptorToSecurityDescriptor");
    LocalMemory memory(descriptor);
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr, sacl = nullptr;
    if (!GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted))
        win_check(false, "GetSecurityDescriptorDacl");
    if (!GetSecurityDescriptorSacl(descriptor, &present, &sacl, &defaulted))
        win_check(false, "GetSecurityDescriptorSacl");
    SECURITY_INFORMATION flags = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    if (sacl) {
        enable_privilege(SE_SECURITY_NAME);
        flags |= LABEL_SECURITY_INFORMATION;
    }
    (void)file;
    auto writable = path;
    auto code = SetNamedSecurityInfoW(writable.data(), SE_FILE_OBJECT, flags, nullptr, nullptr, dacl, sacl);
    if (code != ERROR_SUCCESS)
        throw Error(process_error("SetNamedSecurityInfo", code));
}
void secure_handle(HANDLE handle, const std::wstring &sddl) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        win_check(false, "ConvertStringSecurityDescriptorToSecurityDescriptor");
    LocalMemory memory(descriptor);
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr, sacl = nullptr;
    if (!GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted))
        win_check(false, "GetSecurityDescriptorDacl");
    if (!GetSecurityDescriptorSacl(descriptor, &present, &sacl, &defaulted))
        win_check(false, "GetSecurityDescriptorSacl");
    SECURITY_INFORMATION flags = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    if (sacl) {
        enable_privilege(SE_SECURITY_NAME);
        flags |= LABEL_SECURITY_INFORMATION;
    }
    auto code = SetSecurityInfo(handle, SE_KERNEL_OBJECT, flags, nullptr, nullptr, dacl, sacl);
    if (code != ERROR_SUCCESS)
        throw Error(process_error("SetSecurityInfo", code));
}
std::string validate_command_path(const std::string &command, const std::vector<std::string> &roots,
                                  bool linux_development) {
    if (linux_development)
        throw Error("invalid backend");
    auto input = wide_from_utf8(command);
    bool device = input.size() >= 4 && input[0] == L'\\' && input[1] == L'\\' &&
                  (input[2] == L'?' || input[2] == L'.') && input[3] == L'\\';
    if (input.empty() || device || input.find(L"\\\\") == 0 || input.find(L"//") == 0)
        throw Error("UNC and device paths are not allowed");
    for (wchar_t c : input)
        if (c < 32 || c == L'<' || c == L'>' || c == L'|' || c == L'?' || c == L'*' || c == L'"')
            throw Error("invalid character in command path");
    std::filesystem::path path(input);
    for (const auto &part : path)
        if (part == L"..")
            throw Error("path traversal is not allowed");
    if (input.find(L':', input.size() > 1 && input[1] == L':' ? 2 : 0) != std::wstring::npos)
        throw Error("alternate data streams are not allowed");
    if (lower(path.extension().wstring()) != L".exe")
        throw Error("only .exe files are allowed");
    std::vector<std::wstring> candidates;
    if (path.is_absolute())
        candidates.push_back(path.wstring());
    else if (path.has_parent_path())
        throw Error("relative paths with directories are not allowed; use an absolute path");
    else
        for (const auto &root : roots)
            candidates.push_back((std::filesystem::path(wide_from_utf8(root)) / path).wstring());
    for (const auto &candidate : candidates) {
        if (reparse_in_path(candidate))
            continue;
        auto real = canonical(candidate);
        if (real.empty())
            continue;
        auto attrs = GetFileAttributesW(real.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY))
            continue;
        for (const auto &root : roots) {
            auto root_real = canonical(wide_from_utf8(root));
            if (!root_real.empty() && under(real, root_real))
                return utf8_from_wide(real);
        }
    }
    throw Error("executable does not exist or is outside allowed roots");
}
void prepare_run_directory(const std::filesystem::path &root, const std::string &identity, bool separate_identity) {
    if (!is_valid_run_id(path_string(root.filename())))
        throw Error("invalid run directory");
    auto wide = root.wstring();
    if (GetFileAttributesW(wide.c_str()) != INVALID_FILE_ATTRIBUTES)
        throw Error("run directory already exists");
    std::error_code ec;
    std::filesystem::create_directories(root, ec);
    if (ec)
        throw Error("cannot create run directory: " + ec.message());
    auto sid = separate_identity ? account_sid(identity) : std::string("S-1-5-32-545");
    try {
        auto root_descriptor =
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;" + wide_from_utf8(sid) + L")S:(ML;OICI;NW;;;LW)";
        secure_named_object(wide, root_descriptor);
        for (const auto *sub : {L"work", L"tmp", L"out"}) {
            auto dir = root / sub;
            std::filesystem::create_directory(dir, ec);
            if (ec)
                throw Error("cannot create run subdirectory: " + ec.message());
            if (std::wstring(sub) == L"work") {
                auto work_descriptor = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x12017f;;;" + wide_from_utf8(sid) +
                                       L")(A;OICIIO;0x1301bf;;;" + wide_from_utf8(sid) + L")S:(ML;OICI;NW;;;LW)";
                secure_named_object(dir.wstring(), work_descriptor);
            } else if (std::wstring(sub) == L"out")
                secure_named_object(dir.wstring(), L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)S:(ML;OICI;NW;;;LW)");
            else
                secure_named_object(dir.wstring(), security_descriptor(sid, false, true));
        }
    } catch (...) {
        std::error_code ignored;
        std::filesystem::remove_all(root, ignored);
        throw;
    }
}
void cleanup_run_directory(const std::filesystem::path &root) {
    if (root.empty() || !is_valid_run_id(path_string(root.filename())))
        throw Error("refusing to clean invalid run directory");
    std::error_code ec;
    if (!std::filesystem::exists(root, ec))
        return;
    clear_readonly(root);
    for (int i = 0; i < 3; ++i) {
        ec.clear();
        std::filesystem::remove_all(root, ec);
        if (!ec)
            return;
        if (i < 2)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (MoveFileExW(root.wstring().c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT))
        throw Error("cleanup deferred until reboot: " + ec.message());
    throw Error("cleanup failed: " + ec.message());
}
std::string copy_payload(const std::string &executable, const std::filesystem::path &work, const std::string &sid) {
    auto source = std::filesystem::path(wide_from_utf8(executable));
    wchar_t directory[32768];
    auto length = GetWindowsDirectoryW(directory, 32768);
    if (!length || length >= 32768)
        throw Error("GetWindowsDirectory failed");
    std::wstring system_root(directory);
    if (under(source.wstring(), system_root))
        return executable;
    auto image_descriptor = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;" + wide_from_utf8(sid) + L")S:(ML;;NW;;;ME)";
    auto destination = work / source.filename();
    std::error_code ec;
    auto source_size = std::filesystem::file_size(source, ec);
    if (ec || source_size > 128ULL * 1024 * 1024)
        throw Error("payload exceeds 128 MiB or cannot be read");
    if (!CopyFileW(source.wstring().c_str(), destination.wstring().c_str(), TRUE))
        win_check(false, "CopyFile payload");
    secure_named_object(destination.wstring(), image_descriptor, true);
    std::uint64_t copied = source_size;
    for (const auto &entry : std::filesystem::directory_iterator(source.parent_path(), ec)) {
        if (ec)
            break;
        auto attrs = GetFileAttributesW(entry.path().wstring().c_str());
        if (lower(entry.path().extension().wstring()) != L".dll" || entry.is_symlink(ec) ||
            (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) || !entry.is_regular_file(ec))
            continue;
        auto target = work / entry.path().filename();
        if (std::filesystem::exists(target))
            continue;
        auto size = entry.file_size(ec);
        if (ec || copied + size > 256ULL * 1024 * 1024)
            throw Error("payload dependencies exceed 256 MiB");
        copied += size;
        if (!CopyFileW(entry.path().wstring().c_str(), target.wstring().c_str(), TRUE))
            win_check(false, "CopyFile dependency");
        secure_named_object(target.wstring(), image_descriptor, true);
    }
    return utf8_from_wide(destination.wstring());
}
std::wstring windows_command_line(const std::string &executable, const std::vector<std::string> &args) {
    std::wstring line = wide_from_utf8(quote_argument(executable));
    for (const auto &arg : args) {
        line += L' ';
        line += wide_from_utf8(quote_argument(arg));
    }
    if (line.size() >= 32767)
        throw Error("Windows command line exceeds 32767 characters");
    return line;
}
std::wstring environment_block(const LaunchContext &context, const std::string &identity) {
    wchar_t system[32768];
    auto length = GetWindowsDirectoryW(system, 32768);
    if (!length || length >= 32768)
        throw Error("GetWindowsDirectory failed");
    std::wstring system_root(system);
    std::wstring profile = wide_from_utf8(service_data_root()) + L"\\profile";
    std::wstring work = (context.run_root / L"work").wstring();
    std::wstring tmp = (context.run_root / L"tmp").wstring();
    std::map<std::wstring, std::wstring> env{{L"PATH", system_root + L"\\System32;" + system_root},
                                             {L"SystemRoot", system_root},
                                             {L"WINDIR", system_root},
                                             {L"COMSPEC", system_root + L"\\System32\\cmd.exe"},
                                             {L"PATHEXT", L".COM;.EXE;.BAT;.CMD"},
                                             {L"TEMP", tmp},
                                             {L"TMP", tmp},
                                             {L"HOME", work},
                                             {L"USERPROFILE", profile},
                                             {L"APPDATA", profile},
                                             {L"LOCALAPPDATA", profile},
                                             {L"USERNAME", wide_from_utf8(identity)},
                                             {L"SANDBOX_RUN_ID", wide_from_utf8(context.run_id)},
                                             {L"SANDBOX_PROFILE", wide_from_utf8(context.profile.name)}};
    std::wstring block;
    for (const auto &entry : env) {
        block += entry.first;
        block += L'=';
        block += entry.second;
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

} // namespace sandbox::detail
#endif
