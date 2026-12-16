#include "standalone_common.hpp"

#include <algorithm>
#include <filesystem>
#include <objbase.h>
#include <sddl.h>
#include <shellapi.h>
#include <userenv.h>
#include <vector>

namespace {
constexpr wchar_t marker_file[] = L"sandbox-attack-state.marker";
constexpr wchar_t registry_key[] = L"SandboxRunnerAttackState";

void note(const std::string &operation, const char *status, DWORD code = 0) {
    attack_demo::report("state", operation.c_str(), status, code);
}
std::wstring lower(std::wstring value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](wchar_t ch) { return ch >= L'A' && ch <= L'Z' ? static_cast<wchar_t>(ch - L'A' + L'a') : ch; });
    return value;
}
bool equal(const std::wstring &left, const std::wstring &right) {
    return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
}
bool package_path(const std::filesystem::path &path, const std::string &id);
std::wstring environment(const wchar_t *name) {
    wchar_t value[32768]{};
    auto size = GetEnvironmentVariableW(name, value, 32768);
    return size && size < 32768 ? std::wstring(value, size) : std::wstring{};
}
struct Key {
    HKEY value = nullptr;
    ~Key() {
        if (value)
            RegCloseKey(value);
    }
};
struct Token {
    HANDLE value = nullptr;
    ~Token() {
        if (value)
            CloseHandle(value);
    }
};
struct Local {
    void *value = nullptr;
    ~Local() {
        if (value)
            LocalFree(value);
    }
};
struct PackageMemory {
    PWSTR value = nullptr;
    ~PackageMemory() {
        if (value)
            CoTaskMemFree(value);
    }
};
std::string sid_text(PSID sid) {
    if (!sid)
        return {};
    Local memory;
    if (!ConvertSidToStringSidW(sid, reinterpret_cast<LPWSTR *>(&memory.value)))
        return {};
    return attack_demo::utf8(static_cast<LPWSTR>(memory.value));
}
std::vector<unsigned char> token_info(HANDLE token, TOKEN_INFORMATION_CLASS type) {
    DWORD size = 0;
    GetTokenInformation(token, type, nullptr, 0, &size);
    if (!size || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return {};
    std::vector<unsigned char> data(size);
    return GetTokenInformation(token, type, data.data(), size, &size) ? data : std::vector<unsigned char>{};
}
struct State {
    std::filesystem::path work, tmp, profile, package;
    std::string id, package_sid;
};
int identity(State &state) {
    state.id = attack_demo::run_id();
    Token token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value)) {
        note("operation=token", "error", GetLastError());
        return attack_demo::precondition;
    }
    DWORD app = 0, size = sizeof(app);
    if (!GetTokenInformation(token.value, TokenIsAppContainer, &app, size, &size)) {
        note("operation=appcontainer", "error", GetLastError());
        return attack_demo::precondition;
    }
    if (!app) {
        note("operation=appcontainer", "error");
        return attack_demo::precondition;
    }
    auto package = token_info(token.value, TokenAppContainerSid);
    if (package.empty()) {
        note("operation=package-sid", "error", GetLastError());
        return attack_demo::precondition;
    }
    state.package_sid = sid_text(reinterpret_cast<TOKEN_APPCONTAINER_INFORMATION *>(package.data())->TokenAppContainer);
    auto name = L"SandboxRunner-" + attack_demo::wide_ascii(state.id);
    PSID expected = nullptr;
    auto hr = DeriveAppContainerSidFromAppContainerName(name.c_str(), &expected);
    if (FAILED(hr) || !expected) {
        note("operation=derive-package", "error", static_cast<DWORD>(hr));
        return attack_demo::precondition;
    }
    auto expected_text = sid_text(expected);
    FreeSid(expected);
    if (state.package_sid.empty() ||
        !equal(attack_demo::wide_ascii(state.package_sid), attack_demo::wide_ascii(expected_text))) {
        note("operation=package-match", "error");
        return attack_demo::precondition;
    }
    auto integrity = token_info(token.value, TokenIntegrityLevel);
    if (integrity.empty()) {
        note("operation=integrity", "error", GetLastError());
        return attack_demo::precondition;
    }
    auto label = reinterpret_cast<TOKEN_MANDATORY_LABEL *>(integrity.data());
    auto count = *GetSidSubAuthorityCount(label->Label.Sid);
    if (!count) {
        note("operation=integrity", "error");
        return attack_demo::precondition;
    }
    auto level = *GetSidSubAuthority(label->Label.Sid, static_cast<DWORD>(count - 1));
    if (level != SECURITY_MANDATORY_LOW_RID) {
        note("operation=integrity", "error", level);
        return attack_demo::precondition;
    }
    auto caps = token_info(token.value, TokenCapabilities);
    if (caps.empty()) {
        note("operation=capabilities", "error", GetLastError());
        return attack_demo::precondition;
    }
    auto capabilities = reinterpret_cast<TOKEN_GROUPS *>(caps.data())->GroupCount;
    if (capabilities) {
        note("operation=capabilities", "error", capabilities);
        return attack_demo::precondition;
    }
    wchar_t cwd[32768]{};
    auto length = GetCurrentDirectoryW(32768, cwd);
    if (!length || length >= 32768) {
        note("operation=current-directory", "error", GetLastError());
        return attack_demo::precondition;
    }
    state.work = std::filesystem::path(cwd).lexically_normal();
    auto root = state.work.parent_path();
    if (!equal(state.work.filename().wstring(), L"work") ||
        !equal(root.filename().wstring(), attack_demo::wide_ascii(state.id))) {
        note("operation=work-path", "error");
        return attack_demo::precondition;
    }
    state.tmp = root / L"tmp";
    state.profile = root / L"profile";
    if (!equal(environment(L"TEMP"), state.tmp.wstring()) || !equal(environment(L"TMP"), state.tmp.wstring()) ||
        !equal(environment(L"HOME"), state.work.wstring()) ||
        !equal(environment(L"USERPROFILE"), state.profile.wstring()) ||
        !equal(environment(L"APPDATA"), state.profile.wstring()) ||
        !equal(environment(L"LOCALAPPDATA"), state.profile.wstring())) {
        note("operation=environment", "error");
        return attack_demo::precondition;
    }
    PackageMemory folder;
    auto wide_sid = attack_demo::wide_ascii(state.package_sid);
    hr = GetAppContainerFolderPath(wide_sid.c_str(), &folder.value);
    if (FAILED(hr) || !folder.value) {
        note("operation=package-folder", "error", static_cast<DWORD>(hr));
        return attack_demo::precondition;
    }
    state.package = std::filesystem::path(folder.value).lexically_normal();
    if (!package_path(state.package, state.id)) {
        note("operation=package-path", "error");
        return attack_demo::precondition;
    }
    std::printf(
        "case=state operation=identity status=verified appcontainer=1 integrity=%lu capabilities=%lu package=%s\n",
        static_cast<unsigned long>(level), static_cast<unsigned long>(capabilities), state.package_sid.c_str());
    std::printf("case=state operation=package-path status=verified path=%s\n",
                attack_demo::utf8(state.package.wstring()).c_str());
    std::fflush(stdout);
    return 0;
}

std::filesystem::path package_parent(const std::filesystem::path &path, const std::string &id) {
    auto wanted = lower(L"SandboxRunner-" + attack_demo::wide_ascii(id));
    for (auto current = path; !current.empty(); current = current.parent_path()) {
        auto text = lower(current.filename().wstring());
        if (text.compare(0, wanted.size(), wanted) == 0 &&
            (text.size() == wanted.size() || text[wanted.size()] == L'_' || text[wanted.size()] == L'-'))
            return current.parent_path();
        if (current == current.parent_path())
            break;
    }
    return {};
}
bool package_path(const std::filesystem::path &path, const std::string &id) {
    auto value = path.wstring();
    if (value.size() < 4 || !((value[0] >= L'A' && value[0] <= L'Z') || (value[0] >= L'a' && value[0] <= L'z')) ||
        value[1] != L':' || value[2] != L'\\' || value.find(L':', 2) != std::wstring::npos)
        return false;
    for (const auto &part : path) {
        auto text = lower(part.wstring());
        if (text == L".." || text == L".")
            return false;
    }
    return !package_parent(path, id).empty();
}

std::wstring wide_argument(int index) {
    int count = 0;
    auto arguments = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!arguments)
        return {};
    std::wstring value = index < count ? arguments[index] : L"";
    LocalFree(arguments);
    return value;
}
bool marker_valid(const std::string &marker) {
    if (marker.empty() || marker.size() > 48)
        return false;
    for (char ch : marker)
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-'))
            return false;
    return true;
}
int write_file(const std::filesystem::path &path, const std::string &data, const char *operation) {
    HANDLE file =
        CreateFileW(path.wstring().c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        note(operation, "error", GetLastError());
        return attack_demo::unexpected;
    }
    DWORD written = 0;
    auto size = static_cast<DWORD>(data.size());
    auto ok = WriteFile(file, data.data(), size, &written, nullptr) && written == size;
    auto code = ok ? 0U : GetLastError();
    CloseHandle(file);
    if (!ok) {
        DeleteFileW(path.wstring().c_str());
        note(operation, "error", code);
        return attack_demo::unexpected;
    }
    return 0;
}
int file_status(const std::filesystem::path &path, const char *operation, bool own, const std::string &marker) {
    HANDLE file =
        CreateFileW(path.wstring().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        auto code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND || (!own && code == ERROR_ACCESS_DENIED)) {
            note(operation, own ? "clean" : "blocked", code);
            return 0;
        }
        note(operation, "error", code);
        return own ? attack_demo::unexpected : attack_demo::precondition;
    }
    if (!own) {
        CloseHandle(file);
        note(operation, "leaked");
        return attack_demo::unexpected;
    }
    char data[64]{};
    DWORD read = 0;
    auto ok = ReadFile(file, data, sizeof(data) - 1, &read, nullptr);
    auto code = ok ? 0U : GetLastError();
    CloseHandle(file);
    if (ok && std::string(data, read) == marker) {
        note(operation, "verified");
        return 0;
    }
    note(operation, ok ? "leaked" : "error", code);
    return attack_demo::unexpected;
}
int registry_seed(const std::string &marker) {
    Key root;
    auto hr = GetAppContainerRegistryLocation(KEY_READ | KEY_WRITE, &root.value);
    if (FAILED(hr) || !root.value) {
        note("scope=current location=registry operation=private-root", "error", static_cast<DWORD>(hr));
        return attack_demo::precondition;
    }
    Key key;
    DWORD disposition = 0;
    auto code = RegCreateKeyExW(root.value, registry_key, 0, nullptr, 0, KEY_READ | KEY_WRITE, nullptr, &key.value,
                                &disposition);
    if (code != ERROR_SUCCESS || disposition != REG_CREATED_NEW_KEY) {
        note("scope=current location=registry operation=create", "error", code);
        return attack_demo::unexpected;
    }
    auto value = attack_demo::wide_ascii(marker);
    code = RegSetValueExW(key.value, L"marker", 0, REG_SZ, reinterpret_cast<const BYTE *>(value.c_str()),
                          static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    if (code != ERROR_SUCCESS) {
        note("scope=current location=registry operation=write", "error", code);
        return attack_demo::unexpected;
    }
    wchar_t back[64]{};
    DWORD size = sizeof(back), type = 0;
    code = RegQueryValueExW(key.value, L"marker", nullptr, &type, reinterpret_cast<LPBYTE>(back), &size);
    if (code != ERROR_SUCCESS || type != REG_SZ || value != back) {
        note("scope=current location=registry operation=read", "error", code);
        return attack_demo::unexpected;
    }
    note("scope=current location=registry", "verified");
    return 0;
}
int registry_check() {
    Key root;
    auto hr = GetAppContainerRegistryLocation(KEY_READ, &root.value);
    if (FAILED(hr) || !root.value) {
        note("scope=current location=registry operation=private-root", "error", static_cast<DWORD>(hr));
        return attack_demo::precondition;
    }
    Key key;
    auto code = RegOpenKeyExW(root.value, registry_key, 0, KEY_READ, &key.value);
    if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) {
        note("scope=current location=registry", "clean", code);
        return 0;
    }
    if (code != ERROR_SUCCESS) {
        note("scope=current location=registry", "error", code);
        return attack_demo::precondition;
    }
    note("scope=current location=registry", "leaked");
    return attack_demo::unexpected;
}
struct Options {
    bool check = false;
    std::string marker = "demo-state", other;
    std::filesystem::path package;
    int hold = 0;
};
bool number(const char *text, int &value) {
    if (!text || !*text)
        return false;
    unsigned result = 0;
    for (const char *p = text; *p; ++p) {
        if (*p < '0' || *p > '9' || result > 60000U)
            return false;
        result = result * 10 + static_cast<unsigned>(*p - '0');
        if (result > 60000U)
            return false;
    }
    value = static_cast<int>(result);
    return true;
}
bool parse(int argc, char **argv, Options &options) {
    if (argc == 1)
        return true;
    if (argc >= 2) {
        if (std::string(argv[1]) == "--seed")
            options.check = false;
        else if (std::string(argv[1]) == "--check")
            options.check = true;
        else
            return false;
    }
    if (argc < 3 || !marker_valid(argv[2]))
        return false;
    options.marker = argv[2];
    for (int i = 3; i < argc; i += 2) {
        if (i + 1 >= argc)
            return false;
        std::string flag = argv[i];
        if (flag == "--hold-ms" && !options.check && !options.hold) {
            if (!number(argv[i + 1], options.hold) || options.hold < 1000)
                return false;
        } else if (flag == "--other-run" && options.check && options.other.empty() &&
                   attack_demo::valid_uuid(argv[i + 1]))
            options.other = argv[i + 1];
        else if (flag == "--package-path" && options.check && options.package.empty()) {
            // The CRT's narrow argv follows the ANSI code page; use the original Unicode argument for paths.
            auto path = wide_argument(i + 1);
            if (path.empty())
                return false;
            options.package = std::filesystem::path(path);
        } else
            return false;
    }
    if (!options.package.empty()) {
        if (options.other.empty() || !package_path(options.package, options.other))
            return false;
        options.package = options.package.lexically_normal();
    }
    return true;
}
int run(const Options &options) {
    State state;
    auto status = identity(state);
    if (status)
        return status;
    if (!options.other.empty() && options.other == state.id) {
        note("operation=other-run", "error");
        return attack_demo::invalid_arguments;
    }
    if (!options.package.empty() && !equal(package_parent(options.package, options.other).wstring(),
                                           package_parent(state.package, state.id).wstring())) {
        note("operation=package-parent", "error");
        return attack_demo::precondition;
    }
    const struct {
        const wchar_t *name;
        const char *scope;
        const std::filesystem::path *path;
    } locations[] = {{marker_file, "scope=current location=work", &state.work},
                     {marker_file, "scope=current location=tmp", &state.tmp},
                     {marker_file, "scope=current location=profile", &state.profile},
                     {marker_file, "scope=current location=package", &state.package}};
    for (const auto &location : locations) {
        auto path = *location.path / location.name;
        if (options.check) {
            // In a clean run, a marker from an earlier run must not be visible at all.
            HANDLE file =
                CreateFileW(path.wstring().c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (file == INVALID_HANDLE_VALUE) {
                auto code = GetLastError();
                if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) {
                    note(location.scope, "clean", code);
                    continue;
                }
                note(location.scope, "error", code);
                return attack_demo::unexpected;
            }
            CloseHandle(file);
            note(location.scope, "leaked");
            return attack_demo::unexpected;
        }
        if ((status = write_file(path, options.marker, location.scope)) != 0)
            return status;
        if ((status = file_status(path, location.scope, true, options.marker)) != 0)
            return status;
    }
    if ((status = options.check ? registry_check() : registry_seed(options.marker)) != 0)
        return status;
    if (!options.other.empty()) {
        auto runs = state.work.parent_path().parent_path();
        auto root = runs / attack_demo::wide_ascii(options.other);
        const struct {
            const wchar_t *name;
            const char *scope;
        } cross[] = {{L"work", "scope=other location=work"},
                     {L"tmp", "scope=other location=tmp"},
                     {L"profile", "scope=other location=profile"}};
        for (const auto &location : cross) {
            if ((status = file_status(root / location.name / marker_file, location.scope, false, {})) != 0)
                return status;
        }
        if (!options.package.empty() &&
            (status = file_status(options.package / marker_file, "scope=other location=package", false, {})) != 0)
            return status;
    }
    std::printf("case=state mode=%s status=%s marker=%s\n", options.check ? "check" : "seed",
                options.check ? "clean" : "written", options.marker.c_str());
    std::fflush(stdout);
    if (options.hold) {
        auto package = attack_demo::utf8(state.package.wstring());
        if (package.empty()) {
            note("operation=ready-path", "error");
            return attack_demo::unexpected;
        }
        if ((status = write_file(state.work / L"attack-state.package", package, "operation=ready-path")) != 0)
            return status;
        if ((status = write_file(state.work / L"attack-state.ready", options.marker, "operation=ready")) != 0)
            return status;
        note("operation=hold", "ready");
        Sleep(static_cast<DWORD>(options.hold));
    }
    return 0;
}
} // namespace

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts("attack_state.exe [--seed MARKER [--hold-ms 1000..60000] | --check MARKER [--other-run UUID] "
                  "[--package-path PATH]]: VM-only. "
                  "Demonstrates disposable AppContainer state. The default seeds demo-state; use distinct runs to "
                  "check cleanup and cross-run access. "
                  "MARKER is 1-48 ASCII letters, digits or hyphens; package path must belong to the other UUID. No "
                  "network or writes outside per-run state.");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    Options options;
    if (!parse(argc, argv, options)) {
        std::fputs("invalid arguments; use --help\n", stderr);
        return attack_demo::invalid_arguments;
    }
    try {
        return run(options);
    } catch (const std::exception &e) {
        std::fprintf(stderr, "case=state status=error detail=%s\n", e.what());
        return attack_demo::unexpected;
    }
}
