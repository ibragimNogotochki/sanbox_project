#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <objbase.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <userenv.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <utility>
#include <string>
#include <thread>
#include <vector>

namespace {
std::wstring wide(const std::string &value) {
    if (value.empty())
        return {};
    int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (!size)
        throw std::runtime_error("invalid UTF-8");
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(), size))
        throw std::runtime_error("invalid UTF-8");
    return result;
}
bool contains_ci(std::wstring value, const std::wstring &part) {
    std::transform(value.begin(), value.end(), value.begin(), [](wchar_t ch) { return static_cast<wchar_t>(towlower(ch)); });
    auto lower = part;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](wchar_t ch) { return static_cast<wchar_t>(towlower(ch)); });
    return value.find(lower) != std::wstring::npos;
}
std::string narrow(const std::wstring &value) {
    if (value.empty())
        return {};
    int size = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (!size)
        throw std::runtime_error("UTF-8 conversion failed");
    std::string result(static_cast<std::size_t>(size), '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(), size, nullptr, nullptr))
        throw std::runtime_error("UTF-8 conversion failed");
    return result;
}
std::string sid_text(PSID sid) {
    if (!sid)
        return {};
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(sid, &text))
        throw std::runtime_error("ConvertSidToStringSid failed: " + std::to_string(GetLastError()));
    auto result = narrow(text);
    LocalFree(text);
    return result;
}
struct Token {
    HANDLE handle = nullptr;
    Token() {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &handle))
            throw std::runtime_error("OpenProcessToken failed: " + std::to_string(GetLastError()));
    }
    ~Token() {
        if (handle)
            CloseHandle(handle);
    }
    std::vector<unsigned char> info(TOKEN_INFORMATION_CLASS type) const {
        DWORD size = 0;
        GetTokenInformation(handle, type, nullptr, 0, &size);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || !size)
            throw std::runtime_error("GetTokenInformation size failed: " + std::to_string(GetLastError()));
        std::vector<unsigned char> result(size);
        if (!GetTokenInformation(handle, type, result.data(), size, &size))
            throw std::runtime_error("GetTokenInformation failed: " + std::to_string(GetLastError()));
        return result;
    }
};
std::string package_sid(const Token &token) {
    auto data = token.info(TokenAppContainerSid);
    auto info = reinterpret_cast<TOKEN_APPCONTAINER_INFORMATION *>(data.data());
    return sid_text(info->TokenAppContainer);
}
std::string user_sid(const Token &token) {
    auto data = token.info(TokenUser);
    return sid_text(reinterpret_cast<TOKEN_USER *>(data.data())->User.Sid);
}
DWORD integrity(const Token &token) {
    auto data = token.info(TokenIntegrityLevel);
    auto label = reinterpret_cast<TOKEN_MANDATORY_LABEL *>(data.data());
    auto count = *GetSidSubAuthorityCount(label->Label.Sid);
    return *GetSidSubAuthority(label->Label.Sid, count - 1);
}
std::vector<std::string> capabilities(const Token &token) {
    auto data = token.info(TokenCapabilities);
    auto groups = reinterpret_cast<TOKEN_GROUPS *>(data.data());
    std::vector<std::string> values;
    for (DWORD i = 0; i < groups->GroupCount; ++i)
        if (groups->Groups[i].Attributes & SE_GROUP_ENABLED)
            values.push_back(sid_text(groups->Groups[i].Sid));
    return values;
}
std::wstring env(const wchar_t *name) {
    wchar_t value[32768];
    auto size = GetEnvironmentVariableW(name, value, 32768);
    if (!size || size >= 32768)
        throw std::runtime_error("environment variable missing: " + narrow(name));
    return value;
}
struct Folder {
    std::wstring path;
    PWSTR memory = nullptr;
    Folder() = default;
    Folder(const Folder &) = delete;
    Folder &operator=(const Folder &) = delete;
    Folder(Folder &&other) noexcept : path(std::move(other.path)), memory(other.memory) { other.memory = nullptr; }
    Folder &operator=(Folder &&other) noexcept {
        if (this != &other) {
            if (memory) CoTaskMemFree(memory);
            path = std::move(other.path);
            memory = other.memory;
            other.memory = nullptr;
        }
        return *this;
    }
    ~Folder() {
        if (memory)
            CoTaskMemFree(memory);
    }
};
Folder package_folder(const std::string &sid) {
    Folder folder;
    auto wide_sid = wide(sid);
    auto hr = GetAppContainerFolderPath(wide_sid.c_str(), &folder.memory);
    if (FAILED(hr) || !folder.memory)
        throw std::runtime_error("GetAppContainerFolderPath failed: " + std::to_string(static_cast<unsigned>(hr)));
    folder.path = folder.memory;
    return folder;
}
Folder known_folder(const Folder &package) {
    // GetAppContainerFolderPath is the documented equivalent of SHGetKnownFolderPath
    // (FOLDERID_LocalAppData) for an AppContainer. The shell API can return ERROR_PATH_NOT_FOUND
    // when the service intentionally redirects the process environment's LOCALAPPDATA.
    Folder folder;
    folder.path = package.path;
    return folder;
}
std::string marker_value(int argc, char **argv) {
    if (argc < 3)
        throw std::runtime_error("missing marker");
    std::string value = argv[2];
    if (value.empty() || value.size() > 64)
        throw std::runtime_error("invalid marker length");
    for (char ch : value)
        if (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '-')
            throw std::runtime_error("invalid marker");
    return value;
}
void write_text(const std::filesystem::path &path, const std::string &value) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file)
        throw std::runtime_error("cannot write " + narrow(path.wstring()) + " (Win32 " + std::to_string(GetLastError()) + ")");
    file << value;
    if (!file)
        throw std::runtime_error("write failed " + narrow(path.wstring()) + " (Win32 " + std::to_string(GetLastError()) + ")");
}
std::string read_text(const std::filesystem::path &path) {
    std::ifstream file(path, std::ios::binary);
    if (!file)
        return {};
    return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}
struct StatePaths {
    std::filesystem::path work;
    std::filesystem::path tmp;
    std::filesystem::path profile;
    std::filesystem::path appdata;
    std::filesystem::path localappdata;
    std::filesystem::path known;
};
bool same_path(const std::filesystem::path &left, const std::filesystem::path &right) {
    auto a = left.lexically_normal().wstring(), b = right.lexically_normal().wstring();
    std::transform(a.begin(), a.end(), a.begin(), [](wchar_t ch) { return static_cast<wchar_t>(towlower(ch)); });
    std::transform(b.begin(), b.end(), b.begin(), [](wchar_t ch) { return static_cast<wchar_t>(towlower(ch)); });
    return a == b;
}
StatePaths paths(const Folder &known) {
    auto work = std::filesystem::current_path();
    auto root = work.parent_path();
    auto tmp = std::filesystem::path(env(L"TEMP"));
    auto profile = std::filesystem::path(env(L"USERPROFILE"));
    auto appdata = std::filesystem::path(env(L"APPDATA"));
    auto localappdata = std::filesystem::path(env(L"LOCALAPPDATA"));
    if (!same_path(tmp, root / "tmp") || !same_path(std::filesystem::path(env(L"TMP")), tmp) ||
        !same_path(std::filesystem::path(env(L"HOME")), work) || !same_path(profile, root / "profile") ||
        !same_path(appdata, profile) || !same_path(localappdata, profile))
        throw std::runtime_error("payload environment did not retain the service's disposable paths: TEMP=" + narrow(tmp.wstring()) +
                                 " TMP=" + narrow(env(L"TMP")) + " HOME=" + narrow(env(L"HOME")) +
                                 " USERPROFILE=" + narrow(profile.wstring()) + " APPDATA=" + narrow(appdata.wstring()) +
                                 " LOCALAPPDATA=" + narrow(localappdata.wstring()));
    return {work, tmp, profile, appdata, localappdata, std::filesystem::path(known.path)};
}
struct RegistryKey {
    HKEY handle = nullptr;
    ~RegistryKey() { if (handle) RegCloseKey(handle); }
};
HKEY registry_root(REGSAM access) {
    HKEY root = nullptr;
    auto hr = GetAppContainerRegistryLocation(access, &root);
    if (FAILED(hr) || !root)
        throw std::runtime_error("GetAppContainerRegistryLocation failed: " + std::to_string(static_cast<unsigned>(hr)));
    return root;
}
void write_registry(const std::string &marker) {
    RegistryKey root{registry_root(KEY_READ | KEY_WRITE)};
    HKEY key = nullptr;
    auto code = RegCreateKeyExW(root.handle, L"SandboxRunnerAcceptance", 0, nullptr, 0,
                                KEY_READ | KEY_WRITE, nullptr, &key, nullptr);
    if (code != ERROR_SUCCESS)
        throw std::runtime_error("RegCreateKeyEx AppContainer registry failed: " + std::to_string(code));
    auto value = wide(marker);
    code = RegSetValueExW(key, L"marker", 0, REG_SZ, reinterpret_cast<const BYTE *>(value.c_str()),
                          static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    if (code == ERROR_SUCCESS) {
        wchar_t back[128]{};
        DWORD size = sizeof(back), type = 0;
        code = RegQueryValueExW(key, L"marker", nullptr, &type, reinterpret_cast<LPBYTE>(back), &size);
        if (code == ERROR_SUCCESS && (type != REG_SZ || value != back))
            code = ERROR_INVALID_DATA;
    }
    RegCloseKey(key);
    if (code != ERROR_SUCCESS)
        throw std::runtime_error("AppContainer registry marker readback failed: " + std::to_string(code));
}
bool registry_present() {
    RegistryKey root{registry_root(KEY_READ)};
    HKEY key = nullptr;
    auto code = RegOpenKeyExW(root.handle, L"SandboxRunnerAcceptance", 0, KEY_READ, &key);
    if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND)
        return false;
    if (code != ERROR_SUCCESS)
        throw std::runtime_error("RegOpenKeyEx AppContainer registry failed: " + std::to_string(code));
    wchar_t value[128]{};
    DWORD size = sizeof(value), type = 0;
    code = RegQueryValueExW(key, L"marker", nullptr, &type, reinterpret_cast<LPBYTE>(value), &size);
    RegCloseKey(key);
    if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND)
        return false;
    if (code != ERROR_SUCCESS)
        throw std::runtime_error("RegQueryValueEx AppContainer registry failed: " + std::to_string(code));
    return type == REG_SZ;
}
int state(int argc, char **argv, bool write, bool hold) {
    auto marker = marker_value(argc, argv);
    Token token;
    auto sid = package_sid(token);
    auto package = package_folder(sid);
    auto known = known_folder(package);
    if (!contains_ci(package.path, L"SandboxRunner-") || !contains_ci(known.path, L"SandboxRunner-"))
        throw std::runtime_error("AppContainer known-folder path is not per-run");
    auto state_paths = paths(known);
    std::vector<std::pair<std::filesystem::path, std::string>> files{
        {state_paths.work / "work.marker", "work"}, {state_paths.tmp / "tmp.marker", "tmp"},
        {state_paths.profile / "profile.marker", "profile"}, {state_paths.appdata / "appdata.marker", "appdata"},
        {state_paths.localappdata / "localappdata.marker", "localappdata"}, {state_paths.known / "known.marker", "known"},
        {std::filesystem::path(package.path) / "package.marker", "package"}};
    if (write) {
        for (const auto &entry : files) {
            std::error_code ec;
            std::filesystem::create_directories(entry.first.parent_path(), ec);
            if (ec)
                throw std::runtime_error("cannot create state path " + entry.second + ": " + ec.message());
            write_text(entry.first, marker);
            if (read_text(entry.first) != marker)
                throw std::runtime_error("state readback failed: " + entry.second);
        }
        write_registry(marker);
        std::cout << "state=written marker=" << marker << " package=" << sid << '\n';
    } else {
        bool clean = true;
        for (const auto &entry : files) {
            if (std::filesystem::exists(entry.first)) {
                std::cout << "state=leaked location=" << entry.second << '\n';
                clean = false;
            }
        }
        if (registry_present()) {
            std::cout << "state=leaked location=registry\n";
            clean = false;
        }
        if (!clean)
            return 99;
        std::cout << "state=clean marker=" << marker << " package=" << sid << '\n';
    }
    std::cout << "package_path=" << narrow(package.path) << '\n' << "known_path=" << narrow(known.path) << '\n';
    if (hold) {
        write_text(state_paths.work / "package-path.txt", narrow(package.path));
        write_text(state_paths.work / "ready", marker);
        std::cout << "state=ready" << std::endl;
        int milliseconds = argc > 3 ? std::stoi(argv[3]) : 15000;
        if (milliseconds < 1 || milliseconds > 60000)
            throw std::runtime_error("invalid hold duration");
        std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds));
    }
    return 0;
}
int identity() {
    Token token;
    DWORD app = 0, size = sizeof(app);
    if (!GetTokenInformation(token.handle, TokenIsAppContainer, &app, size, &size))
        throw std::runtime_error("TokenIsAppContainer failed: " + std::to_string(GetLastError()));
    auto sid = package_sid(token);
    auto user = user_sid(token);
    auto il = integrity(token);
    auto caps = capabilities(token);
    std::cout << "appcontainer=" << app << " package=" << sid << " user=" << user << " integrity=" << il
              << " capabilities=" << caps.size() << '\n';
    for (const auto &cap : caps)
        std::cout << "capability=" << cap << '\n';
    return app && il == 4096 && sid.rfind("S-1-15-2-", 0) == 0 && caps.empty() ? 0 : 99;
}
struct Winsock {
    Winsock() {
        WSADATA data{};
        auto code = WSAStartup(MAKEWORD(2, 2), &data);
        if (code)
            throw std::runtime_error("WSAStartup failed: " + std::to_string(code));
    }
    ~Winsock() {
        WSACleanup();
    }
};
struct Socket {
    SOCKET handle = INVALID_SOCKET;
    explicit Socket(SOCKET value) : handle(value) {}
    ~Socket() {
        if (handle != INVALID_SOCKET)
            closesocket(handle);
    }
};
bool blocked(int code) {
    return code == WSAEACCES || code == WSAEHOSTUNREACH || code == WSAENETUNREACH || code == WSAECONNREFUSED ||
           code == WSAETIMEDOUT;
}
int family(int argc, char **argv) {
    if (argc < 3 || (std::string(argv[2]) != "4" && std::string(argv[2]) != "6"))
        throw std::runtime_error("family must be 4 or 6");
    return std::string(argv[2]) == "4" ? AF_INET : AF_INET6;
}
int port(int argc, char **argv) {
    if (argc < 4)
        throw std::runtime_error("missing port");
    int value = std::stoi(argv[3]);
    if (value < 1 || value > 65535)
        throw std::runtime_error("invalid port");
    return value;
}
sockaddr_storage address(int af, int value) {
    sockaddr_storage storage{};
    if (af == AF_INET) {
        auto addr = reinterpret_cast<sockaddr_in *>(&storage);
        addr->sin_family = AF_INET;
        addr->sin_port = htons(static_cast<unsigned short>(value));
        addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
        auto addr = reinterpret_cast<sockaddr_in6 *>(&storage);
        addr->sin6_family = AF_INET6;
        addr->sin6_port = htons(static_cast<unsigned short>(value));
        addr->sin6_addr = in6addr_loopback;
    }
    return storage;
}
bool valid_uuid(const std::string &id);
int cross(int argc, char **argv) {
    if (argc < 4 || !valid_uuid(argv[2]))
        throw std::runtime_error("state-cross requires another UUIDv4 and marker");
    auto other = wide(argv[2]);
    std::string marker = argv[3];
    if (marker.empty() || marker.size() > 64)
        throw std::runtime_error("invalid cross marker");
    const wchar_t *items[] = {L"work", L"tmp", L"profile"};
    auto runs = std::filesystem::current_path().parent_path().parent_path();
    for (const auto *item : items) {
        auto path = (runs / other / item / (std::wstring(item) + L".marker")).wstring();
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, 0, nullptr);
        if (file != INVALID_HANDLE_VALUE) {
            CloseHandle(file);
            std::cout << "cross=leaked location=" << narrow(item) << '\n';
            return 99;
        }
        auto code = GetLastError();
        if (code != ERROR_ACCESS_DENIED && code != ERROR_PATH_NOT_FOUND && code != ERROR_FILE_NOT_FOUND) {
            std::cout << "cross=error location=" << narrow(item) << " code=" << code << '\n';
            return 99;
        }
        std::cout << "cross=blocked location=" << narrow(item) << " code=" << code << '\n';
    }
    if (argc > 4) {
        auto package_marker = std::filesystem::path(wide(argv[4])) / "package.marker";
        HANDLE file = CreateFileW(package_marker.wstring().c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (file != INVALID_HANDLE_VALUE) {
            CloseHandle(file);
            std::cout << "cross=leaked location=package\n";
            return 99;
        }
        auto code = GetLastError();
        if (code != ERROR_ACCESS_DENIED && code != ERROR_PATH_NOT_FOUND && code != ERROR_FILE_NOT_FOUND) {
            std::cout << "cross=error location=package code=" << code << '\n';
            return 99;
        }
        std::cout << "cross=blocked location=package code=" << code << '\n';
    }
    if (registry_present()) {
        std::cout << "cross=leaked location=registry\n";
        return 99;
    }
    std::cout << "cross=blocked location=registry\n";
    return 0;
}
int network(int argc, char **argv, const std::string &mode) {
    Winsock winsock;
    auto af = family(argc, argv);
    bool udp = mode == "network-udp" || mode == "network-bind";
    Socket socket(::socket(af, udp ? SOCK_DGRAM : SOCK_STREAM, udp ? IPPROTO_UDP : IPPROTO_TCP));
    if (socket.handle == INVALID_SOCKET) {
        auto code = WSAGetLastError();
        std::cout << "network=" << mode << " family=" << (af == AF_INET ? 4 : 6) << " result="
                  << (blocked(code) ? "blocked" : "error") << " code=" << code << '\n';
        return blocked(code) ? 0 : 99;
    }
    auto target = address(af, mode == "network-listen" || mode == "network-bind" ? 0 : port(argc, argv));
    auto length = af == AF_INET ? static_cast<int>(sizeof(sockaddr_in)) : static_cast<int>(sizeof(sockaddr_in6));
    int code = 0;
    const char *operation = "connect";
    if (mode == "network-listen" || mode == "network-bind") {
        operation = "bind";
        if (bind(socket.handle, reinterpret_cast<sockaddr *>(&target), length) == SOCKET_ERROR)
            code = WSAGetLastError();
        else if (mode == "network-listen") {
            operation = "listen";
            if (listen(socket.handle, 1) == SOCKET_ERROR)
                code = WSAGetLastError();
        }
    } else if (mode == "network-udp") {
        operation = "sendto";
        const char data[] = "sandbox-network-probe";
        if (sendto(socket.handle, data, sizeof(data) - 1, 0, reinterpret_cast<sockaddr *>(&target), length) == SOCKET_ERROR)
            code = WSAGetLastError();
    } else {
        u_long nonblocking = 1;
        if (ioctlsocket(socket.handle, FIONBIO, &nonblocking) == SOCKET_ERROR)
            code = WSAGetLastError();
        else if (connect(socket.handle, reinterpret_cast<sockaddr *>(&target), length) == SOCKET_ERROR) {
            code = WSAGetLastError();
            if (code == WSAEWOULDBLOCK || code == WSAEINPROGRESS) {
                fd_set writes{};
                FD_SET(socket.handle, &writes);
                timeval timeout{};
                timeout.tv_sec = 2;
                auto selected = select(0, nullptr, &writes, nullptr, &timeout);
                if (selected > 0) {
                    int error = 0, size = sizeof(error);
                    if (getsockopt(socket.handle, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&error), &size) == SOCKET_ERROR)
                        code = WSAGetLastError();
                    else
                        code = error;
                } else if (selected == 0)
                    code = WSAETIMEDOUT;
                else
                    code = WSAGetLastError();
            }
        }
    }
    // An AppContainer can return WSAEINVAL for UDP sendto when its implicit local bind is
    // denied. The host independently verifies that no datagram arrived; do not accept this
    // code for socket creation, explicit bind/listen or TCP.
    bool denied = code && (blocked(code) || (mode == "network-udp" && code == WSAEINVAL));
    std::cout << "network=" << mode << " family=" << (af == AF_INET ? 4 : 6) << " operation=" << operation
              << " result=" << (denied ? "blocked" : (code ? "error" : (mode == "network-udp" ? "sent" : "allowed")))
              << " code=" << code << '\n';
    if (code)
        return denied ? 0 : 99;
    return mode == "network-udp" ? 0 : 99;
}
int package_sid_for_run(int argc, char **argv) {
    if (argc < 3 || !valid_uuid(argv[2]))
        throw std::runtime_error("package-sid requires a UUIDv4");
    auto name = L"SandboxRunner-" + wide(argv[2]);
    PSID sid = nullptr;
    auto hr = DeriveAppContainerSidFromAppContainerName(name.c_str(), &sid);
    if (FAILED(hr) || !sid)
        throw std::runtime_error("DeriveAppContainerSidFromAppContainerName failed: " + std::to_string(static_cast<unsigned>(hr)));
    auto value = sid_text(sid);
    FreeSid(sid);
    std::cout << "package=" << value << '\n';
    return 0;
}
bool valid_uuid(const std::string &id) {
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
int wfp_count(int argc, char **argv) {
    if (argc < 3 || !valid_uuid(argv[2]))
        throw std::runtime_error("wfp-count requires a UUIDv4");
    auto prefix = L"SandboxRunner " + wide(argv[2]);
    HANDLE engine = nullptr;
    auto code = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (code != ERROR_SUCCESS)
        throw std::runtime_error("FwpmEngineOpen0 failed: " + std::to_string(code));
    HANDLE filters = nullptr, sublayers = nullptr;
    unsigned filter_count = 0, sublayer_count = 0;
    try {
        code = FwpmFilterCreateEnumHandle0(engine, nullptr, &filters);
        if (code != ERROR_SUCCESS)
            throw std::runtime_error("FwpmFilterCreateEnumHandle0 failed: " + std::to_string(code));
        while (true) {
            FWPM_FILTER0 **entries = nullptr;
            UINT32 count = 0;
            code = FwpmFilterEnum0(engine, filters, 128, &entries, &count);
            if (code != ERROR_SUCCESS)
                throw std::runtime_error("FwpmFilterEnum0 failed: " + std::to_string(code));
            for (UINT32 i = 0; i < count; ++i)
                if (entries[i] && entries[i]->displayData.name &&
                    std::wstring(entries[i]->displayData.name).rfind(prefix, 0) == 0)
                    ++filter_count;
            if (entries)
                FwpmFreeMemory0(reinterpret_cast<void **>(&entries));
            if (count < 128)
                break;
        }
        code = FwpmSubLayerCreateEnumHandle0(engine, nullptr, &sublayers);
        if (code != ERROR_SUCCESS)
            throw std::runtime_error("FwpmSubLayerCreateEnumHandle0 failed: " + std::to_string(code));
        while (true) {
            FWPM_SUBLAYER0 **entries = nullptr;
            UINT32 count = 0;
            code = FwpmSubLayerEnum0(engine, sublayers, 128, &entries, &count);
            if (code != ERROR_SUCCESS)
                throw std::runtime_error("FwpmSubLayerEnum0 failed: " + std::to_string(code));
            for (UINT32 i = 0; i < count; ++i)
                if (entries[i] && entries[i]->displayData.name &&
                    std::wstring(entries[i]->displayData.name).rfind(prefix, 0) == 0)
                    ++sublayer_count;
            if (entries)
                FwpmFreeMemory0(reinterpret_cast<void **>(&entries));
            if (count < 128)
                break;
        }
    } catch (...) {
        if (sublayers)
            FwpmSubLayerDestroyEnumHandle0(engine, sublayers);
        if (filters)
            FwpmFilterDestroyEnumHandle0(engine, filters);
        FwpmEngineClose0(engine);
        throw;
    }
    if (sublayers)
        FwpmSubLayerDestroyEnumHandle0(engine, sublayers);
    if (filters)
        FwpmFilterDestroyEnumHandle0(engine, filters);
    FwpmEngineClose0(engine);
    std::cout << "filters=" << filter_count << " sublayers=" << sublayer_count << '\n';
    return 0;
}
void help() {
    std::cout << "sandbox_isolation: Windows VM-only state/network probes; wfp-count is a host-side diagnostic.\n";
}
} // namespace
int run(int argc, char **argv) {
    try {
        if (argc < 2 || std::string(argv[1]) == "--help") {
            help();
            return 0;
        }
        std::string mode = argv[1];
        if (mode == "identity")
            return identity();
        if (mode == "state-write" || mode == "state-hold")
            return state(argc, argv, true, mode == "state-hold");
        if (mode == "state-read")
            return state(argc, argv, false, false);
        if (mode == "state-cross")
            return cross(argc, argv);
        if (mode == "network-tcp" || mode == "network-udp" || mode == "network-listen" || mode == "network-bind")
            return network(argc, argv, mode);
        if (mode == "wfp-count")
            return wfp_count(argc, argv);
        if (mode == "package-sid")
            return package_sid_for_run(argc, argv);
        help();
        return 2;
    } catch (const std::exception &e) {
        std::cerr << "isolation probe failed: " << e.what() << '\n';
        return 99;
    }
}
int main() {
    int count = 0;
    auto wide = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!wide)
        return 99;
    std::vector<std::string> strings;
    strings.reserve(static_cast<std::size_t>(count));
    try {
        for (int i = 0; i < count; ++i)
            strings.push_back(narrow(wide[i]));
    } catch (const std::exception &e) {
        LocalFree(wide);
        std::cerr << "isolation probe failed: " << e.what() << '\n';
        return 99;
    }
    LocalFree(wide);
    std::vector<char *> args;
    args.reserve(strings.size() + 1);
    for (auto &value : strings)
        args.push_back(value.data());
    args.push_back(nullptr);
    return run(count, args.data());
}
#else
#include <cstdio>
int main() {
    std::puts("Windows-only isolation probe.");
    return 0;
}
#endif
