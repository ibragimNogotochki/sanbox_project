#pragma once

#ifndef _WIN32
#error "Standalone attack demonstrations target Windows."
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <string>

namespace attack_demo {
constexpr int blocked = 0;
constexpr int invalid_arguments = 2;
constexpr int outside_sandbox = 97;
constexpr int precondition = 98;
constexpr int unexpected = 99;
constexpr int spawn_sentinel = 1816;

inline bool help_requested(int argc, char **argv) {
    for (int index = 1; index < argc; ++index)
        if (std::strcmp(argv[index], "--help") == 0 || std::strcmp(argv[index], "-h") == 0)
            return true;
    return false;
}

inline bool valid_uuid(const std::string &id) {
    if (id.size() != 36)
        return false;
    for (std::size_t index = 0; index < id.size(); ++index) {
        if (index == 8 || index == 13 || index == 18 || index == 23) {
            if (id[index] != '-')
                return false;
        } else if (!((id[index] >= '0' && id[index] <= '9') || (id[index] >= 'a' && id[index] <= 'f')))
            return false;
    }
    return id[14] == '4' && (id[19] == '8' || id[19] == '9' || id[19] == 'a' || id[19] == 'b');
}

inline std::string run_id() {
    char id[64]{};
    auto length = GetEnvironmentVariableA("SANDBOX_RUN_ID", id, 64);
    if (length != 36 || !valid_uuid(id))
        return {};
    return id;
}

inline bool require_sandbox() {
    if (!run_id().empty())
        return true;
    std::fputs("refused: run through SandboxRunner in a disposable Windows VM; SANDBOX_RUN_ID is missing or invalid\n",
               stderr);
    return false;
}

inline std::wstring wide_ascii(const std::string &value) {
    std::wstring result;
    result.reserve(value.size());
    for (char ch : value)
        result.push_back(static_cast<wchar_t>(static_cast<unsigned char>(ch)));
    return result;
}

inline std::string utf8(const std::wstring &value) {
    if (value.empty())
        return {};
    auto size =
        WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (!size)
        return {};
    std::string result(static_cast<std::size_t>(size), '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(), size, nullptr,
                             nullptr))
        return {};
    return result;
}

inline void report(const char *name, const char *operation, const char *status, DWORD code) {
    std::printf("case=%s %s status=%s code=%lu\n", name, operation, status, static_cast<unsigned long>(code));
    std::fflush(stdout);
}

inline bool one_of(DWORD code, std::initializer_list<DWORD> accepted) {
    for (auto expected : accepted)
        if (code == expected)
            return true;
    return false;
}

inline bool access_denied(DWORD code) {
    return code == ERROR_ACCESS_DENIED;
}

inline std::wstring windows_directory() {
    wchar_t buffer[32768]{};
    auto length = GetWindowsDirectoryW(buffer, 32768);
    return length && length < 32768U ? std::wstring(buffer, length) : std::wstring{};
}

inline std::wstring system_directory() {
    wchar_t buffer[32768]{};
    auto length = GetSystemDirectoryW(buffer, 32768);
    return length && length < 32768U ? std::wstring(buffer, length) : std::wstring{};
}

inline std::wstring marker_name() {
    return L"sandbox-attack-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()) +
           L".tmp";
}
} // namespace attack_demo
