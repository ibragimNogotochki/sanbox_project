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

inline bool require_sandbox() {
    wchar_t id[64]{};
    auto length = GetEnvironmentVariableW(L"SANDBOX_RUN_ID", id, 64);
    if (length == 36 && id[8] == L'-' && id[13] == L'-' && id[18] == L'-' && id[23] == L'-')
        return true;
    std::fputs("refused: run through SandboxRunner in a disposable Windows VM; SANDBOX_RUN_ID is missing or invalid\n",
               stderr);
    return false;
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
