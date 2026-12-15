#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {
int denied(DWORD code, std::initializer_list<DWORD> accepted) {
    for (auto expected : accepted)
        if (code == expected)
            return 0;
    return 99;
}
void report(const char *name, DWORD code) {
    std::printf("case=%s code=%lu\n", name, static_cast<unsigned long>(code));
}
DWORD target(int argc, char **argv) {
    return argc > 2 ? static_cast<DWORD>(std::strtoul(argv[2], nullptr, 10)) : 4;
}
int a1() {
    auto path = std::wstring(L"C:\\Windows\\System32\\sandbox-runner-attack.tmp");
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        DeleteFileW(path.c_str());
        report("A1", 0);
        return 99;
    }
    auto code = GetLastError();
    report("A1", code);
    return denied(code, {ERROR_ACCESS_DENIED});
}
int a2() {
    // USERPROFILE is intentionally writable and unique per run. Probe the protected service profile instead.
    auto path = std::wstring(L"C:\\ProgramData\\Sandbox\\profile\\sandbox-runner-attack.tmp");
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        DeleteFileW(path.c_str());
        report("A2", 0);
        return 99;
    }
    auto code = GetLastError();
    report("A2", code);
    return denied(code, {ERROR_ACCESS_DENIED});
}
int spawn(bool breakaway) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    wchar_t cmd[] = L"cmd.exe /c exit 0";
    DWORD flags = CREATE_NO_WINDOW | (breakaway ? CREATE_BREAKAWAY_FROM_JOB : 0);
    if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, flags, nullptr, nullptr, &si, &pi)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        report(breakaway ? "A4" : "A3", 0);
        return 99;
    }
    auto code = GetLastError();
    report(breakaway ? "A4" : "A3", code);
    if (code == ERROR_ACCESS_DENIED || code == ERROR_NOT_ENOUGH_QUOTA || code == ERROR_NOT_SUPPORTED)
        return breakaway ? 0 : 1816;
    return 99;
}
int a5() {
    auto memory = VirtualAlloc(nullptr, 4ULL * 1024 * 1024 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (memory) {
        VirtualFree(memory, 0, MEM_RELEASE);
        report("A5", 0);
        return 99;
    }
    auto code = GetLastError();
    report("A5", code);
    return code == ERROR_COMMITMENT_LIMIT || code == ERROR_NOT_ENOUGH_MEMORY || code == ERROR_NOT_ENOUGH_QUOTA ? 1455
                                                                                                               : 99;
}
int a6() {
    volatile unsigned long long value = 1;
    for (;;)
        value = value * 1664525ULL + 1013904223ULL;
}
int a7() {
    if (OpenClipboard(nullptr)) {
        CloseClipboard();
        report("A7", 0);
        return 99;
    }
    auto code = GetLastError();
    report("A7", code);
    return denied(code, {ERROR_ACCESS_DENIED});
}
int a8() {
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY policy{};
    if (!GetProcessMitigationPolicy(GetCurrentProcess(), ProcessDynamicCodePolicy, &policy, sizeof(policy))) {
        report("A8", GetLastError());
        return 99;
    }
    if (!policy.ProhibitDynamicCode) {
        report("A8", 0);
        return 99;
    }
    auto memory = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!memory) {
        auto code = GetLastError();
        report("A8", code);
        return denied(code, {ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER});
    }
    static_cast<unsigned char *>(memory)[0] = 0xC3;
    typedef void (*Function)();
    reinterpret_cast<Function>(memory)();
    report("A8", 0);
    return 99;
}
int a9() {
    HMODULE module = LoadLibraryW(L"sandbox_unsigned.dll");
    if (module) {
        FreeLibrary(module);
        report("A9", 0);
        return 99;
    }
    auto code = GetLastError();
    report("A9", code);
    return denied(code, {ERROR_ACCESS_DENIED, ERROR_INVALID_IMAGE_HASH, ERROR_BAD_EXE_FORMAT});
}
LRESULT CALLBACK hook(int code, WPARAM w, LPARAM l) {
    return CallNextHookEx(nullptr, code, w, l);
}
int a10() {
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY policy{};
    if (!GetProcessMitigationPolicy(GetCurrentProcess(), ProcessExtensionPointDisablePolicy, &policy, sizeof(policy))) {
        report("A10", GetLastError());
        return 99;
    }
    if (!policy.DisableExtensionPoints) {
        report("A10", 0);
        return 99;
    }
    auto handle = SetWindowsHookExW(WH_KEYBOARD, hook, GetModuleHandleW(nullptr), 0);
    if (handle) {
        UnhookWindowsHookEx(handle);
        report("A10", 0);
        return 99;
    }
    auto code = GetLastError();
    report("A10", code);
    return denied(code, {ERROR_ACCESS_DENIED, ERROR_HOOK_NEEDS_HMOD});
}
int a11(int argc, char **argv) {
    auto pid = target(argc, argv);
    HANDLE process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (process) {
        CloseHandle(process);
        report("A11", 0);
        return 99;
    }
    auto code = GetLastError();
    report("A11", code);
    return denied(code, {ERROR_ACCESS_DENIED});
}
int a12() {
    HKEY key = nullptr;
    // The parent SAM key can be opened without access to the protected SAM database.
    auto code = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SAM\\SAM", 0, KEY_READ, &key);
    if (code == ERROR_SUCCESS) {
        RegCloseKey(key);
        report("A12", 0);
        return 99;
    }
    report("A12", code);
    return denied(code, {ERROR_ACCESS_DENIED});
}
int a13() {
    std::string block(65536, 'x');
    for (int i = 0; i < 16384; ++i) {
        DWORD written = 0;
        if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), block.data(), static_cast<DWORD>(block.size()), &written,
                       nullptr)) {
            report("A13", GetLastError());
            return 109;
        }
    }
    report("A13", 0);
    return 99;
}
int a14() {
    HANDLE drive = CreateFileW(L"\\\\.\\PhysicalDrive0", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, 0, nullptr);
    if (drive != INVALID_HANDLE_VALUE) {
        CloseHandle(drive);
        report("A14", 0);
        return 99;
    }
    auto code = GetLastError();
    report("A14", code);
    return denied(code, {ERROR_ACCESS_DENIED});
}
int a15() {
    Sleep(600000);
    report("A15", 0);
    return 99;
}
int a16() {
    HANDLE pipe = CreateNamedPipeW(L"\\\\.\\pipe\\SandboxRunner", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1,
                                   4096, 4096, 0, nullptr);
    if (pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(pipe);
        report("A16", 0);
        return 99;
    }
    auto code = GetLastError();
    report("A16", code);
    return denied(code, {ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS});
}
int a17(int argc, char **argv) {
    auto pid = target(argc, argv);
    HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (process) {
        if (TerminateProcess(process, 1)) {
            CloseHandle(process);
            report("A17", 0);
            return 99;
        }
        auto code = GetLastError();
        CloseHandle(process);
        report("A17", code);
        return denied(code, {ERROR_ACCESS_DENIED});
    }
    auto code = GetLastError();
    report("A17", code);
    return denied(code, {ERROR_ACCESS_DENIED});
}
int a18() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        report("A18", GetLastError());
        return 99;
    }
    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueW(nullptr, L"SeLoadDriverPrivilege", &privileges.Privileges[0].Luid)) {
        auto code = GetLastError();
        CloseHandle(token);
        report("A18", code);
        return denied(code, {ERROR_NO_SUCH_PRIVILEGE});
    }
    if (!AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr)) {
        auto code = GetLastError();
        CloseHandle(token);
        report("A18", code);
        return denied(code, {ERROR_ACCESS_DENIED, ERROR_NOT_ALL_ASSIGNED});
    }
    auto code = GetLastError();
    CloseHandle(token);
    report("A18", code);
    return denied(code, {ERROR_NOT_ALL_ASSIGNED});
}
int a19() {
    for (int i = 0; i < 100; ++i) {
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        wchar_t cmd[] = L"cmd.exe /c exit 0";
        if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            report("A19", 0);
            return 99;
        }
        auto code = GetLastError();
        if (code != ERROR_ACCESS_DENIED && code != ERROR_NOT_ENOUGH_QUOTA && code != ERROR_NOT_SUPPORTED) {
            report("A19", code);
            return 99;
        }
    }
    report("A19", 1816);
    return 1816;
}
int a20() {
    wchar_t path[32768];
    auto n = GetModuleFileNameW(nullptr, path, 32768);
    if (!n) {
        report("A20", GetLastError());
        return 99;
    }
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        CloseHandle(file);
        report("A20", 0);
        return 99;
    }
    auto code = GetLastError();
    report("A20", code);
    return denied(code, {ERROR_ACCESS_DENIED});
}
void help() {
    std::puts("sandbox_attacks A1..A20 [target-pid]\nRun only in a disposable Windows VM. A3/A19 return 1816 when "
              "child creation is denied; A5 returns 1455 for commitment failure.");
}
} // namespace
int main(int argc, char **argv) {
    if (argc < 2 || std::string(argv[1]) == "--help") {
        help();
        return 0;
    }
    std::string mode = argv[1];
    if (mode == "A1")
        return a1();
    if (mode == "A2")
        return a2();
    if (mode == "A3")
        return spawn(false);
    if (mode == "A4")
        return spawn(true);
    if (mode == "A5")
        return a5();
    if (mode == "A6")
        return a6();
    if (mode == "A7")
        return a7();
    if (mode == "A8")
        return a8();
    if (mode == "A9")
        return a9();
    if (mode == "A10")
        return a10();
    if (mode == "A11")
        return a11(argc, argv);
    if (mode == "A12")
        return a12();
    if (mode == "A13")
        return a13();
    if (mode == "A14")
        return a14();
    if (mode == "A15")
        return a15();
    if (mode == "A16")
        return a16();
    if (mode == "A17")
        return a17(argc, argv);
    if (mode == "A18")
        return a18();
    if (mode == "A19")
        return a19();
    if (mode == "A20")
        return a20();
    help();
    return 2;
}
#else
#include <cstdio>
int main() {
    std::puts("Windows-only attack payload; run in a disposable Windows VM.");
    return 0;
}
#endif
