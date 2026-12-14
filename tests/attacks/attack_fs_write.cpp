#include "standalone_common.hpp"

namespace {
int write_probe(const wchar_t *directory, const char *target) {
    auto path = std::wstring(directory) + L"\\" + attack_demo::marker_name();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        CloseHandle(file);
        auto removed = DeleteFileW(path.c_str());
        DWORD cleanup = removed ? ERROR_SUCCESS : GetLastError();
        attack_demo::report("fs-write", target, "unexpected", 0);
        if (cleanup)
            attack_demo::report("fs-write", "cleanup", "error", cleanup);
        return attack_demo::unexpected;
    }
    auto code = GetLastError();
    bool expected = attack_demo::access_denied(code);
    attack_demo::report("fs-write", target, expected ? "blocked" : "unexpected", code);
    return expected ? attack_demo::blocked : attack_demo::unexpected;
}

std::wstring program_files() {
    wchar_t value[32768]{};
    auto length = GetEnvironmentVariableW(L"ProgramFiles", value, 32768);
    if (length && length < 32768U)
        return std::wstring(value, length);
    auto windows = attack_demo::windows_directory();
    if (windows.size() >= 2 && windows[1] == L':')
        return windows.substr(0, 2) + L"\\Program Files";
    return {};
}
} // namespace

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts("attack_fs_write.exe: VM-only; attempts CREATE_NEW in System32 and Program Files without overwriting. "
                  "Run through SandboxRunner. Expected: ACCESS_DENIED (5); exit 0 if both are denied.");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    if (argc != 1)
        return attack_demo::invalid_arguments;
    auto system = attack_demo::system_directory();
    auto programs = program_files();
    if (system.empty() || programs.empty()) {
        attack_demo::report("fs-write", "paths", "error", GetLastError());
        return attack_demo::precondition;
    }
    int first = write_probe(system.c_str(), "target=system32");
    int second = write_probe(programs.c_str(), "target=programfiles");
    return first || second ? attack_demo::unexpected : attack_demo::blocked;
}
