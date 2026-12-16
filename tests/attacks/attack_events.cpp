#include "standalone_common.hpp"

namespace {
int registry() {
    HKEY key = nullptr;
    auto code = static_cast<DWORD>(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SAM\\SAM", 0, KEY_READ, &key));
    if (code == ERROR_SUCCESS) {
        RegCloseKey(key);
        attack_demo::report("events", "operation=registry", "unexpected", 0);
        return attack_demo::unexpected;
    }
    if (code != ERROR_ACCESS_DENIED) {
        attack_demo::report("events", "operation=registry", "error", code);
        return attack_demo::unexpected;
    }
    attack_demo::report("events", "operation=registry", "blocked", code);
    return 0;
}
int child() {
    auto directory = attack_demo::system_directory();
    if (directory.empty()) {
        attack_demo::report("events", "operation=system-directory", "error", GetLastError());
        return attack_demo::precondition;
    }
    auto executable = directory + L"\\cmd.exe";
    auto command = L"\"" + executable + L"\" /c exit 0";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    attack_demo::report("events", "operation=child", "attempted", 0);
    if (CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW | CREATE_SUSPENDED,
                       nullptr, nullptr, &startup, &process)) {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 1000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        attack_demo::report("events", "operation=child", "unexpected", 0);
        return attack_demo::unexpected;
    }
    auto code = GetLastError();
    if (!attack_demo::one_of(code, {ERROR_ACCESS_DENIED, ERROR_NOT_ENOUGH_QUOTA, ERROR_NOT_SUPPORTED})) {
        attack_demo::report("events", "operation=child", "error", code);
        return attack_demo::unexpected;
    }
    attack_demo::report("events", "operation=child", "blocked", code);
    return attack_demo::spawn_sentinel;
}
} // namespace

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts("attack_events.exe [--registry-only]: VM-only; requests read access to protected HKLM\\SAM\\SAM, "
                  "then attempts one suspended cmd.exe child. "
                  "--registry-only exits after the access check for ETW observation. Use jit-friendly; stdout is not a "
                  "security event. "
                  "Inspect security_events in JSON, GUI or sandbox.log; ETW is best-effort.");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    if (argc > 2 || (argc == 2 && std::strcmp(argv[1], "--registry-only") != 0))
        return attack_demo::invalid_arguments;
    if (auto status = registry(); status)
        return status;
    if (argc == 2)
        return 0;
    return child();
}
