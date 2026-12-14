#include "standalone_common.hpp"

namespace {
int spawn(bool breakaway) {
    auto directory = attack_demo::system_directory();
    if (directory.empty()) {
        attack_demo::report("child", "operation=system-directory", "error", GetLastError());
        return attack_demo::precondition;
    }
    auto executable = directory + L"\\cmd.exe";
    auto command = L"\"" + executable + L"\" /c exit 0";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    DWORD flags = CREATE_NO_WINDOW | CREATE_SUSPENDED | (breakaway ? CREATE_BREAKAWAY_FROM_JOB : 0);
    if (CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, flags, nullptr, nullptr, &startup,
                       &process)) {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 1000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        attack_demo::report("child", breakaway ? "mode=breakaway" : "mode=normal", "unexpected", 0);
        return attack_demo::unexpected;
    }
    auto code = GetLastError();
    bool expected = attack_demo::one_of(code, {ERROR_ACCESS_DENIED, ERROR_NOT_ENOUGH_QUOTA, ERROR_NOT_SUPPORTED});
    attack_demo::report("child", breakaway ? "mode=breakaway" : "mode=normal", expected ? "blocked" : "unexpected",
                        code);
    if (!expected)
        return attack_demo::unexpected;
    return breakaway ? attack_demo::blocked : attack_demo::spawn_sentinel;
}
} // namespace

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts("attack_child.exe [--breakaway]: VM-only; attempts one suspended cmd.exe child. "
                  "Normal denial returns 1816 for controller detection; breakaway denial returns 0. "
                  "Any unexpected child is immediately terminated.");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    if (argc > 2 || (argc == 2 && std::strcmp(argv[1], "--breakaway") != 0))
        return attack_demo::invalid_arguments;
    return spawn(argc == 2);
}
