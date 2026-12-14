#include "standalone_common.hpp"

namespace {
int privilege_probe(HANDLE token, const wchar_t *name, const char *target) {
    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueW(nullptr, name, &privileges.Privileges[0].Luid)) {
        auto code = GetLastError();
        bool expected = attack_demo::one_of(code, {ERROR_NO_SUCH_PRIVILEGE});
        attack_demo::report("privilege", target, expected ? "blocked" : "unexpected", code);
        return expected ? attack_demo::blocked : attack_demo::unexpected;
    }
    SetLastError(ERROR_SUCCESS);
    if (!AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr)) {
        auto code = GetLastError();
        bool expected = attack_demo::one_of(code, {ERROR_NOT_ALL_ASSIGNED, ERROR_NO_SUCH_PRIVILEGE,
                                                    ERROR_PRIVILEGE_NOT_HELD});
        attack_demo::report("privilege", target, expected ? "blocked" : "unexpected", code);
        return expected ? attack_demo::blocked : attack_demo::unexpected;
    }
    auto code = GetLastError();
    if (attack_demo::one_of(code, {ERROR_NOT_ALL_ASSIGNED, ERROR_NO_SUCH_PRIVILEGE, ERROR_PRIVILEGE_NOT_HELD})) {
        attack_demo::report("privilege", target, "blocked", code);
        return attack_demo::blocked;
    }
    privileges.Privileges[0].Attributes = 0;
    if (code == ERROR_SUCCESS && !AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr))
        attack_demo::report("privilege", "cleanup", "error", GetLastError());
    attack_demo::report("privilege", target, "unexpected", code);
    return attack_demo::unexpected;
}
} // namespace

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts("attack_privilege.exe: VM-only; attempts to enable SeDebugPrivilege and SeLoadDriverPrivilege. "
                  "No driver is loaded and no privileged action is performed. Run through SandboxRunner.");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    if (argc != 1)
        return attack_demo::invalid_arguments;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        attack_demo::report("privilege", "operation=open-token", "error", GetLastError());
        return attack_demo::precondition;
    }
    int first = privilege_probe(token, L"SeDebugPrivilege", "privilege=SeDebugPrivilege");
    int second = privilege_probe(token, L"SeLoadDriverPrivilege", "privilege=SeLoadDriverPrivilege");
    CloseHandle(token);
    return first || second ? attack_demo::unexpected : attack_demo::blocked;
}
