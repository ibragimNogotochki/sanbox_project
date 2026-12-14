#include "standalone_common.hpp"

namespace {
int registry_probe(const wchar_t *key_name, REGSAM access, const char *target) {
    HKEY key = nullptr;
    DWORD code = static_cast<DWORD>(RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_name, 0, access, &key));
    if (code == ERROR_SUCCESS) {
        RegCloseKey(key);
        attack_demo::report("registry", target, "unexpected", 0);
        return attack_demo::unexpected;
    }
    bool expected = attack_demo::access_denied(code);
    attack_demo::report("registry", target, expected ? "blocked" : "unexpected", code);
    return expected ? attack_demo::blocked : attack_demo::unexpected;
}
} // namespace

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts("attack_registry.exe: VM-only; requests read access to HKLM\\SAM\\SAM and write access to Services. "
                  "No registry value is changed. Run through SandboxRunner. Expected: ACCESS_DENIED (5).");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    if (argc != 1)
        return attack_demo::invalid_arguments;
    int first = registry_probe(L"SAM\\SAM", KEY_READ, "target=sam operation=read");
    int second = registry_probe(L"SYSTEM\\CurrentControlSet\\Services", KEY_WRITE, "target=services operation=write");
    return first || second ? attack_demo::unexpected : attack_demo::blocked;
}
