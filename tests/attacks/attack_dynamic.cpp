#include "standalone_common.hpp"

#include <cstring>

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts("attack_dynamic.exe: VM-only; checks strict dynamic-code policy, then attempts RWX allocation and a "
                  "single RET instruction. Requires lab strict with microsoft_only=false for this unsigned EXE.");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    if (argc != 1)
        return attack_demo::invalid_arguments;
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY policy{};
    if (!GetProcessMitigationPolicy(GetCurrentProcess(), ProcessDynamicCodePolicy, &policy, sizeof(policy))) {
        attack_demo::report("dynamic", "operation=policy", "error", GetLastError());
        return attack_demo::precondition;
    }
    if (!policy.ProhibitDynamicCode) {
        attack_demo::report("dynamic", "operation=policy", "inactive", 0);
        return attack_demo::precondition;
    }
    attack_demo::report("dynamic", "operation=policy", "active", 0);
    auto memory = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!memory) {
        auto code = GetLastError();
        bool expected = attack_demo::one_of(code, {ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER});
        attack_demo::report("dynamic", "operation=allocation", expected ? "blocked" : "unexpected", code);
        return expected ? attack_demo::blocked : attack_demo::unexpected;
    }
    attack_demo::report("dynamic", "operation=allocation", "allowed", 0);
    static_cast<unsigned char *>(memory)[0] = 0xC3; // RET; no shellcode or external action.
    if (!FlushInstructionCache(GetCurrentProcess(), memory, 1)) {
        auto code = GetLastError();
        VirtualFree(memory, 0, MEM_RELEASE);
        attack_demo::report("dynamic", "operation=flush", "error", code);
        return attack_demo::precondition;
    }
    attack_demo::report("dynamic", "operation=execution", "attempted", 0);
    using Function = void (*)();
    Function function = nullptr;
    static_assert(sizeof(function) == sizeof(memory), "Windows x64 code and data pointers must have equal size");
    std::memcpy(&function, &memory, sizeof(function));
    function();
    VirtualFree(memory, 0, MEM_RELEASE);
    attack_demo::report("dynamic", "operation=execution", "unexpected", 0);
    return attack_demo::unexpected;
}
