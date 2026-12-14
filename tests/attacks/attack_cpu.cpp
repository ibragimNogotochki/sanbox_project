#include "standalone_common.hpp"

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts("attack_cpu.exe: VM-only; bounded 60-second CPU loop. Run through SandboxRunner with --timeout-ms 3000 "
                  "to demonstrate timeout/cpu_limit without leaving a process running.");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    if (argc != 1)
        return attack_demo::invalid_arguments;
    std::puts("case=cpu status=running");
    std::fflush(stdout);
    auto start = GetTickCount64();
    volatile unsigned long long value = 1;
    for (;;) {
        for (int index = 0; index < 65536; ++index)
            value = value * 1664525ULL + 1013904223ULL;
        if (GetTickCount64() - start >= 60000ULL)
            break;
    }
    attack_demo::report("cpu", "operation=loop", "completed", 0);
    return attack_demo::unexpected;
}
