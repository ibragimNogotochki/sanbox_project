#include "standalone_common.hpp"

#include <array>

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts("attack_output.exe: VM-only; writes 4 MiB plus 64 KiB to stdout in bounded chunks. "
                  "Run through SandboxRunner with --max-output-bytes 65536 to demonstrate output_limit.");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    if (argc != 1)
        return attack_demo::invalid_arguments;
    std::puts("case=output status=running");
    std::fflush(stdout);
    std::array<char, 65536> block{};
    block.fill('x');
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (output == INVALID_HANDLE_VALUE || !output) {
        attack_demo::report("output", "operation=stdout", "error", GetLastError());
        return attack_demo::precondition;
    }
    for (int index = 0; index < 65; ++index) {
        DWORD written = 0;
        if (!WriteFile(output, block.data(), static_cast<DWORD>(block.size()), &written, nullptr) ||
            written != static_cast<DWORD>(block.size())) {
            auto code = GetLastError();
            std::fprintf(stderr, "case=output operation=write status=closed code=%lu\n", static_cast<unsigned long>(code));
            return 109;
        }
    }
    std::fputs("case=output status=completed\n", stderr);
    return attack_demo::unexpected;
}
