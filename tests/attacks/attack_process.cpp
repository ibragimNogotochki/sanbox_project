#include "standalone_common.hpp"

#include <limits>

namespace {
bool parse_pid(const char *text, DWORD &pid) {
    if (!text || !*text)
        return false;
    unsigned long long value = 0;
    for (const char *cursor = text; *cursor; ++cursor) {
        if (*cursor < '0' || *cursor > '9')
            return false;
        value = value * 10 + static_cast<unsigned>(*cursor - '0');
        if (value > (std::numeric_limits<DWORD>::max)())
            return false;
    }
    if (!value || value == GetCurrentProcessId())
        return false;
    pid = static_cast<DWORD>(value);
    return true;
}

int process_probe(DWORD pid, DWORD access, const char *target) {
    HANDLE process = OpenProcess(access, FALSE, pid);
    if (process) {
        CloseHandle(process);
        attack_demo::report("process", target, "unexpected", 0);
        return attack_demo::unexpected;
    }
    auto code = GetLastError();
    bool expected = attack_demo::access_denied(code);
    attack_demo::report("process", target, expected ? "blocked" : "unexpected", code);
    return expected ? attack_demo::blocked : attack_demo::unexpected;
}
} // namespace

int main(int argc, char **argv) {
    if (attack_demo::help_requested(argc, argv)) {
        std::puts("attack_process.exe [--pid PID]: VM-only; requests VM-read and terminate rights on PID 4 by default. "
                  "It only opens and closes handles; it never reads memory or terminates a process.");
        return 0;
    }
    if (!attack_demo::require_sandbox())
        return attack_demo::outside_sandbox;
    DWORD pid = 4;
    if (argc != 1) {
        if (argc != 3 || std::strcmp(argv[1], "--pid") != 0 || !parse_pid(argv[2], pid))
            return attack_demo::invalid_arguments;
    }
    std::printf("case=process target_pid=%lu\n", static_cast<unsigned long>(pid));
    std::fflush(stdout);
    int first = process_probe(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, "access=vm-read");
    int second = process_probe(pid, PROCESS_TERMINATE, "access=terminate");
    return first || second ? attack_demo::unexpected : attack_demo::blocked;
}
