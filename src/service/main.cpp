#include "sandbox/sandbox.hpp"
#include "../internal.hpp"
#include <string>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#endif

int main(int argc, char **argv) {
#ifdef _WIN32
    (void)argc;
    (void)argv;
    int count = 0;
    auto wide = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!wide)
        return 2;
    std::vector<std::string> strings;
    for (int i = 0; i < count; ++i)
        strings.push_back(sandbox::detail::utf8_from_wide(wide[i]));
    LocalFree(wide);
    std::vector<char *> args;
    for (auto &value : strings)
        args.push_back(value.data());
    args.push_back(nullptr);
    return sandbox::service_main(static_cast<int>(args.size() - 1), args.data());
#else
    return sandbox::service_main(argc, argv);
#endif
}
