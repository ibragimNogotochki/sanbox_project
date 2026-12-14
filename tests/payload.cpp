#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#endif

int main(int argc, char **argv) {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif
    std::string mode = argc > 1 ? argv[1] : "echo";
    if (mode == "echo") {
        std::cout << (argc > 2 ? argv[2] : "hello") << '\n';
        return 0;
    }
    if (mode == "stderr") {
        std::cerr << "error text\n";
        return 0;
    }
    if (mode == "exit42")
        return 42;
    if (mode == "spawn") {
#ifdef _WIN32
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        wchar_t command[] = L"cmd.exe /c exit 0";
        if (CreateProcessW(nullptr, command, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                           &process)) {
            TerminateProcess(process.hProcess, 1);
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            return 99;
        }
        auto code = GetLastError();
        return code == ERROR_NOT_ENOUGH_QUOTA || code == ERROR_ACCESS_DENIED || code == ERROR_NOT_SUPPORTED ? 1816
                                                                                                            : 99;
#else
        return 0;
#endif
    }
    if (mode == "access") {
#ifdef _WIN32
        wchar_t path[] = L"C:\\Windows\\System32\\kernel32.dll";
        HANDLE file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                  OPEN_EXISTING, 0, nullptr);
        if (file != INVALID_HANDLE_VALUE) {
            CloseHandle(file);
            return 99;
        }
        return GetLastError() == ERROR_ACCESS_DENIED ? 0 : 99;
#else
        return 0;
#endif
    }
    if (mode == "registry") {
#ifdef _WIN32
        HKEY key = nullptr;
        auto code = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_WRITE, &key);
        if (code == ERROR_SUCCESS) {
            RegCloseKey(key);
            return 99;
        }
        return code == ERROR_ACCESS_DENIED ? 0 : 99;
#else
        return 0;
#endif
    }
    if (mode == "stdin") {
        std::string data((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
        std::cout << data;
        return 0;
    }
    if (mode == "sleep") {
        int ms = argc > 2 ? std::atoi(argv[2]) : 2000;
        std::this_thread::sleep_for(std::chrono::milliseconds(ms));
        std::cout << "awake\n";
        return 0;
    }
    if (mode == "cpu") {
        volatile unsigned long long value = 1;
        while (true)
            value = value * 1664525ULL + 1013904223ULL;
    }
    if (mode == "flood") {
        std::string block(65536, 'x');
        for (int i = 0; i < 64; ++i) {
            std::cout.write(block.data(), static_cast<std::streamsize>(block.size()));
            std::cout.flush();
        }
        return 0;
    }
    if (mode == "binary") {
        const char data[] = {0, 1, 2, 3, 4, static_cast<char>(255)};
        std::cout.write(data, sizeof(data));
        return 0;
    }
    if (mode == "crash") {
#ifdef _WIN32
        RaiseException(EXCEPTION_ACCESS_VIOLATION, EXCEPTION_NONCONTINUABLE, 0, nullptr);
#else
        std::abort();
#endif
    }
    if (mode == "env") {
        const char *value = std::getenv("SANDBOX_RUN_ID");
        std::cout << (value ? value : "missing") << '\n';
        return 0;
    }
    if (mode == "file") {
        std::ofstream file("marker.txt");
        file << "marker";
        return file ? 0 : 1;
    }
    if (mode == "args") {
        for (int i = 2; i < argc; ++i)
            std::cout << '[' << argv[i] << "]\n";
        return 0;
    }
    if (mode == "alloc") {
        std::size_t size =
            argc > 2 ? static_cast<std::size_t>(std::strtoull(argv[2], nullptr, 10)) : 128ULL * 1024 * 1024;
        std::vector<unsigned char> data(size, 1);
        volatile unsigned char value = data[size - 1];
        (void)value;
        std::cout << "allocated\n";
        return 0;
    }
    std::cerr << "unknown mode\n";
    return 2;
}
