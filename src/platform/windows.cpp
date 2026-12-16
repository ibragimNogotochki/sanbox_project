#ifdef _WIN32
#include "sandbox/sandbox.hpp"
#include "../internal.hpp"
#include "../protocol.hpp"
#include "windows_internal.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace sandbox::detail {
namespace {
std::atomic<bool> global_stopping{false};
SERVICE_STATUS_HANDLE service_status = nullptr;
SERVICE_STATUS status{};
std::string global_config_path;
void report(DWORD state, DWORD code = 0) {
    if (!service_status)
        return;
    status.dwCurrentState = state;
    status.dwWin32ExitCode = code;
    status.dwCheckPoint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING ? status.dwCheckPoint + 1 : 0;
    status.dwWaitHint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING ? 3000 : 0;
    SetServiceStatus(service_status, &status);
}
BOOL WINAPI console_control(DWORD command) {
    if (command == CTRL_C_EVENT || command == CTRL_BREAK_EVENT || command == CTRL_CLOSE_EVENT ||
        command == CTRL_SHUTDOWN_EVENT) {
        global_stopping.store(true);
        return TRUE;
    }
    return FALSE;
}
void WINAPI control(DWORD command) {
    if (command == SERVICE_CONTROL_STOP || command == SERVICE_CONTROL_SHUTDOWN) {
        report(SERVICE_STOP_PENDING);
        global_stopping.store(true);
    } else if (command == SERVICE_CONTROL_INTERROGATE)
        report(status.dwCurrentState);
}
void WINAPI service_entry(DWORD, LPWSTR *) {
    service_status = RegisterServiceCtrlHandlerW(L"SandboxRunner", control);
    if (!service_status)
        return;
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    report(SERVICE_START_PENDING);
    try {
        auto config = std::filesystem::exists(path_from_utf8(global_config_path))
                          ? config_from_json(read_file(global_config_path))
                          : default_config();
        report(SERVICE_RUNNING);
        serve_pipe(config, global_stopping);
        report(SERVICE_STOPPED);
    } catch (const std::exception &e) {
        emit_log(default_config().log_file, std::string("SERVICE ERROR: ") + e.what());
        report(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR);
    }
}

struct Overlap {
    OVERLAPPED value{};
    Handle event;
    Overlap() {
        event.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!event.get())
            win_check(false, "CreateEvent");
        value.hEvent = event.get();
    }
};
void io_complete(HANDLE handle, Overlap &overlap, DWORD &transferred, DWORD timeout, const char *operation) {
    auto wait = WaitForSingleObject(overlap.event.get(), timeout);
    if (wait == WAIT_TIMEOUT) {
        CancelIoEx(handle, &overlap.value);
        throw Error(std::string("pipe I/O timed out (") + operation + ")");
    }
    if (wait != WAIT_OBJECT_0)
        win_check(false, "WaitForSingleObject pipe");
    if (!GetOverlappedResult(handle, &overlap.value, &transferred, FALSE))
        win_check(false, "GetOverlappedResult pipe");
}
void read_exact(HANDLE handle, std::string &data, std::size_t length, DWORD timeout) {
    data.resize(length);
    std::size_t offset = 0;
    auto start = Clock::now();
    while (offset < length) {
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
        if (elapsed >= static_cast<long long>(timeout))
            throw Error("pipe I/O timed out (read)");
        Overlap overlap;
        DWORD got = 0;
        if (!ReadFile(handle, data.data() + offset, static_cast<DWORD>(length - offset), &got, &overlap.value)) {
            auto code = GetLastError();
            if (code != ERROR_IO_PENDING)
                throw Error(process_error("ReadFile pipe", code));
            io_complete(handle, overlap, got, timeout - static_cast<DWORD>(elapsed), "read");
        }
        offset += got;
        if (!got)
            throw Error("pipe closed");
    }
}
void write_exact(HANDLE handle, const std::string &data, DWORD timeout) {
    std::size_t offset = 0;
    auto start = Clock::now();
    while (offset < data.size()) {
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
        if (elapsed >= static_cast<long long>(timeout))
            throw Error("pipe I/O timed out (write)");
        Overlap overlap;
        DWORD sent = 0;
        if (!WriteFile(handle, data.data() + offset, static_cast<DWORD>(data.size() - offset), &sent, &overlap.value)) {
            auto code = GetLastError();
            if (code != ERROR_IO_PENDING)
                throw Error(process_error("WriteFile pipe", code));
            io_complete(handle, overlap, sent, timeout - static_cast<DWORD>(elapsed), "write");
        }
        offset += sent;
        if (!sent)
            throw Error("pipe closed");
    }
}
std::string read_message(HANDLE handle, DWORD timeout, std::uint32_t max_length = max_frame_bytes) {
    std::string header;
    read_exact(handle, header, frame_header_size, timeout);
    auto length = frame_length(header);
    if (length > max_length)
        throw Error("request frame too large");
    std::string payload;
    read_exact(handle, payload, length, timeout);
    if (!frame_valid(header, payload))
        throw Error("frame CRC mismatch");
    return payload;
}
std::wstring pipe_acl(const RunnerConfig &config) {
    std::wstring acl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    try {
        auto sid = client_group_sid();
        // Read/write data and attributes, READ_CONTROL and SYNCHRONIZE; never grant FILE_CREATE_PIPE_INSTANCE (0x4).
        acl += L"(A;;0x120183;;;" + wide_from_utf8(sid) + L")";
    } catch (const std::exception &e) {
        emit_log(config.log_file, std::string("SERVICE ERROR: SandboxRunnerClients group unavailable: ") + e.what() +
                                      "; pipe access is limited to SYSTEM/Administrators; run --setup and restart the service");
    }
    return acl;
}
std::string pipe_access_error(const std::string &operation, DWORD code) {
    auto message = process_error(operation, code);
    if (code == ERROR_ACCESS_DENIED)
        message += "; access requires SYSTEM, Administrators, or membership in the local SandboxRunnerClients group; "
                   "sign out and back in after group changes; restart SandboxRunner if the group was created after "
                   "service startup";
    return message;
}
std::string current_executable_impl() {
    std::wstring path(32768, L'\0');
    auto n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!n || n >= path.size())
        throw Error("GetModuleFileName failed");
    path.resize(n);
    return utf8_from_wide(path);
}
class PipeWorkers {
  public:
    PipeWorkers(ISandboxRunner &runner, const RunnerConfig &config) : runner_(runner), config_(config) {
        workers_.reserve(capacity_);
    }
    ~PipeWorkers() { shutdown(); }
    bool full() {
        std::lock_guard<std::mutex> lock(mutex_);
        return busy_ >= capacity_;
    }
    void dispatch(HANDLE pipe) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (busy_ >= capacity_)
            throw Error("named pipe worker pool is full");
        if (busy_ >= workers_.size() && workers_.size() < capacity_)
            workers_.emplace_back([this] { work(); });
        pending_.push_back(pipe);
        ++busy_;
        condition_.notify_one();
    }
    void shutdown() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stopping_ = true;
            condition_.notify_all();
        }
        for (auto &worker : workers_)
            if (worker.joinable())
                worker.join();
    }

  private:
    void work() {
        while (true) {
            HANDLE handle = nullptr;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                condition_.wait(lock, [this] { return stopping_ || !pending_.empty(); });
                if (pending_.empty())
                    return;
                handle = pending_.front();
                pending_.pop_front();
            }
            Handle owned(handle);
            try {
                auto request = read_message(handle, 10000, 4U * 1024U * 1024U);
                auto response = handle_request(runner_, request);
                write_exact(handle, encode_frame(response), 10000);
                // DisconnectNamedPipe discards unread data. Wait for the client to consume the response first.
                if (!FlushFileBuffers(handle)) {
                    auto code = GetLastError();
                    if (code != ERROR_BROKEN_PIPE && code != ERROR_NO_DATA && code != ERROR_PIPE_NOT_CONNECTED)
                        win_check(false, "FlushFileBuffers pipe");
                }
            } catch (const std::exception &e) {
                emit_log(config_.log_file, std::string("PIPE ERROR: ") + e.what());
            }
            DisconnectNamedPipe(handle);
            owned.reset();
            {
                std::lock_guard<std::mutex> lock(mutex_);
                --busy_;
            }
        }
    }
    static constexpr std::size_t capacity_ = 32;
    ISandboxRunner &runner_;
    const RunnerConfig &config_;
    std::mutex mutex_;
    std::condition_variable condition_;
    std::deque<HANDLE> pending_;
    std::vector<std::thread> workers_;
    std::size_t busy_ = 0;
    bool stopping_ = false;
};
} // namespace

std::string current_executable() {
    return current_executable_impl();
}

std::string pipe_exchange(const std::string &pipe_name, const std::string &request, std::uint32_t timeout_ms) {
    auto name = wide_from_utf8(pipe_name);
    auto start = Clock::now();
    auto availability = std::min<std::uint32_t>(timeout_ms, 5000);
    auto elapsed_ms = [&]() {
        return static_cast<DWORD>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count());
    };
    Handle pipe;
    while (true) {
        auto elapsed = elapsed_ms();
        if (elapsed >= availability)
            throw Error("SandboxRunner service is not available (start it with SandboxService.exe --start)");
        if (WaitNamedPipeW(name.c_str(), std::min<DWORD>(availability - elapsed, 1000))) {
            pipe.reset(CreateFileW(name.c_str(), FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE, 0, nullptr,
                                   OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
            if (pipe.get() != INVALID_HANDLE_VALUE)
                break;
            auto code = GetLastError();
            if (code != ERROR_PIPE_BUSY && code != ERROR_FILE_NOT_FOUND && code != ERROR_PIPE_NOT_CONNECTED &&
                code != ERROR_NO_DATA)
                throw Error(pipe_access_error("open SandboxRunner pipe", code));
        } else {
            auto code = GetLastError();
            if (code != ERROR_FILE_NOT_FOUND && code != ERROR_SEM_TIMEOUT && code != ERROR_PIPE_BUSY &&
                code != ERROR_PIPE_NOT_CONNECTED && code != ERROR_NO_DATA)
                throw Error(pipe_access_error("WaitNamedPipe", code));
        }
        // Another client can take the available instance between WaitNamedPipe and CreateFile. Retry only before
        // connecting: once a request has been sent it must never be retried, because it could already be running.
        if (elapsed_ms() < availability)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    write_exact(pipe.get(), encode_frame(request), timeout_ms);
    return read_message(pipe.get(), timeout_ms);
}

void serve_pipe(const RunnerConfig &config, std::atomic<bool> &stopping) {
    auto runner = create_runner(config);
    std::string cleanup_error;
    try {
        cleanup_old_runs(config.runs_root);
    } catch (const std::exception &e) {
        cleanup_error = e.what();
    }
    try {
        cleanup_stale_run_state(config);
    } catch (const std::exception &e) {
        if (cleanup_error.empty())
            cleanup_error = e.what();
        else
            cleanup_error += std::string("; ") + e.what();
    }
    if (!cleanup_error.empty())
        throw Error(cleanup_error);
    // Reuse pipe workers: a new thread per request leaves a large Windows working-set high-water mark.
    PipeWorkers workers(*runner, config);
    auto name = wide_from_utf8(default_pipe_name());
    auto sddl = pipe_acl(config);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        win_check(false, "pipe ACL");
    LocalMemory memory(descriptor);
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = descriptor;
    sa.bInheritHandle = FALSE;
    while (!stopping.load()) {
        if (workers.full()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            continue;
        }
        Handle pipe(CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                     PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 32,
                                     65536, 65536, 0, &sa));
        if (pipe.get() == INVALID_HANDLE_VALUE) {
            auto code = GetLastError();
            if (code == ERROR_PIPE_BUSY || code == ERROR_NO_SYSTEM_RESOURCES) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }
            throw Error(process_error("CreateNamedPipe", code));
        }
        Overlap overlap;
        if (!ConnectNamedPipe(pipe.get(), &overlap.value)) {
            auto code = GetLastError();
            if (code == ERROR_PIPE_CONNECTED) {
            } else if (code == ERROR_IO_PENDING) {
                while (!stopping.load()) {
                    auto wait = WaitForSingleObject(overlap.event.get(), 100);
                    if (wait == WAIT_OBJECT_0)
                        break;
                    if (wait != WAIT_TIMEOUT)
                        win_check(false, "ConnectNamedPipe wait");
                }
                if (stopping.load()) {
                    CancelIoEx(pipe.get(), &overlap.value);
                    break;
                }
                DWORD transferred = 0;
                if (!GetOverlappedResult(pipe.get(), &overlap.value, &transferred, FALSE)) {
                    auto error = GetLastError();
                    if (error == ERROR_PIPE_CONNECTED) {
                    } else {
                        continue;
                    }
                }
            } else {
                continue;
            }
        }
        if (stopping.load())
            break;
        if (workers.full()) {
            DisconnectNamedPipe(pipe.get());
            continue;
        }
        try {
            workers.dispatch(pipe.get());
            pipe.release();
        } catch (const std::exception &e) {
            emit_log(config.log_file, std::string("PIPE ERROR: ") + e.what());
            DisconnectNamedPipe(pipe.get());
        }
    }
    runner->shutdown();
    workers.shutdown();
    shutdown_security_trace();
}

void install_service(const std::string &executable) {
    auto executable_path = path_from_utf8(executable).is_absolute() ? executable : current_executable_impl();
    auto service = path_string(path_from_utf8(executable_path).filename());
    if (service != "SandboxService.exe") {
        auto parent = path_from_utf8(executable_path).parent_path();
        auto candidate = parent / "SandboxService.exe";
        if (std::filesystem::exists(candidate))
            return install_service(path_string(candidate));
        throw Error("SandboxService.exe must be next to sandboxctl.exe");
    }
    auto path = wide_from_utf8(executable_path);
    std::wstring quoted = L"\"" + path + L"\"";
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!manager)
        win_check(false, "OpenSCManager");
    struct Manager {
        SC_HANDLE h;
        ~Manager() {
            CloseServiceHandle(h);
        }
    } guard{manager};
    wchar_t dependencies[] = L"BFE\0ProfSvc\0";
    SC_HANDLE handle = CreateServiceW(manager, L"SandboxRunner", L"SandboxRunner", SERVICE_ALL_ACCESS,
                                      SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                      quoted.c_str(), nullptr, nullptr, dependencies, nullptr, nullptr);
    if (!handle) {
        auto code = GetLastError();
        if (code == ERROR_SERVICE_EXISTS) {
            handle = OpenServiceW(manager, L"SandboxRunner", SERVICE_CHANGE_CONFIG);
            if (!handle)
                win_check(false, "OpenService update dependencies");
            if (!ChangeServiceConfigW(handle, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, quoted.c_str(),
                                      nullptr, nullptr, dependencies, nullptr, nullptr, nullptr)) {
                auto change = GetLastError();
                CloseServiceHandle(handle);
                throw Error(process_error("ChangeServiceConfig BFE/ProfSvc", change));
            }
            CloseServiceHandle(handle);
            return;
        }
        throw Error(process_error("CreateService", code));
    }
    CloseServiceHandle(handle);
}
void uninstall_service() {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        win_check(false, "OpenSCManager");
    struct Manager {
        SC_HANDLE h;
        ~Manager() {
            CloseServiceHandle(h);
        }
    } guard{manager};
    SC_HANDLE handle = OpenServiceW(manager, L"SandboxRunner", DELETE | SERVICE_STOP);
    if (!handle) {
        if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST)
            return;
        win_check(false, "OpenService");
    }
    struct Service {
        SC_HANDLE h;
        ~Service() {
            CloseServiceHandle(h);
        }
    } service{handle};
    SERVICE_STATUS state{};
    ControlService(handle, SERVICE_CONTROL_STOP, &state);
    if (!DeleteService(handle))
        win_check(false, "DeleteService");
}
void start_service() {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        win_check(false, "OpenSCManager");
    struct Manager {
        SC_HANDLE h;
        ~Manager() {
            CloseServiceHandle(h);
        }
    } guard{manager};
    SC_HANDLE handle = OpenServiceW(manager, L"SandboxRunner", SERVICE_START | SERVICE_QUERY_STATUS);
    if (!handle)
        win_check(false, "OpenService");
    struct Service {
        SC_HANDLE h;
        ~Service() {
            CloseServiceHandle(h);
        }
    } service{handle};
    if (!StartServiceW(handle, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
        win_check(false, "StartService");
}
void stop_service() {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        win_check(false, "OpenSCManager");
    struct Manager {
        SC_HANDLE h;
        ~Manager() {
            CloseServiceHandle(h);
        }
    } guard{manager};
    SC_HANDLE handle = OpenServiceW(manager, L"SandboxRunner", SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!handle)
        win_check(false, "OpenService");
    struct Service {
        SC_HANDLE h;
        ~Service() {
            CloseServiceHandle(h);
        }
    } service{handle};
    SERVICE_STATUS state{};
    if (!ControlService(handle, SERVICE_CONTROL_STOP, &state) && GetLastError() != ERROR_SERVICE_NOT_ACTIVE)
        win_check(false, "ControlService stop");
}
int run_service(const std::string &config_path, bool console) {
    global_config_path = config_path.empty() ? default_config_path() : config_path;
    if (console) {
        SetConsoleCtrlHandler(console_control, TRUE);
        auto config = std::filesystem::exists(path_from_utf8(global_config_path))
                          ? config_from_json(read_file(global_config_path))
                          : default_config();
        serve_pipe(config, global_stopping);
        return 0;
    }
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<LPWSTR>(L"SandboxRunner"), service_entry}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) {
        auto code = GetLastError();
        std::cerr << process_error("StartServiceCtrlDispatcher", code) << '\n';
        return 1;
    }
    return 0;
}

} // namespace sandbox::detail

namespace sandbox {
int service_main(int argc, char **argv) {
    try {
        std::string command = argc > 1 ? argv[1] : "";
        std::string config_path;
        for (int i = 2; i < argc; ++i)
            if (std::string(argv[i]) == "--config" && i + 1 < argc)
                config_path = argv[++i];
        if (command == "--install" || command == "install") {
            detail::install_service(argv[0]);
            return 0;
        }
        if (command == "--uninstall" || command == "uninstall") {
            detail::uninstall_service();
            return 0;
        }
        if (command == "--start" || command == "start") {
            detail::start_service();
            return 0;
        }
        if (command == "--stop" || command == "stop") {
            detail::stop_service();
            return 0;
        }
        if (command == "--setup" || command == "setup") {
            std::string identity = "sbx_user";
            for (int i = 2; i < argc; ++i)
                if (std::string(argv[i]) == "--identity" && i + 1 < argc)
                    identity = argv[++i];
            detail::provision_identity(identity);
            auto root = detail::path_from_utf8(detail::service_data_root());
            auto binary = detail::path_from_utf8(detail::current_executable());
            auto source = binary.parent_path() / "profiles.json";
            if (!std::filesystem::exists(source))
                source = binary.parent_path().parent_path() / "profiles.json";
            if (!std::filesystem::exists(source))
                source = binary.parent_path().parent_path() / "share" / "sandbox" / "profiles.json";
            if (identity != "sbx_user" && !std::filesystem::exists(root / "config.json")) {
                auto setup_config = default_config();
                setup_config.identity = identity;
                detail::write_file(detail::path_string(root / "config.json"), detail::config_to_json(setup_config));
            }
            if (!std::filesystem::exists(root / "profiles.json")) {
                if (std::filesystem::exists(source))
                    std::filesystem::copy_file(source, root / "profiles.json");
                else
                    detail::write_file(detail::path_string(root / "profiles.json"), profiles_json(default_profiles()));
            }
            return 0;
        }
        return detail::run_service(config_path, command == "--console" || command == "console");
    } catch (const std::exception &e) {
        std::cerr << "[sandbox] " << e.what() << '\n';
        return 1;
    }
}
} // namespace sandbox
#endif
