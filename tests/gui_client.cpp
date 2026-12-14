#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <sddl.h>

#include "sandbox/sandbox.hpp"
#include "../src/gui/controls.hpp"
#include "../src/gui/model.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {
using namespace sandbox;
using namespace sandbox::gui;

void require(bool condition, const std::string &message) {
    if (!condition)
        throw std::runtime_error(message);
}
std::string win32(const std::string &operation) {
    return operation + ": " + std::to_string(GetLastError());
}
bool member(PSID sid) {
    BOOL value = FALSE;
    require(CheckTokenMembership(nullptr, sid, &value) != 0, win32("CheckTokenMembership"));
    return value != FALSE;
}
bool administrator() {
    PSID sid = nullptr;
    require(ConvertStringSidToSidW(L"S-1-5-32-544", &sid) != 0, win32("ConvertStringSidToSid Administrators"));
    auto value = member(sid);
    LocalFree(sid);
    return value;
}
bool client_group() {
    wchar_t computer[256]{};
    DWORD length = 256;
    require(GetComputerNameW(computer, &length) != 0, win32("GetComputerName"));
    auto name = std::wstring(computer, length) + L"\\SandboxRunnerClients";
    DWORD sid_size = 0, domain_size = 0;
    SID_NAME_USE use{};
    LookupAccountNameW(nullptr, name.c_str(), nullptr, &sid_size, nullptr, &domain_size, &use);
    require(GetLastError() == ERROR_INSUFFICIENT_BUFFER, win32("LookupAccountName SandboxRunnerClients"));
    std::vector<unsigned char> sid(sid_size);
    std::wstring domain(domain_size, L'\0');
    require(LookupAccountNameW(nullptr, name.c_str(), sid.data(), &sid_size, domain.data(), &domain_size, &use) != 0,
            win32("LookupAccountName SandboxRunnerClients"));
    return member(sid.data());
}

template <class Fn> void denied(Fn fn, const std::string &operation) {
    try {
        fn();
    } catch (const std::exception &e) {
        auto message = std::string(e.what());
        require(message.find(": 5 ") != std::string::npos && message.find("SandboxRunnerClients") != std::string::npos,
                operation + " returned an unexpected error: " + message);
        return;
    }
    throw std::runtime_error(operation + " unexpectedly succeeded without group membership");
}

std::string text(HWND window) {
    if (!window)
        return {};
    DWORD_PTR length = 0;
    if (!SendMessageTimeoutW(window, WM_GETTEXTLENGTH, 0, 0, SMTO_ABORTIFHUNG, 2000, &length))
        return {};
    if (length == 0 || length > 65536)
        return {};
    std::wstring value(static_cast<std::size_t>(length) + 1, L'\0');
    DWORD_PTR copied = 0;
    if (!SendMessageTimeoutW(window, WM_GETTEXT, value.size(), reinterpret_cast<LPARAM>(value.data()), SMTO_ABORTIFHUNG,
                             2000, &copied))
        return {};
    value.resize(static_cast<std::size_t>(copied));
    auto size = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (!size)
        return {};
    std::string result(static_cast<std::size_t>(size), '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(), size, nullptr, nullptr))
        return {};
    return result;
}
std::string control_text(HWND window, int id) {
    return text(GetDlgItem(window, id));
}
bool set_text(HWND window, int id, const std::wstring &value) {
    auto control = GetDlgItem(window, id);
    if (!control)
        return false;
    DWORD_PTR result = 0;
    return SendMessageTimeoutW(control, WM_SETTEXT, 0, reinterpret_cast<LPARAM>(value.c_str()), SMTO_ABORTIFHUNG, 2000,
                               &result) != 0;
}

BOOL CALLBACK find_gui(HWND window, LPARAM parameter) {
    auto &found = *reinterpret_cast<std::pair<DWORD, HWND> *>(parameter);
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid != found.first)
        return TRUE;
    wchar_t name[64]{};
    if (GetClassNameW(window, name, 64) && std::wstring(name) == L"SandboxRunner.Gui") {
        found.second = window;
        return FALSE;
    }
    return TRUE;
}
class GuiProcess {
  public:
    GuiProcess() {
        wchar_t module[32768]{};
        auto size = GetModuleFileNameW(nullptr, module, 32768);
        require(size && size < 32768, win32("GetModuleFileName"));
        auto path = std::filesystem::path(module).parent_path() / L"sandboxgui.exe";
        auto command = L"\"" + path.wstring() + L"\"";
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESHOWWINDOW;
        startup.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION info{};
        require(CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup,
                               &info) != 0,
                win32("CreateProcess sandboxgui.exe"));
        process = info.hProcess;
        CloseHandle(info.hThread);
        pid = info.dwProcessId;
    }
    ~GuiProcess() {
        if (process) {
            if (WaitForSingleObject(process, 0) == WAIT_TIMEOUT) {
                if (window)
                    PostMessageW(window, WM_CLOSE, 0, 0);
                if (WaitForSingleObject(process, 2000) == WAIT_TIMEOUT)
                    TerminateProcess(process, 1);
            }
            CloseHandle(process);
        }
    }
    HWND find() {
        std::pair<DWORD, HWND> found{pid, nullptr};
        EnumWindows(find_gui, reinterpret_cast<LPARAM>(&found));
        if (found.second)
            window = found.second;
        return window;
    }
    bool alive() const {
        return WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
    }
    std::string exit() const {
        DWORD code = 0;
        GetExitCodeProcess(process, &code);
        return std::to_string(code);
    }
    HWND window = nullptr;

  private:
    HANDLE process = nullptr;
    DWORD pid = 0;
};

template <class Fn> bool wait_for(GuiProcess &process, Fn condition, int milliseconds) {
    auto start = std::chrono::steady_clock::now();
    while (std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count() <
           milliseconds) {
        if (condition())
            return true;
        if (!process.alive())
            throw std::runtime_error("sandboxgui.exe exited early with code " + process.exit());
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return false;
}
void gui_run() {
    GuiProcess process;
    require(wait_for(process, [&] { return process.find() != nullptr; }, 10000), "GUI window did not appear");
    auto window = process.window;
    require(wait_for(process, [&] { return IsWindowEnabled(GetDlgItem(window, IdRun)) != 0; }, 15000),
            "GUI did not become online: " + control_text(window, IdServiceStatus) + " / " +
                control_text(window, IdWarnings));
    require(control_text(window, IdExe) == "cmd.exe", "GUI did not retain the default command");
    require(SendMessageW(GetDlgItem(window, IdProfile), CB_GETCURSEL, 0, 0) == 0, "GUI did not select strict");
    require(set_text(window, IdArgs, L"/c exit 42"), "GUI could not set arguments");
    auto button = GetDlgItem(window, IdRun);
    require(button && PostMessageW(window, WM_COMMAND, MAKEWPARAM(IdRun, BN_CLICKED), reinterpret_cast<LPARAM>(button)),
            win32("GUI run button"));
    require(wait_for(process, [&] {
                auto status = control_text(window, IdResultStatus);
                return status.find(reason_label(Reason::Exit)) != std::string::npos &&
                       status.find("42") != std::string::npos && IsWindowEnabled(GetDlgItem(window, IdRun)) != 0;
            }, 30000),
            "GUI did not show exit 42: " + control_text(window, IdResultStatus) + " / " +
                control_text(window, IdWarnings));
    auto id = control_text(window, IdRunId);
    require(id.rfind("ID: ", 0) == 0 && is_valid_run_id(id.substr(4)), "GUI did not show a valid run UUID: " + id);
    auto result = create_pipe_runner()->inspect(id.substr(4));
    require(result.reason == Reason::Exit && result.exit_code == 42 && result.error.empty(),
            "GUI run UUID did not correspond to exit 42: " + result.error);
    require(create_pipe_runner()->clean(id.substr(4)), "GUI run history could not be cleaned");
    std::cout << "GUI window: online, strict cmd.exe exit 42 and inspect passed\n";
}

void pipe_run() {
    require(ping_service(), "pipe ping failed");
    auto runner = create_pipe_runner();
    auto profiles = runner->profiles();
    for (const auto *name : {"strict", "jit-friendly", "debug"})
        require(std::find(profiles.begin(), profiles.end(), name) != profiles.end(), std::string("missing profile: ") + name);
    (void)runner->history();
    Form form;
    auto built = build_request(form);
    require(built.ok, "GUI form rejected default command: " + built.error);
    auto result = runner->run(built.request);
    require(result.reason == Reason::Exit && result.exit_code == 0 && result.error.empty() &&
                result.stdout_stream.data.find("Hello from SandboxRunner") != std::string::npos,
            "GUI default command failed: " + result.error + " / " + result.stdout_stream.data);
    auto inspected = runner->inspect(result.run_id);
    require(inspected.run_id == result.run_id && inspected.stdout_stream.data == result.stdout_stream.data,
            "GUI default run inspect failed");
    auto history = runner->history();
    require(std::any_of(history.begin(), history.end(), [&](const RunResult &entry) { return entry.run_id == result.run_id; }),
            "GUI default run missing from history");
    require(runner->clean(result.run_id), "GUI default run could not be cleaned");
    std::cout << "pipe: ping, profiles, history, GUI default command and inspect passed\n";
}
} // namespace

int main(int argc, char **argv) {
    try {
        require(argc == 2 && (std::string(argv[1]) == "--authorized" || std::string(argv[1]) == "--denied"),
                "usage: sandbox_gui_client_test --authorized|--denied");
        require(!administrator(), "test must run as a standard non-administrator user");
        auto authorized = std::string(argv[1]) == "--authorized";
        require(client_group() == authorized, authorized ? "client group missing from token" : "client group unexpectedly in token");
        if (authorized) {
            pipe_run();
            gui_run();
        } else {
            denied([] { (void)ping_service(); }, "ping");
            auto runner = create_pipe_runner();
            denied([&] { (void)runner->profiles(); }, "profiles");
            denied([&] { (void)runner->history(); }, "history");
            denied([&] { (void)runner->run(build_request(Form{}).request); }, "run");
            std::cout << "unauthorized standard user: ping, profiles, history and run denied\n";
        }
        return 0;
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
