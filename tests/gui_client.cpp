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
bool click(HWND owner, int id) {
    auto button = GetDlgItem(owner, id);
    return button && PostMessageW(owner, WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), reinterpret_cast<LPARAM>(button));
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
struct DialogSearch {
    DWORD pid;
    int control;
    HWND window = nullptr;
};
BOOL CALLBACK find_dialog(HWND window, LPARAM parameter) {
    auto &found = *reinterpret_cast<DialogSearch *>(parameter);
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid == found.pid && GetDlgItem(window, found.control)) {
        found.window = window;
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
    HWND dialog(int control) const {
        DialogSearch found{pid, control, nullptr};
        EnumWindows(find_dialog, reinterpret_cast<LPARAM>(&found));
        return found.window;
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
    require(control_text(window, IdPipe) == default_pipe_name(), "GUI did not show the default pipe");
    require(IsWindowEnabled(GetDlgItem(window, IdProfiles)) && IsWindowEnabled(GetDlgItem(window, IdOperationJson)) &&
                IsWindowEnabled(GetDlgItem(window, IdOperationExport)),
            "GUI did not expose profile and operation JSON controls");
    require(SendMessageW(GetDlgItem(window, IdProfile), CB_GETCURSEL, 0, 0) == 0, "GUI did not select strict");
    require(click(window, IdAdvanced), "GUI could not open advanced limits");
    HWND advanced = nullptr;
    require(wait_for(process, [&] { advanced = process.dialog(IDC_ADV_RATE); return advanced != nullptr; }, 5000),
            "GUI advanced limits dialog did not open");
    require(set_text(advanced, IDC_ADV_RATE, L"2500") && click(advanced, IDOK), "GUI could not apply exact CPU limit");
    require(wait_for(process, [&] { return !IsWindow(advanced); }, 5000), "GUI advanced dialog did not close");
    require(click(window, IdSettings), "GUI could not open service settings");
    HWND settings = nullptr;
    require(wait_for(process, [&] { settings = process.dialog(IDC_SVC_SETUP); return settings != nullptr; }, 5000),
            "GUI service dialog did not open");
    require(GetDlgItem(settings, IDC_SVC_INSTALL) && GetDlgItem(settings, IDC_SVC_START) &&
                GetDlgItem(settings, IDC_SVC_STOP) && GetDlgItem(settings, IDC_SVC_UNINSTALL) &&
                GetDlgItem(settings, IDC_SVC_CONSOLE) && GetDlgItem(settings, IDC_SVC_IDENTITY),
            "GUI service dialog did not expose SCM commands and identity");
    require(click(settings, IDCANCEL), "GUI could not close service settings");
    require(wait_for(process, [&] { return !IsWindow(settings); }, 5000), "GUI service dialog did not close");
    auto explicit_id = new_run_id();
    std::wstring wide_id(explicit_id.begin(), explicit_id.end());
    require(set_text(window, IdRunIdInput, wide_id), "GUI could not set explicit UUID");
    auto literal = GetDlgItem(window, IdArgsLiteral);
    require(literal && SendMessageW(literal, BM_CLICK, 0, 0) == 0, "GUI could not switch to literal arguments");
    require(set_text(window, IdArgs, L"/c\r\nexit\r\n42"), "GUI could not set literal arguments");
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
    require(id == "ID: " + explicit_id, "GUI did not retain explicit UUID: " + id);
    auto result = create_pipe_runner()->inspect(explicit_id);
    require(result.reason == Reason::Exit && result.exit_code == 42 && result.error.empty(),
            "GUI run UUID did not correspond to exit 42: " + result.error);
    require(set_text(window, IdHistoryId, wide_id) && IsWindowEnabled(GetDlgItem(window, IdInspect)) &&
                IsWindowEnabled(GetDlgItem(window, IdCancelById)) && IsWindowEnabled(GetDlgItem(window, IdClean)),
            "GUI manual UUID did not enable history actions");
    require(set_text(window, IdResultStatus, L"waiting-inspect") && click(window, IdInspect),
            "GUI could not inspect a manual UUID");
    require(wait_for(process, [&] {
                auto status = control_text(window, IdResultStatus);
                return status.find(reason_label(Reason::Exit)) != std::string::npos && status.find("42") != std::string::npos;
            }, 15000), "GUI manual inspect did not show exit 42");
    require(set_text(window, IdWarnings, L"waiting-cancel") && click(window, IdCancelById),
            "GUI could not request cancellation by manual UUID");
    require(wait_for(process, [&] { return control_text(window, IdWarnings).find("Запуск уже завершён") != std::string::npos; }, 15000),
            "GUI did not report cancellation of a completed manual UUID");
    require(create_pipe_runner()->clean(explicit_id), "GUI run history could not be cleaned");
    std::cout << "GUI window: controls, explicit UUID, literal arguments, strict exit 42, inspect and cancel passed\n";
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
