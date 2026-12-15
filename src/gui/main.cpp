#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <objbase.h>

#include "controls.hpp"
#include "model.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {
using namespace sandbox;
using namespace sandbox::gui;

constexpr UINT event_message = WM_APP + 42;
constexpr UINT service_action_message = WM_APP + 43;
constexpr int max_preview = 256 * 1024;
constexpr wchar_t window_class[] = L"SandboxRunner.Gui";

enum class ServiceState { Checking, Online, Offline };
enum class EventType { Service, Profiles, Run, Cancel, History, HistoryJson, Inspect, Clean, ServiceAction };

struct Event {
    EventType type = EventType::Service;
    bool ok = false;
    bool record = true;
    std::string error;
    std::string id;
    std::string pipe;
    std::string message;
    ServiceAction action = ServiceAction::Setup;
    RunResult result;
    std::vector<RunResult> history;
    std::vector<std::string> profiles;
};

struct AdvancedState {
    std::string rate, process, job, output;
};

struct ServiceDialogState {
    std::string config, identity;
    bool busy = false;
    HWND *active = nullptr;
    bool *running = nullptr;
};

struct ServiceRequest {
    ServiceAction action;
    std::string identity, config;
};

std::wstring wide(const std::string &text) {
    if (text.empty())
        return {};
    int count =
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (!count)
        count = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (!count)
        return L"[некорректная кодировка]";
    std::wstring out(static_cast<std::size_t>(count), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), count))
        return L"[некорректная кодировка]";
    return out;
}
std::string utf8(const std::wstring &text) {
    if (text.empty())
        return {};
    int count =
        WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (!count)
        return {};
    std::string out(static_cast<std::size_t>(count), '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), count, nullptr,
                             nullptr))
        return {};
    return out;
}
std::wstring newline_windows(const std::string &text) {
    std::wstring out;
    auto value = wide(text);
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] == L'\n' && (i == 0 || value[i - 1] != L'\r'))
            out.push_back(L'\r');
        out.push_back(value[i]);
    }
    return out;
}
void post_event(HWND window, std::unique_ptr<Event> event) {
    auto raw = event.release();
    if (!PostMessageW(window, event_message, 0, reinterpret_cast<LPARAM>(raw)))
        delete raw;
}
template <class Fn> void worker(HWND window, EventType type, Fn fn, const std::string &pipe = {},
                                const std::string &id = {}, ServiceAction action = ServiceAction::Setup,
                                bool record = true) {
    try {
        std::thread(std::move(fn)).detach();
    } catch (const std::exception &e) {
        auto event = std::make_unique<Event>();
        event->type = type;
        event->pipe = pipe;
        event->id = id;
        event->action = action;
        event->record = record;
        event->error = std::string("Не удалось создать фоновый поток: ") + e.what();
        post_event(window, std::move(event));
    }
}

std::string dialog_value(HWND dialog, int id) {
    auto control = GetDlgItem(dialog, id);
    if (!control)
        return {};
    auto length = GetWindowTextLengthW(control);
    if (length <= 0)
        return {};
    std::wstring value(static_cast<std::size_t>(length) + 1, L'\0');
    GetWindowTextW(control, value.data(), length + 1);
    value.resize(static_cast<std::size_t>(length));
    return utf8(value);
}
void dialog_text(HWND dialog, int id, const std::wstring &value) {
    SetDlgItemTextW(dialog, id, value.c_str());
}
void dialog_text(HWND dialog, int id, const std::string &value) {
    dialog_text(dialog, id, wide(value));
}
std::string pick_file(HWND owner, const wchar_t *filter) {
    std::wstring path(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter;
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (!GetOpenFileNameW(&dialog))
        return {};
    return utf8(path.c_str());
}
bool copy_text(HWND owner, const std::string &value) {
    auto text = wide(value);
    if (!OpenClipboard(owner))
        return false;
    EmptyClipboard();
    auto memory = GlobalAlloc(GMEM_MOVEABLE, (text.size() + 1) * sizeof(wchar_t));
    if (memory) {
        auto target = static_cast<wchar_t *>(GlobalLock(memory));
        if (target) {
            std::copy(text.begin(), text.end(), target);
            target[text.size()] = L'\0';
            GlobalUnlock(memory);
            if (SetClipboardData(CF_UNICODETEXT, memory)) {
                CloseClipboard();
                return true;
            }
        }
        GlobalFree(memory);
    }
    CloseClipboard();
    return false;
}
std::wstring service_executable() {
    wchar_t module[32768]{};
    auto length = GetModuleFileNameW(nullptr, module, 32768);
    if (!length || length >= 32768)
        throw Error("Не удалось определить каталог GUI");
    auto path = std::filesystem::path(module).parent_path() / L"SandboxService.exe";
    if (!std::filesystem::exists(path))
        throw Error("SandboxService.exe не найден рядом с sandboxgui.exe; используйте файлы одной сборки");
    return path.wstring();
}
void launch_service(Event &event, const std::vector<std::string> &arguments) {
    auto executable = service_executable();
    std::wstring parameters;
    for (const auto &argument : arguments) {
        if (!parameters.empty())
            parameters.push_back(L' ');
        parameters += wide(quote_argument(argument));
    }
    auto com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.hwnd = nullptr;
    info.lpVerb = L"runas";
    info.lpFile = executable.c_str();
    info.lpParameters = parameters.c_str();
    info.nShow = SW_SHOW;
    if (!ShellExecuteExW(&info)) {
        auto code = GetLastError();
        if (SUCCEEDED(com))
            CoUninitialize();
        if (code == ERROR_CANCELLED)
            throw Error("Повышение прав отменено пользователем");
        throw Error("Не удалось запустить SandboxService.exe: код Windows " + std::to_string(code));
    }
    if (!info.hProcess) {
        if (SUCCEEDED(com))
            CoUninitialize();
        if (event.action == ServiceAction::Console) {
            event.ok = true;
            event.message = "Консоль службы запущена; завершите её Ctrl+C, когда диагностика закончится.";
            return;
        }
        throw Error("Windows не вернула процесс SandboxService.exe");
    }
    if (event.action == ServiceAction::Console) {
        auto wait = WaitForSingleObject(info.hProcess, 1000);
        DWORD code = 0;
        bool exited = wait == WAIT_OBJECT_0 && GetExitCodeProcess(info.hProcess, &code);
        CloseHandle(info.hProcess);
        if (SUCCEEDED(com))
            CoUninitialize();
        if (exited && code) {
            event.message = "Консоль службы завершилась с кодом " + std::to_string(code) + ". Проверьте журнал и конфигурацию.";
            throw Error(event.message);
        }
        event.ok = true;
        event.message = "Консоль службы запущена; завершите её Ctrl+C, когда диагностика закончится.";
        return;
    }
    auto wait = WaitForSingleObject(info.hProcess, 60000);
    if (wait == WAIT_TIMEOUT) {
        CloseHandle(info.hProcess);
        if (SUCCEEDED(com))
            CoUninitialize();
        throw Error("Команда ещё выполняется; проверьте состояние службы через несколько секунд");
    }
    DWORD code = 0;
    if (wait != WAIT_OBJECT_0 || !GetExitCodeProcess(info.hProcess, &code)) {
        auto error = GetLastError();
        CloseHandle(info.hProcess);
        if (SUCCEEDED(com))
            CoUninitialize();
        throw Error("Не удалось получить код команды службы: " + std::to_string(error));
    }
    CloseHandle(info.hProcess);
    if (SUCCEEDED(com))
        CoUninitialize();
    if (code) {
        event.message = "Команда службы завершилась с кодом " + std::to_string(code) +
                        ". Повторите SandboxService.exe --" + service_action_name(event.action) +
                        " в PowerShell от администратора для полного stderr.";
        throw Error(event.message);
    }
    event.ok = true;
    event.message = "Команда службы выполнена: " + service_action_name(event.action);
}

void service_buttons(HWND dialog, bool enabled) {
    for (int id : {IDC_SVC_SETUP, IDC_SVC_INSTALL, IDC_SVC_START, IDC_SVC_STOP, IDC_SVC_UNINSTALL, IDC_SVC_CONSOLE})
        EnableWindow(GetDlgItem(dialog, id), enabled ? TRUE : FALSE);
}
void save_service_dialog(HWND dialog, ServiceDialogState &state) {
    state.config = dialog_value(dialog, IDC_SVC_CONFIG);
    state.identity = dialog_value(dialog, IDC_SVC_IDENTITY);
}
INT_PTR CALLBACK advanced_dialog(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    auto state = reinterpret_cast<AdvancedState *>(GetWindowLongPtrW(dialog, DWLP_USER));
    switch (message) {
    case WM_INITDIALOG:
        state = reinterpret_cast<AdvancedState *>(lparam);
        SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(state));
        SetWindowTextW(dialog, L"Точные лимиты запуска");
        dialog_text(dialog, IDC_ADV_HINT, L"Пусто — использовать обычные поля; 0 — лимит профиля. Точные значения имеют приоритет. CPU: 1 = 0,01%; 10000 = 100%.");
        dialog_text(dialog, IDC_ADV_RATE_LABEL, L"CPU (сотые процента, 0–10000)");
        dialog_text(dialog, IDC_ADV_MEMORY_LABEL, L"Память процесса (байты)");
        dialog_text(dialog, IDC_ADV_JOB_LABEL, L"Память Job (байты)");
        dialog_text(dialog, IDC_ADV_OUTPUT_LABEL, L"Общий вывод (байты)");
        dialog_text(dialog, IDOK, L"Применить");
        dialog_text(dialog, IDCANCEL, L"Отмена");
        if (state) {
            dialog_text(dialog, IDC_ADV_RATE, state->rate);
            dialog_text(dialog, IDC_ADV_MEMORY, state->process);
            dialog_text(dialog, IDC_ADV_JOB, state->job);
            dialog_text(dialog, IDC_ADV_OUTPUT, state->output);
        }
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wparam) == IDCANCEL) {
            EndDialog(dialog, IDCANCEL);
            return TRUE;
        }
        if (LOWORD(wparam) == IDOK && state) {
            AdvancedState candidate{dialog_value(dialog, IDC_ADV_RATE), dialog_value(dialog, IDC_ADV_MEMORY),
                                    dialog_value(dialog, IDC_ADV_JOB), dialog_value(dialog, IDC_ADV_OUTPUT)};
            auto error = validate_advanced_limits(candidate.rate, candidate.process, candidate.job, candidate.output);
            if (!error.empty()) {
                MessageBoxW(dialog, wide(error).c_str(), L"Некорректные лимиты", MB_OK | MB_ICONERROR);
                return TRUE;
            }
            *state = std::move(candidate);
            EndDialog(dialog, IDOK);
            return TRUE;
        }
        break;
    case WM_CLOSE:
        EndDialog(dialog, IDCANCEL);
        return TRUE;
    }
    return FALSE;
}

INT_PTR CALLBACK service_dialog(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    auto state = reinterpret_cast<ServiceDialogState *>(GetWindowLongPtrW(dialog, DWLP_USER));
    switch (message) {
    case WM_INITDIALOG:
        state = reinterpret_cast<ServiceDialogState *>(lparam);
        SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(state));
        if (state) {
            if (state->active)
                *state->active = dialog;
            if (state->running)
                state->busy = *state->running;
        }
        SetWindowTextW(dialog, L"Управление Windows-службой");
        dialog_text(dialog, IDC_SVC_HINT, L"Операции службы требуют администратора; Windows может запросить UAC. GUI остаётся обычным клиентом. Конфиг проверяется локально и не меняет уже запущенную службу.");
        dialog_text(dialog, IDC_SVC_CONFIG_LABEL, L"Конфигурация JSON");
        dialog_text(dialog, IDC_SVC_BROWSE, L"Обзор…");
        dialog_text(dialog, IDC_SVC_VALIDATE, L"Проверить");
        dialog_text(dialog, IDC_SVC_IDENTITY_LABEL, L"Учётка для setup");
        dialog_text(dialog, IDC_SVC_SETUP, L"Настроить (setup)");
        dialog_text(dialog, IDC_SVC_INSTALL, L"Установить (install)");
        dialog_text(dialog, IDC_SVC_START, L"Запустить (start)");
        dialog_text(dialog, IDC_SVC_STOP, L"Остановить (stop)");
        dialog_text(dialog, IDC_SVC_UNINSTALL, L"Удалить (uninstall)");
        dialog_text(dialog, IDC_SVC_CONSOLE, L"Консоль (console)");
        dialog_text(dialog, IDCANCEL, L"Закрыть");
        if (auto item = GetDlgItem(dialog, IDC_SVC_CONFIG))
            SendMessageW(item, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"необязательно; --config для console"));
        if (auto item = GetDlgItem(dialog, IDC_SVC_IDENTITY)) {
            SendMessageW(item, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"sbx_user"));
            SendMessageW(item, EM_SETLIMITTEXT, 20, 0);
        }
        if (state) {
            dialog_text(dialog, IDC_SVC_CONFIG, state->config);
            dialog_text(dialog, IDC_SVC_IDENTITY, state->identity);
            service_buttons(dialog, !state->busy);
        }
        return TRUE;
    case WM_COMMAND: {
        auto id = LOWORD(wparam);
        if (id == IDCANCEL) {
            if (state)
                save_service_dialog(dialog, *state);
            EndDialog(dialog, IDCANCEL);
            return TRUE;
        }
        if (id == IDC_SVC_BROWSE) {
            auto path = pick_file(dialog, L"JSON (*.json)\0*.json\0All files\0*.*\0");
            if (!path.empty())
                dialog_text(dialog, IDC_SVC_CONFIG, path);
            return TRUE;
        }
        if (id == IDC_SVC_VALIDATE) {
            try {
                auto config = dialog_value(dialog, IDC_SVC_CONFIG);
                auto summary = config_summary(config);
                dialog_text(dialog, IDC_SVC_STATUS, summary);
                if (state)
                    state->config = config;
            } catch (const std::exception &e) {
                dialog_text(dialog, IDC_SVC_STATUS, e.what());
            }
            return TRUE;
        }
        ServiceAction action;
        switch (id) {
        case IDC_SVC_SETUP: action = ServiceAction::Setup; break;
        case IDC_SVC_INSTALL: action = ServiceAction::Install; break;
        case IDC_SVC_START: action = ServiceAction::Start; break;
        case IDC_SVC_STOP: action = ServiceAction::Stop; break;
        case IDC_SVC_UNINSTALL: action = ServiceAction::Uninstall; break;
        case IDC_SVC_CONSOLE: action = ServiceAction::Console; break;
        default: return FALSE;
        }
        if (state && (state->busy || (state->running && *state->running)))
            return TRUE;
        auto identity = dialog_value(dialog, IDC_SVC_IDENTITY);
        auto config = dialog_value(dialog, IDC_SVC_CONFIG);
        try {
            (void)service_arguments(action, identity, config);
            if (action == ServiceAction::Console && !config.empty())
                (void)config_summary(config);
        } catch (const std::exception &e) {
            dialog_text(dialog, IDC_SVC_STATUS, e.what());
            return TRUE;
        }
        const wchar_t *confirmation = nullptr;
        if (action == ServiceAction::Setup)
            confirmation = L"Создать или проверить sandbox-учётную запись, группу и каталоги?";
        else if (action == ServiceAction::Stop)
            confirmation = L"Остановить службу? Активные и ожидающие запуски будут отменены.";
        else if (action == ServiceAction::Uninstall)
            confirmation = L"Удалить регистрацию службы? Учётная запись, секрет и данные не удаляются.";
        else if (action == ServiceAction::Console)
            confirmation = L"Запустить отдельную консоль службы? Не запускайте её одновременно со службой SCM: канал будет конфликтовать.";
        if (confirmation && MessageBoxW(dialog, confirmation, L"SandboxRunner", MB_YESNO | MB_ICONQUESTION) != IDYES)
            return TRUE;
        ServiceRequest request{action, identity, config};
        if (!SendMessageW(GetParent(dialog), service_action_message, 0, reinterpret_cast<LPARAM>(&request))) {
            dialog_text(dialog, IDC_SVC_STATUS, L"Не удалось передать команду главному окну.");
            return TRUE;
        }
        if (state)
            state->busy = true;
        service_buttons(dialog, false);
        dialog_text(dialog, IDC_SVC_STATUS, L"Выполняется команда службы…");
        return TRUE;
    }
    case WM_CLOSE:
        if (state)
            save_service_dialog(dialog, *state);
        EndDialog(dialog, IDCANCEL);
        return TRUE;
    case WM_DESTROY:
        if (state && state->active && *state->active == dialog)
            *state->active = nullptr;
        return FALSE;
    }
    return FALSE;
}

class App {
  public:
    explicit App(HINSTANCE instance) : instance_(instance) {}
    ~App() {
        for (auto font : fonts_)
            if (font)
                DeleteObject(font);
        for (auto brush : brushes_)
            if (brush)
                DeleteObject(brush);
    }
    void set_window(HWND window) {
        window_ = window;
    }
    LRESULT handle(UINT message, WPARAM wparam, LPARAM lparam) {
        switch (message) {
        case WM_CREATE:
            return create();
        case WM_SIZE:
            layout();
            return 0;
        case WM_GETMINMAXINFO: {
            auto info = reinterpret_cast<MINMAXINFO *>(lparam);
            info->ptMinTrackSize.x = scale(1020);
            info->ptMinTrackSize.y = scale(940);
            return 0;
        }
        case WM_DPICHANGED: {
            dpi_ = static_cast<UINT>(LOWORD(wparam));
            recreate_fonts();
            auto rect = reinterpret_cast<RECT *>(lparam);
            if (rect)
                SetWindowPos(window_, nullptr, rect->left, rect->top, rect->right - rect->left,
                             rect->bottom - rect->top, SWP_NOZORDER | SWP_NOACTIVATE);
            layout();
            return 0;
        }
        case WM_ERASEBKGND: {
            RECT rect{};
            GetClientRect(window_, &rect);
            FillRect(reinterpret_cast<HDC>(wparam), &rect, brush_background_);
            return 1;
        }
        case WM_CTLCOLORSTATIC:
            return color_static(reinterpret_cast<HDC>(wparam), reinterpret_cast<HWND>(lparam));
        case WM_CTLCOLOREDIT: {
            auto dc = reinterpret_cast<HDC>(wparam);
            SetTextColor(dc, RGB(25, 35, 55));
            SetBkColor(dc, RGB(255, 255, 255));
            return reinterpret_cast<LRESULT>(brush_white_);
        }
        case WM_CTLCOLORLISTBOX: {
            auto dc = reinterpret_cast<HDC>(wparam);
            SetTextColor(dc, RGB(25, 35, 55));
            SetBkColor(dc, RGB(255, 255, 255));
            return reinterpret_cast<LRESULT>(brush_white_);
        }
        case WM_DRAWITEM:
            draw_button(reinterpret_cast<DRAWITEMSTRUCT *>(lparam));
            return TRUE;
        case WM_COMMAND:
            command(LOWORD(wparam), HIWORD(wparam));
            return 0;
        case WM_NOTIFY:
            notify(reinterpret_cast<NMHDR *>(lparam));
            return 0;
        case service_action_message: {
            auto request = reinterpret_cast<ServiceRequest *>(lparam);
            if (!request || service_busy_)
                return FALSE;
            start_service_action(*request);
            return TRUE;
        }
        case WM_CLOSE:
            if (running_ &&
                MessageBoxW(window_, L"Запуск ещё выполняется. Закрыть интерфейс? Процесс продолжит работать в службе.",
                            L"SandboxRunner", MB_YESNO | MB_ICONQUESTION) != IDYES)
                return 0;
            DestroyWindow(window_);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            if (message == event_message) {
                std::unique_ptr<Event> event(reinterpret_cast<Event *>(lparam));
                if (event)
                    handle_event(*event);
                return 0;
            }
            break;
        }
        return DefWindowProcW(window_, message, wparam, lparam);
    }

  private:
    HINSTANCE instance_;
    HWND window_ = nullptr;
    UINT dpi_ = 96;
    std::map<int, HWND> controls_;
    std::vector<HFONT> fonts_;
    std::vector<HBRUSH> brushes_;
    HFONT font_ = nullptr, title_font_ = nullptr, bold_font_ = nullptr, mono_font_ = nullptr;
    HBRUSH brush_background_ = nullptr, brush_white_ = nullptr, brush_accent_ = nullptr, brush_red_ = nullptr,
           brush_disabled_ = nullptr;
    ServiceState service_state_ = ServiceState::Checking;
    bool running_ = false;
    bool service_busy_ = false;
    bool literal_arguments_ = false;
    bool result_available_ = false;
    HWND service_dialog_ = nullptr;
    std::string active_id_;
    std::string pipe_ = default_pipe_name();
    std::string config_path_;
    std::string identity_;
    std::string operation_json_;
    AdvancedState advanced_;
    RunResult result_;
    std::vector<RunResult> history_;
    std::vector<std::string> profiles_;

    int scale(int value) const {
        return MulDiv(value, static_cast<int>(dpi_), 96);
    }
    HWND control(int id) const {
        auto it = controls_.find(id);
        return it == controls_.end() ? nullptr : it->second;
    }
    HWND add(int id, const wchar_t *class_name, const wchar_t *text, DWORD style, DWORD ex = 0) {
        auto value = CreateWindowExW(ex, class_name, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 1, 1, window_,
                                     reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        controls_[id] = value;
        if (value)
            SendMessageW(value, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        return value;
    }
    void label(int id, const wchar_t *text, DWORD style = SS_LEFT | SS_NOPREFIX) {
        add(id, L"STATIC", text, style);
    }
    void button(int id, const wchar_t *text, bool owner_draw = false) {
        add(id, L"BUTTON", text, (owner_draw ? BS_OWNERDRAW : BS_PUSHBUTTON) | WS_TABSTOP);
    }
    void edit(int id, const wchar_t *text = L"", DWORD style = ES_AUTOHSCROLL, int limit = 32767) {
        auto value = add(id, L"EDIT", text, WS_TABSTOP | style, WS_EX_CLIENTEDGE);
        if (value)
            SendMessageW(value, EM_SETLIMITTEXT, static_cast<WPARAM>(limit), 0);
    }
    void cue(int id, const wchar_t *text) {
        if (auto value = control(id))
            SendMessageW(value, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(text));
    }
    void text(int id, const std::string &value) {
        if (auto item = control(id))
            SetWindowTextW(item, wide(value).c_str());
    }
    void text(int id, const std::wstring &value) {
        if (auto item = control(id))
            SetWindowTextW(item, value.c_str());
    }
    std::string value(int id) const {
        auto item = control(id);
        if (!item)
            return {};
        auto length = GetWindowTextLengthW(item);
        if (length <= 0)
            return {};
        std::wstring out(static_cast<std::size_t>(length) + 1, L'\0');
        GetWindowTextW(item, out.data(), length + 1);
        out.resize(static_cast<std::size_t>(length));
        return utf8(out);
    }
    void enable(int id, bool enabled) {
        if (auto item = control(id))
            EnableWindow(item, enabled ? TRUE : FALSE);
    }
    void move(int id, int x, int y, int width, int height) {
        if (auto item = control(id))
            MoveWindow(item, x, y, std::max(1, width), std::max(1, height), TRUE);
    }
    void set_font(int id, HFONT font) {
        if (auto item = control(id))
            SendMessageW(item, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    }
    HFONT make_font(int size, int weight = FW_NORMAL, const wchar_t *face = L"Segoe UI") {
        auto font = CreateFontW(-MulDiv(size, static_cast<int>(dpi_), 72), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                DEFAULT_PITCH | FF_DONTCARE, face);
        fonts_.push_back(font);
        return font;
    }
    void recreate_fonts() {
        for (auto font : fonts_)
            if (font)
                DeleteObject(font);
        fonts_.clear();
        font_ = make_font(9);
        title_font_ = make_font(22, FW_BOLD);
        bold_font_ = make_font(10, FW_SEMIBOLD);
        mono_font_ = make_font(9, FW_NORMAL, L"Consolas");
        for (const auto &entry : controls_)
            if (entry.second)
                SendMessageW(entry.second, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        set_font(IdTitle, title_font_);
        set_font(IdResultStatus, bold_font_);
        set_font(IdStdout, mono_font_);
        set_font(IdStderr, mono_font_);
        set_font(IdStdin, mono_font_);
        set_font(IdPipe, mono_font_);
        set_font(IdRunIdInput, mono_font_);
        set_font(IdHistoryId, mono_font_);
    }
    int create() {
        dpi_ = GetDpiForWindow(window_);
        if (!dpi_)
            dpi_ = 96;
        brush_background_ = CreateSolidBrush(RGB(244, 247, 251));
        brush_white_ = CreateSolidBrush(RGB(255, 255, 255));
        brush_accent_ = CreateSolidBrush(RGB(37, 99, 235));
        brush_red_ = CreateSolidBrush(RGB(220, 38, 38));
        brush_disabled_ = CreateSolidBrush(RGB(203, 213, 225));
        brushes_ = {brush_background_, brush_white_, brush_accent_, brush_red_, brush_disabled_};
        recreate_fonts();
        label(IdTitle, L"SandboxRunner", SS_LEFT | SS_NOPREFIX);
        label(IdSubtitle, L"Контроллер консольных приложений • Windows / Win32", SS_LEFT | SS_NOPREFIX);
        label(IdServiceStatus, L"Служба: проверка…", SS_RIGHT | SS_NOPREFIX);
        button(IdServiceButton, L"Проверить службу");
        label(IdPipeLabel, L"Канал");
        edit(IdPipe, wide(default_pipe_name()).c_str(), ES_AUTOHSCROLL, 256);
        cue(IdPipe, L"\\\\.\\pipe\\SandboxRunner");
        button(IdSettings, L"Служба…");
        button(IdHelp, L"Справка");
        button(IdProfiles, L"Профили");
        button(IdOperationJson, L"JSON операции");
        button(IdOperationExport, L"Экспорт операции…");
        label(IdBanner,
              L"Важно: GUI — только контроллер. Payload должен быть консольным; сеть не изолирована автоматически. "
              L"Тесты — только в VM со снапшотом.",
              SS_LEFT | SS_NOPREFIX);
        add(IdRunGroup, L"BUTTON", L"Запуск", BS_GROUPBOX);
        label(IdExeLabel, L"Исполняемый файл (.exe)");
        edit(IdExe, L"cmd.exe");
        button(IdBrowse, L"Обзор…");
        label(IdArgsLabel, L"Аргументы (кавычки Windows)");
        add(IdArgsLiteral, L"BUTTON", L"По одному", BS_AUTOCHECKBOX | WS_TABSTOP);
        edit(IdArgs, L"/c echo \"Hello from SandboxRunner\"", ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL);
        label(IdProfileLabel, L"Профиль");
        auto combo = add(IdProfile, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP);
        if (combo) {
            SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"strict"));
            SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"jit-friendly"));
            SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"debug"));
            SendMessageW(combo, CB_SETCURSEL, 0, 0);
        }
        label(IdProfileHint, L"", SS_LEFT | SS_NOPREFIX);
        label(IdRunIdInputLabel, L"UUID запуска");
        edit(IdRunIdInput, L"", ES_AUTOHSCROLL, 64);
        cue(IdRunIdInput, L"авто; можно задать UUID v4");
        button(IdNewId, L"Новый UUID");
        label(IdLimitsLabel, L"Лимиты: пусто/0 = профиль; только уменьшать", SS_LEFT | SS_NOPREFIX);
        button(IdAdvanced, L"Точные…");
        label(IdTimeoutLabel, L"Таймаут (мс)");
        edit(IdTimeout);
        cue(IdTimeout, L"по профилю");
        label(IdCpuLabel, L"CPU-время (мс)");
        edit(IdCpu);
        cue(IdCpu, L"по профилю");
        label(IdMemoryLabel, L"Память процесса (МиБ)");
        edit(IdMemory);
        cue(IdMemory, L"по профилю");
        label(IdJobLabel, L"Память Job (МиБ)");
        edit(IdJob);
        cue(IdJob, L"по профилю");
        label(IdRateLabel, L"CPU (%)");
        edit(IdRate);
        cue(IdRate, L"по профилю");
        label(IdOutputLabel, L"Вывод (КиБ)");
        edit(IdOutput);
        cue(IdOutput, L"по профилю");
        label(IdStdinLabel, L"stdin (до 1 МиБ)");
        edit(IdStdinFile, L"", ES_AUTOHSCROLL, 32767);
        cue(IdStdinFile, L"файл имеет приоритет над текстом");
        button(IdStdinBrowse, L"Файл…");
        button(IdStdinClear, L"×");
        edit(IdStdin, L"", ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL, 1024 * 1024);
        button(IdRun, L"▶  Запустить", true);
        button(IdCancel, L"Отменить", true);
        add(IdResultGroup, L"BUTTON", L"Результат", BS_GROUPBOX);
        label(IdResultStatus, L"Готов к запуску", SS_LEFT | SS_NOPREFIX);
        label(IdRunId, L"ID: —", SS_LEFT | SS_NOPREFIX);
        label(IdMetrics, L"Метрики появятся после завершения.", SS_LEFT | SS_NOPREFIX);
        label(IdStdoutLabel, L"stdout");
        edit(IdStdout, L"", ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL, max_preview * 4 + 1024);
        label(IdStderrLabel, L"stderr");
        edit(IdStderr, L"", ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL, max_preview * 4 + 1024);
        label(IdSecurityLabel, L"Попытки запрещённых действий");
        edit(IdSecurity, L"", ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL, 65536);
        label(IdWarningsLabel, L"Предупреждения / ошибки");
        edit(IdWarnings, L"", ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL, 65536);
        button(IdCopy, L"Копировать JSON");
        button(IdExport, L"Экспорт JSON…");
        button(IdClear, L"Очистить вывод");
        add(IdHistoryGroup, L"BUTTON", L"История службы", BS_GROUPBOX);
        auto history = add(IdHistory, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP,
                           WS_EX_CLIENTEDGE);
        if (history) {
            SendMessageW(history, LVM_SETEXTENDEDLISTVIEWSTYLE, 0,
                         LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
            ListView_SetBkColor(history, RGB(255, 255, 255));
            ListView_SetTextBkColor(history, RGB(255, 255, 255));
            ListView_SetTextColor(history, RGB(25, 35, 55));
            const wchar_t *columns[] = {L"Run ID", L"Профиль", L"Результат", L"Код", L"Время", L"Попытки"};
            for (int i = 0; i < 6; ++i) {
                LVCOLUMNW column{};
                column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
                column.pszText = const_cast<LPWSTR>(columns[i]);
                column.cx = scale(i == 0 ? 220 : i == 1 ? 95 : i == 2 ? 175 : i == 3 ? 65 : i == 4 ? 75 : 85);
                column.iSubItem = i;
                SendMessageW(history, LVM_INSERTCOLUMNW, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&column));
            }
        }
        label(IdHistoryIdLabel, L"UUID");
        edit(IdHistoryId, L"", ES_AUTOHSCROLL, 64);
        cue(IdHistoryId, L"вручную или выберите строку");
        button(IdRefresh, L"Обновить");
        button(IdInspect, L"Открыть результат");
        button(IdClean, L"Удалить запись");
        button(IdCancelById, L"Отменить UUID");
        button(IdCleanAll, L"Очистить stale");
        button(IdHistoryJson, L"JSON истории");
        auto status = add(IdStatusbar, STATUSCLASSNAMEW, L"", SBARS_SIZEGRIP);
        if (status)
            SendMessageW(status, SB_SETTEXTW, 0,
                         reinterpret_cast<LPARAM>(const_cast<LPWSTR>(L"SandboxRunner GUI • v1.0 • Windows Win32")));
        set_font(IdTitle, title_font_);
        set_font(IdResultStatus, bold_font_);
        set_font(IdStdout, mono_font_);
        set_font(IdStderr, mono_font_);
        set_font(IdStdin, mono_font_);
        set_font(IdPipe, mono_font_);
        set_font(IdRunIdInput, mono_font_);
        set_font(IdHistoryId, mono_font_);
        update_profile_hint();
        update_buttons();
        layout();
        refresh_service();
        return 0;
    }
    void layout() {
        if (!window_)
            return;
        RECT rect{};
        GetClientRect(window_, &rect);
        int width = rect.right - rect.left;
        int height = rect.bottom - rect.top;
        int margin = scale(20), gap = scale(16), status_height = scale(24);
        int history_height = scale(180);
        int top = scale(125);
        int bottom = height - status_height - margin;
        int body_height = std::max(scale(530), bottom - history_height - gap - top);
        int left_width = scale(450);
        int right_x = margin + left_width + gap;
        int right_width = width - right_x - margin;
        if (right_width < scale(420)) {
            left_width = std::max(scale(360), width - margin * 2 - gap - scale(420));
            right_x = margin + left_width + gap;
            right_width = width - right_x - margin;
        }
        move(IdTitle, margin, scale(10), scale(260), scale(34));
        move(IdSubtitle, margin + scale(2), scale(48), std::min(scale(500), width - scale(650)), scale(22));
        move(IdPipeLabel, margin + scale(280), scale(18), scale(50), scale(22));
        move(IdPipe, margin + scale(335), scale(14), std::max(scale(200), width - scale(750)), scale(28));
        move(IdServiceStatus, width - scale(360), scale(18), scale(205), scale(24));
        move(IdServiceButton, width - scale(145), scale(14), scale(125), scale(30));
        move(IdSettings, width - scale(600), scale(48), scale(110), scale(26));
        move(IdHelp, width - scale(480), scale(48), scale(85), scale(26));
        move(IdProfiles, width - scale(385), scale(48), scale(85), scale(26));
        move(IdOperationJson, width - scale(290), scale(48), scale(135), scale(26));
        move(IdOperationExport, width - scale(145), scale(48), scale(125), scale(26));
        move(IdBanner, margin, scale(86), width - margin * 2, scale(30));
        move(IdRunGroup, margin, top, left_width, body_height);
        int lx = margin + scale(14), lw = left_width - scale(28);
        move(IdExeLabel, lx, top + scale(22), lw, scale(18));
        move(IdExe, lx, top + scale(42), lw - scale(88), scale(26));
        move(IdBrowse, lx + lw - scale(78), top + scale(42), scale(78), scale(26));
        move(IdArgsLabel, lx, top + scale(78), lw - scale(105), scale(18));
        move(IdArgsLiteral, lx + lw - scale(100), top + scale(75), scale(100), scale(20));
        move(IdArgs, lx, top + scale(98), lw, scale(42));
        move(IdProfileLabel, lx, top + scale(142), scale(150), scale(18));
        move(IdProfile, lx, top + scale(158), scale(150), scale(100));
        move(IdProfileHint, lx + scale(166), top + scale(142), lw - scale(166), scale(42));
        move(IdRunIdInputLabel, lx, top + scale(190), scale(95), scale(18));
        move(IdRunIdInput, lx + scale(105), top + scale(186), lw - scale(205), scale(26));
        move(IdNewId, lx + lw - scale(90), top + scale(186), scale(90), scale(26));
        move(IdLimitsLabel, lx, top + scale(218), lw - scale(95), scale(18));
        move(IdAdvanced, lx + lw - scale(88), top + scale(214), scale(88), scale(26));
        int field_width = (lw - scale(14)) / 2;
        int second = lx + field_width + scale(14);
        move(IdTimeoutLabel, lx, top + scale(246), field_width, scale(18));
        move(IdTimeout, lx, top + scale(266), field_width, scale(26));
        move(IdCpuLabel, second, top + scale(246), field_width, scale(18));
        move(IdCpu, second, top + scale(266), field_width, scale(26));
        move(IdMemoryLabel, lx, top + scale(300), field_width, scale(18));
        move(IdMemory, lx, top + scale(320), field_width, scale(26));
        move(IdJobLabel, second, top + scale(300), field_width, scale(18));
        move(IdJob, second, top + scale(320), field_width, scale(26));
        move(IdRateLabel, lx, top + scale(354), field_width, scale(18));
        move(IdRate, lx, top + scale(374), field_width, scale(26));
        move(IdOutputLabel, second, top + scale(354), field_width, scale(18));
        move(IdOutput, second, top + scale(374), field_width, scale(26));
        move(IdStdinLabel, lx, top + scale(410), scale(100), scale(18));
        move(IdStdinFile, lx + scale(105), top + scale(406), lw - scale(220), scale(26));
        move(IdStdinBrowse, lx + lw - scale(108), top + scale(406), scale(76), scale(26));
        move(IdStdinClear, lx + lw - scale(28), top + scale(406), scale(28), scale(26));
        int stdin_height = std::max(scale(38), body_height - scale(482));
        move(IdStdin, lx, top + scale(438), lw, stdin_height);
        int run_y = top + body_height - scale(34);
        move(IdRun, lx, run_y, scale(150), scale(28));
        move(IdCancel, lx + scale(164), run_y, scale(110), scale(28));
        move(IdResultGroup, right_x, top, right_width, body_height);
        int rx = right_x + scale(14), rw = right_width - scale(28);
        move(IdResultStatus, rx, top + scale(22), rw, scale(22));
        move(IdRunId, rx, top + scale(48), rw, scale(18));
        move(IdMetrics, rx, top + scale(72), rw, scale(38));
        int output_height = std::max(scale(50), (body_height - scale(360)) / 2);
        move(IdStdoutLabel, rx, top + scale(116), rw, scale(18));
        move(IdStdout, rx, top + scale(136), rw, output_height);
        int err_label = top + scale(146) + output_height;
        move(IdStderrLabel, rx, err_label, rw, scale(18));
        move(IdStderr, rx, err_label + scale(20), rw, output_height);
        int security_y = top + body_height - scale(190);
        move(IdSecurityLabel, rx, security_y, rw, scale(18));
        move(IdSecurity, rx, security_y + scale(20), rw, scale(64));
        int warnings_y = top + body_height - scale(100);
        move(IdWarningsLabel, rx, warnings_y, rw, scale(18));
        move(IdWarnings, rx, warnings_y + scale(20), rw, scale(42));
        move(IdCopy, rx, top + body_height - scale(34), scale(140), scale(26));
        move(IdExport, rx + scale(150), top + body_height - scale(34), scale(130), scale(26));
        move(IdClear, rx + scale(290), top + body_height - scale(34), scale(130), scale(26));
        int history_y = bottom - history_height;
        move(IdHistoryGroup, margin, history_y, width - margin * 2, history_height);
        int hx = margin + scale(14), hw = width - margin * 2 - scale(28);
        move(IdHistory, hx, history_y + scale(22), hw - scale(340), history_height - scale(34));
        move(IdHistoryIdLabel, hx + hw - scale(324), history_y + scale(22), scale(45), scale(18));
        move(IdHistoryId, hx + hw - scale(274), history_y + scale(18), scale(274), scale(26));
        move(IdRefresh, hx + hw - scale(324), history_y + scale(54), scale(150), scale(26));
        move(IdInspect, hx + hw - scale(324), history_y + scale(88), scale(150), scale(26));
        move(IdClean, hx + hw - scale(324), history_y + scale(122), scale(150), scale(26));
        move(IdCancelById, hx + hw - scale(160), history_y + scale(54), scale(150), scale(26));
        move(IdCleanAll, hx + hw - scale(160), history_y + scale(88), scale(150), scale(26));
        move(IdHistoryJson, hx + hw - scale(160), history_y + scale(122), scale(150), scale(26));
        move(IdStatusbar, 0, height - status_height, width, status_height);
        if (auto status = control(IdStatusbar))
            SendMessageW(status, WM_SIZE, 0, 0);
    }
    LRESULT color_static(HDC dc, HWND item) {
        SetBkMode(dc, TRANSPARENT);
        if (item == control(IdServiceStatus)) {
            if (service_state_ == ServiceState::Online)
                SetTextColor(dc, RGB(22, 128, 61));
            else if (service_state_ == ServiceState::Offline)
                SetTextColor(dc, RGB(185, 28, 28));
            else
                SetTextColor(dc, RGB(180, 83, 9));
        } else if (item == control(IdSecurityLabel) && control(IdSecurity) &&
                   GetWindowTextLengthW(control(IdSecurity)) > 0 &&
                   (!result_.security_events.empty() || result_.security_events_dropped))
            SetTextColor(dc, RGB(185, 28, 28));
        else if (item == control(IdProfileHint) || item == control(IdSubtitle) || item == control(IdRunId) ||
                   item == control(IdLimitsLabel) || item == control(IdPipeLabel) || item == control(IdRunIdInputLabel) ||
                   item == control(IdHistoryIdLabel))
            SetTextColor(dc, RGB(84, 103, 130));
        else if (item == control(IdBanner))
            SetTextColor(dc, RGB(146, 64, 14));
        else
            SetTextColor(dc, RGB(25, 35, 55));
        return reinterpret_cast<LRESULT>(brush_background_);
    }
    void draw_button(DRAWITEMSTRUCT *item) {
        if (!item)
            return;
        bool disabled = (item->itemState & ODS_DISABLED) != 0;
        HBRUSH brush = disabled ? brush_disabled_ : item->CtlID == IdCancel ? brush_red_ : brush_accent_;
        FillRect(item->hDC, &item->rcItem, brush);
        SetBkMode(item->hDC, TRANSPARENT);
        SetTextColor(item->hDC, disabled ? RGB(71, 85, 105) : RGB(255, 255, 255));
        SelectObject(item->hDC, bold_font_);
        wchar_t text[128]{};
        GetWindowTextW(item->hwndItem, text, 128);
        DrawTextW(item->hDC, text, -1, &item->rcItem, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    void command(WORD id, WORD notification) {
        if (id == IdProfile && notification == CBN_SELCHANGE) {
            update_profile_hint();
            return;
        }
        if (id == IdArgsLiteral && notification == BN_CLICKED) {
            toggle_arguments();
            return;
        }
        if (id == IdPipe && notification == EN_CHANGE) {
            pipe_changed();
            return;
        }
        if (id == IdHistoryId && notification == EN_CHANGE) {
            update_buttons();
            return;
        }
        if (notification != BN_CLICKED)
            return;
        switch (id) {
        case IdBrowse:
            browse();
            break;
        case IdRun:
            start_run();
            break;
        case IdCancel:
            cancel();
            break;
        case IdServiceButton:
            refresh_service();
            break;
        case IdSettings:
            settings();
            break;
        case IdHelp:
            MessageBoxW(window_, wide(help_text()).c_str(), L"Справка SandboxRunner", MB_OK | MB_ICONINFORMATION);
            break;
        case IdProfiles:
            refresh_profiles();
            break;
        case IdOperationJson:
            copy_operation_json();
            break;
        case IdOperationExport:
            export_operation_json();
            break;
        case IdNewId:
            try {
                text(IdRunIdInput, new_run_id());
            } catch (const std::exception &e) {
                MessageBoxW(window_, wide(e.what()).c_str(), L"UUID", MB_OK | MB_ICONERROR);
            }
            break;
        case IdAdvanced:
            advanced();
            break;
        case IdStdinBrowse: {
            auto path = pick_file(window_, L"All files (*.*)\0*.*\0");
            if (!path.empty())
                text(IdStdinFile, path);
            break;
        }
        case IdStdinClear:
            text(IdStdinFile, std::wstring{});
            break;
        case IdRefresh:
            refresh_history();
            break;
        case IdInspect:
            inspect();
            break;
        case IdClean:
            clean();
            break;
        case IdCancelById:
            cancel_by_id();
            break;
        case IdCleanAll:
            clean_all();
            break;
        case IdHistoryJson:
            refresh_history(true);
            break;
        case IdCopy:
            copy_json();
            break;
        case IdExport:
            export_json();
            break;
        case IdClear:
            clear_output();
            break;
        default:
            break;
        }
    }
    void notify(NMHDR *header) {
        if (!header || header->hwndFrom != control(IdHistory))
            return;
        if (header->code == NM_DBLCLK)
            inspect();
        if (header->code == LVN_ITEMCHANGED)
            update_buttons();
    }
    void update_profile_hint() {
        auto combo = control(IdProfile);
        auto index = combo ? static_cast<int>(SendMessageW(combo, CB_GETCURSEL, 0, 0)) : 0;
        std::string profile = index == 1 ? "jit-friendly" : index == 2 ? "debug" : "strict";
        text(IdProfileHint, profile_hint(profile));
    }
    void toggle_arguments() {
        auto checkbox = control(IdArgsLiteral);
        if (!checkbox)
            return;
        auto next = SendMessageW(checkbox, BM_GETCHECK, 0, 0) == BST_CHECKED;
        if (next == literal_arguments_)
            return;
        try {
            auto arguments = parse_arguments(value(IdArgs), literal_arguments_);
            auto converted = format_arguments(arguments, next);
            if (auto item = control(IdArgs))
                SetWindowTextW(item, newline_windows(converted).c_str());
            literal_arguments_ = next;
            text(IdArgsLabel, next ? L"Аргументы (по одному в строке)" : L"Аргументы (кавычки Windows)");
        } catch (const std::exception &e) {
            SendMessageW(checkbox, BM_SETCHECK, literal_arguments_ ? BST_CHECKED : BST_UNCHECKED, 0);
            MessageBoxW(window_, wide(e.what()).c_str(), L"Аргументы", MB_OK | MB_ICONERROR);
        }
    }
    void update_buttons() {
        bool online = service_state_ == ServiceState::Online;
        enable(IdRun, !running_ && online);
        enable(IdCancel, running_);
        auto manual = value(IdHistoryId);
        bool selected = selected_index() >= 0 || manual.find_first_not_of(" \t\r\n") != std::string::npos;
        enable(IdInspect, selected && online);
        enable(IdClean, selected && online);
        enable(IdCancelById, selected && online);
        enable(IdCleanAll, online);
        enable(IdHistoryJson, online);
        enable(IdCopy, result_available_);
        enable(IdExport, result_available_);
        enable(IdRefresh, online);
        enable(IdProfiles, online);
        enable(IdOperationJson, !operation_json_.empty());
        enable(IdOperationExport, !operation_json_.empty());
        enable(IdPipe, !running_ && service_state_ != ServiceState::Checking);
    }
    void set_service(ServiceState state, const std::string &message) {
        service_state_ = state;
        enable(IdServiceButton, state != ServiceState::Checking);
        text(IdServiceStatus, message);
        InvalidateRect(control(IdServiceStatus), nullptr, TRUE);
        update_buttons();
    }
    void pipe_changed() {
        if (service_state_ == ServiceState::Checking || running_)
            return;
        try {
            auto pipe = normalize_pipe(value(IdPipe));
            if (pipe != pipe_) {
                if (!history_.empty())
                    populate_history({});
                profiles_.clear();
                set_service(ServiceState::Offline, "Канал изменён — проверьте службу");
            }
        } catch (const std::exception &) {
            set_service(ServiceState::Offline, "Некорректный канал");
        }
    }
    void refresh_service(bool record = true) {
        std::string pipe;
        try {
            pipe = normalize_pipe(value(IdPipe));
        } catch (const std::exception &e) {
            set_service(ServiceState::Offline, "Некорректный канал");
            text(IdWarnings, e.what());
            operation_json_ = operation_json("ping", false, e.what());
            update_buttons();
            return;
        }
        pipe_ = pipe;
        set_service(ServiceState::Checking, "Служба: проверка…");
        auto window = window_;
        auto config = config_path_;
        worker(window, EventType::Service, [window, pipe, config, record] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Service;
            event->pipe = pipe;
            event->record = record;
            try {
                if (!config.empty())
                    (void)config_summary(config);
                if (!ping_service(pipe))
                    throw Error("Служба не отвечает. Запустите SandboxService.exe --start от администратора.");
                auto runner = create_pipe_runner(pipe);
                event->profiles = runner->profiles();
                if (std::find(event->profiles.begin(), event->profiles.end(), "strict") == event->profiles.end() ||
                    std::find(event->profiles.begin(), event->profiles.end(), "jit-friendly") ==
                        event->profiles.end() ||
                    std::find(event->profiles.begin(), event->profiles.end(), "debug") == event->profiles.end())
                    throw Error("Служба вернула неполный список профилей");
                event->history = runner->history();
                event->ok = true;
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        }, pipe, {}, ServiceAction::Setup, record);
    }
    void refresh_profiles() {
        auto window = window_;
        auto pipe = pipe_;
        worker(window, EventType::Profiles, [window, pipe] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Profiles;
            event->pipe = pipe;
            try {
                event->profiles = create_pipe_runner(pipe)->profiles();
                event->ok = true;
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        }, pipe);
    }
    void refresh_history(bool copy_json = false, bool record = true) {
        auto window = window_;
        auto pipe = pipe_;
        auto type = copy_json ? EventType::HistoryJson : EventType::History;
        worker(window, type, [window, pipe, type, record] {
            auto event = std::make_unique<Event>();
            event->type = type;
            event->record = record;
            event->pipe = pipe;
            try {
                event->history = create_pipe_runner(pipe)->history();
                event->ok = true;
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        }, pipe, {}, ServiceAction::Setup, record);
    }
    void advanced() {
        auto state = advanced_;
        auto result = DialogBoxParamW(instance_, MAKEINTRESOURCEW(IDD_ADVANCED), window_, advanced_dialog,
                                      reinterpret_cast<LPARAM>(&state));
        if (result == -1) {
            MessageBoxW(window_, L"Не удалось открыть диалог точных лимитов.", L"SandboxRunner", MB_OK | MB_ICONERROR);
            return;
        }
        if (result == IDOK) {
            advanced_ = std::move(state);
            bool exact = !advanced_.rate.empty() || !advanced_.process.empty() || !advanced_.job.empty() ||
                         !advanced_.output.empty();
            text(IdLimitsLabel, exact ? "Точные лимиты заданы; пусто/0 = профиль" : "Лимиты: пусто/0 = профиль; только уменьшать");
        }
    }
    void settings() {
        auto old_config = config_path_;
        ServiceDialogState state{config_path_, identity_, service_busy_, &service_dialog_, &service_busy_};
        auto result = DialogBoxParamW(instance_, MAKEINTRESOURCEW(IDD_SERVICE), window_, service_dialog,
                                      reinterpret_cast<LPARAM>(&state));
        service_dialog_ = nullptr;
        if (result == -1) {
            MessageBoxW(window_, L"Не удалось открыть диалог управления службой.", L"SandboxRunner", MB_OK | MB_ICONERROR);
            return;
        }
        config_path_ = state.config;
        identity_ = state.identity;
        if (config_path_ != old_config && !running_)
            refresh_service();
    }
    void start_service_action(const ServiceRequest &request) {
        service_busy_ = true;
        auto window = window_;
        auto action = request.action;
        auto identity = request.identity;
        auto config = request.config;
        worker(window, EventType::ServiceAction, [window, action, identity, config] {
            auto event = std::make_unique<Event>();
            event->type = EventType::ServiceAction;
            event->action = action;
            try {
                auto arguments = service_arguments(action, identity, config);
                launch_service(*event, arguments);
            } catch (const std::exception &e) {
                event->ok = false;
                event->error = e.what();
            }
            post_event(window, std::move(event));
        }, {}, {}, action);
    }
    void copy_operation_json() {
        if (operation_json_.empty())
            return;
        if (!copy_text(window_, operation_json_))
            MessageBoxW(window_, L"Не удалось скопировать JSON в буфер обмена.", L"SandboxRunner", MB_OK | MB_ICONERROR);
    }
    void export_operation_json() {
        if (!operation_json_.empty())
            save_json(operation_json_, L"sandbox-operation.json");
    }
    void browse() {
        std::wstring path(32768, L'\0');
        OPENFILENAMEW dialog{};
        dialog.lStructSize = sizeof(dialog);
        dialog.hwndOwner = window_;
        dialog.lpstrFilter = L"Исполняемые файлы (*.exe)\0*.exe\0Все файлы\0*.*\0";
        dialog.lpstrFile = path.data();
        dialog.nMaxFile = static_cast<DWORD>(path.size());
        dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
        if (GetOpenFileNameW(&dialog))
            text(IdExe, std::wstring(path.c_str()));
    }
    Form read_form() {
        Form form;
        form.executable = value(IdExe);
        form.arguments = value(IdArgs);
        form.literal_arguments = literal_arguments_;
        auto combo = control(IdProfile);
        auto index = combo ? static_cast<int>(SendMessageW(combo, CB_GETCURSEL, 0, 0)) : 0;
        form.profile = index == 1 ? "jit-friendly" : index == 2 ? "debug" : "strict";
        form.timeout_ms = value(IdTimeout);
        form.cpu_ms = value(IdCpu);
        form.process_memory_mb = value(IdMemory);
        form.job_memory_mb = value(IdJob);
        form.cpu_percent = value(IdRate);
        form.output_kib = value(IdOutput);
        form.stdin_data = value(IdStdin);
        form.stdin_file = value(IdStdinFile);
        form.run_id = value(IdRunIdInput);
        form.cpu_rate = advanced_.rate;
        form.process_memory_bytes = advanced_.process;
        form.job_memory_bytes = advanced_.job;
        form.output_bytes = advanced_.output;
        return form;
    }
    void start_run() {
        if (running_ || service_state_ != ServiceState::Online)
            return;
        if (!config_path_.empty()) {
            try {
                (void)config_summary(config_path_);
            } catch (const std::exception &e) {
                MessageBoxW(window_, wide(e.what()).c_str(), L"Некорректная конфигурация", MB_OK | MB_ICONERROR);
                return;
            }
        }
        auto built = build_request(read_form());
        if (!built.ok) {
            MessageBoxW(window_, wide(built.error).c_str(), L"Некорректный запрос", MB_OK | MB_ICONERROR);
            return;
        }
        running_ = true;
        result_available_ = false;
        active_id_ = built.request.run_id;
        clear_output();
        text(IdResultStatus, "Выполняется…");
        text(IdRunId, "ID: " + active_id_);
        text(IdMetrics, "Ожидание результата службы…");
        update_buttons();
        auto window = window_;
        auto request = built.request;
        auto pipe = pipe_;
        worker(window, EventType::Run, [window, request, pipe] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Run;
            event->id = request.run_id;
            event->pipe = pipe;
            try {
                auto runner = create_pipe_runner(pipe);
                event->result = runner->run(request);
                event->ok = true;
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        }, pipe, request.run_id);
    }
    void cancel() {
        if (active_id_.empty())
            return;
        cancel_id(active_id_, true);
    }
    void cancel_by_id() {
        auto id = target_id();
        if (id.empty())
            return;
        cancel_id(id, false);
    }
    void cancel_id(const std::string &id, bool current) {
        auto window = window_;
        auto pipe = pipe_;
        worker(window, EventType::Cancel, [window, id, pipe] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Cancel;
            event->id = id;
            event->pipe = pipe;
            try {
                event->ok = create_pipe_runner(pipe)->cancel(id);
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        }, pipe, id);
        if (current)
            text(IdResultStatus, "Запрошена отмена…");
    }
    int selected_index() const {
        auto list = control(IdHistory);
        if (!list)
            return -1;
        return static_cast<int>(SendMessageW(list, LVM_GETNEXTITEM, static_cast<WPARAM>(-1), LVNI_SELECTED));
    }
    std::string selected_id() const {
        auto index = selected_index();
        if (index < 0 || static_cast<std::size_t>(index) >= history_.size())
            return {};
        return history_[static_cast<std::size_t>(index)].run_id;
    }
    std::string target_id() const {
        auto manual = value(IdHistoryId);
        if (manual.find_first_not_of(" \t\r\n") == std::string::npos)
            return selected_id();
        try {
            return validate_run_id(manual);
        } catch (const std::exception &e) {
            MessageBoxW(window_, wide(e.what()).c_str(), L"Некорректный UUID", MB_OK | MB_ICONERROR);
            return {};
        }
    }
    void inspect() {
        auto id = target_id();
        if (id.empty())
            return;
        auto window = window_;
        auto pipe = pipe_;
        worker(window, EventType::Inspect, [window, id, pipe] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Inspect;
            event->id = id;
            event->pipe = pipe;
            try {
                auto runner = create_pipe_runner(pipe);
                event->result = runner->inspect(id);
                event->ok = true;
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        }, pipe, id);
    }
    void clean() {
        auto id = target_id();
        if (id.empty())
            return;
        if (MessageBoxW(window_, L"Удалить выбранную запись и её артефакты?", L"SandboxRunner",
                        MB_YESNO | MB_ICONQUESTION) != IDYES)
            return;
        clean_id(id);
    }
    void clean_all() {
        if (MessageBoxW(window_, L"Удалить только устаревшие каталоги? Активные запуски и история в памяти не удаляются.",
                        L"SandboxRunner", MB_YESNO | MB_ICONQUESTION) != IDYES)
            return;
        clean_id({});
    }
    void clean_id(const std::string &id) {
        auto window = window_;
        auto pipe = pipe_;
        worker(window, EventType::Clean, [window, id, pipe] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Clean;
            event->id = id;
            event->pipe = pipe;
            try {
                event->ok = create_pipe_runner(pipe)->clean(id);
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        }, pipe, id);
    }
    void clear_output() {
        text(IdStdout, std::wstring{});
        text(IdStderr, std::wstring{});
        text(IdSecurity, std::wstring{});
        if (auto item = control(IdSecurityLabel))
            InvalidateRect(item, nullptr, TRUE);
        text(IdWarnings, std::wstring{});
    }
    void copy_json() {
        if (!result_available_)
            return;
        if (!copy_text(window_, to_json(result_)))
            MessageBoxW(window_, L"Не удалось скопировать JSON в буфер обмена.", L"SandboxRunner", MB_OK | MB_ICONERROR);
    }
    void export_json() {
        if (result_available_)
            save_json(to_json(result_), L"sandbox-result-" + wide(result_.run_id.substr(0, 8)) + L".json");
    }
    void save_json(const std::string &json, const std::wstring &name) {
        std::wstring path(32768, L'\0');
        std::copy(name.begin(), name.end(), path.begin());
        OPENFILENAMEW dialog{};
        dialog.lStructSize = sizeof(dialog);
        dialog.hwndOwner = window_;
        dialog.lpstrFilter = L"JSON (*.json)\0*.json\0Все файлы\0*.*\0";
        dialog.lpstrFile = path.data();
        dialog.nMaxFile = static_cast<DWORD>(path.size());
        dialog.lpstrDefExt = L"json";
        dialog.Flags = OFN_OVERWRITEPROMPT | OFN_EXPLORER;
        if (!GetSaveFileNameW(&dialog))
            return;
        std::ofstream file(std::filesystem::path(path.c_str()), std::ios::binary | std::ios::trunc);
        if (!file) {
            MessageBoxW(window_, L"Не удалось записать файл.", L"SandboxRunner", MB_OK | MB_ICONERROR);
            return;
        }
        file.write(json.data(), static_cast<std::streamsize>(json.size()));
        file.flush();
        if (!file)
            MessageBoxW(window_, L"Не удалось записать файл полностью.", L"SandboxRunner", MB_OK | MB_ICONERROR);
    }
    void show_result(const RunResult &result, bool available = true) {
        result_ = result;
        result_available_ = available;
        text(IdResultStatus, result_summary(result));
        text(IdRunId, "ID: " + result.run_id);
        text(IdMetrics, metrics_text(result));
        if (auto item = control(IdStdout))
            SetWindowTextW(item, newline_windows(stream_display(result.stdout_stream, max_preview)).c_str());
        if (auto item = control(IdStderr))
            SetWindowTextW(item, newline_windows(stream_display(result.stderr_stream, max_preview)).c_str());
        if (auto item = control(IdSecurity))
            SetWindowTextW(item, newline_windows(security_text(result)).c_str());
        if (auto item = control(IdSecurityLabel))
            InvalidateRect(item, nullptr, TRUE);
        if (auto item = control(IdWarnings))
            SetWindowTextW(item, newline_windows(warnings_text(result)).c_str());
        update_buttons();
    }
    void populate_history(std::vector<RunResult> results, bool reverse = false) {
        auto selected = selected_id();
        if (reverse)
            std::reverse(results.begin(), results.end());
        history_ = std::move(results);
        auto list = control(IdHistory);
        if (!list)
            return;
        SendMessageW(list, WM_SETREDRAW, FALSE, 0);
        SendMessageW(list, LVM_DELETEALLITEMS, 0, 0);
        for (std::size_t i = 0; i < history_.size(); ++i) {
            const auto &item = history_[i];
            std::vector<std::wstring> columns = {wide(item.run_id), wide(item.profile), wide(reason_label(item.reason)),
                                                 std::to_wstring(item.exit_code),
                                                 wide(format_duration(item.metrics.wall_ms)), wide(security_summary(item))};
            LVITEMW row{};
            row.mask = LVIF_TEXT | LVIF_PARAM;
            row.iItem = static_cast<int>(i);
            row.pszText = columns[0].data();
            row.lParam = static_cast<LPARAM>(i);
            auto index = static_cast<int>(SendMessageW(list, LVM_INSERTITEMW, 0, reinterpret_cast<LPARAM>(&row)));
            for (int column = 1; column < 6; ++column) {
                LVITEMW field{};
                field.mask = LVIF_TEXT;
                field.iItem = index;
                field.iSubItem = column;
                field.pszText = columns[static_cast<std::size_t>(column)].data();
                SendMessageW(list, LVM_SETITEMTEXTW, static_cast<WPARAM>(index), reinterpret_cast<LPARAM>(&field));
            }
        }
        if (!selected.empty()) {
            auto found = std::find_if(history_.begin(), history_.end(),
                                      [&](const RunResult &item) { return item.run_id == selected; });
            if (found != history_.end()) {
                auto index = static_cast<int>(found - history_.begin());
                LVITEMW selection{};
                selection.state = LVIS_SELECTED | LVIS_FOCUSED;
                selection.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
                SendMessageW(list, LVM_SETITEMSTATE, static_cast<WPARAM>(index), reinterpret_cast<LPARAM>(&selection));
            }
        }
        SendMessageW(list, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(list, nullptr, TRUE);
        update_buttons();
    }
    void set_operation(const std::string &json) {
        operation_json_ = json;
        update_buttons();
    }
    void handle_event(const Event &event) {
        if (!event.pipe.empty() && event.pipe != pipe_)
            return;
        if (event.type == EventType::Service) {
            if (event.record)
                set_operation(operation_json("ping", event.ok, event.error));
            if (event.ok) {
                profiles_ = event.profiles;
                set_service(ServiceState::Online, "Служба: онлайн");
                populate_history(event.history, true);
                if (auto status = control(IdStatusbar))
                    SendMessageW(status, SB_SETTEXTW, 0,
                                 reinterpret_cast<LPARAM>(const_cast<LPWSTR>(L"Подключено к SandboxRunner • named pipe")));
            } else {
                set_service(ServiceState::Offline, "Служба: офлайн");
                text(IdWarnings, event.error.empty() ? "Служба не отвечает" : event.error);
                if (auto status = control(IdStatusbar))
                    SendMessageW(status, SB_SETTEXTW, 0,
                                 reinterpret_cast<LPARAM>(const_cast<LPWSTR>(L"Служба недоступна • проверьте SandboxService.exe")));
            }
            return;
        }
        if (event.type == EventType::Profiles) {
            if (event.ok) {
                profiles_ = event.profiles;
                set_operation(profiles_json_response(profiles_));
                std::string names;
                for (const auto &profile : profiles_) {
                    if (!names.empty())
                        names += '\n';
                    names += profile;
                }
                MessageBoxW(window_, wide(names.empty() ? "Служба не вернула профили" : names).c_str(),
                            L"Профили службы", MB_OK | MB_ICONINFORMATION);
            } else {
                set_operation(operation_json("profiles", false, event.error));
                text(IdWarnings, event.error);
            }
            return;
        }
        if (event.type == EventType::History || event.type == EventType::HistoryJson) {
            if (event.ok) {
                auto json = history_json(event.history);
                if (event.record || event.type == EventType::HistoryJson)
                    set_operation(json);
                populate_history(event.history, true);
                if (event.type == EventType::HistoryJson && !copy_text(window_, json))
                    MessageBoxW(window_, L"Не удалось скопировать JSON истории.", L"SandboxRunner", MB_OK | MB_ICONERROR);
            } else {
                if (event.record || event.type == EventType::HistoryJson)
                    set_operation(operation_json("inspect", false, event.error));
                text(IdWarnings, event.error);
            }
            return;
        }
        if (event.type == EventType::Run) {
            running_ = false;
            active_id_.clear();
            if (event.ok) {
                set_operation(to_json(event.result));
                show_result(event.result);
                auto history = history_;
                history.erase(std::remove_if(history.begin(), history.end(),
                                             [&](const RunResult &item) { return item.run_id == event.result.run_id; }),
                              history.end());
                history.insert(history.begin(), event.result);
                populate_history(std::move(history));
            } else {
                set_operation(operation_json("run", false, event.error));
                RunResult failed;
                failed.run_id = event.id;
                failed.reason = Reason::InternalError;
                failed.error = event.error;
                show_result(failed, false);
            }
            update_buttons();
            refresh_history(false, false);
            return;
        }
        if (event.type == EventType::Cancel) {
            set_operation(operation_json("cancel", event.ok, event.error));
            if (event.ok) {
                if (running_ && event.id == active_id_)
                    text(IdResultStatus, "Отмена запрошена; ожидается завершение процесса…");
                else
                    text(IdWarnings, "Отмена запрошена для UUID " + event.id);
            } else
                text(IdWarnings, event.error.empty() ? "Запуск уже завершён или ID не найден." : event.error);
            return;
        }
        if (event.type == EventType::Inspect) {
            if (event.ok) {
                set_operation(to_json(event.result));
                show_result(event.result);
            } else {
                set_operation(operation_json("inspect", false, event.error));
                text(IdWarnings, event.error);
            }
            return;
        }
        if (event.type == EventType::Clean) {
            set_operation(operation_json("clean", event.ok, event.error));
            if (event.ok) {
                if (!event.id.empty()) {
                    try {
                        if (validate_run_id(value(IdHistoryId)) == event.id)
                            text(IdHistoryId, std::wstring{});
                    } catch (const std::exception &) {
                    }
                }
                text(IdWarnings, event.id.empty() ? "Устаревшие каталоги очищены; история и активные запуски сохранены."
                                                   : "Запись и её артефакты удалены: " + event.id);
                refresh_history(false, false);
            } else
                text(IdWarnings, event.error.empty() ? "Запись не найдена или ещё активна." : event.error);
            return;
        }
        if (event.type == EventType::ServiceAction) {
            service_busy_ = false;
            auto dialog = service_dialog_;
            if (dialog && IsWindow(dialog)) {
                auto state = reinterpret_cast<ServiceDialogState *>(GetWindowLongPtrW(dialog, DWLP_USER));
                if (state)
                    state->busy = false;
                service_buttons(dialog, true);
                dialog_text(dialog, IDC_SVC_STATUS, event.ok ? event.message : event.error);
            }
            set_operation(operation_json(service_action_name(event.action), event.ok, event.error));
            text(IdWarnings, event.ok ? event.message : event.error);
            if (event.action != ServiceAction::Console)
                refresh_service(false);
        }
    }
};

LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == WM_NCCREATE) {
        auto create = reinterpret_cast<CREATESTRUCTW *>(lparam);
        auto app = create ? static_cast<App *>(create->lpCreateParams) : nullptr;
        if (!app)
            return FALSE;
        app->set_window(window);
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
    }
    auto app = reinterpret_cast<App *>(GetWindowLongPtrW(window, GWLP_USERDATA));
    return app ? app->handle(message, wparam, lparam) : DefWindowProcW(window, message, wparam, lparam);
}
void enable_dpi() {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
}
} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR command, int show) {
    (void)previous;
    (void)command;
    enable_dpi();
    INITCOMMONCONTROLSEX controls{sizeof(controls),
                                  ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES};
    InitCommonControlsEx(&controls);
    WNDCLASSEXW cls{};
    cls.cbSize = sizeof(cls);
    cls.style = CS_HREDRAW | CS_VREDRAW;
    cls.lpfnWndProc = window_proc;
    cls.hInstance = instance;
    cls.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(1));
    if (!cls.hIcon)
        cls.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    cls.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    cls.lpszClassName = window_class;
    cls.hIconSm = cls.hIcon;
    if (!RegisterClassExW(&cls))
        return 1;
    App app(instance);
    auto window = CreateWindowExW(0, window_class, L"SandboxRunner — графический контроллер", WS_OVERLAPPEDWINDOW,
                                  CW_USEDEFAULT, CW_USEDEFAULT, 1160, 960, nullptr, nullptr, instance, &app);
    if (!window)
        return 1;
    ShowWindow(window, show);
    UpdateWindow(window);
    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(window, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    return static_cast<int>(message.wParam);
}
#endif
