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
constexpr int max_preview = 256 * 1024;
constexpr wchar_t window_class[] = L"SandboxRunner.Gui";

enum ControlId : int {
    IdTitle = 100,
    IdSubtitle,
    IdServiceStatus,
    IdServiceButton,
    IdBanner,
    IdRunGroup,
    IdExeLabel,
    IdExe,
    IdBrowse,
    IdArgsLabel,
    IdArgs,
    IdProfileLabel,
    IdProfile,
    IdProfileHint,
    IdLimitsLabel,
    IdTimeoutLabel,
    IdTimeout,
    IdCpuLabel,
    IdCpu,
    IdMemoryLabel,
    IdMemory,
    IdJobLabel,
    IdJob,
    IdRateLabel,
    IdRate,
    IdOutputLabel,
    IdOutput,
    IdStdinLabel,
    IdStdin,
    IdRun,
    IdCancel,
    IdResultGroup,
    IdResultStatus,
    IdRunId,
    IdMetrics,
    IdStdoutLabel,
    IdStdout,
    IdStderrLabel,
    IdStderr,
    IdSecurityLabel,
    IdSecurity,
    IdWarningsLabel,
    IdWarnings,
    IdCopy,
    IdExport,
    IdClear,
    IdHistoryGroup,
    IdHistory,
    IdRefresh,
    IdInspect,
    IdClean,
    IdStatusbar
};

enum class ServiceState { Checking, Online, Offline };
enum class EventType { Service, Run, Cancel, History, Inspect, Clean };

struct Event {
    EventType type = EventType::Service;
    bool ok = false;
    std::string error;
    std::string id;
    RunResult result;
    std::vector<RunResult> history;
    std::vector<std::string> profiles;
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
template <class Fn> void worker(HWND window, EventType type, Fn fn) {
    try {
        std::thread(std::move(fn)).detach();
    } catch (const std::exception &e) {
        auto event = std::make_unique<Event>();
        event->type = type;
        event->error = std::string("Не удалось создать фоновый поток: ") + e.what();
        post_event(window, std::move(event));
    }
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
            info->ptMinTrackSize.x = scale(960);
            info->ptMinTrackSize.y = scale(760);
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
    std::string active_id_;
    RunResult result_;
    std::vector<RunResult> history_;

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
        add(id, L"BUTTON", text, owner_draw ? BS_OWNERDRAW : BS_PUSHBUTTON);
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
        label(IdBanner,
              L"Важно: GUI — только контроллер. Payload должен быть консольным; сеть не изолирована автоматически. "
              L"Тесты — только в VM со снапшотом.",
              SS_LEFT | SS_NOPREFIX);
        add(IdRunGroup, L"BUTTON", L"Запуск", BS_GROUPBOX);
        label(IdExeLabel, L"Исполняемый файл (.exe)");
        edit(IdExe, L"cmd.exe");
        button(IdBrowse, L"Обзор…");
        label(IdArgsLabel, L"Аргументы (кавычки Windows)");
        edit(IdArgs, L"/c echo \"Hello from SandboxRunner\"");
        label(IdProfileLabel, L"Профиль");
        auto combo = add(IdProfile, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP);
        if (combo) {
            SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"strict"));
            SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"jit-friendly"));
            SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"debug"));
            SendMessageW(combo, CB_SETCURSEL, 0, 0);
        }
        label(IdProfileHint, L"", SS_LEFT | SS_NOPREFIX);
        label(IdLimitsLabel, L"Лимиты: пусто = профиль; можно только уменьшать", SS_LEFT | SS_NOPREFIX);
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
        label(IdStdinLabel, L"stdin (необязательно, до 1 МиБ)");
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
        button(IdRefresh, L"Обновить");
        button(IdInspect, L"Открыть результат");
        button(IdClean, L"Удалить запись");
        auto status = add(IdStatusbar, STATUSCLASSNAMEW, L"", SBARS_SIZEGRIP);
        if (status)
            SendMessageW(status, SB_SETTEXTW, 0,
                         reinterpret_cast<LPARAM>(const_cast<LPWSTR>(L"SandboxRunner GUI • v1.0 • Windows Win32")));
        set_font(IdTitle, title_font_);
        set_font(IdResultStatus, bold_font_);
        set_font(IdStdout, mono_font_);
        set_font(IdStderr, mono_font_);
        set_font(IdStdin, mono_font_);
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
        int history_height = height < scale(800) ? scale(120) : scale(150);
        int top = scale(120);
        int bottom = height - status_height - margin;
        int body_height = std::max(scale(460), bottom - history_height - gap - top);
        int left_width = scale(420);
        int right_x = margin + left_width + gap;
        int right_width = width - right_x - margin;
        if (right_width < scale(420)) {
            left_width = std::max(scale(360), width - margin * 2 - gap - scale(420));
            right_x = margin + left_width + gap;
            right_width = width - right_x - margin;
        }
        move(IdTitle, margin, scale(10), scale(360), scale(34));
        move(IdSubtitle, margin + scale(2), scale(48), scale(500), scale(22));
        move(IdServiceStatus, width - scale(360), scale(18), scale(205), scale(24));
        move(IdServiceButton, width - scale(145), scale(14), scale(125), scale(30));
        move(IdBanner, margin, scale(78), width - margin * 2, scale(32));
        move(IdRunGroup, margin, top, left_width, body_height);
        int lx = margin + scale(14), lw = left_width - scale(28);
        move(IdExeLabel, lx, top + scale(22), lw, scale(18));
        move(IdExe, lx, top + scale(42), lw - scale(88), scale(26));
        move(IdBrowse, lx + lw - scale(78), top + scale(42), scale(78), scale(26));
        move(IdArgsLabel, lx, top + scale(78), lw, scale(18));
        move(IdArgs, lx, top + scale(98), lw, scale(26));
        move(IdProfileLabel, lx, top + scale(126), scale(150), scale(18));
        move(IdProfile, lx, top + scale(146), scale(150), scale(100));
        move(IdProfileHint, lx + scale(166), top + scale(126), lw - scale(166), scale(60));
        move(IdLimitsLabel, lx, top + scale(184), lw, scale(18));
        int field_width = (lw - scale(14)) / 2;
        int second = lx + field_width + scale(14);
        move(IdTimeoutLabel, lx, top + scale(204), field_width, scale(18));
        move(IdTimeout, lx, top + scale(224), field_width, scale(26));
        move(IdCpuLabel, second, top + scale(204), field_width, scale(18));
        move(IdCpu, second, top + scale(224), field_width, scale(26));
        move(IdMemoryLabel, lx, top + scale(258), field_width, scale(18));
        move(IdMemory, lx, top + scale(278), field_width, scale(26));
        move(IdJobLabel, second, top + scale(258), field_width, scale(18));
        move(IdJob, second, top + scale(278), field_width, scale(26));
        move(IdRateLabel, lx, top + scale(312), field_width, scale(18));
        move(IdRate, lx, top + scale(332), field_width, scale(26));
        move(IdOutputLabel, second, top + scale(312), field_width, scale(18));
        move(IdOutput, second, top + scale(332), field_width, scale(26));
        move(IdStdinLabel, lx, top + scale(366), lw, scale(18));
        int stdin_height = std::max(scale(36), body_height - scale(430));
        move(IdStdin, lx, top + scale(386), lw, stdin_height);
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
        move(IdHistory, hx, history_y + scale(22), hw - scale(180), history_height - scale(34));
        move(IdRefresh, hx + hw - scale(164), history_y + scale(20), scale(150), scale(26));
        move(IdInspect, hx + hw - scale(164), history_y + scale(54), scale(150), scale(26));
        move(IdClean, hx + hw - scale(164), history_y + scale(88), scale(150), scale(26));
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
                   item == control(IdLimitsLabel))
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
        case IdRefresh:
            refresh_history();
            break;
        case IdInspect:
            inspect();
            break;
        case IdClean:
            clean();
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
    void update_buttons() {
        enable(IdRun, !running_ && service_state_ == ServiceState::Online);
        enable(IdCancel, running_);
        bool selected = selected_index() >= 0;
        enable(IdInspect, selected && service_state_ == ServiceState::Online);
        enable(IdClean, selected && service_state_ == ServiceState::Online && !running_);
        enable(IdCopy, !result_.run_id.empty());
        enable(IdExport, !result_.run_id.empty());
        enable(IdRefresh, service_state_ == ServiceState::Online);
    }
    void set_service(ServiceState state, const std::string &message) {
        service_state_ = state;
        enable(IdServiceButton, state != ServiceState::Checking);
        text(IdServiceStatus, message);
        InvalidateRect(control(IdServiceStatus), nullptr, TRUE);
        update_buttons();
    }
    void refresh_service() {
        set_service(ServiceState::Checking, "Служба: проверка…");
        auto window = window_;
        worker(window, EventType::Service, [window] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Service;
            try {
                if (!ping_service())
                    throw Error("Служба не отвечает. Запустите SandboxService.exe --start от администратора.");
                auto runner = create_pipe_runner();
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
        });
    }
    void refresh_history() {
        auto window = window_;
        worker(window, EventType::History, [window] {
            auto event = std::make_unique<Event>();
            event->type = EventType::History;
            try {
                auto runner = create_pipe_runner();
                event->history = runner->history();
                event->ok = true;
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        });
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
        return form;
    }
    void start_run() {
        auto built = build_request(read_form());
        if (!built.ok) {
            MessageBoxW(window_, wide(built.error).c_str(), L"Некорректный запрос", MB_OK | MB_ICONERROR);
            return;
        }
        running_ = true;
        active_id_ = built.request.run_id;
        clear_output();
        text(IdResultStatus, "Выполняется…");
        text(IdRunId, "ID: " + active_id_);
        text(IdMetrics, "Ожидание результата службы…");
        update_buttons();
        auto window = window_;
        auto request = built.request;
        worker(window, EventType::Run, [window, request] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Run;
            event->id = request.run_id;
            try {
                auto runner = create_pipe_runner();
                event->result = runner->run(request);
                event->ok = true;
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        });
    }
    void cancel() {
        if (active_id_.empty())
            return;
        auto window = window_;
        auto id = active_id_;
        worker(window, EventType::Cancel, [window, id] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Cancel;
            event->id = id;
            try {
                auto runner = create_pipe_runner();
                event->ok = runner->cancel(id);
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        });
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
    void inspect() {
        auto id = selected_id();
        if (id.empty())
            return;
        auto window = window_;
        worker(window, EventType::Inspect, [window, id] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Inspect;
            event->id = id;
            try {
                auto runner = create_pipe_runner();
                event->result = runner->inspect(id);
                event->ok = true;
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        });
    }
    void clean() {
        auto id = selected_id();
        if (id.empty())
            return;
        if (MessageBoxW(window_, L"Удалить выбранную запись и её артефакты?", L"SandboxRunner",
                        MB_YESNO | MB_ICONQUESTION) != IDYES)
            return;
        auto window = window_;
        worker(window, EventType::Clean, [window, id] {
            auto event = std::make_unique<Event>();
            event->type = EventType::Clean;
            event->id = id;
            try {
                auto runner = create_pipe_runner();
                event->ok = runner->clean(id);
            } catch (const std::exception &e) {
                event->error = e.what();
            }
            post_event(window, std::move(event));
        });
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
        if (result_.run_id.empty())
            return;
        auto json = wide(to_json(result_));
        if (!OpenClipboard(window_))
            return;
        EmptyClipboard();
        auto memory = GlobalAlloc(GMEM_MOVEABLE, (json.size() + 1) * sizeof(wchar_t));
        if (memory) {
            auto target = static_cast<wchar_t *>(GlobalLock(memory));
            if (target) {
                std::copy(json.begin(), json.end(), target);
                target[json.size()] = L'\0';
                GlobalUnlock(memory);
                if (!SetClipboardData(CF_UNICODETEXT, memory))
                    GlobalFree(memory);
            } else
                GlobalFree(memory);
        }
        CloseClipboard();
    }
    void export_json() {
        if (result_.run_id.empty())
            return;
        std::wstring path(32768, L'\0');
        auto name = L"sandbox-result-" + wide(result_.run_id.substr(0, 8)) + L".json";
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
        auto json = to_json(result_);
        file.write(json.data(), static_cast<std::streamsize>(json.size()));
        file.flush();
        if (!file)
            MessageBoxW(window_, L"Не удалось записать файл полностью.", L"SandboxRunner", MB_OK | MB_ICONERROR);
    }
    void show_result(const RunResult &result) {
        result_ = result;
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
        SendMessageW(list, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(list, nullptr, TRUE);
        update_buttons();
    }
    void handle_event(const Event &event) {
        if (event.type == EventType::Service) {
            if (event.ok) {
                set_service(ServiceState::Online, "Служба: онлайн");
                populate_history(event.history, true);
                if (auto status = control(IdStatusbar))
                    SendMessageW(
                        status, SB_SETTEXTW, 0,
                        reinterpret_cast<LPARAM>(const_cast<LPWSTR>(L"Подключено к SandboxRunner • named pipe")));
            } else {
                set_service(ServiceState::Offline, "Служба: офлайн");
                text(IdWarnings, event.error.empty() ? "Служба не отвечает" : event.error);
                if (auto status = control(IdStatusbar))
                    SendMessageW(status, SB_SETTEXTW, 0,
                                 reinterpret_cast<LPARAM>(
                                     const_cast<LPWSTR>(L"Служба недоступна • проверьте SandboxService.exe")));
            }
            return;
        }
        if (event.type == EventType::History) {
            if (event.ok)
                populate_history(event.history, true);
            else
                text(IdWarnings, event.error);
            return;
        }
        if (event.type == EventType::Run) {
            running_ = false;
            active_id_.clear();
            if (event.ok) {
                show_result(event.result);
                auto history = history_;
                history.erase(std::remove_if(history.begin(), history.end(),
                                             [&](const RunResult &item) { return item.run_id == event.result.run_id; }),
                              history.end());
                history.insert(history.begin(), event.result);
                populate_history(std::move(history));
            } else {
                RunResult failed;
                failed.run_id = event.id;
                failed.reason = Reason::InternalError;
                failed.error = event.error;
                show_result(failed);
            }
            update_buttons();
            refresh_history();
            return;
        }
        if (event.type == EventType::Cancel) {
            if (event.ok)
                text(IdResultStatus, "Отмена запрошена; ожидается завершение процесса…");
            else
                text(IdWarnings, event.error.empty() ? "Запуск уже завершён или ID не найден." : event.error);
            return;
        }
        if (event.type == EventType::Inspect) {
            if (event.ok)
                show_result(event.result);
            else
                text(IdWarnings, event.error);
            return;
        }
        if (event.type == EventType::Clean) {
            if (event.ok)
                refresh_history();
            else
                text(IdWarnings, event.error.empty() ? "Запись не найдена или ещё активна." : event.error);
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
                                  CW_USEDEFAULT, CW_USEDEFAULT, 1160, 820, nullptr, nullptr, instance, &app);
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
