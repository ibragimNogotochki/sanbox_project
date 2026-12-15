#include "model.hpp"
#include "../internal.hpp"
#include "../json.hpp"

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace sandbox::gui {
namespace {
std::string trim(const std::string &value) {
    auto begin = value.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos)
        return {};
    auto end = value.find_last_not_of(" \t\r\n");
    return value.substr(begin, end - begin + 1);
}
std::uint64_t number(const std::string &value, const std::string &name, std::uint64_t minimum, std::uint64_t maximum) {
    auto text = trim(value);
    if (text.empty())
        return 0;
    std::uint64_t result = 0;
    for (char c : text) {
        if (c < '0' || c > '9')
            throw Error(name + ": введите целое неотрицательное число");
        auto digit = static_cast<unsigned>(c - '0');
        if (result > (std::numeric_limits<std::uint64_t>::max() - digit) / 10)
            throw Error(name + ": число слишком большое");
        result = result * 10 + digit;
    }
    if (result < minimum || result > maximum)
        throw Error(name + ": допустимый диапазон " + std::to_string(minimum) + "–" + std::to_string(maximum));
    return result;
}
std::uint64_t exact(const std::string &value, const std::string &name, std::uint64_t maximum) {
    return number(value, name, 0, maximum);
}
std::string scaled(std::uint64_t value, const char *unit, std::uint64_t divisor) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(1) << static_cast<double>(value) / static_cast<double>(divisor) << ' '
        << unit;
    return out.str();
}
std::size_t utf8_length(const std::string &data, std::size_t offset) {
    auto first = static_cast<unsigned char>(data[offset]);
    if (first < 0x80)
        return 1;
    std::size_t length = 0;
    std::uint32_t code = 0;
    std::uint32_t minimum = 0;
    if (first >= 0xc2 && first <= 0xdf) {
        length = 2;
        code = first & 0x1f;
        minimum = 0x80;
    } else if (first >= 0xe0 && first <= 0xef) {
        length = 3;
        code = first & 0x0f;
        minimum = 0x800;
    } else if (first >= 0xf0 && first <= 0xf4) {
        length = 4;
        code = first & 7;
        minimum = 0x10000;
    } else
        return 0;
    if (offset + length > data.size())
        return 0;
    for (std::size_t i = 1; i < length; ++i) {
        auto next = static_cast<unsigned char>(data[offset + i]);
        if ((next & 0xc0) != 0x80)
            return 0;
        code = (code << 6) | (next & 0x3f);
    }
    if (code < minimum || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff))
        return 0;
    return length;
}
void append_hex(std::string &out, unsigned char value) {
    static const char hex[] = "0123456789ABCDEF";
    out += "\\x";
    out.push_back(hex[value >> 4]);
    out.push_back(hex[value & 15]);
}
} // namespace

std::vector<std::string> parse_arguments(const std::string &text, bool literal) {
    if (!literal)
        return split_command(text);
    std::vector<std::string> arguments;
    if (text.empty())
        return arguments;
    if (text == "\n" || text == "\r\n") {
        arguments.emplace_back();
        return arguments;
    }
    std::size_t begin = 0;
    for (;;) {
        auto end = text.find('\n', begin);
        auto argument = text.substr(begin, end == std::string::npos ? end : end - begin);
        if (end != std::string::npos && !argument.empty() && argument.back() == '\r')
            argument.pop_back();
        if (end == std::string::npos && begin == text.size())
            return arguments;
        arguments.push_back(std::move(argument));
        if (end == std::string::npos)
            return arguments;
        begin = end + 1;
    }
}

std::string format_arguments(const std::vector<std::string> &arguments, bool literal) {
    std::string text;
    for (std::size_t i = 0; i < arguments.size(); ++i) {
        const auto &argument = arguments[i];
        if (i)
            text += literal ? '\n' : ' ';
        if (literal && (argument.find('\n') != std::string::npos || argument.find('\r') != std::string::npos))
            throw Error("Аргумент содержит перенос строки; оставьте обычный режим с кавычками");
        text += literal ? argument : quote_argument(argument);
    }
    if (literal && !arguments.empty() && arguments.back().empty())
        text.push_back('\n');
    return text;
}

std::string validate_advanced_limits(const std::string &rate, const std::string &process, const std::string &job,
                                     const std::string &output) {
    try {
        (void)exact(rate, "CPU (сотые процента)", 10000);
        auto process_bytes = exact(process, "Память процесса (байты)", 4ULL * 1024 * 1024 * 1024);
        auto job_bytes = exact(job, "Память Job (байты)", 4ULL * 1024 * 1024 * 1024);
        (void)exact(output, "Вывод (байты)", max_output_bytes);
        if (process_bytes && job_bytes && job_bytes < process_bytes)
            throw Error("Память Job не может быть меньше памяти процесса");
        return {};
    } catch (const std::exception &e) {
        return e.what();
    }
}

FormResult build_request(const Form &form) {
    FormResult result;
    try {
        auto command = trim(form.executable);
        if (command.empty())
            throw Error("Укажите исполняемый файл (.exe)");
        if (command.size() >= 2 && command.front() == '"' && command.back() == '"') {
            command = command.substr(1, command.size() - 2);
            if (command.empty() || command.front() == ' ' || command.back() == ' ')
                throw Error("Некорректный путь к исполняемому файлу");
        }
        if (command.find('\0') != std::string::npos || command.find('"') != std::string::npos || command.size() > 32767)
            throw Error("Некорректный путь к исполняемому файлу");
        if (command.size() < 4)
            throw Error("Укажите файл с расширением .exe");
        auto suffix = command.substr(command.size() - 4);
        std::transform(suffix.begin(), suffix.end(), suffix.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (suffix != ".exe")
            throw Error("Укажите файл с расширением .exe");
        if (form.profile != "strict" && form.profile != "jit-friendly" && form.profile != "debug")
            throw Error("Выберите профиль strict, jit-friendly или debug");
        auto arguments = parse_arguments(form.arguments, form.literal_arguments);
        if (arguments.size() > 128)
            throw Error("Слишком много аргументов (максимум 128)");
        if (trim(form.stdin_file).empty() && form.stdin_data.size() > 1024U * 1024U)
            throw Error("stdin не должен превышать 1 МиБ");
        RunRequest request;
        request.command = command;
        request.arguments = std::move(arguments);
        request.profile = form.profile;
        request.timeout_ms = number(form.timeout_ms, "Таймаут", 0, max_timeout_ms);
        request.cpu_ms = number(form.cpu_ms, "CPU-время", 0, max_timeout_ms);
        request.process_memory = trim(form.process_memory_bytes).empty()
                                    ? number(form.process_memory_mb, "Память процесса", 0, 4096) * 1024U * 1024U
                                    : exact(form.process_memory_bytes, "Память процесса (байты)", 4ULL * 1024 * 1024 * 1024);
        request.job_memory = trim(form.job_memory_bytes).empty()
                                 ? number(form.job_memory_mb, "Память Job", 0, 4096) * 1024U * 1024U
                                 : exact(form.job_memory_bytes, "Память Job (байты)", 4ULL * 1024 * 1024 * 1024);
        request.cpu_rate = trim(form.cpu_rate).empty()
                               ? static_cast<std::uint32_t>(number(form.cpu_percent, "CPU %", 0, 100) * 100)
                               : static_cast<std::uint32_t>(exact(form.cpu_rate, "CPU (сотые процента)", 10000));
        request.max_output_bytes = trim(form.output_bytes).empty()
                                       ? number(form.output_kib, "Вывод", 0, 4096) * 1024U
                                       : exact(form.output_bytes, "Вывод (байты)", max_output_bytes);
        request.stdin_data = trim(form.stdin_file).empty() ? form.stdin_data : detail::read_file(trim(form.stdin_file));
        if (request.stdin_data.size() > 1024U * 1024U)
            throw Error("stdin не должен превышать 1 МиБ");
        if (request.process_memory && request.job_memory && request.job_memory < request.process_memory)
            throw Error("Память Job не может быть меньше памяти процесса");
        auto id = validate_run_id(form.run_id);
        request.run_id = id.empty() ? new_run_id() : id;
        detail::validate_request(request);
        result.request = std::move(request);
        result.ok = true;
    } catch (const std::exception &e) {
        result.error = e.what();
    }
    return result;
}

std::string validate_run_id(const std::string &value) {
    auto id = trim(value);
    if (id.empty())
        return {};
    if (!is_valid_run_id(id))
        throw Error("UUID должен быть валидным UUID v4 в нижнем регистре");
    return id;
}

std::string normalize_pipe(const std::string &value) {
    auto pipe = trim(value);
    if (pipe.empty())
        return default_pipe_name();
    if (pipe.find('\0') != std::string::npos || pipe.find('\n') != std::string::npos || pipe.find('\r') != std::string::npos)
        throw Error("Некорректное имя named pipe (максимум 256 байт)");
    if (pipe.size() >= 2 && pipe[0] == '\\' && pipe[1] == '\\') {
        if (pipe.size() > 256)
            throw Error("Некорректное имя named pipe (максимум 256 байт)");
        return pipe;
    }
    auto full = "\\\\.\\pipe\\" + pipe;
    if (full.size() > 256)
        throw Error("Некорректное имя named pipe (максимум 256 байт)");
    return full;
}

std::string validate_identity(const std::string &value) {
    auto identity = trim(value);
    if (identity.empty())
        return {};
    if (identity.size() > 20)
        throw Error("Имя учётной записи: 1–20 букв, цифр или _");
    for (char c : identity)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
            throw Error("Имя учётной записи: 1–20 букв, цифр или _");
    return identity;
}

std::string service_action_name(ServiceAction action) {
    switch (action) {
    case ServiceAction::Setup: return "setup";
    case ServiceAction::Install: return "install";
    case ServiceAction::Start: return "start";
    case ServiceAction::Stop: return "stop";
    case ServiceAction::Uninstall: return "uninstall";
    case ServiceAction::Console: return "console";
    }
    return {};
}

std::vector<std::string> service_arguments(ServiceAction action, const std::string &identity, const std::string &config) {
    std::vector<std::string> args;
    switch (action) {
    case ServiceAction::Setup: {
        args.push_back("--setup");
        auto name = validate_identity(identity);
        if (!name.empty()) {
            args.push_back("--identity");
            args.push_back(std::move(name));
        }
        break;
    }
    case ServiceAction::Install:
        args.push_back("--install");
        break;
    case ServiceAction::Start:
        args.push_back("--start");
        break;
    case ServiceAction::Stop:
        args.push_back("--stop");
        break;
    case ServiceAction::Uninstall:
        args.push_back("--uninstall");
        break;
    case ServiceAction::Console:
        args.push_back("--console");
        if (!trim(config).empty()) {
            args.push_back("--config");
            args.push_back(trim(config));
        }
        break;
    }
    return args;
}

std::string config_summary(const std::string &path) {
    auto file = trim(path);
    if (file.empty())
        throw Error("Выберите файл конфигурации JSON");
    return detail::config_to_json(detail::config_from_json(detail::read_file(file)));
}

std::string operation_json(const std::string &operation, bool ok, const std::string &error) {
    using detail::Json;
    if (!error.empty()) {
        if (operation == "setup" || operation == "install" || operation == "start" || operation == "stop" ||
            operation == "uninstall" || operation == "console")
            return Json::map({{"ok", Json::boolean_value(false)}, {"operation", Json::string(operation)},
                              {"error", Json::string(error)}}).dump();
        return Json::map({{"ok", Json::boolean_value(false)}, {"error", Json::string(error)}}).dump();
    }
    if (operation == "ping")
        return Json::map({{"pong", Json::boolean_value(ok)}, {"isolation", Json::boolean_value(is_windows())}}).dump();
    if (operation == "cancel")
        return Json::map({{"cancelled", Json::boolean_value(ok)}}).dump();
    if (operation == "clean")
        return Json::map({{"cleaned", Json::boolean_value(ok)}}).dump();
    return Json::map({{"ok", Json::boolean_value(ok)}, {"operation", Json::string(operation)}}).dump();
}

std::string profiles_json_response(const std::vector<std::string> &profiles) {
    using detail::Json;
    std::vector<Json> names;
    for (const auto &profile : profiles)
        names.push_back(Json::string(profile));
    return Json::map({{"profiles", Json::list(std::move(names))}}).dump();
}

std::string history_json(const std::vector<RunResult> &history) {
    using detail::Json;
    std::vector<Json> items;
    for (auto item : history) {
        item.stdout_stream.data.clear();
        item.stderr_stream.data.clear();
        items.push_back(detail::parse_json(to_json(item)));
    }
    return Json::list(std::move(items)).dump();
}

std::string help_text() {
    return "GUI использует ту же службу и протокол, что и sandboxctl.exe.\n\n"
           "Справка = --help/-h/help; Проверить службу = ping; Профили = profiles; Запустить = run; "
           "Отменить = cancel активного UUID.\n"
           "История = inspect без UUID; Открыть результат = inspect UUID; Удалить запись = clean UUID; "
           "Очистить stale = clean без UUID. UUID можно ввести вручную.\n\n"
           "Точные лимиты = --cpu-rate, --memory-bytes, --job-memory-bytes, --max-output-bytes. "
           "UUID запуска = --run-id; --stdin FILE/- = файл (включая бинарный) или текст. "
           "Режим «По одному» = повторяемый --arg: каждый перенос строки отделяет аргумент, пробелы сохраняются. "
           "Пустое поле — ноль аргументов; один перенос строки — один пустой аргумент; два в конце после непустого — "
           "пустой последний аргумент. Обычный режим = Windows-кавычки; пустой аргумент — \"\". "
           "Копировать/экспортировать JSON = --json.\n\n"
           "Служба…: setup/install/start/stop/uninstall; --identity для setup, --console --config для диагностики. "
           "Канал = --pipe; поле конфигурации = проверка --config, не меняет уже запущенную службу. "
           "--local доступен только CLI на Linux и не является изоляцией. GUI работает только в Windows. "
           "JSON операции копирует или экспортирует последний явный ответ (ping, profiles, history, cancel, clean, "
           "service, run/inspect или ошибку); автоматическое обновление его не заменяет.";
}

std::string profile_hint(const std::string &profile) {
    if (profile == "strict")
        return "JIT и дочерние процессы запрещены; Microsoft-подпись по умолчанию. Для cmd.exe.";
    if (profile == "jit-friendly")
        return "Для своих EXE и JIT. Дочерние процессы: Job Object, активный лимит 1.";
    if (profile == "debug")
        return "Повышенные лимиты. Low IL и Job Object включены; не для недоверенного кода.";
    return "Выберите профиль запуска.";
}

std::string reason_label(Reason reason) {
    switch (reason) {
    case Reason::Exit:
        return "Завершено";
    case Reason::Timeout:
        return "Таймаут";
    case Reason::CpuLimit:
        return "Лимит CPU";
    case Reason::MemoryLimit:
        return "Лимит памяти";
    case Reason::MemoryLimitCommit:
        return "Лимит commit";
    case Reason::OutputLimit:
        return "Лимит вывода";
    case Reason::SpawnAttempt:
        return "Попытка запуска процесса";
    case Reason::Crash:
        return "Аварийное завершение";
    case Reason::InternalError:
        return "Ошибка службы/запуска";
    case Reason::Cancelled:
        return "Отменено";
    }
    return "Неизвестно";
}

std::string format_bytes(std::uint64_t bytes) {
    if (bytes < 1024)
        return std::to_string(bytes) + " B";
    if (bytes < 1024ULL * 1024)
        return scaled(bytes, "KiB", 1024);
    if (bytes < 1024ULL * 1024 * 1024)
        return scaled(bytes, "MiB", 1024ULL * 1024);
    return scaled(bytes, "GiB", 1024ULL * 1024 * 1024);
}

std::string format_duration(std::uint64_t milliseconds) {
    if (milliseconds < 1000)
        return std::to_string(milliseconds) + " ms";
    if (milliseconds < 60000)
        return scaled(milliseconds, "s", 1000);
    return std::to_string(milliseconds / 60000) + "m " + std::to_string((milliseconds % 60000) / 1000) + "s";
}

std::string stream_display(const StreamResult &stream, std::size_t limit) {
    std::string out;
    auto size = std::min(stream.data.size(), limit);
    out.reserve(size * 2);
    for (std::size_t i = 0; i < size;) {
        auto c = static_cast<unsigned char>(stream.data[i]);
        if (c < 0x80) {
            if (c == '\n' || c == '\r' || c == '\t' || c >= 0x20) {
                if (c != 0x7f)
                    out.push_back(static_cast<char>(c));
                else
                    append_hex(out, c);
            } else
                append_hex(out, c);
            ++i;
            continue;
        }
        auto length = utf8_length(stream.data, i);
        if (length && i + length <= size) {
            out.append(stream.data, i, length);
            i += length;
        } else {
            append_hex(out, c);
            ++i;
        }
    }
    if (stream.data.size() > limit)
        out += "\n[показаны первые " + format_bytes(limit) + "; полный вывод доступен в JSON]";
    return out;
}

std::string warnings_text(const RunResult &result) {
    std::string text;
    if (!result.error.empty()) {
        text = "Ошибка: " + result.error;
        if (result.error.find("executable does not exist or is outside allowed roots") != std::string::npos)
            text += "\nПроверьте путь EXE: по умолчанию разрешены только C:\\ProgramData\\Sandbox\\payloads и "
                    "C:\\Windows\\System32. Собственный EXE должен поместить в payloads администратор.";
        else if (result.error.find("SandboxRunnerClients") != std::string::npos &&
                 result.error.find("access requires") != std::string::npos)
            text += "\nПроверьте членство в локальной группе SandboxRunnerClients и заново войдите в Windows; если группа "
                    "создана после старта службы, перезапустите SandboxRunner.";
    }
    for (const auto &warning : result.warnings) {
        if (!text.empty())
            text += "\n";
        text += "• " + warning;
    }
    return text;
}

namespace {
std::string security_type(SecurityEventType type) {
    switch (type) {
    case SecurityEventType::SpawnAttempt:
        return "Попытка запуска процесса";
    case SecurityEventType::DynamicCode:
        return "Динамический код";
    case SecurityEventType::ImageLoad:
        return "Загрузка образа";
    case SecurityEventType::Win32k:
        return "Вызов Win32k";
    case SecurityEventType::AccessDenied:
        return "Доступ к объекту";
    }
    return "Событие безопасности";
}
std::string security_action(const std::string &action) {
    if (action == "active_process_limit")
        return "лимит активных процессов";
    if (action == "new_process")
        return "дополнительный процесс в Job";
    if (action == "process_exit_1816")
        return "код выхода 1816";
    if (action == "termination_reason")
        return "причина завершения";
    if (action == "child_process_policy")
        return "политика дочерних процессов";
    if (action == "dynamic_code")
        return "политика динамического кода";
    if (action == "low_integrity_image")
        return "образ с низкой меткой целостности";
    if (action == "remote_image")
        return "удалённый образ";
    if (action == "signature")
        return "политика подписи";
    if (action == "win32k_system_call")
        return "политика системных вызовов";
    if (action == "access_check")
        return "проверка доступа";
    if (action == "file_open")
        return "открытие файла";
    if (action == "registry_create_key")
        return "создание ключа реестра";
    if (action == "registry_open_key")
        return "открытие ключа реестра";
    if (action == "registry_delete_key")
        return "удаление ключа реестра";
    if (action == "registry_query_key")
        return "запрос ключа реестра";
    if (action == "registry_set_value")
        return "запись значения реестра";
    if (action == "registry_delete_value")
        return "удаление значения реестра";
    if (action == "registry_query_value")
        return "чтение значения реестра";
    if (action == "registry_enumerate_key")
        return "перечисление ключей реестра";
    if (action == "registry_enumerate_value")
        return "перечисление значений реестра";
    if (action == "registry_query_multiple_values")
        return "запрос нескольких значений реестра";
    if (action == "registry_set_information")
        return "изменение ключа реестра";
    if (action == "registry_query_security")
        return "чтение безопасности ключа реестра";
    if (action == "registry_set_security")
        return "изменение безопасности ключа реестра";
    return detail::security_text(action);
}
std::string security_outcome(SecurityOutcome outcome) {
    switch (outcome) {
    case SecurityOutcome::Blocked:
        return "заблокировано";
    case SecurityOutcome::Observed:
        return "наблюдалось";
    case SecurityOutcome::Reported:
        return "сообщено (не подтверждено)";
    }
    return "наблюдалось";
}
std::string security_detail(const std::string &detail) {
    if (detail == "additional process appeared in the job (active process limit is 1)")
        return "в Job появился дополнительный процесс (лимит активных процессов: 1)";
    if (detail == "job rejected an attempt to exceed the active process limit (1)")
        return "Job отклонил попытку превысить лимит активных процессов (1)";
    if (detail == "payload returned 1816 (ERROR_NOT_ENOUGH_QUOTA); no Job notification confirmed the attempt")
        return "payload вернул 1816 (ERROR_NOT_ENOUGH_QUOTA); уведомление Job не подтвердило попытку";
    if (detail == "termination reason reported without a more specific source")
        return "причина завершения сообщена без более точного источника";
    if (detail == "Windows reported a process mitigation violation")
        return "Windows сообщил о нарушении митигации процесса";
    if (detail == "Windows reported a mitigation warning; the event does not confirm enforcement")
        return "Windows сообщил предупреждение митигации; применение запрета не подтверждено";
    if (detail == "Windows kernel file operation returned a security denial")
        return "операция Windows с файлом вернула отказ в доступе";
    if (detail == "Windows kernel registry operation returned a security denial")
        return "операция Windows с реестром вернула отказ в доступе";
    const std::string prefix = "Windows reported a failed access check";
    if (detail.rfind(prefix, 0) == 0) {
        auto suffix = detail.substr(prefix.size());
        auto object = suffix.find("; object type: ");
        if (object != std::string::npos)
            suffix.replace(object, 15, "; тип объекта: ");
        auto mode = suffix.find("; mode: ");
        if (mode != std::string::npos)
            suffix.replace(mode, 8, "; режим: ");
        return "Windows сообщил об отказе при проверке доступа" + detail::security_text(suffix);
    }
    return detail::security_text(detail);
}
std::string security_source(const std::string &source) {
    if (source == "job_object")
        return "Job Object";
    if (source == "process_exit")
        return "код выхода";
    if (source == "etw_security_mitigations")
        return "ETW: митигации";
    if (source == "etw_kernel_general")
        return "ETW: доступ к объектам";
    if (source == "etw_kernel_file")
        return "ETW: файлы";
    if (source == "etw_kernel_registry")
        return "ETW: реестр";
    if (source == "runner")
        return "контроллер";
    return detail::security_text(source);
}
std::uint64_t security_count(const RunResult &result) {
    std::uint64_t count = 0;
    for (const auto &event : result.security_events) {
        if (event.count > std::numeric_limits<std::uint64_t>::max() - count)
            return std::numeric_limits<std::uint64_t>::max();
        count += event.count;
    }
    return count;
}
} // namespace

std::string security_summary(const RunResult &result) {
    auto count = security_count(result);
    if (!count && !result.security_events_dropped)
        return "—";
    auto text = std::to_string(count);
    if (result.security_events_dropped)
        text += "+" + std::to_string(result.security_events_dropped);
    return text;
}

std::string security_text(const RunResult &result) {
    std::string text;
    for (const auto &event : result.security_events) {
        if (!text.empty())
            text += "\n";
        text += "• " + security_type(event.type) + " — " + security_outcome(event.outcome);
        if (!event.action.empty())
            text += "; " + security_action(event.action);
        if (!event.source.empty())
            text += "; " + security_source(event.source);
        if (event.pid)
            text += "; PID " + std::to_string(event.pid);
        if (event.target_pid)
            text += "; целевой PID " + std::to_string(event.target_pid);
        if (event.code) {
            text += "; код " + std::to_string(event.code);
            if (!event.code_kind.empty())
                text += " (" + detail::security_text(event.code_kind) + ")";
        }
        if (event.access_mask) {
            std::ostringstream mask;
            mask << "0x" << std::hex << event.access_mask;
            text += "; маска " + mask.str();
        }
        if (!event.target.empty())
            text += "; объект: " + detail::security_text(event.target);
        if (event.count > 1)
            text += "; ×" + std::to_string(event.count);
        if (!event.detail.empty())
            text += "; " + security_detail(event.detail);
    }
    if (result.security_events_dropped) {
        if (!text.empty())
            text += "\n";
        text += "• Не сохранено наблюдений: " + std::to_string(result.security_events_dropped);
    }
    if (text.empty())
        return "Наблюдаемых попыток не зафиксировано.";
    return text;
}

std::string metrics_text(const RunResult &result) {
    return "Время: " + format_duration(result.metrics.wall_ms) + "   CPU: " + format_duration(result.metrics.user_ms) +
           " user / " + format_duration(result.metrics.kernel_ms) + " kernel\nПамять: процесс " +
           format_bytes(result.metrics.peak_process_bytes) + "   Job " + format_bytes(result.metrics.peak_job_bytes) +
           "   процессов: " + std::to_string(result.metrics.processes);
}

std::string result_summary(const RunResult &result) {
    auto text = reason_label(result.reason) + " • код " + std::to_string(result.exit_code) + " • " +
                format_duration(result.metrics.wall_ms);
    if (!result.security_events.empty() || result.security_events_dropped)
        text += " • попыток: " + security_summary(result);
    return text;
}

std::string history_label(const RunResult &result) {
    auto text = result.profile + " • " + reason_label(result.reason) + " • " +
                (result.run_id.size() >= 8 ? result.run_id.substr(0, 8) : result.run_id);
    if (!result.security_events.empty() || result.security_events_dropped)
        text += " • попыток: " + security_summary(result);
    return text;
}

} // namespace sandbox::gui
