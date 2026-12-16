# SandboxRunner — руководство по использованию

SandboxRunner запускает **консольные Windows-приложения** через службу и ограничивает их ресурсы и права. Управлять службой можно из графического клиента `sandboxgui.exe`, командной строки `sandboxctl.exe` или собственного C++-клиента. Этот документ описывает установку, повседневную работу, настройки и диагностику. Устройство программы и границы безопасности описаны в [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

> **Безопасность:** не запускайте недоверенный код на рабочей машине. Для экспериментов используйте одноразовую Windows VM со снапшотом. Сеть payload блокируется автоматически WFP; GUI здесь — контроллер, а не поддержка графических payload. Linux-сборка не является песочницей.

## Содержание

- [1. Что входит в проект](#overview)
- [2. Требования](#requirements)
- [3. Сборка](#build)
- [4. Установка и права доступа](#install)
- [5. Работа в GUI](#gui)
- [6. Работа в CLI](#cli)
- [7. Профили и лимиты](#profiles)
- [8. Где размещать программы и зависимости](#payloads)
- [9. Результаты, история и события безопасности](#results)
- [10. Конфигурация](#configuration)
- [11. Типичные проблемы](#troubleshooting)
- [12. Тесты и безопасные эксперименты](#testing)
- [13. C++ API и Linux](#api-linux)

<a id="overview" name="overview"></a>
## 1. Что входит в проект

| Компонент | Назначение |
|---|---|
| `SandboxService.exe` | Windows-служба `SandboxRunner`. Запускает payload, применяет политику, ведёт историю и журнал. |
| `sandboxgui.exe` | Нативный Windows GUI. Подключается к службе; не запускает payload напрямую. |
| `sandboxctl.exe` | CLI для запуска, проверки службы, истории, отмены и очистки. |
| `sandbox.dll` | Общая библиотека: публичный `ISandboxRunner`, модель запроса/результата, протокол и реализация контроллера. Должна находиться рядом с клиентами и службой. |
| `profiles.json` | Три встроенных профиля запуска. `--setup` копирует файл в каталог службы, если его там ещё нет. |
| `config.example.json` | Пример серверной конфигурации; сам по себе не применяется. |
| `sandbox_payload.exe` | Тестовый payload, собираемый при включённых тестах; не требуется для обычной работы. |

**Payload** — программа, которую вы хотите изучить. **Клиент** — GUI/CLI, который отправляет запрос. **Служба** — доверенный компонент, который решает, что разрешено запускать, и создаёт процесс в ограниченном окружении.

<a id="requirements" name="requirements"></a>
## 2. Требования

- Windows 10 1809+ / Windows 11 / Windows Server 2019+, x64. Windows x86/ARM64 payload не поддерживаются.
- Для сборки: CMake 3.20+, компилятор C++17, Windows SDK; рекомендуется Visual Studio Build Tools с компонентом **Desktop development with C++**. Поддерживаются MSVC и `clang-cl`.
- Для генератора Visual Studio 2026 / MSBuild 18 нужен CMake 4.2+; для VS 2022 можно явно выбрать `Visual Studio 17 2022`.
- Для `--setup`, регистрации, запуска и остановки службы нужны права администратора. Для обычной работы GUI/CLI администраторские права не нужны, если пользователь входит в локальную группу `SandboxRunnerClients`.
- Внешние C++-библиотеки не требуются. Если вы переносите собранные файлы, сохраняйте `sandbox.dll` рядом с `sandboxgui.exe`, `sandboxctl.exe` и `SandboxService.exe`.

<a id="build" name="build"></a>
## 3. Сборка

Откройте **Developer PowerShell for VS** в корне репозитория. Команды ниже выполняйте по одной строке; `--output-on-failure` принадлежит `ctest`, а не `cmake --build`.

```powershell
Test-Path .\CMakeLists.txt
cmake --version
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Если нужно явно выбрать генератор:

```powershell
cmake -S . -B build-vs -G "Visual Studio 17 2022" -A x64
cmake --build build-vs --config Release
ctest --test-dir build-vs -C Release --output-on-failure
```

Для Visual Studio 2026 используйте `-G "Visual Studio 18 2026"` и CMake 4.2+. Если каталог сборки уже использовался с другим генератором, выберите новый каталог, например `build-vs`.

Для Ninja/MSVC или `clang-cl`:

```powershell
cmake -S . -B build-ninja -G Ninja -DCMAKE_CXX_COMPILER=cl -DCMAKE_BUILD_TYPE=Release
cmake --build build-ninja
```

Для `clang-cl` замените `cl` на `clang-cl`. Для сборки без GUI добавьте `-DSANDBOX_BUILD_GUI=OFF` при конфигурации. В Visual Studio/многоконфигурационной сборке файлы находятся в `build\Release`; в Ninja — непосредственно в `build-ninja`. В примерах ниже используется `build\Release`.

<a id="install" name="install"></a>
## 4. Установка и права доступа

### 4.1. Первичная установка

В PowerShell **от администратора**:

```powershell
.\build\Release\SandboxService.exe --setup
.\build\Release\SandboxService.exe --install
.\build\Release\SandboxService.exe --start
.\build\Release\sandboxctl.exe ping
```

Ожидаемый ответ `ping`: `pong`. Если служба ещё инициализируется, повторите команду через несколько секунд. Проверить регистрацию можно так:

```powershell
Get-Service SandboxRunner
sc.exe qc SandboxRunner
```

`--setup` создаёт или проверяет локальную учётную запись `sbx_user`, клиентскую группу `SandboxRunnerClients`, отдельную группу исполнения `SandboxRunnerIdentity-<identity>` (только sandbox-учётка), каталоги в `C:\ProgramData\Sandbox`, секрет для учётной записи и права batch-logon. Пароль генерируется случайно, не выводится и не хранится в репозитории. Настройка идемпотентна; если учётная запись уже существует, а её секрет отсутствует, программа откажется сбрасывать существующую учётную запись автоматически.

`--install` регистрирует службу с ручным запуском и зависимостями `BFE`/`ProfSvc`. Если служба уже зарегистрирована, повторный `--install` обновляет путь к бинарнику и зависимости; сначала остановите работающую службу и дождитесь `Stopped`. После переноса сборки можно проверить `sc.exe qc SandboxRunner`.

При необходимости можно задать другое имя sandbox-учётки: `SandboxService.exe --setup --identity my_sbx`. Имя — 1–20 букв/цифр/`_`. Если `config.json` ещё нет и имя отличается от `sbx_user`, `--setup` создаст конфигурацию с этим именем; если файл уже существует, проверьте поле `identity` вручную. Это имя не заменяет группу клиентов `SandboxRunnerClients`.

### 4.2. Обычный пользователь

Администратор добавляет пользователя в **локальную группу**:

```powershell
# Доменная учётная запись
net localgroup SandboxRunnerClients DOMAIN\user /add

# Локальная учётная запись
net localgroup SandboxRunnerClients "$env:COMPUTERNAME\user" /add
```

После изменения членства пользователь должен **выйти из Windows и войти снова**: перезапуск GUI не обновляет группы в токене. Проверка в сеансе пользователя:

```powershell
whoami /groups | Select-String 'SandboxRunnerClients'
.\build\Release\sandboxctl.exe --json ping
```

Если группа была создана уже после старта службы, перезапустите `SandboxRunner` от администратора. Если SID группы не удалось разрешить при старте, служба пишет `SandboxRunnerClients group unavailable` и остаётся доступной только `SYSTEM` и администраторам. Не открывайте pipe всем пользователям и не добавляйте в группу недоверенных операторов: члены группы могут запускать разрешённые программы и работать с общей историей службы.

### 4.3. Остановка, обновление и удаление

```powershell
.\build\Release\SandboxService.exe --stop
.\build\Release\SandboxService.exe --start
```

Для удаления регистрации:

```powershell
.\build\Release\SandboxService.exe --stop
.\build\Release\SandboxService.exe --uninstall
```

`--uninstall` не удаляет автоматически учётную запись, DPAPI-секрет, конфигурацию и данные. Удаляйте их вручную только если уверены, что они принадлежат этой установке. Для диагностики доступен `SandboxService.exe --console`; он не заменяет SCM-службу и требует соответствующих прав. Команды `setup`, `install`, `start`, `stop`, `uninstall` также доступны через `sandboxctl` без ведущих `--`.

<a id="gui" name="gui"></a>
## 5. Работа в GUI

Запустите из обычного сеанса пользователя, которому разрешён доступ:

```powershell
.\build\Release\sandboxgui.exe
```

При открытии GUI проверяет `ping`, список профилей и историю. Статус **«Служба: онлайн»** означает, что эти запросы доступны; он не подтверждает, что выбранный EXE существует, входит в whitelist или совместим с профилем. Кнопка **«Проверить службу»** повторяет проверку. Поле **«Канал»** соответствует `--pipe`: пусто или `SandboxRunner` означает `\\.\pipe\SandboxRunner`; можно указать полный адрес. Встроенная служба не переименовывается. **«Профили»** показывает список от службы, **«Справка»** — соответствие GUI/CLI. **«Служба…»** предоставляет setup/install/start/stop/uninstall/console с UAC; обычная работа GUI остаётся без повышения прав.

### 5.1. Поля запуска

| Поле | Что вводить |
|---|---|
| Исполняемый файл | `cmd.exe`, имя файла из разрешённых каталогов или абсолютный путь. Путь с пробелами можно вводить в кавычках. «Обзор…» выбирает файл, но не меняет whitelist службы. |
| Аргументы | Строка с Windows-кавычками, например `/c exit 42` или `/c echo "Hello from SandboxRunner"`. Режим **«По одному»** соответствует повторяемому `--arg`: каждая строка — отдельный аргумент, пробелы и кавычки сохраняются буквально. Пустое поле — ноль аргументов; один перевод строки — один пустой аргумент; для пустого последнего аргумента после непустого нужны два перевода строки. `cmd.exe` нужно указать явно, если нужны его встроенные команды. |
| Профиль | `strict`, `jit-friendly` или `debug`; по умолчанию `strict`. |
| UUID запуска | Пусто — автоматически; можно ввести UUID v4 в нижнем регистре или нажать **«Новый UUID»**. Это соответствует `--run-id`; для повторного запуска очистите поле или сгенерируйте новый UUID. |
| Таймаут / CPU-время | Миллисекунды. Пусто/`0` означает значение профиля. |
| Память процесса / Job | МиБ. Пусто/`0` означает значение профиля. Если заданы оба, память Job не может быть меньше памяти процесса. |
| CPU % | Целое число 1–100; пусто/`0` означает значение профиля. |
| Вывод | КиБ; общий лимит stdout и stderr. Пусто/`0` означает значение профиля. |
| Точные… | CPU в сотых процента, память процесса/Job и вывод в байтах. Пустое точное поле использует обычное поле; `0` явно выбирает профиль. Точные значения имеют приоритет. |
| stdin | Текст до 1 МиБ или **«Файл…»** для бинарного файла того же размера. Файл имеет приоритет; **×** очищает путь. |

Лимиты клиента могут только уменьшать значения профиля, не повышать их. Максимум аргументов — 128; аргумент — до 8192 байт, общая командная строка ограничена 32767 байтами на уровне запроса. Неверная форма показывается в диалоге до отправки запроса. Для пустого аргумента в обычном режиме используйте `""`; в режиме «По одному» пустая строка между разделителями также передаётся как пустой аргумент. Для буквального переноса строки внутри аргумента используйте обычный режим с кавычками.

### 5.2. Первый запуск

1. Оставьте `cmd.exe`, профиль `strict` и стандартные аргументы `/c echo "Hello from SandboxRunner"`.
2. Нажмите **«Запустить»**. В stdout должен появиться текст, содержащий `Hello from SandboxRunner`; причина — «Завершено», код `0`.
3. Для проверки кода завершения замените аргументы на `/c exit 42`. Ожидаются причина «Завершено» и код `42` — это нормальный код payload, а не ошибка службы.
4. Для собственного unsigned EXE поместите файл в `C:\ProgramData\Sandbox\payloads` от администратора и выберите `jit-friendly`.

### 5.3. Результат, история и экспорт

- **stdout / stderr** — отдельные панели. GUI показывает первые 256 КиБ каждого потока; полный захваченный вывод доступен в JSON в пределах лимита профиля. Непечатаемые байты экранируются как `\xNN`.
- **Метрики** — время, CPU user/kernel, пиковая память процесса и Job, число процессов.
- **Попытки запрещённых действий** — наблюдения безопасности; пустая панель означает «не зафиксировано», а не доказательство отсутствия попыток.
- **Предупреждения / ошибки** — причины отказа, предупреждения политики/ETW и текст ошибки. Если служба онлайн, но запуск не удался, сначала смотрите сюда.
- **Копировать JSON** и **Экспорт JSON…** сохраняют полный текущий `RunResult`, включая бинарный вывод в base64 и события безопасности. Экспорт выполняется от имени пользователя GUI; выбирайте каталог, в который у вас есть право записи.
- **JSON операции** и **Экспорт операции…** копируют/сохраняют последний ответ или ошибку: ping, profiles, history, cancel/clean, run/inspect или локальный статус service. **JSON истории** сразу копирует краткий список. Фоновое обновление после run/clean/service не перезаписывает последний явный ответ.
- **Обновить** перезагружает историю. **Открыть результат** или двойной клик по записи получает полный результат по UUID. Поле **UUID** в истории имеет приоритет над выбранной строкой; очистите его, чтобы использовать строку. **Отменить UUID** работает и для запуска из другого клиента; **Удалить запись** удаляет выбранный/введённый UUID и артефакты после подтверждения; **Очистить stale** удаляет только устаревшие каталоги. **Очистить вывод** очищает только панели, не историю службы.
- Вывод не стримится в реальном времени: GUI показывает результат после завершения запроса. Закрытие окна во время запуска не отменяет payload автоматически; сначала нажмите **«Отменить»**, если нужно остановить процесс. Подробная таблица соответствия CLI и GUI: [docs/gui.md](docs/gui.md).

<a id="cli" name="cli"></a>
## 6. Работа в CLI

Общий синтаксис:

```text
sandboxctl [--json] [--local] [--config FILE] [--pipe NAME] COMMAND [options]
```

Глобальные опции ставьте **до команды**. На Windows клиент по умолчанию обращается к службе. `--local` доступен только на Linux; `--pipe NAME` выбирает полный адрес для клиента (например, `\\.\pipe\SandboxRunner`), но не переименовывает канал встроенной службы: она использует `\\.\pipe\SandboxRunner`.

| Команда | Назначение |
|---|---|
| `ping` | Проверка ответа службы. |
| `profiles` | Список имён профилей. |
| `run` | Запуск EXE; возвращает `RunResult`. |
| `cancel UUID` | Запрос отмены активного или ожидающего запуска. |
| `inspect [UUID]` | Без UUID — краткая история; с UUID — полный сохранённый результат. |
| `clean [UUID]` | С UUID — удалить запись и её артефакты; без UUID — удалить только устаревшие каталоги, не активные запуски. |
| `setup`, `install`, `start`, `stop`, `uninstall` | Операции службы; нужны права администратора. |
| `--help` или `help` | Справка. |

### 6.1. Запуск и аргументы

Рекомендуемый способ — явные `--exe` и повторяющиеся `--arg`:

```powershell
$cli = '.\build\Release\sandboxctl.exe'
& $cli --json ping
& $cli --json profiles
& $cli --json run --profile strict --exe cmd.exe --arg /c --arg exit --arg 42
$LASTEXITCODE  # 42 — ожидаемый код payload
```

Для собственного EXE:

```powershell
# Выполняется от администратора, если каталог ещё не содержит файл
Copy-Item .\myapp.exe 'C:\ProgramData\Sandbox\payloads\myapp.exe'

# Выполняется от пользователя из SandboxRunnerClients
& $cli --json run --profile jit-friendly --exe 'C:\ProgramData\Sandbox\payloads\myapp.exe' --arg 'hello world'
```

Альтернатива — `--` и команда без оболочки:

```powershell
& $cli run --profile jit-friendly -- 'myapp.exe --flag'
```

Не смешивайте `--exe`/`--arg` с `--`. Для путей с пробелами и неоднозначных аргументов используйте явный вариант. CLI не запускает `cmd /c` сам; если нужен shell, укажите `cmd.exe` как payload.

### 6.2. Лимиты и stdin

```powershell
& $cli --json run --profile jit-friendly --timeout-ms 2000 --cpu-ms 1500 --cpu-rate 1000 --memory-bytes 268435456 --job-memory-bytes 536870912 --max-output-bytes 65536 --exe 'C:\ProgramData\Sandbox\payloads\myapp.exe'
```

`--cpu-rate` задаётся в сотых процента: `1000` = 10%, `2500` = 25%, `10000` = 100%. Память и вывод в CLI задаются в **байтах**; в GUI обычные поля используют МиБ/КиБ, а **«Точные…»** принимает те же байты и сотые процента, что и CLI.

```powershell
# Бинарный или текстовый файл до 1 МиБ
& $cli --json run --profile jit-friendly --stdin .\input.bin --exe 'C:\ProgramData\Sandbox\payloads\myapp.exe'

# stdin из текущего процесса PowerShell
'hello' | & $cli --json run --profile jit-friendly --stdin - --exe 'C:\ProgramData\Sandbox\payloads\myapp.exe'
```

### 6.3. UUID, отмена и история

```powershell
$id = [guid]::NewGuid().ToString()
# Терминал 1: долгий запуск
& $cli --json run --profile jit-friendly --run-id $id --exe 'C:\ProgramData\Sandbox\payloads\myapp.exe'

# Терминал 2: отмена того же UUID
& $cli --json cancel $id
& $cli --json inspect $id
& $cli --json inspect
& $cli --json clean $id
```

UUID должен быть валидным UUID v4 в нижнем регистре. Если ID не задан, служба назначает его сама. `cancel` возвращает `false`/код `1`, если запуск уже завершён или ID не найден; `clean` с ID не удаляет активный запуск. `clean` без ID удаляет stale UUID-каталоги и AppContainer-маркеры, не очищает историю в памяти.

### 6.4. Сохранение JSON

```powershell
$PSNativeCommandUseErrorActionPreference = $false
& $cli --json run --profile strict --exe cmd.exe --arg /c --arg exit --arg 42 | Set-Content -Encoding utf8 .\result.json
$code = $LASTEXITCODE
$result = Get-Content .\result.json -Raw | ConvertFrom-Json
$result.termination_reason
$result.exit_code
```

В PowerShell 7 настройка `PSNativeCommandUseErrorActionPreference` полезна для ожидаемых ненулевых кодов payload, например `42`. В JSON-режиме CLI выводит только JSON на stdout; диагностика ошибок CLI/протокола также возвращается в JSON, а код процесса — `2`. В текстовом режиме stdout/stderr payload выводятся отдельно, а диагностические строки `security:`, `warning:` и `error:` — в stderr.

<a id="profiles" name="profiles"></a>
## 7. Профили и лимиты

| Профиль | Динамический код / JIT | Microsoft-only | Дополнительная child policy | CPU | Таймаут / CPU-время | Память процесса / Job | Общий вывод |
|---|---|---|---|---:|---:|---:|---:|
| `strict` | запрещён | да по умолчанию | да | 25% | 30 с / 30 с | 512 / 768 МиБ | 1 МиБ |
| `jit-friendly` | разрешён | нет | нет, но Job ограничивает активные процессы одним | 25% | 30 с / 30 с | 512 / 768 МиБ | 1 МиБ |
| `debug` | разрешён | нет | нет, но Job ограничивает активные процессы одним | 100% | 60 с / 60 с | 1 / 1.5 ГиБ | 4 МиБ |

Во всех профилях применяются Low IL, Job Object, `KILL_ON_JOB_CLOSE`, активный лимит 1, commit-лимиты памяти, watchdog, DEP/ASLR/CFG и дополнительные митигации. `strict` может отклонить **сам пользовательский unsigned EXE** ещё до входа в `main`; для собственных бинарников обычно нужен `jit-friendly`. `debug` повышает лимиты, но не отключает изоляцию и не предназначен для недоверенного кода без VM.

Клиент может только уменьшать лимиты относительно профиля. Нулевое значение в API означает «использовать профиль»; пустое поле или `0` в GUI имеет тот же смысл. Максимальные допустимые значения запроса: таймаут/CPU-время 300000 мс, память процесса/Job 4 ГиБ, CPU 100%, вывод 4 МиБ. Минимум для явно заданной памяти процесса — 1 МиБ, память Job не может быть меньше памяти процесса. Обычное поле GUI CPU использует целые проценты (1–100); **«Точные…»** и CLI используют шаг 0,01% (минимальное ненулевое `1`). Обычный вывод в GUI — от 1 КиБ; точное поле/CLI/API допускают 1 байт. `output_bytes` — общий лимит stdout и stderr, а не отдельный лимит на каждый поток.

<a id="payloads" name="payloads"></a>
## 8. Где размещать программы и зависимости

По умолчанию whitelist службы содержит только:

- `C:\ProgramData\Sandbox\payloads`;
- `C:\Windows\System32`.

`payloads` защищён от записи обычными пользователями. Администратор должен положить туда собственный EXE и нужные соседние DLL. Клиент не может расширить whitelist запросом; изменение конфигурации — задача администратора службы.

Правила путей:

- Допускается абсолютный путь или имя файла без каталогов. Имя ищется по разрешённым корням в порядке конфигурации; относительные пути с каталогами, например `folder\app.exe`, отвергаются.
- Допускаются только `.exe` (регистр расширения не важен).
- Отвергаются `..`, UNC/сетевые пути, device paths (`\\?\`, `\\.\`), alternate data streams (`:`), недопустимые символы и reparse points в пути.
- Служба канонизирует путь и проверяет принадлежность разрешённому корню. Диалог GUI не обходит эту проверку.

Пользовательский EXE копируется в одноразовый рабочий каталог вместе с соседними обычными `.dll` (не symlink/reparse). Лимиты: EXE до 128 МиБ; EXE и скопированные DLL суммарно до 256 МиБ. Копии получают Medium IL и доступны текущему package SID, базовой sandbox-учётке и её группе исполнения на чтение/исполнение, не на запись. На служебном корне и `runs` учётка/группа получают RX (включая перечисление), All Application Packages — только обход; чужие state-файлы изолированы package ACL. Произвольные данные, каталоги и зависимости вне соседнего каталога автоматически не копируются. Системные EXE из каталога Windows не копируются.

`cmd.exe` можно использовать в `strict` для встроенных команд, например `/c exit 42`. Команды, создающие дочерний процесс, могут быть заблокированы активным лимитом Job; это ожидаемо и не означает, что GUI требует администратора.

<a id="results" name="results"></a>
## 9. Результаты, история и события безопасности

### 9.1. Поля результата

| Поле | Значение |
|---|---|
| `run_id` | UUID запуска. |
| `profile` | Имя профиля. |
| `termination_reason` | Причина завершения; см. таблицу ниже. |
| `exit_code` | Код payload, если процесс завершился; для ранней ошибки службы может быть `0`, поэтому проверяйте и `termination_reason`. |
| `stdout`, `stderr` | `bytes`, `truncated`, `ref`, `data`; для бинарного вывода `data` пустое, точные байты — в `data_base64`. |
| `metrics` | `wall_ms`, `user_ms`, `kernel_ms`, `peak_process_bytes`, `peak_job_bytes`, `processes`. |
| `warnings`, `error` | Предупреждения и текст ошибки. |
| `security_events`, `security_events_dropped` | Наблюдаемые попытки и число наблюдений, которые не вошли в лимит хранения. |

`ref` — логическая ссылка вида `runs/<UUID>/stdout.txt`; каталог после запуска удаляется. Не рассчитывайте, что файл останется на диске: сохраняйте JSON, если нужен вывод.

| `termination_reason` | Что означает | Код CLI |
|---|---|---:|
| `exit` | Процесс завершился сам; смотрите `exit_code` | младшие 8 бит `exit_code` |
| `timeout` | Истёк wall-clock таймаут | 124 |
| `cpu_limit` | Сработал лимит CPU | 128 |
| `memory_limit` | Уведомление Job о лимите памяти | 127 |
| `memory_limit_commit` | Отказ выделения/commit памяти | 127 |
| `output_limit` | Превышен общий лимит stdout/stderr | 126 |
| `spawn_attempt` | Попытка создать дополнительный процесс или эвристика кода 1816 | 129 |
| `crash` | Аварийное завершение процесса | 130 |
| `internal_error` | Ошибка контроллера/службы/запуска или очистки | 125 |
| `cancelled` | Запуск отменён | 131 |

Ошибка CLI, протокола или подключения к службе возвращает код `2`. Например, `cmd.exe /c exit 42` возвращает `termination_reason=exit`, `exit_code=42` и код CLI `42`; это не сбой.

### 9.2. История и хранение

История общая для всех авторизованных клиентов, хранится в памяти службы и теряется при её перезапуске. По умолчанию сохраняется до 100 записей и 16 МиБ суммарных stdout/stderr в истории. Старые записи могут сохранить метрики и ссылки, но потерять данные вывода. В CLI `--json inspect` без UUID возвращает массив: `stdout.data`/`stderr.data` пустые, метаданные и события остаются; `--json inspect UUID` возвращает один объект полного сохранённого результата, если данные ещё есть. В протоколе `results` всегда массив.

### 9.3. Попытки запрещённых действий

События доступны в GUI, CLI и JSON. В Windows служба также пишет строки `SECURITY run=<UUID> ...` в `C:\ProgramData\Sandbox\sandbox.log` и в Windows Event Log `Application/SandboxRunner`. В CLI текстовом режиме события выводятся как `security:` в stderr; `--json` возвращает массив `security_events`.

Типы: `spawn_attempt`, `dynamic_code`, `image_load`, `win32k`, `access_denied`. Событие содержит `action`, `outcome` (`blocked`, `observed`, `reported`), `source`, время Unix в мс, PID/целевой PID, код и его вид, маску доступа, объект, описание и `count`. Одинаковые наблюдения объединяются; сохраняются первые 64 различных событий. `security_events_dropped` учитывает не сохранённые наблюдения, включая повторения событий, не вошедших в лимит.

**Пустой массив не означает, что попыток не было.** ETW — best-effort: не все API и отказы доступны; ранние файловые отказы могут не появиться; обычные проверки рантайма тоже могут давать `access_denied`. Код 1816 — эвристика `reported`, а не доказательство отказа ОС. Наблюдение не меняет прежнюю причину/код завершения: payload может вернуть `0`, хотя попытка была зафиксирована.

<a id="configuration" name="configuration"></a>
## 10. Конфигурация

Служба читает `C:\ProgramData\Sandbox\config.json`, если файл существует; иначе использует значения по умолчанию. Профили читаются из `C:\ProgramData\Sandbox\profiles.json`; исходный [profiles.json](profiles.json) можно использовать как образец. Изменяйте файлы от администратора и перезапускайте службу. Пример серверной конфигурации:

```json
{
  "runs_root": "C:\\ProgramData\\Sandbox\\runs",
  "allowed_roots": ["C:\\ProgramData\\Sandbox\\payloads", "C:\\Windows\\System32"],
  "identity": "sbx_user",
  "profiles_file": "C:\\ProgramData\\Sandbox\\profiles.json",
  "log_file": "C:\\ProgramData\\Sandbox\\sandbox.log",
  "require_identity": true,
  "allow_system_token": false,
  "max_parallel": 4,
  "max_history": 100
}
```

| Поле | Ограничение / смысл |
|---|---|
| `runs_root` | Каталог UUID-запусков; не должен быть доступен обычным пользователям на запись. |
| `allowed_roots` | 1–32 доверенных корней. Не добавляйте каталоги, доступные недоверенным пользователям на запись. |
| `identity` | Имя sandbox-учётной записи: 1–20 букв/цифр/`_`. По умолчанию `sbx_user`. |
| `profiles_file`, `log_file` | Пути к профилям и журналу. |
| `require_identity` | Обязательно `true` на Windows; отдельная учётная запись нужна для AppContainer-профиля и сети. |
| `allow_system_token` | Обязательно `false` на Windows; `true` отклоняется, потому что SYSTEM-fallback не обеспечивает изоляцию состояния. |
| `max_parallel` | 1–32; по умолчанию 4. |
| `max_history` | 1–1000; по умолчанию 100. |

Все три имени профилей обязательны в файле профилей. В `strict` нельзя включить `dynamic_code` или отключить `child_policy`; `microsoft_only` можно явно отключить только для лабораторного сценария, сохранив остальные ограничения. Клиентский `--config` не меняет конфигурацию уже запущенной Windows-службы. Для консольной диагностики можно явно передать файл: `SandboxService.exe --console --config C:\path\config.json`.

<a id="troubleshooting" name="troubleshooting"></a>
## 11. Типичные проблемы

| Симптом | Что проверить |
|---|---|
| GUI показывает «офлайн» | `Get-Service SandboxRunner`, `sc.exe qc SandboxRunner`, `sandboxctl --json ping`; запустите службу от администратора и нажмите «Проверить службу». |
| `5 Access is denied` при подключении | `whoami /groups`; членство в `SandboxRunnerClients`; повторный вход в Windows; если группа создана после старта службы — перезапуск. |
| GUI онлайн, но запуск не работает | Посмотрите «Предупреждения / ошибки»; сравните с `cmd.exe /c exit 42` через CLI в том же сеансе; проверьте EXE, аргументы, профиль и whitelist. |
| `executable does not exist or is outside allowed roots` | Путь не найден или вне whitelist; по умолчанию разрешены только `payloads` и `System32`. Для собственного EXE администратор должен поместить его в `payloads`. |
| `strict` отклоняет собственный EXE, код 193/5 | Используйте `jit-friendly` для unsigned бинарника. Это ожидаемое поведение Microsoft-only политики. |
| `CreateProcessAsUser`: 1314 / 5 | Служба должна работать как LocalSystem; проверьте привилегии `SeAssignPrimaryTokenPrivilege`/`SeIncreaseQuotaPrivilege` и batch-logon для sandbox-учётной записи. |
| `sandbox.dll` не найдена | Поместите DLL рядом с GUI/CLI/службой из той же сборки. |
| История пуста после перезапуска | История хранится в памяти; экспортируйте JSON заранее. Журнал на диске и Windows Event Log — отдельные источники. |
| Нет событий безопасности | Пустой массив не доказывает отсутствие попыток; проверьте `warnings` на `ETW ... unavailable`/потери событий. Linux backend не фиксирует Windows-события. |
| `MSB1009` / `ALL_BUILD.vcxproj` | Сначала успешно выполните `cmake -S ...`; используйте свежий каталог сборки при смене генератора. |

Полезные команды диагностики:

```powershell
Get-Service SandboxRunner
sc.exe qc SandboxRunner
Get-Content 'C:\ProgramData\Sandbox\sandbox.log' -Tail 50
.\build\Release\sandboxctl.exe --json run --profile strict --exe cmd.exe --arg /c --arg exit --arg 42
$LASTEXITCODE
```

При обращении за помощью сохраните полный JSON, `Run ID`, выбранный EXE/аргументы/профиль и последние строки журнала. Дополнительные случаи: [docs/troubleshooting.md](docs/troubleshooting.md).

<a id="testing" name="testing"></a>
## 12. Тесты и безопасные эксперименты

Обычные тесты Windows:

```powershell
ctest --test-dir build -C Release --output-on-failure
```

Без `SANDBOX_INTEGRATION=1` интеграционный тест Windows пропускается. Для полной проверки нужна одноразовая VM со снапшотом. Единый скрипт запускает smoke, состояние/сеть, отдельные атаки и 500 запусков/200 аварий; отчёты сохраняются в `artifacts/`:

```powershell
.\scripts\windows-acceptance.ps1 -BuildDir .\build -Setup -ConfirmDisposableVM
```

По умолчанию проверяется отдельная стандартная учётная запись: без группы доступ запрещён, после добавления — GUI и запуск `cmd.exe /c exit 42` работают. Скрипт создаёт и удаляет временную учётную запись. Для отдельного smoke можно вызвать `windows-smoke.ps1 -StrictOnly` или `-Attacks`. A8/A9 имеют отдельные требования к лабораторной конфигурации/подписанному host; см. [Windows-приёмку](docs/windows-acceptance.md) и [матрицу атак](tests/attacks/expectations.json).

Для отдельных атакующих программ (файлы, реестр, процессы, привилегии, вывод, CPU, динамический код, AppContainer-состояние, loopback/WFP и события безопасности) используйте:

```powershell
.\scripts\run-attack-demos.ps1 -BuildDir .\build -ConfirmDisposableVM
.\scripts\run-attack-demos.ps1 -BuildDir .\build -Cases state,network,events -ConfirmDisposableVM
```

Скрипт по умолчанию запускает 11 сценариев: 8 классических (7 EXE, `breakaway` использует `attack_child.exe`) и три новых. Всего собираются 11 EXE, включая условный `attack_dynamic.exe`: `dynamic` явно включается только в лабораторном `strict` с `microsoft_only=false`. `state` требует администратора для наблюдения с хоста; `network` проверяет TCP/UDP на IPv4/IPv6 loopback и bind/listen; `events` показывает Job/1816 и проверяет историю `inspect`, ETW остаётся best-effort. Подробности и отдельные команды: [docs/threat-model.md](docs/threat-model.md#attack-demos).

Опциональные скрипты:

```powershell
# Только в VM, от администратора: состояние, сеть и WFP
.\scripts\windows-isolation.ps1 -BuildDir .\build -ConfirmDisposableVM

# Нагрузочный тест и аварийная остановка службы
.\scripts\windows-stability.ps1 -BuildDir .\build -Runs 500 -Crashes 200 -CrashService -ConfirmDisposableVM

# Hyper-V checkpoint на хосте, от администратора
.\scripts\hyperv-snapshot.ps1 -VMName 'Sandbox VM'
```

Внешний firewall не нужен: служба автоматически устанавливает динамические WFP-фильтры по SID AppContainer и завершает запуск с `internal_error`, если политика не может быть установлена/проверена. Для коммита `0d28941` [прогон 49804137150](https://github.com/ibragimNogotochki/sanbox_project/actions/runs/49804137150) в Windows Server 2022 подтвердил 500 запусков и 200 аварий службы, smoke, изоляцию и standalone-сценарии. A8/A9 пропущены в стандартном прогоне; Windows 10/11, другие Server-версии, совместимость рантаймов и ручная визуальная проверка GUI остаются отдельной матрицей. Для недоверенного кода используйте одноразовую VM и снапшот.

<a id="api-linux" name="api-linux"></a>
## 13. C++ API и Linux

Минимальный клиент:

```cpp
#include <sandbox/sandbox.hpp>

int main() {
    auto runner = sandbox::create_pipe_runner();
    sandbox::RunRequest request;
    request.command = "cmd.exe";
    request.arguments = {"/c", "exit", "42"};
    request.profile = "strict";
    auto result = runner->run(request);
    return result.reason == sandbox::Reason::Exit ? static_cast<int>(result.exit_code) : 1;
}
```

Для CMake: `find_package(SandboxRunner CONFIG REQUIRED)` и `target_link_libraries(app PRIVATE Sandbox::sandbox)`. Клиент и DLL должны использовать совместимый C++ runtime/toolchain из-за ABI `std::string`/`std::vector`.

Linux предназначен только для разработки и тестов протокола/модели:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 4
ctest --test-dir build --output-on-failure
./build/sandboxctl --json ping
./build/sandboxctl --local --json run --profile jit-friendly -- /bin/echo 'hello sandbox'
```

На Linux CLI автоматически использует локальный backend, если не указан `--pipe`; `ping` возвращает `isolation=false`. Backend использует `fork/exec/poll` и `setrlimit`, но не реализует Windows Low IL, Job Object, отдельную учётную запись или ETW. Не запускайте недоверенный код в Linux-режиме.
