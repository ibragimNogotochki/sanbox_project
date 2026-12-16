# SandboxRunner — песочница для запуска консольных приложений на C++/Win32

Реализация курсового проекта; [`sandbox-plan.md`](sandbox-plan.md) — исходный план с пометками о фактической реализации. Целевая платформа — **Windows 10 1809+ / 11 / Server 2019+, x64**. В репозитории есть Windows-служба `SandboxService.exe`, CLI `sandboxctl.exe`, нативный графический контроллер `sandboxgui.exe`, разделяемая библиотека `sandbox.dll` с `ISandboxRunner`, профили `strict`, `jit-friendly`, `debug`, протокол named pipe и тесты. Linux-сборка предназначена только для разработки: она запускает обычные процессы и **не обеспечивает изоляцию**.

> Не запускайте недоверенный код на рабочей машине. Для Windows-тестов используйте одноразовую VM со снапшотом. На Windows каждый запуск получает отдельный AppContainer и динамическую WFP-политику сети; внешний firewall не требуется. Это не защита от kernel/driver exploits, GUI/Win32k и целевого APT.

## Сборка

Требования: CMake 3.20+, C++17. Внешние C++-библиотеки не нужны: JSON/CRC реализованы в проекте. На Windows нужен MSVC Build Tools или clang-cl и Windows SDK. Для Visual Studio 2026 (MSBuild 18) нужен **CMake 4.2+**: генератор `Visual Studio 18 2026` появился в этой версии.

### Windows / терминал Visual Studio

Откройте **Developer PowerShell for VS** (или терминал Visual Studio с PowerShell) и перейдите в корень репозитория — там должен находиться `CMakeLists.txt`. Выполняйте команды **по одной строке, нажимая Enter после каждой**. Не добавляйте `--output-on-failure` к `cmake --build`: этот параметр относится только к `ctest`.

1. Проверка каталога и версии CMake:

   ```powershell
   Test-Path .\CMakeLists.txt
   cmake --version
   ```

2. Конфигурация (CMake автоматически выберет установленный генератор Visual Studio):

   ```powershell
   cmake -S . -B build -A x64
   ```

   Если нужна конкретная версия Visual Studio, вместо команды выше используйте одну из следующих:

   ```powershell
   cmake -S . -B build -G "Visual Studio 17 2022" -A x64
   ```

   ```powershell
   cmake -S . -B build -G "Visual Studio 18 2026" -A x64
   ```

   Вторая команда требует CMake 4.2+. Дождитесь `Configuring done` и `Generating done`; если конфигурация завершилась ошибкой, сборку не запускайте. Если каталог `build` уже использовался с другим генератором или содержит неполную конфигурацию, используйте свежий каталог `build-vs` и подставляйте его в обе следующие команды вместо `build`.

3. Сборка:

   ```powershell
   cmake --build build --config Release
   ```

4. Тесты:

   ```powershell
   ctest --test-dir build -C Release --output-on-failure
   ```

На Windows без запущенной службы интеграционный тест пропускается, если не задан `SANDBOX_INTEGRATION=1`. Это ожидаемо; для полной проверки нужна одноразовая VM. Если появляется `ALL_BUILD.vcxproj` или ошибка `--output-on-failurecmake`, см. [Troubleshooting](docs/troubleshooting.md#сборка-windows-и-cmake).

### Linux

Только протокол/функциональные тесты, не песочница:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 4
ctest --test-dir build --output-on-failure
./build/sandboxctl --json ping
./build/sandboxctl --local --json run --profile jit-friendly -- /bin/echo 'hello sandbox'
```

`ctest` на Linux запускает unit-тесты, тесты модели GUI и интеграционные тесты. В Windows matrix jobs CTest пропускает интеграционный тест без `SANDBOX_INTEGRATION=1`; отдельный Windows/Visual Studio job запускает службу и полную автоматическую приёмку в одноразовой hosted VM. Для локальной полной проверки также нужна VM с установленной службой.

## Установка Windows-службы

Откройте **PowerShell от администратора**. Сначала создайте учётную запись/каталоги и зарегистрируйте службу:

```powershell
.\build\Release\SandboxService.exe --setup
.\build\Release\SandboxService.exe --install
.\build\Release\SandboxService.exe --start
.\build\Release\sandboxctl.exe ping
```

`--setup` создаёт локальную учётную запись `sbx_user`, клиентскую группу `SandboxRunnerClients`, отдельную группу исполнения `SandboxRunnerIdentity-<identity>` и каталог `C:\ProgramData\Sandbox`; также создаются защищённый DPAPI-секрет и права batch-logon. Пароль генерируется случайно, не выводится и не хранится в репозитории. Учётной записи запрещены интерактивный, RDP и сетевой вход; запуск использует `LOGON32_LOGON_BATCH`, поскольку интерактивный вход запрещён. Настройка идемпотентна; существующая учётка без секрета не сбрасывается автоматически. `--install` устанавливает зависимости `BFE` и `ProfSvc`; при обновлении уже работающей службы сначала выполните `--stop`, затем `--install`/`--start`.

Обычный пользователь может работать с CLI и GUI без админ-прав, если администратор добавил его в локальную группу:

```powershell
net localgroup SandboxRunnerClients DOMAIN\user /add
# Для локальной учётной записи: net localgroup SandboxRunnerClients "$env:COMPUTERNAME\user" /add
```

После изменения членства пользователь должен выйти из Windows и войти снова (перезапуск GUI недостаточен). Если группа была создана уже после старта службы, перезапустите `SandboxRunner`. Без членства в группе доступ к named pipe имеют только `SYSTEM` и администраторы. Это уточнение к плану: он требует и DACL «только админ/служба», и клиент без админ-прав; отдельная группа решает противоречие без открытия pipe всем пользователям.

## Графический интерфейс

После установки службы запустите `build\Release\sandboxgui.exe` (или `build\sandboxgui.exe` для Ninja). GUI подключается к той же службе, что и CLI, и предоставляет все Windows-команды: ping/profiles, запуск и отмену по UUID, inspect/history, clean по UUID и stale, а также setup/install/start/stop/uninstall/console через UAC. Доступны выбор named pipe и проверка конфигурации, точные лимиты в байтах/сотых процента, явный UUID, бинарный stdin из файла, отдельные аргументы без разбора кавычек и JSON операций/истории. Обычная работа не требует администратора, если пользователь входит в `SandboxRunnerClients`.

```powershell
.\build\Release\sandboxgui.exe
```

GUI — только контроллер; payload по-прежнему должен быть консольным. `--local` доступен только CLI на Linux и не является изоляцией. Для headless-сборки используйте `-DSANDBOX_BUILD_GUI=OFF`. Подробности и таблица соответствия CLI: [docs/gui.md](docs/gui.md), [ручной чеклист](docs/gui-checklist.md).

## Запуск CLI

```powershell
# Microsoft-signed cmd.exe, встроенная команда (без дочернего процесса)
.\build\Release\sandboxctl.exe --json run --profile strict --exe cmd.exe --arg /c --arg exit --arg 42

# Собственный EXE: положите его в доверенный каталог от администратора
Copy-Item .\myapp.exe C:\ProgramData\Sandbox\payloads\myapp.exe
.\build\Release\sandboxctl.exe --json run --profile jit-friendly --exe 'C:\ProgramData\Sandbox\payloads\myapp.exe' --arg 'hello world'

# Лимиты можно только уменьшать относительно профиля
.\build\Release\sandboxctl.exe run --profile jit-friendly --timeout-ms 2000 --max-output-bytes 65536 -- 'myapp.exe --flag'

.\build\Release\sandboxctl.exe profiles
.\build\Release\sandboxctl.exe inspect
.\build\Release\sandboxctl.exe inspect <UUID>
.\build\Release\sandboxctl.exe cancel <UUID>
.\build\Release\sandboxctl.exe clean <UUID>
```

`--` принимает команду без оболочки. Если передана одна строка, она разбирается с Windows-кавычками; для путей с пробелами и неоднозначных аргументов используйте `--exe`/`--arg`. `--stdin FILE` или `--stdin -` передаёт до 1 МиБ входа. `--run-id UUID` позволяет заранее задать UUID для отмены из второго клиента. `--json` выводит `RunResult` без диагностических строк на stdout.

По умолчанию разрешены только `C:\ProgramData\Sandbox\payloads` и `C:\Windows\System32`. Клиент не может передать whitelist, токен, SID или путь рабочего каталога. Путь канонизируется через `GetFinalPathNameByHandle`; UNC/device paths, `..`, ADS и reparse points отвергаются. Пользовательские EXE копируются в одноразовый `work` вместе с соседними DLL (лимиты 128/256 МиБ); копия имеет Medium IL и доступ только на чтение/исполнение, чтобы `NoLowMandatoryLabelImages` не блокировал сам образ и payload не мог менять оригинал. Системные EXE из Windows не копируются.

## Профили

| Профиль | Динамический код / JIT | Только Microsoft-подписанные образы | Child policy | CPU | Память процесса/job | Вывод |
|---|---:|---:|---:|---:|---:|---:|
| `strict` | запрещён | да по умолчанию | да | 25% | 512 / 768 МиБ | 1 МиБ |
| `jit-friendly` | разрешён | нет | нет, но Job active limit = 1 | 25% | 512 / 768 МиБ | 1 МиБ |
| `debug` | разрешён | нет | нет, но Job active limit = 1 | 100% | 1 / 1.5 ГиБ | 4 МиБ |

Во всех профилях включены DEP, ASLR, CFG, strict handle checks, extension-point disable, запрет удалённых/Low-label образов, Job Object с `KILL_ON_JOB_CLOSE`, активный лимит 1, commit-лимиты, CPU/wall watchdog и Low IL. `strict` может отклонить **сам пользовательский unsigned EXE**, а не только DLL: для собственных приложений используйте `jit-friendly`. Для лабораторного теста A8 администратор может явно установить `microsoft_only=false` в `strict`; динамический код и child policy останутся запрещены.

## Результат и коды

`RunResult` содержит `run_id`, `exit_code`, `termination_reason`, `stdout`/`stderr` (`bytes`, `truncated`, `ref`, `data`), `metrics`, `profile`, `warnings`, `error`, `security_events` и `security_events_dropped`. Для бинарного вывода поле `data` пустое, точные байты находятся в `data_base64`. `ref` логический (`runs/<UUID>/stdout.txt`); каталог удаляется после запуска, поэтому вывод возвращается в JSON, а не остаётся на диске.

Причины: `exit`, `timeout`, `cpu_limit`, `memory_limit`, `memory_limit_commit`, `output_limit`, `spawn_attempt`, `crash`, `internal_error`, `cancelled`. `spawn_attempt` фиксируется при уведомлении Job; если ОС отказала в создании до уведомления, helper может вернуть Win32 1816, который контроллер распознаёт. `STATUS_NO_MEMORY` / `STATUS_COMMITMENT_LIMIT` и Win32 1455 маппятся в `memory_limit_commit`.

### Попытки запрещённых действий

В Windows служба записывает наблюдаемые попытки в `security_events`, в `C:\ProgramData\Sandbox\sandbox.log` (`SECURITY run=<UUID> ...`) и в Windows Event Log `Application/SandboxRunner`. CLI в текстовом режиме выводит строки `security:` в stderr; `--json` возвращает тот же массив на stdout без диагностических строк. GUI показывает отдельную панель «Попытки запрещённых действий» и число попыток в истории/результате. История и `inspect` сохраняют события, даже когда данные stdout/stderr в кратком списке очищены. CLI `--json inspect` без UUID возвращает массив с пустым `data`; с UUID — один объект полного сохранённого результата.

Каждое событие содержит `type` (`spawn_attempt`, `dynamic_code`, `image_load`, `win32k`, `access_denied`), `action`, `outcome` (`blocked`, `observed`, `reported`), `source`, Unix-время `timestamp_ms`, `pid`, `target_pid`, `code`/`code_kind`, `access_mask`, `target`, `detail`, `count`. Одинаковые наблюдения объединяются, сохраняются первые 64 различных событий; `security_events_dropped` показывает число не сохранённых наблюдений, включая повторения событий, которые не вошли в первые 64. Пустой массив означает «не зафиксировано», не «попыток не было».

- `job_object`: дополнительный процесс в Job или превышение активного лимита 1; исходный payload не считается попыткой. Это сохраняет прежнее завершение `spawn_attempt`.
- `process_exit`: код 1816 (`ERROR_NOT_ENOUGH_QUOTA`) остаётся совместимым эвристическим признаком; событие помечается `reported`, а не `blocked`, потому что payload мог просто вернуть этот код. Обычный код 5/произвольный stdout/stderr не интерпретируется как нарушение.
- `etw_security_mitigations`: когда Windows разрешает ETW, служба получает события митигаций (дочерние процессы в strict, динамический код, Low/remote/подписанные образы, Win32k). События не меняют прежние причины/коды завершения; например, отказ, который payload перехватил и вернул 0, остаётся `exit=0`, но попытка видна.
- `etw_kernel_general`: если Windows разрешает этот провайдер в именованной ETW-сессии, фиксируются неуспешные проверки доступа к объектам с PID payload. Это не доказательство злонамеренности: обычные проверки рантайма тоже могут получать отказ. Не все API/отказы доступны через ETW; например, общий провайдер не гарантирует события для всех файлов/реестра/handles.
- `etw_kernel_file` / `etw_kernel_registry`: если соответствующие провайдеры доступны, фиксируются явные NTSTATUS-отказы для открытия файлов и отдельных операций с реестром (открытие/создание/удаление/запрос ключей и значений, операции безопасности). Для файлов нужны события начала и завершения операции; ранние отказы до I/O могут не появиться. Эти источники независимы; недоступность показывается в предупреждениях, глобальная политика аудита и SACL не меняются. Linux development backend не является песочницей и не фиксирует такие события.

CLI возвращает код payload при обычном завершении (например, `42`). Служебные коды: `2` — ошибка CLI/протокола/доступа к службе, `124` timeout, `125` internal/launch error, `126` output, `127` memory, `128` CPU, `129` spawn, `130` crash, `131` cancel. Для однозначного разбора используйте `--json`.

## Встраивание в C++

```cpp
#include <sandbox/sandbox.hpp>

int main() {
    auto runner = sandbox::create_pipe_runner(); // Windows: служба; Linux: API вернёт ошибку
    sandbox::RunRequest request;
    request.command = "cmd.exe";
    request.arguments = {"/c", "exit", "42"};
    request.profile = "strict";
    auto result = runner->run(request);
    return result.reason == sandbox::Reason::Exit ? static_cast<int>(result.exit_code) : 1;
}
```

CMake: `find_package(SandboxRunner CONFIG REQUIRED)` и `target_link_libraries(app PRIVATE Sandbox::sandbox)`. Компилируйте клиент с тем же C++ runtime/toolchain, что и DLL (ABI `std::string`/`std::vector`). Для Linux разработки используйте `create_runner()` и учитывайте явное предупреждение об отсутствии изоляции.

## Документация и тесты

- [Подробное руководство по использованию](USAGE.md)
- [Подробное объяснение того, как работает программа](HOW_IT_WORKS.md)
- [Архитектура](docs/architecture.md)
- [Модель угроз](docs/threat-model.md)
- [Совместимость](docs/compatibility.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Графический интерфейс](docs/gui.md), [GUI-чеклист](docs/gui-checklist.md)
- [Пояснительная записка (DOCX)](docs/poyasnitelnaya-zapiska.docx)
- [Матрица атак A1–A20](tests/attacks/expectations.json)
- [Отдельные атакующие программы и запуск в VM](docs/threat-model.md#attack-demos)
- [Windows-приёмка: состояние, сеть, 500 запусков и 200 аварий](docs/windows-acceptance.md), [единый скрипт](scripts/windows-acceptance.ps1), [Hyper-V checkpoint](scripts/hyperv-snapshot.ps1), [нагрузка/краши](scripts/windows-stability.ps1)

Пример VM-проверки (после сборки, от администратора):

```powershell
.\scripts\windows-acceptance.ps1 -BuildDir .\build -Setup -ConfirmDisposableVM
```

Отдельные атакующие EXE (файлы, реестр, процессы, привилегии, вывод, CPU, динамический код, AppContainer-состояние, loopback/WFP и события безопасности) можно запустить из VM:

```powershell
.\scripts\run-attack-demos.ps1 -BuildDir .\build -ConfirmDisposableVM
# Только новые демонстрации; state требует администратора для наблюдения с хоста
.\scripts\run-attack-demos.ps1 -BuildDir .\build -Cases state,network,events -ConfirmDisposableVM
```

По умолчанию runner выполняет 11 сценариев; `dynamic` — отдельный лабораторный режим. `state` сравнивает разные UUID/SID и одновременно пытается прочитать маркеры другого AppContainer; `network` независимо проверяет host-side IPv4/IPv6 TCP/UDP loopback и bind/listen; `events` проверяет `security_events` и `inspect` (ETW — best-effort). Подробности: [модель угроз](docs/threat-model.md#attack-demos).

`--setup`/`--install`/`--start` можно заменить командами `sandboxctl setup|install|start`. Для удаления службы: `SandboxService.exe --stop`, затем `SandboxService.exe --uninstall`. Учётка и DPAPI-секрет не удаляются автоматически; удаляйте их вручную только если уверены, что они принадлежат этой установке.

**Проверено:** [GitHub Actions, прогон 49804137150](https://github.com/ibragimNogotochki/sanbox_project/actions/runs/49804137150) для коммита `0d28941`: Linux, MSVC, clang-cl и `windows-vs` завершились успешно. В hosted Windows Server 2022 VM прошли smoke (включая стандартного пользователя), изоляция состояния/сети, доступные A1–A20, три новых standalone EXE и стабильность: 500 запусков и 200 аварий службы; рост RSS/handles не превышает 5%. A8/A9 условны и в этом прогоне пропущены; Windows 10/11, другие Server-версии, Node 20/Python 3.12/.NET 8 и ручная визуальная проверка GUI не подтверждены этим прогоном. Подробности: [Windows-приёмка](docs/windows-acceptance.md#verification). Linux backend не является песочницей.
