# SandboxRunner — песочница для запуска консольных приложений на C++/Win32

Реализация курсового проекта по [`sandbox-plan.md`](sandbox-plan.md). Целевая платформа — **Windows 10 1809+ / 11 / Server 2019+, x64**. В репозитории есть Windows-служба `SandboxService.exe`, CLI `sandboxctl.exe`, нативный графический контроллер `sandboxgui.exe`, разделяемая библиотека `sandbox.dll` с `ISandboxRunner`, профили `strict`, `jit-friendly`, `debug`, протокол named pipe и тесты. Linux-сборка предназначена только для разработки: она запускает обычные процессы и **не обеспечивает изоляцию**.

> Не запускайте недоверенный код на рабочей машине. Для Windows-тестов используйте одноразовую VM со снапшотом. Сеть payload не изолирована автоматически; для сетевого запрета используйте внешний firewall/VM. Это не защита от kernel/driver exploits, GUI/Win32k и целевого APT.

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

`ctest` на Linux запускает unit-тесты, тесты модели GUI и интеграционные тесты. В Windows matrix jobs CTest пропускает интеграционный тест без `SANDBOX_INTEGRATION=1`; отдельный Windows/Visual Studio job запускает службу и базовый smoke с интеграционными payload в одноразовой hosted VM. Для локальной полной проверки также нужна VM с установленной службой.

## Установка Windows-службы

Откройте **PowerShell от администратора**. Сначала создайте учётную запись/каталоги и зарегистрируйте службу:

```powershell
.\build\Release\SandboxService.exe --setup
.\build\Release\SandboxService.exe --install
.\build\Release\SandboxService.exe --start
.\build\Release\sandboxctl.exe ping
```

`--setup` создаёт локальную учётную запись `sbx_user`, группу `SandboxRunnerClients`, каталог `C:\ProgramData\Sandbox`, защищённый DPAPI-секрет и права batch-logon. Пароль генерируется случайно, не выводится и не хранится в репозитории. Учётной записи запрещены интерактивный, RDP и сетевой вход; запуск использует `LOGON32_LOGON_BATCH`, поскольку интерактивный вход запрещён. Настройка идемпотентна; существующая учётка без секрета не сбрасывается автоматически.

Обычный пользователь может работать с CLI без админ-прав, если администратор добавил его в локальную группу:

```powershell
net localgroup SandboxRunnerClients DOMAIN\user /add
```

Без членства в группе доступ к named pipe имеют только `SYSTEM` и администраторы. Это уточнение к плану: он требует и DACL «только админ/служба», и клиент без админ-прав; отдельная группа решает противоречие без открытия pipe всем пользователям.

## Графический интерфейс

После установки службы запустите `build\Release\sandboxgui.exe` (или `build\sandboxgui.exe` для Ninja). GUI подключается к той же службе, что и CLI, и предоставляет выбор EXE/профиля, лимиты, stdin, запуск/отмену, stdout/stderr, метрики, историю и экспорт JSON. Он не требует администратора, если пользователь входит в `SandboxRunnerClients`.

```powershell
.\build\Release\sandboxgui.exe
```

GUI — только контроллер; payload по-прежнему должен быть консольным. Для headless-сборки используйте `-DSANDBOX_BUILD_GUI=OFF`. Подробности: [docs/gui.md](docs/gui.md), [ручной чеклист](docs/gui-checklist.md).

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

`RunResult` содержит `run_id`, `exit_code`, `termination_reason`, `stdout`/`stderr` (`bytes`, `truncated`, `ref`, `data`), `metrics`, `profile`, `warnings`, `error`. Для бинарного вывода поле `data` пустое, точные байты находятся в `data_base64`. `ref` логический (`runs/<UUID>/stdout.txt`); каталог удаляется после запуска, поэтому вывод возвращается в JSON, а не остаётся на диске.

Причины: `exit`, `timeout`, `cpu_limit`, `memory_limit`, `memory_limit_commit`, `output_limit`, `spawn_attempt`, `crash`, `internal_error`, `cancelled`. `spawn_attempt` фиксируется при уведомлении Job; если ОС отказала в создании до уведомления, helper может вернуть Win32 1816, который контроллер распознаёт. `STATUS_NO_MEMORY` / `STATUS_COMMITMENT_LIMIT` и Win32 1455 маппятся в `memory_limit_commit`.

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

- [Архитектура](docs/architecture.md)
- [Модель угроз](docs/threat-model.md)
- [Совместимость](docs/compatibility.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Графический интерфейс](docs/gui.md), [GUI-чеклист](docs/gui-checklist.md)
- [Матрица атак A1–A20](tests/attacks/expectations.json)
- [Windows smoke/VM-скрипт](scripts/windows-smoke.ps1), [Hyper-V checkpoint](scripts/hyperv-snapshot.ps1), [опциональный firewall](scripts/configure-firewall.ps1), [нагрузка/краши](scripts/windows-stability.ps1)

Пример VM-проверки (после сборки, от администратора):

```powershell
.\scripts\windows-smoke.ps1 -Setup -Attacks -ConfirmDisposableVM
```

`--setup`/`--install`/`--start` можно заменить командами `sandboxctl setup|install|start`. Для удаления службы: `SandboxService.exe --stop`, затем `SandboxService.exe --uninstall`. Учётка и DPAPI-секрет не удаляются автоматически; удаляйте их вручную только если уверены, что они принадлежат этой установке.

Известные ограничения: сеть не блокируется автоматически; `HKCU`/профиль пользователя не выгружаются/не очищаются отдельно после каждого запуска (переменные профиля направлены в защищённый каталог); A9 требует отдельного подписанного host; Windows VM-приёмка, 500 запусков, 200 аварий, RSS/handles и совместимость рантаймов не проверены в Linux-среде разработки. Linux backend не является песочницей.
