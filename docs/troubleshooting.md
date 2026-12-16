# Troubleshooting

## Сборка Windows и CMake

### `Unknown argument: --output-on-failurecmake` или `Unknown argument --output-on-failure`

`--output-on-failure` — параметр **CTest**, а не `cmake --build`. Сообщение `--output-on-failurecmake` означает, что конец команды `ctest` и следующее слово `cmake` попали в один аргумент. В терминале Visual Studio вводите команды по одной строке и нажимайте Enter после каждой; не вставляйте их в одну строку.

```powershell
cmake -S . -B build -A x64
```

```powershell
cmake --build build --config Release
```

```powershell
ctest --test-dir build -C Release --output-on-failure
```

`--test-dir requires an argument` означает, что после `--test-dir` не было пути. В примере выше это `build`; если используется `build-vs`, замените `build` во всех трёх командах.

### `MSB1009: файл проекта не существует. Ключ: ALL_BUILD.vcxproj`

`ALL_BUILD.vcxproj` создаётся CMake при успешной конфигурации; его не нужно добавлять в репозиторий или запускать вручную. Убедитесь, что терминал находится в корне проекта и что конфигурация завершилась успешно:

```powershell
Test-Path .\CMakeLists.txt
cmake --version
cmake -S . -B build-vs -A x64
Test-Path .\build-vs\ALL_BUILD.vcxproj
```

`Test-Path .\CMakeLists.txt` должен вернуть `True`. Если `ALL_BUILD.vcxproj` не появился, исправьте первую ошибку конфигурации; не запускайте `cmake --build` до её устранения. Если каталог `build` уже содержит кэш от другого генератора, `build-vs` позволяет начать с чистого каталога, не удаляя прежний. Затем соберите и протестируйте именно его:

```powershell
cmake --build build-vs --config Release
```

```powershell
ctest --test-dir build-vs -C Release --output-on-failure
```

MSBuild 18 обычно означает Visual Studio 2026 / Build Tools 18. Для этого генератора нужен CMake 4.2+; проверьте `cmake --help` и при необходимости укажите `-G "Visual Studio 18 2026"`. Для VS 2022 используется `-G "Visual Studio 17 2022"`. Если CMake не видит установленный Visual Studio, установите в Visual Studio Installer компонент **Desktop development with C++** и Windows SDK, затем откройте Developer PowerShell.

### `CVT1100` / `LNK1123`: дублирующийся ресурс `MANIFEST`, имя `1`, язык `0x0409`

MSVC/Visual Studio по умолчанию генерирует манифест приложения, а `sandboxgui.rc` уже встраивает `sandboxgui.manifest` с тем же ID `1`. В результате появляются два ресурса `RT_MANIFEST/1`, и `CVTRES` отклоняет дубликат; `LNK1123` — следствие этой ошибки. В CMake для `sandboxgui` отключена автоматическая генерация (`/MANIFEST:NO`), но собственный манифест остаётся в `.rc`: он задаёт Common Controls v6, DPI и запуск без повышения прав. Не отключайте `/WX` и не удаляйте `.rc` или манифест.

После обновления репозитория повторно настройте существующий каталог сборки и соберите:

```powershell
cmake -S . -B build-vs -A x64
cmake --build build-vs --config Release
ctest --test-dir build-vs -C Release --output-on-failure
```

Тест `sandbox.gui.resources` проверяет, что в `sandboxgui.exe` ровно один манифест с ID `1`, что он содержит настройки приложения, и что встроены диалоги точных лимитов и управления службой.

## GUI показывает «Служба: офлайн»

1. Запустите `SandboxService.exe --start` от администратора и нажмите «Проверить службу».
2. Обычный пользователь должен входить в `SandboxRunnerClients`; после добавления перелогиньтесь.
3. `sandboxgui.exe` и `sandbox.dll` должны находиться рядом. GUI не использует Linux/local backend.
4. Если окно запускается, но кнопка «Запустить» недоступна, проверьте статус службы; GUI не запускает payload напрямую. Если меняли поле «Канал», нажмите «Проверить службу»; встроенная служба всегда использует `\\.\pipe\SandboxRunner`.
5. Если в диалоге «Служба…» выбран некорректный JSON, GUI показывает ошибку локальной валидации; очистите поле, если нужен стандартный pipe-клиент. Файл не меняет уже запущенную службу.

## GUI показывает «онлайн», но не запускает программу

1. В том же сеансе обычного пользователя выполните:

   ```powershell
   whoami /groups | Select-String 'SandboxRunnerClients'
   .\build\Release\sandboxctl.exe --json ping
   .\build\Release\sandboxctl.exe --json run --profile strict --exe cmd.exe --arg /c --arg exit --arg 42
   ```

   Для последней команды ожидаются `"termination_reason":"exit"`, `"exit_code":42` и `$LASTEXITCODE = 42`. Если CLI работает, а GUI нет, сравните поле EXE, аргументы и профиль; пришлите текст из «Предупреждения / ошибки» и `Run ID`. Если не работает и CLI, пришлите полный JSON (особенно `error`) и, если доступны, последние строки `C:\ProgramData\Sandbox\sandbox.log`.
2. `5 Access is denied` при подключении означает, что токен клиента не имеет доступа к pipe. Проверьте членство и повторный вход в Windows; если группа была создана после старта службы, перезапустите `SandboxRunner`. В логе службы `SandboxRunnerClients group unavailable` означает, что SID группы не удалось разрешить при старте; выполните `--setup` от администратора и перезапустите службу. Не открывайте pipe всем пользователям.
3. `executable does not exist or is outside allowed roots` — ошибка whitelist, не прав GUI. По умолчанию разрешены только `C:\ProgramData\Sandbox\payloads` и `C:\Windows\System32`. Для собственного EXE администратор должен поместить его в `payloads` (каталог защищён от записи обычными пользователями); выберите `jit-friendly` для unsigned EXE. Статус «онлайн» подтверждает ping, профили и историю, но не выбранный путь или политику запуска.

## GUI: управление службой, UUID и точные лимиты

- **«Служба…»** использует соседний `SandboxService.exe` и UAC. Если команда завершилась с ненулевым кодом, повторите `SandboxService.exe --setup|--install|--start|--stop|--uninstall` в PowerShell от администратора, чтобы увидеть полный stderr. При `--setup --identity` имя должно содержать 1–20 букв/цифр/`_`; если конфигурация уже существует, проверьте поле `identity` вручную.
- **«Консоль»** запускает отдельный процесс с `--console [--config FILE]`; не запускайте его одновременно с SCM-службой. Для обычного pipe-клиента конфигурация лишь валидируется локально и не меняет уже запущенную службу.
- Для отмены/inspect/clean по UUID поле в истории имеет приоритет над выбранной строкой. UUID должен быть v4 в нижнем регистре; завершённый запуск нельзя отменить, активный нельзя удалить по UUID. **«Очистить stale»** не удаляет историю в памяти.
- В **«Точные…»** пустое поле использует обычное поле, `0` явно выбирает профиль. Если точное поле задано, оно имеет приоритет. CPU задаётся в сотых процента (`2500` = 25%), память/вывод — в байтах. При ошибке смотрите «Предупреждения / ошибки» или сохраните последний ответ через **«Экспорт операции…»**.

## `sandboxctl ping` не отвечает

1. Запустите `SandboxService.exe --start` от администратора.
2. Проверьте `Get-Service SandboxRunner` и `C:\ProgramData\Sandbox\sandbox.log`.
3. Если служба не стартует, выполните `SandboxService.exe --setup` и убедитесь, что `profiles.json` существует в `C:\ProgramData\Sandbox`.
4. Обычный пользователь должен быть в группе `SandboxRunnerClients`; после добавления перелогиньтесь, чтобы обновить токен.

## `windows-smoke.ps1`: `strict cmd.exe exit 42 failed`

Код `42` здесь ожидается: CLI возвращает код payload, а JSON должен содержать `"exit_code":42` и `"termination_reason":"exit"`. Запустите ту же проверку отдельно в PowerShell от администратора и посмотрите полный JSON, включая `error` и `warnings`:

```powershell
.\build-vs\Release\sandboxctl.exe --json run --profile strict --exe cmd.exe --arg /c --arg exit --arg 42
$LASTEXITCODE
Get-Content C:\ProgramData\Sandbox\sandbox.log -Tail 30
```

Скрипт использует явные `--exe`/`--arg`, чтобы не зависеть от передачи `--` разными версиями PowerShell, и выводит полный ответ при ошибке. Для проверки только этой команды в одноразовой VM, без интеграционных payload, можно использовать `-StrictOnly`:

```powershell
.\scripts\windows-smoke.ps1 -BuildDir .\build-vs -Setup -StrictOnly -ConfirmDisposableVM
```

Если `ping` работает, но команда возвращает `internal_error`, ищите причину в поле `error` и логе службы. Если там `SetSecurityInfo: 5 Access is denied`, обновите сборку: старые версии повторно применяли ACL к дескрипторам `CreatePipe`, которые не имеют права `WRITE_DAC`. Теперь ACL и Low SACL задаются при создании pipe. Если служба была установлена из другого каталога сборки, остановите её, дождитесь `Stopped` и повторите `--install`: путь и зависимости обновляются. Проверить можно через `sc.exe qc SandboxRunner`.

## `CreateProcessAsUser`: 1314 / 5

- Служба должна работать как LocalSystem; `--console` от обычного пользователя не заменяет SCM-службу.
- Проверьте `SeAssignPrimaryTokenPrivilege` и `SeIncreaseQuotaPrivilege` у службы.
- `--setup` должен выдать `SeBatchLogonRight` учётке `sbx_user`; интерактивный/RDP/сетевой вход намеренно запрещён.
- `allow_system_token=true` отклоняется на Windows; обязательны отдельная учётка и AppContainer.

## `ACCESS_DENIED` на работе с `work`/pipe

- `work/tmp/profile/out` и pipe должны иметь Low SACL. Проверьте ACL на `C:\ProgramData\Sandbox\runs\<UUID>` во время запуска (каталог удаляется после завершения).
- Служебный корень и `runs` дают sandbox SID/группе RX (включая перечисление), All Application Packages — только traverse. Per-run каталог и `work` дают общей учётке/группе RX; для второй проверки Windows им также разрешено изменение в `work/tmp/profile` текущего UUID. Чужие state-файлы изолированы package ACL; текущий package SID получает доступ к своему состоянию.
- `%USERPROFILE%` теперь одноразовый и доступен текущему package SID на запись. Общий `C:\ProgramData\Sandbox\profile` остаётся защищённым; A2 проверяет его.

## `strict` не запускает пользовательский EXE

По умолчанию strict включает Microsoft-only signature policy и может отклонить сам unsigned EXE с кодом 193/5. Используйте `jit-friendly` для пользовательских бинарников. Для лабораторного A8 можно явно установить `microsoft_only=false` в strict, сохранив запрет динамического кода и child policy.

## `spawn_attempt` не появляется

Если Windows отказал в `CreateProcess` до уведомления Job, контроллер может не увидеть попытку. `JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT`/`NEW_PROCESS` маппятся в `spawn_attempt`; тестовый helper A3/A19 возвращает 1816 при отказе, который контроллер также распознаёт. Не маппим произвольный exit 5 в spawn, чтобы не ломать обычные коды payload.

## `memory_limit` vs `memory_limit_commit`

Job notification при 90% даёт `memory_limit`. Если `VirtualAlloc`/commit отклонён до уведомления, Windows может вернуть `STATUS_COMMITMENT_LIMIT`/`STATUS_NO_MEMORY` или Win32 1455; это `memory_limit_commit`. Лимиты — commit, не working set.

## Очистка/сироты

- `KILL_ON_JOB_CLOSE` убивает Job при аварийном завершении службы.
- При обычном завершении каталог удаляется; `ref` логический, данные уже в JSON.
- Если файл удерживается, Windows делает повторные попытки и `MoveFileEx` на reboot; результат `internal_error`, лог содержит причину.
- `sandboxctl clean` удаляет stale UUID-каталоги; `sandboxctl clean <UUID>` также удаляет запись из истории.

## Сеть

Сеть блокируется автоматически динамической WFP-политикой. Проверьте, что службы `BFE` и `ProfSvc` запущены; `SandboxRunner` зависит от них. Если WFP/AppContainer не удалось установить или проверить, payload не стартует и результат содержит `internal_error`. В VM можно выполнить:

```powershell
.\scripts\windows-isolation.ps1 -BuildDir .\build -ConfirmDisposableVM
```

Скрипт проверяет TCP/UDP loopback, bind/listen, IPv4/IPv6 и наличие/удаление 8 WFP-фильтров. Внешний firewall не нужен. [Подтверждённый hosted прогон](windows-acceptance.md#verification) проверил IPv4/IPv6, WFP-объекты и их удаление в Windows Server 2022; это не проверка всех протоколов или Windows-версий.

## Linux

`--local` на Linux запускает обычные процессы с `fork/exec`, process group и `setrlimit`. Это только development backend: нет Low IL, Job Object, отдельного пользователя и реальной изоляции. Не запускайте недоверенный код. Для Windows используйте [приёмочный скрипт](windows-acceptance.md#verification) в одноразовой VM.
