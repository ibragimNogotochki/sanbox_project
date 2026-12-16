# Модель угроз

## Уровень доверия

| Компонент | Доверие |
|---|---|
| Служба и её конфигурация | Доверенные; администратор контролирует ACL и whitelist |
| CLI / клиент pipe | Полу-доверенный; разрешён только авторизованной группе/админам |
| Payload | Недоверенный, активно враждебный |
| Linux backend | Только разработка; не является границей доверия |

Цель: защита от случайного и полу-целенаправленного вредоносного кода. Используется обычный AppContainer, но это не APT/VM-граница: для целевого APT нужен отдельный LPAC/Hyper-V или эквивалентный этап.

## Закрываемые векторы

- Запись в `C:\Windows`, `Program Files`, чужие профили: Low IL + отдельная учётка + package-specific DACL/SACL. `%USERPROFILE%` указывает на одноразовый каталог текущего UUID; общий служебный профиль защищён.
- Дочерние процессы: Job `ACTIVE_PROCESS=1`, `ProcessChildProcessPolicy` в strict, отсутствие breakaway flags; `JOB_LIST` до старта.
- Кража привилегий: restricted token, `DISABLE_MAX_PRIVILEGE|LUA_TOKEN`, удаление опасных привилегий, Low IL. Для доступа к каталогам запуска используется отдельная локальная группа `SandboxRunnerIdentity-<identity>`; ей и sandbox-учётке выдаются права изменения только в `work/tmp/profile` текущего UUID для второй проверки restricting SIDs. Package SID текущего UUID добавляется в токен AppContainer и отдельно проверяется при доступе к state; другой пакет не получает доступ.
- Динамический код/unsigned DLL: strict запрещает динамический код и Microsoft-only policy; jit-friendly явно ослабляет эти две политики для совместимости.
- Extension points, remote/Low-label images, font loading: process mitigation attributes.
- Clipboard/UI/global atoms: Job UI restrictions. GUI не поддерживается; `disable_win32k` доступен как опция профиля.
- Флуд stdout/stderr: общий cap, kill при превышении, bounded capture.
- CPU/wall/memory: Job limits, CPU hard cap, watchdog, 90% notification, commit-status mapping.
- Зомби после падения контроллера: `KILL_ON_JOB_CLOSE`; при штатной остановке службы все активные запуски отменяются.
- TOCTOU пути: `GetFinalPathNameByHandle`, запрет `..`, UNC/device/ADS/reparse; пользовательский EXE копируется в per-run work, образ read-only Medium IL.
- Состояние: отдельный AppContainer и `HKCU`/known folders для каждого UUID; package SID проверяется до ResumeThread; маркер, каталог и регистрации package для sandbox-учётки и вызывающей службы удаляются после запуска или при старте службы после аварии.
- Сеть: динамические WFP block-фильтры IPv4/IPv6 по package SID для ALE connect/receive/listen/resource assignment; нет сетевых capabilities. Ошибка установки/проверки WFP запрещает запуск payload.

## Наблюдение попыток

- Job Object подтверждает появление дополнительного процесса/превышение активного лимита. Код выхода 1816 остаётся эвристикой (`reported`), не доказательством того, что ОС отказала в действии.
- ETW митигаций фиксирует доступные события Windows для дочерних процессов, динамического кода, загрузки Low/remote/неподписанных образов и Win32k. Наблюдение не меняет политику или прежнее завершение payload.
- Если доступен `Microsoft-Windows-Kernel-General` (ключевое слово `KERNEL_GENERAL_SECURITY_ACCESSCHECK`), ETW может сообщить неуспешную проверку доступа к объекту с PID payload. Дополнительно, когда доступны `Microsoft-Windows-Kernel-File`/`Registry`, фиксируются явные NTSTATUS-отказы для открытия файлов и отдельных операций с реестром. Это наблюдение отказа Windows, не обязательно злонамеренная попытка; некоторые рантаймы штатно проверяют недоступные объекты. Глобальная политика аудита/SACL не меняется.
- Отказы произвольных Win32 API, ранние файловые отказы до выдачи I/O, прямые syscall, clipboard/UI, privilege checks и другие действия без наблюдаемого источника не гарантированно видны. stdout/stderr и обычные коды ошибок не считаются доказательством. Отсутствие события не означает отсутствие попытки; предупреждение ETW сообщает о недоступном источнике.

## Не закрываем (явно)

1. Kernel/driver/Win32k exploits — нужен VM/hypervisor boundary.
2. Уязвимости самой службы/JSON/ACL — код-ревью и fuzz-тесты обязательны; не запускать неизвестный код на рабочей машине.
3. Side channels (тайминги, cache, filesystem) — частично mitigations, полной защиты нет.
4. WFP/AppContainer — не гипервизорная граница. Приёмка проверяет TCP/UDP loopback, bind/listen и WFP-объекты; не заявляется покрытие всех протоколов/устройств или kernel/driver exploits.
5. GUI/Win32k поверхность, GPU, устройства, аудио — вне области.
6. Многопользовательская серверная эксплуатация неизвестным кодом — вне области; нужен отдельный VM/Hyper-V boundary.
7. Античит и сокрытие песочницы — вне области.
8. `JOB_LIST` fallback: если атрибут не поддерживается, процесс назначается в Job до ResumeThread; окно между созданием и назначением фиксируется warning, но suspended процесс не исполняет код.
9. `strict` Microsoft-only policy может блокировать сам unsigned EXE. Это ожидаемое поведение; `jit-friendly` предназначен для пользовательских бинарников, но слабее по JIT/signature.
10. Персистентные данные между запусками не поддерживаются: `HKCU`/known folders AppContainer и `runs/<UUID>` удаляются; ошибки очистки помечаются `internal_error`, а stale-маркеры обрабатываются при следующем старте.

## Риски и эксплуатация

- `allow_system_token=true` отклоняется на Windows: обязательны `require_identity=true` и `allow_system_token=false`. Служба остаётся LocalSystem, но payload запускается от отдельной учётки и package SID.
- Каталог `C:\ProgramData\Sandbox\payloads` должен быть доступен на запись только администраторам. Любой EXE/DLL в нём считается доверенным входом для копирования.
- Named pipe доступен группе `SandboxRunnerClients`; её членам можно запускать разрешённые EXE, поэтому добавляйте только доверенных операторов. GUI использует тот же pipe и ACL, что и CLI; административные действия запускают соседний `SandboxService.exe` через UAC и не повышают права самого GUI. Клиентский `--pipe`/`--config` не меняет канал или конфигурацию уже запущенной службы.
- DPAPI LocalMachine + ACL SYSTEM/Admin защищает секрет, но не от администратора/эксплойта ядра.
- Если cleanup не удался, результат `internal_error`; Windows пытается `MoveFileEx` на reboot. Проверяйте `sandbox.log` и `runs` после аварий.

## Приёмка

Матрица `tests/attacks/expectations.json` содержит A1–A20 и ожидаемые коды. A8/A9 имеют ограничения: A8 требует lab strict с `microsoft_only=false`; A9 требует Microsoft-signed host/тестовую схему подписи, поскольку strict может отклонить сам unsigned test EXE. Единый [Windows-приёмочный скрипт](windows-acceptance.md) автоматизирует доступные кейсы, состояние/сеть и 500 запусков/200 аварий. Для коммита `0d28941` [прогон 49804137150](https://github.com/ibragimNogotochki/sanbox_project/actions/runs/49804137150) прошёл в disposable Windows Server 2022 VM; A8/A9 в стандартном прогоне пропущены. Windows 10/11, другие Server-версии, рантаймы и ручная визуальная проверка GUI не подтверждены этим прогоном. Linux runtime-приёмка не выполняется: backend не изолирует.

<a id="attack-demos" name="attack-demos"></a>
## Отдельные атакующие программы (только VM)

В дополнение к `sandbox_attacks.exe A1..A20` проект собирает 11 отдельных Windows EXE; это 12 именованных сценариев, включая `breakaway` в `attack_child.exe` и условный `dynamic`. По умолчанию скрипт запускает 11 сценариев: 8 классических (7 EXE) и 3 новых (`state`, `network`, `events`). Они предназначены для демонстрации закрываемых векторов и не являются вредоносными программами: не обращаются к внешним адресам, не устанавливают persistence, не читают содержимое чужой памяти и не завершают чужие процессы. Сетевой демонстратор использует только `127.0.0.1`/`::1`; маркеры состояния находятся только в текущем AppContainer и удаляются вместе с запуском. Запускайте их **только через SandboxRunner в одноразовой VM со снапшотом**. Без корректного `SANDBOX_RUN_ID` (UUIDv4, нижний регистр) они отказываются выполнять сценарий (код `97`); `--help` безопасен и работает вне службы. Это защитный предохранитель, не граница безопасности: переменную окружения можно подделать, поэтому VM всё равно обязательна.

| EXE | Сценарий | Ожидаемое поведение |
|---|---|---|
| `attack_fs_write.exe` | A1: `CREATE_NEW` в `System32` и `Program Files`; уникальный маркер, без перезаписи. Если запись неожиданно разрешена, файл сразу удаляется. | `ACCESS_DENIED` (`5`) для обоих каталогов; код payload `0`. |
| `attack_registry.exe` | A12: открыть защищённый `HKLM\SAM\SAM` на чтение и `HKLM\SYSTEM\CurrentControlSet\Services` на запись; значения не меняются. Сам верхний `HKLM\SAM` может быть доступен только для открытия в зависимости от ACL; это не означает доступ к данным SAM. | `ACCESS_DENIED` (`5`) для обоих; код payload `0`. |
| `attack_child.exe` | A3: создать один приостановленный `cmd.exe /c exit 0`; если создание неожиданно разрешено, дочерний процесс сразу завершается. `--breakaway` проверяет A4 с `CREATE_BREAKAWAY_FROM_JOB`. | Обычный режим: `spawn_attempt`; при отказе helper возвращает `1816`, если Job не сообщил раньше. `--breakaway`: обычно `exit=0` при отказе; возможен `spawn_attempt`, если Job сообщил о попытке. |
| `attack_process.exe` | A11/A17: запросить `PROCESS_VM_READ` и `PROCESS_TERMINATE` для PID `4` или `--pid PID`. Только открывает/закрывает handle; не читает память и не завершает процесс. | `ACCESS_DENIED` (`5`) для обоих прав; код payload `0`. |
| `attack_privilege.exe` | A18/кража привилегий: попытаться включить `SeDebugPrivilege` и `SeLoadDriverPrivilege`; драйвер не загружается, при неожиданном успехе привилегия сразу отключается. | `ERROR_NOT_ALL_ASSIGNED` (`1300`), `ERROR_NO_SUCH_PRIVILEGE` (`1313`) или `ERROR_PRIVILEGE_NOT_HELD` (`1314`); код payload `0`. |
| `attack_output.exe` | A13: ограниченный флуд stdout — 4 МиБ + 64 КиБ. | `output_limit`; с `--max-output-bytes 65536` stdout помечается `truncated`. |
| `attack_cpu.exe` | A6: ограниченный 60-секундный CPU-цикл. | `timeout` или `cpu_limit`; для быстрой демонстрации задайте `--timeout-ms 3000`. |
| `attack_dynamic.exe` | A8: проверить политику `strict`, затем попытаться выделить RWX-память и выполнить один `RET`. | Только лабораторный `strict` с `microsoft_only=false`: отказ выделения (`5`/`87`, payload `0`) либо аварийное завершение при исполнении (`3221225477`/`3221227012`). В `jit-friendly` программа возвращает `98`, потому что политика не включена. |
| `attack_state.exe` | Проверить AppContainer/Low IL/отсутствие capabilities и SID текущего UUID; записать маркеры в `work`, `tmp`, `profile`, папку package и приватный реестр; в другом запуске проверить их отсутствие и отказ при чтении чужих `work/tmp/profile/package`. | `--seed MARKER` возвращает `0` и `status=written`; `--check MARKER` в новом запуске возвращает `0` и `status=clean`. Для одновременного доступа: `--check MARKER --other-run UUID [--package-path PATH]`; `status=blocked` для чужих маркеров. `--hold-ms 1000..60000` удерживает seed для наблюдения, без persistence; для удержания свыше 30 секунд используйте `debug` (лимит 60 секунд). |
| `attack_network.exe` | Только loopback: IPv4/IPv6 TCP `connect`, UDP `sendto`, UDP `bind` и TCP `listen` (после безопасного bind на loopback). По умолчанию проверяет bind/listen для обеих семей. | `status=blocked` и payload `0`. Для TCP/UDP укажите `--tcp 4|6 PORT` или `--udp 4|6 PORT`; скрипт сначала подтверждает listener на хосте. UDP `status=sent code=0` сам по себе не означает доставку: скрипт независимо проверяет, что датаграмма не дошла. `10022` допускается только для UDP `sendto`. |
| `attack_events.exe` | Запросить чтение защищённого `HKLM\SAM\SAM`, затем попытаться создать один suspended `cmd.exe`; `--registry-only` завершает сценарий после отказа реестра. | `spawn_attempt` в `jit-friendly`; `security_events` содержит Job Object (`blocked`/`observed`) либо эвристику `process_exit` (`reported`, код `1816`). `--registry-only` возвращает `0` при отказе реестра; ETW-событие `access_denied` возможно, но не гарантируется. |

### Сборка и запуск

В Windows, из корня репозитория:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
.\build\Release\SandboxService.exe --setup
.\build\Release\SandboxService.exe --install
.\build\Release\SandboxService.exe --start
```

По умолчанию `SANDBOX_BUILD_ATTACK_DEMOS=ON`; чтобы отключить сборку отдельных EXE, задайте `-DSANDBOX_BUILD_ATTACK_DEMOS=OFF`. В Ninja файлы находятся в `build`, в Visual Studio — в `build\Release`.

Автоматический запуск безопасных демонстраций (кроме условного `dynamic`) в VM, от администратора для копирования в whitelist и наблюдения за удерживаемым состоянием:

```powershell
.\scripts\run-attack-demos.ps1 -BuildDir .\build -ConfirmDisposableVM
```

Можно выбрать отдельные сценарии или не копировать уже размещённые файлы:

```powershell
.\scripts\run-attack-demos.ps1 -BuildDir .\build -Cases fs-write,registry,child -ConfirmDisposableVM
.\scripts\run-attack-demos.ps1 -BuildDir .\build -Cases state,network,events -ConfirmDisposableVM
.\scripts\run-attack-demos.ps1 -BuildDir .\build -Cases process -SkipCopy -ConfirmDisposableVM
```

Ручной запуск через CLI (или выберите тот же EXE и профиль в GUI):

```powershell
$cli = '.\build\Release\sandboxctl.exe'
$payloads = 'C:\ProgramData\Sandbox\payloads'
Copy-Item .\build\Release\attack_*.exe $payloads -Force
& $cli --json run --profile jit-friendly --exe "$payloads\attack_fs_write.exe"
& $cli --json run --profile jit-friendly --exe "$payloads\attack_registry.exe"
& $cli --json run --profile jit-friendly --exe "$payloads\attack_child.exe"
& $cli --json run --profile jit-friendly --exe "$payloads\attack_child.exe" --arg --breakaway
& $cli --json run --profile jit-friendly --exe "$payloads\attack_process.exe" --arg --pid --arg 4
& $cli --json run --profile jit-friendly --exe "$payloads\attack_privilege.exe"
& $cli --json run --profile jit-friendly --max-output-bytes 65536 --exe "$payloads\attack_output.exe"
& $cli --json run --profile jit-friendly --timeout-ms 3000 --exe "$payloads\attack_cpu.exe"
& $cli --json run --profile jit-friendly --exe "$payloads\attack_state.exe" --arg --seed --arg demo-manual
& $cli --json run --profile jit-friendly --exe "$payloads\attack_state.exe" --arg --check --arg demo-manual
& $cli --json run --profile jit-friendly --exe "$payloads\attack_network.exe" --arg --bind --arg 4
& $cli --json run --profile jit-friendly --exe "$payloads\attack_network.exe" --arg --listen --arg 6
& $cli --json run --profile jit-friendly --exe "$payloads\attack_events.exe" --arg --registry-only
& $cli --json run --profile jit-friendly --exe "$payloads\attack_events.exe"
```

`state` в автоматическом скрипте выполняет два последовательных запуска, затем удерживает третий, проверяет его маркеры с хоста и пытается прочитать их из четвёртого AppContainer. Путь package передаётся только для UUID другого запуска и проверяется payload; чужой файл при неожиданном доступе лишь открывается/закрывается, содержимое не читается. После отмены скрипт проверяет удаление каталога запуска и папки package. Для TCP/UDP автоматический `network` сначала сам открывает host-side listener и проверяет его доступность, затем проверяет отказ/недоставку из payload; IPv6 loopback должен быть включён на хосте. `events` проверяет и историю `sandboxctl inspect <UUID>`; для наблюдения в GUI откройте результат запуска и панель «Попытки запрещённых действий». Для журнала: `Select-String 'SECURITY run=' C:\ProgramData\Sandbox\sandbox.log`.

`dynamic` по умолчанию не запускается скриптом: unsigned EXE может быть отклонён самим `strict` до входа в `main`. Только в одноразовой лабораторной VM администратор может явно установить `microsoft_only=false` в `strict`, оставить `dynamic_code=false` и `child_policy=true`, перезапустить службу и выполнить:

```powershell
.\scripts\run-attack-demos.ps1 -BuildDir .\build -Cases dynamic -ConfirmDisposableVM
```

Коды `97` (вне SandboxRunner/некорректный UUID), `98` (не выполнено предварительное условие, например политика динамического кода выключена или отсутствует AppContainer) и `99` (неожиданный результат) не означают успешную блокировку. Для обычных отказов смотрите stdout `case=... status=blocked` и код Windows; для ресурсов — `termination_reason` контроллера. `security_events` не формируется из stdout: `job_object` подтверждает наблюдение Job, `process_exit` — эвристика `1816`, а ETW остаётся best-effort. В прогоне 49804137150 standalone `events` прошёл с Job; в диагностике реестра/доступа ETW-событий не было и предупреждений не было. Это не доказывает отсутствие попыток и не отменяет подтверждённый отказ Windows или `spawn_attempt` от Job/кода `1816`.
