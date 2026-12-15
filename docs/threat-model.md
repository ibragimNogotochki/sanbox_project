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

Матрица `tests/attacks/expectations.json` содержит A1–A20 и ожидаемые коды. A8/A9 имеют ограничения: A8 требует lab strict с `microsoft_only=false`; A9 требует Microsoft-signed host/тестовую схему подписи, поскольку strict может отклонить сам unsigned test EXE. Единый [Windows-приёмочный скрипт](windows-acceptance.md) автоматизирует доступные кейсы, состояние/сеть и 500 запусков/200 аварий; hosted CI запускает его в disposable Windows Server 2022 VM. В Linux runtime-приёмка не выполнялась.

<a id="attack-demos" name="attack-demos"></a>
## Отдельные атакующие программы (только VM)

В дополнение к `sandbox_attacks.exe A1..A20` проект собирает отдельные Windows EXE. Они предназначены для демонстрации закрываемых векторов и не являются вредоносными программами: не используют сеть, не устанавливают persistence, не читают содержимое чужой памяти и не завершают чужие процессы. Запускайте их **только через SandboxRunner в одноразовой VM со снапшотом**. Без `SANDBOX_RUN_ID` они отказываются выполнять сценарий (код `97`); `--help` безопасен и работает вне службы. Это защитный предохранитель, не граница безопасности: переменную окружения можно подделать, поэтому VM всё равно обязательна.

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

Автоматический запуск безопасных демонстраций (кроме `dynamic`) в VM, от администратора для копирования в whitelist:

```powershell
.\scripts\run-attack-demos.ps1 -BuildDir .\build -ConfirmDisposableVM
```

Можно выбрать отдельные сценарии или не копировать уже размещённые файлы:

```powershell
.\scripts\run-attack-demos.ps1 -BuildDir .\build -Cases fs-write,registry,child -ConfirmDisposableVM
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
```

`dynamic` по умолчанию не запускается скриптом: unsigned EXE может быть отклонён самим `strict` до входа в `main`. Только в одноразовой лабораторной VM администратор может явно установить `microsoft_only=false` в `strict`, оставить `dynamic_code=false`, перезапустить службу и выполнить:

```powershell
.\scripts\run-attack-demos.ps1 -BuildDir .\build -Cases dynamic -ConfirmDisposableVM
```

Коды `97` (вне SandboxRunner), `98` (не выполнено предварительное условие, например политика динамического кода выключена) и `99` (неожиданный результат) не означают успешную блокировку. Для обычных отказов смотрите stdout `case=... status=blocked` и код Windows; для ресурсов — `termination_reason` контроллера. ETW остаётся best-effort: отсутствие события в GUI не отменяет подтверждённый отказ Windows или `spawn_attempt` от Job/кода `1816`.
