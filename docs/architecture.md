# Архитектура

## Компоненты

- `sandbox.dll`: публичный `ISandboxRunner`, `RunRequest`, `RunResult`, профили, JSON/CRC, контроллер очереди и истории.
- `sandboxctl.exe`: клиент; по умолчанию Windows named pipe, Linux — явно не изолирующий локальный backend.
- `sandboxgui.exe`: нативный Windows GUI-контроллер; использует тот же named pipe/`ISandboxRunner`, выполняет запросы в фоновых потоках и не запускает payload напрямую. Поддерживает все Windows-команды CLI, выбранный pipe, точные лимиты, UUID, бинарный stdin и JSON операций; административные команды запускают соседний `SandboxService.exe` через UAC. Модель формы/форматирования тестируется на Linux без открытия окна.
- `SandboxService.exe`: SCM-служба LocalSystem; установка/удаление/старт/стоп, `--setup`, `--console` для диагностики.
- `src/platform/windows_*`: `windows_identity.cpp` — учётка/токен; `windows_security.cpp` — DACL/SACL/пути; `windows_state.cpp` — AppContainer; `windows_network.cpp` — WFP; `windows_process.cpp` — Job, process attributes, pipes, watchdog и метрики; `windows_trace.cpp` — ETW-наблюдение security-событий.
- `src/platform/posix.cpp`: development backend для Linux (`fork/exec/poll`, `setrlimit`, process group); не используется на Windows и не является границей доверия.

## Доверенная граница

Клиент полу-доверенный. Он не передаёт токен, SID, whitelist, рабочий каталог или environment. Служба валидирует JSON, whitelist профилей, числовые диапазоны, длину команды/аргументов/stdin, UUID и путь. `CreateProcessAsUserW` вызывается с явным `lpApplicationName`; `system()`/`cmd /c` не используются контроллером. `cmd.exe` может быть явно запрошен клиентом как payload.

Named pipe: `\\.\pipe\SandboxRunner`, локальный, `PIPE_REJECT_REMOTE_CLIENTS`, DACL SYSTEM/Administrators и локальная группа `SandboxRunnerClients` (чтение/запись данных и атрибутов, READ_CONTROL/SYNCHRONIZE, без FILE_CREATE_PIPE_INSTANCE). SID группы разрешается с явным именем локального компьютера; если группа отсутствует при старте, служба пишет ошибку и остаётся доступной только SYSTEM/администраторам. Служба переиспользует до 32 рабочих потоков pipe, создавая их по мере параллельной нагрузки, вместо нового потока на каждый запрос. Протокол: `SBX1` (4 байта), длина payload big-endian (4), CRC32 (4), JSON payload (до 16 МиБ). JSON отклоняет неизвестные поля, дубликаты ключей, отрицательные/дробные лимиты, некорректный UTF-8 и глубину >32. CRC не является аутентификацией; её роль — обнаружение повреждения, авторизация выполняется DACL.

## Порядок Windows-запуска

1. Валидация запроса, профиля и канонического пути; пользовательский EXE копируется в per-run `work`.
2. `runs/<UUID>/{work,tmp,profile,out}`, защищённый DACL, Low SACL; служебный корень и `runs` дают sandbox-учётке/группе RX (включая перечисление), All Application Packages — только traverse. Если локальные предки (включая корень диска) не дают All Application Packages обход, служба добавляет не наследуемый traverse/read-attributes ACE; это не даёт перечисления или записи. Для второй проверки Windows базовой учётке и её группе выдаются права изменения только внутри `work/tmp/profile` текущего UUID; package ACL отдельно изолирует чужие UUID.
3. `LogonUserW(LOGON32_LOGON_BATCH)` для отдельной учётки, `LoadUserProfileW`, impersonation и `CreateAppContainerProfile(SandboxRunner-<UUID>)`; SID выводится и проверяется. Windows также ищет регистрацию package в контексте вызывающего `CreateProcessAsUserW`, поэтому при отличном пользователе службы тот же SID регистрируется отдельно для LocalSystem/вызывающего пользователя; обе регистрации удаляются.
4. `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE|LUA_TOKEN)` с restricting SID sandbox-пользователя, его отдельной локальной группы `SandboxRunnerIdentity-<identity>`, Everyone, Authenticated Users и Users; опасные привилегии удаляются явно. Windows не принимает package/All Application Packages SID в `CreateRestrictedToken`; package добавляется в токен процесса через `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`. Для второй проверки restricting SIDs учётке и группе выдаются права изменения только в `work/tmp/profile` текущего UUID; package ACE отдельно запрещает доступ другому AppContainer. WFP устанавливает 8 динамических block-фильтров по package SID до создания процесса.
5. `SetTokenInformation(TokenIntegrityLevel=Low)` + `GetTokenInformation` sanity check.
6. Безымянный Job Object: active=1, process/job commit, process user time, priority, kill-on-close, CPU hard cap, UI restrictions, 90% memory notification.
7. IO completion port, ассоциация с Job Object.
8. stdio pipes с DACL текущего package SID и Low SACL; в `STARTUPINFOEX` наследуются только три нужных handle.
9. `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`, `HANDLE_LIST`, `SECURITY_CAPABILITIES` без capabilities, `JOB_LIST`, отдельный `CHILD_PROCESS_POLICY` для strict.
10. `CreateProcessAsUserW(CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT|DETACHED_PROCESS|CREATE_UNICODE_ENVIRONMENT)`; `LOCALAPPDATA` в стартовом блоке указывает на реальный LocalAppData sandbox-учётки, где зарегистрирован package.
11. `IsProcessInJob`/`AssignProcessToJobObject` до `ResumeThread`; проверка Low IL и совпадения AppContainer SID самого процесса. Windows переписывает `LOCALAPPDATA/TEMP/TMP` для AppContainer; пока процесс suspended, служба восстанавливает в его PEB исходные одноразовые пути и сверяет блок. При ошибке процесс завершается до исполнения.
12. Watchdog: wall clock, output cap, cancellation, Job notifications; `TerminateJobObject` при триггере.
13. Job accounting/`GetProcessTimes`, stdout/stderr, очистка каталога; WFP-фильтры, AppContainer-профиль и маркер удаляются в RAII-порядке. После аварии службы stale-состояние удаляется при старте.

`JOB_LIST` включается при поддержке ОС. Если атрибут не поддерживается, используется `AssignProcessToJobObject` до ResumeThread; предупреждение фиксируется в результате. `CREATE_SUSPENDED` закрывает окно до первого исполнения payload.

## Наблюдение попыток

- Job completion port: `JOB_OBJECT_MSG_NEW_PROCESS` для PID, отличного от исходного, и `JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT` записываются как `spawn_attempt` с источником `job_object`. Исходный процесс не считается нарушением. Прежнее завершение `spawn_attempt` сохраняется.
- Код выхода 1816 сохраняет прежнюю эвристику, но событие имеет `outcome=reported` и источник `process_exit`: payload мог самостоятельно вернуть этот код; это не подтверждение отказа ОС.
- Общая именованная ETW-сессия `SandboxRunner-Security-<PID службы>` открывается лениво и используется всеми запусками в службе. Подписка привязывается к PID payload до `ResumeThread`; события других PID не записываются. Поддерживаются `Microsoft-Windows-Security-Mitigations` (дочерние процессы, динамический код, Low/remote образы, подпись, Win32k) и, если доступны в именованной сессии, `Microsoft-Windows-Kernel-General` (неуспешные access checks), `Microsoft-Windows-Kernel-Registry` (явные NTSTATUS-отказы) и `Microsoft-Windows-Kernel-File` (открытие файлов, корреляция `Irp` со статусом завершения; максимум 256 незавершённых операций, 10 секунд). Сессия закрывается при штатной остановке службы; при ошибке добавляется warning, политика запуска не меняется.
- События собираются в `RunResult.security_events` и логируются как `SECURITY run=<UUID> <type> ...` перед `END`; Windows Event Log получает те же строки. Хранятся первые 64 различных событий; `security_events_dropped` учитывает все дополнительные наблюдения, включая повторения событий, не вошедших в лимит. Повторения сохранённых событий агрегируются в `count`. Текст событий ограничен и экранируется для безопасного однострочного журнала. stdout/stderr не анализируются как security-сигналы.

## Очередь, отмена и история

По умолчанию 4 параллельных запуска; остальные ожидают condition variable. `cancel` помечает активный или queued UUID, watchdog убивает Job. `shutdown()` службы отменяет все активные и queued запуски. История ограничена 100 результатами и 16 МиБ output data в памяти; старые записи могут сохранять только метрики/refs; `inspect` без ID возвращает summaries с пустым `data` и сохранёнными метаданными/событиями, `inspect ID` — полный результат, если данные ещё сохранены. В JSON CLI без ID возвращается массив, с ID — один объект; в протоколе `results` всегда массив. После перезапуска службы история теряется. `clean` без ID удаляет stale UUID-каталоги и AppContainer-маркеры, не активные запуски и не историю в памяти.

## Файлы и очистка

`work` — текущий каталог payload, `tmp` — `TEMP/TMP`, `out` — служебные stdout/stderr, доступный только SYSTEM/администраторам. `USERPROFILE/APPDATA/LOCALAPPDATA` указывают на одноразовый `runs/<UUID>/profile`, доступный текущему package SID; общий `C:\ProgramData\Sandbox\profile` защищён от payload. `HOME` указывает на `work`. После завершения stdout/stderr записываются в `out`, затем удаляются каталог, регистрации AppContainer-профиля и маркер. `ref` остаётся логическим; данные доступны в JSON. При удержании файлов Windows делает повторные попытки и `MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)` как последний рубеж; результат помечается `internal_error`, если очистка отложена.

## Ограничения реализации

- Сеть блокируется автоматически динамической WFP-политикой по package SID; BFE и ProfSvc — зависимости службы.
- Используется обычный AppContainer; LPAC/Hyper-V, GUI-payload, GPU, x86/ARM64 payload не поддерживаются; GUI-контроллер существует только на Windows.
- История не персистентна; лог ротируется на 1 МиБ + `.1`. Security/service-события также отправляются в Windows Event Log (Application/SandboxRunner). ETW best-effort: отсутствие события не доказывает отсутствие попытки; не все API/отказы доступны, а обычные проверки рантайма могут давать `access_denied`.
- `HKCU` AppContainer и его профиль удаляются после запуска; профиль отдельной учётки загружается/выгружается для создания и удаления package.
- Для коммита `0d28941` [прогон 49804137150](https://github.com/ibragimNogotochki/sanbox_project/actions/runs/49804137150) подтвердил нативную автоматическую приёмку в Windows Server 2022. Полная OS/рантайм-матрица (включая Windows 10/11), условные A8/A9 и ручная визуальная GUI-приёмка остаются отдельными этапами; см. [Windows-приёмку](windows-acceptance.md#verification).
