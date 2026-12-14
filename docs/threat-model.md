# Модель угроз

## Уровень доверия

| Компонент | Доверие |
|---|---|
| Служба и её конфигурация | Доверенные; администратор контролирует ACL и whitelist |
| CLI / клиент pipe | Полу-доверенный; разрешён только авторизованной группе/админам |
| Payload | Недоверенный, активно враждебный |
| Linux backend | Только разработка; не является границей доверия |

Цель: защита от случайного и полу-целенаправленного вредоносного кода. Это не APT/VM-граница. Для целевого APT нужен этап 2: AppContainer/LPAC/Hyper-V.

## Закрываемые векторы

- Запись в `C:\Windows`, `Program Files`, чужие профили: Low IL + отдельная учётка + DACL/SACL. `%USERPROFILE%` указывает на защищённый каталог.
- Дочерние процессы: Job `ACTIVE_PROCESS=1`, `ProcessChildProcessPolicy` в strict, отсутствие breakaway flags; `JOB_LIST` до старта.
- Кража привилегий: restricted token, `DISABLE_MAX_PRIVILEGE|LUA_TOKEN`, удаление опасных привилегий, Low IL.
- Динамический код/unsigned DLL: strict запрещает динамический код и Microsoft-only policy; jit-friendly явно ослабляет эти две политики для совместимости.
- Extension points, remote/Low-label images, font loading: process mitigation attributes.
- Clipboard/UI/global atoms: Job UI restrictions. GUI не поддерживается; `disable_win32k` доступен как опция профиля.
- Флуд stdout/stderr: общий cap, kill при превышении, bounded capture.
- CPU/wall/memory: Job limits, CPU hard cap, watchdog, 90% notification, commit-status mapping.
- Зомби после падения контроллера: `KILL_ON_JOB_CLOSE`; при штатной остановке службы все активные запуски отменяются.
- TOCTOU пути: `GetFinalPathNameByHandle`, запрет `..`, UNC/device/ADS/reparse; пользовательский EXE копируется в per-run work, образ read-only Medium IL.

## Наблюдение попыток

- Job Object подтверждает появление дополнительного процесса/превышение активного лимита. Код выхода 1816 остаётся эвристикой (`reported`), не доказательством того, что ОС отказала в действии.
- ETW митигаций фиксирует доступные события Windows для дочерних процессов, динамического кода, загрузки Low/remote/неподписанных образов и Win32k. Наблюдение не меняет политику или прежнее завершение payload.
- Если доступен `Microsoft-Windows-Kernel-General` (ключевое слово `KERNEL_GENERAL_SECURITY_ACCESSCHECK`), ETW может сообщить неуспешную проверку доступа к объекту с PID payload. Дополнительно, когда доступны `Microsoft-Windows-Kernel-File`/`Registry`, фиксируются явные NTSTATUS-отказы для открытия файлов и отдельных операций с реестром. Это наблюдение отказа Windows, не обязательно злонамеренная попытка; некоторые рантаймы штатно проверяют недоступные объекты. Глобальная политика аудита/SACL не меняется.
- Отказы произвольных Win32 API, ранние файловые отказы до выдачи I/O, прямые syscall, clipboard/UI, privilege checks и другие действия без наблюдаемого источника не гарантированно видны. stdout/stderr и обычные коды ошибок не считаются доказательством. Отсутствие события не означает отсутствие попытки; предупреждение ETW сообщает о недоступном источнике.

## Не закрываем (явно)

1. Kernel/driver/Win32k exploits — нужен VM/hypervisor boundary.
2. Уязвимости самой службы/JSON/ACL — код-ревью и fuzz-тесты обязательны; не запускать неизвестный код на рабочей машине.
3. Side channels (тайминги, cache, filesystem) — частично mitigations, полной защиты нет.
4. Сеть — **не изолирована автоматически**. Опциональный PowerShell firewall-скрипт создаёт outbound block по локальному пользователю; проверить в VM. Для строгой гарантии нужен WFP/AppContainer/VM.
5. GUI/Win32k поверхность, GPU, устройства, аудио — вне области.
6. Многопользовательская серверная эксплуатация неизвестным кодом — вне области; нужен AppContainer/VM.
7. Античит и сокрытие песочницы — вне области.
8. `JOB_LIST` fallback: если атрибут не поддерживается, процесс назначается в Job до ResumeThread; окно между созданием и назначением фиксируется warning, но suspended процесс не исполняет код.
9. `strict` Microsoft-only policy может блокировать сам unsigned EXE. Это ожидаемое поведение; `jit-friendly` предназначен для пользовательских бинарников, но слабее по JIT/signature.
10. `HKCU`/профиль пользователя не выгружается и не очищается явно после каждого запуска; `USERPROFILE`/APPDATA направлены в защищённый каталог, а отдельная учётка ограничивает доступ к чужим данным. Для строгой перезапусковой очистки реестра нужен отдельный этап (AppContainer/VM или per-run hive).

## Риски и эксплуатация

- `allow_system_token=true` — только явный MVP-режим LocalSystem с restricting SID Users. Он слабее отдельной учётки (особенно HKCU/другие данные) и не рекомендуется для неизвестного кода.
- Каталог `C:\ProgramData\Sandbox\payloads` должен быть доступен на запись только администраторам. Любой EXE/DLL в нём считается доверенным входом для копирования.
- Named pipe доступен группе `SandboxRunnerClients`; её членам можно запускать разрешённые EXE, поэтому добавляйте только доверенных операторов.
- DPAPI LocalMachine + ACL SYSTEM/Admin защищает секрет, но не от администратора/эксплойта ядра.
- Если cleanup не удался, результат `internal_error`; Windows пытается `MoveFileEx` на reboot. Проверяйте `sandbox.log` и `runs` после аварий.

## Приёмка

Матрица `tests/attacks/expectations.json` содержит A1–A20 и ожидаемые коды. A8/A9 имеют ограничения: A8 требует lab strict с `microsoft_only=false`; A9 требует Microsoft-signed host/тестовую схему подписи, поскольку strict может отклонить сам unsigned test EXE. Нагрузочные тесты 500 запусков/200 аварий и RSS/handles не выполнены в этой среде; их нужно запускать в VM, не на рабочей машине.
