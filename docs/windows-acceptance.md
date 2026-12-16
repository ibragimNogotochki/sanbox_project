# Windows-приёмка, состояние и сеть

## Область

Цель — нативный Windows x64 контроллер для Windows x64 **консольных** payload. Целевые системы: Windows 10 1809+, Windows 11 и Windows Server 2019+. Нативная автоматическая приёмка подтверждена в hosted Windows Server 2022; остальные ОС/версии требуют отдельной проверки. Linux `--local` остаётся обычным `fork/exec` без изоляции и не подходит для приёмки безопасности. GUI-контроллер существует на Windows; GUI-payload, Win32k, GPU и Hyper-V не входят в эту границу.

Все приёмочные скрипты требуют `-ConfirmDisposableVM`. Запускайте их от администратора в одноразовой VM со снапшотом, не на рабочей машине. В частности, стабильность намеренно убивает только процесс службы `SandboxRunner` и проверяет отсутствие сирот.

## Полный запуск

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
.\scripts\windows-acceptance.ps1 -BuildDir .\build -Setup -ConfirmDisposableVM
```

По умолчанию выполняются:

1. `windows-smoke.ps1`: служба, `strict` `cmd.exe /c exit 42`, профили, GUI/клиентская группа, security events, интеграционные тесты и доступные A1–A20. Код `42` ожидается: скрипт отключает PowerShell native-exit preference при захвате и проверяет CLI `42`, JSON `exit_code=42` и `termination_reason=exit`. CLI `125` означает `internal_error`, а не успешный `cmd.exe`. A12 проверяет отказ `5` при открытии защищённого `HKLM\SAM\SAM`, не просто доступность верхнего ключа `HKLM\SAM`; код payload `99` означает неожиданное поведение.
2. `windows-isolation.ps1`: AppContainer-токен, состояние между запусками и одновременно, IPv4/IPv6 TCP/UDP, bind/listen, WFP-объекты и их удаление, один аварийный останов службы.
3. `run-attack-demos.ps1`: 8 классических сценариев из 7 EXE (`breakaway` использует `attack_child.exe`); условный `dynamic` не запускается по умолчанию.
4. `windows-stability.ps1`: свежий запуск службы перед замером, 500 запусков, 200 аварий службы, 0 процессов sandbox-учётки/каталогов/маркеров/WFP-объектов, рост RSS/handles не более 5% от прогретого базового состояния.
5. `run-attack-demos.ps1`: новые отдельные EXE `state` (разные UUID/SID, одновременный cross-run доступ и отмена), `network` (IPv4/IPv6 host loopback TCP/UDP и bind/listen) и `events` (Job/1816, история `inspect`, ETW best-effort). Они запускаются после стабильности; самостоятельный runner по умолчанию выполняет 11 сценариев, включая эти три, и не запускает условный `dynamic`. Всего 11 отдельных EXE / 12 именованных сценариев.

Артефакты находятся в `artifacts/` (игнорируется Git):

| Файл | Содержимое |
|---|---|
| `windows-acceptance.json` | Статус этапов, условные A8/A9, время и ошибки |
| `windows-isolation.json` | Отдельные проверки AppContainer, состояния, сети и WFP |
| `windows-stability.json` | Количество запусков/аварий, PID, RSS, handles и процент роста |
| `smoke.log`, `isolation.log`, `attack-demos.log`, `stability.log`, `attack-demos-new.log` | Полный вывод этапов |
| `sandbox.log` | Копия служебного журнала, если он доступен |

Вывод этапов сохраняется в логах, но не смешивается с булевым статусом `Invoke-Stage`: любая ошибка этапа делает всю приёмку неуспешной, даже если перед ней уже был вывод. В GitHub Actions отдельные ошибки изоляции также публикуются как аннотации. Новые standalone EXE собираются вместе с остальными (`attack_*.exe`), их `--help` и защитный предохранитель проверяются CTest; реальные сценарии запускаются в этапе `attack-demos-new`.

GitHub Actions `windows-vs` запускает тот же скрипт в disposable Windows Server 2022 VM и загружает `artifacts/**` даже при ошибке. `-RequireClientSmoke` проверяет GUI-клиентские операции и авторизацию, но не визуальный рендеринг. Windows 10/11, другие Server-версии, рантаймы Node/Python/.NET и ручная визуальная проверка GUI отдельно не подтверждены.

Для быстрого локального прогона (не замена полной приёмки):

```powershell
.\scripts\windows-acceptance.ps1 -BuildDir .\build -Setup -Runs 10 -Crashes 0 -SkipStability -ConfirmDisposableVM
.\scripts\windows-isolation.ps1 -BuildDir .\build -ConfirmDisposableVM
.\scripts\windows-stability.ps1 -BuildDir .\build -Runs 500 -Crashes 200 -CrashService -ConfirmDisposableVM
```

Путь сборки можно заменить на `-BuildDir .\build-vs` или любой другой каталог. Проверка синтаксиса PowerShell и передачи именованных параметров дочерним скриптам не требует службы/VM:

```powershell
pwsh -NoProfile -NonInteractive -File .\tests\windows_acceptance_helpers.ps1
```

<a id="verification" name="verification"></a>
## Результат последней подтверждённой проверки

[GitHub Actions, прогон 49804137150](https://github.com/ibragimNogotochki/sanbox_project/actions/runs/49804137150) для коммита `0d28941af7a1be84ce0cb5aee64343df369d4e02`: все четыре job завершились успешно — Linux, MSVC, clang-cl, `windows-vs` (Windows Server 2022). В нативной приёмке прошли:

- smoke: служба, `strict cmd.exe /c exit 42`, GUI-клиент под отдельной стандартной учётной записью, доступные A1–A20 и интеграция;
- изоляция состояния и сети: AppContainer/HKCU, одновременный доступ, IPv4/IPv6 TCP/UDP loopback, bind/listen и удаление WFP-фильтров;
- классические standalone-сценарии и три новых EXE `attack_state.exe`, `attack_network.exe`, `attack_events.exe`;
- 500 запусков и 200 аварий службы: порог роста RSS/handles — 5%; отсутствие живых payload/процессов sandbox-учётки и остаточных каталогов/маркеров/WFP-объектов. Для 200 аварий скрипт проверяет WFP до и после каждого падения; при этом каждый раз ожидаются `filters=8 sublayers=1` до падения и `0/0` после восстановления.

A8/A9 в стандартном прогоне пропущены; A8 можно включить явно в лабораторной VM, A9 требует отдельного подписанного host/тестовой схемы. Диагностика `access`/`registry` в этом прогоне показала `exit=0`, пустые `security_events` и `warnings`: это не означает отсутствия попыток; ETW — best-effort. Для `strict` дочерний процесс диагностирован как `spawn_attempt`, `exit=1`, источник `job_object`/`active_process_limit`; отдельный `spawn` также зафиксирован Job. В демо `events` наличие ETW не является обязательным условием; Job/1816 и история `inspect` проверяются. Результат относится к указанному коммиту и среде; для нового изменения запускайте приёмку повторно.

## Условные A8/A9

- **A8**: `strict` по умолчанию включает `microsoft_only=true`, поэтому unsigned helper может быть отклонён до `main`. Только в лабораторной VM можно установить `microsoft_only=false` в `C:\ProgramData\Sandbox\profiles.json` для `strict`, сохранить `dynamic_code=false` и `child_policy=true`, перезапустить службу и передать `-LabStrict`. Скрипт запустит `attack_dynamic.exe` и проверит ожидаемый отказ/аварийное завершение. Не меняйте production-профиль.
- **A9**: требуется Microsoft-signed host или тестовая схема подписи, позволяющая запустить helper в `strict` и затем попытаться загрузить unsigned DLL. В стандартном hosted прогоне A9 явно помечается `skipped`; отказ самого unsigned EXE не считается доказательством A9.

## Изоляция состояния

- Для каждого UUID служба выводит SID из `SandboxRunner-<UUID>` и создаёт AppContainer-профиль для отдельной учётки `sbx_user` (или настроенной identity). Используется `LoadUserProfileW` и impersonation этой учётки. Windows также ищет регистрацию в контексте вызывающей службы, поэтому при отличном пользователе тот же SID регистрируется для LocalSystem/вызывающего пользователя и удаляется вместе с профилем sandbox-учётки. Для самого `CreateProcessAsUserW` стартовый `LOCALAPPDATA` — реальный LocalAppData учётки; до возобновления payload служба восстанавливает `USERPROFILE`, `APPDATA`, `LOCALAPPDATA` на `runs/<UUID>/profile`, а `TEMP/TMP` на `runs/<UUID>/tmp`. Probe отдельно проверяет эти пути и доступ к известной папке package.
- `work`, `tmp`, `profile` и pipe получают ACL текущего package SID. Общая sandbox-учётка и её отдельная локальная группа `SandboxRunnerIdentity-<identity>` имеют RX на каталогах запуска и копиях EXE/DLL. Для второй проверки `CreateRestrictedToken` им также выдаются права изменения только внутри `work/tmp/profile` каждого UUID (наследуются на создаваемые state-файлы); AppContainer-проверка всё равно требует совпадения package SID, поэтому другой запуск не может открыть эти файлы. Для Windows-правила доступа при наличии package ACE на `work` и копии EXE/DLL также есть не наследуемый All Application Packages RX ACE; на корне UUID и предках `runs` этот SID получает только traverse/read-attributes. Если на локальных предках (включая корень диска) нет обхода для All Application Packages, служба добавляет только не наследуемый traverse/read-attributes ACE, без перечисления или записи. `out` и служебный `C:\ProgramData\Sandbox\profile` остаются только для SYSTEM/администраторов; A2 проверяет именно служебный профиль. `--setup` создаёт группу и добавляет в неё только настроенную учётку; её SID также присутствует в restricting SIDs токена.
- `C:\ProgramData\Sandbox\state\<identity>\<UUID>` — служебный маркер, защищённый от payload; `Global\SandboxRunner-<identity>-<UUID>` предотвращает повторное использование активного UUID. Маркер удаляется вместе с AppContainer-профилем, включая его папку и реестр; при аварии служба очищает stale-маркеры перед открытием pipe. `sandboxctl clean` также удаляет stale-состояние.
- Probe пишет маркеры в `work`, `tmp`, `profile`, `APPDATA`, `LOCALAPPDATA`, известную папку AppContainer и его приватный реестр; второй запуск проверяет, что маркеров нет и SID отличается. Одновременный запуск пытается открыть чужие `work/tmp/profile` и папку package, а также проверить приватный реестр. Для реестра probe использует `GetAppContainerRegistryLocation`: это API текущего package, не доступ к общему `HKCU\Software` sandbox-учётки. Проверяется удаление корня package после обычного завершения, отмены и аварии. Для папки package probe использует `GetAppContainerFolderPath`: Microsoft документирует её как эквивалент `SHGetKnownFolderPath(FOLDERID_LocalAppData)` для AppContainer. В hosted Windows Server 2022 последний API возвращает `0x80070003` при одноразовом `LOCALAPPDATA`; это не отказ регистрации package и не повод ослаблять изоляцию.
- `require_identity=true` и `allow_system_token=false` обязательны на Windows. Конфигурация с SYSTEM-fallback отклоняется: он не обеспечивает требуемую изоляцию состояния.

## Сетевая изоляция

Служба открывает динамическую WFP-сессию и добавляет 8 блокирующих фильтров по `FWPM_CONDITION_ALE_PACKAGE_ID` (SID текущего AppContainer): IPv4/IPv6 ALE AUTH CONNECT, RECV_ACCEPT, AUTH LISTEN и RESOURCE ASSIGNMENT. Условия по адресу/порту нет: политика относится ко всем назначениям, включая loopback. `internetClient`, `internetClientServer` и `privateNetworkClientServer` не выдаются. Sublayer и все фильтры проверяются через WFP до возобновления payload. При занятом максимальном приоритете `65535` (например, другим параллельным запуском) BFE назначает ближайший свободный ненулевой вес; служба проверяет его и записывает `sublayer_weight` в журнал. Если BFE, WFP, AppContainer или проверка политики недоступны, запуск завершается `internal_error` до старта payload; внешняя настройка firewall не требуется и не заменяет эту проверку.

Динамические объекты удаляются при нормальном завершении и автоматически при аварийном завершении службы. `sandbox_isolation.exe wfp-count <UUID>` — диагностическая команда **на хосте от администратора**: во время удерживаемого запуска ожидается `filters=8 sublayers=1`, после завершения/аварии — `filters=0 sublayers=0`.

Приёмка сначала подтверждает, что host-side TCP/UDP loopback доступен (для UDP также тем же нативным probe), затем запускает payload и проверяет отказ TCP, отсутствие UDP-датаграммы, отказ bind/listen для IPv4 и IPv6. Для UDP `sendto` допускается `WSAEINVAL` (`10022`) только при подтверждённом отсутствии датаграммы на хосте; этот код не принимается для socket/bind/listen/TCP. Внешний сервер и внешние firewall-правила не нужны. Это не проверка всех протоколов/устройств и не гипервизорная граница; kernel/driver exploits и GUI/Win32k остаются вне области.
