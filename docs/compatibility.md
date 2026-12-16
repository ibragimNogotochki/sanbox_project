# Совместимость

## Платформы

| ОС / архитектура | Статус |
|---|---|
| Windows 10 1809+ / 22H2 x64 | Цель; нативная runtime-проверка в VM не подтверждена |
| Windows 11 23H2+ x64 | Цель; нативная runtime-проверка в VM не подтверждена |
| Windows Server 2022 x64 | Подтверждено hosted GitHub Actions: нативная автоматическая приёмка (см. [результат](windows-acceptance.md#verification)) |
| Windows Server 2019 / другие версии Server 2019+ x64 | Цель; отдельная runtime-проверка в VM требуется |
| Linux x64 | Только development backend и тесты модели GUI; нет изоляции и нативного окна GUI |
| Windows x86/ARM64 payload | Не поддерживается (бэклог) |

## Политики

| Политика | strict | jit-friendly | debug | Примечание |
|---|---|---|---|---|
| DEP/ASLR/CFG | да | да | да | атрибуты создания процесса; query warning при неподдержке |
| Strict handle / extension point | да | да | да | расширения/хуки блокируются |
| No remote / no Low-label images | да | да | да | копия пользовательского EXE имеет Medium IL |
| Prohibit dynamic code | да | нет | нет | strict ломает JIT/CLR/Node/Python при необходимости JIT |
| Microsoft-only binaries | да по умолчанию | нет | нет | strict может отклонить сам unsigned EXE |
| Child process policy | да | нет | нет | Job active limit=1 во всех профилях |
| Win32k system call disable | опция | опция | опция | по умолчанию false; GUI-payload вне области, контроллер не запускается в песочнице |
| Job commit/CPU/wall/output | да | да | да | лимиты профиля, CLI может только уменьшать |
| AppContainer / per-run HKCU и профиль | да | да | да | отдельный package SID для каждого UUID, нет capabilities |
| WFP network deny | да | да | да | 8 динамических ALE-фильтров IPv4/IPv6 по package SID; fail-closed |

## Рантаймы

- `cmd.exe /c exit 42`: подтверждено в `strict` в hosted Windows Server 2022 (Microsoft-signed, встроенная команда, без дочернего процесса); ожидаются `termination_reason=exit`, `exit_code=42` и код CLI `42`.
- Node 20 / Python 3.12 / .NET 8 hello-world: использовать `jit-friendly`; runtime должен быть доступен в whitelist (например, доверенный каталог), зависимости — системные или соседние DLL. Фактическая совместимость не подтверждена: эти рантаймы не входят в hosted прогон.
- `strict` с `microsoft_only=true` может блокировать пользовательский EXE ещё до входа в `main`. Это ожидаемо; для лабораторного A8 можно явно установить `microsoft_only=false` в конфиге strict, оставив `dynamic_code=false` и `child_policy=true`.
- `debug` не отключает Low IL, AppContainer, WFP, Job и лимиты; он только ослабляет JIT/signature и повышает лимиты.

## Feature detection

`JOB_LIST` и `CHILD_PROCESS_POLICY` пробуются как атрибуты; при `ERROR_NOT_SUPPORTED`/`ERROR_INVALID_PARAMETER` используется fallback (Job assignment до ResumeThread / active limit). CPU rate, UI restrictions, 90% memory notification и working set soft limit могут дать warning, если ОС не поддерживает их; core commit/active/kill-on-close/process time обязательны. `GetProcessMitigationPolicy` используется для диагностики, не как замена атрибутов создания процесса.

## Известные ограничения

- Сеть блокируется автоматически WFP по package SID; BFE и ProfSvc обязательны. Внешний firewall не нужен.
- Используется обычный AppContainer; LPAC/Hyper-V, GUI-payload, GPU, x86/ARM64 payload не поддерживаются; нативный GUI-контроллер доступен только на Windows.
- Linux-кросс-компиляция проверяет сборку, не поведение Win32. [Прогон 49804137150](https://github.com/ibragimNogotochki/sanbox_project/actions/runs/49804137150) подтвердил hosted Windows Server 2022 для коммита `0d28941`: в том числе smoke, состояние/сеть, доступные A1–A20, новые standalone EXE и 500 запусков/200 аварий. A8/A9 пропущены; Windows 10/11, другие Server-версии, ручной визуальный GUI и совместимость рантаймов требуют отдельной VM-матрицы. См. [Windows-приёмку](windows-acceptance.md#verification).
