# Совместимость

## Платформы

| ОС / архитектура | Статус |
|---|---|
| Windows 10 1809+ / 22H2 x64 | Цель; runtime-проверка в VM требуется |
| Windows 11 23H2+ x64 | Цель; runtime-проверка в VM требуется |
| Windows Server 2019+ x64 | Цель; runtime-проверка в VM требуется |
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

## Рантаймы

- `cmd.exe /c exit 42`: ожидается в strict (Microsoft-signed, встроенная команда, без дочернего процесса).
- Node 20 / Python 3.12 / .NET 8 hello-world: использовать `jit-friendly`; runtime должен быть доступен в whitelist (например, доверенный каталог), зависимости — системные или соседние DLL. Фактическая совместимость не заявляется как проверенная в этой среде.
- `strict` с `microsoft_only=true` может блокировать пользовательский EXE ещё до входа в `main`. Это ожидаемо; для лабораторного A8 можно явно установить `microsoft_only=false` в конфиге strict, оставив `dynamic_code=false` и `child_policy=true`.
- `debug` не отключает Low IL, Job и лимиты; он только ослабляет JIT/signature и повышает лимиты.

## Feature detection

`JOB_LIST` и `CHILD_PROCESS_POLICY` пробуются как атрибуты; при `ERROR_NOT_SUPPORTED`/`ERROR_INVALID_PARAMETER` используется fallback (Job assignment до ResumeThread / active limit). CPU rate, UI restrictions, 90% memory notification и working set soft limit могут дать warning, если ОС не поддерживает их; core commit/active/kill-on-close/process time обязательны. `GetProcessMitigationPolicy` используется для диагностики, не как замена атрибутов создания процесса.

## Известные ограничения

- Сеть не блокируется автоматически; используйте внешний firewall/VM.
- Нет AppContainer/LPAC/Hyper-V, GUI-payload, GPU, x86/ARM64 payload; нативный GUI-контроллер доступен только на Windows.
- Полная Windows runtime/VM acceptance не выполнялась в Linux-среде разработки; cross-compilation проверяет сборку, не поведение Win32. Hosted Windows CI отдельно выполняет базовый smoke; это не проверка всей матрицы или совместимости рантаймов.
