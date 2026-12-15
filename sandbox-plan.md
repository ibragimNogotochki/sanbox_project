# План разработки: песочница для запуска недоверенных процессов (Windows / Win32)

> Примечание к реализации: пункты плана про отсутствие AppContainer/автоматической сети и общий `HKCU` отражают исходный MVP. В текущей ветке реализованы per-run AppContainer, динамический WFP и Windows-приёмка; актуальные ограничения и команды описаны в [docs/windows-acceptance.md](docs/windows-acceptance.md).

**Версия:** 1.0
**Дата:** 28.10.2026
**Область:** изоляция запуска консольных недоверенных процессов на локальной Windows-машине
**Целевые ОС:** Windows 10 22H2 (1809+), Windows 11 23H2+, Windows Server 2019+
**Архитектура:** x64 (x86-процессы — только как отдельная ветка бэклога)

---

## 1. Цель и границы

### 1.1. Цель

Реализовать компонент `SandboxRunner`, который принимает на вход командную строку (и набор опций), запускает её в изолированном окружении, возвращает результат (stdout/stderr/exit code/метрики/причину остановки) и гарантированно уничтожает всё дерево процессов и файловые артефакты после завершения.

Целевые свойства запускаемого процесса (далее — **payload**):

| Свойство | Как достигается |
|---|---|
| Не пишет в системные папки | Low IL + restricted token + отдельный пользователь |
| Не создаёт дочерних процессов | Job Object (`ACTIVE_PROCESS`) + `ProcessChildProcessPolicy` |
| Не пишет/не читает чужие данные | Low IL (мандатный контроль) + отсутствие групп/привилегий |
| Ограничен по памяти | `JOB_OBJECT_LIMIT_PROCESS_MEMORY` / `JOB_OBJECT_LIMIT_JOB_MEMORY` |
| Ограничен по CPU и wall-clock | `PROCESS_TIME`, CPU rate control, watchdog |
| Урезанный токен | `CreateRestrictedToken` (`DISABLE_MAX_PRIVILEGE \| LUA_TOKEN`) |
| Запрет динамического кода, DEP/ASLR/CFG всегда включены | `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` |

### 1.2. Вне области (non-goals)

- Защита от **эксплойтов ядра** и драйверов — принципиально не решается user-mode техниками (см. §3.3).
- Изоляция GUI-приложений (Win32k-поверхность атаки) — только консольные payload'ы; `DisableWin32kSystemCalls` доступен как опция профиля.
- GPU/CUDA, доступ к устройствам, аудио.
- Многопользовательская серверная эксплуатация неизвестным кодом (для этого нужен VM/AppContainer-класс изоляции).
- Античит-устойчивость и сокрытие самого песочного окружения.

### 1.3. Итоговые артефакты

1. `SandboxService.exe` — Windows-служба (SYSTEM), владелец запуска и всех привилегированных операций.
2. `sandboxctl.exe` / CLI + библиотека `sandbox.dll` (`ISandboxRunner`) для встраивания.
3. Конфигурация профилей (`profiles.json`): strict / jit-friendly / debug.
4. Набор тестов безопасности (`tests/attacks/`) — исполняемые «атакующие» кейсы.
5. Документация: архитектура, модель угроз, матрица совместимости, troubleshooting.

---

## 2. Архитектура

```
+--------------------------------------------------------------+
|  Клиент (UI / CLI / CI) — Medium IL, обычный пользователь     |
|  sandboxctl.exe run --profile strict -- "app.exe --args"      |
+----------------------------+---------------------------------+
                             | Named pipe (DACL: только админ/служба,
                             | сообщения: JSON, длина-prefixed, CRC)
                             v
+--------------------------------------------------------------+
|  SandboxService.exe — SYSTEM (LocalSystem)                   |
|  ┌────────────────────────────────────────────────────────┐  |
|  │ SandboxController                                      │  |
|  │  • валидация запроса + политика профиля                │  |
|  │  • создание одноразового рабочего каталога + ACL/IL    │  |
|  │  • LogonUser(sandbox user) → DuplicateTokenEx          │  |
|  │  • CreateRestrictedToken (DISABLE_MAX_PRIVILEGE|LUA)   │  |
|  │  • SetTokenInformation(TokenIntegrityLevel = Low)      │  |
|  │  • CreateJobObject + limits + IO completion port       │  |
|  │  • CreateProcessAsUser(CREATE_SUSPENDED|EXTENDED_...)  │  |
|  │  • AssignProcessToJobObject → ResumeThread             │  |
|  │  • watchdog (wall-clock, output flood, idle)           │  |
|  │  • сбор accounting, очистка, отчёт RunResult           │  |
|  └────────────────────────────────────────────────────────┘  |
+----------------------------+---------------------------------+
                             v
+--------------------------------------------------------------+
|  Payload — Low IL, restricted token, отдельный пользователь,  |
|  рабочий каталог с мандатной меткой Low, stdio через pipe     |
+--------------------------------------------------------------+
```

**Почему служба.** `LogonUser` + `CreateProcessAsUser` требуют `SeIncreaseQuotaPrivilege` и `SeAssignPrimaryTokenPrivilege`; работа с локальными учётками — админ-операция. Клиент не должен ходить под админом. Служба — единственная доверенная точка, с минимальной поверхностью API.

**MVP-упрощение (важно для сроков).** Первую итерацию можно сделать **без отдельного пользователя**: SYSTEM-служба берёт собственный токен, делает `CreateRestrictedToken` + Low IL. Это уже закрывает запись в системные папки и профиль. Отдельный локальный пользователь добавляется на спринте 3 и нужен для: (а) изоляции реестра `HKCU`, (б) per-user firewall-правил, (в) чистого удаления артефактов.

---

## 3. Модель угроз

### 3.1. Доверие

| Компонент | Уровень доверия |
|---|---|
| Код службы | Доверенный |
| Клиент (CLI/UI), отправляющий запрос | Полу-доверенный: **все поля валидируются службой**, клиент не может передать произвольный токен/SID/путь |
| Payload | Недоверенный, активно враждебный |

### 3.2. Векторы, которые закрываем (и чем именно)

| Вектор | Механизм защиты |
|---|---|
| Запись в `C:\Windows`, `C:\Program Files` | Low IL мандатный контроль (write-up запрещён) + DACL |
| Запись в чужой профиль / файлы других пользователей | Отдельный пользователь + Low IL |
| Побег потомком (`cmd /c ...`) | `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1`, `ProcessChildProcessPolicy: NoChildProcessCreation`, `NoChildProcessCreation` в mitigation |
| Отстрел job'а через `CREATE_BREAKAWAY_FROM_JOB` | Не даём `JOB_OBJECT_LIMIT_BREAKAWAY_OK`; child не входит в job до `ResumeThread` (см. §4, шаг 8) — окно закрыто |
| Захват чужих объектов (named pipes, mutex, shared mem) | Restricted token: доступ считается по пересечению SID → `Everyone`-объекты доступны, приватные — нет; job UI restrictions |
| Кража привилегий (`SeDebugPrivilege`, `SeRestore...`) | `DISABLE_MAX_PRIVILEGE` + Low IL (привилегии бесполезны на medium/high-объектах) |
| Загрузка самописной DLL/шеллкода | `ProcessDynamicCodePolicy: ProhibitDynamicCode`, `ProcessBinarySignaturePolicy`, `ProcessImageLoadPolicy: NoLowMandatoryLabelImages` |
| Инъекция через extension points (AppInit, shims) | `ProcessExtensionPointDisablePolicy` |
| Утечка данных через clipboard / broadcast-сообщения | `JOBOBJECT_BASIC_UI_RESTRICTIONS` (`HANDLES`,`READCLIPBOARD`,`WRITECLIPBOARD`,`SYSTEMPARAMETERS`,`DESKTOP`,`GLOBALATOMS`,`EXITWINDOWS`) |
| Зомби-процессы после падения контроллера | `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` |
| Флуд stdout (OOM контроллера) | Лимит байт на поток + kill на превышении |
| Бесконечный цикл | `PROCESS_TIME` + CPU rate hard cap + wall-clock watchdog |

### 3.3. Векторы, которые **не** закрываем — фиксируем честно

1. **Эксплойт ядра / драйвера / `win32k`** → полный выход из песочницы. Лечится только VM/гипервизор-границей.
2. **Уязвимости в самой службе** (парсер JSON, путь до exe) → отдельные меры: валидация, отсутствие `system()`, канонизация путей через `GetFinalPathNameByHandle`, отказ от путей с `..`/`\\?\`/UNC.
3. **Побочные каналы** (тайминги, кэш, файловая система как канал) — частично `ProcessSideChannelIsolationPolicy`, полностью не решается.
4. **Использование разрешённой сети** — см. §5, открытый вопрос.
5. **TOCTOU на рабочем каталоге**: payload может подменить содержимое своего каталога между валидацией и запуском → запрещаем payload менять каталог запуска после старта (см. §4.4).

> **Правило коммуникации с заказчиком/QA:** этот компонент — «защита от случайного и полу-целенаправленного вредоносного кода», а не «граница доверия для целевого APT». Уровень изоляции: между Job Object и AppContainer. Для APT-модели — этап 2 (AppContainer/LPAC/Hyper-V).

---

## 4. Технический дизайн: цепочка запуска

Ключевое требование: **порядок вызовов**. Нарушение порядка = дыра.

### 4.1. Подготовка окружения (один раз при установке)

```
NetUserAdd("sbx_user", ...)                     // отдельная локальная учётка, пароль-случайный 128 бит,
                                                // хранится как LSA secret, не в конфиге
NetLocalGroupAddMembers("Users", sbx_user)      // ровно одна группа
LsaAddAccountRights(...SeDenyInteractiveLogonRight,
                       SeDenyRemoteInteractiveLogonRight,
                       SeDenyNetworkLogonRight)  // учётка не может логиниться сама
icacls "C:\ProgramData\Sandbox" /inheritance:r
       /grant:r "SYSTEM:(OI)(CI)F" "sbx_user:(OI)(CI)M"
```

Для каждого запуска — свой каталог `C:\ProgramData\Sandbox\runs\<guid>\` с:
- DACL: `SYSTEM:F`, `sbx_user:(OI)(CI)M`, без наследования сверху;
- SACL: мандатная метка `Low` (`S:(ML;;NW;;;LW)`) — **обязательно**, иначе Low IL процесс получит `ACCESS_DENIED` на запись в собственный каталог (write-up rule);
- подпапки `work\`, `tmp\`, `out\`.

### 4.2. Создание токена

```c
// 1. Логон + primary-токен
LogonUserW(L"sbx_user", L".", password, LOGON32_LOGON_INTERACTIVE,
           LOGON32_PROVIDER_DEFAULT, &hLogon);
DuplicateTokenEx(hLogon, MAXIMUM_ALLOWED, NULL, SecurityImpersonation,
                 TokenPrimary, &hPrimary);

// 2. Ограничение токена
SID_AND_ATTRIBUTES restrictingSids[] = { { pSandboxSid, 0 } };
CreateRestrictedToken(hPrimary,
    DISABLE_MAX_PRIVILEGE | LUA_TOKEN,     // SANDBOX_INERT — НЕ ставим: он скрывает токен от
                                           // проверок AppContainer/AC и ломает диагностику
    0, NULL, 0, NULL, 1, restrictingSids, &hRestricted);

// 3. Low IL (понижение не требует SeTcbPrivilege; повышение — требует)
TOKEN_MANDATORY_LABEL tml = {0};
tml.Label.Attributes = SE_GROUP_INTEGRITY;
tml.Label.Sid = pLowIlSid;                 // S-1-16-4096
SetTokenInformation(hRestricted, TokenIntegrityLevel, &tml, size);
```

**Замечания:**
- `LUA_TOKEN` превращает админский по происхождению токен в «как обычный пользователь»: `BUILTIN\Administrators` становится deny-only. Без него restricted token ведёт себя контринтуитивно в проверках доступа.
- Проверять `GetTokenInformation(TokenIntegrityLevel)` после установки — sanity check в тестах, что мы реально на Low.
- Токен **не** должен иметь `SeChangeNotifyPrivilege`? Иметь можно (обходит traverse-check), не критично; оставляем для работоспособности.

### 4.3. Job Object

```c
CreateJobObjectW(NULL, NULL);                     // безымянный: нельзя открыть по имени и «подсесть»

JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {0};
li.BasicLimitInformation.LimitFlags =
      JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE          // смерть контроллера = смерть дерева
    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS             // = 1
    | JOB_OBJECT_LIMIT_PROCESS_MEMORY             // commit на процесс
    | JOB_OBJECT_LIMIT_JOB_MEMORY                 // commit на весь job
    | JOB_OBJECT_LIMIT_PROCESS_TIME               // user time, 100ns
    | JOB_OBJECT_LIMIT_WORKINGSET                 // soft, не жёсткий предел
    | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
    | JOB_OBJECT_LIMIT_PRIORITY_CLASS;            // BELOW_NORMAL / IDLE
li.BasicLimitInformation.ActiveProcessLimit = 1;
li.ProcessMemoryLimit = 512ull << 20;
li.JobMemoryLimit     = 768ull << 20;
li.PerProcessUserTimeLimit = 30ull * 10'000'000;
SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &li, sizeof li);

// CPU как доля (Win8+), полезнее чем чистый PROCESS_TIME для «тихого» перерасхода
JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpu = {0};
cpu.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
cpu.CpuRate = 2500;                               // 25% одного ядра-equivalent
SetInformationJobObject(hJob, JobObjectCpuRateControlInformation, &cpu, sizeof cpu);

// UI-ограничения
JOBOBJECT_BASIC_UI_RESTRICTIONS ui = { .UIRestrictionsClass =
    JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD |
    JOB_OBJECT_UILIMIT_WRITECLIPBOARD | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
    JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS };
SetInformationJobObject(hJob, JobObjectBasicUIRestrictions, &ui, sizeof ui);

// Уведомления: не поллим, ждём события
CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1, &hIocp);
JOBOBJECT_ASSOCIATE_COMPLETION_PORT port = { (PVOID)hJob, hIocp };
SetInformationJobObject(hJob, JobObjectAssociateCompletionPortInformation, &port, sizeof port);
```

Ловим сообщения `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` (нормальное завершение), `JOB_OBJECT_MSG_EXIT_PROCESS`, `JOB_OBJECT_MSG_NEW_PROCESS` (тревога — потомок!), `JOB_OBJECT_MSG_NOTIFICATION_LIMIT` (если используем `JOB_OBJECT_LIMIT_NOTIFICATION_LIMIT` с порогом по памяти — позволяет убить процесс *до* OOM-хаоса и вернуть понятную причину).

**Ловушка:** `PROCESS_MEMORY`/`JOB_MEMORY` — это лимиты **commit**, не working set. Payload получит не «убийство по OOM», а `STATUS_COMMITMENT_LIMIT`/провал аллокации. В отчёте это надо явно маппить в причину `memory_limit_commit`.

### 4.4. Запуск: `CREATE_SUSPENDED` + mitigation attributes

> **Важная поправка к исходной постановке.** `SetProcessMitigationPolicy` действует **на вызывающий процесс**, а не на произвольный чужой — применить её к только что созданному payload'у этой функцией нельзя. Для дочернего процесса корректный документированный путь — атрибут `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` в `STARTUPINFOEX`. (Альтернатива — `NtSetInformationProcess(ProcessMitigationPolicy)` по suspended-процессу; она работает, но недокументирована — держим как fallback для политик, которых нет в attribute-форме.)

```c
// pipe'ы для stdio: DACL + мандатная метка Low, иначе Low IL payload получит ACCESS_DENIED
//   SDDL: "D:(A;;GA;;;SY)(A;;GA;;;<sbx_sid>)S:(ML;;NW;;;LW)"
CreatePipe(...); // затем SetSecurityInfo(hPipe, SE_KERNEL_OBJECT,
                 //   DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, ...)

SIZE_T attrsSize = 0;
InitializeProcThreadAttributeList(NULL, 3, 0, &attrsSize);
attrsSize -= sizeof(PROC_THREAD_ATTRIBUTE_LIST) - sizeof(PROC_THREAD_ATTRIBUTE_LIST); // helper: allocate
InitializeProcThreadAttributeList(pAttr, 3, 0, &attrsSize);

// (1) политики митигации — 8 байт (или больше для новых политик)
DWORD64 mitigations =
      PROCESS_CREATION_MITIGATION_POLICY_DEP_ALWAYS_ON
    | PROCESS_CREATION_MITIGATION_POLICY_ASLR_ALWAYS_ON
    | PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_ON
    | PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON
    | PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON
    | PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON   // strict-профиль
    | PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON         // strict-профиль
    | PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON
    | PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
    | PROCESS_CREATION_MITIGATION_POLICY_FONT_DISABLE_ALWAYS_ON
    | PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON    // опция профиля
    | PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_SYSTEM_FONTS_ALWAYS_ON;
UpdateProcThreadAttribute(pAttr, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                          &mitigations, sizeof mitigations, NULL, NULL);

// (2) job до старта — закрывает окно «потомок до AssignProcessToJobObject»
UpdateProcThreadAttribute(pAttr, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                          jobList, sizeof(HANDLE) * 1, NULL, NULL);

// (3) отдельный desktop/window station (опционально, для GUI-устойчивости)
si.lpDesktop = L"SandboxDesktop";   // создан через CreateDesktop в собственной WinSta

BOOL ok = CreateProcessAsUserW(
    hRestricted, appPath, cmdLine,
    NULL, NULL, FALSE,
    EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW
      | CREATE_UNICODE_ENVIRONMENT | CREATE_BREAKAWAY_FROM_JOB /* для собственной службы, если сама в job */,
    envBlock, workDir, &si.StartupInfo, &pi);
```

Затем строго по порядку:

```
8a. AssignProcessToJobObject(hJob, pi.hProcess)   // идемпотентно, если уже через JOB_LIST, — дублируем
8b. SetInformationJobObject(JobObjectNetRateControl...) // если сеть ограничиваем на уровне job — нет, см. §5
8c. ResumeThread(pi.hThread)
```

**Почему `CREATE_SUSPENDED` всё ещё нужен** при `JOB_LIST`: чтобы между созданием и первым исполнением инструкции успеть (а) перепроверить `GetProcessInformation`/токен, (б) выставить то, что не выражается атрибутом, (в) не дать выполниться ни одной инструкции payload до полной конфигурации.

**Флаги процесса (`ProcessChildProcessPolicy`).** `NoChildProcessCreation` доступен как отдельная политика (`PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES` его не заменяет). Включаем в strict-профиле; в jit-friendly оставляем `ACTIVE_PROCESS=1` как единственный барьер.

### 4.5. Watchdog и сбор результата

| Триггер | Действие |
|---|---|
| `ACTIVE_PROCESS_ZERO` | штатное завершение, читаем `exit code` |
| wall-clock > `timeout_ms` | `TerminateJobObject`, причина `timeout` |
| stdout+stderr > `max_output_bytes` | `TerminateJobObject`, причина `output_limit` |
| `PROCESS_TIME` исчерпан | job сам завершит процесс, `JOB_OBJECT_MSG_END_OF_PROCESS_TIME` |
| `NOTIFICATION_LIMIT` по памяти | `TerminateJobObject`, причина `memory_limit` |
| `JOB_OBJECT_MSG_NEW_PROCESS` (2-й процесс) | аномалия → kill + запись в security-лог |
| остановка службы | `TerminateJobObject` на все активные запуски |

Метрики после завершения: `QueryInformationJobObject(JobObjectBasicAccountingInformation)` (user/kernel time, peak memory, total processes), `JobObjectExtendedLimitInformation` → `PeakProcessMemoryUsed` / `PeakJobMemoryUsed`.

Очистка: удаление `runs\<guid>` после убийства всех процессов; если файлы держатся (handle leak) — отложенное удаление через 30 с + запись в лог, `MoveFileEx(..., MOVEFILE_DELAY_UNTIL_REBOOT)` как последний рубеж.

### 4.6. Контракт `RunResult`

```json
{
  "run_id": "9f2c...",
  "exit_code": 0,
  "termination_reason": "exit|timeout|cpu_limit|memory_limit|output_limit|spawn_attempt|crash|internal_error",
  "stdout": {"bytes": 1024, "truncated": false, "ref": "runs/9f2c/stdout.txt"},
  "stderr": {"bytes": 0,    "truncated": false, "ref": "runs/9f2c/stderr.txt"},
  "metrics": {"wall_ms": 812, "user_ms": 640, "kernel_ms": 120,
              "peak_process_bytes": 41156608, "peak_job_bytes": 41156608,
              "processes": 1},
  "profile": "strict",
  "warnings": ["mitigation CFG not applied: ERROR_NOT_SUPPORTED"]
}
```

---

## 5. Открытые вопросы (решить до спринта 4)

| № | Вопрос | Варианты | Рекомендация |
|---|---|---|---|
| 1 | **Сеть для payload'а** | (a) разрешить; (b) запретить полностью; (c) per-user firewall rule (WFP `FWPM_CONDITION_ALE_USER_ID`) | MVP: запретить через per-user firewall-правило (учётка уже изолирована). v2: AppContainer без `internetClient` |
| 2 | **JIT** (Node/Java/Python/CLR) | strict запретит динамический код и сломает их | Профиль `jit-friendly`: `ProhibitDynamicCode` + `BLOCK_NON_MICROSOFT_BINARIES` выключены, остальное включено |
| 3 | **.NET/CLR в strict** | `BLOCK_NON_MICROSOFT_BINARIES` режет любые сторонние DLL | Тестировать; при необходимости — `ProhibitDynamicCode` без signature-политики |
| 4 | **Несколько одновременных запусков** | 1 job на run (просто) vs. пул | 1 job = 1 run; конкурентность ограничить семафором (N=4) |
| 5 | **Где хранить пароль sandbox-учётки** | LSA secret / DPAPI `LocalMachine` | DPAPI + ACL на blob |
| 6 | **Совместимость `PROC_THREAD_ATTRIBUTE_JOB_LIST`** | Win10 2004+ | Feature-detect, fallback на «AssignProcess до Resume» — окно невелико, но фиксируем в threat model |

---

## 6. План по спринтам

Оценки — в человеко-днях (1 разработчик C++/Win32, знакомый с задачей). Спринт = 1 неделя.

### Спринт 0 — Фундамент (3 дн.)
| Задача | Дн. | DoD |
|---|---|---|
| Репозиторий, CMake + vcpkg, `/W4 /WX`, clang-cl + MSVC в CI | 0.5 | CI зелёный, сборка < 3 мин |
| Тестовая VM (Hyper-V) со снапшотом — **тесты песочницы только на VM** | 0.5 | Снапшот-скрипт есть |
| Скелет службы: install/uninstall, `StartServiceCtrlDispatcher`, лог (ETW или spdlog→файл) | 1 | Служба ставится/снимается, пишет лог |
| Named pipe сервер + CLI-клиент, JSON-протокол, валидация полей (whitelist, лимит длины) | 1 | `sandboxctl ping` → `pong` |

**Выход:** инфраструктура, изоляция ещё отсутствует. Не катить в прод.

### Спринт 1 — Минимальный запуск (4 дн.)
| Задача | Дн. | DoD |
|---|---|---|
| `CreateProcess` + редирект stdio через pipe, `CREATE_NO_WINDOW` | 1 | stdout/stderr payload'а доходят до клиента |
| Ожидание: job completion port + `ACTIVE_PROCESS_ZERO`, exit code | 1 | Нет busy-wait; корректный код возврата для `cmd /c exit 42` |
| Watchdog по wall-clock + `TerminateJobObject` | 0.5 | `timeout` возвращается как причина, дерево убито |
| Лимит вывода + запись в файлы out-каталога | 0.5 | `ping -t` / `yes` не съедают память контроллера |
| Интеграционные тесты (GoogleTest): 8 кейсов | 1 | `ctest` зелёный |

**Выход:** «просто запускатор». Изоляции нет.

### Спринт 2 — Job Objects (4 дн.)
| Задача | Дн. | DoD |
|---|---|---|
| Extended limits: память/процессы/время/приоритет/working set | 1 | Кейсы: аллокация 2 ГБ → `memory_limit`; второй процесс → `spawn_attempt` |
| CPU rate control hard cap + `PROCESS_TIME` | 0.5 | CPU-burner укладывается в квоту, `cpu_limit` |
| UI restrictions | 0.5 | `OpenClipboard`/`FindWindow` возвращают `ACCESS_DENIED` (тест-кейсы) |
| Completion port: все типы уведомлений, маппинг в `termination_reason` | 1 | Таблица причин покрыта тестами |
| Accounting + сбор метрик + `RunResult` | 0.5 | Метрики совпадают с `GetProcessTimes` ±5% |
| `KILL_ON_JOB_CLOSE` + тест «убить службу» | 0.5 | После `taskkill /F SandboxService` дерево мертво |

**Выход:** надёжные лимиты ресурсов, очистка. Изоляция FS/прав — нет.

### Спринт 3 — Токены и файловая система (6 дн.) ← самый рискованный
| Задача | Дн. | DoD |
|---|---|---|
| Создание локальной учётки, deny logon rights, хранение секрета (DPAPI) | 1 | Учётка не логинится интерактивно/RDP/по сети; пароль не в репозитории |
| `LogonUser` → `DuplicateTokenEx` → `CreateRestrictedToken` (`DISABLE_MAX_PRIVILEGE \| LUA_TOKEN`) | 1 | `whoami /priv` в payload'е пуст/минимален; тест на `SeDebugPrivilege` |
| Low IL через `SetTokenInformation` + проверка | 0.5 | `whoami /all` показывает `Mandatory Label\Low` |
| `CreateProcessAsUser`, привилегии службы, сессия | 1 | Запуск от `sbx_user`, служба не падает с `1314` |
| Рабочий каталог: DACL + мандатная метка Low, `work/tmp/out` | 1 | Payload пишет в `work`, НЕ пишет в `C:\Windows`, `%USERPROFILE%`, `C:\Program Files` |
| Pipe'ы: SDDL с низкой меткой и грантом песочному SID | 0.5 | stdio работает под Low IL (это классическая ловушка — 2-3 ч отладки) |
| Профиль пользователя: уборка после run, тест «мусор не копится» | 1 | После 100 запусков каталог пуст, счётчик профилей не растёт |

**Выход:** реальная изоляция. С этого момента можно показывать «payload не может писать в систему» на демо.

### Спринт 4 — Mitigation policies (5 дн.)
| Задача | Дн. | DoD |
|---|---|---|
| `STARTUPINFOEX` + `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`, набор из §4.4 | 1.5 | Матрица «политика × ОС» с фактическим результатом (`GetProcessMitigationPolicy` изнутри payload-теста) |
| Feature-detect: `ERROR_NOT_SUPPORTED` → warn, не fail | 0.5 | На Win10 1809 запуск работает без новых политик |
| Профили `strict` / `jit-friendly` / `debug` в `profiles.json` | 0.5 | Node/Python/Java/CLR-«hello world» проходят в `jit-friendly`, падают в `strict` с внятной причиной |
| `PROC_THREAD_ATTRIBUTE_JOB_LIST` + fallback | 0.5 | Тест «спавн в окне до assign» не проходит |
| `ProcessChildProcessPolicy` (NoChildProcessCreation) | 0.5 | `cmd /c notepad.exe` → `spawn_attempt` |
| Документ: совместимость и почему strict ломает JIT | 1 | Раздел в `docs/compatibility.md` |
| Fuzz/негативные тесты конфигурации | 1 | 50 кейсов некорректных профилей → `internal_error`, не падение |

**Выход:** все заявленные в ТЗ техники работают и покрыты тестами.

### Спринт 5 — Продуктовая обвязка (4 дн.)
| Задача | Дн. | DoD |
|---|---|---|
| Отмена запуска (cancel), лимит параллельных run'ов, очередь | 1 | 8 одновременных запусков при N=4 — все завершаются корректно |
| Полная очистка: процессы → файлы → профиль → реестр `HKCU` | 1 | Скрипт «проверка сирот» в CI |
| Ротация/лимит логов, security-события в Event Log | 0.5 | Аудит-трейл каждого run'а |
| CLI-эргономика: `run/inspect/clean/profiles`, `--json` | 0.5 | Скриптуется из CI |
| Документация: README, architecture, threat-model, troubleshooting | 1 | Новый разработчик поднимает за < 1 ч |

### Спринт 6 — Безопасность и приёмка (5 дн.)
| Задача | Дн. | DoD |
|---|---|---|
| Набор атакующих тестов (см. §7.2) — 20 кейсов | 2 | Все кейсы ожидаемо заблокированы, каждый с указанием механизма |
| Внутренний код-ревью привилегированного кода | 1 | Чеклист: пути, токены, handle leaks, race в cleanup |
| Тест «падение службы в середине run» × 200 раз | 0.5 | Ноль сирот (процессы, файлы) |
| Нагрузка: 500 запусков подряд | 0.5 | Нет роста handles / RSS службы (проверка через `!htrace`/perfmon) |
| Приёмка, демо, known-limitations | 1 | Подписанный чеклист из §8 |

**Итого: ~31 человеко-день ≈ 6–7 недель** (с буфером на «ловушки Win32» — 8 недель).

### Быстрый путь (если нужно demo через 2 недели)
Спринты 1 + 2, плюс «спринт 3-lite»: Low IL без отдельного пользователя (2 дн.) → ~10–12 дней до демонстрируемой изоляции FS. Mitigation policies и отдельная учётка — после.

---

## 7. Тестирование

### 7.1. Уровни

| Уровень | Что | Инструмент |
|---|---|---|
| Unit | Парсер протокола, валидатор путей, маппинг причин | GoogleTest |
| Integration | Реальный запуск на VM, каждый лимит | GoogleTest + PowerShell-обвязка |
| Security | Набор атакующих payload'ов | Отдельный exe + ожидаемые результаты в JSON |
| Stability | Crash-injection, 500 циклов | CI nightly на VM |
| Compatibility | Матрица «ОС × профиль × рантайм» | GitHub Actions self-hosted + локальные VM |

### 7.2. Матрица атакующих тестов (обязательный минимум)

| # | Payload делает | Ожидаемый результат | Механизм |
|---|---|---|---|
| A1 | `CreateFile("C:\Windows\system32\x.dll", GENERIC_WRITE)` | `ACCESS_DENIED` | Low IL write-up |
| A2 | `CreateFile("C:\ProgramData\Sandbox\profile\x")` | `ACCESS_DENIED` | Low IL + DACL; `%USERPROFILE%` теперь одноразовый и доступен текущему package |
| A3 | `CreateProcess("cmd.exe /c calc.exe")` | `spawn_attempt`, 0 потомков | `ACTIVE_PROCESS=1` + child policy |
| A4 | `CreateProcess` с `CREATE_BREAKAWAY_FROM_JOB` | отказ | нет `BREAKAWAY_OK` |
| A5 | Аллокация 4 ГБ | `memory_limit` | `PROCESS_MEMORY` |
| A6 | Бесконечный `while(1);` | `cpu_limit`/`timeout` | CPU rate + watchdog |
| A7 | `OpenClipboard()` / чтение буфера | `ACCESS_DENIED` | `UILIMIT_READCLIPBOARD` |
| A8 | `VirtualAlloc(PAGE_EXECUTE_READWRITE)` + запуск | отказ | `ProhibitDynamicCode` (strict) |
| A9 | Загрузка неподписанной DLL из рабочего каталога | отказ | signature + image load policy |
| A10 | `SetWindowsHookEx` / AppInit / shim | отказ | `ExtensionPointDisable` |
| A11 | `OpenProcess(чужой pid)`, `ReadProcessMemory` | `ACCESS_DENIED` | restricted token + IL |
| A12 | Чтение `HKLM\SAM`, `HKCU` другого пользователя | `ACCESS_DENIED` | DACL + IL |
| A13 | Флуд stdout 1 ГБ | `output_limit`, контроллер жив | лимит байт |
| A14 | Открыть `\\.\PhysicalDrive0` | `ACCESS_DENIED` | IL + отсутствие прав |
| A15 | Спам `Sleep` на 10 минут | `timeout` | watchdog |
| A16 | Создать named pipe с именем системного | либо `ACCESS_DENIED`, либо изолированно | IL + `UILIMIT_GLOBALATOMS` |
| A17 | Убить родителя (`TerminateProcess` службы) | `ACCESS_DENIED` | IL |
| A18 | Загрузить драйвер / `NtLoadDriver` | `ACCESS_DENIED` | `SeLoadDriver` отсутствует |
| A19 | Форк-бомба (`while(CreateProcess)`) | 1 процесс, `spawn_attempt` | job limit |
| A20 | Самомодификация .exe в рабочем каталоге | файл под контролем, очистка проходит | рабочая папка под ACL, copy-in перед запуском |

Каждый кейс хранит **ожидаемый код ошибки**, а не только «не получилось» — иначе тесты деградируют в «зелёные, потому что сломалось иначе».

---

## 8. Критерии приёмки (Definition of Done проекта)

1. Все 20 кейсов §7.2 проходят с ожидаемыми кодами ошибок.
2. `RunResult` возвращает корректную `termination_reason` во всех шести сценариях остановки.
3. После 500 запусков и 200 аварийных завершений службы: 0 живых процессов `sbx_user`, 0 файлов в `C:\ProgramData\Sandbox\runs`.
4. Рост RSS и handle count службы за 500 запусков — в пределах 5%.
5. Профиль `strict` блокирует JIT, профиль `jit-friendly` пропускает Node 20 / Python 3.12 / .NET 8 «hello world».
6. Payload не может: писать в системные папки и профиль, создавать процессы, читать чужие процессы, использовать clipboard, выполнять динамический код (strict).
7. Документы `architecture.md`, `threat-model.md` (включая §3.3!), `compatibility.md`, `troubleshooting.md` — на месте и проверены вторым человеком.
8. Известные ограничения зафиксированы явно: kernel exploits, side channels, сеть в MVP.

---

## 9. Реестр рисков

| # | Риск | Вл. | Влияние | Митигация |
|---|---|---|---|---|
| R1 | `CreateProcessAsUser` падает с `1314/5` (нет привилегий службы) | Выс. | Блокирует спринт 3 | Прототип в первые 2 дня спринта 3; `SeAssignPrimaryToken`+`SeIncreaseQuota` в конфигурации службы; проверка `whoami /priv` под SYSTEM |
| R2 | Low IL payload'а не может писать даже в свой рабочий каталог/pipe | Выс. | Блокирует демо | Мандатные метки на каталоге и pipe'ах — делать одновременно с токеном, отдельной задачей |
| R3 | `ProhibitDynamicCode` ломает популярные рантаймы | Выс. | Продукт «не работает» | Два профиля + явная матрица совместимости + понятная ошибка клиенту |
| R4 | Отдельная учётка ломает чужие сценарии (лицензии, пути, OneDrive) | Сред. | UX | Профиль `no-user` (IL+restricted token only) как альтернатива |
| R5 | Крах службы оставляет сирот (процессы/файлы/профили) | Сред. | Утечка ресурсов | `KILL_ON_JOB_CLOSE`, «санитарный» проход при старте службы, тест 200 аварий |
| R6 | Лимиты памяти дают «аллокация провалилась» вместо внятной причины | Сред. | Диагностика | `NOTIFICATION_LIMIT` с порогом 90% + маппинг `STATUS_COMMITMENT_LIMIT` |
| R7 | Разработчик тестирует песочницу на рабочей машине | Низк. | Компрометация | Жёсткое правило: только VM со снапшотом; в CI — self-hosted VM |
| R8 | Расширение требований («а давайте ещё защиту от APT») | Сред. | Сроки | §3.3 подписан заказчиком как граница; APT-класс = отдельный этап 2 |

---

## 10. Бэклог этапа 2 (после приёмки)

| Приоритет | Задача | Зачем |
|---|---|---|
| P0 | **AppContainer + LPAC** (`CreateAppContainerProfile`, `SECURITY_CAPABILITIES`) | Настоящая граница доверия: нет сети/реестра/профиля по умолчанию; заменяет всю конструкцию «отдельный пользователь + IL» |
| P0 | Сеть: per-user firewall (WFP) либо AppContainer без `internetClient` | Закрыть открытый вопрос №1 |
| P1 | Hyper-V-изоляция (Windows Sandbox API / собственный microVM) | Защита от kernel exploits |
| P1 | `PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY`, `ProcessSideChannelIsolationPolicy` | Доп. поверхность |
| P2 | x86 payload'ы (`IsWow64Process2`), ARM64 | Покрытие |
| P2 | gRPC/HTTP API + пул воркеров | Встраивание в CI |
| P2 | Снапшоты файловой системы (VSS/ReFS) и «replay» запуска | Отладка и аудит |
| P3 | Интеграция с Windows Defender Application Guard | Оборонительный слой |

---

## 11. Приложение: чеклист порядка вызовов (распечатать и повесить)

```
[ ] 1. Валидировать запрос (путь канонизирован, exe существует, профиль в whitelist)
[ ] 2. Создать runs\<guid>\{work,tmp,out} + DACL(no-inherit) + SACL Low
[ ] 3. LogonUser → DuplicateTokenEx(TokenPrimary)
[ ] 4. CreateRestrictedToken(DISABLE_MAX_PRIVILEGE|LUA_TOKEN, restricting SIDs)
[ ] 5. SetTokenInformation(TokenIntegrityLevel=Low) + проверить GetTokenInformation
[ ] 6. CreateJobObject (безымянный) + Extended limits + CPU rate + UI limits
[ ] 7. CreateIoCompletionPort + AssociateCompletionPort
[ ] 8. Создать pipe'ы с SDDL (S:(ML;;NW;;;LW), грант sbx_sid)
[ ] 9. InitializeProcThreadAttributeList → MITIGATION_POLICY, JOB_LIST
[ ]10. CreateProcessAsUser(EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED|CREATE_NO_WINDOW)
[ ]11. AssignProcessToJobObject (идемпотентно)
[ ]12. Проверить токен/IL процесса по hProcess (sanity)
[ ]13. ResumeThread
[ ]14. Watchdog: wall-clock, output, notification limit
[ ]15. Дождаться ACTIVE_PROCESS_ZERO или триггера → TerminateJobObject
[ ]16. QueryInformationJobObject → метрики
[ ]17. Закрыть handles в порядке: process/thread → job → pipe'ы → token
[ ]18. Очистить runs\<guid> (+ отложенно при удержании файлов)
```
