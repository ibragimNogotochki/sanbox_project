# Troubleshooting

## GUI показывает «Служба: офлайн»

1. Запустите `SandboxService.exe --start` от администратора и нажмите «Проверить службу».
2. Обычный пользователь должен входить в `SandboxRunnerClients`; после добавления перелогиньтесь.
3. `sandboxgui.exe` и `sandbox.dll` должны находиться рядом. GUI не использует Linux/local backend.
4. Если окно запускается, но кнопка «Запустить» недоступна, проверьте статус службы; GUI не запускает payload напрямую.

## `sandboxctl ping` не отвечает

1. Запустите `SandboxService.exe --start` от администратора.
2. Проверьте `Get-Service SandboxRunner` и `C:\ProgramData\Sandbox\sandbox.log`.
3. Если служба не стартует, выполните `SandboxService.exe --setup` и убедитесь, что `profiles.json` существует в `C:\ProgramData\Sandbox`.
4. Обычный пользователь должен быть в группе `SandboxRunnerClients`; после добавления перелогиньтесь, чтобы обновить токен.

## `CreateProcessAsUser`: 1314 / 5

- Служба должна работать как LocalSystem; `--console` от обычного пользователя не заменяет SCM-службу.
- Проверьте `SeAssignPrimaryTokenPrivilege` и `SeIncreaseQuotaPrivilege` у службы.
- `--setup` должен выдать `SeBatchLogonRight` учётке `sbx_user`; интерактивный/RDP/сетевой вход намеренно запрещён.
- `allow_system_token=true` — только явный fallback LocalSystem; он не заменяет отдельную учётку для production.

## `ACCESS_DENIED` на работе с `work`/pipe

- `work/tmp/out` и pipe должны иметь Low SACL. Проверьте ACL на `C:\ProgramData\Sandbox\runs\<UUID>` во время запуска (каталог удаляется после завершения).
- Родитель `runs` должен давать sandbox SID только traverse, а per-run каталог — modify без наследования сверху.
- Если payload пытается писать в `%USERPROFILE%`, это ожидаемый отказ: профиль намеренно защищён.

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

Сеть не блокируется автоматически. В VM можно выполнить:

```powershell
.\scripts\configure-firewall.ps1 -Identity sbx_user
```

Проверьте правило в Windows Firewall и протестируйте outbound-доступ из payload. Для гарантированной границы нужен WFP/AppContainer/VM; скрипт не вызывается службой автоматически.

## Linux

`--local` на Linux запускает обычные процессы с `fork/exec`, process group и `setrlimit`. Это только development backend: нет Low IL, Job Object, отдельного пользователя и реальной изоляции. Не запускайте недоверенный код.
