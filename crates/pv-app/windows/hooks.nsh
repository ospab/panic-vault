; Registers a Scheduled Task that lets the non-elevated GUI run the raw-device
; helper (pv-mount.exe) elevated WITHOUT a UAC prompt on every use.
;
; Why this lives in the installer, not the app: registering a task that runs
; elevated is itself a privileged operation. An unprivileged GUI could only
; create one by raising the very prompt we are trying to remove. The installer
; already runs elevated (installMode perMachine), so the user consents once — to
; the install — and never again per raw mount.
;
; The task carries no trigger; it exists solely to be started on demand by the
; GUI via  schtasks /Run /TN "Panic Vault Elevated Helper".
;
; The helper (pv-mount.exe) needs raw block access to \\.\PhysicalDriveX, which
; requires administrator rights; everything file-based in the GUI stays
; unprivileged.

!macro NSIS_HOOK_POSTINSTALL
  ; The task below runs pv-mount.exe from $INSTDIR with administrator rights, and
  ; the helper trusts pv-app.exe only because it sits in the same folder. Both hold
  ; only if ordinary users cannot write to $INSTDIR. Program Files is protected,
  ; but a folder chosen elsewhere (for example D:\Panic Vault) inherits the drive
  ; root's ACL, where Authenticated Users have Modify: anyone could then replace
  ; pv-mount.exe and get it started elevated. So the folder gets its own ACL:
  ; full control for Administrators and SYSTEM, read and execute for Users.
  ; Children pick it up through inheritance.
  DetailPrint "Restricting write access to the installation folder..."
  nsExec::ExecToLog 'icacls "$INSTDIR" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /Q'
  Pop $R6

  ; Tauri drops bundled resources under $INSTDIR\resources, but the task points at
  ; $INSTDIR\pv-mount.exe, so copy the helper up beside the app. CopyFiles takes a
  ; target DIRECTORY (not a file path) as destination.
  ${If} ${FileExists} "$INSTDIR\resources\pv-mount.exe"
    DetailPrint "Placing pv-mount.exe next to the app..."
    CopyFiles /SILENT "$INSTDIR\resources\pv-mount.exe" "$INSTDIR"
  ${Else}
    DetailPrint "WARNING: resources\pv-mount.exe is missing; raw-flash mounting will not work."
  ${EndIf}

  ${If} ${FileExists} "$INSTDIR\resources\pv-nbd-serve.exe"
    DetailPrint "Placing pv-nbd-serve.exe next to the app..."
    CopyFiles /SILENT "$INSTDIR\resources\pv-nbd-serve.exe" "$INSTDIR"
  ${EndIf}

  ; WNBD (Windows Network Block Device): bundled so users do not have to install it
  ; separately. Tauri may place resources either in $INSTDIR or $INSTDIR\resources;
  ; the helper looks for $INSTDIR\wnbd\wnbd-client.exe, so normalise the location.
  ${If} ${FileExists} "$INSTDIR\resources\wnbd\wnbd-client.exe"
    CreateDirectory "$INSTDIR\wnbd"
    CopyFiles /SILENT "$INSTDIR\resources\wnbd\*.*" "$INSTDIR\wnbd"
  ${EndIf}

  ; Install the driver only if no WNBD driver is present yet (e.g. from Ceph for
  ; Windows); remember that we installed it so the uninstaller removes only its own.
  ClearErrors
  ReadRegStr $R2 HKLM "SYSTEM\CurrentControlSet\Services\wnbd" "ImagePath"
  ${If} ${Errors}
  ${AndIf} ${FileExists} "$INSTDIR\wnbd\wnbd.inf"
    DetailPrint "Installing the WNBD driver..."
    nsExec::ExecToLog '"$INSTDIR\wnbd\wnbd-client.exe" install-driver "$INSTDIR\wnbd\wnbd.inf"'
    Pop $R3
    ${If} $R3 == 0
      WriteRegDWORD HKLM "Software\ospab\PanicVault" "InstalledWnbd" 1
      DetailPrint "WNBD driver installed."
    ${Else}
      DetailPrint "WNBD driver installation failed (exit $R3); mounting as a drive will be unavailable."
    ${EndIf}
  ${Else}
    DetailPrint "WNBD driver is already installed."
  ${EndIf}

  ; A drive letter created by an elevated process lives in that elevated token's
  ; session, and the non-elevated Explorer (and the non-elevated GUI) do not see
  ; it. Since the raw-flash helper runs elevated, its Z: would be invisible.
  ; EnableLinkedConnections=1 shares drive letters between the elevated and
  ; non-elevated tokens of the same user's linked logon (takes effect after a
  ; reboot). The installer is already elevated, so it can write HKLM here.
  DetailPrint "Enabling linked connections (so elevated mounts appear in Explorer)..."
  nsExec::ExecToLog `reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLinkedConnections /t REG_DWORD /d 1 /f`

  ; Registered through PowerShell's ScheduledTasks module rather than
  ; `schtasks /XML`: generating XML from NSIS emits a BOM that schtasks rejects
  ; ("The task XML is malformed"). The cmdlets take the settings as arguments,
  ; so nothing is written to disk and there is no encoding to get wrong.
  ;
  ; The command is delimited with backticks (NSIS's third quote char) so both
  ; PowerShell single quotes and the shell's double quotes appear literally.
  ; $$ is an escaped literal dollar for PowerShell variables.
  ;
  ; The helper is invoked as:  pv-mount.exe elevated
  ; It then waits on a named pipe for the GUI's request (see pv-mount/src/ipc.rs);
  ; nothing is passed through files. The principal is the SID S-1-5-32-545
  ; (BUILTIN\Users) so a per-machine install serves every account, not only the
  ; installing user; the SID is used because the group name is localized.
  DetailPrint "Registering the Panic Vault elevated helper task..."
  nsExec::ExecToLog `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$act = New-ScheduledTaskAction -Execute '$INSTDIR\pv-mount.exe' -Argument 'elevated'; $$prn = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Highest; $$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances Parallel; Register-ScheduledTask -TaskName 'Panic Vault Elevated Helper' -Action $$act -Principal $$prn -Settings $$set -Force | Out-Null"`
  Pop $R0

  ${If} $R0 == 0
    ; Registering the task is not enough. The principal decides WHO THE TASK RUNS
    ; AS; the task's security descriptor decides WHO MAY START IT — and they are
    ; not the same. A task created by an elevated installer defaults to a DACL
    ; granting execution to Administrators only, so the unprivileged GUI would get
    ;   schtasks /Run -> ERROR: Access is denied
    ; and be forced to prompt every time. Register-ScheduledTask cannot set a
    ; descriptor, so this goes through the Task Scheduler COM object.
    ; GA for Administrators (BA) and SYSTEM (SY); GR+GX (read+execute) for
    ; BUILTIN\Users (BU) — which is what lets a normal user start it unelevated.
    DetailPrint "Granting users permission to start the helper task..."
    nsExec::ExecToLog `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$svc = New-Object -ComObject Schedule.Service; $$svc.Connect(); $$t = $$svc.GetFolder('\').GetTask('Panic Vault Elevated Helper'); $$t.SetSecurityDescriptor('D:(A;;GA;;;BA)(A;;GA;;;SY)(A;;GRGX;;;BU)', 0)"`
    Pop $R1
    ${If} $R1 == 0
      DetailPrint "Helper task registered; raw-flash mounting will not ask for consent."
    ${Else}
      DetailPrint "Task registered but its permissions could not be set (exit $R1)."
      DetailPrint "Raw-flash operations will ask for consent each time."
    ${EndIf}
  ${Else}
    ; Not fatal: the app still works for file-based vaults; only raw-flash
    ; operations fall back to a per-use elevation prompt.
    DetailPrint "Could not register the helper task (exit $R0)."
    DetailPrint "Panic Vault still works; raw-flash operations will ask for consent."
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Leaving the task behind would point it at a deleted executable, and
  ; `schtasks /Run` reports success for merely accepting such a request — the
  ; app would then wait on a helper that never starts.
  DetailPrint "Removing the Panic Vault elevated helper task..."
  nsExec::ExecToLog 'schtasks.exe /Delete /TN "Panic Vault Elevated Helper" /F'
  Pop $R0

  ; Remove the WNBD driver only if this installer put it there.
  ReadRegDWORD $R4 HKLM "Software\ospab\PanicVault" "InstalledWnbd"
  ${If} $R4 == 1
  ${AndIf} ${FileExists} "$INSTDIR\wnbd\wnbd-client.exe"
    DetailPrint "Removing the WNBD driver..."
    nsExec::ExecToLog '"$INSTDIR\wnbd\wnbd-client.exe" uninstall-driver'
    Pop $R5
    DeleteRegValue HKLM "Software\ospab\PanicVault" "InstalledWnbd"
  ${EndIf}
  RMDir /r "$INSTDIR\wnbd"

  ; Copied up by the install hook, so the uninstaller has no record of it.
  Delete "$INSTDIR\pv-mount.exe"
  Delete "$INSTDIR\pv-nbd-serve.exe"
!macroend
