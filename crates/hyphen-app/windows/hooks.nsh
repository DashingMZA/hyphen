; Hyphen: NSIS installer hooks (bundle.windows.nsis.installerHooks).
; The app writes its own per-user start value (src/autostart.rs: RUN_SUBKEY, RUN_VALUE);
; the uninstaller removes it so Windows does not try to start a deleted program.
; If an update reinstall runs this too, the relaunched app writes the value back
; at start (autostart is reconciled from config.toml).

!macro NSIS_HOOK_PREUNINSTALL
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Hyphen"
!macroend

; Firewall rule (docs/installation.md §3): inbound UDP for this program only,
; Private + Domain profiles, local subnet only. The install itself is per-user
; and unelevated, so the rule is added through one UAC prompt, and only when no
; inbound allow rule already names this exact program (updates never prompt again).
; Silent installs (/S, managed deployment) skip it: IT deploys the rule by GPO/Intune.
; Declining the prompt is not an error: the guide's manual command still applies.
;
; The strings use backtick delimiters so they can hold both " and ' (NSIS has no
; doubled-quote escape). $$_ is PowerShell's $_. Exit code: 0 = rule present, 1 = absent.
; windows/hook-test.nsi runs these exact strings (see tests/conf.rs).
!define HYPHEN_FW_CHECK_EXE "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
!define HYPHEN_FW_CHECK `"${HYPHEN_FW_CHECK_EXE}" -NoProfile -NonInteractive -Command "if (Get-NetFirewallApplicationFilter -Program '$INSTDIR\hyphen-app.exe' -ErrorAction SilentlyContinue | Get-NetFirewallRule | Where-Object { $$_.Direction -eq 'Inbound' -and $$_.Action -eq 'Allow' }) { exit 0 } else { exit 1 }"`
!define HYPHEN_FW_ADD_ARGS `advfirewall firewall add rule name="Hyphen" dir=in action=allow protocol=UDP program="$INSTDIR\hyphen-app.exe" profile=private,domain remoteip=localsubnet`

!macro NSIS_HOOK_POSTINSTALL
  ${IfNot} ${Silent}
    nsExec::ExecToStack `${HYPHEN_FW_CHECK}`
    Pop $0
    Pop $1
    ${If} $0 != 0
      DetailPrint "Ajout de la règle de pare-feu Hyphen (autorisation administrateur demandée)"
      ExecShellWait "runas" "$SYSDIR\netsh.exe" `${HYPHEN_FW_ADD_ARGS}` SW_HIDE
    ${EndIf}
  ${EndIf}
!macroend
