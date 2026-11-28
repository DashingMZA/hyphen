; Share My Glue: NSIS installer hooks (bundle.windows.nsis.installerHooks).
; The app writes its own per-user start value (src/autostart.rs: RUN_SUBKEY, RUN_VALUE);
; the uninstaller removes it so Windows does not try to start a deleted program.
; If an update reinstall runs this too, the relaunched app writes the value back
; at start (autostart is reconciled from config.toml).

!macro NSIS_HOOK_PREUNINSTALL
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ShareMyGlue"
!macroend

; Firewall rule (docs/installation.md §3): inbound UDP for this program only,
; Private + Domain profiles, local subnet only. The install itself is per-user
; and unelevated, so the rule is added through one UAC prompt, and only when no
; inbound rule already names this exact program (updates never prompt again).
; Silent installs (/S, managed deployment) skip it: IT deploys the rule by GPO/Intune.
; Declining the prompt is not an error: the guide's manual command still applies.
!macro NSIS_HOOK_POSTINSTALL
  ${IfNot} ${Silent}
    nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "if (Get-NetFirewallApplicationFilter -Program ''$INSTDIR\smg-app.exe'' -ErrorAction SilentlyContinue | Get-NetFirewallRule | Where-Object { $$_.Direction -eq ''Inbound'' -and $$_.Action -eq ''Allow'' }) { exit 0 } else { exit 1 }"'
    Pop $0
    Pop $1
    ${If} $0 != 0
      DetailPrint "Ajout de la règle de pare-feu ShareMyGlue (autorisation administrateur demandée)"
      ExecShellWait "runas" "$SYSDIR\netsh.exe" 'advfirewall firewall add rule name="ShareMyGlue" dir=in action=allow protocol=UDP program="$INSTDIR\smg-app.exe" profile=private,domain remoteip=localsubnet' SW_HIDE
    ${EndIf}
  ${EndIf}
!macroend
