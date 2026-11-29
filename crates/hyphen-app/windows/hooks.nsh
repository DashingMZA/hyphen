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
; such narrow rule exists for this exact program (an update does not prompt again).
; Silent installs (/S, managed deployment) skip it all: IT deploys the rule by GPO/Intune.
; Declining the prompt is not an error: the guide's manual command still applies.
;
; The check looks at the enabled inbound allow rules naming this program. Its exit
; code is the sum of two bits (0 = no such rule):
;   1 = a narrow rule exists: UDP, neither the Public nor "Any" profile, remote
;       address other than Any (LocalSubnet, for instance);
;   2 = a broader rule exists: Public or "Any" profile, any remote address, or any
;       protocol (Windows' own prompt can create one).
; Broader rules are reported, never changed or deleted (they may be IT's choice);
; the narrow rule is still added when it is missing. A block rule is not looked at.
;
; The strings use backtick delimiters so they can hold both " and ' (NSIS has no
; doubled-quote escape). $$ is PowerShell's $. NSIS cuts strings at 1024
; characters: keep the expanded check short (tests/conf.rs measures it).
; windows/hook-test.nsi runs these exact strings (see tests/conf.rs).
!define HYPHEN_FW_CHECK_EXE "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
!define HYPHEN_FW_CHECK `"${HYPHEN_FW_CHECK_EXE}" -NoProfile -NonInteractive -Command "$$n = 0; $$b = 0; foreach ($$r in @(Get-NetFirewallApplicationFilter -Program '$INSTDIR\hyphen-app.exe' -ErrorAction SilentlyContinue | Get-NetFirewallRule)) { if ($$r.Enabled -eq 'True' -and $$r.Direction -eq 'Inbound' -and $$r.Action -eq 'Allow') { $$a = ($$r | Get-NetFirewallAddressFilter).RemoteAddress; $$p = ($$r | Get-NetFirewallPortFilter).Protocol; if ([string]$$r.Profile -match 'Public|Any' -or $$a -contains 'Any' -or $$p -eq 'Any') { $$b = 2 } elseif ($$p -eq 'UDP') { $$n = 1 } } }; exit ($$n + $$b)"`
!define HYPHEN_FW_ADD_ARGS `advfirewall firewall add rule name="Hyphen" dir=in action=allow protocol=UDP program="$INSTDIR\hyphen-app.exe" profile=private,domain remoteip=localsubnet`
!define HYPHEN_FW_BROAD_WARNING "Une règle du pare-feu Windows autorise déjà Hyphen plus largement que nécessaire (profil Public, toutes les adresses ou tous les protocoles). Hyphen ajoute sa propre règle, limitée au réseau local, mais la règle large reste active. Pour la retirer, voir docs/installation.md, section « Broad firewall rules »."

!macro NSIS_HOOK_POSTINSTALL
  ${IfNot} ${Silent}
    nsExec::ExecToStack `${HYPHEN_FW_CHECK}`
    Pop $0
    Pop $1
    ; A check that could not run ("error", "timeout") counts as 0: the rule is added.
    IntOp $2 $0 & 1
    IntOp $3 $0 & 2
    ${If} $2 == 0
      DetailPrint "Ajout de la règle de pare-feu Hyphen (autorisation administrateur demandée)"
      ExecShellWait "runas" "$SYSDIR\netsh.exe" `${HYPHEN_FW_ADD_ARGS}` SW_HIDE
    ${EndIf}
    ${If} $3 != 0
      DetailPrint "Une règle de pare-feu trop large autorise Hyphen : elle n'est pas modifiée"
      MessageBox MB_OK|MB_ICONEXCLAMATION "${HYPHEN_FW_BROAD_WARNING}"
    ${EndIf}
  ${EndIf}
!macroend
