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
; The check looks at the enabled inbound allow rules naming this program in the
; active policy (-PolicyStore ActiveStore; the piped cmdlets stay in that store).
; The default store holds only the rules kept on this PC, not those deployed by
; GPO. When it runs to its end, its exit code is 8 plus two bits (8 = no such rule):
;   1 = a narrow rule exists: UDP, neither the Public nor "Any" profile, remote
;       address other than Any (LocalSubnet, for instance);
;   2 = a broader rule exists: Public or "Any" profile, any remote address, or any
;       protocol (Windows' own prompt can create one).
; Anything else is "unknown": PowerShell exits 1 on a parse error or on any error
; of the script ($$ErrorActionPreference), nsExec gives "error" or "timeout". Then
; the narrow rule is offered as if missing, and nothing is reported.
; (-ErrorAction SilentlyContinue on the first command only covers "no rule names
; this program"; if it hid another failure, the result would be 8: same effect.)
; Broader rules are reported, never changed or deleted (they may be IT's choice);
; the narrow rule is still added when it is missing. A block rule is not looked at.
;
; The program path is never written into the script (an apostrophe in a user name
; would break it): the script reads it from the HYPHEN_FW_PROGRAM environment
; variable. -Program takes a wildcard pattern, so [ ] * ? and the backtick
; ([char]96, \x60) are escaped first.
;
; The strings use backtick delimiters so they can hold both " and ' (NSIS has no
; doubled-quote escape). $$ is PowerShell's $. NSIS cuts strings at 1024
; characters: keep the expanded check short (tests/conf.rs measures it).
; windows/hook-test.nsi runs these exact strings and macros (see tests/conf.rs).
!define HYPHEN_FW_CHECK_EXE "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
!define HYPHEN_FW_CHECK `"${HYPHEN_FW_CHECK_EXE}" -NoProfile -NonInteractive -Command "$$ErrorActionPreference = 'Stop'; $$f = $$env:HYPHEN_FW_PROGRAM; if (-not $$f) { exit 1 }; $$f = $$f -replace '[][*?\x60]', ('' + [char]96 + '$$0'); $$n = 0; $$b = 0; foreach ($$r in @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -Program $$f -ErrorAction SilentlyContinue |Get-NetFirewallRule)) { if ($$r.Enabled -eq 'True' -and $$r.Direction -eq 'Inbound' -and $$r.Action -eq 'Allow') { $$a = ($$r | Get-NetFirewallAddressFilter).RemoteAddress; $$p = ($$r | Get-NetFirewallPortFilter).Protocol; if ([string]$$r.Profile -match 'Public|Any' -or $$a -contains 'Any' -or $$p -eq 'Any') { $$b = 2 } elseif ($$p -eq 'UDP') { $$n = 1 } } }; exit (8 + $$n + $$b)"`
; The program comes last: if the string were ever cut (1024 characters), the profile
; and address restrictions would still be there.
!define HYPHEN_FW_ADD_ARGS `advfirewall firewall add rule name="Hyphen" dir=in action=allow protocol=UDP profile=private,domain remoteip=localsubnet program="$INSTDIR\hyphen-app.exe"`
!define HYPHEN_FW_BROAD_WARNING "Une règle du pare-feu Windows autorise Hyphen plus largement que nécessaire (profil Public, toutes les adresses ou tous les protocoles). L'installateur ne la modifie pas : elle reste active tant que vous ne la retirez pas, avec ou sans la règle limitée au réseau local. Pour la retirer, voir docs/installation.md, section « Broad firewall rules »."

; Puts the program path of $INSTDIR in the environment the check inherits. Uses $1.
!macro HYPHEN_FW_EXPORT_PROGRAM
  StrCpy $1 "$INSTDIR\hyphen-app.exe"
  ; "t r1" hands over the content of $1 as is.
  System::Call 'kernel32::SetEnvironmentVariable(t "HYPHEN_FW_PROGRAM", t r1)'
!macroend

; Runs the check for $INSTDIR: $0 = its exit code (or "error"/"timeout"), $1 = its output.
; Given up after 60 s: a stuck firewall service must not hang the installer.
!macro HYPHEN_FW_RUN_CHECK
  !insertmacro HYPHEN_FW_EXPORT_PROGRAM
  nsExec::ExecToStack /TIMEOUT=60000 `${HYPHEN_FW_CHECK}`
  Pop $0
  Pop $1
  ; Removed again (p 0): the app the installer starts must not inherit it.
  System::Call 'kernel32::SetEnvironmentVariable(t "HYPHEN_FW_PROGRAM", p 0)'
!macroend

; Reads the result in $0: $2 != 0 when the narrow rule is known to exist, $3 != 0
; when a broader one is. Only 8..11 is a result (8 leaves bits 0 and 1 untouched);
; the comparisons are numeric, and "error" or "timeout" count as 0, out of range.
!macro HYPHEN_FW_DECODE
  StrCpy $2 0
  StrCpy $3 0
  ${If} $0 >= 8
  ${AndIf} $0 <= 11
    IntOp $2 $0 & 1
    IntOp $3 $0 & 2
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ${IfNot} ${Silent}
    !insertmacro HYPHEN_FW_RUN_CHECK
    !insertmacro HYPHEN_FW_DECODE
    ${If} $2 == 0
      DetailPrint "Ajout de la règle de pare-feu Hyphen (autorisation administrateur demandée)"
      ExecShellWait "runas" "$SYSDIR\netsh.exe" `${HYPHEN_FW_ADD_ARGS}` SW_HIDE
    ${EndIf}
    ${If} $3 != 0
      DetailPrint "Une règle de pare-feu trop large autorise Hyphen : elle n'est pas modifiée"
      ; $PassiveMode is Tauri's installer template variable (/P). An automatic
      ; update runs passively and must not wait for a click.
      ${If} $PassiveMode <> 1
        MessageBox MB_OK|MB_ICONEXCLAMATION "${HYPHEN_FW_BROAD_WARNING}"
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend
