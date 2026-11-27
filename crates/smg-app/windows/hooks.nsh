; Share My Glue: NSIS installer hooks (bundle.windows.nsis.installerHooks).
; The app writes its own per-user start value (src/autostart.rs: RUN_SUBKEY, RUN_VALUE);
; the uninstaller removes it so Windows does not try to start a deleted program.
; If an update reinstall runs this too, the relaunched app writes the value back
; at start (autostart is reconciled from config.toml).

!macro NSIS_HOOK_PREUNINSTALL
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ShareMyGlue"
!macroend