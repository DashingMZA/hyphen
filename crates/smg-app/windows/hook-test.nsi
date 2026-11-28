; Manual/dev check of hooks.nsh quoting: compiles the real strings and runs the
; firewall check (never the elevated add). Usage (from crates\smg-app\windows):
;   makensis /DOUT=<dir> hook-test.nsi ; then run <dir>\hook-test.exe /S /D=<install dir>
; It writes <dir>\hook-test.txt: the expanded check command, its exit code, the add arguments.
Unicode true
!include LogicLib.nsh
!include "hooks.nsh"
Name "smg-hook-test"
OutFile "${OUT}\hook-test.exe"
RequestExecutionLevel user
SilentInstall silent
InstallDir "$TEMP\smg hook test"

Section
  nsExec::ExecToStack `${SMG_FW_CHECK}`
  Pop $0
  Pop $1
  FileOpen $2 "${OUT}\hook-test.txt" w
  FileWrite $2 `CHECK=${SMG_FW_CHECK}$\r$\n`
  FileWrite $2 "EXIT=$0$\r$\n"
  FileWrite $2 `ADD=${SMG_FW_ADD_ARGS}$\r$\n`
  FileClose $2
SectionEnd
