; Manual/dev check of hooks.nsh quoting: compiles the real strings and runs the
; firewall check (never the elevated add). Usage (from crates\hyphen-app\windows):
;   makensis /DOUT=<dir> hook-test.nsi ; then run <dir>\hook-test.exe /S /D=<install dir>
; It writes <dir>\hook-test.txt: the expanded check command, its exit code (a bit
; field, see hooks.nsh: 0 when no rule names the program), the add arguments.
Unicode true
!include LogicLib.nsh
!include "hooks.nsh"
Name "hyphen-hook-test"
OutFile "${OUT}\hook-test.exe"
RequestExecutionLevel user
SilentInstall silent
InstallDir "$TEMP\hyphen hook test"

Section
  nsExec::ExecToStack `${HYPHEN_FW_CHECK}`
  Pop $0
  Pop $1
  FileOpen $2 "${OUT}\hook-test.txt" w
  FileWrite $2 `CHECK=${HYPHEN_FW_CHECK}$\r$\n`
  FileWrite $2 "EXIT=$0$\r$\n"
  FileWrite $2 `ADD=${HYPHEN_FW_ADD_ARGS}$\r$\n`
  FileClose $2
SectionEnd
