; Manual/dev check of hooks.nsh: compiles the real strings and macros, runs the
; firewall check (never the elevated add). Usage (from crates\hyphen-app\windows):
;   makensis /WX /DOUT=<dir> hook-test.nsi ; then run <dir>\hook-test.exe /S /D=<install dir>
; It writes <dir>\hook-test.txt (UTF-16LE): the expanded check command; what is left of
; the program variable after the check (nothing); the program path as PowerShell
; receives it (UTF-16 code units); the check's exit code (see hooks.nsh: 8 when no rule
; names the program); the add arguments; and what the hook concludes from sample results
; ("DECODE <result>=<narrow bit>,<broad bit>").
Unicode true
!include LogicLib.nsh
!include "hooks.nsh"
Name "hyphen-hook-test"
OutFile "${OUT}\hook-test.exe"
RequestExecutionLevel user
SilentInstall silent
InstallDir "$TEMP\hyphen hook test"

; Declared by Tauri's installer template; the post-install hook reads them.
Var PassiveMode
!define MANUPRODUCTKEY "Software\hyphen-hook-test"

; Never called, so NSIS removes its code from hook-test.exe (warning 6010): it only
; proves that the whole post-install hook compiles. Never call it (elevated command).
!pragma warning disable 6010
Function CompileOnly
  !insertmacro NSIS_HOOK_POSTINSTALL
FunctionEnd

; $1 = HYPHEN_FW_PROGRAM as a child PowerShell receives it, as numbers (no console
; code page in the way); empty if the variable is not set.
!macro PROBE_PROGRAM
  nsExec::ExecToStack `"${HYPHEN_FW_CHECK_EXE}" -NoProfile -NonInteractive -Command "[int[]][char[]]$$env:HYPHEN_FW_PROGRAM -join ','"`
  Pop $0
  Pop $1
!macroend

!macro DECODE_SAMPLE RESULT
  StrCpy $0 "${RESULT}"
  !insertmacro HYPHEN_FW_DECODE
  FileWriteUTF16LE $5 "DECODE ${RESULT}=$2,$3$\r$\n"
!macroend

Section
  ; Set as in the template (otherwise NSIS warns: its only reader is removed code).
  StrCpy $PassiveMode 0
  !insertmacro HYPHEN_FW_RUN_CHECK
  StrCpy $4 $0
  !insertmacro PROBE_PROGRAM
  StrCpy $6 $1
  !insertmacro HYPHEN_FW_EXPORT_PROGRAM
  !insertmacro PROBE_PROGRAM
  FileOpen $5 "${OUT}\hook-test.txt" w
  FileWriteUTF16LE /BOM $5 `CHECK=${HYPHEN_FW_CHECK}$\r$\n`
  ; The probe's output already ends with a line break.
  FileWriteUTF16LE $5 "AFTER=$6$\r$\n"
  FileWriteUTF16LE $5 "PROGRAM=$1$\r$\n"
  FileWriteUTF16LE $5 "EXIT=$4$\r$\n"
  FileWriteUTF16LE $5 `ADD=${HYPHEN_FW_ADD_ARGS}$\r$\n`
  !insertmacro DECODE_SAMPLE "0"
  !insertmacro DECODE_SAMPLE "1"
  !insertmacro DECODE_SAMPLE "2"
  !insertmacro DECODE_SAMPLE "3"
  !insertmacro DECODE_SAMPLE "7"
  !insertmacro DECODE_SAMPLE "8"
  !insertmacro DECODE_SAMPLE "9"
  !insertmacro DECODE_SAMPLE "10"
  !insertmacro DECODE_SAMPLE "11"
  !insertmacro DECODE_SAMPLE "12"
  !insertmacro DECODE_SAMPLE "-1"
  !insertmacro DECODE_SAMPLE "error"
  !insertmacro DECODE_SAMPLE "timeout"
  FileClose $5
SectionEnd
