; Windows Firewall: HomeGuard may be reached on private networks only, and its private link needs no way in. See server/firewall.ps1.
; The installer is a 32-bit program, so Sysnative is the way to the normal PowerShell.
!macro hgFirewall MORE
  nsExec::Exec '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\resources\app\server\firewall.ps1" -Program "$INSTDIR\HomeGuard.exe" -Link "$INSTDIR\resources\link\homeguard-link.exe" ${MORE}'
  Pop $0
!macroend

; HomeGuard keeps running without its window. Before an update or uninstall it is asked to quit, so it can end detection, its monitor and the
; private link. If it does not, the installer's usual step after this closes it. Versions before 0.10.4 do not know --quit.
!include "getProcessInfo.nsh"
Var pid
!macro customCheckAppRunning
  !insertmacro IS_POWERSHELL_AVAILABLE
  ${if} ${FileExists} "$INSTDIR\resources\app\app\background.js"
    !insertmacro FIND_PROCESS "${APP_EXECUTABLE_FILENAME}" $R0
    ${if} $R0 == 0
      nsExec::Exec /TIMEOUT=20000 '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" --quit'
      Pop $R0
      Sleep 500
    ${endIf}
  ${endIf}
  !insertmacro _CHECK_APP_RUNNING
!macroend

!macro customInstall
  !insertmacro hgFirewall ""
!macroend

!macro customUnInstall
  ${ifNot} ${isUpdated}
    !insertmacro hgFirewall "-Remove"
    ${if} $0 != 0
      nsExec::Exec '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name=all dir=in program="$INSTDIR\HomeGuard.exe"'
      Pop $0
      nsExec::Exec '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name=all dir=in program="$INSTDIR\resources\link\homeguard-link.exe"'
      Pop $0
    ${endIf}
    ; "Start HomeGuard when I sign in", for everyone signed in now. The administrator who agrees to the uninstall can be someone else.
    Push $R8
    Push $R9
    StrCpy $R8 0
    hgNextPerson:
      EnumRegKey $R9 HKU "" $R8
      StrCmp $R9 "" hgNoMore
      DeleteRegValue HKU "$R9\Software\Microsoft\Windows\CurrentVersion\Run" "HomeGuard"
      DeleteRegValue HKU "$R9\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run" "HomeGuard"
      IntOp $R8 $R8 + 1
      Goto hgNextPerson
    hgNoMore:
    ClearErrors
    Pop $R9
    Pop $R8
  ${endIf}
!macroend
