; Windows Firewall: other devices may reach HomeGuard on private networks only. The rules are worked out in server/firewall.ps1.
; The installer is a 32-bit program, so Sysnative is the way to the normal PowerShell. If this fails, Windows asks the person itself.
!macro customInstall
  nsExec::Exec '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\resources\app\server\firewall.ps1" -Program "$INSTDIR\HomeGuard.exe"'
  Pop $0
!macroend

!macro customUnInstall
  ${ifNot} ${isUpdated}
    nsExec::Exec '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="HomeGuard" dir=in program="$INSTDIR\HomeGuard.exe"'
    Pop $0
  ${endif}
!macroend
