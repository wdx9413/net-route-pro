Unicode true
Name "ViaSwitch Pro"
OutFile "${OUTPUT}"
Icon "${APP_ICON}"
UninstallIcon "${APP_ICON}"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\ViaSwitchPro"
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

!include LogicLib.nsh
Var ServiceResult

!macro Fail message
  MessageBox MB_OK|MB_ICONSTOP "${message}" /SD IDOK
  Abort "${message}"
!macroend

!macro RunCheck timeoutMs command
  nsExec::Exec /TIMEOUT=${timeoutMs} `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$ErrorActionPreference='Stop'; ${command}"`
  Pop $0
  ${If} $0 == "error"
  ${OrIf} $0 == 1
    !insertmacro Fail "Cannot check ViaSwitch Pro. Verify Windows PowerShell and Windows Management Instrumentation (WMI), then retry as administrator."
  ${EndIf}
!macroend

; The x86 host cannot read a 64-bit process's Get-Process.Path. CIM can.
!macro WaitProcesses phase
  !insertmacro RunCheck 15000 `for ($$i=0; $$i -lt 20; $$i++) { \
    $$code=0; \
    foreach ($$p in (Get-CimInstance Win32_Process -Filter 'Name=''ViaSwitchPro.exe''')) { \
      if ($$p.ProcessId -eq $9) { continue }; \
      if ('${phase}' -eq 'Before' -and $$p.SessionId -eq 0) { continue }; \
      if ($$p.ExecutablePath -and $$p.ExecutablePath -ne ($$env:VIASWITCH_INSTALL_DIR+'\ViaSwitchPro.exe')) { continue }; \
      if (!$$p.ExecutablePath -or $$null -eq $$p.SessionId) { $$code=21; break }; \
      if ($$p.SessionId -ne 0) { $$code=20; break }; \
      $$code=22 \
    }; \
    if (!$$code -and (Test-Path -LiteralPath ($$env:VIASWITCH_INSTALL_DIR+'\NetworkService\workspace\runtime\dns-recovery.json'))) { $$code=23 }; \
    if (!$$code) { exit 0 }; Start-Sleep -Milliseconds 250 \
  }; exit $$code`
  ${If} $0 == 20
    !insertmacro Fail "ViaSwitch Pro is still running in a signed-in session. Quit it from the system tray in all sessions, then retry."
  ${ElseIf} $0 == 22
    !insertmacro Fail "A ViaSwitch Pro background process is still running. Wait for it to exit or restart Windows, then retry."
  ${ElseIf} $0 == 23
    !insertmacro Fail "DNS recovery is pending. Start ViaSwitch Pro Network in Services if stopped, open ViaSwitch Pro, restore the network, then quit and retry."
  ${ElseIf} $0 != 0
    !insertmacro Fail "Cannot verify ViaSwitchPro.exe processes ($0). Check their paths in Task Manager and retry as administrator."
  ${EndIf}
!macroend

; Match the quoted command installed by win32serviceutil before every control.
; Pending states converge without another control. CIM codes 5, 6 and 10 can race a state change.
!macro Service method from target verb
  !insertmacro RunCheck 55000 `for ($$i=0; $$i -lt 180; $$i++) { \
    $$s=Get-CimInstance Win32_Service -Filter 'Name=''ViaSwitchPro'''; \
    if (!$$s) { exit 10 }; \
    if ($$s.PathName -ne ('{0}{1}\ViaSwitchPro.exe{0} --service' -f [char]34,$$env:VIASWITCH_INSTALL_DIR)) { exit 11 }; \
    if ($$s.State -eq '${target}') { exit 0 }; \
    if (!$$sent -and $$s.State -in ${from}) { \
      try { $$r=(Invoke-CimMethod -InputObject $$s -MethodName ${method}).ReturnValue } catch { exit 12 }; \
      if ($$r -notin 0,5,6,10) { exit 12 }; $$sent=$$r -eq 0 \
    }; Start-Sleep -Milliseconds 250 \
  }; exit 13`
  ${If} $0 == 11
    !insertmacro Fail "The ViaSwitchPro service does not match this installation. Check its executable path in Services before retrying."
  ${ElseIf} $0 == 13
  ${OrIf} $0 == "timeout"
    !insertmacro Fail "Timed out trying to ${verb} ViaSwitch Pro Network. Check its status in Services and retry after it finishes."
  ${ElseIf} $0 != 0
  !if "${method}" != "StartService"
  ${AndIf} $0 != 10
  !endif
    !insertmacro Fail "Windows could not ${verb} ViaSwitch Pro Network. Check its status and permissions in Services, then retry as administrator."
  ${EndIf}
!macroend

!macro StopNetwork
  ; Pass the install directory as data, including spaces, quotes and PowerShell metacharacters.
  System::Call 'kernel32::SetEnvironmentVariableW(w "VIASWITCH_INSTALL_DIR", w "$INSTDIR") i.r0'
  ${If} $0 == 0
    !insertmacro Fail "Cannot verify the installation directory. Check the path and retry."
  ${EndIf}
  System::Call 'kernel32::GetCurrentProcessId() i.r9'
  !insertmacro WaitProcesses Before
  !insertmacro Service StopService "'Running','Paused'" Stopped stop
  StrCpy $ServiceResult $0
  !insertmacro WaitProcesses After
!macroend

Section
  SetShellVarContext all
  !insertmacro StopNetwork
  SetOutPath "$INSTDIR"
  File /r "${SOURCE}\*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\ViaSwitch Pro.lnk" "$INSTDIR\ViaSwitchPro.exe"
  CreateShortcut "$DESKTOP\ViaSwitch Pro.lnk" "$INSTDIR\ViaSwitchPro.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\ViaSwitchPro" "DisplayName" "ViaSwitch Pro"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\ViaSwitchPro" "DisplayIcon" '"$INSTDIR\ViaSwitchPro.exe",0'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\ViaSwitchPro" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  IfFileExists "$INSTDIR\NetworkService\client\access" 0 done
  ${If} $ServiceResult == 0
    !insertmacro Service StartService "'Stopped'" Running start
  ${EndIf}
  done:
SectionEnd
Section "Uninstall"
  SetShellVarContext all
  !insertmacro StopNetwork
  ${If} $ServiceResult == 0
    !insertmacro Service Delete "'Stopped'" Removed remove
  ${EndIf}
  Delete "$SMPROGRAMS\ViaSwitch Pro.lnk"
  Delete "$DESKTOP\ViaSwitch Pro.lnk"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\ViaSwitchPro"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "io.viaswitch.pro.login"
  Delete "$INSTDIR\ViaSwitchPro.exe"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR\_internal"
  RMDir /r "$INSTDIR\NetworkService"
  RMDir "$INSTDIR"
SectionEnd
