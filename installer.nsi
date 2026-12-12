Unicode True
!include "MUI2.nsh"

!ifndef APP_BINARY
  !define APP_BINARY "..\Messages.exe"
!endif
!ifndef SETUP_BINARY
  !define SETUP_BINARY "..\Messages-1.0.0-Setup.exe"
!endif
!define VERSION "1.0.0"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\MessagesSurface"
Name "Messages"
OutFile "${SETUP_BINARY}"
InstallDir "$LOCALAPPDATA\Programs\Messages"
RequestExecutionLevel user
SetCompressor /SOLID lzma

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Messages"
VIAddVersionKey "FileDescription" "Messages Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Messages"

!define MUI_ICON "assets/messages.ico"
!define MUI_UNICON "assets/messages.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\Messages.exe"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

!macro CheckAppClosed
  System::Call 'kernel32::OpenMutexW(i 0x00100000, i 0, w "Local\InboxGuard.Desktop.Preview") p.r0'
  ${If} $0 != 0
    System::Call 'kernel32::CloseHandle(p r0)'
    MessageBox MB_OK|MB_ICONEXCLAMATION "Exit Messages from its tray menu before continuing."
    Abort
  ${EndIf}
!macroend

Section "Messages"
  SetShellVarContext current
  !insertmacro CheckAppClosed
  SetOutPath "$INSTDIR"
  File /oname=Messages.exe "${APP_BINARY}"
  File /oname=LICENSE.txt "LICENSE"
  SetOutPath "$INSTDIR\LICENSES"
  File "LICENSES\*.txt"
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Messages.lnk" "$INSTDIR\Messages.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "Messages"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\Messages.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  !insertmacro CheckAppClosed
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "MessagesSurface"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  Delete "$SMPROGRAMS\Messages.lnk"
  Delete "$INSTDIR\Messages.exe"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\LICENSES\Go-PATENTS.txt"
  Delete "$INSTDIR\LICENSES\Go.txt"
  Delete "$INSTDIR\LICENSES\Microsoft-WebView2Loader.txt"
  Delete "$INSTDIR\LICENSES\NSIS.txt"
  Delete "$INSTDIR\LICENSES\Vazirmatn-OFL.txt"
  Delete "$INSTDIR\LICENSES\go-webview2.txt"
  Delete "$INSTDIR\LICENSES\go-winloader.txt"
  Delete "$INSTDIR\LICENSES\golang-x-sys-PATENTS.txt"
  Delete "$INSTDIR\LICENSES\golang-x-sys.txt"
  RMDir "$INSTDIR\LICENSES"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
