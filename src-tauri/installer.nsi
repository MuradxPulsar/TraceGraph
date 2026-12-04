!include "MUI2.nsh"

Name "TraceGraph"
OutFile "..\TraceGraph-Setup.exe"
InstallDir "$PROGRAMFILES64\TraceGraph"
InstallDirRegKey HKLM "Software\CaspCore\TraceGraph" "InstallDir"
RequestExecutionLevel admin
Unicode True

!define MUI_ABORTWARNING
!define MUI_ICON "icons\icon.ico"
!define MUI_UNICON "icons\icon.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\tracegraph.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch TraceGraph by CaspCore"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "TraceGraph Desktop" SecMain
  SetOutPath "$INSTDIR"
  File "target\release\tracegraph.exe"
  File /oname=tracegraph-engine.exe "binaries\tracegraph-engine-x86_64-pc-windows-msvc.exe"
  File "icons\icon.ico"

  WriteRegStr HKLM "Software\CaspCore\TraceGraph" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TraceGraph" "DisplayName" "TraceGraph by CaspCore"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TraceGraph" "Publisher" "CaspCore"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TraceGraph" "DisplayVersion" "1.0.0"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TraceGraph" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TraceGraph" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateDirectory "$SMPROGRAMS\TraceGraph"
  CreateShortcut "$SMPROGRAMS\TraceGraph\TraceGraph.lnk" "$INSTDIR\tracegraph.exe" "" "$INSTDIR\icon.ico" 0
  CreateShortcut "$SMPROGRAMS\TraceGraph\Uninstall TraceGraph.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\icon.ico" 0
  CreateShortcut "$DESKTOP\TraceGraph.lnk" "$INSTDIR\tracegraph.exe" "" "$INSTDIR\icon.ico" 0
SectionEnd

Section "Uninstall"
  Delete "$DESKTOP\TraceGraph.lnk"
  Delete "$SMPROGRAMS\TraceGraph\TraceGraph.lnk"
  Delete "$SMPROGRAMS\TraceGraph\Uninstall TraceGraph.lnk"
  RMDir "$SMPROGRAMS\TraceGraph"

  Delete "$INSTDIR\tracegraph.exe"
  Delete "$INSTDIR\tracegraph-engine.exe"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TraceGraph"
  DeleteRegKey HKLM "Software\CaspCore\TraceGraph"
SectionEnd
