; Installer for Windows, made by build.ps1. It needs no administrator.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{7D0B4A0C-6E0E-4C2B-9B5E-2F1C8A5D3E47}
AppName=CyberWatch
AppVersion={#AppVersion}
DefaultDirName={autopf}\CyberWatch
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\..\build\icons\cyberwatch.ico
UninstallDisplayIcon={app}\CyberWatch.exe
OutputDir=..\..\dist
OutputBaseFilename=CyberWatch-{#AppVersion}-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Tasks]
Name: desktopicon; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[InstallDelete]
; Libraries of an older version must not mix with the new ones.
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "..\..\dist\CyberWatch\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs

[Icons]
; The same identity as in platform_utils.py, so a pinned icon and the window are one button.
Name: "{autoprograms}\CyberWatch"; Filename: "{app}\CyberWatch.exe"; AppUserModelID: "CyberWatch"
Name: "{autodesktop}\CyberWatch"; Filename: "{app}\CyberWatch.exe"; AppUserModelID: "CyberWatch"; Tasks: desktopicon

[Run]
Filename: "{app}\CyberWatch.exe"; Description: "{cm:LaunchProgram,CyberWatch}"; Flags: nowait postinstall skipifsilent

[Registry]
; Written by the app when "start at login" is on. Only removed here.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "CyberWatch"; ValueType: none; Flags: uninsdeletevalue
