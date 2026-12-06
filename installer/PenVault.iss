; PenVault - Copyright (C) 2026 JOJIN JOHN - Licensed under GPL-3.0-only
; Inno Setup script for PenVault Windows Installer

#define MyAppName "PenVault"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "JOJIN JOHN"
#define MyAppURL "https://github.com/jojin1709/pendrive-vault"
#define MyAppExeName "penvault.exe"

[Setup]
AppId={{8F3B7A4E-2D9C-4E1A-9B5C-7D2E4F1A8C30}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=PenVault-Setup
SetupIconFile=..\gui\ui\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "nativehost"; Description: "Register browser autofill native host (Chrome, Edge, Firefox)"; GroupDescription: "Browser Integration"

[Files]
Source: "..\target\release\penvault.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\pv.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\pv-host.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_LICENSES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\extension\*"; DestDir: "{app}\extension"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\extension\install-native-host.ps1"" -HostExe ""{app}\pv-host.exe"""; Flags: runhidden waituntilterminated; Tasks: nativehost
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
