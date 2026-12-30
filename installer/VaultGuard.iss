; VaultGuard v0.4.2 Windows x64 Installer (Inno Setup)
; - Automatically creates secured default vault root on C:\ProgramData\VaultGuard\VaultStore
; - Automatically registers vault-tray.exe for Windows startup (HKCU\...\Run)
; - Always runs headlessly in the system tray even when the GUI window is closed
; - Zero open network ports
; - Zero changes to Windows Defender, Secure Boot, UAC, or Test Signing

#define MyAppName "VaultGuard"
#define MyAppVersion "0.4.2"
#define MyAppPublisher "VaultGuard"
#define MyAppExeName "vault-gui.exe"
#define MyTrayExeName "vault-tray.exe"

[Setup]
AppId={{8F9C3F17-4A92-4E81-A82C-7A6B5C4D2E10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=VaultGuard-Setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &Desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "autostart"; Description: "Start {#MyAppName} headless tray automatically with Windows"; GroupDescription: "Background Protection:"
Name: "installservice"; Description: "Register hardened Session-0 Service (VaultGuardSvc) — optional, for always-on protection"; GroupDescription: "Advanced Security:"; Flags: unchecked

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "VaultGuard"; ValueData: """{app}\{#MyTrayExeName}"""; Flags: uninsdeletevalue; Tasks: autostart

[Dirs]
Name: "{commonappdata}\VaultGuard"; Permissions: admins-full system-full

[Files]
Source: "..\dist\vault-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\vault-tray.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\vault-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\vault-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\SHA256SUMS.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\threat_model.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\vm_test_checklist.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{#MyAppName} (Background Tray)"; Filename: "{app}\{#MyTrayExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\vault-service.exe"; Parameters: "--install"; Flags: runhidden waituntilterminated; Tasks: installservice; StatusMsg: "Registering hardened VaultGuardSvc (zero network ports)..."
Filename: "{app}\{#MyTrayExeName}"; Flags: nowait; StatusMsg: "Starting VaultGuard background tray icon..."
Filename: "{app}\{#MyAppExeName}"; Description: "Open {#MyAppName} window"; Flags: nowait postinstall skipifsilent

[Code]
function InitializeUninstall(): Boolean;
begin
  Result := MsgBox(
    'If VaultGuardSvc is installed and running in hardened Session-0 mode, run Authorize Clean Exit from the GUI (or vault-cli stop-service) with your Lock Password first. Continue uninstalling files?',
    mbConfirmation, MB_YESNO) = IDYES;
end;
