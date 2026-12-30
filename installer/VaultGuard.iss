; VaultGuard v0.2.0 Windows x64 Installer (Inno Setup)
; - Zero open network ports
; - Zero changes to Windows Defender, Secure Boot, UAC, or Test Signing
; - Optional Session-0 service registration (unchecked by default for safe first testing)

#define MyAppName "VaultGuard"
#define MyAppVersion "0.2.0"
#define MyAppPublisher "VaultGuard"
#define MyAppExeName "vault-gui.exe"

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
Name: "installservice"; Description: "Register hardened Session-0 Service (VaultGuardSvc) — optional, for always-on protection"; GroupDescription: "Advanced Security:"; Flags: unchecked

[Files]
Source: "..\dist\vault-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\vault-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\vault-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\SHA256SUMS.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\threat_model.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\vm_test_checklist.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{#MyAppName} (Start Foreground Service)"; Filename: "{app}\vault-service.exe"; Parameters: "--foreground"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\vault-service.exe"; Parameters: "--install"; Flags: runhidden waituntilterminated; Tasks: installservice; StatusMsg: "Registering hardened VaultGuardSvc (zero network ports)..."
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent

[Code]
function InitializeUninstall(): Boolean;
begin
  Result := MsgBox(
    'If VaultGuardSvc is installed and running in hardened Session-0 mode, run Authorize Clean Exit from the GUI (or vault-cli stop-service) with your Lock Password first. Continue uninstalling files?',
    mbConfirmation, MB_YESNO) = IDYES;
end;
