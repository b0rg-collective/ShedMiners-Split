; ShedMiners Split installer (Inno Setup 6). Compile: ISCC shedminers-split.iss /DAppVer=1.2.1
#ifndef AppVer
  #define AppVer "1.2.1"
#endif
#define AppExe "ShedMinersSplit.exe"

[Setup]
; Keep this AppId the same forever: it is how a new version upgrades the old one in place.
AppId={{6E1B7C54-2F0A-4D6B-9E43-5A5D3C8B0D17}
AppName=ShedMiners Split
AppVersion={#AppVer}
AppPublisher=ShedMiners / shed-p00l.com
AppPublisherURL=https://shed-p00l.com
AppSupportURL=https://shed-p00l.com
AppUpdatesURL=https://shed-p00l.com
DefaultDirName={autopf}\ShedMiners Split
DefaultGroupName=ShedMiners Split
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=commandline
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=out
OutputBaseFilename=ShedMiners-Split-Setup
SetupIconFile=shedminers.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName=ShedMiners Split
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
WizardImageFile=wizard.bmp
WizardSmallImageFile=wizard-small.bmp
LicenseFile=license.txt
VersionInfoVersion={#AppVer}
VersionInfoCompany=ShedMiners
VersionInfoDescription=ShedMiners Split setup
UsedUserAreasWarning=no
CloseApplications=no
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
LicenseLabel=Please read this, including the 2% dev fee.
LicenseAccepted=I &understand and accept the 2% dev fee
LicenseNotAccepted=I &do not accept

[Tasks]
Name: "desktopicon"; Description: "Create a &Desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "startup"; Description: "&Start ShedMiners Split when Windows starts (recommended for 24/7 mining)"; GroupDescription: "Options:"
Name: "firewall"; Description: "Allow ShedMiners Split through &Windows Firewall (so your miners can connect)"; GroupDescription: "Options:"

[Files]
Source: "..\pyi-work\dist\ShedMinersSplit\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "..\README.txt"; DestDir: "{app}"; Flags: ignoreversion isreadme
Source: "..\README.html"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autodesktop}\ShedMiners Split"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon
Name: "{group}\ShedMiners Split"; Filename: "{app}\{#AppExe}"
Name: "{group}\Stop ShedMiners Split"; Filename: "{app}\{#AppExe}"; Parameters: "--stop"
Name: "{group}\ShedMiners Split README"; Filename: "{app}\README.txt"
Name: "{group}\shed-p00l.com"; Filename: "https://shed-p00l.com"
Name: "{group}\Uninstall ShedMiners Split"; Filename: "{uninstallexe}"

[Registry]
Root: HKA; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "ShedMiners Split"; ValueData: """{app}\{#AppExe}"" --background"; Flags: uninsdeletevalue; Tasks: startup

[Run]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""ShedMiners Split"""; Flags: runhidden; Tasks: firewall; Check: IsAdminInstallMode
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""ShedMiners Split"" dir=in action=allow program=""{app}\{#AppExe}"" protocol=TCP profile=private,domain enable=yes"; Flags: runhidden; Tasks: firewall; Check: IsAdminInstallMode; StatusMsg: "Asking Windows Firewall to allow the miner ports..."
Filename: "{app}\{#AppExe}"; Description: "Open ShedMiners Split now"; Flags: nowait postinstall skipifsilent runasoriginaluser
Filename: "{app}\{#AppExe}"; Flags: nowait runasoriginaluser; Check: IsUpdateRun

[UninstallRun]
Filename: "{app}\{#AppExe}"; Parameters: "--stop"; Flags: runhidden; RunOnceId: "StopApp"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#AppExe}"; Flags: runhidden; RunOnceId: "KillApp"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""ShedMiners Split"""; Flags: runhidden; RunOnceId: "DelFirewall"

[Code]
function IsUpdateRun: Boolean;
begin
  Result := ExpandConstant('{param:UPDATE|0}') = '1';
end;

procedure StopRunningApp;
var
  R: Integer;
  Exe: String;
begin
  Exe := ExpandConstant('{app}\{#AppExe}');
  if FileExists(Exe) then
  begin
    Exec(Exe, '--stop', '', SW_HIDE, ewWaitUntilTerminated, R);  { graceful: saves stats first }
    Sleep(1500);
  end;
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, R);
  Sleep(500);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningApp;   { upgrade in place: stop the old version first; settings and stats live in %APPDATA% and are not touched }
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  D: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    D := ExpandConstant('{userappdata}\ShedMinersSplit');
    if DirExists(D) and (not UninstallSilent) then
      if MsgBox('Also delete your ShedMiners Split settings, pools, password and stats?' + #13#10 + D + #13#10#13#10 +
                'Choose No to keep them (they will be used again if you reinstall).', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(D, True, True, True);
  end;
end;
