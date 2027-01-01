; Installer for Windows 10 (version 2004) and later, 64-bit. Built with Inno Setup 6.
;
;   cargo build --release --target x86_64-pc-windows-msvc
;   cmake ... (or scripts/build-engine-windows.sh on Linux)
;   packaging/windows/fetch-parts.sh
;   scripts/notices.sh dist/windows-parts/THIRD-PARTY-NOTICES.txt windows VCPKG_SHARE
;   iscc /DVersion=0.1.0 packaging\windows\vpnsuite.iss
;
; Optional, relative to the repository: /DBinDir=... for the programs, /DEngine=...
; for ovpn3-engine.exe and /DPartsDir=... for the two libraries.

#ifndef Version
  #error Say which version: /DVersion=1.2.3
#endif
#ifndef BinDir
  #define BinDir "target\x86_64-pc-windows-msvc\release"
#endif
#ifndef Engine
  #define Engine "engine\build\windows\ovpn3-engine.exe"
#endif
#ifndef PartsDir
  #define PartsDir "dist\windows-parts"
#endif
#define Root AddBackslash(SourcePath) + "..\..\"
#include "hashes.iss"
#if LowerCase(GetSHA256OfFile(Root + PartsDir + "\wintun.dll")) != WintunSha256
  #error wintun.dll is not the expected file
#endif
#if LowerCase(GetSHA256OfFile(Root + PartsDir + "\wireguard.dll")) != WireGuardSha256
  #error wireguard.dll is not the expected file
#endif

[Setup]
AppId={{6F0B7C52-6C1B-4B0E-8E58-0C0E7B6A9D11}
AppName=VPN Suite
AppVersion={#Version}
AppPublisher=VPN Suite
DefaultDirName={autopf}\VPN Suite
; The service runs as SYSTEM from this directory. Only Program Files is certain to
; be closed to ordinary users.
DisableDirPage=yes
UsePreviousAppDir=no
ChangesEnvironment=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.19041
SourceDir={#Root}
OutputDir=dist
OutputBaseFilename=vpnsuite-{#Version}-setup
LicenseFile=LICENSE
UninstallDisplayIcon={app}\vpn-gui.exe
WizardStyle=modern
Compression=lzma2
SolidCompression=yes

[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "{#BinDir}\vpn-daemon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\vpnctl.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\vpn-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Engine}"; DestDir: "{app}"; DestName: "ovpn3-engine.exe"; Flags: ignoreversion
Source: "{#PartsDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PartsDir}\wintun-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PartsDir}\wireguard.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PartsDir}\wireguard-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "LICENSE-EXCEPTION.md"; DestDir: "{app}"; DestName: "LICENSE-EXCEPTION.txt"; Flags: ignoreversion
Source: "engine\LICENSE"; DestDir: "{app}"; DestName: "ovpn3-engine-LICENSE.txt"; Flags: ignoreversion
Source: "{#PartsDir}\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\VPN Suite"; Filename: "{app}\vpn-gui.exe"
Name: "{autodesktop}\VPN Suite"; Filename: "{app}\vpn-gui.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\vpn-gui.exe"; Description: "Start VPN Suite"; Flags: postinstall nowait skipifsilent runasoriginaluser

[Registry]
; Lets the event log show why the service failed. EventCreate.exe holds the
; message "%1" for this purpose.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\VPN Suite"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\VPN Suite"; ValueType: expandsz; ValueName: "EventMessageFile"; ValueData: "%SystemRoot%\System32\EventCreate.exe"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\VPN Suite"; ValueType: dword; ValueName: "TypesSupported"; ValueData: "7"

; Profiles can be opened with VPN Suite. It only offers itself under "Open with": what
; opens a file by default stays the user's choice.
Root: HKLM; Subkey: "Software\Classes\VPNSuite.Profile"; ValueType: string; ValueData: "VPN profile"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\VPNSuite.Profile\DefaultIcon"; ValueType: string; ValueData: "{app}\vpn-gui.exe,0"
Root: HKLM; Subkey: "Software\Classes\VPNSuite.Profile\shell\open\command"; ValueType: string; ValueData: """{app}\vpn-gui.exe"" ""%1"""
Root: HKLM; Subkey: "Software\Classes\.ovpn\OpenWithProgids"; ValueType: string; ValueName: "VPNSuite.Profile"; ValueData: ""; Flags: uninsdeletevalue
Root: HKLM; Subkey: "Software\Classes\.conf\OpenWithProgids"; ValueType: string; ValueName: "VPNSuite.Profile"; ValueData: ""; Flags: uninsdeletevalue
; What the program writes for the user who runs it: starting at sign-in, and its name in
; notifications. Removed for the user who uninstalls.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "VPN Suite"; Flags: dontcreatekey uninsdeletevalue
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\VPNSuite.Gui"; Flags: dontcreatekey uninsdeletekey

[Code]
var
  Who: TInputOptionWizardPage;

// "me" or "everyone": from /VPNUSERS=..., or else as last time.
function Users: String;
begin
  if Who.SelectedValueIndex = 1 then
    Result := 'everyone'
  else
    Result := 'me';
end;

procedure InitializeWizard;
begin
  Who := CreateInputOptionPage(wpLicense, 'Who may use the VPN?',
    'The program is installed for the whole computer, because its service directs all traffic.',
    'Choose who can connect and disconnect:', True, False);
  Who.Add('Only me');
  Who.Add('Everyone who signs in to this computer (any of them can change where all traffic goes)');
  if ExpandConstant('{param:VPNUSERS|' + GetPreviousData('Users', 'me') + '}') = 'everyone' then
    Who.SelectedValueIndex := 1
  else
    Who.SelectedValueIndex := 0;
end;

procedure RegisterPreviousData(PreviousDataKey: Integer);
begin
  SetPreviousData(PreviousDataKey, 'Users', Users);
end;

function Run(FileName, Parameters: String; var Code: Integer): Boolean;
begin
  Log('Running ' + FileName + ' ' + Parameters);
  Result := Exec(FileName, Parameters, '', SW_HIDE, ewWaitUntilTerminated, Code);
  Log('Result: ' + IntToStr(Code));
end;

procedure MustRun(What, FileName, Parameters: String);
var
  Code: Integer;
begin
  if not Run(FileName, Parameters, Code) or (Code <> 0) then
    RaiseException(What + ' failed (code ' + IntToStr(Code) + '). ' +
      'The Windows event log and the setup log may say more.');
end;

const
  Environment = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

// Puts the program folder at the end of the system's PATH, so that vpnctl is found,
// or takes it out. Every other entry stays as it is, and if PATH cannot be read, it
// is left alone.
procedure SetOnPath(Add: Boolean);
var
  Path, Rest, Entry, Kept, App: String;
  I: Integer;
  First: Boolean;
begin
  if not RegQueryStringValue(HKLM, Environment, 'Path', Path) then begin
    Log('PATH cannot be read, so it is not changed');
    exit;
  end;
  App := ExpandConstant('{app}');
  Kept := '';
  First := True;
  Rest := Path + ';';
  while Rest <> '' do begin
    I := Pos(';', Rest);
    Entry := Copy(Rest, 1, I - 1);
    Delete(Rest, 1, I);
    if CompareText(RemoveBackslashUnlessRoot(Entry), App) <> 0 then begin
      if not First then
        Kept := Kept + ';';
      Kept := Kept + Entry;
      First := False;
    end;
  end;
  if Add then begin
    // No empty entry: some programs take one for the current folder.
    if (Kept <> '') and (Kept[Length(Kept)] <> ';') then
      Kept := Kept + ';';
    Kept := Kept + App;
  end;
  if (Kept <> Path) and not RegWriteExpandStringValue(HKLM, Environment, 'Path', Kept) then
    Log('PATH could not be written');
end;

// Whether the uninstaller was started with /PURGE.
function Purge: Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/PURGE') = 0 then
      Result := True;
end;

// Ends the VPN in an orderly way, so that the network is restored, before files
// are replaced. Fails if there is no service yet.
procedure StopService;
var
  Code: Integer;
begin
  Run(ExpandConstant('{sys}\net.exe'), 'stop vpnsuite', Code);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopService;
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Everyone: String;
begin
  if CurStep <> ssPostInstall then
    exit;
  // Once with full rights: the engine has fewer when it runs.
  MustRun('Installing the network driver', ExpandConstant('{app}\ovpn3-engine.exe'), '--install-driver');
  Everyone := '';
  if Users = 'everyone' then
    Everyone := ' --allow-everyone';
  MustRun('Installing the service', ExpandConstant('{app}\vpn-daemon.exe'),
    'install --allow "' + ExpandConstant('{username}') + '"' + Everyone);
  SetOnPath(True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
  Data: String;
begin
  if CurUninstallStep = usUninstall then begin
    // Stops the service, which restores routes, filters and DNS. If that fails, the
    // program must stay, because nothing else can repair the network.
    if not Run(ExpandConstant('{app}\vpn-daemon.exe'), 'uninstall', Code) or (Code <> 0) then begin
      SuppressibleMsgBox('The service could not be removed (code ' + IntToStr(Code) + '). ' +
        'Nothing was deleted. Restart Windows and try again.', mbCriticalError, MB_OK, IDOK);
      Abort;
    end;
    // Fails if another program uses the driver, too. Then it has to stay.
    Run(ExpandConstant('{app}\ovpn3-engine.exe'), '--remove-driver', Code);
  end;
  if CurUninstallStep = usPostUninstall then begin
    SetOnPath(False);
    // As "remove" and "purge" do on Linux: the profiles stay unless somebody says
    // otherwise. Unattended, only /PURGE deletes them.
    Data := ExpandConstant('{commonappdata}\VPN Suite');
    if DirExists(Data) then
      if Purge then
        DelTree(Data, True, True, True)
      else if not UninstallSilent then
        if SuppressibleMsgBox('Also delete the imported VPN profiles, including their keys?',
           mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
          DelTree(Data, True, True, True);
  end;
end;
