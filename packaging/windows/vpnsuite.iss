; Installer for Windows 10 (version 2004) and later, 64-bit. Built with Inno Setup 6.
;
;   cargo build --release --target x86_64-pc-windows-msvc
;   packaging/windows/fetch-parts.sh
;   iscc /DVersion=0.1.0 packaging\windows\vpnsuite.iss
;
; Optional: /DBinDir=... for the programs and /DPartsDir=... for the parts, both
; relative to the repository.
;
; OpenVPN is installed from its own, unchanged installer, because that is the only
; way to get its signed drivers. It stays when VPN Suite is removed, since other
; programs may use it.

#ifndef Version
  #error Say which version: /DVersion=1.2.3
#endif
#ifndef BinDir
  #define BinDir "target\x86_64-pc-windows-msvc\release"
#endif
#ifndef PartsDir
  #define PartsDir "dist\windows-parts"
#endif
#define Root AddBackslash(SourcePath) + "..\..\"
#include "hashes.iss"
#if LowerCase(GetSHA256OfFile(Root + PartsDir + "\openvpn.msi")) != OpenVpnSha256
  #error openvpn.msi is not the expected file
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

[Files]
Source: "{#BinDir}\vpn-daemon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\vpnctl.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\vpn-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PartsDir}\wireguard.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PartsDir}\wireguard-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
; Unpacked by the code below, into a directory that only administrators can write to.
Source: "{#PartsDir}\openvpn.msi"; Flags: dontcopy noencryption

[Icons]
Name: "{autoprograms}\VPN Suite"; Filename: "{app}\vpn-gui.exe"

[Registry]
; Lets the event log show why the service failed. EventCreate.exe holds the
; message "%1" for this purpose.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\VPN Suite"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\VPN Suite"; ValueType: expandsz; ValueName: "EventMessageFile"; ValueData: "%SystemRoot%\System32\EventCreate.exe"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\VPN Suite"; ValueType: dword; ValueName: "TypesSupported"; ValueData: "7"

[Code]
const
  // The name in crates/daemon/src/windows.rs.
  AdapterName = 'vpnsuite0';
  RestartNeeded = 3010;

function OpenVpnDir: String;
begin
  Result := ExpandConstant('{commonpf64}\OpenVPN\bin\');
end;

function Run(Program, Parameters: String; var Code: Integer): Boolean;
begin
  Log('Running ' + Program + ' ' + Parameters);
  Result := Exec(Program, Parameters, '', SW_HIDE, ewWaitUntilTerminated, Code);
  Log('Result: ' + IntToStr(Code));
end;

procedure MustRun(What, Program, Parameters: String);
var
  Code: Integer;
begin
  if not Run(Program, Parameters, Code) or (Code <> 0) then
    RaiseException(What + ' failed (code ' + IntToStr(Code) + '). ' +
      'The Windows event log and the setup log may say more.');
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

// OpenVPN 2.7 dropped Wintun. If that is installed already, use its older driver.
function AdapterDriver: String;
var
  Major, Minor, Revision, Build: Word;
begin
  Result := 'wintun';
  if GetVersionComponents(OpenVpnDir + 'openvpn.exe', Major, Minor, Revision, Build) then
    if (Major > 2) or ((Major = 2) and (Minor >= 7)) then
      Result := 'tap';
end;

procedure InstallOpenVpn;
var
  Code: Integer;
begin
  if AdapterDriver = 'tap' then
    exit;
  ExtractTemporaryFile('openvpn.msi');
  // Also adds what is missing from an existing installation of this version. A
  // newer one makes this fail, which does no harm if it has the driver.
  if not Run(ExpandConstant('{sys}\msiexec.exe'), '/i "' + ExpandConstant('{tmp}\openvpn.msi') +
     '" /qn /norestart ADDLOCAL=OpenVPN,Drivers,Drivers.Wintun', Code)
     or ((Code <> 0) and (Code <> RestartNeeded)) then
    if not FileExists(OpenVpnDir + 'openvpn.exe') then
      RaiseException('OpenVPN could not be installed (code ' + IntToStr(Code) + ')');
end;

procedure CreateAdapter;
var
  Code: Integer;
  Hardware: String;
begin
  if AdapterDriver = 'tap' then
    Hardware := 'root\tap0901'
  else
    Hardware := 'wintun';
  // An older one may use another driver.
  Run(OpenVpnDir + 'tapctl.exe', 'delete ' + AdapterName, Code);
  MustRun('Creating the network adapter', OpenVpnDir + 'tapctl.exe',
    'create --name ' + AdapterName + ' --hwid ' + Hardware);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then
    exit;
  InstallOpenVpn;
  CreateAdapter;
  MustRun('Installing the service', ExpandConstant('{app}\vpn-daemon.exe'),
    'install --openvpn-adapter ' + AdapterDriver + ' --allow "' + ExpandConstant('{username}') + '"');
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
    Run(OpenVpnDir + 'tapctl.exe', 'delete ' + AdapterName, Code);
  end;
  if CurUninstallStep = usPostUninstall then begin
    Data := ExpandConstant('{commonappdata}\VPN Suite');
    if DirExists(Data) then
      if SuppressibleMsgBox('Also delete the imported VPN profiles, including their keys?',
         mbConfirmation, MB_YESNO, IDYES) = IDYES then
        DelTree(Data, True, True, True);
  end;
end;
