# Installs the Windows package, uses the service and removes everything again.
# With -Previous, an older installer goes first and the new one upgrades it.
# Run it as administrator, on a machine that may be changed:
#
#   tests\windows-package.ps1 dist\vpnsuite-0.1.0-setup.exe [-Previous older-setup.exe]
param([Parameter(Mandatory, Position = 0)] [string] $Setup, [string] $Previous = '')
$ErrorActionPreference = 'Stop'

$app = Join-Path $env:ProgramFiles 'VPN Suite'
$data = Join-Path $env:ProgramData 'VPN Suite'
$ctl = Join-Path $app 'vpnctl.exe'
$log = Join-Path $env:TEMP 'vpnsuite-setup.log'
$script:failed = 0

function Check([string] $Name, [scriptblock] $Test) {
    try { $ok = [bool](& $Test | Select-Object -Last 1); $why = '' } catch { $ok = $false; $why = "$_" }
    if ($ok) { Write-Host "PASS  $Name" } else { $script:failed++; Write-Host "FAIL  $Name  $why" }
}
function Start-Setup([string] $File, [string] $More = '') {
    (Start-Process $File -Wait -PassThru -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART $More", "/LOG=`"$log`"").ExitCode
}
# Whether the service's pipe lets this user or group in by name.
function Test-PipeAllows([string] $Sid) {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'vpnsuite', 'InOut')
    try {
        $pipe.Connect(5000)
        $acl = if ($PSVersionTable.PSEdition -eq 'Core') { [IO.Pipes.PipesAclExtensions]::GetAccessControl($pipe) } else { $pipe.GetAccessControl() }
        [bool]($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $Sid })
    } finally { $pipe.Dispose() }
}
# Routes with our mark, as in crates/core-net.
function Get-OurRoutes { Get-NetRoute -ErrorAction SilentlyContinue | Where-Object RouteMetric -In 57, 58 }
function Test-Pipe { Test-Path '\\.\pipe\vpnsuite' }
# The system's PATH as it is stored, and how often the program folder is in it.
function Get-MachinePath {
    (Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames')
}
function Test-OnPath { @((Get-MachinePath) -split ';' | Where-Object { $_ -eq $app }).Count -eq 1 }
function Get-Profiles { & $ctl profiles | Out-String }
# Waits for the service to answer after it was installed or started.
function Wait-Service { foreach ($i in 1..100) { if (Test-Pipe) { return $true }; Start-Sleep -Milliseconds 100 }; $false }

$before = Get-NetRoute | Sort-Object DestinationPrefix, ifIndex | Select-Object DestinationPrefix, NextHop, ifIndex | Out-String
$pathBefore = (Get-MachinePath).TrimEnd(';')

# A certificate that the profiles can name.
$cert = New-SelfSignedCertificate -Subject 'CN=silent' -CertStoreLocation Cert:\CurrentUser\My
$ca = [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks')
Remove-Item $cert.PSPath
function Set-Profile([string] $File, [int] $Port) {
    Set-Content $File ("client`nremote 127.0.0.1 $Port tcp`nauth-user-pass`n" +
        "<ca>`n-----BEGIN CERTIFICATE-----`n$ca`n-----END CERTIFICATE-----`n</ca>")
}

if ($Previous) {
    Check "the previous version installs ($(Split-Path $Previous -Leaf))" { (Start-Setup $Previous) -eq 0 -and (Wait-Service) }
    $kept = Join-Path $env:TEMP 'kept.ovpn'
    Set-Profile $kept 1
    Check '  and takes a profile' { & $ctl import $kept | Out-Host; $LASTEXITCODE -eq 0 }
    Check 'it is upgraded' { (Start-Setup $Setup) -eq 0 -and (Wait-Service) }
    Check '  the profile is kept' { (Get-Profiles) -match 'kept' }
    Check '  vpnctl is on the PATH, once' { Test-OnPath }
}

Check 'setup succeeds' { (Start-Setup $Setup) -eq 0 }
Check 'the service runs' { (Get-Service vpnsuite).Status -eq 'Running' }
Check '  as LocalSystem, with quotes around its path' {
    $s = Get-CimInstance Win32_Service -Filter "Name='vpnsuite'"
    $s.StartName -eq 'LocalSystem' -and $s.PathName.StartsWith('"') -and $s.StartMode -eq 'Auto'
}
Check 'the group exists' { Get-LocalGroup vpnsuite }
Check 'ordinary users have no access to the data' {
    $acl = Get-Acl $data
    $ids = $acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
    $acl.AreAccessRulesProtected -and -not ($ids | Where-Object { $_ -notin 'S-1-5-18', 'S-1-5-32-544' })
}
Check 'the service keeps a log file' { (Get-Content "$data\daemon.log" | Out-String) -match 'vpn-daemon .* started' }
Check '  which only the system and administrators may read' {
    $ids = (Get-Acl "$data\daemon.log").Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
    $ids -and -not ($ids | Where-Object { $_ -notin 'S-1-5-18', 'S-1-5-32-544' })
}
Check '  and notes its start in the event log' {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'VPN Suite' } | Where-Object { $_.Properties[0].Value -match 'started' }
}
Check 'the installing account needs no new sign-in' {
    Test-PipeAllows ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
}
Check '  and not everyone is let in' { -not (Test-PipeAllows 'S-1-5-4') }
Check 'vpnctl reaches the service' { & $ctl status | Out-Host; $LASTEXITCODE -eq 0 }
Check '  and is on the PATH, once' { Test-OnPath }
Check '  so that a new program finds it' {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    cmd /c 'vpnctl status' | Out-Host
    $LASTEXITCODE -eq 0
}
Check 'the third-party notices are installed' {
    Select-String -Quiet -SimpleMatch 'OpenVPN 3 Core' "$app\THIRD-PARTY-NOTICES.txt"
}
Check 'the pipe name cannot be taken' {
    try { [IO.Pipes.NamedPipeServerStream]::new('vpnsuite', 'InOut', 1).Dispose(); $false } catch { $true }
}
Check 'a second service refuses to start' {
    & "$app\vpn-daemon.exe" run --console --pipe '\\.\pipe\vpnsuite-2' 2>&1 | Out-String | Select-String 'already running'
}

# A server that accepts the connection and then says nothing. Far enough to see the
# engine, its adapter and its rights.
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$ovpn = Join-Path $env:TEMP 'silent.ovpn'
Set-Profile $ovpn $listener.LocalEndpoint.Port
Check 'a profile can be imported' { & $ctl import $ovpn | Out-Host; $LASTEXITCODE -eq 0 }

function Start-Silent {
    'x' | & $ctl connect silent -u x --password-stdin --no-wait | Out-Host
    foreach ($i in 1..300) { Start-Sleep -Milliseconds 100; if ($listener.Pending()) { return $true } }
    & $ctl logs | Out-Host
    $false
}
Check 'the engine starts and contacts the server' { Start-Silent }
Check '  with an adapter of its own' { Get-NetAdapter -Name vpnsuite0 }
Check '  as Local Service, not as the system' {
    # The other one, "--adapter", keeps the adapter and needs the rights of the system.
    $owners = Get-CimInstance Win32_Process -Filter "Name='ovpn3-engine.exe'" | ForEach-Object {
        $kind = if ($_.CommandLine -like '*--adapter*') { 'adapter' } else { 'engine' }
        "$kind $((Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid)"
    }
    Write-Host "      $($owners -join ', ')"
    ($owners | Sort-Object) -join ', ' -eq 'adapter S-1-5-18, engine S-1-5-19'
}
Check '  with low integrity' {
    # whoami cannot look at other processes, but the engine checks itself and ends
    # with "cannot give up privileges" if anything is left.
    -not (& $ctl logs | Select-String 'cannot give up|still runs')
}
Check 'disconnecting ends the engine and removes the adapter' {
    & $ctl disconnect | Out-Host
    foreach ($i in 1..50) {
        Start-Sleep -Milliseconds 100
        if (-not (Get-Process ovpn3-engine -ErrorAction SilentlyContinue)) { break }
    }
    -not (Get-Process ovpn3-engine -ErrorAction SilentlyContinue) -and
        -not (Get-NetAdapter -Name vpnsuite0 -ErrorAction SilentlyContinue)
}
$listener.Stop(); $listener.Start()
$port = $listener.LocalEndpoint.Port
(Get-Content $ovpn) -replace '^remote .*', "remote 127.0.0.1 $port tcp" | Set-Content $ovpn
& $ctl remove silent | Out-Host
& $ctl import $ovpn | Out-Host
Check 'the engine dies with the service' {
    $null = Start-Silent
    if (-not (Get-Process ovpn3-engine -ErrorAction SilentlyContinue)) { throw 'it did not run' }
    Stop-Process -Force -Id (Get-CimInstance Win32_Service -Filter "Name='vpnsuite'").ProcessId
    Start-Sleep 1
    -not (Get-Process ovpn3-engine -ErrorAction SilentlyContinue)
}
Check 'Windows starts the service again after a crash' {
    foreach ($i in 1..100) { Start-Sleep -Milliseconds 100; if (Test-Pipe) { break } }
    & $ctl status | Out-Host
    $LASTEXITCODE -eq 0
}
Check '  none of our routes are left' { -not (Get-OurRoutes) }
$listener.Stop()

Check 'it can be installed for everyone' { (Start-Setup $Setup '/VPNUSERS=everyone') -eq 0 }
Check '  everyone is let in' { Test-PipeAllows 'S-1-5-4' }
Check '  an update keeps the choice' { (Start-Setup $Setup) -eq 0 -and (Test-PipeAllows 'S-1-5-4') }
Check '  and it can be taken back' { (Start-Setup $Setup '/VPNUSERS=me') -eq 0 -and -not (Test-PipeAllows 'S-1-5-4') }

Check 'it can be removed' { (Start-Setup (Get-ChildItem "$app\unins*.exe").FullName) -eq 0 }
Start-Sleep 3 # the uninstaller works on from a copy of itself
Check '  the service is gone' { -not (Get-Service vpnsuite -ErrorAction SilentlyContinue) }
Check '  the group is gone' { -not (Get-LocalGroup vpnsuite -ErrorAction SilentlyContinue) }
Check '  the programs are gone' { -not (Test-Path $ctl) }
Check '  the routes are as before' {
    $before -eq (Get-NetRoute | Sort-Object DestinationPrefix, ifIndex | Select-Object DestinationPrefix, NextHop, ifIndex | Out-String)
}
Check '  the PATH is as before' { (Get-MachinePath).TrimEnd(';') -eq $pathBefore }
Check '  but the profiles stay, without /PURGE' { Test-Path $data }

Check 'installed again' { (Start-Setup $Setup) -eq 0 -and (Wait-Service) }
Check '  the profile is still there' { (Get-Profiles) -match 'silent' }
Check 'removed with /PURGE' { (Start-Setup (Get-ChildItem "$app\unins*.exe").FullName '/PURGE') -eq 0 }
Start-Sleep 3
Check '  the profiles are gone' { -not (Test-Path $data) }
Check '  and the programs' { -not (Test-Path $ctl) }
Check '  the PATH is as before' { (Get-MachinePath).TrimEnd(';') -eq $pathBefore }

if ($script:failed) { Get-Content $log -Tail 60; throw "$script:failed checks failed" }
Write-Host 'All checks passed.'
