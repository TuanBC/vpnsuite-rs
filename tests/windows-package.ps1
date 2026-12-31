# Installs the Windows package, uses the service and removes everything again.
# Run it as administrator, on a machine that may be changed:
#
#   tests\windows-package.ps1 dist\vpnsuite-0.1.0-setup.exe
param([Parameter(Mandatory, Position = 0)] [string] $Setup)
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
function Start-Setup([string] $File) {
    (Start-Process $File -Wait -PassThru -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', "/LOG=`"$log`"").ExitCode
}
# Routes with our mark, as in crates/core-net.
function Get-OurRoutes { Get-NetRoute -ErrorAction SilentlyContinue | Where-Object RouteMetric -In 57, 58 }
function Test-Pipe { Test-Path '\\.\pipe\vpnsuite' }

$before = Get-NetRoute | Sort-Object DestinationPrefix, ifIndex | Select-Object DestinationPrefix, NextHop, ifIndex | Out-String

Check 'setup succeeds' { (Start-Setup $Setup) -eq 0 }
Check 'the service runs' { (Get-Service vpnsuite).Status -eq 'Running' }
Check '  as LocalSystem, with quotes around its path' {
    $s = Get-CimInstance Win32_Service -Filter "Name='vpnsuite'"
    $s.StartName -eq 'LocalSystem' -and $s.PathName.StartsWith('"') -and $s.StartMode -eq 'Auto'
}
Check 'the tunnel adapter exists' { Get-NetAdapter -Name vpnsuite0 -IncludeHidden }
Check 'the group exists' { Get-LocalGroup vpnsuite }
Check 'ordinary users have no access to the data' {
    $acl = Get-Acl $data
    $ids = $acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
    $acl.AreAccessRulesProtected -and -not ($ids | Where-Object { $_ -notin 'S-1-5-18', 'S-1-5-32-544' })
}
Check 'vpnctl reaches the service' { & $ctl status | Out-Host; $LASTEXITCODE -eq 0 }
Check 'the pipe name cannot be taken' {
    try { [IO.Pipes.NamedPipeServerStream]::new('vpnsuite', 'InOut', 1).Dispose(); $false } catch { $true }
}
Check 'a second service refuses to start' {
    & "$app\vpn-daemon.exe" run --console --pipe '\\.\pipe\vpnsuite-2' 2>&1 | Out-String | Select-String 'already running'
}

# A server that does not exist: starts OpenVPN, which then finds nobody.
$fingerprint = (1..32 | ForEach-Object { '{0:x2}' -f $_ }) -join ':'
$profile1 = Join-Path $env:TEMP 'nobody.ovpn'
Set-Content $profile1 "client`nremote 127.0.0.1 9`nauth-user-pass`npeer-fingerprint $fingerprint"
Check 'a profile can be imported' { & $ctl import $profile1 | Out-Host; $LASTEXITCODE -eq 0 }
Check 'OpenVPN starts' {
    'x' | & $ctl connect nobody -u x --password-stdin --no-wait | Out-Host
    Start-Sleep 5
    Get-Process openvpn
}
Check '  no password file is left' { -not (Test-Path (Join-Path $data 'openvpn.key')) }
Check '  and it dies with the service' {
    Stop-Process -Force -Id (Get-CimInstance Win32_Service -Filter "Name='vpnsuite'").ProcessId
    Start-Sleep 1
    -not (Get-Process openvpn -ErrorAction SilentlyContinue)
}
Check 'Windows starts the service again after a crash' {
    foreach ($i in 1..100) { Start-Sleep -Milliseconds 100; if (Test-Pipe) { break } }
    & $ctl status | Out-Host
    $LASTEXITCODE -eq 0
}
Check '  none of our routes are left' { -not (Get-OurRoutes) }

Check 'it can be removed' { (Start-Setup (Get-ChildItem "$app\unins*.exe").FullName) -eq 0 }
Start-Sleep 3 # the uninstaller works on from a copy of itself
Check '  the service is gone' { -not (Get-Service vpnsuite -ErrorAction SilentlyContinue) }
Check '  the group is gone' { -not (Get-LocalGroup vpnsuite -ErrorAction SilentlyContinue) }
Check '  the programs are gone' { -not (Test-Path $ctl) }
Check '  the routes are as before' {
    $before -eq (Get-NetRoute | Sort-Object DestinationPrefix, ifIndex | Select-Object DestinationPrefix, NextHop, ifIndex | Out-String)
}

if ($script:failed) { Get-Content $log -Tail 60; throw "$script:failed checks failed" }
Write-Host 'All checks passed.'
