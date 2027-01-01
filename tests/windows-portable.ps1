# Runs the portable version of the Windows package and connects as far as possible
# without a VPN server. Needs administrator rights, and VPN Suite not installed:
#
#   tests\windows-portable.ps1 dist\windows-portable\vpnsuite-0.1.0-portable.zip
param([Parameter(Mandatory, Position = 0)] [string] $Zip)
$ErrorActionPreference = 'Stop'

$dir = Join-Path $env:TEMP 'vpnsuite portable' # with a space, as people have them
Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
Expand-Archive $Zip $dir
$app = (Get-ChildItem $dir).FullName
$ctl = Join-Path $app 'vpnctl.exe'

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$cert = New-SelfSignedCertificate -Subject 'CN=silent' -CertStoreLocation Cert:\CurrentUser\My
$ca = [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks')
Remove-Item $cert.PSPath
$ovpn = Join-Path $dir 'silent.ovpn'
Set-Content $ovpn ("client`nremote 127.0.0.1 $($listener.LocalEndpoint.Port) tcp`nauth-user-pass`n" +
    "<ca>`n-----BEGIN CERTIFICATE-----`n$ca`n-----END CERTIFICATE-----`n</ca>")

# As in "Start VPN Suite.cmd".
$daemon = Start-Process "$app\vpn-daemon.exe" 'run --console --keep-administrator' -PassThru -WindowStyle Hidden
try {
    foreach ($i in 1..100) { if (Test-Path '\\.\pipe\vpnsuite') { break }; Start-Sleep -Milliseconds 100 }
    & $ctl status
    if ($LASTEXITCODE) { throw 'vpnctl does not reach the daemon' }
    & $ctl import $ovpn
    'x' | & $ctl connect silent -u x --password-stdin --no-wait
    foreach ($i in 1..300) { if ($listener.Pending()) { break }; Start-Sleep -Milliseconds 100 }
    if (-not $listener.Pending()) { throw 'the engine did not contact the server' }
    if (-not (Get-NetAdapter -Name vpnsuite0)) { throw 'there is no adapter' }
    & $ctl disconnect
    & $ctl remove silent
} finally {
    & $ctl logs
    Stop-Process -Id $daemon.Id -Force -ErrorAction SilentlyContinue
}
Write-Host 'All checks passed.'
