# Connects the installed Windows package to real servers and checks where traffic and
# name lookups go. One step per call:
#
#   tests\windows-e2e.ps1 Install -Setup vpnsuite-setup.exe -OpenVpnMsi openvpn.msi -QemuSetup qemu.exe
#   tests\windows-e2e.ps1 Server -ServerDir dir      # of tests/windows-e2e/build-server.sh
#   tests\windows-e2e.ps1 OpenVpn -ServerDir dir
#   tests\windows-e2e.ps1 WireGuard -ServerDir dir
#   tests\windows-e2e.ps1 Diagnose                   # prints what helps after a failure
#   tests\windows-e2e.ps1 Restore                    # removes all of it again
#
# Run it as administrator in PowerShell 7, on a machine that may be thrown away. The
# VPN servers run in a Linux machine under QEMU (no virtualisation needed), on a
# network of their own: the host is 10.77.0.1, the machine 10.77.0.2, on a
# TAP-Windows6 adapter without a gateway. Behind the tunnels is 10.99.0.1, and names
# below vpn.test exist only there. The tunnels are split, so that the machine stays
# connected to everything else.
#
# Not checked here: a full tunnel (it would cut off the machine), IPv6, and that no
# name lookup leaves by another way at the same time.
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('Install', 'Server', 'OpenVpn', 'WireGuard', 'Diagnose', 'Restore')]
    [string] $Step,
    [string] $Setup = '',
    [string] $OpenVpnMsi = '',
    [string] $QemuSetup = '',
    [string] $ServerDir = ''
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$work = Join-Path ($env:RUNNER_TEMP ?? $env:TEMP) 'vpnsuite-e2e'
$null = New-Item -ItemType Directory -Force $work
$app = Join-Path $env:ProgramFiles 'VPN Suite'
$data = Join-Path $env:ProgramData 'VPN Suite'
$ctl = Join-Path $app 'vpnctl.exe'
$tapctl = Join-Path $env:ProgramFiles 'OpenVPN\bin\tapctl.exe'
$qemu = Join-Path $work 'qemu\qemu-system-x86_64.exe'
$console = Join-Path $work 'server-console.log'
$lan = 'vpnsuite-e2e-lan'
$hostAddress = '10.77.0.1'
$serverAddress = '10.77.0.2'
$watchdog = 'vpnsuite-e2e-restore'
# Rules of ours in the name resolution policy table, as in crates/core-net.
$ruleTables = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig',
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig'
$rulePrefix = '{6b1f7c52-93de-4c0a-8f64-2d5ac07e91'
$script:failed = 0

# --- Helpers --------------------------------------------------------------------

function Check([string] $Name, [scriptblock] $Test) {
    try { $ok = [bool](& $Test | Select-Object -Last 1); $why = '' } catch { $ok = $false; $why = "$_" }
    if ($ok) { Write-Host "PASS  $Name" } else { $script:failed++; Write-Host "FAIL  $Name  $why" }
}

# Tries until it is true or the time is up.
function Wait-Until([scriptblock] $Test, [int] $Seconds) {
    $end = (Get-Date).AddSeconds($Seconds)
    do {
        try { if ([bool](& $Test | Select-Object -Last 1)) { return $true } } catch { Write-Verbose "$_" }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $end)
    $false
}

# Runs a program, prints what it says, and does not wait for ever. Returns its exit
# code, or -1 if it had to be stopped.
function Invoke-Limited([string] $File, [string[]] $Arguments, [int] $Seconds = 60) {
    $start = [Diagnostics.ProcessStartInfo]::new($File)
    foreach ($a in $Arguments) { $start.ArgumentList.Add($a) }
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    $out = $process.StandardOutput.ReadToEndAsync()
    $err = $process.StandardError.ReadToEndAsync()
    if ($process.WaitForExit($Seconds * 1000)) { $code = $process.ExitCode }
    else { $process.Kill($true); $code = -1; Write-Host "      stopped after $Seconds s: $File" }
    foreach ($task in $out, $err) {
        if ($task.Wait(5000) -and $task.Result) { Write-Host $task.Result.TrimEnd() }
    }
    $code
}
function Invoke-Ctl([string[]] $Arguments, [int] $Seconds = 60) { Invoke-Limited $ctl $Arguments $Seconds }

# What the web server behind an address says, or nothing if it cannot be reached.
# With -From, the request is bound to that address of this computer.
function Get-Caller([string] $Address, [string] $From = '') {
    $bound = if ($From) { '--interface', $From } else { @() }
    $answer = & curl.exe -s --noproxy '*' --connect-timeout 5 --max-time 8 @bound "http://$Address/cgi-bin/ip" 2>$null
    if ($LASTEXITCODE -eq 0) { "$answer".Trim() } else { '' }
}
function Get-Address([string] $Name) {
    Clear-DnsClientCache
    try { ([Net.Dns]::GetHostAddresses($Name) | ForEach-Object IPAddressToString) -join ' ' } catch { '' }
}
function New-TestName { "n$([guid]::NewGuid().ToString('n').Substring(0, 12)).vpn.test" }
function Get-Console { if (Test-Path $console) { Get-Content $console -Raw } else { '' } }
function Test-Internet { Test-NetConnection github.com -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue }

# Our routes: metric 57 carries traffic, 58 refuses it (crates/core-net).
function Get-OurRoutes { @(Get-NetRoute -ErrorAction SilentlyContinue | Where-Object RouteMetric -In 57, 58) }
function Get-OurRules {
    foreach ($table in $ruleTables) {
        Get-ChildItem $table -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName.StartsWith($rulePrefix, 'OrdinalIgnoreCase') }
    }
}
# The names of our filters in the Windows Filtering Platform.
function Get-OurFilters {
    $file = Join-Path $work 'wfp-filters.xml'
    Remove-Item $file -ErrorAction SilentlyContinue
    if ((Invoke-Limited netsh.exe 'wfp', 'show', 'filters', "file=$file", 'verbose=on' 60) -ne 0) {
        throw 'netsh cannot list the filters'
    }
    # Not matching would read as "no filters", so the list must be real.
    $text = Get-Content $file -Raw
    if ($text -notmatch '<filterId>') { throw 'netsh listed no filters at all' }
    @([regex]::Matches($text, '<name>(VPN Suite: [^<]*)</name>') | ForEach-Object { $_.Groups[1].Value })
}

# --- Steps ----------------------------------------------------------------------

function Install-All {
    # Should a later step hang or be cut off, the system itself restores.
    $action = New-ScheduledTaskAction -Execute (Get-Process -Id $PID).Path `
        -Argument "-NoProfile -File `"$PSCommandPath`" Restore"
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(35)
    $null = Register-ScheduledTask -TaskName $watchdog -Action $action -Trigger $trigger -User SYSTEM `
        -RunLevel Highest -Force

    $log = Join-Path $work 'openvpn-msi.log'
    $msi = (Resolve-Path $OpenVpnMsi).Path
    $code = Invoke-Limited msiexec.exe '/i', $msi, 'ADDLOCAL=OpenVPN,Drivers,Drivers.TAPWindows6', '/qn',
        '/norestart', '/l*v', $log 240
    if ($code -notin 0, 3010) { Get-Content $log -Tail 40; throw "OpenVPN setup failed ($code)" }
    if ((Invoke-Limited $tapctl 'create', '--hwid', 'root\tap0901', '--name', $lan 120) -ne 0) {
        throw 'cannot create the TAP adapter'
    }
    Get-NetAdapter | Format-Table Name, InterfaceDescription, Status | Out-Host

    # NSIS: /D must be last and without quotes.
    $code = Invoke-Limited (Resolve-Path $QemuSetup).Path '/S', "/D=$(Join-Path $work 'qemu')" 420
    if ($code -ne 0 -or -not (Test-Path $qemu)) { throw "QEMU setup failed ($code)" }

    $log = Join-Path $work 'vpnsuite-setup.log'
    $code = Invoke-Limited (Resolve-Path $Setup).Path '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$log" 180
    if ($code -ne 0) { Get-Content $log -Tail 60; throw "VPN Suite setup failed ($code)" }
    Check 'the installed service answers' { Wait-Until { (Invoke-Ctl 'status' 10) -eq 0 } 30 }
}

function Start-Server {
    $dir = (Resolve-Path $ServerDir).Path
    # Through cmd, so that what QEMU says goes to a file, and hidden and through the
    # shell, so that it keeps running after this step without holding its output.
    $command = "`"$qemu`" -accel tcg,thread=multi -cpu max -smp 2 -m 768 -display none -monitor none -no-reboot " +
        "-serial `"file:$console`" -netdev tap,id=n0,ifname=$lan -device virtio-net-pci,netdev=n0 " +
        "-kernel `"$dir\vmlinuz`" -initrd `"$dir\initrd`" -append `"console=ttyS0 quiet panic=-1 loglevel=3`" " +
        "2>`"$work\qemu-errors.log`""
    Set-Content (Join-Path $work 'server.cmd') $command
    $shell = Start-Process cmd.exe -ArgumentList "/c `"$work\server.cmd`"" -WindowStyle Hidden -PassThru

    # cmd ends when QEMU does. QEMU itself may not be there yet at the first look.
    $null = Wait-Until { (Get-Console) -match 'E2E-SERVER-(READY|FAILED)' -or $shell.HasExited } 300
    if ((Get-Console) -notmatch 'E2E-SERVER-READY') {
        Get-Content "$work\qemu-errors.log" -ErrorAction SilentlyContinue | Out-Host
        Get-Console | Out-Host
        throw 'the server machine did not get ready'
    }
    # No gateway and no name server: this network leads only to the machine.
    Get-NetIPAddress -InterfaceAlias $lan -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    $null = New-NetIPAddress -InterfaceAlias $lan -IPAddress $hostAddress -PrefixLength 24
    Check 'the server is reachable on its own network' {
        Wait-Until { (Get-Caller $serverAddress) -eq $hostAddress } 60
    }
}

# Imports the profile, connects as a split tunnel with the local network allowed and
# then blocked, and checks each time that nothing of it remains.
function Test-Protocol([string] $Id, [string] $File, [string] $TunnelPrefix, [string] $NameServer) {
    $null = Invoke-Ctl 'disconnect' 30
    $null = Invoke-Ctl 'remove', $Id 30 # left over from an earlier run
    Check 'the profile is imported' { (Invoke-Ctl 'import', (Join-Path $ServerDir $File) 30) -eq 0 }

    Check 'before: the test network cannot be reached' { -not (Get-Caller '10.99.0.1') }
    Check 'before: its names do not exist' { -not (Get-Address (New-TestName)) }
    Check 'before: the local network can be reached' { (Get-Caller $serverAddress) -eq $hostAddress }
    # The same the way a check below asks, so that its refusal means something.
    Check 'before: also from the local address' { (Get-Caller $serverAddress $hostAddress) -eq $hostAddress }
    Check 'before: none of our filters, rules or routes' {
        -not (Get-OurFilters) -and -not (Get-OurRules) -and -not (Get-OurRoutes)
    }

    foreach ($mode in 'allow', 'block') {
        Write-Host "--- $Id, local network: $mode"
        Check 'the setting is taken' { (Invoke-Ctl 'options', $Id, '--local-network', $mode 30) -eq 0 }
        Check 'it connects' {
            (Invoke-Ctl 'connect', $Id 90) -eq 0 -and
                (& $ctl status | Select-Object -First 1) -match '^Connected'
        }

        Check 'traffic to the test network goes through the tunnel' {
            $script:caller = ''
            $null = Wait-Until { $script:caller = Get-Caller '10.99.0.1'; $script:caller } 20
            Write-Host "      the server sees $script:caller"
            $script:caller.StartsWith($TunnelPrefix)
        }
        Check '  by way of the tunnel adapter' {
            (Find-NetRoute -RemoteIPAddress 10.99.0.1 | Select-Object -First 1).InterfaceAlias -eq 'vpnsuite0'
        }
        $testName = New-TestName
        Check "names of the VPN are resolved ($testName)" { (Get-Address $testName) -eq '10.99.0.1' }
        Check "  by the VPN's name server, asked through the tunnel" {
            Wait-Until { (Get-Console) -match "query\[A\] $testName from $([regex]::Escape($TunnelPrefix))" } 15
        }
        Check 'other names do not go there' {
            $found = Get-Address 'github.com'
            # The log arrives with a delay: once a later question of the VPN's is in
            # it, one for github.com would be too.
            $later = New-TestName
            $null = Get-Address $later
            $logged = Wait-Until { (Get-Console) -match "query\[A\] $later from" } 15
            $found -and $logged -and (Get-Console) -notmatch 'query\[\w+\] github\.com from'
        }
        Check 'what is not meant for the VPN still arrives' {
            (Find-NetRoute -RemoteIPAddress 1.1.1.1 | Select-Object -First 1).InterfaceAlias -ne 'vpnsuite0' -and
                (Test-Internet)
        }
        Check 'a name rule and a route of ours are in place' {
            $route = Get-NetRoute -DestinationPrefix '10.99.0.0/24' -InterfaceAlias vpnsuite0
            $rules = @(Get-OurRules)
            $rules.Count -and $route.RouteMetric -eq 57 -and
                ($rules | ForEach-Object { $_.GetValue('GenericDNSServers') }) -contains $NameServer
        }

        $filters = @(Get-OurFilters)
        Write-Host "      filters of ours: $($filters.Count)"
        if ($mode -eq 'block') {
            Check 'filter rules are installed, among them refusing ones' {
                $filters -contains 'VPN Suite: block outside the tunnel' -and $filters -contains 'VPN Suite: allow'
            }
            Check 'the local network is refused' { -not (Get-Caller $serverAddress) }
            Check '  also for a program bound to the local address' {
                -not (Get-Caller $serverAddress $hostAddress)
            }
        } else {
            Check 'the local network stays reachable' { (Get-Caller $serverAddress) -eq $hostAddress }
        }

        Check 'it disconnects' { (Invoke-Ctl 'disconnect' 30) -eq 0 }
        Check '  the filters are removed' { Wait-Until { -not (Get-OurFilters) } 15 }
        Check '  the name rules are removed' { -not (Get-OurRules) }
        Check '  the routes are removed' { Wait-Until { -not (Get-OurRoutes) } 10 }
        Check '  the adapter is gone' { Wait-Until { -not (Get-NetAdapter -Name vpnsuite0 -ea SilentlyContinue) } 10 }
        Check '  the test network cannot be reached any more' { -not (Get-Caller '10.99.0.1') }
        Check '  the local network can be reached' { Wait-Until { (Get-Caller $serverAddress) -eq $hostAddress } 10 }
    }
}

# Prints everything, whatever of it fails.
function Write-Diagnostics {
    $ErrorActionPreference = 'Continue'
    function Show([string] $Title, [scriptblock] $What) {
        Write-Host "::group::$Title"
        try { & $What 2>&1 | Out-String -Width 220 | Write-Host } catch { Write-Host "$_" }
        Write-Host '::endgroup::'
    }
    Show 'vpnctl status' { $null = Invoke-Ctl 'status' 15 }
    Show 'vpnctl logs' { $null = Invoke-Ctl 'logs' 15 }
    Show 'daemon.log' { Get-Content "$data\daemon.log" -Tail 300 }
    Show 'journal' { Get-Content "$data\journal.json" }
    Show 'event log' {
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'VPN Suite' } -MaxEvents 40 |
            Format-List TimeCreated, Message
    }
    Show 'processes' { Get-Process vpn-daemon, ovpn3-engine, qemu-system-x86_64 -ea SilentlyContinue }
    Show 'adapters' { Get-NetAdapter -IncludeHidden | Format-Table Name, InterfaceDescription, Status, ifIndex }
    Show 'addresses' { Get-NetIPAddress | Format-Table InterfaceAlias, IPAddress, PrefixLength, AddressState }
    Show 'routes' { Get-NetRoute | Format-Table DestinationPrefix, NextHop, InterfaceAlias, RouteMetric, Protocol }
    Show 'name servers' { Get-DnsClientServerAddress; Get-DnsClientNrptPolicy -Effective }
    Show 'name rules' { Get-OurRules | ForEach-Object { $_; $_ | Get-ItemProperty } }
    Show 'firewall filters of ours' {
        $null = Get-OurFilters
        $xml = [xml](Get-Content (Join-Path $work 'wfp-filters.xml') -Raw)
        $xml.SelectNodes("//item[starts-with(displayData/name, 'VPN Suite')]") | ForEach-Object OuterXml
    }
    Show 'server console' { Get-Content $console -Tail 300; Get-Content "$work\qemu-errors.log" }
}

# Removes everything again, also after a step that failed half way. Every part runs
# whether or not the one before it worked.
function Restore-All {
    $ErrorActionPreference = 'Continue'
    function Try-It([string] $Title, [scriptblock] $What) {
        Write-Host "restore: $Title"
        try { & $What 2>&1 | Out-Host } catch { Write-Host "  $_" }
    }
    if (Test-Path $ctl) {
        Try-It 'disconnect' { $null = Invoke-Ctl 'disconnect' 30 }
    }
    $uninstaller = Get-ChildItem "$app\unins*.exe" -ea SilentlyContinue | Select-Object -First 1
    if ($uninstaller) {
        # It stops the service, which undoes its changes.
        Try-It 'uninstall' {
            $null = Invoke-Limited $uninstaller.FullName '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/PURGE' 120
            # It works on from a copy of itself, which removes this file last. What
            # follows must not get in its way.
            if (-not (Wait-Until { -not (Test-Path $uninstaller.FullName) } 90)) { Write-Host '  still there' }
        }
    }
    Try-It 'stop what still runs' {
        Stop-Service vpnsuite -Force -ea SilentlyContinue
        Get-Process vpn-daemon, ovpn3-engine -ea SilentlyContinue | Stop-Process -Force
        # The uninstaller should have removed it.
        if (Test-Path "$app\vpn-daemon.exe") { $null = Invoke-Limited "$app\vpn-daemon.exe" 'uninstall' 60 }
    }
    Try-It 'remove name rules that are left' {
        Get-OurRules | ForEach-Object { Write-Host "  LEFT OVER: $($_.Name)"; Remove-Item $_.PSPath -Recurse -Force }
        Clear-DnsClientCache
    }
    Try-It 'remove routes that are left' {
        Get-OurRoutes | ForEach-Object {
            Write-Host "  LEFT OVER: $($_.DestinationPrefix) on $($_.InterfaceAlias)"
            $_ | Remove-NetRoute -Confirm:$false
        }
    }
    Try-It 'stop the server' { Get-Process qemu-system-x86_64 -ea SilentlyContinue | Stop-Process -Force }
    if (Test-Path $tapctl) {
        Try-It 'remove the TAP adapter' { $null = Invoke-Limited $tapctl 'delete', $lan 60 }
    }
    Try-It 'remove the watchdog' { Unregister-ScheduledTask -TaskName $watchdog -Confirm:$false -ea SilentlyContinue }
    Try-It 'the network' {
        $left = @(Get-OurFilters)
        Write-Host "  filters of ours: $($left.Count); internet reachable: $(Test-Internet)"
    }
}

switch ($Step) {
    'Install' { Install-All }
    'Server' { Start-Server }
    'OpenVpn' { Test-Protocol 'ovpn' 'ovpn.ovpn' '10.8.0.' '10.8.0.1' }
    'WireGuard' { Test-Protocol 'wg' 'wg.conf' '10.9.0.' '10.9.0.1' }
    'Diagnose' { Write-Diagnostics }
    'Restore' { Restore-All }
}
if ($script:failed) { throw "$script:failed checks failed" }
Write-Host "Step $Step is done."
exit 0
