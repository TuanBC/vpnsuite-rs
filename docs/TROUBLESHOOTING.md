# Troubleshooting

See also the [user guide](USER_GUIDE.md).

## Blocked: nothing gets through

The state is **Blocked** when a VPN connection that was up ended without you asking: for example a rejected password, a
wrong certificate, or a crashed engine; also when the VPN ends during a timed pause or cannot resume; and, on Linux,
after the service was stopped, restarted or killed, or the computer rebooted, while the VPN protected your traffic.
Traffic that used the VPN is refused on purpose. The status shows the reason.

- **To use the normal network:** choose **Use the normal connection** in the app, or run `vpnctl disconnect`.
- **To get the VPN back:** choose **Connect again**, or run `vpnctl connect NAME`. Traffic stays blocked until the new
  tunnel is up, and stays blocked if the attempt fails.
- Stopping or restarting the service, or restarting the computer, **does not** end the block on Linux. On Windows it does.

With a split tunnel only the networks that went through the VPN are refused. If the log says "All traffic is blocked, not
only the VPN's networks", the server sent more settings than can be applied.

While blocked, the service looks up the server's name itself, at the DNS servers you used before the VPN. After a move to
another network those may not answer: disconnect, then connect again.

### The service is gone and the network stays blocked

This can happen if the service was stopped, or was killed and does not start again, while the VPN protected your traffic.
On Linux, start it (`sudo systemctl start vpnsuite`) and disconnect, or, as root:

```bash
/usr/libexec/vpnsuite/vpn-daemon --recover   # routes, DNS and filter, from the journal
```

[SECURITY.md](../SECURITY.md#while-connected-or-blocked) has the commands for when the program is gone too. On Windows,
restart the computer.

## The app says the service is not running

`vpnctl` says `cannot reach the VPN service at ...`.

**Linux**

```bash
systemctl status vpnsuite
journalctl -u vpnsuite -b
sudo systemctl restart vpnsuite
```

**Windows** (the portable version runs only while its window is open)

```powershell
Get-Service vpnsuite
Start-Service vpnsuite      # as administrator
```

If it does not start, look in **Event Viewer → Windows Logs → Application** for the source **VPN Suite**. The service needs
the services *Base Filtering Engine* and *DNS Client*.

## "The VPN service and this program do not fit together"

This happens after an update while the old program or the old service still runs. Close the app (also in the tray) and
start it again; if the message stays, restart the computer, or on Linux `sudo systemctl restart vpnsuite`. Restarting the
service ends the connection, and on Linux the state is then Blocked: connect again or disconnect.

## "No access to the VPN service"

`vpnctl` says `not allowed to control the VPN`.

**Linux:** `sudo usermod -aG vpnsuite "$USER"`, then sign out completely and in again. `id` must list `vpnsuite`.

**Windows:** run the setup again and choose who may use the VPN, or as administrator run
`net localgroup vpnsuite NAME /add`; then sign out and in. The portable version lets only administrators in.

## Other service errors

| Message | What to do |
| :--- | :--- |
| `another vpn-daemon is already running` | Only one may run. Stop the other one (an installed service, or a portable window) |
| `the account "vpnsuite-engine" does not exist or is root` | Reinstall the package |
| `group "vpnsuite" does not exist: only root can control the VPN` (Linux) | Reinstall the package |
| `no group "vpnsuite" on this computer, so only administrators can control the VPN` (Windows) | Normal for the portable version, which shows this in its window |
| `corrupt journal ...` | The service does not start until the file is moved away, see [below](#corrupt-journal) |
| `the service can only be installed from the Program Files folder` | Use the setup, not a copied `vpn-daemon.exe` |
| `another program or a group policy already directs all DNS queries` (Windows) | Another VPN or a company policy owns DNS; disconnect or remove it |
| `another program's route to ... is in the way` (Windows) | Disconnect the other VPN |
| `the DNS Client service is not running` (Windows) | Start that service |
| `another program poses as the VPN Suite service` (Windows) | Something else created the service's pipe. Do not enter passwords; find that program |

## Corrupt journal

The journal lists the network changes VPN Suite has to undo. If the service cannot read it, it does not start, also after a
reboot, and on Windows the uninstaller stops too. Move the file away, keep it for your report, and restart the computer.

**Linux**

```bash
sudo mv /var/lib/vpnsuite/journal.json /var/lib/vpnsuite/journal.json.bad
sudo reboot
```

**Windows**, in PowerShell as administrator. Use **Restart**: with Fast Startup, shutting down is not a restart.

```powershell
Rename-Item "C:\ProgramData\VPN Suite\journal.json" journal.json.bad
Restart-Computer
```

Without the journal, VPN Suite no longer knows what to undo. The restart drops its routes (on Windows also its filters and
DNS rules). **On Linux, check DNS before you connect again:** where `/etc/resolv.conf` is a plain file (no
systemd-resolved), the original was recorded only in the journal, and a reboot alone may not bring it back. If the file
still starts with `# Generated by vpnsuite`, put your own `nameserver` lines back, or let the program that normally manages
the file rewrite it.

For a portable Windows version or an uninstall, rename the file and restart in the same way, then start or uninstall again.

The journal contains the addresses of VPN servers and your DNS settings. Remove them before you share it.

## The connection does not come up

- **Hotel, train or café network:** many want a sign-in on a web page first. Open any page in your browser, sign in, then
  connect. If you were **Blocked**, choose the normal connection first. On Linux with NetworkManager's connectivity check,
  the error says when such a page seems to be in the way.
- **"The server did not respond in time"**: nothing was established within a minute. Check the server name and port, and that
  your network allows them. With WireGuard, check the keys too (next point).
- **WireGuard shows "Securing the connection", then ends with the message above**: a WireGuard server does not say why it
  stays silent. Check the keys, the address and port, and that UDP is not blocked.
- **"The server rejected the username or password"**: the app asks again. A wrong saved password is replaced when you sign
  in with "Remember" ticked.
- **"This VPN uses outdated encryption"**: the server offers only ciphers such as Blowfish or 3DES. Its administrator must
  update it.
- **Blocked after choosing another profile:** a switch that fails stays blocked and names the new profile. **Connect
  again** tries it once more; **Use the normal connection** opens traffic.
- **"... which cannot work while traffic is blocked"**: the server wants a sign-in in the browser, and the browser
  cannot reach its page while the VPN holds traffic. Disconnect, then connect again.
- **"... a page whose address is not a plain web address"**: the server sent something other than an `http` or `https`
  address. Ask its administrator.
- **"The server asks for more to sign you in"**: answer the question, for example with a one-time code. The app and
  `vpnctl connect` ask; otherwise connect again.
- **"The sign-in has expired. Sign in again."**: the server no longer accepts its session token. Connect again, with a new
  code if it uses one.
- **"The passphrase of the PKCS#12 bundle is wrong"**: enter it again; leave it empty if the bundle has none.
- **"The PKCS#12 bundle cannot be read"**: it is damaged or uses encryption that is not supported. Convert it to PEM `ca`,
  `cert` and `key`.
- **"cannot set up the firewall"**: on Linux, check that `nftables` is installed and that the kernel supports it. Without the
  filter VPN Suite does not connect.
- **"The connection was lost, and this VPN does not allow keeping the password"**: the profile or server sets
  `auth-nocache`. Sign in again.

## A profile cannot be imported

| Message | Reason, and what you can do |
| :--- | :--- |
| `socks-proxy is not supported` | SOCKS proxies are not supported |
| `write an HTTP proxy as "http-proxy HOST PORT" ...` | The line names a password file or something unknown. For a proxy that needs a sign-in write `http-proxy HOST PORT auto`; you are asked for the name and password |
| `static-key profiles are not supported` | The profile uses `secret`. Ask for a certificate-based one |
| `bridged (tap) profiles are not supported` | Ask for a routed (`tun`) profile |
| `this profile uses "fragment"` | OpenVPN 3 has no `fragment`; it has to be removed on the server too |
| `use either one "pkcs12" bundle or "cert" and "key"` | Remove one of the two from the profile |
| `pkcs12 is damaged` / `contains no PKCS#12 bundle` | The `.p12` file is incomplete or something else |
| `certificates from the Windows certificate store` / `on smart cards and tokens (PKCS#11) are not supported` | Ask for the certificate and key as files |
| `checks the server with "verify-hash"` / `uses "x509-username-field"` / `only with "ns-cert-type"` | OpenVPN 3 cannot do this check. Ask for a profile that uses what the message names |
| `... refers to a separate file` / `cannot use ...` | Put the file in the profile's folder or below, and import again |
| `... is damaged` / `contains no complete PEM block` | The certificate or key is incomplete or not PEM |
| `the profile has no remote server` | A `remote` line is missing |
| `the profile is too large` / `has a line longer than 250 characters` / `contains binary data` | It is not a usable text profile (limit 256 KiB) |
| `[Interface] has no Address` / `no PrivateKey`, `no [Peer] has an Endpoint` | The WireGuard file is incomplete |
| `unknown setting "..."` / `unknown section` | The WireGuard file has something VPN Suite does not know |
| `a profile named "..." already exists` | Delete the old one, or use `vpnctl import FILE --name OTHER` |

**Import from a link** fails with `no secure connection` if the server's certificate is not one your system trusts, and
with `not a usable profile` if the address leads to a web page (often a sign-in page) or to a profile that names separate
files. Download the file with your browser then, and import it.

**"ignored: ..."** after an import is a warning: that setting was left out. If a connection then fails, this may be why
(for example `ignored: keysize`).

## Saved passwords and the keychain

"The password could not be saved in the system keychain": on Linux a Secret Service must be running and unlockable, such as
GNOME Keyring, KWallet or KeePassXC with that integration on. Without one the app simply asks every time.

The app uses a saved sign-in without asking; where the profile wants a one-time code, it still asks for that. It asks for
the password again where the profile's servers, certificate authority or HTTP proxy are not those it was typed for, and
once for a sign-in that was saved before this was recorded. To forget
it, or to sign in as somebody else, use the **…** button of the profile, or remove its entry yourself. There is one per profile: "VPN Suite sign-in" (Linux), or
in Windows Credential Manager a generic credential named after the profile's identifier and ending in `.vpnsuite`.

## Something on the local network or another VPN stopped working while connected

The packet filter refuses what would go around the tunnel. `vpnctl status` and `vpnctl leak-check` name routes that lead
past it.

- **Nothing on the local network answers:** the profile may block it. `vpnctl options NAME` shows "Local net blocked";
  `vpnctl options NAME --local-network allow` undoes that, from the next connect.
- **Names do not resolve in a full tunnel** and the status says the VPN sent no name server: servers on your local network,
  such as your router, are refused. Set **Name servers** in the profile's settings (or
  `vpnctl options NAME --dns ADDRESS`) and connect again.
- **"uses the public IPv6 addresses ... as many networks do":** nothing is wrong. Only private addresses count as local, so
  the machines of your network are not reached directly at their public addresses while connected.
- **Names of local devices are not found in a full tunnel:** for the same reason. Use their addresses, or pause.
- **Windows, full tunnel: devices are not discovered, and casting does not find them.** Multicast and broadcasts to
  `255.255.255.255` (as mDNS, SSDP, WSD, LLMNR and some Wake-on-LAN tools send them) are refused, also while Blocked;
  Linux lets them through. Reach the device by its address, for example add a printer by IP address and not as a
  discovered (WSD) device, or pause.
- **A device with a public address on your network is unreachable:** only private and link-local ranges count as local.
- **Another VPN no longer connects:** its connection to its servers is held like other traffic, and on Linux only the
  private networks it already leads to stay reachable.

## Names do not resolve, or the network stays broken

`vpnctl disconnect`, then restart the service: on start it restores whatever its journal lists. On Windows a restart of the
computer removes VPN Suite's routes, filters and DNS rules; with the portable version, start and close it once more
afterwards.

## A program or the service crashed

A crash of the service, the app or `vpnctl` is recorded on your computer, and nothing is sent anywhere: the version, the
place in the source code, the error message and a call trace. The service says so in its log when it starts again, the app
when you next open it. The service keeps its record next to its state (`/var/lib/vpnsuite`, or `C:\ProgramData\VPN Suite`);
the app and `vpnctl` keep theirs in `~/.local/state/vpnsuite`, or `%LOCALAPPDATA%\VPN Suite`, as `*-crash*.txt`. Release
programs carry no debugging symbols, so the trace shows little more than addresses. The OpenVPN engine is not covered.

## A split tunnel sends every name lookup to the VPN

Without systemd-resolved, Linux has one set of name servers for everything. If a split tunnel brings its own, all lookups go
to them, and VPN Suite warns about it. Their owner sees which names you look up. To keep your usual name servers, install and
enable systemd-resolved, or remove the VPN's name servers from the profile (`pull-filter ignore "dhcp-option DNS"` for
OpenVPN, the `DNS =` line for WireGuard); names that only the VPN knows then do not resolve.

## Reporting a problem

Run `vpnctl diagnose`, or press **Diagnostics** in the app's Logs view. It saves one text file on your computer and sends
nothing: versions, how the program was installed, the service's state, the VPN's status and leak check, the profile list
(no keys), routes, DNS settings, logs and crash records. It also works when the service does not start. With `sudo`
(Windows: as administrator) it can include more, such as the packet filter and the service's own files.

Addresses, host, user and profile names and home directories are replaced by placeholders (`--no-redact` keeps them).
**Read the file before you attach it:** no rule finds everything. Say what you did, what you expected and what happened,
and whether it is OpenVPN or WireGuard. Never attach a profile or a key. Security problems are reported privately, see
[SECURITY.md](../SECURITY.md).
