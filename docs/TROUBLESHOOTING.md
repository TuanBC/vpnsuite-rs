# Troubleshooting

See also the [user guide](USER_GUIDE.md).

## Blocked: nothing gets through

The state is **Blocked** when a VPN connection that was up ended without you asking: for example a rejected password, a
wrong certificate, or a crashed engine. Traffic that used the VPN is refused on purpose. The status shows the reason.

- **To use the normal network:** choose **Use the normal connection** in the app, or run `vpnctl disconnect`.
- **To get the VPN back:** choose **Connect again**, or run `vpnctl connect NAME`.
  **Connecting again lifts the block first:** until the new tunnel is up, traffic uses your normal network, and if the
  attempt fails it stays that way. If nothing may leave unprotected, stop the programs that are using the network first.
- Restarting the service or the computer also ends the block.

With a split tunnel only the networks that went through the VPN are refused.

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
| `group "vpnsuite" does not exist: only root can control the VPN` | Reinstall the package (on Windows, this is normal for the portable version) |
| `corrupt journal ...` | The service will not start. Restart the computer to drop its routes, keep a copy of the file, and report it |
| `the service can only be installed from the Program Files folder` | Use the setup, not a copied `vpn-daemon.exe` |
| `another program or a group policy already directs all DNS queries` (Windows) | Another VPN or a company policy owns DNS; disconnect or remove it |
| `another program's route to ... is in the way` (Windows) | Disconnect the other VPN |
| `the DNS Client service is not running` (Windows) | Start that service |
| `another program poses as the VPN Suite service` (Windows) | Something else created the service's pipe. Do not enter passwords; find that program |

## The connection does not come up

- **"The server did not respond in time"**: check the server name and port, and that your network allows them.
- **WireGuard stays at "Securing the connection"**: WireGuard gives no reason. Check the keys, the address and port, and that
  UDP is not blocked.
- **"The server rejected the username or password"**: the app asks again. A wrong saved password is replaced when you sign
  in with "Remember" ticked.
- **"This VPN uses outdated encryption"**: the server offers only ciphers such as Blowfish or 3DES. Its administrator must
  update it.
- **"This server requires signing in with a browser"** or **"asks for a one-time code"**: not supported yet.
- **"The connection was lost, and this VPN does not allow keeping the password"**: the profile or server sets
  `auth-nocache`. Sign in again.

## A profile cannot be imported

| Message | Reason, and what you can do |
| :--- | :--- |
| `http-proxy` / `socks-proxy is not supported` | Proxies are not supported |
| `static-key profiles are not supported` | The profile uses `secret`. Ask for a certificate-based one |
| `bridged (tap) profiles are not supported` | Ask for a routed (`tun`) profile |
| `this profile uses "fragment"` | OpenVPN 3 has no `fragment`; it has to be removed on the server too |
| `PKCS#12 bundles are not supported` | Convert to PEM `ca`, `cert` and `key` |
| `... refers to a separate file` / `cannot use ...` | Put the file in the profile's folder or below, and import again |
| `... is damaged` / `contains no complete PEM block` | The certificate or key is incomplete or not PEM |
| `the profile has no remote server` | A `remote` line is missing |
| `the profile is too large` / `has a line longer than 250 characters` / `contains binary data` | It is not a usable text profile (limit 256 KiB) |
| `[Interface] has no Address` / `no PrivateKey`, `no [Peer] has an Endpoint` | The WireGuard file is incomplete |
| `unknown setting "..."` / `unknown section` | The WireGuard file has something VPN Suite does not know |
| `a profile named "..." already exists` | Delete the old one, or use `vpnctl import FILE --name OTHER` |

**"ignored: ..."** after an import is a warning: that setting was left out. If a connection then fails, this may be why
(for example `ignored: pkcs12`).

## Saved passwords and the keychain

"The password could not be saved in the system keychain": on Linux a Secret Service must be running and unlockable, such as
GNOME Keyring, KWallet or KeePassXC with that integration on. Without one the app simply asks every time.

The app uses a saved sign-in without asking. To forget it, delete the profile in the app, or remove the entry
"VPN Suite sign-in" (Linux) or `vpnsuite` (Windows Credential Manager).

## Names do not resolve, or the network stays broken

`vpnctl disconnect`, then restart the service: on start it restores whatever its journal lists. On Windows a restart of the
computer removes VPN Suite's routes, filters and DNS rules; with the portable version, start and close it once more
afterwards.

## Reporting a problem

Include the version (`vpnctl --version`), your operating system, how you installed it, OpenVPN or WireGuard, and the output
of `vpnctl status`, `vpnctl leak-check` and `vpnctl logs`. **Remove server names, addresses, user names, hardware addresses
and domain names first, and never attach a profile or a key.** Security problems are reported privately, see
[SECURITY.md](../SECURITY.md).
