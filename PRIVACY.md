# Privacy

What VPN Suite stores and sends, taken from its source code. It is a description of the program, not a legal agreement,
and it does not cover your VPN provider, your operating system or GitHub, where the files are downloaded from.

## The short version

VPN Suite has no accounts, no analytics, no crash reports and no update check, and it sends nothing to the people who make
it. It talks to the VPN servers in your profiles. The speed graph and the totals are computed on your computer and never
leave it.

## What goes over the network

- **Looking up the server.** If a profile names its server by host name, your normal DNS resolver is asked for it. While
  traffic is being held (while connected or blocked) your normal lookups may lead nowhere, so the service then reads the
  hosts file and asks the DNS servers that were in use before the VPN, **outside the tunnel and unencrypted**. A single-word
  name is completed with your earlier search domains. For WireGuard, if that finds nothing, the system is asked.
- **The VPN connection itself.** Your traffic, to the server you chose. That server, and whoever runs it, can see what you
  send through it, as with any VPN.
- **Signing in.** For OpenVPN, your user name, password and any one-time code go to the server inside the encrypted TLS
  connection.
- **What an OpenVPN server is told about your program.** OpenVPN 3 sends the version of OpenVPN 3 Core, the platform (such
  as `linux` or `win`), the ciphers and features it supports, the MTU, and `vpnsuite` with its version.
- **If the profile says `push-peer-info`,** the server is also told the version of the TLS library and **the hardware (MAC)
  address** of a network interface. Remove that line before importing if you do not want this.
- **While paused** the session stays signed in, so keepalives still go to the server. WireGuard can be told to send nothing
  at all ("Send nothing at all while paused", or `vpnctl pause --dormant`).
- **Import from a link,** only when you ask for it: the app or `vpnctl` looks up and contacts the host in the address
  (and those it redirects to) over HTTPS, and asks for that path with `vpnsuite` and its version as the user agent.
- **While not connected,** VPN Suite sends nothing else.

`vpnctl leak-check` sends no packets: it asks the operating system which way it *would* send traffic.

## What is stored on your computer

| What | Linux | Windows |
| :--- | :--- | :--- |
| Imported profiles: name, server, settings, certificates and **private keys** | `/var/lib/vpnsuite/profiles/`, root only | `C:\ProgramData\VPN Suite\profiles\`, system and administrators only |
| Crash-recovery journal: routes (with the VPN server's address), the DNS settings to restore, the engine's process id | `/var/lib/vpnsuite/journal.json` | `C:\ProgramData\VPN Suite\journal.json` |
| Saved sign-in, only if you tick "Remember in the system keychain": user name, password, key passphrase | Your Secret Service keyring (GNOME Keyring, KWallet, KeePassXC) | Windows Credential Manager |
| Crash records (only after a crash): version, error message, call trace | `/var/lib/vpnsuite/`, and `~/.local/state/vpnsuite/` for the app and `vpnctl` | `C:\ProgramData\VPN Suite\`, and `%LOCALAPPDATA%\VPN Suite\` for the app and `vpnctl` |
| App settings: theme and switches, and the identifier of the last connected profile; with **Start when I sign in**, an autostart entry | `~/.config/vpnsuite/gui.json`, `~/.config/autostart/vpnsuite.desktop` | `%APPDATA%\VPN Suite\gui.json`, the user's `Run` registry key |
| Logs | The systemd journal | `C:\ProgramData\VPN Suite\daemon.log`, `.1` and `.2`, at most 1 MiB each, system and administrators only; the service's starts, stops and failures, without names or addresses, also in the Application event log |

- Profiles are **not encrypted** by VPN Suite; file permissions protect them. A private key that had a passphrase keeps it.
- Only the settings VPN Suite understands are kept. Comments, commands, and a user name or password written into the file
  are dropped. **Your original file stays where it was**; delete it yourself if you want.
- The service never writes your password to disk. It hands it to the VPN engine, which may keep it in memory to
  reconnect, unless the profile or server says `auth-nocache`. While a connection that is to be retried (made on start, or
  with `vpnctl connect --retry`) is not up yet, the service also keeps the sign-in in memory, to try again; so it does
  while one profile takes over from another. One-time codes are not stored.
- The box "Remember in the system keychain" is off by default. On Windows the entry is stored with "enterprise"
  persistence, so in a domain with roaming profiles Windows may copy it to other computers you sign in to.
- `vpnctl` saves nothing, except the file that you ask `vpnctl diagnose` for and, after a crash, its crash record.

## Logs

The service keeps up to 5,000 lines in memory. They can contain profile names, server host names and addresses, the
settings, routes and DNS servers that a server pushed, details of your network interfaces and certificates, your user
name, and, with `push-peer-info`, the hardware address. VPN Suite does not log passwords or keys.

On Linux the same lines go to the system journal, which keeps them as long as your system is set to and lets
administrators read them. **Export** in the app writes the log to a file you choose, and **Copy** puts the lines shown on
the clipboard, both with IP and hardware addresses, host names, user and profile names, certificate names and home
directories replaced by placeholders. No rule finds everything: read the text before you share it.

The speed graph keeps the last five minutes of transfer rates in memory only.

## Who else on the computer can see it

Everyone who may control the VPN (root or an administrator, and the members of the `vpnsuite` group) can see the names
and servers of **all** imported profiles, the status and the logs, and can connect, disconnect and delete profiles. The
program offers no way to read the keys back.

## Removing everything

- **One profile:** delete it in the app, which also forgets its saved sign-in. `vpnctl remove` removes it only if the app
  is running and sees the profile go; otherwise delete it in your keychain. There is one entry per profile: "VPN Suite sign-in" (Linux), or in Windows Credential
  Manager a generic credential whose name is the profile's identifier followed by `.vpnsuite`.
- **Linux:** `sudo apt purge vpnsuite` deletes `/var/lib/vpnsuite`. If your DNS settings could not be restored, it keeps
  `journal.json`, which holds the original, and says so. It does not delete keychain entries, exported logs or old lines in
  the system journal.
- **Windows:** the uninstaller asks whether to delete the profiles. A silent uninstall keeps them unless it is given
  `/PURGE`. It does not delete entries in Credential Manager. A portable copy (no longer published) has no uninstaller:
  delete `C:\ProgramData\VPN Suite`.
