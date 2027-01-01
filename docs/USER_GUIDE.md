# VPN Suite user guide

Problems are covered in [TROUBLESHOOTING.md](TROUBLESHOOTING.md), what is stored and sent in [PRIVACY.md](../PRIVACY.md),
and exactly what traffic each state lets through in [SECURITY_MODEL.md](SECURITY_MODEL.md).

**Status:** Linux works (tested on Ubuntu 24.04). Windows is experimental: the automatic tests install it on a real Windows
and connect it to OpenVPN and WireGuard test servers, with split tunnels over IPv4 only. Full tunnels, IPv6 and anybody's
own computer have not been tried there.

## Download and check

Files are on the project's **Releases** page. Releases and nightly builds contain the Linux `.deb` with `SHA256SUMS`, the
Windows installer with `SHA256SUMS-windows`, and the SBOMs (the list of what is inside). You can also build
them yourself, see [README](../README.md#build).

Download the checksum file next to the program and compare:

```bash
sha256sum -c SHA256SUMS --ignore-missing          # Linux
```

```powershell
Get-FileHash .\vpnsuite-<version>-setup.exe -Algorithm SHA256   # Windows: compare with SHA256SUMS-windows
```

A checksum from the same page shows that the download is complete and unchanged on the way. The files are **not signed**,
so it cannot prove who made them.

## Linux

```bash
sudo apt install ./vpnsuite_<version>_amd64.deb
```

Who may control the VPN are root and the members of the group `vpnsuite`. The first installation adds the account that ran
`sudo apt install` (or `pkexec`) and says so; **sign out and in again** before you use it. Installing from a software center
may not tell the package who you are. Then, and for other people:

```bash
sudo usermod -aG vpnsuite NAME     # then they sign out and in again
sudo gpasswd -d NAME vpnsuite      # to take it back; an upgrade does not add it again
```

A member can change where all traffic of the computer goes, so add only people you trust with that.

The service `vpnsuite` starts with the computer. It does **not** connect by itself. Open **VPN Suite** from the menu, or run
`vpn-gui`. It can start with your session and connect the last profile, if you turn that on in **Settings**.

The service needs `nftables`, which the package depends on. Without a working packet filter it does not connect.

Upgrading the package does not restart a service that is protecting your traffic (connected, reconnecting, blocked or in a
timed pause), also when upgrading from a version that had no packet filter yet: the new version starts after you disconnect
and run `sudo systemctl restart vpnsuite`, or after a reboot. Restarting the service while it protects traffic leaves you
**Blocked** until you connect again or disconnect. An upgrade while the service is still connecting does not
restart it either. Otherwise the upgrade restarts the service, which also ends a session that is paused without a time.

### Uninstall

```bash
sudo apt remove vpnsuite     # keeps the imported profiles
sudo apt purge vpnsuite      # also deletes them
```

Removing the package disconnects and puts the network back as it was, also if traffic was blocked.

The group `vpnsuite` and the account `vpnsuite-engine` stay; `sudo groupdel vpnsuite` and `sudo userdel vpnsuite-engine`
remove them. Saved passwords stay in your keyring.

## Windows (experimental)

Needs 64-bit Windows 10 version 2004 or later, or Windows 11.

### Install

1. Check the download as above.
2. Run the setup. As the files are unsigned, SmartScreen may say "Windows protected your PC": choose **More info**, then
   **Run anyway**, only if the checksum matched.
3. Choose who may use the VPN: **Only me**, or **Everyone who signs in to this computer**. Anyone allowed can change where
   all traffic of the computer goes. To change it later, run the setup again. Unattended: `/VPNUSERS=me` or
   `/VPNUSERS=everyone`.
4. Start **VPN Suite** from the Start menu. You do not need to sign out.

To let one more person in, run `net localgroup vpnsuite NAME /add` as administrator; they then sign out and in again.
`net localgroup vpnsuite NAME /delete` takes the right away at once.

`vpnctl.exe` is in `C:\Program Files\VPN Suite`, which the setup adds to the `PATH`.

### Portable version

It is no longer published, because of what the list below says. This is for a copy from an earlier build, or one you
built yourself; use the installer where you can.

Unpack the whole ZIP, then double-click **Start VPN Suite.cmd** and allow administrator rights. Closing the window called
"VPN Suite" disconnects and ends it. Compared with the installer:

- The part that talks to OpenVPN servers keeps administrator rights.
- Anyone who can change files in the folder gets administrator rights the next time you start it.
- Nothing starts with Windows, and nothing repairs the network after a crash until you start it again.
- Profiles are still stored in `C:\ProgramData\VPN Suite`, and the Wintun driver stays in Windows
  (`ovpn3-engine.exe --remove-driver` removes it).
- It refuses to start if VPN Suite is installed.

### Uninstall

Use **Settings → Apps**. The uninstaller stops the service, restores the network, and asks whether to delete the imported
profiles; the answer offered is No. Unattended, the profiles stay unless you give `/PURGE`. Entries in Credential Manager
stay.

## Using the VPN

### Import a profile

In the app choose **Import profile** and pick an `.ovpn` or a WireGuard `.conf` file, or:

```bash
vpnctl import office.ovpn
```

Profile files can also be opened with VPN Suite from the file manager (on Windows under **Open with**), and several can be
chosen at once. If the name is taken, the profile is imported under a numbered one. The **…** button of a profile renames
it (`vpnctl rename office work`), signs in as somebody else, forgets the saved sign-in or deletes it.

Certificates, keys and PKCS#12 bundles (`.p12`) that the profile names must be in the same folder or below it. Settings
that VPN Suite does not support are left out and listed after the import. Some common OpenVPN settings are left out
without being listed, among them `dev`, `verb`, `persist-tun`, `setenv`, `block-outside-dns`, `register-dns`,
`resolv-retry` and `route-delay`; so is the name of a password file after `auth-user-pass`, as you are asked instead.
Commands in profiles (`up`, `PostUp`, plugins) are never run.

The import also says when a profile weakens security, for example by not requiring a server certificate or by sending an
HTTP proxy's password unencrypted. Such a profile is used. A profile that turns off encryption (`cipher none`), message
authentication (`auth none`) or the check of certificates' signatures (`tls-cert-profile insecure`) is imported, but does
not connect until you allow it under [its settings](#settings-of-a-profile).

### Import from a link

A provider or administrator may hand out an `https://` address instead of a file. In the app choose **Import from a
link**, or:

```bash
vpnctl import https://vpn.example.com/office.ovpn --name office
```

The file is downloaded, then you are shown the host that sent it, every VPN server it names, and the proxy, name servers,
routes and random choice of a server that it asks for, and it is saved only after you say so. Check them: whoever writes a profile decides where your traffic goes. In a script, `--yes` saves without
asking; without it and without a terminal, nothing is saved.

- Only `https` is downloaded, with the server's certificate checked against those your system trusts. Redirects are
  followed, to `https` addresses only. An address with a name and password in it is refused.
- The download gives up after 20 seconds or 256 KiB.
- The file has to carry its certificates and keys inside it: nothing it names is read from your computer.
- The app or `vpnctl` downloads it, as you, never the VPN service. An `HTTPS_PROXY` environment variable is used. A web
  page that asks you to sign in before it gives the file is not supported: download it with your browser and import the
  file.
- A link can hold a secret of its own. It is not logged or saved by VPN Suite, but your shell keeps commands in its
  history.

### A new file for a profile

When you are sent a new configuration, choose **Replace from file** under the profile's **…** button, or run
`vpnctl replace NAME FILE`. The profile keeps its name, its settings and the sign-in saved in the keychain. Disconnect
first. If the new file names other servers, or checks the server against another certificate, the app asks for the
password again and shows the server it would go to. Replace only with a file you trust, as when importing.

**WireGuard:** the server's owner needs this computer's public key. `vpnctl profiles` shows it, and so do the profile's
**Settings** in the app, where **Copy the public key**
puts it on the clipboard.

### Settings of a profile

A profile can have settings of its own, on top of what it says itself. In the app, choose **Settings** under the profile's
**…** button (for the profile in use: **Settings of this profile**). They apply from the next connect. On the command
line:

```bash
vpnctl options office                                   # show them
vpnctl options office --dns 10.0.0.53 --mtu 1400        # OpenVPN and WireGuard
vpnctl options office --proto tcp --tls13               # OpenVPN only
vpnctl options office --security strict                 # or "standard", or "allow-weak"; OpenVPN only
vpnctl options office --http-sign-in                    # a sign-in page without https; OpenVPN only
vpnctl options office --server backup.example.com:443   # one of the profile's servers
vpnctl options office --proxy proxy.example.com:3128    # HTTP proxy, TCP only
vpnctl options office --keep-trying                     # no one-minute limit for the first connection
vpnctl options office --local-network block             # refuse printers and other local devices; "allow" undoes it
vpnctl options office --outside 192.0.2.0/24,2001:db8::/32   # keep these outside the VPN
vpnctl options office --only 10.20.0.0/16               # or send only these through it
vpnctl options office --reset                           # remove them all
```

- **`--dns`** (up to four) replaces the servers that the VPN sends. They are reached **through the tunnel**, also in a split
  tunnel, so they must be reachable over the VPN. With WireGuard their addresses must be within `AllowedIPs`.
- **The VPN's name servers** are reached through the VPN, also where the local network has the same addresses. So is the
  VPN's own subnet where it is the same as the local network's: other machines there are then not reached at those
  addresses while connected.
- **`--mtu`** is between 1280 and 9000.
- **`--security`** (**Security** in the app) has three values. `standard`, the default, refuses the profiles named
  above, under import, and a connection on which the server turns encryption or message authentication off. `strict` asks for TLS 1.2 or newer, strong certificates, a server
  certificate marked for servers and AEAD data ciphers (AES-GCM, ChaCha20-Poly1305), and never sends a proxy's password
  unencrypted; old servers then do not connect. `allow-weak` connects with whatever the profile asks for, as far as
  OpenVPN 3 can: it has nothing weaker than `tls-cert-profile legacy`, which is used for `insecure`.
- **`--local-network block`** is for networks you do not trust: while connected, no other machine on the local network,
  the router included, can be reached. That also ends a remote login to this computer from the local network, such as
  over SSH. The computer still gets its address (DHCP) and IPv6 neighbor discovery works. Where the VPN's own network
  or name server has the same addresses as the local network, they are reached through the VPN. In a split tunnel, a
  name server of the local network is refused as well, so names may not resolve. Pause or disconnect to reach local
  devices.
- **`--outside`** and **`--only`** choose what the VPN carries; see [below](#networks-outside-or-inside-the-vpn).
- **`--proto`** uses this protocol for every server of the profile, on the same ports. The server has to offer it.

### Networks outside or inside the VPN

Each profile can have **one** of two lists, in its settings in the app or with `vpnctl options`. Entries are networks such
as `192.0.2.0/24` or `2001:db8::/32`, or single addresses, up to 64; names of hosts are not accepted. A list given again
replaces the old one, and `none` empties it.

- **Outside the VPN** (`--outside`): these are reached over your normal connection, **unprotected**, also where the server
  routes them into the tunnel. They stay reachable that way while the connection is down and other traffic is blocked.
- **Only these inside** (`--only`): the VPN carries these, its own subnet and its name servers, and **everything else is
  unprotected**, whatever the server asks for, IPv6 included. If the connection drops, the listed networks are blocked.

Either way, the VPN's name servers stay inside the tunnel. A profile with a list says so where it is offered, and the
status warns while connected. Things to know:

- The lists go by address, not by name or program. A web site can have many addresses that change.
- With `--outside`, name lookups still go to the VPN's name servers; in a full tunnel, other name servers are refused
  also when they are in a listed network.
- With `--only`, what happens to name lookups is what happens in any split tunnel: without systemd-resolved on Linux,
  all of them go to the VPN's name servers; otherwise many go to your usual ones.
- The network your computer is on stays directly reachable, also where it lies within a network listed with `--only`.
  `--local-network block` refuses it, also when it is listed with `--outside`.
- A VPN only carries what its server (for WireGuard, `AllowedIPs`) accepts. Listing something else with `--only` blocks
  or loses that traffic rather than sending it outside; the status says so.
- A network listed with `--outside` for which your computer has no route (IPv6 on an IPv4-only connection) is not opened.
- Networks outside the VPN are at least /8 (IPv6: /16), and inside it at least /3.

### HTTP proxies

A network that only lets you out through a proxy needs an OpenVPN server on TCP. Give the proxy with
`vpnctl options NAME --proxy HOST:PORT` (add `--proto tcp` if the profile says UDP), or as `http-proxy HOST PORT` in the
profile. SOCKS proxies are not supported. While connected, only the VPN itself can reach the proxy outside the tunnel.
Details and `vpnctl status` show the VPN server as the proxy is asked for it, by name or address.

**A proxy that asks for a user name and password:** if the profile says so (`http-proxy HOST PORT auto`, or `basic`,
`digest`, `ntlm`, `stdin`), VPN Suite asks for them when connecting, beside those of the VPN. Otherwise say so in the
profile's settings (**The proxy asks for a sign-in**, or `vpnctl options NAME --proxy-sign-in`). The app can keep them in
the keychain with the rest of the sign-in; `vpnctl` takes `--proxy-username` and asks for the password. A password file
named by the profile is never read. With `auto` or `basic` the password can travel to the proxy **unencrypted** (Basic
authentication), so use such a proxy only on a network you trust that far. Only Basic was tested.

### Connect, pause, disconnect

```bash
vpnctl connect office -u alice     # asks for the password
vpnctl status
vpnctl pause 15m                   # or without a time: until you resume
vpnctl resume
vpnctl disconnect
```

To change to another profile, choose it: in the app under **Switch to**, in the tray menu under **Connect to**, or with
`vpnctl connect OTHER`. The old session ends and the new one starts without traffic going direct in between: from the moment
you choose, traffic that uses the VPN is held, also if you were paused. If the new connection fails, you are **Blocked**.
An attempt that had not protected anything yet is simply replaced. A server that wants a sign-in in the browser cannot
be switched to this way, as its page cannot be reached while traffic is held: disconnect first.

In the app you can tick **Remember in the system keychain** when signing in. It is off by default. The password is stored
only once the server has accepted it. A one-time code is never remembered. With it the app stores what it was typed for:
the profile's servers and certificate authority, and the HTTP proxy for the proxy's password. If those are not the same
any more, for example because somebody else who may use the VPN service changed the profile, the password is not sent
before you have typed it again. A sign-in is also forgotten when the app sees its
profile deleted; if a profile is deleted with `vpnctl` while the app is closed, its keychain entry stays.

### One-time codes

If the profile asks for a code (`static-challenge`), or the server asks for one while you sign in, the app shows its
question and `vpnctl connect` prompts for the answer. With `vpnctl connect --password-stdin`, give one line each, as needed:
the password, the code, the key passphrase, and then codes the server asks for. If a server is waiting for an answer and no
program is asking for it, `vpnctl status` shows the question and `vpnctl respond` answers it. **Cancel** in the app's
dialog ends an attempt that has not connected yet; if you were **Blocked**, you stay Blocked. While reconnecting, it only
closes the dialog, and **Answer the VPN's question** opens it again. Codes are tested on Linux with an OpenVPN 2.6
server only.

### Signing in with a browser

Some servers have you sign in on a web page (SAML, OpenID Connect and the like). The app then shows the page's host and
address and a button, **Open the sign-in page**; `vpnctl connect` prints the address, and `vpnctl status` shows it. Nothing
is opened by itself. The address comes from the VPN server: check the host before you type a password. Only plain
`https` addresses of another computer are accepted: not this computer (`localhost`, `127.0.0.1`) and not a link-local
address. A name is not looked up, so a name that leads to such an address is accepted. For a server whose page is not
`https`, allow that in the profile's settings (`vpnctl options NAME --http-sign-in`); others on the way can then read and
change the page. The attempt waits for up to five minutes, or as long as the server asks, at most ten.

The page is reached over your normal network. So this does not work while traffic is **Blocked**: disconnect first, then
connect again. This was tested with a stand-in for the web page, not with a real identity provider.

- **Paused:** your traffic is **not** protected. You stay signed in, so resuming needs no password. A timed pause resumes by
  itself; the longest is 24 hours. If the VPN ends during a timed pause, or cannot resume, you are **Blocked**. If it ends
  during a pause without a time, you stay on your normal network.
- **After sleep:** the VPN connects again as soon as the computer wakes, and traffic for it waits meanwhile. While paused,
  that happens when you resume. A server that asks for a new one-time code, or a profile with `auth-nocache`, cannot sign
  in by itself, and you are **Blocked** until you connect again.
- **Reconnecting:** the connection dropped and is being re-established. Traffic for the VPN waits; it does not go out
  another way.
- **Blocked:** the VPN ended without you asking, or the service or the computer restarted while it protected you (Linux). Traffic that used it is refused, also while you connect again, until the
  new tunnel is up. See [how to leave it](TROUBLESHOOTING.md#blocked-nothing-gets-through).
- **Connecting:** unless you were Blocked, traffic still uses your normal network until the tunnel is up.

**Pause** pauses until you resume, unless you choose a length for the button in **Settings**. The other buttons, the field
under them (`45` minutes, `2h`, `1h30`) and the tray menu pause for a set time; while such a pause runs, **Pause 15 minutes
longer** extends it.

Closing the window leaves the app in the tray. Where the desktop shows no tray icons (GNOME without an extension), or if
you turn **Stay in the tray** off, closing the window ends the app. **Quit** closes the app only; the VPN stays as it is.
On Linux, stopping the service or shutting down the computer while the VPN protects your traffic ends the connection but
keeps the block: after the next start you are **Blocked** until you connect again or disconnect. On Windows it restores
the normal network.

### Tray, notifications and settings

The tray menu connects (the last profile, another one, which switches to it, or again after a block), pauses, resumes, disconnects and quits.
While blocked, its **Stop blocking (unprotected)** is the same as **Use the normal connection**.

Notifications say when the connection is lost (with a button to connect again), when it cannot be made and your traffic
stays unprotected, when it ends during a pause without a time, when reconnecting takes long, when a timed
pause is about to end or has ended, and every half hour while a pause without an end goes on. **Settings** turns them off.
No notification button opens unprotected traffic.

**Settings** also has the theme, **Start when I sign in** (not in the portable version) and **Connect the last profile on
start**; both are off by default. A connection made on start is tried again, with longer waits, until it is up or you
disconnect; a rejected password or a question ends that. It is not, if the app had to ask you for the sign-in first. Where
you are **Blocked** on that same profile, as after a restart, it connects too, and traffic stays blocked until it is up. The settings are kept in `~/.config/vpnsuite/gui.json` (Linux) or
`%APPDATA%\VPN Suite\gui.json` (Windows). `vpn-gui --hidden` starts in the tray.

Keyboard: Tab and Enter or Space reach the controls, Ctrl+1 to Ctrl+5 change the view, Ctrl+O imports, Ctrl+Q quits, and
Escape closes a dialog. Screen readers have not been tried.

### What else is held while connected

A packet filter refuses traffic that would go around the tunnel, also from programs bound to a network card. With a full
tunnel this includes name lookups to your router or another server on your local network; printers and other local devices
stay reachable by address. On Windows a full tunnel also stops multicast and broadcast to the local network, so devices are
not discovered and casting does not find them; Linux lets those through. On Linux, containers, virtual machines and the
private networks of another VPN stay reachable, but the other VPN's own connection to its servers goes through this tunnel
or is refused. That was tested with stand-ins, not with a container runtime, a virtual machine or another VPN product.

A virtual machine or container that is **bridged** onto your local network is a machine of its own there. Its traffic does
not go through this computer's VPN, and the VPN does not protect it.

### Check where traffic goes

**Details → Run leak test** in the app, or:

```bash
vpnctl leak-check
```

It reports where IPv4, IPv6 and DNS traffic would go, and fails if something goes around the tunnel. It also reports routes
that lead past the tunnel, as a hostile local network may push them (TunnelVision), and public addresses that the network
claims to be local; the filter holds that traffic. A local network with public IPv6 addresses is named there too: that
is usual, and only means that its machines are not reached directly at those addresses. If the VPN supplies no DNS
servers, your usual settings stay, but in a full tunnel a server on your local network is refused: set **Name servers** in
the profile's settings (or `vpnctl options NAME --dns ADDRESS`) and connect again.

### Logs

The **Logs** view in the app, with search, **Copy** and **Export**, or `vpnctl logs` (`-f` to follow). Lines carry the
local date, time and offset from UTC. What **Copy** and **Export** give has addresses, host, user and profile names and
home directories replaced by placeholders such as `<public-ip-1>`; the view, `vpnctl logs` and the system's own logs keep
them. On Linux also `journalctl -u vpnsuite`, and on Windows the file `C:\ProgramData\VPN Suite\daemon.log`
(administrators only; three files of at most 1 MiB), with the service's starts, stops and failures also in the
Application event log. Logs can contain server names, addresses and your user name; see [PRIVACY.md](../PRIVACY.md#logs).

To find a problem, `vpnctl log-detail 30m` records details for 30 minutes (at most 24 hours; `vpnctl log-detail off` ends
it sooner): the steps of the session, the settings the server sends and the commands the service gets, never a password.
Then do what fails again. The details are in `vpnctl logs` and in **Export**, not in the Logs view of the app. It does not
make OpenVPN 3 itself say more.

## Not supported

SOCKS proxies, bridged (tap) and static-key profiles, `fragment`, certificates from the Windows certificate
store or a smart card, `verify-hash`, `x509-username-field`, and Blowfish or 3DES encryption. There is no automatic
connection at start-up and no per-application split tunneling.
