# VPN Suite user guide

Problems are covered in [TROUBLESHOOTING.md](TROUBLESHOOTING.md), what is stored and sent in [PRIVACY.md](../PRIVACY.md),
and exactly what traffic each state lets through in [SECURITY_MODEL.md](SECURITY_MODEL.md).

**Status:** Linux works (tested on Ubuntu 24.04). Windows is experimental: it has not yet been tried with a VPN server.

## Download and check

Files are on the project's **Releases** page. They contain the Linux `.deb`, an SBOM and `SHA256SUMS`. The Windows installer
and portable ZIP are only in nightly builds, with `SHA256SUMS-windows`. You can also build them yourself, see
[README](../README.md#build).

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
sudo usermod -aG vpnsuite "$USER"      # then sign out and in again
```

The service `vpnsuite` starts with the computer. It does **not** connect by itself. Open **VPN Suite** from the menu, or run
`vpn-gui`; `vpn-gui --hidden` starts in the tray, if you want to add it to your desktop's autostart.

Upgrading restarts the service, which ends a running VPN connection: traffic is then on your normal network.

### Uninstall

```bash
sudo apt remove vpnsuite     # keeps the imported profiles
sudo apt purge vpnsuite      # also deletes them
```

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

`vpnctl.exe` is in `C:\Program Files\VPN Suite` and is not added to the `PATH`.

### Portable version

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
profiles. With `/SUPPRESSMSGBOXES` it deletes them without asking. Entries in Credential Manager stay.

## Using the VPN

### Import a profile

In the app choose **Import profile** and pick an `.ovpn` or a WireGuard `.conf` file, or:

```bash
vpnctl import office.ovpn
```

Certificates and keys that the profile names must be in the same folder or below it. Settings that VPN Suite does not
support are left out and listed after the import. Some common OpenVPN settings are left out without being listed, among them
`dev`, `verb`, `persist-tun`, `setenv`, `block-outside-dns`, `register-dns`, `resolv-retry` and `route-delay`; so is the name
of a password file after `auth-user-pass`, as you are asked instead. Commands in profiles (`up`, `PostUp`, plugins) are never
run.

### Connect, pause, disconnect

```bash
vpnctl connect office -u alice     # asks for the password
vpnctl status
vpnctl pause 15m                   # or without a time: until you resume
vpnctl resume
vpnctl disconnect
```

In the app you can tick **Remember in the system keychain** when signing in. It is off by default.

- **Paused:** your traffic is **not** protected. You stay signed in, so resuming needs no password. A timed pause resumes by
  itself; the longest is 24 hours.
- **Reconnecting:** the connection dropped and is being re-established. Traffic for the VPN waits; it does not go out
  another way.
- **Blocked:** the VPN ended without you asking. Traffic that used it is refused. See
  [how to leave it](TROUBLESHOOTING.md#blocked-nothing-gets-through).
- **Connecting:** traffic still uses your normal network until the tunnel is up.

Closing the window leaves the app in the tray. **Quit** closes the app only; the VPN stays as it is.

### Check where traffic goes

```bash
vpnctl leak-check
```

It reports where IPv4, IPv6 and DNS traffic would go. If the VPN supplies no DNS servers, your usual ones stay in use. It
does not detect routes that your local network pushes to pull addresses out of the tunnel (TunnelVision).

### Logs

The **Logs** view in the app, with **Export**, or `vpnctl logs` (`-f` to follow). On Linux also
`journalctl -u vpnsuite`. Logs can contain server names, addresses and your user name; see [PRIVACY.md](../PRIVACY.md#logs).

## Not supported

One-time codes and browser sign-in, proxies, PKCS#12 files, bridged (tap) and static-key profiles, `fragment`, and Blowfish
or 3DES encryption. There is no automatic connection at start-up and no per-application split tunneling.
