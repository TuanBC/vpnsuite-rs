# Using VPN Suite from scripts

`vpnctl` needs no terminal. The service does the work, so a script only asks it, as a member of the `vpnsuite` group.

## Signing in

With `--password-stdin`, `vpnctl connect` and `vpnctl reconnect` read one line each from standard input, only as needed and
in this order:

1. the password, if the profile has a login (give the name with `--username`);
2. the one-time code, if the profile asks for one;
3. the passphrase of the private key, if the key is encrypted (it may be an empty line);
4. the password of the HTTP proxy, if it asks for one (give the name with `--proxy-username`);
5. any code the server asks for while signing in.

```bash
printf '%s\n' "$password" "$passphrase" | vpnctl connect office -u alice --password-stdin
```

Secrets are never taken from arguments, which other users of the computer can see. Without `--password-stdin` and without
a terminal, `vpnctl` says what is missing and does not connect.

## Results

`vpnctl` exits with 0 on success and 1 on failure (2 for a wrong command line). With `--json`, results go to standard output
as JSON and an error goes to standard error as `{"error": "..."}`, after a line `{"warning": "..."}` if the service is of
a version that does not fit. A wrong command line is reported as ordinary text.

## Trying again

`vpnctl connect office --retry` does not give up when the server cannot be reached: the service tries again, with longer
waits, until it is connected or until `vpnctl disconnect`. It stops at a rejected sign-in and at anything that needs a
person (a one-time code, a question, a web page). The service keeps the password in memory, not on disk, while it tries.
Restarting the service ends the attempts.

## When a connection ends

If a connection ends by itself, traffic stays blocked. `vpnctl reconnect` connects the same profile again, and
`vpnctl connect OTHER` changes to another one; both keep traffic blocked until the new connection is up. `vpnctl connect
OTHER` does the same while a connection is up or paused: it ends that one, and if the new one fails, traffic stays
blocked.

The block also outlasts a restart or stop of the service and a reboot: the service comes back **Blocked**. This matters on
a computer that you only reach over the network: if the VPN protected a full tunnel, and the local network is blocked for
that profile, you cannot log in over it until someone connects or disconnects. By default the local network stays open.
`vpnctl disconnect` opens the network, and `sudo /usr/libexec/vpnsuite/vpn-daemon --recover` does without the service.

## Connecting when the computer starts

[`vpnsuite-connect@.service`](../packaging/linux/examples/vpnsuite-connect@.service) is an example of a systemd unit; the
package puts it into `/usr/share/doc/vpnsuite/examples/`. It is not installed or enabled by itself.

```bash
sudo vpnctl import office.ovpn                    # once
sudo install -d -m 700 /etc/vpnsuite-secrets
sudo install -m 600 /dev/null /etc/vpnsuite-secrets/office
sudoedit /etc/vpnsuite-secrets/office             # the lines above
echo VPN_USERNAME=alice | sudo tee /etc/vpnsuite-secrets/office.env
zcat -f /usr/share/doc/vpnsuite/examples/vpnsuite-connect@.service* |
    sudo tee /etc/systemd/system/vpnsuite-connect@.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now --no-block vpnsuite-connect@office
```

The name after `@` is the profile's name, as it is (`vpnsuite-connect@office-berlin`). For a name that a unit cannot carry,
such as one with a space, choose any name and put `VPN_PROFILE=the profile` into its `.env` file.

Know what this does and does not do:

- The password is stored on the computer. Anybody who is root, or can read the disk without encryption, can read it.
  `systemd-creds encrypt` with `LoadCredentialEncrypted=` binds it to the computer.
- It connects with `--retry`: while it cannot connect, for example because the network or the server is not there yet,
  the service tries again after 2, 4, 8 and then at most 60 seconds, and the unit stays `activating`. `sudo vpnctl
  disconnect` ends that; `systemctl stop` of the unit alone does not. A rejected password is not tried again.
- **Nothing is blocked before the tunnel is up**: programs that start earlier, or while it is trying, use the normal
  network. This is not a kill switch. After a reboot of a computer that was protected, traffic is blocked once the
  service runs, and the unit connects from there.
- One-time codes cannot come from a file.

## Shell completion and manual pages

The Linux package installs completions for Bash, Zsh and Fish, and `man vpnctl`. Elsewhere,
`vpnctl completions powershell` (or `bash`, `zsh`, `fish`, `elvish`) prints a script, and `vpnctl man-pages DIR` writes the
manual pages.
