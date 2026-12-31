# ovpn-engine

Run [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3) from Rust, with your program in charge.

- **Your program decides about routes and DNS.** The engine reports what the server wants and waits for your answer. That
  makes instant pausing, split tunnels and leak protection possible.
- **OpenVPN runs in a process of its own, without privileges.** It gives them up before it reads the profile or anything
  from the network. A crash there does not take your program down.
- **No `unsafe` in your code**, and no C++ in your build: the library only starts the program `ovpn3-engine`.

**Status: not published, name not final.** Tested on Linux against OpenVPN 2.6 and SoftEther servers. The Windows part
is built; a complete session has only run under Wine, never against a server on Windows.

## Use

See the documentation at the top of [src/lib.rs](src/lib.rs), and [examples/connect.rs](examples/connect.rs) for a small
client:

```bash
sudo VPN_PASSWORD=... target/debug/examples/connect build/ovpn3-engine office.ovpn alice
```

A `<pkcs12>` block in the profile (the bundle in base64) is read by the helper; its passphrase goes in
`Config::key_passphrase`.

One-time codes work: give the answer to `static-challenge` in `Config::response`, and handle `Event::Challenge` for what the
server asks (`CRV1` and `CR_TEXT`). With `concat`, append it to the password and set `Config::password_has_code`.

Sign-in on a web page works too: show the address of `Event::OpenUrl` to the user (it is the server's, so check that it is
a web address before opening it, and keep it out of logs), and give the user time while `Event::AuthPending` says the
server waits.

## Build the program

It needs a checkout of OpenVPN 3 Core 3.11.9 and, on Ubuntu 24.04: `cmake ninja-build g++ libasio-dev libssl-dev liblz4-dev
libxxhash-dev libjsoncpp-dev`.

```bash
git clone --branch release/3.11.9 https://github.com/OpenVPN/openvpn3 third_party/openvpn3-core
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build build
```

Install it so that ordinary users cannot change it, because it starts as root.

## Not supported

Bridged (tap) and static-key profiles, `fragment`, external certificate stores,
and data channel offload.

## Licence

MPL-2.0, like OpenVPN 3 Core. OpenVPN is a trademark of OpenVPN Inc. This project is not affiliated with it.
