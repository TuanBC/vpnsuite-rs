//! The memory layout in which WireGuardNT exchanges configurations: an interface,
//! then its peers, each followed by its allowed networks. Offsets are those of
//! `wireguard.h` 1.1 for 64-bit Windows.
//!
//! Free of system calls and of `unsafe`, so that it is tested on every platform.

use crate::conf::{Config, SecretKey};
use anyhow::{Context, Result, ensure};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

const INTERFACE_SIZE: usize = 80;
const PEER_SIZE: usize = 136;
const ALLOWED_IP_SIZE: usize = 24;

const INTERFACE_HAS_PRIVATE_KEY: u32 = 1 << 1;
const INTERFACE_HAS_LISTEN_PORT: u32 = 1 << 2;
const INTERFACE_REPLACE_PEERS: u32 = 1 << 3;

const PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
const PEER_HAS_PRESHARED_KEY: u32 = 1 << 1;
const PEER_HAS_KEEPALIVE: u32 = 1 << 2;
const PEER_HAS_ENDPOINT: u32 = 1 << 3;
const PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;
const PEER_UPDATE_ONLY: u32 = 1 << 7;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
/// Between 1601, where Windows starts counting, and 1970, in 100 ns.
const UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// Zeroed memory with the alignment that the driver needs. It holds keys, so it is
/// wiped afterwards.
pub struct Buffer(Zeroizing<Vec<u64>>);

impl Buffer {
    pub fn new(bytes: usize) -> Self {
        Self(Zeroizing::new(vec![0; bytes.div_ceil(8)]))
    }
    pub fn len(&self) -> usize {
        self.0.len() * 8
    }
    #[cfg(windows)]
    pub fn as_ptr(&self) -> *const core::ffi::c_void {
        self.0.as_ptr().cast()
    }
    #[cfg(windows)]
    pub fn as_mut_ptr(&mut self) -> *mut core::ffi::c_void {
        self.0.as_mut_ptr().cast()
    }
    /// All supported versions of Windows are little-endian.
    fn put(&mut self, at: usize, bytes: &[u8]) {
        for (i, byte) in (at..).zip(bytes) {
            let shift = 8 * (i % 8);
            self.0[i / 8] = self.0[i / 8] & !(0xff << shift) | u64::from(*byte) << shift;
        }
    }
    fn get<const N: usize>(&self, at: usize) -> Option<[u8; N]> {
        let mut bytes = [0; N];
        for (i, byte) in (at..).zip(&mut bytes) {
            *byte = self.0.get(i / 8)?.to_le_bytes()[i % 8];
        }
        Some(bytes)
    }
    fn u32(&self, at: usize) -> Option<u32> {
        self.get(at).map(u32::from_le_bytes)
    }
    fn u64(&self, at: usize) -> Option<u64> {
        self.get(at).map(u64::from_le_bytes)
    }
}

fn address(ip: IpAddr) -> (u16, Vec<u8>) {
    match ip {
        IpAddr::V4(ip) => (AF_INET, ip.octets().to_vec()),
        IpAddr::V6(ip) => (AF_INET6, ip.octets().to_vec()),
    }
}

/// The private key and port, without touching the peers.
pub fn interface(key: &SecretKey, port: Option<u16>) -> Buffer {
    let mut buffer = Buffer::new(INTERFACE_SIZE);
    let has_port = if port.is_some() { INTERFACE_HAS_LISTEN_PORT } else { 0 };
    buffer.put(0, &(INTERFACE_HAS_PRIVATE_KEY | has_port).to_le_bytes());
    buffer.put(4, &port.unwrap_or(0).to_le_bytes());
    buffer.put(6, &key.0);
    buffer
}

/// No peers at all.
pub fn no_peers() -> Buffer {
    let mut buffer = Buffer::new(INTERFACE_SIZE);
    buffer.put(0, &INTERFACE_REPLACE_PEERS.to_le_bytes());
    buffer
}

/// Fresh peers in place of all others, sending every `probe` seconds.
pub fn peers(config: &Config, endpoints: &HashMap<[u8; 32], SocketAddr>, probe: u16) -> Buffer {
    let networks: usize = config.peers.iter().map(|p| p.allowed_ips.len()).sum();
    let mut buffer = Buffer::new(INTERFACE_SIZE + config.peers.len() * PEER_SIZE + networks * ALLOWED_IP_SIZE);
    buffer.put(0, &INTERFACE_REPLACE_PEERS.to_le_bytes());
    buffer.put(72, &(config.peers.len() as u32).to_le_bytes());
    let mut at = INTERFACE_SIZE;
    for peer in &config.peers {
        let mut flags = PEER_HAS_PUBLIC_KEY | PEER_REPLACE_ALLOWED_IPS;
        buffer.put(at + 8, &peer.public_key);
        if let Some(key) = &peer.preshared_key {
            flags |= PEER_HAS_PRESHARED_KEY;
            buffer.put(at + 40, &key.0);
        }
        if let Some(endpoint) = endpoints.get(&peer.public_key) {
            flags |= PEER_HAS_ENDPOINT | PEER_HAS_KEEPALIVE;
            buffer.put(at + 72, &probe.to_le_bytes());
            // SOCKADDR_INET: family, port in network byte order, then the address,
            // which for IPv6 follows the flow label.
            let (family, bytes) = address(endpoint.ip());
            buffer.put(at + 76, &family.to_le_bytes());
            buffer.put(at + 78, &endpoint.port().to_be_bytes());
            buffer.put(at + if family == AF_INET { 80 } else { 84 }, &bytes);
        }
        buffer.put(at, &flags.to_le_bytes());
        buffer.put(at + 128, &(peer.allowed_ips.len() as u32).to_le_bytes());
        at += PEER_SIZE;
        for net in &peer.allowed_ips {
            let (family, bytes) = address(net.network());
            buffer.put(at, &bytes);
            buffer.put(at + 16, &family.to_le_bytes());
            buffer.put(at + 18, &[net.prefix_len()]);
            at += ALLOWED_IP_SIZE;
        }
    }
    buffer
}

/// Change the keepalive interval of the existing peers to that of the profile.
pub fn keepalives(config: &Config) -> Buffer {
    let mut buffer = Buffer::new(INTERFACE_SIZE + config.peers.len() * PEER_SIZE);
    buffer.put(72, &(config.peers.len() as u32).to_le_bytes());
    for (i, peer) in config.peers.iter().enumerate() {
        let at = INTERFACE_SIZE + i * PEER_SIZE;
        buffer.put(at, &(PEER_HAS_PUBLIC_KEY | PEER_HAS_KEEPALIVE | PEER_UPDATE_ONLY).to_le_bytes());
        buffer.put(at + 8, &peer.public_key);
        buffer.put(at + 72, &peer.keepalive.unwrap_or(0).to_le_bytes());
    }
    buffer
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// In seconds since 1970.
    pub handshake: Option<u64>,
}

/// Sum up what the driver reports about the peers.
pub fn read(buffer: &Buffer) -> Result<Reading> {
    let cut = "WireGuard's answer is cut off";
    let mut reading = Reading::default();
    let mut at = INTERFACE_SIZE;
    for _ in 0..buffer.u32(72).context(cut)? {
        let networks = buffer.u32(at + 128).context(cut)?;
        reading.tx_bytes += buffer.u64(at + 104).context(cut)?;
        reading.rx_bytes += buffer.u64(at + 112).context(cut)?;
        let handshake = buffer.u64(at + 120).context(cut)?.checked_sub(UNIX_EPOCH).map(|t| t / 10_000_000);
        reading.handshake = reading.handshake.max(handshake);
        at += PEER_SIZE + networks as usize * ALLOWED_IP_SIZE;
        ensure!(at <= buffer.len(), cut);
    }
    Ok(reading)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn config() -> Config {
        let b64 = |b: u8| base64::engine::general_purpose::STANDARD.encode([b; 32]);
        let text = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.0.0.2/24\nListenPort = 258\n\
             [Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = a:51820\nAllowedIPs = 10.1.2.3/8, fd00::/8\n\
             PersistentKeepalive = 25\n[Peer]\nPublicKey = {}\nAllowedIPs = 192.0.2.1/32\n",
            b64(1),
            b64(2),
            b64(3),
            b64(4)
        );
        Config::parse(&text).unwrap().0
    }

    fn slice<const N: usize>(buffer: &Buffer, at: usize) -> [u8; N] {
        buffer.get(at).unwrap()
    }

    #[test]
    fn interface_layout() {
        let config = config();
        let b = interface(&config.private_key, config.listen_port);
        assert_eq!((b.len(), slice(&b, 0), slice(&b, 4)), (80, [6, 0, 0, 0], [2, 1]));
        assert_eq!((slice(&b, 6), slice(&b, 38)), ([1; 32], [0; 32]));
        assert_eq!(slice(&interface(&config.private_key, None), 0), [2, 0, 0, 0]);
    }

    #[test]
    fn peer_layout() {
        let config = config();
        let endpoints = HashMap::from([([2; 32], "192.0.2.7:51820".parse().unwrap())]);
        let b = peers(&config, &endpoints, 1);
        assert_eq!(b.len(), 80 + 2 * 136 + 3 * 24);
        assert_eq!((b.u32(0), b.u32(72)), (Some(8), Some(2)));
        assert_eq!(b.u32(80), Some(0b10_1111)); // the first peer has everything
        assert_eq!((slice(&b, 88), slice(&b, 120)), ([2; 32], [3; 32]));
        assert_eq!((slice(&b, 152), slice(&b, 156)), ([1, 0], [2, 0, 0xca, 0x6c, 192, 0, 2, 7]));
        assert_eq!(b.u32(208), Some(2));
        assert_eq!(slice(&b, 216), [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 8, 0]);
        assert_eq!(slice(&b, 240), [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 23, 0, 8, 0]);
        assert_eq!((b.u32(264), slice(&b, 272)), (Some(0b10_0001), [4; 32])); // no endpoint, no key
        let six = HashMap::from([([2; 32], "[2001:db8::1]:1".parse().unwrap())]);
        assert_eq!(slice(&peers(&config, &six, 1), 156), [23, 0, 0, 1, 0, 0, 0, 0, 0x20, 1, 0x0d, 0xb8]);
        assert_eq!((no_peers().u32(0), no_peers().u32(72)), (Some(8), Some(0)));
    }

    #[test]
    fn keepalive_updates_leave_the_rest_alone() {
        let b = keepalives(&config());
        assert_eq!((b.u32(0), b.u32(72), b.u32(80)), (Some(0), Some(2), Some(0b1000_0101)));
        assert_eq!((slice(&b, 152), slice(&b, 80 + 136 + 72)), ([25, 0], [0, 0]));
    }

    #[test]
    fn reads_what_the_driver_reports() {
        let endpoints = HashMap::new();
        let mut b = peers(&config(), &endpoints, 1);
        assert_eq!(read(&b).unwrap(), Reading::default());
        b.put(80 + 104, &5u64.to_le_bytes());
        b.put(80 + 112, &7u64.to_le_bytes());
        b.put(80 + 120, &(UNIX_EPOCH + 30_000_000).to_le_bytes());
        b.put(264 + 112, &1u64.to_le_bytes());
        assert_eq!(read(&b).unwrap(), Reading { rx_bytes: 8, tx_bytes: 5, handshake: Some(3) });
        b.put(80 + 128, &u32::MAX.to_le_bytes());
        assert!(read(&b).is_err());
        assert!(read(&Buffer::new(8)).is_err());
    }
}
