//! Windows backend: the IP Helper API for routes, addresses and interfaces, the
//! registry for DNS rules. Needs Windows 10 version 2004 (build 19041).
//!
//! Interfaces are named by their alias ("Ethernet 2"), the name that users see
//! and that the tunnel engines give their adapters. An alias can be changed at
//! any time, so rollback never depends on it: routes are found by destination,
//! metric and protocol, and DNS settings by the adapter's GUID.
//!
//! Routes made here are not persistent, and DNS rules are volatile registry keys,
//! so neither survives a restart of Windows. With Fast Startup, shutting down is
//! not a restart; then the journal takes care of them as after a crash.
//!
//! Routes alone cannot keep traffic in the tunnel, because Windows chooses only
//! among the routes of one adapter once a program is bound to its address (the
//! strong host model). [`fence`] derives firewall filters from our routes that
//! close this gap. The routes that refuse traffic are still needed: they also
//! apply to traffic forwarded for virtual machines, which those filters never see.

use crate::windows_filter;
use crate::windows_logic::*;
use crate::{
    AdapterDns, Backend, DnsBackup, DnsConfig, DnsServer, Egress, Firewall, KernelRoute, ProcessRef, Route, Target,
    TunnelConfig,
};
use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use std::collections::HashMap;
use std::ffi::OsString;
use std::net::IpAddr;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH, NdisMediumIP};
use windows_sys::Win32::Networking::WinSock::{
    AF_UNSPEC, IpDadStatePreferred, RouterDiscoveryDisabled, SOCKADDR_INET, SOCKET_ADDRESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::*;
use windows_sys::core::{BOOL, GUID, PCWSTR};

const INFINITE_LIFETIME: u32 = u32::MAX;
/// A new adapter takes a moment to appear in the IP stack.
const ADAPTER_WAIT: Duration = Duration::from_secs(2);

/// Group Policy's rules. If this key exists, even empty, Windows ignores the
/// local table ([MS-GPNRPT], appendix A, notes 4 to 6).
const POLICY_TABLE: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
const LOCAL_TABLE: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

#[derive(Default)]
pub struct WindowsBackend {
    tunnel: Option<Tunnel>,
    dns: Option<ActiveDns>,
    /// Routes of others that do the work of ours.
    borrowed: Vec<RouteKey>,
    /// What the filters allow beyond the routes.
    firewall: Option<Firewall>,
}

/// DNS changes that are, or may be, in effect.
struct ActiveDns {
    /// Kept so that a second backup cannot mistake our settings for the original.
    backup: DnsBackup,
    /// Empty until the rules have been written completely.
    rules: Vec<Rule>,
}

pub(crate) fn check(code: WIN32_ERROR) -> std::io::Result<()> {
    if code == NO_ERROR { Ok(()) } else { Err(std::io::Error::from_raw_os_error(code as i32)) }
}

fn family(ipv6: bool) -> u16 {
    if ipv6 { AF_INET6 } else { AF_INET }
}

fn text(units: &[u16]) -> String {
    String::from_utf16_lossy(units.split(|c| *c == 0).next().unwrap_or_default())
}

fn to_sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    const { assert!(size_of::<SOCKADDR_INET>() == 28) };
    // SAFETY: both are 28 bytes, and the union is plain data without invalid values.
    unsafe { std::mem::transmute(encode_address(ip)) }
}

fn from_sockaddr(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the union is 28 bytes of plain data without padding (checked in
    // `to_sockaddr`), and every row we read was filled in or zeroed as a whole.
    decode_address(&unsafe { std::mem::transmute::<SOCKADDR_INET, [u8; 28]>(*address) })
}

fn luid_of(luid: &NET_LUID_LH) -> u64 {
    // SAFETY: every variant of the union covers the same 64 bits.
    unsafe { luid.Value }
}

/// Copy a table that the IP Helper API allocates. All of its tables have the same
/// form: a count, then the rows, declared as an array of one.
fn read_table<T, R: Copy>(
    family: u16,
    get: unsafe extern "system" fn(u16, *mut *mut T) -> WIN32_ERROR,
) -> Result<Vec<R>> {
    let first_row = size_of::<u32>().next_multiple_of(align_of::<R>());
    assert_eq!(size_of::<T>(), first_row + size_of::<R>(), "not a table of these rows");
    let mut table: *mut T = null_mut();
    // SAFETY: the API stores a pointer to a table that it allocated.
    match unsafe { get(family, &mut table) } {
        // The protocol is not installed, or has nothing to list.
        ERROR_NOT_FOUND | ERROR_NOT_SUPPORTED => return Ok(vec![]),
        code => check(code)?,
    }
    // SAFETY: on success the table is valid until freed and holds as many rows as
    // it says; the layout was checked above. The rows are copied before the end.
    unsafe {
        let count = table.cast::<u32>().read() as usize;
        let rows = std::slice::from_raw_parts(table.byte_add(first_row).cast::<R>(), count).to_vec();
        FreeMibTable(table.cast());
        Ok(rows)
    }
}

fn route_table(ipv6: bool) -> Result<Vec<MIB_IPFORWARD_ROW2>> {
    read_table(family(ipv6), GetIpForwardTable2).context("cannot read the routing table")
}

fn interface_table(ipv6: bool) -> Result<Vec<MIB_IPINTERFACE_ROW>> {
    read_table(family(ipv6), GetIpInterfaceTable).context("cannot list network interfaces")
}

fn interfaces(ipv6: bool) -> Result<Vec<Interface>> {
    let convert = |r: MIB_IPINTERFACE_ROW| Interface {
        luid: luid_of(&r.InterfaceLuid),
        ipv6,
        metric: r.Metric,
        connected: r.Connected,
    };
    Ok(interface_table(ipv6)?.into_iter().map(convert).collect())
}

/// Rows in the order of the system's table, so that indexes match.
fn simplify(table: &[MIB_IPFORWARD_ROW2]) -> Result<Vec<Row>> {
    let convert = |r: &MIB_IPFORWARD_ROW2| {
        let dest = IpNet::new(from_sockaddr(&r.DestinationPrefix.Prefix)?, r.DestinationPrefix.PrefixLength).ok()?;
        let key =
            RouteKey { luid: luid_of(&r.InterfaceLuid), dest: dest.trunc(), next_hop: from_sockaddr(&r.NextHop)? };
        Some(Row { key, metric: r.Metric, protocol: r.Protocol })
    };
    table.iter().map(|r| convert(r).context("the routing table has an unreadable entry")).collect()
}

/// Carries on after errors.
fn delete_rows(table: &[MIB_IPFORWARD_ROW2], indexes: &[usize]) -> Result<()> {
    let mut errors = Vec::new();
    for &i in indexes {
        // SAFETY: the row is a valid copy from the system's own table.
        match unsafe { DeleteIpForwardEntry2(&table[i]) } {
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => {} // gone in the meantime
            code => errors.extend(check(code).context("cannot delete a route").err()),
        }
    }
    combine(errors)
}

/// `None` if there is no such interface.
fn find_interface(alias: &str) -> Option<u64> {
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: the name ends with a zero and `luid` is writable.
    let code = unsafe { ConvertInterfaceAliasToLuid(utf16(alias).as_ptr(), &mut luid) };
    (code == NO_ERROR).then(|| luid_of(&luid))
}

fn interface_name(luid: u64) -> Option<String> {
    let mut name = [0u16; 257]; // IF_MAX_STRING_SIZE and the final zero
    // SAFETY: the buffer is as long as stated.
    let code = unsafe { ConvertInterfaceLuidToAlias(&NET_LUID_LH { Value: luid }, name.as_mut_ptr(), name.len()) };
    (code == NO_ERROR).then(|| text(&name))
}

fn interface_guid(luid: u64) -> Result<String> {
    let mut guid = GUID::from_u128(0);
    // SAFETY: both pointers are valid for the call.
    check(unsafe { ConvertInterfaceLuidToGuid(&NET_LUID_LH { Value: luid }, &mut guid) })
        .context("the tunnel adapter has no identifier")?;
    Ok(format_guid(guid.data1, guid.data2, guid.data3, guid.data4))
}

/// `None` if the interface does not exist or does not use this protocol.
fn ip_interface(luid: u64, ipv6: bool) -> Result<Option<MIB_IPINTERFACE_ROW>> {
    let mut row =
        MIB_IPINTERFACE_ROW { Family: family(ipv6), InterfaceLuid: NET_LUID_LH { Value: luid }, ..Default::default() };
    // SAFETY: the row names family and interface; the call fills in the rest.
    match unsafe { GetIpInterfaceEntry(&mut row) } {
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(None),
        code => Ok(check(code).map(|()| Some(row)).context("cannot read interface settings")?),
    }
}

fn is_ethernet(luid: u64) -> Result<bool> {
    let mut row = MIB_IF_ROW2 { InterfaceLuid: NET_LUID_LH { Value: luid }, ..Default::default() };
    // SAFETY: the row names the interface; the call fills in the rest.
    check(unsafe { GetIfEntry2(&mut row) }).context("cannot read the tunnel adapter's type")?;
    Ok(row.MediaType != NdisMediumIP)
}

/// Addresses of one interface as (address, prefix length on the link).
fn addresses(luid: u64) -> Result<Vec<IpNet>> {
    let rows: Vec<MIB_UNICASTIPADDRESS_ROW> =
        read_table(AF_UNSPEC, GetUnicastIpAddressTable).context("cannot list addresses")?;
    let ours = rows.iter().filter(|r| luid_of(&r.InterfaceLuid) == luid);
    Ok(ours.filter_map(|r| IpNet::new(from_sockaddr(&r.Address)?, r.OnLinkPrefixLength).ok()).collect())
}

fn address_row(luid: u64, address: &IpNet) -> MIB_UNICASTIPADDRESS_ROW {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: the call only fills in the row.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.Address = to_sockaddr(address.addr());
    row.OnLinkPrefixLength = address.prefix_len();
    row.ValidLifetime = INFINITE_LIFETIME;
    row.PreferredLifetime = INFINITE_LIFETIME;
    row.DadState = IpDadStatePreferred; // usable at once
    row
}

fn add_address(luid: u64, address: &IpNet) -> Result<()> {
    // SAFETY: the row is completely initialized.
    match unsafe { CreateUnicastIpAddressEntry(&address_row(luid, address)) } {
        ERROR_OBJECT_ALREADY_EXISTS => bail!("the address {} is already in use on this computer", address.addr()),
        code => check(code).with_context(|| format!("cannot add the address {}", address.addr())),
    }
}

fn delete_address(luid: u64, address: &IpNet) -> Result<()> {
    // SAFETY: the row is completely initialized.
    match unsafe { DeleteUnicastIpAddressEntry(&address_row(luid, address)) } {
        ERROR_NOT_FOUND => Ok(()),
        code => check(code).with_context(|| format!("cannot remove the address {}", address.addr())),
    }
}

fn wait_for<T>(mut look: impl FnMut() -> Result<Option<T>>) -> Result<Option<T>> {
    let end = Instant::now() + ADAPTER_WAIT;
    loop {
        match look()? {
            None if Instant::now() < end => std::thread::sleep(Duration::from_millis(50)),
            found => return Ok(found),
        }
    }
}

/// An open registry key.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// `None` if the key does not exist.
    fn open(path: &str, access: REG_SAM_FLAGS) -> Result<Option<Key>> {
        let mut key = null_mut();
        // SAFETY: the path ends with a zero and `key` is writable.
        match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, utf16(path).as_ptr(), 0, access, &mut key) } {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
            code => Ok(check(code).map(|()| Some(Key(key))).with_context(|| format!("cannot open HKLM\\{path}"))?),
        }
    }

    fn create(path: &str, options: REG_OPEN_CREATE_OPTIONS) -> Result<Key> {
        let mut key = null_mut();
        // SAFETY: strings end with a zero, optional pointers are null, `key` is writable.
        check(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                utf16(path).as_ptr(),
                0,
                null(),
                options,
                KEY_READ | KEY_WRITE,
                null(),
                &mut key,
                null_mut(),
            )
        })
        .with_context(|| format!("cannot create HKLM\\{path}"))?;
        Ok(Key(key))
    }

    fn subkeys(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        loop {
            let mut name = [0u16; 256]; // key names have at most 255 characters
            let mut length = name.len() as u32;
            // SAFETY: the buffer is as long as stated; optional pointers are null.
            let code = unsafe {
                RegEnumKeyExW(
                    self.0,
                    names.len() as u32,
                    name.as_mut_ptr(),
                    &mut length,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if code == ERROR_NO_MORE_ITEMS {
                return Ok(names);
            }
            check(code).context("cannot list registry keys")?;
            names.push(text(&name));
        }
    }

    fn is_empty(&self) -> Result<bool> {
        let (mut keys, mut values) = (0, 0);
        // SAFETY: the counters are writable and everything else is optional.
        check(unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                null(),
                &mut keys,
                null_mut(),
                null_mut(),
                &mut values,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        })
        .context("cannot inspect a registry key")?;
        Ok(keys == 0 && values == 0)
    }

    /// `None` if the value does not exist.
    fn get(&self, name: &str, kinds: REG_ROUTINE_FLAGS) -> Result<Option<Vec<u16>>> {
        let name16 = utf16(name);
        let mut data: Vec<u16> = vec![0; 256];
        loop {
            let mut size = (data.len() * 2) as u32;
            // SAFETY: the buffer has `size` bytes; the call terminates strings.
            let code = unsafe {
                RegGetValueW(self.0, null(), name16.as_ptr(), kinds, null_mut(), data.as_mut_ptr().cast(), &mut size)
            };
            match code {
                ERROR_FILE_NOT_FOUND => return Ok(None),
                // The value can grow between two calls, so leave some room.
                ERROR_MORE_DATA => data.resize((size as usize).max(data.len() * 2), 0),
                code => {
                    check(code).with_context(|| format!("cannot read the registry value {name}"))?;
                    data.truncate(size.div_ceil(2) as usize);
                    return Ok(Some(data));
                }
            }
        }
    }

    fn string(&self, name: &str) -> Result<String> {
        Ok(self.get(name, RRF_RT_REG_SZ)?.map(|d| text(&d)).unwrap_or_default())
    }

    fn number(&self, name: &str) -> Result<Option<u32>> {
        let data = self.get(name, RRF_RT_REG_DWORD)?;
        Ok(data.filter(|d| d.len() == 2).map(|d| u32::from(d[0]) | u32::from(d[1]) << 16))
    }

    fn set(&self, name: &str, kind: REG_VALUE_TYPE, data: &[u16]) -> Result<()> {
        let size = size_of_val(data) as u32;
        // SAFETY: `data` has `size` bytes, including the final zeros of strings.
        check(unsafe { RegSetValueExW(self.0, utf16(name).as_ptr(), 0, kind, data.as_ptr().cast(), size) })
            .with_context(|| format!("cannot write the registry value {name}"))
    }

    fn set_number(&self, name: &str, value: u32) -> Result<()> {
        self.set(name, REG_DWORD, &[value as u16, (value >> 16) as u16])
    }
}

/// Fails if the key has subkeys. Succeeds when it is already gone.
fn delete_key(path: &str) -> Result<()> {
    // SAFETY: the path ends with a zero.
    match unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, utf16(path).as_ptr()) } {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(()),
        code => check(code).with_context(|| format!("cannot delete HKLM\\{path}")),
    }
}

fn policy_table_exists() -> Result<bool> {
    Ok(Key::open(POLICY_TABLE, KEY_READ)?.is_some())
}

/// The tables our rules belong in. The local one is always among them: should the
/// policy's table disappear, Windows falls back to it without a gap.
fn rule_tables() -> Result<Vec<&'static str>> {
    Ok(if policy_table_exists()? { vec![POLICY_TABLE, LOCAL_TABLE] } else { vec![LOCAL_TABLE] })
}

fn write_rule(table: &str, rule: &Rule) -> Result<()> {
    let key = Key::create(&format!("{table}\\{}", rule.id), REG_OPTION_VOLATILE)?;
    key.set("Name", REG_MULTI_SZ, &encode_multi(&rule.names))?;
    key.set("GenericDNSServers", REG_SZ, &utf16(&rule.servers))?;
    key.set_number("ConfigOptions", GENERIC_SERVERS)?;
    key.set_number("Version", 1)
}

fn has_rule(table: &str, rule: &Rule) -> Result<bool> {
    let Some(key) = Key::open(&format!("{table}\\{}", rule.id), KEY_READ)? else { return Ok(false) };
    let names = key.get("Name", RRF_RT_REG_MULTI_SZ)?.map(|d| decode_multi(&d));
    Ok(names.as_ref() == Some(&rule.names)
        && key.string("GenericDNSServers")? == rule.servers
        && key.number("ConfigOptions")? == Some(GENERIC_SERVERS)
        && key.number("Version")? == Some(1))
}

/// Delete our rules from both tables, except those in `keep`.
fn delete_rules(keep: &[Rule]) -> Result<()> {
    for table in [POLICY_TABLE, LOCAL_TABLE] {
        let Some(key) = Key::open(table, KEY_READ)? else { continue };
        for id in key.subkeys()? {
            if is_our_rule(&id) && !keep.iter().any(|r| r.id.eq_ignore_ascii_case(&id)) {
                delete_key(&format!("{table}\\{id}"))?;
            }
        }
    }
    Ok(())
}

/// Rules for every name in the table that Windows uses, with their servers.
fn catch_all_rules() -> Result<Vec<(String, Vec<IpAddr>)>> {
    let table = rule_tables()?[0];
    let mut found = Vec::new();
    if let Some(key) = Key::open(table, KEY_READ)? {
        for id in key.subkeys()? {
            // Rules can vanish while we read.
            let Some(rule) = Key::open(&format!("{table}\\{id}"), KEY_READ)? else { continue };
            let names = rule.get("Name", RRF_RT_REG_MULTI_SZ)?.map(|d| decode_multi(&d)).unwrap_or_default();
            let options = rule.number("ConfigOptions")?.unwrap_or_default();
            if let Some(servers) = catch_all(&names, options, &rule.string("GenericDNSServers")?) {
                found.push((format!("{table}\\{id}"), servers));
            }
        }
    }
    Ok(found)
}

fn adapter_dns_path(guid: &str, ipv6: bool) -> String {
    let service = if ipv6 { "Tcpip6" } else { "Tcpip" };
    format!(r"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{guid}")
}

/// Static settings only; servers from DHCP are stored under other names.
fn adapter_dns(guid: &str, ipv6: bool) -> Result<AdapterDns> {
    Ok(match Key::open(&adapter_dns_path(guid, ipv6), KEY_READ)? {
        Some(key) => AdapterDns { servers: key.string("NameServer")?, search: key.string("SearchList")? },
        None => AdapterDns::default(),
    })
}

/// Does nothing if the adapter is gone, has no such protocol, or is set already.
fn set_adapter_dns(guid: &str, ipv6: bool, dns: &AdapterDns) -> Result<()> {
    let id = GUID::from_u128(parse_guid(guid).with_context(|| format!("\"{guid}\" is not an adapter"))?);
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: both pointers are valid for the call.
    let known = unsafe { ConvertInterfaceGuidToLuid(&id, &mut luid) } == NO_ERROR;
    if !known || ip_interface(luid_of(&luid), ipv6)?.is_none() || adapter_dns(guid, ipv6)? == *dns {
        return Ok(());
    }
    let (mut servers, mut search) = (utf16(&dns.servers), utf16(&dns.search));
    let family = if ipv6 { DNS_SETTING_IPV6 } else { 0 };
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST | family),
        NameServer: servers.as_mut_ptr(),
        SearchList: search.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: the strings outlive the call and end with a zero.
    check(unsafe { SetInterfaceDnsSettings(id, &settings) }).context("cannot set the tunnel adapter's DNS servers")
}

struct Service(SC_HANDLE);

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and is closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// Without this, the DNS client does not notice changes in the policy table.
///
/// Microsoft exports the function but does not document it; Tailscale relies on
/// it for the same purpose. It is looked up when needed, because a missing import
/// would stop the whole program from starting.
fn announce_policy_change() -> Result<()> {
    type Generate = unsafe extern "system" fn(BOOL, PCWSTR, u32) -> WIN32_ERROR;
    // SAFETY: the name ends with a zero, and only the system directory is searched.
    let library = unsafe { LoadLibraryExW(utf16("userenv.dll").as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if library.is_null() {
        return Err(std::io::Error::last_os_error()).context("cannot load userenv.dll");
    }
    // SAFETY: the library stays loaded and the name ends with a zero.
    let address = unsafe { GetProcAddress(library, c"GenerateGPNotification".as_ptr().cast()) }
        .context("this Windows cannot announce changed DNS rules, which its group policy requires")?;
    // SAFETY: this is the signature that windows-sys gives for the function.
    let generate: Generate = unsafe { std::mem::transmute(address) };
    // SAFETY: the string ends with a zero and is only read during the call.
    check(unsafe { generate(1, utf16("VPN Suite").as_ptr(), 0) })
        .context("cannot announce the DNS rules; only the system account may do that")
}

/// Make the DNS client read its rules again and forget old answers. Returns
/// whether it is running at all.
fn reload_dns() -> Result<bool> {
    let failed = |what: &str| anyhow!(std::io::Error::last_os_error()).context(what.to_owned());
    if policy_table_exists()? {
        announce_policy_change()?;
    }
    // SAFETY: null selects this computer and the default database.
    let manager = Service(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) });
    if manager.0.is_null() {
        return Err(failed("cannot reach the service manager"));
    }
    // SAFETY: the manager is open and the name ends with a zero.
    let service = Service(unsafe { OpenServiceW(manager.0, utf16("Dnscache").as_ptr(), SERVICE_PAUSE_CONTINUE) });
    if service.0.is_null() {
        return Err(failed("cannot open the DNS Client service"));
    }
    let mut status = SERVICE_STATUS::default();
    // SAFETY: the service is open and `status` is writable.
    if unsafe { ControlService(service.0, SERVICE_CONTROL_PARAMCHANGE, &mut status) } == 0 {
        // SAFETY: always safe to call.
        return match unsafe { GetLastError() } {
            ERROR_SERVICE_NOT_ACTIVE => Ok(false),
            code => Err(check(code).expect_err("the call failed")).context("the DNS Client did not reload its rules"),
        };
    }
    let flushed = Command::new(system_directory()?.join("ipconfig.exe"))
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("cannot run ipconfig")?;
    if !flushed.status.success() {
        bail!("cannot empty the DNS cache");
    }
    Ok(true)
}

/// The full path, so that no other `ipconfig.exe` can be run by accident.
fn system_directory() -> Result<PathBuf> {
    let mut path = [0u16; MAX_PATH as usize];
    // SAFETY: the buffer is as long as stated.
    let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if length == 0 || length >= path.len() {
        bail!("cannot find the system directory");
    }
    Ok(OsString::from_wide(&path[..length]).into())
}

/// `None` if there is no such process.
fn open_process(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> std::io::Result<Option<OwnedHandle>> {
    // SAFETY: plain call; the result is checked before use.
    let handle = unsafe { OpenProcess(access, 0, pid) };
    if handle.is_null() {
        // SAFETY: always safe to call.
        return match unsafe { GetLastError() } {
            ERROR_INVALID_PARAMETER => Ok(None),
            code => Err(std::io::Error::from_raw_os_error(code as i32)),
        };
    }
    // SAFETY: the handle is valid and belongs to nobody else.
    Ok(Some(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

/// Creation time in units of 100 ns.
fn creation_time(process: &OwnedHandle) -> std::io::Result<u64> {
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: the handle is open and all four results are writable.
    let ok = unsafe { GetProcessTimes(process.as_raw_handle(), &mut created, &mut exited, &mut kernel, &mut user) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

fn image_name(process: &OwnedHandle) -> std::io::Result<String> {
    let mut path = vec![0u16; 32768]; // the longest path Windows supports
    let mut length = path.len() as u32;
    // SAFETY: the buffer is as long as stated.
    let ok = unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut length)
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&path[..length as usize]))
}

/// Whether the process ended within the given time.
fn has_exited(process: &OwnedHandle, wait_ms: u32) -> bool {
    // SAFETY: the handle is open and allows waiting.
    unsafe { WaitForSingleObject(process.as_raw_handle(), wait_ms) == WAIT_OBJECT_0 }
}

impl ProcessRef {
    pub fn of(pid: u32) -> Option<Self> {
        let process = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()??;
        Some(Self { pid, started: creation_time(&process).ok()? })
    }
}

/// DNS servers of all connected adapters.
fn adapter_servers() -> Result<Vec<IpAddr>> {
    const FLAGS: u32 = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut buffer: Vec<u64> = vec![0; 2048]; // u64 for the alignment of the structures
    loop {
        let mut size = (buffer.len() * 8) as u32;
        let first: *mut IP_ADAPTER_ADDRESSES_LH = buffer.as_mut_ptr().cast();
        // SAFETY: the buffer is aligned and has `size` bytes.
        match unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), FLAGS, null(), first, &mut size) } {
            ERROR_BUFFER_OVERFLOW => buffer.resize(size as usize / 8 + 128, 0),
            ERROR_NO_DATA => return Ok(vec![]),
            code => {
                check(code).context("cannot list DNS servers")?;
                break;
            }
        }
    }
    let mut servers = Vec::new();
    let mut adapter: *const IP_ADAPTER_ADDRESSES_LH = buffer.as_ptr().cast();
    // SAFETY: on success the buffer holds linked lists that end with null, and all
    // their pointers lead into the buffer, which is alive and unchanged.
    while let Some(a) = unsafe { adapter.as_ref() } {
        let mut server = a.FirstDnsServerAddress;
        // SAFETY: as above.
        while let Some(s) = unsafe { server.as_ref() } {
            if a.OperStatus == IfOperStatusUp {
                servers.extend(from_socket_address(&s.Address).filter(|ip| !is_placeholder_server(*ip)));
            }
            server = s.Next;
        }
        adapter = a.Next;
    }
    servers.sort();
    servers.dedup();
    Ok(servers)
}

fn from_socket_address(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let mut raw = [0u8; 28];
    let length = raw.len().min(usize::try_from(address.iSockaddrLength).ok()?);
    if address.lpSockaddr.is_null() {
        return None;
    }
    // SAFETY: the address has at least `length` bytes and so has `raw`.
    unsafe { std::ptr::copy_nonoverlapping(address.lpSockaddr.cast(), raw.as_mut_ptr(), length) };
    decode_address(&raw)
}

/// Routes and interfaces of both protocols. `rows` and `table` share their indexes.
struct System {
    table: Vec<MIB_IPFORWARD_ROW2>,
    rows: Vec<Row>,
    interfaces: Vec<Interface>,
}

impl System {
    fn read() -> Result<Self> {
        let table = [route_table(false)?, route_table(true)?].concat();
        let interfaces = [interfaces(false)?, interfaces(true)?].concat();
        Ok(Self { rows: simplify(&table)?, table, interfaces })
    }
}

/// Create a route, normally before the `stale` ones that it replaces are deleted.
/// Windows can refuse a route because of another one to the same destination on the
/// same interface, even if the next hop differs. Then ours has to go first.
fn replace_row(row: &Row, system: &System, stale: &[usize]) -> Result<()> {
    let old = |i: &&usize| {
        let key = system.rows[**i].key;
        (key.luid, key.dest) == (row.key.luid, row.key.dest)
    };
    let old: Vec<usize> = stale.iter().filter(old).copied().collect();
    match create_row(row) {
        ERROR_OBJECT_ALREADY_EXISTS if !old.is_empty() => {
            delete_rows(&system.table, &old)?;
            check(create_row(row))
        }
        code => check(code),
    }
    .with_context(|| format!("cannot add the route to {}", row.key.dest))
}

fn create_row(row: &Row) -> WIN32_ERROR {
    let mut new = MIB_IPFORWARD_ROW2::default();
    // SAFETY: the call only fills in the row.
    unsafe { InitializeIpForwardEntry(&mut new) };
    new.InterfaceLuid = NET_LUID_LH { Value: row.key.luid };
    new.DestinationPrefix.Prefix = to_sockaddr(row.key.dest.addr());
    new.DestinationPrefix.PrefixLength = row.key.dest.prefix_len();
    new.NextHop = to_sockaddr(row.key.next_hop);
    new.Metric = row.metric;
    new.Protocol = row.protocol;
    // SAFETY: the row is completely initialized.
    unsafe { CreateIpForwardEntry2(&new) }
}

/// One error for many, since a batch carries on after a failure.
fn combine(errors: Vec<anyhow::Error>) -> Result<()> {
    if errors.is_empty() {
        return Ok(());
    }
    bail!(errors.iter().map(|e| format!("{e:#}")).collect::<Vec<_>>().join("; "))
}

/// The program that filters name for its own lookups of a server's address. The
/// name lets it send to port 53 of those name servers and nothing else, and the
/// installed service runs only from Program Files.
fn this_program() -> std::io::Result<PathBuf> {
    // nosemgrep: rust.lang.security.current-exe.current-exe
    std::env::current_exe()
}

impl WindowsBackend {
    fn fence(&self, rows: &[Row], interfaces: &[Interface]) -> Vec<Filter> {
        let firewall = self.firewall.as_ref();
        let tunnel = firewall.and_then(|f| find_interface(&f.tunnel));
        let this = this_program().map_or(0, |path| fingerprint(&path));
        fence(&with_borrowed(rows, &self.borrowed), interfaces, firewall, tunnel, this)
    }

    fn apply_fence(&self, rows: &[Row], interfaces: &[Interface]) -> Result<()> {
        let mut programs: Vec<PathBuf> = self.firewall.iter().filter_map(|f| f.helper.program.clone()).collect();
        // Filters that name this program ask for it only during a lookup.
        if self.firewall.as_ref().is_some_and(|f| !f.lookups.is_empty()) {
            programs.push(this_program().context("cannot find this program")?);
        }
        windows_filter::set(&self.fence(rows, interfaces), &programs)
    }

    fn key(&self, route: &Route, system: &System, luids: &mut HashMap<String, Option<u64>>) -> Result<RouteKey> {
        let dest = route.dest.trunc();
        let ipv6 = dest.addr().is_ipv6();
        let (luid, next_hop) = match &route.target {
            Target::Dev { dev, gateway } => {
                let luid = *luids.entry(dev.clone()).or_insert_with(|| find_interface(dev));
                let luid = luid.with_context(|| format!("there is no network adapter \"{dev}\""))?;
                let hop = match self.tunnel.as_ref().filter(|t| t.dev == *dev) {
                    Some(tunnel) => tunnel_hop(tunnel, dest, *gateway)?,
                    None => gateway.unwrap_or(unspecified(ipv6)),
                };
                (luid, hop)
            }
            // Windows has no unreachable routes. Packets sent to the loopback
            // interface never reach a network: it hands them back to this
            // computer, which drops them because the destination is not its own.
            Target::Unreachable => {
                let loopback = system.interfaces.iter().find(|i| is_loopback(i.luid) && i.ipv6 == ipv6);
                (loopback.context("there is no loopback interface")?.luid, unspecified(ipv6))
            }
        };
        Ok(RouteKey { luid, dest, next_hop })
    }
}

fn configure_family(luid: u64, ipv6: bool, mtu: Option<u32>) -> Result<()> {
    let Some(mut row) = ip_interface(luid, ipv6)? else { return Ok(()) };
    row.UseAutomaticMetric = false;
    row.Metric = TUNNEL_METRIC; // so that its DNS servers and routes come first
    // Nothing on the other side answers these, and a server must not use them to
    // add routes or addresses behind our back.
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    row.ManagedAddressConfigurationSupported = false;
    row.OtherStatefulConfigurationSupported = false;
    row.DadTransmits = 0;
    if let Some(mtu) = mtu {
        row.NlMtu = interface_mtu(mtu, ipv6);
    }
    if !ipv6 {
        row.SitePrefixLength = 0; // required, although reading returns another value
    }
    // SAFETY: the row came from the system and is only changed in valid ways.
    check(unsafe { SetIpInterfaceEntry(&mut row) }).context("cannot set the tunnel adapter's MTU and metric")
}

impl Backend for WindowsBackend {
    /// If the firewall filters do not match our routes any more, the refusing routes
    /// are left out. They count as lost then, and `NetManager` puts both back.
    fn routes(&self, ipv6: bool) -> Result<Vec<KernelRoute>> {
        let System { mut rows, interfaces, .. } = System::read()?;
        if rows.iter().any(Row::guard) && !windows_filter::is_set(&self.fence(&rows, &interfaces))? {
            rows.retain(|r| !r.guard());
        }
        rows.retain(|r| r.key.dest.addr().is_ipv6() == ipv6);
        let mut names: HashMap<u64, Option<String>> = HashMap::new();
        let name = |luid| names.entry(luid).or_insert_with(|| interface_name(luid)).clone();
        Ok(kernel_routes(&with_borrowed(&rows, &self.borrowed), &interfaces, name))
    }

    /// Filters first, so that traffic is blocked for a moment rather than open.
    fn put_routes(&mut self, routes: &[Route]) -> Result<()> {
        let system = System::read()?;
        let mut luids = HashMap::new();
        let (mut create, mut stale, mut errors) = (Vec::new(), Vec::new(), Vec::new());
        for route in routes {
            let plan = self.key(route, &system, &mut luids).and_then(|key| {
                let put = plan_put(&system.rows, &system.interfaces, &key)?;
                Ok((key, put))
            });
            match plan {
                Ok((key, put)) => {
                    stale.extend(put.stale);
                    if put.create {
                        create.push(Row { key, metric: metric_for(&key), protocol: PROTOCOL });
                    } else if put.borrowed && !self.borrowed.contains(&key) {
                        self.borrowed.push(key);
                    }
                }
                Err(e) => errors.push(e),
            }
        }
        let mut after: Vec<Row> = Vec::new();
        after.extend(system.rows.iter().enumerate().filter(|(i, _)| !stale.contains(i)).map(|(_, r)| *r));
        after.extend(&create);
        self.apply_fence(&after, &system.interfaces)?;
        errors.extend(create.iter().filter_map(|row| replace_row(row, &system, &stale).err()));
        // Only now, so that there is normally no moment without a route.
        errors.extend(delete_rows(&system.table, &stale).err());
        combine(errors)
    }

    /// Finds routes by destination and mark, not by interface: the adapter may have
    /// been renamed since, or the route moved just before a crash.
    fn del_routes(&mut self, routes: &[Route]) -> Result<()> {
        let system = System::read()?;
        let mut gone = Vec::new();
        for route in routes {
            let (dest, guard) = (route.dest.trunc(), route.target == Target::Unreachable);
            gone.extend(ours_to(&system.rows, dest, guard, None));
            self.borrowed.retain(|k| k.dest != dest || is_loopback(k.luid) != guard);
        }
        let mut errors: Vec<anyhow::Error> = delete_rows(&system.table, &gone).err().into_iter().collect();
        // Also without any routes to delete: a crash can leave filters alone behind.
        let after = System::read()?;
        errors.extend(self.apply_fence(&after.rows, &after.interfaces).err());
        combine(errors)
    }

    fn create_wireguard(&mut self, _: &str) -> Result<()> {
        bail!("Windows has no built-in WireGuard; its driver creates the adapter itself")
    }

    /// The drivers remove their adapters together with the process that made
    /// them, so normally there is nothing left to do.
    fn delete_interface(&mut self, dev: &str) -> Result<()> {
        match find_interface(dev).map(|luid| ip_interface(luid, false)).transpose()?.flatten() {
            Some(_) => bail!("the adapter \"{dev}\" can only be removed by the driver that made it"),
            None => Ok(()),
        }
    }

    fn configure_interface(&mut self, config: &TunnelConfig) -> Result<()> {
        let dev = &config.dev;
        let present = || match find_interface(dev) {
            Some(luid) => Ok(ip_interface(luid, false)?.map(|_| luid)),
            None => Ok(None),
        };
        let luid = wait_for(present)?.with_context(|| format!("there is no network adapter \"{dev}\""))?;
        let subnets = config.addresses.iter().filter(|a| a.prefix_len() < a.max_prefix_len());
        self.tunnel = Some(Tunnel {
            dev: dev.clone(),
            ethernet: is_ethernet(luid)?,
            subnets: subnets.map(IpNet::trunc).collect(),
        });
        for ipv6 in [false, true] {
            configure_family(luid, ipv6, config.mtu)?;
        }
        let plan = plan_addresses(&addresses(luid)?, &config.addresses, self.ipv6_available());
        plan.replace.iter().try_for_each(|a| delete_address(luid, a))?;
        plan.create.iter().try_for_each(|a| add_address(luid, a))?;
        plan.stale.iter().try_for_each(|a| delete_address(luid, a))
    }

    /// True only for the TAP adapter. [`Self::configure_interface`] finds out.
    fn tunnel_needs_gateway(&self) -> bool {
        self.tunnel.as_ref().is_some_and(|t| t.ethernet)
    }

    /// The loopback interface keeps IPv6 even where it is disabled. If the answer
    /// is unknown, assume that IPv6 works, so that it gets blocked.
    fn ipv6_available(&self) -> bool {
        interfaces(true).map_or(true, |all| all.iter().any(|i| !is_loopback(i.luid)))
    }

    fn dns_backup(&self, dev: &str) -> Result<DnsBackup> {
        let luid = find_interface(dev).with_context(|| format!("there is no network adapter \"{dev}\""))?;
        let guid = interface_guid(luid)?;
        let mut table_was_there = Key::open(LOCAL_TABLE, KEY_READ)?.is_some();
        if let Some(ActiveDns { backup, .. }) = &self.dns {
            let DnsBackup::Nrpt { adapter, had_table, .. } = backup else { bail!("not a Windows backup") };
            if *adapter == guid {
                return Ok(backup.clone());
            }
            table_was_there = *had_table;
        }
        Ok(DnsBackup::Nrpt {
            dev: dev.to_owned(),
            ipv4: adapter_dns(&guid, false)?,
            ipv6: adapter_dns(&guid, true)?,
            adapter: guid,
            had_table: table_was_there,
        })
    }

    fn dns_apply(&mut self, backup: &DnsBackup, dns: &DnsConfig, full_tunnel: bool) -> Result<()> {
        let DnsBackup::Nrpt { adapter, .. } = backup else { bail!("not a Windows backup") };
        self.dns = Some(ActiveDns { backup: backup.clone(), rules: vec![] });
        let rules = rules_for(dns, full_tunnel)?;
        let everything = resolves_everything(dns, full_tunnel);
        if everything {
            // With two such rules it is not defined which servers get the queries.
            let ours = |path: &str| path.rsplit('\\').next().is_some_and(is_our_rule);
            if let Some((path, _)) = catch_all_rules()?.iter().find(|(path, _)| !ours(path)) {
                bail!("another program or a group policy already directs all DNS queries: HKLM\\{path}");
            }
        }
        // Must not be volatile, or other programs could not add lasting rules.
        Key::create(LOCAL_TABLE, REG_OPTION_NON_VOLATILE)?;
        for table in rule_tables()? {
            for rule in &rules {
                if !has_rule(table, rule)? {
                    write_rule(table, rule)?;
                }
            }
        }
        delete_rules(&rules)?;
        for ipv6 in [false, true] {
            // Servers on the adapter would get queries for all domains.
            let servers: Vec<IpAddr> =
                dns.servers.iter().filter(|s| everything && s.is_ipv6() == ipv6).copied().collect();
            let settings = AdapterDns { servers: join(&servers, ","), search: dns.search.join(",") };
            set_adapter_dns(adapter, ipv6, &settings)?;
        }
        if !reload_dns()? {
            bail!("the DNS Client service is not running, so DNS queries cannot be directed into the tunnel");
        }
        self.dns = Some(ActiveDns { backup: backup.clone(), rules });
        Ok(())
    }

    /// Also false when a group policy table appeared, which hides the local one,
    /// and when the engine made a new adapter.
    fn dns_intact(&self, backup: &DnsBackup) -> bool {
        let Some(active) = self.dns.as_ref().filter(|a| a.backup == *backup && !a.rules.is_empty()) else {
            return false;
        };
        let DnsBackup::Nrpt { dev, adapter, .. } = backup else { return false };
        let same_adapter = find_interface(dev).is_some_and(|l| interface_guid(l).is_ok_and(|g| g == *adapter));
        let present = |t: &&str| active.rules.iter().all(|r| has_rule(t, r).unwrap_or(false));
        same_adapter && rule_tables().is_ok_and(|tables| tables.iter().all(present))
    }

    fn dns_revert(&mut self, backup: &DnsBackup) -> Result<()> {
        let DnsBackup::Nrpt { adapter, ipv4, ipv6, had_table, .. } = backup else { bail!("not a Windows backup") };
        // Until this has worked, what is in place is not an original.
        self.dns = Some(ActiveDns { backup: backup.clone(), rules: vec![] });
        delete_rules(&[])?;
        if !had_table && Key::open(LOCAL_TABLE, KEY_READ)?.map(|k| k.is_empty()).transpose()? == Some(true) {
            delete_key(LOCAL_TABLE)?;
        }
        set_adapter_dns(adapter, false, ipv4)?;
        set_adapter_dns(adapter, true, ipv6)?;
        reload_dns()?; // a DNS client that is not running has nothing to forget
        self.dns = None;
        Ok(())
    }

    fn dns_servers(&self) -> Vec<DnsServer> {
        let exclusive: Vec<IpAddr> =
            catch_all_rules().map(|rules| rules.into_iter().flat_map(|(_, s)| s).collect()).unwrap_or_default();
        let servers = if exclusive.is_empty() { adapter_servers().unwrap_or_default() } else { exclusive };
        servers.into_iter().map(|address| DnsServer { address, link: None }).collect()
    }

    fn egress(&self, ip: IpAddr) -> Result<Egress> {
        let address = to_sockaddr(ip);
        let (mut index, mut luid) = (0, NET_LUID_LH { Value: 0 });
        // Only the interface matters, and unlike GetBestRoute2 this call does not
        // have to be told one.
        // SAFETY: the address is initialized and `index` is writable.
        match unsafe { GetBestInterfaceEx((&raw const address).cast(), &mut index) } {
            ERROR_NETWORK_UNREACHABLE | ERROR_HOST_UNREACHABLE | ERROR_NOT_FOUND | ERROR_NOT_SUPPORTED => {
                return Ok(Egress::Unreachable);
            }
            code => check(code).with_context(|| format!("cannot find the route to {ip}"))?,
        }
        // SAFETY: `luid` is writable.
        check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) }).context("the route's adapter is gone")?;
        let luid = luid_of(&luid);
        if is_loopback(luid) && !ip.is_loopback() {
            return Ok(Egress::Unreachable);
        }
        Ok(Egress::Dev(interface_name(luid).context("the route's adapter has no name")?))
    }

    /// The filters follow the routes, which already leave private networks on
    /// the link alone.
    fn local_networks(&self) -> Result<Vec<(IpNet, String)>> {
        Ok(Vec::new())
    }

    fn hosts(&self, host: &str) -> Vec<IpAddr> {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        crate::dns::from_hosts_file(&PathBuf::from(root).join(r"System32\drivers\etc\hosts"), host)
    }

    fn set_firewall(&mut self, firewall: &Firewall) -> Result<()> {
        let previous = self.firewall.replace(firewall.clone());
        let system = System::read();
        let result = system.and_then(|s| self.apply_fence(&s.rows, &s.interfaces));
        if result.is_err() {
            self.firewall = previous;
        }
        result
    }

    fn firewall_intact(&self) -> bool {
        self.firewall.is_some()
            && System::read()
                .is_ok_and(|s| windows_filter::is_set(&self.fence(&s.rows, &s.interfaces)).unwrap_or(false))
    }

    /// Leaves the filters that the routes call for; they go with the routes.
    fn remove_firewall(&mut self) -> Result<()> {
        self.firewall = None;
        let system = System::read()?;
        self.apply_fence(&system.rows, &system.interfaces)
    }

    fn kill(&mut self, process: &ProcessRef) -> Result<()> {
        let pid = process.pid;
        // While this handle is open, Windows cannot give the pid to another process.
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        let Some(running) = open_process(pid, access).with_context(|| format!("cannot inspect process {pid}"))? else {
            return Ok(());
        };
        if creation_time(&running)? != process.started || has_exited(&running, 0) || !is_engine(&image_name(&running)?)
        {
            return Ok(());
        }
        let stop = || -> std::io::Result<()> {
            let Some(target) = open_process(pid, PROCESS_TERMINATE)? else { return Ok(()) };
            // SAFETY: the handle is open and allows termination.
            if unsafe { TerminateProcess(target.as_raw_handle(), 1) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };
        let result = stop();
        // It may have ended by itself in between, which makes stopping it fail.
        if has_exited(&running, 2000) {
            return Ok(());
        }
        result.with_context(|| format!("cannot stop process {pid}"))?;
        bail!("process {pid} did not exit")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_match_the_system_structures() {
        let v4 = to_sockaddr("192.0.2.1".parse().unwrap());
        let v6 = to_sockaddr("2001:db8::1".parse().unwrap());
        // SAFETY: every bit pattern is valid for these plain structures.
        unsafe {
            assert_eq!((v4.si_family, v4.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()), (AF_INET, [192, 0, 2, 1]));
            assert_eq!((v6.si_family, v6.Ipv6.sin6_addr.u.Byte[..4].to_vec()), (AF_INET6, vec![0x20, 1, 0xd, 0xb8]));
        }
        assert_eq!(from_sockaddr(&v6), Some("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn reads_the_system_without_changing_it() {
        let b = WindowsBackend::default();
        b.routes(false).unwrap();
        b.routes(true).unwrap();
        adapter_servers().unwrap();
        let rows: Vec<MIB_UNICASTIPADDRESS_ROW> = read_table(AF_UNSPEC, GetUnicastIpAddressTable).unwrap();
        let home = rows.iter().find(|r| from_sockaddr(&r.Address).is_some_and(|ip| ip.is_loopback())).unwrap();
        assert!(is_loopback(luid_of(&home.InterfaceLuid)));
        assert!(system_directory().unwrap().join("ipconfig.exe").exists());
        assert_eq!(find_interface("no such adapter, surely"), None);
        assert!(b.dns_backup("no such adapter, surely").is_err());
        assert_eq!(adapter_dns("{00000000-0000-0000-0000-000000000000}", false).unwrap(), AdapterDns::default());
    }

    #[test]
    fn never_kills_a_process_it_did_not_start() {
        let me = ProcessRef::of(std::process::id()).unwrap();
        let mut b = WindowsBackend::default();
        b.kill(&me).unwrap(); // not an engine
        b.kill(&ProcessRef { started: 1, ..me }).unwrap();
        b.kill(&ProcessRef { pid: u32::MAX - 3, started: 1 }).unwrap(); // no such process
    }

    /// In a key of its own, which has no meaning to Windows.
    #[test]
    #[ignore = "needs administrator rights"]
    fn rules_are_written_and_recognised() {
        let table = format!(r"SOFTWARE\vpnsuite-test-{}", std::process::id());
        let parent = Key::create(&table, REG_OPTION_NON_VOLATILE).unwrap();
        // Longer than the first read buffer.
        let split_domains = (0..40).map(|i| format!("department-{i}.corp.example")).collect();
        let dns = DnsConfig { servers: vec!["10.8.0.1".parse().unwrap()], split_domains, ..Default::default() };
        let rule = rules_for(&dns, false).unwrap().remove(0);
        assert!(!has_rule(&table, &rule).unwrap());
        write_rule(&table, &rule).unwrap();
        write_rule(&table, &rule).unwrap();
        assert!(has_rule(&table, &rule).unwrap());
        assert!(!has_rule(&table, &Rule { servers: "10.8.0.2".into(), ..rule.clone() }).unwrap());
        assert_eq!(parent.subkeys().unwrap(), std::slice::from_ref(&rule.id));
        assert!(!parent.is_empty().unwrap());
        let path = format!("{table}\\{}", rule.id);
        delete_key(&path).unwrap();
        delete_key(&path).unwrap();
        assert!(parent.is_empty().unwrap());
        delete_key(&table).unwrap();
        assert!(Key::open(&table, KEY_READ).unwrap().is_none());
    }
}
