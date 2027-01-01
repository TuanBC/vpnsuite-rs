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

mod adapter;
mod dns_rules;
mod iphelper;
mod process;
mod registry;

use self::adapter::*;
use self::dns_rules::*;
use self::iphelper::*;
use self::process::*;
use self::registry::*;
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
