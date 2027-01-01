//! Name resolution policy rules and the static DNS settings of an adapter.

use super::*;

/// Group Policy's rules. If this key exists, even empty, Windows ignores the
/// local table ([MS-GPNRPT], appendix A, notes 4 to 6).
pub(super) const POLICY_TABLE: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
pub(super) const LOCAL_TABLE: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

pub(super) fn policy_table_exists() -> Result<bool> {
    Ok(Key::open(POLICY_TABLE, KEY_READ)?.is_some())
}

/// The tables our rules belong in. The local one is always among them: should the
/// policy's table disappear, Windows falls back to it without a gap.
pub(super) fn rule_tables() -> Result<Vec<&'static str>> {
    Ok(if policy_table_exists()? { vec![POLICY_TABLE, LOCAL_TABLE] } else { vec![LOCAL_TABLE] })
}

pub(super) fn write_rule(table: &str, rule: &Rule) -> Result<()> {
    let key = Key::create(&format!("{table}\\{}", rule.id), REG_OPTION_VOLATILE)?;
    key.set("Name", REG_MULTI_SZ, &encode_multi(&rule.names))?;
    key.set("GenericDNSServers", REG_SZ, &utf16(&rule.servers))?;
    key.set_number("ConfigOptions", GENERIC_SERVERS)?;
    key.set_number("Version", 1)
}

pub(super) fn has_rule(table: &str, rule: &Rule) -> Result<bool> {
    let Some(key) = Key::open(&format!("{table}\\{}", rule.id), KEY_READ)? else { return Ok(false) };
    let names = key.get("Name", RRF_RT_REG_MULTI_SZ)?.map(|d| decode_multi(&d));
    Ok(names.as_ref() == Some(&rule.names)
        && key.string("GenericDNSServers")? == rule.servers
        && key.number("ConfigOptions")? == Some(GENERIC_SERVERS)
        && key.number("Version")? == Some(1))
}

/// Delete our rules from both tables, except those in `keep`.
pub(super) fn delete_rules(keep: &[Rule]) -> Result<()> {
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
pub(super) fn catch_all_rules() -> Result<Vec<(String, Vec<IpAddr>)>> {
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

pub(super) fn adapter_dns_path(guid: &str, ipv6: bool) -> String {
    let service = if ipv6 { "Tcpip6" } else { "Tcpip" };
    format!(r"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{guid}")
}

/// Static settings only; servers from DHCP are stored under other names.
pub(super) fn adapter_dns(guid: &str, ipv6: bool) -> Result<AdapterDns> {
    Ok(match Key::open(&adapter_dns_path(guid, ipv6), KEY_READ)? {
        Some(key) => AdapterDns { servers: key.string("NameServer")?, search: key.string("SearchList")? },
        None => AdapterDns::default(),
    })
}

/// Does nothing if the adapter is gone, has no such protocol, or is set already.
pub(super) fn set_adapter_dns(guid: &str, ipv6: bool, dns: &AdapterDns) -> Result<()> {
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
