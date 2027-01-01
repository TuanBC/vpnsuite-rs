//! Single network adapters: their names, settings, addresses and DNS servers.

use super::*;

pub(super) const INFINITE_LIFETIME: u32 = u32::MAX;
/// A new adapter takes a moment to appear in the IP stack.
pub(super) const ADAPTER_WAIT: Duration = Duration::from_secs(2);

/// `None` if there is no such interface.
pub(super) fn find_interface(alias: &str) -> Option<u64> {
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: the name ends with a zero and `luid` is writable.
    let code = unsafe { ConvertInterfaceAliasToLuid(utf16(alias).as_ptr(), &mut luid) };
    (code == NO_ERROR).then(|| luid_of(&luid))
}

pub(super) fn interface_name(luid: u64) -> Option<String> {
    let mut name = [0u16; 257]; // IF_MAX_STRING_SIZE and the final zero
    // SAFETY: the buffer is as long as stated.
    let code = unsafe { ConvertInterfaceLuidToAlias(&NET_LUID_LH { Value: luid }, name.as_mut_ptr(), name.len()) };
    (code == NO_ERROR).then(|| text(&name))
}

pub(super) fn interface_guid(luid: u64) -> Result<String> {
    let mut guid = GUID::from_u128(0);
    // SAFETY: both pointers are valid for the call.
    check(unsafe { ConvertInterfaceLuidToGuid(&NET_LUID_LH { Value: luid }, &mut guid) })
        .context("the tunnel adapter has no identifier")?;
    Ok(format_guid(guid.data1, guid.data2, guid.data3, guid.data4))
}

/// `None` if the interface does not exist or does not use this protocol.
pub(super) fn ip_interface(luid: u64, ipv6: bool) -> Result<Option<MIB_IPINTERFACE_ROW>> {
    let mut row =
        MIB_IPINTERFACE_ROW { Family: family(ipv6), InterfaceLuid: NET_LUID_LH { Value: luid }, ..Default::default() };
    // SAFETY: the row names family and interface; the call fills in the rest.
    match unsafe { GetIpInterfaceEntry(&mut row) } {
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(None),
        code => Ok(check(code).map(|()| Some(row)).context("cannot read interface settings")?),
    }
}

pub(super) fn is_ethernet(luid: u64) -> Result<bool> {
    let mut row = MIB_IF_ROW2 { InterfaceLuid: NET_LUID_LH { Value: luid }, ..Default::default() };
    // SAFETY: the row names the interface; the call fills in the rest.
    check(unsafe { GetIfEntry2(&mut row) }).context("cannot read the tunnel adapter's type")?;
    Ok(row.MediaType != NdisMediumIP)
}

/// Addresses of one interface as (address, prefix length on the link).
pub(super) fn addresses(luid: u64) -> Result<Vec<IpNet>> {
    let rows: Vec<MIB_UNICASTIPADDRESS_ROW> =
        read_table(AF_UNSPEC, GetUnicastIpAddressTable).context("cannot list addresses")?;
    let ours = rows.iter().filter(|r| luid_of(&r.InterfaceLuid) == luid);
    Ok(ours.filter_map(|r| IpNet::new(from_sockaddr(&r.Address)?, r.OnLinkPrefixLength).ok()).collect())
}

pub(super) fn address_row(luid: u64, address: &IpNet) -> MIB_UNICASTIPADDRESS_ROW {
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

pub(super) fn add_address(luid: u64, address: &IpNet) -> Result<()> {
    // SAFETY: the row is completely initialized.
    match unsafe { CreateUnicastIpAddressEntry(&address_row(luid, address)) } {
        ERROR_OBJECT_ALREADY_EXISTS => bail!("the address {} is already in use on this computer", address.addr()),
        code => check(code).with_context(|| format!("cannot add the address {}", address.addr())),
    }
}

pub(super) fn delete_address(luid: u64, address: &IpNet) -> Result<()> {
    // SAFETY: the row is completely initialized.
    match unsafe { DeleteUnicastIpAddressEntry(&address_row(luid, address)) } {
        ERROR_NOT_FOUND => Ok(()),
        code => check(code).with_context(|| format!("cannot remove the address {}", address.addr())),
    }
}

pub(super) fn wait_for<T>(mut look: impl FnMut() -> Result<Option<T>>) -> Result<Option<T>> {
    let end = Instant::now() + ADAPTER_WAIT;
    loop {
        match look()? {
            None if Instant::now() < end => std::thread::sleep(Duration::from_millis(50)),
            found => return Ok(found),
        }
    }
}

/// DNS servers of all connected adapters.
pub(super) fn adapter_servers() -> Result<Vec<IpAddr>> {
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

pub(super) fn from_socket_address(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let mut raw = [0u8; 28];
    let length = raw.len().min(usize::try_from(address.iSockaddrLength).ok()?);
    if address.lpSockaddr.is_null() {
        return None;
    }
    // SAFETY: the address has at least `length` bytes and so has `raw`.
    unsafe { std::ptr::copy_nonoverlapping(address.lpSockaddr.cast(), raw.as_mut_ptr(), length) };
    decode_address(&raw)
}

pub(super) fn configure_family(luid: u64, ipv6: bool, mtu: Option<u32>) -> Result<()> {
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
