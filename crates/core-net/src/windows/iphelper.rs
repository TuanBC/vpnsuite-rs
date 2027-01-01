//! Addresses, interfaces and routes as the IP Helper API tables hold them.

use super::*;

pub(super) fn to_sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    const { assert!(size_of::<SOCKADDR_INET>() == 28) };
    // SAFETY: both are 28 bytes, and the union is plain data without invalid values.
    unsafe { std::mem::transmute(encode_address(ip)) }
}

pub(super) fn from_sockaddr(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the union is 28 bytes of plain data without padding (checked in
    // `to_sockaddr`), and every row we read was filled in or zeroed as a whole.
    decode_address(&unsafe { std::mem::transmute::<SOCKADDR_INET, [u8; 28]>(*address) })
}

pub(super) fn luid_of(luid: &NET_LUID_LH) -> u64 {
    // SAFETY: every variant of the union covers the same 64 bits.
    unsafe { luid.Value }
}

/// Copy a table that the IP Helper API allocates. All of its tables have the same
/// form: a count, then the rows, declared as an array of one.
pub(super) fn read_table<T, R: Copy>(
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

pub(super) fn route_table(ipv6: bool) -> Result<Vec<MIB_IPFORWARD_ROW2>> {
    read_table(family(ipv6), GetIpForwardTable2).context("cannot read the routing table")
}

pub(super) fn interface_table(ipv6: bool) -> Result<Vec<MIB_IPINTERFACE_ROW>> {
    read_table(family(ipv6), GetIpInterfaceTable).context("cannot list network interfaces")
}

pub(super) fn interfaces(ipv6: bool) -> Result<Vec<Interface>> {
    let convert = |r: MIB_IPINTERFACE_ROW| Interface {
        luid: luid_of(&r.InterfaceLuid),
        ipv6,
        metric: r.Metric,
        connected: r.Connected,
    };
    Ok(interface_table(ipv6)?.into_iter().map(convert).collect())
}

/// Rows in the order of the system's table, so that indexes match.
pub(super) fn simplify(table: &[MIB_IPFORWARD_ROW2]) -> Result<Vec<Row>> {
    let convert = |r: &MIB_IPFORWARD_ROW2| {
        let dest = IpNet::new(from_sockaddr(&r.DestinationPrefix.Prefix)?, r.DestinationPrefix.PrefixLength).ok()?;
        let key =
            RouteKey { luid: luid_of(&r.InterfaceLuid), dest: dest.trunc(), next_hop: from_sockaddr(&r.NextHop)? };
        Some(Row { key, metric: r.Metric, protocol: r.Protocol })
    };
    table.iter().map(|r| convert(r).context("the routing table has an unreadable entry")).collect()
}

/// Carries on after errors.
pub(super) fn delete_rows(table: &[MIB_IPFORWARD_ROW2], indexes: &[usize]) -> Result<()> {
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

/// Routes and interfaces of both protocols. `rows` and `table` share their indexes.
pub(super) struct System {
    pub(super) table: Vec<MIB_IPFORWARD_ROW2>,
    pub(super) rows: Vec<Row>,
    pub(super) interfaces: Vec<Interface>,
}

impl System {
    pub(super) fn read() -> Result<Self> {
        let table = [route_table(false)?, route_table(true)?].concat();
        let interfaces = [interfaces(false)?, interfaces(true)?].concat();
        Ok(Self { rows: simplify(&table)?, table, interfaces })
    }
}

/// Create a route, normally before the `stale` ones that it replaces are deleted.
/// Windows can refuse a route because of another one to the same destination on the
/// same interface, even if the next hop differs. Then ours has to go first.
pub(super) fn replace_row(row: &Row, system: &System, stale: &[usize]) -> Result<()> {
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

pub(super) fn create_row(row: &Row) -> WIN32_ERROR {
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
pub(super) fn combine(errors: Vec<anyhow::Error>) -> Result<()> {
    if errors.is_empty() {
        return Ok(());
    }
    bail!(errors.iter().map(|e| format!("{e:#}")).collect::<Vec<_>>().join("; "))
}
