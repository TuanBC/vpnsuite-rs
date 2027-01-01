//! Windows Filtering Platform: puts the filters from [`windows_logic::fence`] in
//! place.
//!
//! The filters are "static" objects. They outlive this process, so after a crash
//! traffic stays blocked until the restarted service recovers, and they vanish
//! when Windows restarts, exactly like our routes. A dynamic session would open
//! the network the moment the service dies. Persistent or boot-time filters could
//! lock users out for good if the service were ever removed or broken.
//!
//! [`windows_logic::fence`]: crate::windows_logic::fence

use crate::windows::check;
use crate::windows_logic::{Condition, Filter, fingerprint, utf16};
use anyhow::{Context, Result};
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

const PROVIDER: GUID = GUID::from_u128(0x0b0e6a5d_1f0c_4f0e_9d3b_7c1c3f2a6e10);
const SUBLAYER: GUID = GUID::from_u128(0x0b0e6a5d_1f0c_4f0e_9d3b_7c1c3f2a6e11);
/// Do not let another program's transaction hold up the service for long.
const TRANSACTION_WAIT_MS: u32 = 5000;
const PAGE: u32 = 256;

/// Outgoing and incoming connections are authorized here, UDP and ICMP included.
/// When filters change, Windows authorizes existing connections again.
fn layer(ipv6: bool, inbound: bool) -> GUID {
    match (ipv6, inbound) {
        (false, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        (false, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        (true, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        (true, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

/// Success also if the call failed for the one given reason.
fn check_except(code: u32, harmless: windows_sys::core::HRESULT) -> std::io::Result<()> {
    if code == harmless as u32 { Ok(()) } else { check(code) }
}

/// How the filtering engine names a program.
struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn of(path: &Path) -> std::io::Result<Self> {
        let path = utf16(&path.to_string_lossy());
        let mut blob = null_mut();
        // SAFETY: the path ends in zero, and the result is stored in `blob`.
        check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob) })?;
        Ok(Self(blob))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: the engine allocated it, and it is freed once.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

/// A session with the Base Filtering Engine. Closing it aborts an open transaction.
struct Engine(HANDLE);

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and is closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Engine {
    fn open() -> Result<Self> {
        let session = FWPM_SESSION0 { txnWaitTimeoutInMSec: TRANSACTION_WAIT_MS, ..Default::default() };
        let mut engine = null_mut();
        // SAFETY: optional pointers are null, the others are valid for the call.
        check(unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) })
            .context("cannot reach the Windows firewall engine (service \"Base Filtering Engine\")")?;
        Ok(Self(engine))
    }

    /// Our filters as (identifier, tag).
    fn list(&self) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut all = Vec::new();
        for (ipv6, inbound) in [(false, false), (false, true), (true, false), (true, true)] {
            self.list_layer(layer(ipv6, inbound), &mut all).context("cannot list firewall filters")?;
        }
        Ok(all)
    }

    fn list_layer(&self, layer: GUID, all: &mut Vec<(u64, Vec<u8>)>) -> std::io::Result<()> {
        let mut provider = PROVIDER;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider,
            layerKey: layer,
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            actionMask: u32::MAX,
            ..Default::default()
        };
        let mut cursor = null_mut();
        // SAFETY: the template and the provider it points to outlive the call.
        let code = unsafe { FwpmFilterCreateEnumHandle0(self.0, &template, &mut cursor) };
        if code == FWP_E_PROVIDER_NOT_FOUND as u32 {
            return Ok(());
        }
        check(code)?;
        let result = loop {
            let (mut entries, mut count) = (null_mut(), 0);
            // SAFETY: both handles are open and the results are writable.
            if let Err(e) = check(unsafe { FwpmFilterEnum0(self.0, cursor, PAGE, &mut entries, &mut count) }) {
                break Err(e);
            }
            if !entries.is_null() {
                // SAFETY: the engine returned `count` pointers to filters, which stay
                // valid until freed, and so does the data that each one refers to.
                unsafe {
                    for entry in std::slice::from_raw_parts(entries, count as usize) {
                        let FWP_BYTE_BLOB { size, data } = (**entry).providerData;
                        let tag = if data.is_null() { &[] } else { std::slice::from_raw_parts(data, size as usize) };
                        all.push(((**entry).filterId, tag.to_vec()));
                    }
                    FwpmFreeMemory0((&raw mut entries).cast());
                }
            }
            if count < PAGE {
                break Ok(());
            }
        };
        // SAFETY: the handle is open and closed once.
        unsafe { FwpmFilterDestroyEnumHandle0(self.0, cursor) };
        result
    }

    fn add_owner(&self) -> Result<()> {
        let mut name = utf16("VPN Suite");
        let display = FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() };
        let provider = FWPM_PROVIDER0 { providerKey: PROVIDER, displayData: display, ..Default::default() };
        let mut key = PROVIDER;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: display,
            providerKey: &mut key,
            weight: u16::MAX, // asked before other programs' filters
            ..Default::default()
        };
        // SAFETY: both structures and the strings they point to outlive the calls.
        unsafe {
            check_except(FwpmProviderAdd0(self.0, &provider, null_mut()), FWP_E_ALREADY_EXISTS)?;
            check_except(FwpmSubLayerAdd0(self.0, &sublayer, null_mut()), FWP_E_ALREADY_EXISTS)?;
        }
        Ok(())
    }

    fn remove_owner(&self) -> Result<()> {
        // SAFETY: the keys are valid for the calls.
        unsafe {
            check_except(FwpmSubLayerDeleteByKey0(self.0, &SUBLAYER), FWP_E_SUBLAYER_NOT_FOUND)?;
            check_except(FwpmProviderDeleteByKey0(self.0, &PROVIDER), FWP_E_PROVIDER_NOT_FOUND)?;
        }
        Ok(())
    }

    fn add(&self, filter: &Filter, tag: &[u8], programs: &[(u64, AppId)]) -> std::io::Result<()> {
        // What the conditions point to. A filter has at most one of each.
        let mut interface: u64;
        let mut v4: FWP_V4_ADDR_AND_MASK;
        let mut v6: FWP_V6_ADDR_AND_MASK;
        let mut conditions = Vec::with_capacity(filter.conditions.len());
        for condition in &filter.conditions {
            let (field, kind, value) = match *condition {
                Condition::Loopback => {
                    let value = FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK };
                    (FWPM_CONDITION_FLAGS, FWP_UINT32, value)
                }
                Condition::Interface(luid) => {
                    interface = luid;
                    let value = FWP_CONDITION_VALUE0_0 { uint64: &raw mut interface };
                    (FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, value)
                }
                Condition::Remote(IpNet::V4(net)) => {
                    // In host byte order.
                    v4 = FWP_V4_ADDR_AND_MASK { addr: net.network().into(), mask: net.netmask().into() };
                    let value = FWP_CONDITION_VALUE0_0 { v4AddrMask: &raw mut v4 };
                    (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, value)
                }
                Condition::Remote(IpNet::V6(net)) => {
                    v6 = FWP_V6_ADDR_AND_MASK { addr: net.network().octets(), prefixLength: net.prefix_len() };
                    let value = FWP_CONDITION_VALUE0_0 { v6AddrMask: &raw mut v6 };
                    (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK, value)
                }
                Condition::Protocol(number) => {
                    (FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: number })
                }
                Condition::LocalPort(port) => {
                    (FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: port })
                }
                Condition::RemotePort(port) => {
                    (FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: port })
                }
                Condition::Program(wanted) => {
                    let Some((_, program)) = programs.iter().find(|(print, _)| *print == wanted) else {
                        return Err(std::io::Error::other("a filter names a program that was not given"));
                    };
                    let value = FWP_CONDITION_VALUE0_0 { byteBlob: program.0 };
                    (FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, value)
                }
            };
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: if *condition == Condition::Loopback { FWP_MATCH_FLAGS_ALL_SET } else { FWP_MATCH_EQUAL },
                conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value },
            });
        }
        let (mut provider, mut weight, mut tag) = (PROVIDER, filter.weight, tag.to_vec());
        let mut name = utf16(if filter.permit { "VPN Suite: allow" } else { "VPN Suite: block outside the tunnel" });
        let row = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() },
            // A block is final. A permit still leaves the decision to Windows' firewall.
            flags: if filter.permit { FWPM_FILTER_FLAG_NONE } else { FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT },
            providerKey: &mut provider,
            providerData: FWP_BYTE_BLOB { size: tag.len() as u32, data: tag.as_mut_ptr() },
            layerKey: layer(filter.ipv6, filter.inbound),
            subLayerKey: SUBLAYER,
            weight: FWP_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_VALUE0_0 { uint64: &raw mut weight } },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: if filter.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK },
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: everything the filter points to is a local that outlives the call,
        // and each value has the type that its condition states.
        check(unsafe { FwpmFilterAdd0(self.0, &row, null_mut(), null_mut()) })
    }
}

/// Make our filters exactly these, in one step: other programs see either the old
/// or the new set. Without filters, nothing of ours remains.
pub fn set(wanted: &[Filter], programs: &[PathBuf]) -> Result<()> {
    let engine = Engine::open()?;
    let identify = |path: &PathBuf| Ok((fingerprint(path), AppId::of(path)?));
    let programs: std::io::Result<Vec<(u64, AppId)>> = programs.iter().map(identify).collect();
    let programs = programs.context("cannot identify the VPN programs")?;
    // SAFETY: the engine is open. If anything fails, closing it aborts the transaction.
    check(unsafe { FwpmTransactionBegin0(engine.0, 0) }).context("the Windows firewall engine is busy")?;
    let mut missing: BTreeMap<Vec<u8>, &Filter> = wanted.iter().map(|f| (f.tag(), f)).collect();
    for (id, tag) in engine.list()? {
        if missing.remove(&tag).is_none() {
            // SAFETY: the engine is open.
            check_except(unsafe { FwpmFilterDeleteById0(engine.0, id) }, FWP_E_FILTER_NOT_FOUND)
                .context("cannot remove a firewall filter")?;
        }
    }
    if wanted.is_empty() {
        engine.remove_owner().context("cannot remove the firewall sublayer")?;
    } else {
        engine.add_owner().context("cannot add a firewall sublayer")?;
    }
    for (tag, filter) in missing {
        engine.add(filter, &tag, &programs).with_context(|| format!("cannot add the firewall filter {filter:?}"))?;
    }
    // SAFETY: the engine is open and the transaction was begun above.
    check(unsafe { FwpmTransactionCommit0(engine.0) }).context("cannot apply the firewall filters")
}

/// Whether our filters are exactly these.
pub fn is_set(wanted: &[Filter]) -> Result<bool> {
    let present: BTreeSet<Vec<u8>> = Engine::open()?.list()?.into_iter().map(|(_, tag)| tag).collect();
    Ok(present == wanted.iter().map(Filter::tag).collect())
}
