//! WireGuard on Windows: the official driver, WireGuardNT, through its library
//! `wireguard.dll`.
//!
//! The `wireguard-nt` crate was reviewed and not used. Version 0.5.0 panics on
//! peers without an endpoint, prints private keys with `Debug`, cannot change a
//! peer without ending its session, and passes the adapter's name where the
//! library expects the tunnel type and the other way round.

use crate::Reading;
use crate::conf::Config;
use crate::nt_config::{self, Buffer};
use anyhow::{Context, Result, ensure};
use std::collections::HashMap;
use std::ffi::{CStr, OsStr, c_void};
use std::io;
use std::net::SocketAddr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::time::SystemTime;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::{BOOL, GUID, PCWSTR};

#[derive(Debug, Clone)]
pub struct Options {
    /// Full path of the official `wireguard.dll`.
    pub library: PathBuf,
    /// Name of the adapter, which exists only during a session.
    pub dev: String,
}

/// Always the same, or Windows would see a new network at every connection.
const ADAPTER: GUID = GUID::from_u128(0x5e2b2c7e_3c1d_4c8e_9a55_0f6a4d7b9c21);
const STATE_UP: i32 = 1;

type Adapter = *mut c_void;
type CreateAdapter = unsafe extern "system" fn(name: PCWSTR, kind: PCWSTR, id: *const GUID) -> Adapter;
type CloseAdapter = unsafe extern "system" fn(Adapter);
type SetState = unsafe extern "system" fn(Adapter, i32) -> BOOL;
type SetConfiguration = unsafe extern "system" fn(Adapter, *const c_void, u32) -> BOOL;
type GetConfiguration = unsafe extern "system" fn(Adapter, *mut c_void, *mut u32) -> BOOL;

/// The functions we use. The library is never unloaded.
struct Library {
    create: CreateAdapter,
    close: CloseAdapter,
    set_state: SetState,
    set_configuration: SetConfiguration,
    get_configuration: GetConfiguration,
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// `F` must be the type of a function pointer that fits the function.
unsafe fn function<F>(library: HMODULE, name: &CStr) -> Result<F> {
    const { assert!(size_of::<F>() == size_of::<usize>()) };
    // SAFETY: the library is loaded and the name ends in zero.
    let found = unsafe { GetProcAddress(library, name.as_ptr().cast()) };
    let address = found.with_context(|| format!("wireguard.dll has no function {}", name.to_string_lossy()))?;
    // SAFETY: both are function pointers of the same size; the caller vouches for the type.
    Ok(unsafe { std::mem::transmute_copy(&address) })
}

impl Library {
    fn load(options: &Options) -> Result<Self> {
        let path = &options.library;
        // Anything else would be looked up in the search path.
        ensure!(path.is_absolute(), "wireguard.dll needs a full path");
        let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
        // SAFETY: the path ends in zero. The library lies in the program's own
        // directory, which only administrators can change.
        let library = unsafe { LoadLibraryExW(wide(path).as_ptr(), null_mut(), flags) };
        if library.is_null() {
            return Err(io::Error::last_os_error()).with_context(|| format!("cannot load {}", path.display()));
        }
        // SAFETY: the types are those of `wireguard.h`.
        unsafe {
            Ok(Self {
                create: function(library, c"WireGuardCreateAdapter")?,
                close: function(library, c"WireGuardCloseAdapter")?,
                set_state: function(library, c"WireGuardSetAdapterState")?,
                set_configuration: function(library, c"WireGuardSetConfiguration")?,
                get_configuration: function(library, c"WireGuardGetConfiguration")?,
            })
        }
    }
}

/// An adapter that exists for as long as this value. The driver also removes it
/// when the process ends, so it needs no entry in the journal.
pub struct Device {
    library: Library,
    adapter: Adapter,
}

// SAFETY: the handle belongs to the process, not to a thread, and is only used
// through `&self` by the one thread that owns the session.
unsafe impl Send for Device {}

impl Device {
    pub fn create(options: &Options) -> Result<Self> {
        let library = Library::load(options)?;
        // SAFETY: the strings end in zero and outlive the call.
        let adapter = unsafe { (library.create)(wide(&options.dev).as_ptr(), wide("VPN Suite").as_ptr(), &ADAPTER) };
        if adapter.is_null() {
            return Err(io::Error::last_os_error()).context("cannot create the WireGuard adapter");
        }
        Ok(Self { library, adapter })
    }

    fn apply(&self, buffer: &Buffer) -> Result<()> {
        // SAFETY: the adapter is open, and the buffer is as long as stated.
        let ok = unsafe { (self.library.set_configuration)(self.adapter, buffer.as_ptr(), buffer.len() as u32) };
        if ok == 0 { Err(io::Error::last_os_error()).context("cannot configure WireGuard") } else { Ok(()) }
    }

    pub fn configure(&self, config: &Config) -> Result<()> {
        self.apply(&nt_config::interface(&config.private_key, config.listen_port))
    }

    /// The addresses are set, so begin. The first handshake starts at once,
    /// because the peers have a keepalive interval.
    pub fn start(&self, _: &Config, _: &HashMap<[u8; 32], SocketAddr>) -> Result<()> {
        // SAFETY: the adapter is open.
        if unsafe { (self.library.set_state)(self.adapter, STATE_UP) } == 0 {
            return Err(io::Error::last_os_error()).context("cannot start the WireGuard adapter");
        }
        Ok(())
    }

    /// The short keepalive makes WireGuard shake hands without waiting for traffic.
    pub fn recreate_peers(&self, config: &Config, addresses: &HashMap<[u8; 32], SocketAddr>) -> Result<()> {
        self.apply(&nt_config::peers(config, addresses, 1))
    }

    /// Back to the interval from the profile once the handshake is done.
    pub fn set_keepalive(&self, config: &Config) -> Result<()> {
        self.apply(&nt_config::keepalives(config))
    }

    pub fn remove_peers(&self) -> Result<()> {
        self.apply(&nt_config::no_peers())
    }

    pub fn read(&self) -> Result<Reading> {
        let mut buffer = Buffer::new(4096);
        loop {
            let mut size = buffer.len() as u32;
            // SAFETY: the adapter is open, and the buffer is as long as stated.
            if unsafe { (self.library.get_configuration)(self.adapter, buffer.as_mut_ptr(), &mut size) } != 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_MORE_DATA.cast_signed()) || size as usize <= buffer.len() {
                return Err(error).context("the WireGuard adapter is gone");
            }
            buffer = Buffer::new(size as usize);
        }
        let reading = nt_config::read(&buffer)?;
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs();
        Ok(Reading {
            rx_bytes: reading.rx_bytes,
            tx_bytes: reading.tx_bytes,
            handshake_age: reading.handshake.map(|t| now.saturating_sub(t)),
        })
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: the adapter is open and closed only here.
        unsafe { (self.library.close)(self.adapter) };
    }
}
