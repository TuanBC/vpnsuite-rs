//! Starts the engine on Windows.
//!
//! Creating the tunnel adapter needs full rights, but everything after it handles
//! data from the network. So the engine is a process of "Local Service", an account
//! with next to no rights, and only its first thread borrows ours. The engine gives
//! them back once the adapter exists, together with what "Local Service" has left;
//! see `cpp/tun_windows.hpp`. The thread is still suspended when it gets our
//! rights, and no handle to them is passed on, so there is nothing to take again.
//!
//! The job object of the service ends the engine if the service dies.

use crate::Helper;
use std::ffi::OsStr;
use std::io;
use std::mem::size_of_val;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, LogonUserW, SecurityImpersonation,
    TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, TokenImpersonation,
};
use windows_sys::Win32::System::Threading::*;
use windows_sys::core::BOOL;

#[derive(Debug, Clone)]
pub struct Options {
    /// The `ovpn3-engine.exe` program. `wintun.dll` lies next to it.
    pub program: PathBuf,
    /// Name for the adapter, which exists only during a session.
    pub interface: String,
    /// Leave the engine our rights. Only for tests by hand: the way above needs
    /// LocalSystem, which an administrator at a console is not.
    pub keep_administrator: bool,
}

impl Options {
    pub fn new(program: impl Into<PathBuf>, interface: impl Into<String>) -> Self {
        Self { program: program.into(), interface: interface.into(), keep_administrator: false }
    }
}

/// Ends the engine when dropped.
pub struct Process(OwnedHandle);

impl Process {
    pub fn kill(&mut self) {
        // SAFETY: the handle is open. Fails harmlessly if the process has ended.
        unsafe { TerminateProcess(self.0.as_raw_handle(), 1) };
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Say what failed, keeping the kind of error.
fn named(e: io::Error, what: &str) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

fn check(ok: BOOL, what: &str) -> io::Result<()> {
    if ok == 0 { Err(named(io::Error::last_os_error(), what)) } else { Ok(()) }
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// `handle` must be open and owned by nobody else.
unsafe fn own(handle: HANDLE) -> OwnedHandle {
    // SAFETY: guaranteed by the caller.
    unsafe { OwnedHandle::from_raw_handle(handle) }
}

/// The account that the engine belongs to.
fn local_service() -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: the strings end in zero and outlive the call. This account has no
    // password. On success the token is ours.
    unsafe {
        let ok = LogonUserW(
            wide("LocalService").as_ptr(),
            wide("NT AUTHORITY").as_ptr(),
            null(),
            LOGON32_LOGON_SERVICE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        );
        check(ok, "cannot use the account \"Local Service\"")?;
        Ok(own(token))
    }
}

/// Our own rights, in the form that a thread can borrow.
fn our_rights() -> io::Result<OwnedHandle> {
    let (mut token, mut copy) = (null_mut(), null_mut());
    // SAFETY: plain calls; on success each token is ours.
    unsafe {
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut token), "OpenProcessToken")?;
        let token = own(token);
        let access = TOKEN_IMPERSONATE | TOKEN_QUERY;
        let (level, kind) = (SecurityImpersonation, TokenImpersonation);
        check(DuplicateTokenEx(token.as_raw_handle(), access, null(), level, kind, &mut copy), "DuplicateTokenEx")?;
        Ok(own(copy))
    }
}

/// Settings for a new process that inherits exactly the given handles.
struct Attributes {
    list: Vec<usize>,
    /// The list refers to this.
    _handles: Box<[HANDLE; 3]>,
}

impl Attributes {
    fn new(handles: [HANDLE; 3]) -> io::Result<Self> {
        let handles = Box::new(handles);
        let mut size = 0;
        // SAFETY: with no list, the call only reports the size it needs.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
        let mut list = vec![0usize; size.div_ceil(size_of::<usize>())];
        let pointer = list.as_mut_ptr().cast();
        // SAFETY: the list has the size asked for. The handles live as long as it.
        unsafe {
            check(InitializeProcThreadAttributeList(pointer, 1, 0, &mut size), "InitializeProcThreadAttributeList")?;
            let (value, bytes) = (handles.as_ptr().cast(), size_of_val(&*handles));
            let kind = PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize;
            let ok = UpdateProcThreadAttribute(pointer, 0, kind, value, bytes, null_mut(), null());
            check(ok, "UpdateProcThreadAttribute")?;
        }
        Ok(Self { list, _handles: handles })
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: initialized in `new`.
        unsafe { DeleteProcThreadAttributeList(self.list.as_mut_ptr().cast()) };
    }
}

fn inheritable(handle: &impl AsRawHandle) -> io::Result<HANDLE> {
    let handle = handle.as_raw_handle();
    // SAFETY: the handle is open.
    check(unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }, "SetHandleInformation")?;
    Ok(handle)
}

pub fn start(options: &Options) -> io::Result<Helper> {
    let program = &options.program;
    let context = || format!("cannot start {}", program.display());
    let (engine_in, stdin) = io::pipe()?;
    let (stdout, engine_out) = io::pipe()?;
    let (stderr, engine_err) = io::pipe()?;
    let handles = [inheritable(&engine_in)?, inheritable(&engine_out)?, inheritable(&engine_err)?];
    let mut attributes = Attributes::new(handles)?;

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [startup.StartupInfo.hStdInput, startup.StartupInfo.hStdOutput, startup.StartupInfo.hStdError] = handles;
    // Empty, not absent: "Local Service" may not use the desktop of our service, so
    // Windows has to give it its own.
    let mut desktop = wide("");
    startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
    startup.lpAttributeList = attributes.list.as_mut_ptr().cast();

    let extra = if options.keep_administrator { " --keep-administrator" } else { "" };
    let mut line = wide(format!("\"{}\" \"{}\"{extra}", program.display(), options.interface));
    // Nothing of ours but what Windows sockets need.
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut environment = wide("SystemRoot");
    *environment.last_mut().expect("not empty") = u16::from(b'=');
    environment.extend(wide(root));
    environment.push(0);
    // Windows also looks for libraries in the current directory. This one is safe.
    let directory = wide(program.parent().ok_or_else(|| io::Error::other("the engine needs a full path"))?);
    let flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    let account = if options.keep_administrator { None } else { Some(local_service()?) };

    let mut created = PROCESS_INFORMATION::default();
    let name = wide(program);
    let (application, command) = (name.as_ptr(), line.as_mut_ptr());
    let (environment, directory) = (environment.as_ptr().cast(), directory.as_ptr());
    let info = (&raw const startup).cast();
    // SAFETY: all strings end in zero, and they, the environment, the attribute list
    // and the handles in it outlive the calls.
    let ok = unsafe {
        match &account {
            Some(token) => CreateProcessAsUserW(
                token.as_raw_handle(),
                application,
                command,
                null(),
                null(),
                1,
                flags,
                environment,
                directory,
                info,
                &mut created,
            ),
            None => CreateProcessW(
                application,
                command,
                null(),
                null(),
                1,
                flags,
                environment,
                directory,
                info,
                &mut created,
            ),
        }
    };
    check(ok, &context())?;
    // SAFETY: the call succeeded, so both handles are open and ours.
    let (process, thread) = unsafe { (Process(own(created.hProcess)), own(created.hThread)) };
    // From here on, an error ends the process, because `process` is dropped.
    if account.is_some() {
        let rights = our_rights()?;
        // SAFETY: both handles are open, and the thread is still suspended.
        check(unsafe { SetThreadToken(&thread.as_raw_handle(), rights.as_raw_handle()) }, "SetThreadToken")?;
    }
    // SAFETY: the handle is open.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        return Err(named(io::Error::last_os_error(), &context()));
    }

    // Our copies of the engine's ends are closed on return. Otherwise we would
    // never see the end of its output.
    let file = |handle: OwnedHandle| tokio::fs::File::from_std(handle.into());
    Ok(Helper {
        stdin: Box::new(file(stdin.into())),
        output: vec![Box::new(file(stdout.into())), Box::new(file(stderr.into()))],
        pid: Some(created.dwProcessId),
        process,
    })
}
