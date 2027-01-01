//! Starts the engine on Windows.
//!
//! Creating the tunnel adapter needs full rights, but everything after it handles
//! data from the network. So there are two processes. One has our rights, makes the
//! adapter, keeps it, and never sees any data. The engine proper is a process of
//! "Local Service", an account with next to no rights, and only its first thread
//! borrows ours, to open the adapter; see `cpp/tun_windows.hpp`. It gives them back
//! at once, together with what "Local Service" has left. The thread is still
//! suspended when it gets our rights, and no handle to them is passed on.
//!
//! Other programs run as "Local Service", too. They must not get at the engine while
//! it holds our rights. So its process and the lent rights are open only to the
//! logon session that is made for this one engine.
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
use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, LogonUserW,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SecurityImpersonation, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_IMPERSONATE,
    TOKEN_QUERY, TokenImpersonation, TokenLogonSid,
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
pub struct Process {
    engine: Program,
    /// Keeps the adapter. Ends after the engine.
    _adapter: Option<(Program, io::PipeWriter)>,
}

impl Process {
    pub fn kill(&mut self) {
        self.engine.kill();
    }
}

/// A process that ends when this is dropped.
struct Program(OwnedHandle);

impl Program {
    fn kill(&self) {
        // SAFETY: the handle is open. Fails harmlessly if the process has ended.
        unsafe { TerminateProcess(self.0.as_raw_handle(), 1) };
    }
}

impl Drop for Program {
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

/// Who may use an object.
struct Access(PSECURITY_DESCRIPTOR);

impl Access {
    /// In Windows' notation for access lists, SDDL.
    fn parse(text: &str) -> io::Result<Self> {
        let mut descriptor = null_mut();
        // SAFETY: the text ends in zero; on success the descriptor is ours to free.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(text).as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        check(ok, "cannot describe the engine's access")?;
        Ok(Self(descriptor))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        let size = size_of::<SECURITY_ATTRIBUTES>() as u32;
        SECURITY_ATTRIBUTES { nLength: size, lpSecurityDescriptor: self.0, bInheritHandle: 0 }
    }
}

impl Drop for Access {
    fn drop(&mut self) {
        // SAFETY: allocated by the call in `parse`.
        unsafe { LocalFree(self.0) };
    }
}

/// The identifier of the logon session that a token belongs to. No other has it.
fn logon_session(token: &OwnedHandle) -> io::Result<String> {
    // One group; aligned for its structure.
    let mut buffer = [0u64; 64];
    let (mut size, mut text) = (0, null_mut());
    // SAFETY: the buffer is as long as stated. On success it holds one group, whose
    // identifier lies in the buffer, and the text ends in zero and is ours to free.
    unsafe {
        let data = buffer.as_mut_ptr().cast();
        let length = size_of_val(&buffer) as u32;
        let ok = GetTokenInformation(token.as_raw_handle(), TokenLogonSid, data, length, &mut size);
        check(ok, "cannot read the logon session")?;
        let groups = &*buffer.as_ptr().cast::<TOKEN_GROUPS>();
        if groups.GroupCount != 1 {
            return Err(io::Error::other("the engine has no logon session"));
        }
        check(ConvertSidToStringSidW(groups.Groups[0].Sid, &mut text), "ConvertSidToStringSid")?;
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let session = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(session)
    }
}

/// Our own rights, in the form that a thread can borrow. Windows itself takes them
/// off the thread and puts them back, for example to create a named lock, with the
/// rights of the process. Without the entry for `session`, that fails.
fn our_rights(session: &str) -> io::Result<OwnedHandle> {
    let entry = TOKEN_IMPERSONATE | TOKEN_QUERY;
    let access = Access::parse(&format!("O:SYD:P(A;;GA;;;SY)(A;;{entry:#x};;;{session})"))?;
    let attributes = access.attributes();
    let (mut token, mut copy) = (null_mut(), null_mut());
    // SAFETY: plain calls; on success each token is ours.
    unsafe {
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut token), "OpenProcessToken")?;
        let token = own(token);
        let access = TOKEN_IMPERSONATE | TOKEN_QUERY;
        let (level, kind) = (SecurityImpersonation, TokenImpersonation);
        check(
            DuplicateTokenEx(token.as_raw_handle(), access, &attributes, level, kind, &mut copy),
            "DuplicateTokenEx",
        )?;
        Ok(own(copy))
    }
}

/// Settings for a new process that inherits exactly the given handles.
struct Attributes {
    list: Vec<usize>,
    /// The list refers to this.
    _handles: Vec<HANDLE>,
}

impl Attributes {
    fn new(handles: Vec<HANDLE>) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: with no list, the call only reports the size it needs.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
        let mut list = vec![0usize; size.div_ceil(size_of::<usize>())];
        let pointer = list.as_mut_ptr().cast();
        // SAFETY: the list has the size asked for. The handles live as long as it.
        unsafe {
            check(InitializeProcThreadAttributeList(pointer, 1, 0, &mut size), "InitializeProcThreadAttributeList")?;
            let (value, bytes) = (handles.as_ptr().cast(), size_of_val(handles.as_slice()));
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

/// A new process and its first thread, which does not run yet.
struct Suspended {
    program: Program,
    thread: OwnedHandle,
    pid: u32,
}

impl Suspended {
    /// `standard` are its standard input, output and, if any, errors. It inherits these
    /// and `extra`, nothing else. `account` is a token and who may use the process.
    fn new(
        options: &Options,
        arguments: &str,
        standard: &[HANDLE],
        extra: &[HANDLE],
        account: Option<(&OwnedHandle, &Access)>,
    ) -> io::Result<Self> {
        let program = &options.program;
        let mut attributes = Attributes::new([standard, extra].concat())?;
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = standard[0];
        startup.StartupInfo.hStdOutput = standard[1];
        startup.StartupInfo.hStdError = standard.get(2).copied().unwrap_or(null_mut());
        // Empty, not absent: "Local Service" may not use the desktop of our service, so
        // Windows has to give it its own.
        let mut desktop = wide("");
        startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        startup.lpAttributeList = attributes.list.as_mut_ptr().cast();

        let mut line = wide(format!("\"{}\" {arguments}", program.display()));
        // "Local Service" gets nothing of ours but what Windows sockets need. With our
        // own rights, the program may have to install the driver, which needs more.
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let mut environment = wide("SystemRoot");
        *environment.last_mut().expect("not empty") = u16::from(b'=');
        environment.extend(wide(root));
        environment.push(0);
        // Windows also looks for libraries in the current directory. This one is safe.
        let directory = wide(program.parent().ok_or_else(|| io::Error::other("the engine needs a full path"))?);
        let flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;

        let mut created = PROCESS_INFORMATION::default();
        let name = wide(program);
        let (application, command) = (name.as_ptr(), line.as_mut_ptr());
        let (environment, directory) = (environment.as_ptr().cast(), directory.as_ptr());
        let info = (&raw const startup).cast();
        // SAFETY: all strings end in zero, and they, the environment, the attribute list,
        // the handles in it and the access list outlive the calls.
        let ok = unsafe {
            match account {
                Some((token, access)) => {
                    let access = access.attributes();
                    CreateProcessAsUserW(
                        token.as_raw_handle(),
                        application,
                        command,
                        &access,
                        &access,
                        1,
                        flags,
                        environment,
                        directory,
                        info,
                        &mut created,
                    )
                }
                None => CreateProcessW(
                    application,
                    command,
                    null(),
                    null(),
                    1,
                    flags,
                    null(),
                    directory,
                    info,
                    &mut created,
                ),
            }
        };
        check(ok, &format!("cannot start {}", program.display()))?;
        // SAFETY: the call succeeded, so both handles are open and ours.
        let (program, thread) = unsafe { (Program(own(created.hProcess)), own(created.hThread)) };
        Ok(Self { program, thread, pid: created.dwProcessId })
    }

    /// On an error, the process ends.
    fn run(self) -> io::Result<Program> {
        // SAFETY: the handle is open.
        if unsafe { ResumeThread(self.thread.as_raw_handle()) } == u32::MAX {
            return Err(named(io::Error::last_os_error(), "cannot start the engine"));
        }
        Ok(self.program)
    }
}

pub fn start(options: &Options) -> io::Result<Helper> {
    let (engine_in, stdin) = io::pipe()?;
    let (stdout, engine_out) = io::pipe()?;
    let (stderr, engine_err) = io::pipe()?;
    let standard = [inheritable(&engine_in)?, inheritable(&engine_out)?, inheritable(&engine_err)?];
    let interface = &options.interface;

    let (engine, adapter) = if options.keep_administrator {
        let arguments = format!("\"{interface}\" --keep-administrator");
        (Suspended::new(options, &arguments, &standard, &[], None)?, None)
    } else {
        // The engine waits for the answer of the other process, so we need not.
        let (keeper_in, keep) = io::pipe()?;
        let (answer, keeper_out) = io::pipe()?;
        let handles = [inheritable(&keeper_in)?, inheritable(&keeper_out)?];
        let keeper = Suspended::new(options, &format!("--adapter \"{interface}\""), &handles, &[], None)?.run()?;

        let account = local_service()?;
        let session = logon_session(&account)?;
        let access = Access::parse(&format!("O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{session})"))?;
        let answer = inheritable(&answer)?;
        let arguments = format!("\"{interface}\" {}", answer.addr());
        let engine = Suspended::new(options, &arguments, &standard, &[answer], Some((&account, &access)))?;
        let rights = our_rights(&session)?;
        // SAFETY: both handles are open, and the thread is still suspended.
        let ok = unsafe { SetThreadToken(&engine.thread.as_raw_handle(), rights.as_raw_handle()) };
        check(ok, "SetThreadToken")?;
        (engine, Some((keeper, keep)))
    };
    let pid = engine.pid;
    let process = Process { engine: engine.run()?, _adapter: adapter };

    // Our copies of the ends that belong to the other processes are closed on return.
    // Otherwise nobody would ever see the end of their output.
    let file = |handle: OwnedHandle| tokio::fs::File::from_std(handle.into());
    Ok(Helper {
        stdin: Box::new(file(stdin.into())),
        output: Box::new(file(stdout.into())),
        errors: Box::new(file(stderr.into())),
        pid: Some(pid),
        process,
    })
}
