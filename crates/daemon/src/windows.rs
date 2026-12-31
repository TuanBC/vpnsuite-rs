//! What is specific to Windows: the service, its installation and its limits.
//!
//! The service runs as LocalSystem. It needs that for routes, DNS rules and the
//! tunnel drivers. The programs it starts run with the same rights, because the
//! tunnel adapters accept nobody else; see docs/PLAN.md.

#[path = "windows_security.rs"]
pub mod security;

use crate::controller::{OpenVpnDriver, Programs};
use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use vpnsuite_backend_openvpn::management::{Adapter, Options as OpenVpnOptions};
use vpnsuite_core_net::NetManager;
pub use vpnsuite_core_net::SystemBackend as System;
use vpnsuite_protocol::VERSION;
use vpnsuite_protocol::transport::DEFAULT_ADDRESS;
use windows_service::service::*;
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{
    ERROR_ALIAS_EXISTS, ERROR_MEMBER_IN_ALIAS, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_NOT_ACTIVE,
};
use windows_sys::Win32::NetworkManagement::NetManagement::*;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::EventLog::*;
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath};
use windows_sys::core::GUID;

const SERVICE: &str = "vpnsuite";
const DISPLAY_NAME: &str = "VPN Suite";
/// Members may control the VPN.
const GROUP: &str = "vpnsuite";
/// Made by the installer, for OpenVPN.
const OPENVPN_ADAPTER: &str = "vpnsuite0";
/// Made for each session. The name must differ: both can exist at once.
const WIREGUARD_ADAPTER: &str = "vpnsuite-wg";
/// Recovery after a crash, or a session that has to end first.
const SLOW_STEP: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(version = VERSION, about = "Privileged VPN daemon for VPN Suite")]
struct Arguments {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Register the service, so that it starts with Windows, and start it
    Install {
        /// Let this account control the VPN. It has to sign in again afterwards
        #[arg(long, value_name = "ACCOUNT")]
        allow: Option<String>,
        /// Driver of the OpenVPN adapter. OpenVPN 2.7 no longer supports Wintun
        #[arg(long, value_enum, default_value = "wintun")]
        openvpn_adapter: AdapterChoice,
    },
    /// Stop the service, restore the network and remove the service
    Uninstall,
    /// Run the service. Windows does this
    Run(RunOptions),
}

#[derive(Args, Default, Clone)]
struct RunOptions {
    /// Stay in this window instead, for tests. Needs administrator rights
    #[arg(long)]
    console: bool,
    /// Named pipe that vpn-gui and vpnctl connect to
    #[arg(long, requires = "console")]
    pipe: Option<String>,
    /// Profiles and the crash-recovery journal
    #[arg(long, requires = "console")]
    state_dir: Option<PathBuf>,
    /// OpenVPN 2.6 or newer
    #[arg(long, requires = "console")]
    openvpn: Option<PathBuf>,
    /// Driver of the OpenVPN adapter. OpenVPN 2.7 no longer supports Wintun
    #[arg(long, value_enum, default_value = "wintun")]
    openvpn_adapter: AdapterChoice,
}

#[derive(Clone, Copy, Default, ValueEnum)]
enum AdapterChoice {
    #[default]
    Wintun,
    Tap,
}

pub fn main() -> Result<()> {
    // Never load a library from the current directory or the search path.
    // SAFETY: a plain call that affects later library loads only.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(io::Error::last_os_error()).context("cannot restrict library loading");
    }
    match Arguments::parse().action {
        Action::Install { allow, openvpn_adapter } => install(allow.as_deref(), openvpn_adapter),
        Action::Uninstall => uninstall(),
        Action::Run(options) if options.console => run(&options, end_of_console(), || println!("ready")),
        Action::Run(options) => {
            *OPTIONS.lock().expect("no other thread yet") = options;
            service_dispatcher::start(SERVICE, service_entry)
                .context("this command is for Windows; use \"install\", or \"run --console\" for tests")
        }
    }
}

/// From the command line, for [`service_main`], which has no other way to get it.
static OPTIONS: Mutex<RunOptions> = Mutex::new(RunOptions {
    console: false,
    pipe: None,
    state_dir: None,
    openvpn: None,
    openvpn_adapter: AdapterChoice::Wintun,
});

define_windows_service!(service_entry, service_main);

fn service_main(_: Vec<OsString>) {
    if let Err(e) = serve() {
        report_failure(&format!("The VPN Suite service failed: {e:#}"));
    }
}

fn serve() -> Result<()> {
    let (stop, mut stopped) = mpsc::unbounded_channel();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Preshutdown => {
            let _ = stop.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(SERVICE, handler).context("cannot register with Windows")?;
    report(&status, ServiceState::StartPending, 0)?;
    let options = OPTIONS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    let shutdown = async move {
        // Without a sender there is nobody left who could ask us to stop.
        if stopped.recv().await.is_none() {
            std::future::pending::<()>().await;
        }
        let _ = report(&status, ServiceState::StopPending, 0);
    };
    let ready = || {
        if let Err(e) = report(&status, ServiceState::Running, 0) {
            eprintln!("{e:#}");
        }
    };
    let result = run(&options, shutdown, ready);
    // A code other than zero makes Windows start the service again.
    report(&status, ServiceState::Stopped, u32::from(result.is_err()))?;
    result
}

fn report(status: &ServiceStatusHandle, state: ServiceState, code: u32) -> Result<()> {
    let pending = matches!(state, ServiceState::StartPending | ServiceState::StopPending);
    let accepted = if state == ServiceState::Running {
        // Preshutdown comes before other services end, while the network is still there.
        ServiceControlAccept::STOP | ServiceControlAccept::PRESHUTDOWN
    } else {
        ServiceControlAccept::empty()
    };
    status
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accepted,
            exit_code: if code == 0 { ServiceExitCode::Win32(0) } else { ServiceExitCode::ServiceSpecific(code) },
            checkpoint: 0,
            wait_hint: if pending { SLOW_STEP } else { Duration::ZERO },
            process_id: None,
        })
        .context("cannot report the service's state")
}

fn run(options: &RunOptions, shutdown: impl Future<Output = ()> + Send + 'static, ready: impl FnOnce()) -> Result<()> {
    end_helpers_with_us()?;
    let state_dir = match &options.state_dir {
        Some(dir) => dir.clone(),
        None => data_directory()?,
    };
    security::make_private(&state_dir).with_context(|| format!("cannot prepare {}", state_dir.display()))?;
    let programs = Programs {
        openvpn: OpenVpnDriver::Management(OpenVpnOptions {
            program: match &options.openvpn {
                Some(program) => program.clone(),
                None => known_folder(&FOLDERID_ProgramFiles)?.join(r"OpenVPN\bin\openvpn.exe"),
            },
            dev: OPENVPN_ADAPTER.into(),
            adapter: match options.openvpn_adapter {
                AdapterChoice::Wintun => Adapter::Wintun,
                AdapterChoice::Tap => Adapter::Tap,
            },
            runtime_dir: state_dir.clone(),
        }),
        wireguard: vpnsuite_backend_wireguard::Options {
            library: program_directory()?.join("wireguard.dll"),
            dev: WIREGUARD_ADAPTER.into(),
        },
    };
    let pipe = options.pipe.clone().unwrap_or_else(|| DEFAULT_ADDRESS.into());
    let listen = move || crate::ipc::bind(&pipe, GROUP);
    crate::block_on_daemon(&state_dir, OPENVPN_ADAPTER, programs, listen, shutdown, ready)
}

async fn end_of_console() {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
    let (Ok(mut c), Ok(mut brk), Ok(mut close)) = (ctrl_c(), ctrl_break(), ctrl_close()) else {
        return std::future::pending().await;
    };
    tokio::select! { _ = c.recv() => {}, _ = brk.recv() => {}, _ = close.recv() => {} }
}

/// Put this process into a job that ends every member when its last handle is
/// closed. Children join it automatically, and the only handle is ours, so they
/// end with us however that happens.
fn end_helpers_with_us() -> Result<()> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: plain calls with a structure of the stated size. The handle is not
    // inheritable and stays open on purpose: closing it would end this process.
    unsafe {
        let job = CreateJobObjectW(null(), null());
        if job.is_null()
            || SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            ) == 0
            || AssignProcessToJobObject(job, GetCurrentProcess()) == 0
        {
            return Err(io::Error::last_os_error()).context("cannot create a job object");
        }
    }
    Ok(())
}

fn known_folder(id: &GUID) -> Result<PathBuf> {
    let mut text = null_mut();
    // SAFETY: on success, `text` ends in zero. It must be freed in any case.
    let path = unsafe {
        let ok = SHGetKnownFolderPath(id, 0, null_mut(), &mut text) >= 0;
        let length = if ok { (0..).take_while(|i| *text.add(*i) != 0).count() } else { 0 };
        let path = ok.then(|| OsString::from_wide(std::slice::from_raw_parts(text, length)));
        CoTaskMemFree(text.cast());
        path
    };
    path.map(PathBuf::from).context("Windows does not name one of its folders")
}

fn data_directory() -> Result<PathBuf> {
    Ok(known_folder(&FOLDERID_ProgramData)?.join(DISPLAY_NAME))
}

/// Windows itself answers this. It could still be a copy elsewhere, or a link, so
/// [`install`] accepts nothing outside of Program Files.
fn own_path() -> io::Result<PathBuf> {
    // nosemgrep: rust.lang.security.current-exe.current-exe
    std::env::current_exe()
}

fn program_directory() -> Result<PathBuf> {
    let program = own_path()?;
    Ok(program.parent().context("the program has no directory")?.to_owned())
}

/// Time since boot, including time spent asleep, unaffected by clock changes.
pub fn boot_clock() -> Duration {
    // SAFETY: no arguments, and it cannot fail.
    Duration::from_millis(unsafe { GetTickCount64() })
}

pub fn make_private(dir: &Path) -> Result<()> {
    security::make_private(dir)
}

/// OpenVPN uses an adapter that the installer has made.
pub fn create_tun(_: &mut NetManager<System>, _: u32) -> Result<()> {
    bail!("not used on Windows")
}

/// The service has no window, so failures go to the Windows event log.
fn report_failure(message: &str) {
    eprintln!("{message}");
    let text = security::wide(message);
    // SAFETY: the strings end in zero and outlive the calls. The handle is
    // checked and closed.
    unsafe {
        let log = RegisterEventSourceW(null(), security::wide(DISPLAY_NAME).as_ptr());
        if !log.is_null() {
            ReportEventW(log, EVENTLOG_ERROR_TYPE, 0, 1, null_mut(), 1, 0, &text.as_ptr(), null());
            DeregisterEventSource(log);
        }
    }
}

fn error_code(e: &windows_service::Error) -> Option<u32> {
    match e {
        windows_service::Error::Winapi(e) => e.raw_os_error().map(i32::cast_unsigned),
        _ => None,
    }
}

fn install(allow: Option<&str>, adapter: AdapterChoice) -> Result<()> {
    let program = own_path()?.canonicalize()?;
    // Windows runs this file with full rights, so ordinary users must not be able
    // to replace it. Only here is that certain.
    if !program.starts_with(known_folder(&FOLDERID_ProgramFiles)?.canonicalize()?) {
        bail!("the service can only be installed from the Program Files folder");
    }
    // Before the service starts, so that it finds the group.
    add_group()?;
    if let Some(account) = allow {
        add_member(account)?;
    }
    security::make_private(&data_directory()?)?;

    let access = ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE;
    let manager = ServiceManager::local_computer(None::<&OsStr>, access).context("cannot open the service manager")?;
    let info = service_info(own_path()?, adapter);
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS | ServiceAccess::START;
    let service = match manager.create_service(&info, access) {
        Err(e) if error_code(&e) == Some(ERROR_SERVICE_EXISTS) => {
            let service = manager.open_service(SERVICE, access)?;
            service.change_config(&info)?;
            service
        }
        other => other.context("cannot create the service")?,
    };
    service.set_description("Runs VPN connections and directs traffic through them.")?;
    // Recovery after a crash runs when the service starts, so start it again soon.
    let again = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(1) };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![again; 3]),
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;
    if service.query_status()?.current_state == ServiceState::Stopped {
        service.start::<&OsStr>(&[]).context("cannot start the service; see the event log")?;
    }
    println!("The service is installed. Members of the group \"{GROUP}\" can use it after signing in again.");
    Ok(())
}

fn service_info(program: PathBuf, adapter: AdapterChoice) -> ServiceInfo {
    let adapter = adapter.to_possible_value().expect("none is hidden").get_name().to_owned();
    ServiceInfo {
        name: SERVICE.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        // The crate puts quotes around a path with spaces.
        executable_path: program,
        launch_arguments: vec!["run".into(), "--openvpn-adapter".into(), adapter.into()],
        // For routes, firewall filters and DNS rules.
        dependencies: ["Tcpip", "BFE", "Dnscache"].map(|s| ServiceDependency::Service(s.into())).to_vec(),
        account_name: None, // LocalSystem
        account_password: None,
    }
}

fn uninstall() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .context("cannot open the service manager")?;
    let access = ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE;
    match manager.open_service(SERVICE, access) {
        Ok(service) => {
            match service.stop() {
                Err(e) if error_code(&e) == Some(ERROR_SERVICE_NOT_ACTIVE) => {}
                Err(e) => return Err(e).context("cannot stop the service"),
                Ok(_) => {}
            }
            let deadline = Instant::now() + SLOW_STEP;
            while service.query_status()?.current_state != ServiceState::Stopped {
                if Instant::now() > deadline {
                    bail!("the service does not stop");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            service.delete().context("cannot remove the service")?;
        }
        Err(e) if error_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {}
        Err(e) => return Err(e).context("cannot open the service"),
    }
    // Usually there is nothing to do. But if the service crashed and did not
    // start again, nobody else would ever undo its changes.
    let journal = data_directory()?.join("journal.json");
    if journal.exists() {
        NetManager::new(System::default(), journal, OPENVPN_ADAPTER)?
            .recover()
            .context("cannot restore all network settings")?;
    }
    // SAFETY: the name ends in zero.
    unsafe { NetLocalGroupDel(null(), security::wide(GROUP).as_ptr()) };
    println!("The service is removed.");
    Ok(())
}

fn net_result(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code.cast_signed())) }
}

fn add_group() -> Result<()> {
    let mut name = security::wide(GROUP);
    let mut comment = security::wide("May control VPN Suite");
    let info = LOCALGROUP_INFO_1 { lgrpi1_name: name.as_mut_ptr(), lgrpi1_comment: comment.as_mut_ptr() };
    // SAFETY: level 1 takes this structure; its strings end in zero and outlive the call.
    match unsafe { NetLocalGroupAdd(null(), 1, (&raw const info).cast(), null_mut()) } {
        code if code == ERROR_ALIAS_EXISTS || code == NERR_GroupExists => Ok(()),
        code => net_result(code).with_context(|| format!("cannot create the group \"{GROUP}\"")),
    }
}

fn add_member(account: &str) -> Result<()> {
    let mut name = security::wide(account);
    let info = LOCALGROUP_MEMBERS_INFO_3 { lgrmi3_domainandname: name.as_mut_ptr() };
    // SAFETY: level 3 takes this structure; its string ends in zero and outlives the call.
    match unsafe { NetLocalGroupAddMembers(null(), security::wide(GROUP).as_ptr(), 3, (&raw const info).cast(), 1) } {
        ERROR_MEMBER_IN_ALIAS => Ok(()),
        code => net_result(code).with_context(|| format!("cannot add \"{account}\" to the group \"{GROUP}\"")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_for_tests_need_the_console() {
        let parse = |args: &str| Arguments::try_parse_from(args.split(' '));
        assert!(parse("vpn-daemon run").is_ok());
        assert!(parse("vpn-daemon run --state-dir x").is_err());
        assert!(parse("vpn-daemon run --console --state-dir x").is_ok());
        assert!(parse("vpn-daemon").is_err());
    }

    /// What Windows will start must be what this program understands.
    #[test]
    fn the_registered_command_line_is_valid() {
        let info = service_info("x".into(), AdapterChoice::Tap);
        let line = std::iter::once("vpn-daemon".into()).chain(info.launch_arguments);
        let Action::Run(options) = Arguments::try_parse_from(line).unwrap().action else { panic!() };
        assert!(!options.console && matches!(options.openvpn_adapter, AdapterChoice::Tap));
    }

    #[test]
    fn folders_and_clock() {
        assert!(data_directory().unwrap().ends_with("VPN Suite"));
        assert!(boot_clock() > Duration::ZERO);
    }

    /// The process must still be there, and a second job must fit.
    #[test]
    fn the_job_does_not_end_us() {
        end_helpers_with_us().unwrap();
    }
}
