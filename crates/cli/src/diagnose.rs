//! `vpnctl diagnose`: what somebody who helps with a problem needs, in one file
//! on this computer. Nothing is sent anywhere. It must work when the service
//! does not.

use crate::{all_logs, call, log_line};
use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use vpnsuite_protocol::redact::Redactor;
use vpnsuite_protocol::transport::{self, Client};
use vpnsuite_protocol::{Command, PROTOCOL_VERSION, Reply, Status, VERSION, crash};

/// The most that one command or file adds to the report.
const SECTION_BYTES: usize = 256 * 1024;
/// A tool or a service that hangs must not stop the report.
const PATIENCE: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Report(String);

impl Report {
    fn add(&mut self, title: &str, body: &str) {
        let mut body = body.trim_end();
        if body.len() > SECTION_BYTES {
            // The end of a log is the interesting part.
            let from = (body.len() - SECTION_BYTES..body.len()).find(|&i| body.is_char_boundary(i));
            body = &body[from.unwrap_or(body.len())..];
        }
        self.0.push_str(&format!("\n== {title}\n{body}\n"));
    }

    fn file(&mut self, path: &Path) {
        let title = path.display().to_string();
        match std::fs::read(path) {
            Ok(content) => self.add(&title, &String::from_utf8_lossy(&content)),
            Err(e) => self.add(&title, &format!("cannot read: {e}")),
        }
    }

    /// A file in a directory that its user controls, while this may run with
    /// `sudo`: only an ordinary file of bounded size, never what a link or a pipe
    /// in its place leads to.
    fn record(&mut self, path: &Path) {
        let Ok(found) = std::fs::symlink_metadata(path) else { return };
        let title = path.display().to_string();
        let read = || {
            let file = std::fs::File::open(path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let opened = file.metadata()?;
                if (opened.dev(), opened.ino()) != (found.dev(), found.ino()) {
                    return Err(std::io::Error::other("changed while it was read"));
                }
            }
            let mut content = Vec::new();
            file.take(SECTION_BYTES as u64).read_to_end(&mut content)?;
            Ok::<_, std::io::Error>(content)
        };
        if !found.is_file() {
            return self.add(&title, "not an ordinary file: left out");
        }
        match read() {
            Ok(content) => self.add(&title, &String::from_utf8_lossy(&content)),
            Err(e) => self.add(&title, &format!("cannot read: {e}")),
        }
    }

    async fn run(&mut self, program: &str, args: &[&str]) {
        let title = format!("{program} {}", args.join(" "));
        // The user's own program, not the service: fixed system tools that only read.
        // nosemgrep: semgrep.programs-start-only-where-reviewed
        let mut command = tokio::process::Command::new(tool(program));
        command.args(args).kill_on_drop(true).stdin(std::process::Stdio::null());
        #[cfg(windows)]
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        let body = match tokio::time::timeout(PATIENCE, command.output()).await {
            Ok(Ok(out)) => {
                let text = [out.stdout, out.stderr].concat();
                String::from_utf8_lossy(&text).into_owned()
            }
            Ok(Err(e)) => format!("cannot run: {e}"),
            Err(_) => "did not finish".into(),
        };
        self.add(&title, &body);
    }
}

/// Where the system's own tools are, so that no other program is run in their
/// place or missed because an ordinary user's PATH leaves them out.
fn tool(name: &str) -> PathBuf {
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        return Path::new(&root).join("System32").join(format!("{name}.exe"));
    }
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.exists())
        .unwrap_or_else(|| name.into())
}

/// The service's side: what it says if it answers.
async fn service(report: &mut Report, redactor: &mut Redactor) {
    let address = transport::address();
    let mut client = match Client::connect(&address).await {
        Ok(client) => client,
        Err(e) => return report.add("Service connection", &format!("cannot reach the VPN service at {address}: {e}")),
    };
    // Profiles first: their names are needed to take them out of the rest.
    match call(&mut client, Command::ListProfiles).await {
        Ok(Reply::Profiles(list)) => {
            let lines: Vec<String> = list
                .iter()
                .map(|p| {
                    redactor.listed(p);
                    format!("{}  {}  {} {}", p.name, p.kind.label(), p.server, p.transport)
                })
                .collect();
            report.add("Profiles", &lines.join("\n"));
        }
        other => report.add("Profiles", &format!("{other:?}")),
    }
    for (title, command) in [("Status", Command::Status), ("Leak check", Command::LeakCheck)] {
        let body = match call(&mut client, command).await {
            Ok(Reply::Status(status)) => status_text(*status),
            Ok(Reply::LeakCheck(leaks)) => serde_json::to_string_pretty(&leaks).unwrap_or_default(),
            Ok(_) => "unexpected reply".into(),
            Err(e) => format!("{e:#}"),
        };
        report.add(title, &body);
    }
    match all_logs(&mut client).await {
        Ok(lines) => report.add("Service log", &lines.iter().map(log_line).collect::<Vec<_>>().join("\n")),
        Err(e) => report.add("Service log", &format!("{e:#}")),
    }
}

/// The status as the report shows it. A sign-in page's address can hold a token
/// that signs somebody in, so it is left out, also of a report that is not
/// anonymised.
fn status_text(mut status: Status) -> String {
    if status.sign_in_url.is_some() {
        status.sign_in_url = Some("(a sign-in page is waiting; its address is left out)".into());
    }
    serde_json::to_string_pretty(&status).unwrap_or_default()
}

/// The system's side, which is there also when the service is not.
async fn system(report: &mut Report) {
    // Only names what the report describes; nothing is trusted or run from it.
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let beside = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.to_owned())).unwrap_or_default();
    report.add("Program directory", &beside.display().to_string());
    if cfg!(windows) {
        let installed = beside.join("unins000.exe").exists();
        report.add("Installed", if installed { "by the installer" } else { "portable, or built by hand" });
        for library in ["ovpn3-engine.exe", "wintun.dll", "wireguard.dll"] {
            report.add(library, if beside.join(library).exists() { "present" } else { "missing" });
        }
        report.run("cmd", &["/c", "ver"]).await;
        report.run("sc", &["query", "vpnsuite"]).await;
        report.run("ipconfig", &["/all"]).await;
        report.run("route", &["print"]).await;
        report.run("netsh", &["namespace", "show", "policy"]).await;
        let query = "/q:*[System[Provider[@Name='VPN Suite']]]";
        report.run("wevtutil", &["qe", "Application", query, "/c:30", "/rd:true", "/f:text"]).await;
    } else {
        report.file(Path::new("/etc/os-release"));
        report.run("uname", &["-srm"]).await;
        report.run("dpkg-query", &["-W", "vpnsuite", "wireguard-tools", "nftables"]).await;
        for (what, path) in [("TUN device", "/dev/net/tun"), ("WireGuard module", "/sys/module/wireguard")] {
            report.add(what, if Path::new(path).exists() { "present" } else { "not there" });
        }
        report.run("systemctl", &["status", "vpnsuite", "--no-pager", "--lines=0"]).await;
        report
            .run("journalctl", &["-u", "vpnsuite", "-n", "500", "--no-pager", "--no-hostname", "-o", "short-iso"])
            .await;
        report.run("ip", &["-brief", "link"]).await;
        report.run("ip", &["-brief", "address"]).await;
        report.run("ip", &["rule"]).await;
        report.run("ip", &["route", "show", "table", "all"]).await;
        report.run("ip", &["-6", "route", "show"]).await;
        report.file(Path::new("/etc/resolv.conf"));
        report.run("resolvectl", &["status", "--no-pager"]).await;
        report.run("nft", &["list", "table", "inet", "vpnsuite"]).await;
    }
}

/// Crash records, and the log file of the Windows service, which only
/// administrators can read.
fn records(report: &mut Report) {
    let system = if cfg!(windows) {
        std::env::var_os("ProgramData").map(|p| PathBuf::from(p).join("VPN Suite"))
    } else {
        Some(PathBuf::from("/var/lib/vpnsuite"))
    };
    let found = [(system.clone(), "vpn-daemon"), (crash::user_dir(), "vpnctl"), (crash::user_dir(), "vpn-gui")];
    for (dir, program) in found {
        let Some(dir) = dir else { continue };
        for path in [crash::record(&dir, program), crash::seen(&dir, program)] {
            report.record(&path);
        }
    }
    if let Some(dir) = system.filter(|_| cfg!(windows)) {
        report.file(&dir.join("daemon.log"));
    }
}

async fn collect(redact: bool) -> String {
    let mut redactor = Redactor::for_this_computer();
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let mut report = Report(format!(
        "VPN Suite diagnostics\nversion {VERSION}, protocol {PROTOCOL_VERSION}, {} {}, at {time} (Unix)\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
    ));
    if tokio::time::timeout(3 * PATIENCE, service(&mut report, &mut redactor)).await.is_err() {
        report.add("Service connection", "the service did not answer in time");
    }
    system(&mut report).await;
    records(&mut report);
    let note = if redact {
        "Addresses and names are replaced by placeholders such as <host-1>. Read the file before you share it: no rule \
         finds everything."
    } else {
        "NOT anonymised: it holds addresses, host, user and profile names."
    };
    let body = if redact { redactor.redact(&report.0) } else { report.0 };
    format!("{note}\n{body}")
}

/// Write the report to `output`, or to a new file in the current directory, or
/// with `-` to standard output.
pub async fn run(output: Option<PathBuf>, redact: bool) -> Result<()> {
    let report = collect(redact).await;
    if output.as_deref() == Some(Path::new("-")) {
        std::io::stdout().write_all(report.as_bytes())?;
        return Ok(());
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    // A name the user chose may be replaced; one of ours never is.
    #[cfg(unix)]
    let ours = output.is_none();
    let path = match output {
        Some(path) => {
            options.create(true).truncate(true);
            path
        }
        None => {
            options.create_new(true);
            let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            format!("vpnsuite-diagnostics-{time}.txt").into()
        }
    };
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(&path).and_then(|mut file| {
        // With `sudo`, the report is for the one who asked: else they could not
        // read or attach it. Only for a file that was just created here.
        #[cfg(unix)]
        if ours {
            let id = |name| std::env::var(name).ok()?.parse::<u32>().ok();
            if let (Some(uid), Some(gid)) = (id("SUDO_UID"), id("SUDO_GID")) {
                let _ = std::os::unix::fs::fchown(&file, Some(uid), Some(gid));
            }
        }
        file.write_all(report.as_bytes())
    });
    written.with_context(|| format!("cannot write {}", path.display()))?;
    println!("Saved {}. Nothing was sent anywhere.", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_sections_keep_their_end() {
        let mut report = Report::default();
        report.add("t", &format!("start{}end", "é".repeat(SECTION_BYTES)));
        assert!(report.0.len() <= SECTION_BYTES + 10 && report.0.ends_with("end\n") && !report.0.contains("start"));
    }

    #[test]
    fn the_address_of_a_sign_in_page_is_not_reported() {
        let url = "https://sso.example/login?state=t0ken";
        let text = status_text(Status { sign_in_url: Some(url.into()), ..Status::default() });
        assert!(!text.contains("t0ken") && text.contains("left out"), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_a_record_is_not_followed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::write(dir.join("secret"), "root:hash").unwrap();
        std::os::unix::fs::symlink(dir.join("secret"), dir.join("vpnctl-crash.txt")).unwrap();
        let mut report = Report::default();
        report.record(&dir.join("vpnctl-crash.txt"));
        report.record(&dir.join("absent"));
        assert!(!report.0.contains("hash") && report.0.contains("left out") && !report.0.contains("absent"));
        report.record(&dir.join("secret"));
        assert!(report.0.contains("root:hash"));
    }

    /// Without a service it still says something, and it takes names out.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_report_is_made_without_a_service() {
        let report = collect(true).await;
        for section in ["== Service connection", "== ip -brief address", "== /etc/resolv.conf"] {
            assert!(report.contains(section) || section.contains("connection"), "{section} is missing");
        }
        assert!(report.starts_with("Addresses and names are replaced"));
    }
}
