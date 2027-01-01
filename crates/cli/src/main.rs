//! Headless control of the VPN daemon.

mod diagnose;
mod extras;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use vpnsuite_protocol::crash;
use vpnsuite_protocol::options::{IpNet, parse_network};
use vpnsuite_protocol::profile::inline_external_files;
use vpnsuite_protocol::time::{human_duration, iso8601};
use vpnsuite_protocol::transport::{self, Client};
use vpnsuite_protocol::{
    Challenge, Command, Credentials, Egress, Event, LogLine, ProfileInfo, ProfileKind, ProfileOptions, Reply, Secret,
    Security, ServerMsg, State, Status, Transport, printable,
};

#[derive(Parser)]
#[command(version = vpnsuite_protocol::VERSION, about = "Control the VPN from the command line")]
struct Cli {
    /// Print raw JSON
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Show the connection state
    Status,
    /// List imported profiles
    Profiles,
    /// Import an .ovpn or WireGuard .conf file, including the files it refers
    /// to, or download one from an https:// address
    Import {
        /// A file, or an https:// address. One that is downloaded must have its
        /// keys and certificates inside it
        file: PathBuf,
        /// Defaults to the file name
        #[arg(long)]
        name: Option<String>,
        /// Do not ask before saving a downloaded profile
        #[arg(long, short)]
        yes: bool,
    },
    /// Take a profile's configuration from another file. Its name, settings and
    /// the sign-in that the app saved stay
    Replace {
        /// Profile name or id
        profile: String,
        file: PathBuf,
    },
    /// Give a profile another name
    Rename { profile: String, name: String },
    /// Delete a profile
    Remove { profile: String },
    /// Show or change a profile's settings. They apply from the next connect
    Options {
        /// Profile name or id
        profile: String,
        #[command(flatten)]
        changes: Changes,
    },
    /// Connect and wait until the tunnel is up. While another profile is
    /// connected, switch to it without traffic going direct in between
    Connect {
        /// Profile name or id
        profile: String,
        #[command(flatten)]
        how: SignIn,
    },
    /// Connect again after a connection ended by itself. Traffic stays blocked
    /// until the new connection is up
    Reconnect {
        #[command(flatten)]
        how: SignIn,
    },
    /// End the connection; traffic is then direct.
    Disconnect,
    /// Answer the server's question, such as for a one-time code, while it
    /// waits
    Respond {
        /// Read the answer from a line of standard input
        #[arg(long)]
        password_stdin: bool,
    },
    /// Bypass the VPN but keep the session, e.g. `pause 15m`
    Pause {
        /// Resume automatically after this long: 30s, 15m, 2h
        duration: Option<String>,
        /// WireGuard only: also stop keepalives, so that nothing is sent at all
        #[arg(long)]
        dormant: bool,
    },
    /// Send traffic through the VPN again
    Resume,
    /// Show daemon logs
    Logs {
        /// Keep printing new lines
        #[arg(long, short)]
        follow: bool,
    },
    /// Log details for a while, to find a problem, e.g. `log-detail 30m`
    LogDetail {
        /// How long: 30s, 15m, 2h (at most 24h), or "off"
        duration: String,
    },
    /// Save what somebody who helps with a problem needs into one file on this
    /// computer: versions, status, routes, DNS and logs. Sends nothing
    Diagnose {
        /// Where to, or "-" for the terminal. Default: a new file here
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Keep addresses, host, user and profile names in it
        #[arg(long)]
        no_redact: bool,
    },
    /// Show live transfer rates
    Stats,
    /// Check where IPv4, IPv6 and DNS traffic goes; fails if something leaks
    LeakCheck,
    /// Print a script that completes the commands of vpnctl in a shell
    Completions { shell: clap_complete::Shell },
    /// Write the manual pages of vpnctl into a folder
    ManPages { dir: PathBuf },
}

#[derive(clap::Args)]
struct SignIn {
    /// Asked for on a terminal if the profile needs one and none is given
    #[arg(long, short)]
    username: Option<String>,
    /// The same for an HTTP proxy that asks for a sign-in
    #[arg(long)]
    proxy_username: Option<String>,
    /// Read from standard input, one per line and as needed: the password,
    /// the one-time code, the key passphrase, the proxy's password, and codes
    /// the server asks for.
    /// Ending the input gives no answer
    #[arg(long)]
    password_stdin: bool,
    /// Return immediately
    #[arg(long)]
    no_wait: bool,
    /// If it cannot connect, have the service try again, with longer waits,
    /// until it can or until `vpnctl disconnect`. Not after a rejected sign-in,
    /// and not with a one-time code
    #[arg(long)]
    retry: bool,
}

#[derive(clap::Args, Default)]
struct Changes {
    /// Start from the profile's own settings; alone, it removes all of these
    #[arg(long)]
    reset: bool,
    /// Use this name server instead of the server's; up to four
    #[arg(long, value_name = "ADDRESS")]
    dns: Vec<std::net::IpAddr>,
    /// MTU of the tunnel interface
    #[arg(long)]
    mtu: Option<u16>,
    /// OpenVPN: use udp or tcp for every server
    #[arg(long, value_name = "udp|tcp", value_parser = parse_transport)]
    proto: Option<Transport>,
    /// OpenVPN: of the profile's servers, use only this one (host or host:port)
    #[arg(long)]
    server: Option<String>,
    /// OpenVPN: refuse TLS below 1.3
    #[arg(long)]
    tls13: bool,
    /// OpenVPN: offer a sign-in page of the server that is not https
    #[arg(long)]
    http_sign_in: bool,
    /// OpenVPN: "standard" refuses a profile that turns off encryption,
    /// authentication or the check of certificates; "strict" also asks for
    /// modern settings; "allow-weak" connects with whatever the profile asks
    #[arg(long, value_name = "standard|strict|allow-weak", value_parser = parse_security)]
    security: Option<Security>,
    /// OpenVPN over TCP: HTTP proxy without sign-in, as host:port
    #[arg(long, value_name = "HOST:PORT")]
    proxy: Option<String>,
    /// The proxy asks for a user name and password; they are asked for when
    /// connecting
    #[arg(long)]
    proxy_sign_in: bool,
    /// Do not give up a first connection after a minute
    #[arg(long)]
    keep_trying: bool,
    /// Whether the local network stays reachable while connected (the default).
    /// DHCP and IPv6 neighbor discovery work either way
    #[arg(long, value_name = "allow|block", value_parser = parse_local)]
    local_network: Option<Local>,
    /// Keep these networks outside the VPN, unprotected: addresses such as
    /// 192.0.2.0/24 or 2001:db8::/32, separated by commas, or "none"
    #[arg(long, value_name = "NETWORKS", value_delimiter = ',', value_parser = parse_listed)]
    outside: Vec<Listed>,
    /// Send only these networks through the VPN; everything else stays
    /// outside, unprotected. As for --outside, or "none"
    #[arg(long, value_name = "NETWORKS", value_delimiter = ',', value_parser = parse_listed)]
    only: Vec<Listed>,
}

/// One entry of `--outside` or `--only`; `None` for "none".
#[derive(Clone, Copy)]
struct Listed(Option<IpNet>);

fn parse_listed(text: &str) -> Result<Listed, String> {
    if text.trim() == "none" {
        return Ok(Listed(None));
    }
    let net = parse_network(text).ok_or_else(|| format!("\"{text}\" is not a network such as 192.0.2.0/24"))?;
    Ok(Listed(Some(net)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Local {
    Allow,
    Block,
}

fn parse_local(text: &str) -> Result<Local, String> {
    match text {
        "allow" => Ok(Local::Allow),
        "block" => Ok(Local::Block),
        _ => Err("use allow or block".into()),
    }
}

fn parse_security(text: &str) -> Result<Security, String> {
    match text {
        "standard" => Ok(Security::Standard),
        "strict" => Ok(Security::Strict),
        "allow-weak" => Ok(Security::AllowWeak),
        _ => Err("use standard, strict or allow-weak".into()),
    }
}

fn parse_transport(text: &str) -> Result<Transport, String> {
    match text {
        "udp" => Ok(Transport::Udp),
        "tcp" => Ok(Transport::Tcp),
        _ => Err("use udp or tcp".into()),
    }
}

impl Changes {
    /// The settings after these changes, or `None` if there are none.
    fn apply(self, old: &ProfileOptions) -> Option<ProfileOptions> {
        let mut new = if self.reset { ProfileOptions::default() } else { old.clone() };
        if !self.dns.is_empty() {
            new.dns = self.dns;
        }
        new.mtu = self.mtu.or(new.mtu);
        new.transport = self.proto.or(new.transport);
        new.server = self.server.or(new.server);
        new.proxy = self.proxy.or(new.proxy);
        new.tls13 |= self.tls13;
        new.http_sign_in |= self.http_sign_in;
        new.security = self.security.unwrap_or(new.security);
        new.proxy_sign_in |= self.proxy_sign_in;
        new.keep_trying |= self.keep_trying;
        // Given, a list takes the place of the old one.
        let replace = |old: &mut Vec<IpNet>, given: Vec<Listed>| {
            if !given.is_empty() {
                *old = given.into_iter().filter_map(|listed| listed.0).collect();
            }
        };
        replace(&mut new.outside_vpn, self.outside);
        replace(&mut new.only_inside, self.only);
        if let Some(local) = self.local_network {
            new.block_local_network = local == Local::Block;
        }
        (self.reset || new != *old).then_some(new)
    }
}

fn print_options(o: &ProfileOptions) {
    if o.is_default() {
        println!("No settings of its own: the profile and the server decide.");
        return;
    }
    let show = |label: &str, value: Option<String>| {
        if let Some(v) = value {
            println!("{label:<12} {}", printable(&v));
        }
    };
    let dns: Vec<_> = o.dns.iter().map(ToString::to_string).collect();
    show("DNS", (!dns.is_empty()).then(|| dns.join(", ")));
    show("MTU", o.mtu.map(|m| m.to_string()));
    show("Protocol", o.transport.map(|t| format!("{t:?}").to_lowercase()));
    show("Server", o.server.clone());
    show("TLS", o.tls13.then(|| "1.3 or newer".into()));
    let security = match o.security {
        Security::Standard => None,
        Security::Strict => Some("strict"),
        Security::AllowWeak => Some("weak settings of the profile allowed"),
    };
    show("Security", security.map(str::to_owned));
    show("Sign-in page", o.http_sign_in.then(|| "also without https".into()));
    show("Proxy", o.proxy.clone());
    show("Proxy sign-in", o.proxy_sign_in.then(|| "yes".into()));
    show("Retry", o.keep_trying.then(|| "keep trying".into()));
    show("Local net", o.block_local_network.then(|| "blocked".into()));
    let nets = |list: &[IpNet]| {
        (!list.is_empty()).then(|| list.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
    };
    show("Outside VPN", nets(&o.outside_vpn));
    show("Only in VPN", nets(&o.only_inside));
}

fn parse_duration(text: &str) -> Result<u64> {
    let (number, unit) = text.split_at(text.trim_end_matches(|c: char| c.is_ascii_alphabetic()).len());
    let factor = match unit {
        "" | "s" => 1,
        "m" | "min" => 60,
        "h" => 3600,
        _ => bail!("unknown unit \"{unit}\"; use s, m or h"),
    };
    let number: u64 = number.parse().with_context(|| format!("invalid duration \"{text}\""))?;
    number.checked_mul(factor).context("duration too long")
}

/// Why the service cannot be reached, and what to do about it.
fn unreachable_advice(kind: std::io::ErrorKind, address: &str, error: &std::io::Error) -> String {
    let advice = if kind == std::io::ErrorKind::PermissionDenied {
        if cfg!(windows) {
            "your account may not control the VPN. An administrator can run `net localgroup vpnsuite NAME /add`; \
             then sign out and in again. The portable version needs an administrator."
        } else {
            "your account may not control the VPN. Run `sudo usermod -aG vpnsuite \"$USER\"`, then sign out and in \
             again."
        }
    } else if cfg!(windows) {
        "the VPN service is not running. Check it with `sc query vpnsuite` and start it with `net start vpnsuite` \
         as administrator; the portable version is started with \"Start VPN Suite.cmd\". The Windows event log says \
         why it failed."
    } else {
        "the VPN service is not running. Check it with `systemctl status vpnsuite`, start it with \
         `sudo systemctl start vpnsuite`, and see `journalctl -u vpnsuite` if it fails. Traffic that the VPN \
         protected stays blocked meanwhile: `vpnctl disconnect` ends that once the service runs, and if it does not, \
         `sudo /usr/libexec/vpnsuite/vpn-daemon --recover`."
    };
    format!("cannot reach the VPN service: {advice}\n(address {address}: {error})")
}

/// Turn the daemon's error replies into errors.
async fn call(client: &mut Client, command: Command) -> Result<Reply> {
    match client.call(command).await? {
        Reply::Error(e) => bail!(e),
        reply => Ok(reply),
    }
}

/// The service could not read a request with a setting that it does not know.
fn unread(error: anyhow::Error) -> anyhow::Error {
    if error.to_string() != "malformed request" {
        return error;
    }
    anyhow::anyhow!(
        "not saved: the running VPN service is older than this program and does not know one of these settings; \
         restart the service or the computer"
    )
}

fn find<'a>(profiles: &'a [ProfileInfo], wanted: &str) -> Result<&'a ProfileInfo> {
    profiles
        .iter()
        .find(|p| p.id == wanted || p.name == wanted)
        .with_context(|| format!("no profile named \"{wanted}\"; see `vpnctl profiles`"))
}

async fn profiles(client: &mut Client) -> Result<Vec<ProfileInfo>> {
    match call(client, Command::ListProfiles).await? {
        Reply::Profiles(p) => Ok(p),
        _ => bail!("unexpected reply"),
    }
}

/// A profile file as the service takes it: with the files it refers to inside.
fn read_config(file: &std::path::Path) -> Result<String> {
    let bytes = std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    let text = String::from_utf8(bytes).context("the file is not text")?;
    let base = file.parent().unwrap_or(std::path::Path::new("."));
    Ok(match ProfileKind::detect(&text) {
        ProfileKind::OpenVpn => inline_external_files(&text, base)?,
        ProfileKind::WireGuard => text,
    })
}

/// Download a profile, show where it leads, and ask whether to keep it.
/// Returns its name and text.
async fn download(url: String, name: Option<String>, yes: bool) -> Result<(String, String)> {
    let mut found = tokio::task::spawn_blocking(move || vpnsuite_fetch::download(&url)).await??;
    let name = name.unwrap_or(std::mem::take(&mut found.name));
    // On standard error, so that `--json` output stays as it is.
    eprintln!("{}", describe_download(&found, &name));
    if !yes && !confirmed()? {
        bail!("not imported");
    }
    Ok((name, std::mem::take(&mut found.config.0)))
}

fn describe_download(found: &vpnsuite_fetch::Downloaded, name: &str) -> String {
    let mut text = format!(
        "Downloaded from: {}\nVPN server:      {}\nName:            {}",
        found.from,
        found.servers.join(", "),
        printable(name)
    );
    for (label, value) in &found.details {
        text += &format!("\n{:<16} {value}", format!("{label}:"));
    }
    if !found.weaknesses.is_empty() {
        text += &format!("\nWeak security: this profile {}", found.weaknesses.join("; it "));
    }
    text
}

fn confirmed() -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("not imported: add --yes to save a downloaded profile without being asked");
    }
    eprint!("Import it? [y/N] ");
    std::io::stderr().flush()?;
    let answer = read_line(&mut std::io::stdin().lock())?.unwrap_or_default();
    Ok(matches!(answer.0.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// One line without its end, or `None` at the end of the input.
fn read_line(input: &mut impl BufRead) -> Result<Option<Secret>> {
    let mut line = Secret::default();
    let read = input.read_line(&mut line.0)?;
    line.0.truncate(line.0.trim_end_matches(['\r', '\n']).len());
    Ok((read > 0).then_some(line))
}

/// A password or code for the server. The end of the input is not an empty one:
/// sending that would count as a failed attempt there.
fn read_secret(input: &mut impl BufRead, what: &str) -> Result<Secret> {
    read_line(input)?.with_context(|| format!("{what} needed, but standard input has ended"))
}

/// Ask on the terminal. Without `echo`, what is typed is not shown.
fn prompt(label: &str, echo: bool) -> Result<Secret> {
    if !std::io::stdin().is_terminal() {
        bail!("{label} needed; use --password-stdin when not running in a terminal");
    }
    eprint!("{label}: ");
    std::io::stderr().flush()?;
    let hidden = (!echo).then(echo::Hidden::new);
    let line = read_secret(&mut std::io::stdin().lock(), label);
    if hidden.is_some() {
        drop(hidden);
        eprintln!();
    }
    line
}

fn prompt_secret(label: &str) -> Result<Secret> {
    prompt(label, false)
}

fn answer(challenge: &Challenge, from_stdin: bool) -> Result<Secret> {
    // The words of the server or profile, in quotes so they do not pass as ours.
    let label = format!("The VPN asks \"{}\"", printable(&challenge.text));
    if !from_stdin {
        return prompt(&label, challenge.echo);
    }
    // Say what the next line is taken for.
    eprintln!("{label}");
    read_secret(&mut std::io::stdin().lock(), "an answer")
}

#[cfg(unix)]
mod echo {
    use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};

    /// Turns terminal echo off until dropped.
    pub struct Hidden(Option<Termios>);

    impl Hidden {
        pub fn new() -> Self {
            let Ok(original) = tcgetattr(std::io::stdin()) else { return Self(None) };
            let mut hidden = original.clone();
            hidden.local_modes.remove(LocalModes::ECHO);
            let _ = tcsetattr(std::io::stdin(), OptionalActions::Flush, &hidden);
            Self(Some(original))
        }
    }

    impl Drop for Hidden {
        fn drop(&mut self) {
            if let Some(original) = &self.0 {
                let _ = tcsetattr(std::io::stdin(), OptionalActions::Flush, original);
            }
        }
    }
}

#[cfg(windows)]
mod echo {
    use windows_sys::Win32::System::Console::{
        ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
    };

    /// Turns console echo off until dropped.
    pub struct Hidden(Option<u32>);

    impl Hidden {
        pub fn new() -> Self {
            let mut mode = 0;
            // SAFETY: `mode` is valid for writes; failures are checked.
            unsafe {
                let input = GetStdHandle(STD_INPUT_HANDLE);
                if GetConsoleMode(input, &mut mode) == 0 {
                    return Self(None);
                }
                SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT);
            }
            Self(Some(mode))
        }
    }

    impl Drop for Hidden {
        fn drop(&mut self) {
            if let Some(mode) = self.0 {
                // SAFETY: restores the mode read in `new`.
                unsafe { SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), mode) };
            }
        }
    }
}

fn print_status(s: &Status) {
    let state = format!("{:?}", s.state);
    println!("{state}{}", if s.detail.is_empty() { String::new() } else { format!(" ({})", s.detail) });
    let show = |label: &str, value: Option<String>| {
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            println!("  {label:<10} {v}");
        }
    };
    show("Profile", s.profile_name.clone());
    show("Connected", s.connected_secs.map(human_duration));
    if s.state == State::Paused {
        show(
            "Resumes",
            Some(
                s.pause_remaining_secs
                    .map_or("when you run `vpnctl resume`".into(), |t| format!("in {}", human_duration(t))),
            ),
        );
        show("Traffic", Some("not protected while paused".into()));
    }
    if let Some(c) = &s.challenge {
        let how = match s.state {
            State::Disconnected | State::Blocked => "connect again to answer",
            _ => "answer with `vpnctl respond`",
        };
        show("Asked", Some(format!("\"{}\" ({how})", printable(&c.text))));
    }
    show("Sign in", s.sign_in_url.clone());
    if s.state == State::Blocked {
        show("Traffic", Some("blocked; `vpnctl disconnect` allows normal traffic".into()));
    }
    if let Some(d) = &s.session {
        show("IPv4", d.ipv4.clone());
        show("IPv6", d.ipv6.clone().or_else(|| Some(format!("{:?}", d.ipv6_mode).to_lowercase())));
        show("Server", d.endpoint.clone());
        show("Cipher", d.data_cipher.clone());
        show("DNS", Some(d.dns.join(", ")));
        show("Routes", Some(d.routes.join(", ")));
        show("Outside", Some(d.excluded.join(", ")));
        for warning in &d.warnings {
            show("Warning", Some(warning.clone()));
        }
    }
    show("Logging", s.detailed_log_secs.map(|t| format!("details, for {t} s more")));
    show("Error", s.last_error.clone());
}

fn weak_security(p: &ProfileInfo) -> Option<String> {
    (!p.weaknesses.is_empty()).then(|| format!("Weak security: this profile {}", p.weaknesses.join("; it ")))
}

fn log_line(l: &LogLine) -> String {
    format!("{} {:<7} {}", iso8601(l.unix_ms), format!("{:?}", l.severity), l.message)
}

fn print_logs(lines: &[LogLine]) {
    let mut out = std::io::stdout().lock();
    for l in lines {
        let _ = writeln!(out, "{}", log_line(l));
    }
}

fn human(bytes: f64) -> String {
    let mut value = bytes;
    for unit in ["B", "KB", "MB", "GB"] {
        if value < 1000.0 {
            return if unit == "B" { format!("{value:.0} B") } else { format!("{value:.1} {unit}") };
        }
        value /= 1000.0;
    }
    format!("{value:.1} TB")
}

/// Every buffered log line. The daemon sends them in pages.
async fn all_logs(client: &mut Client) -> Result<Vec<LogLine>> {
    let mut lines: Vec<LogLine> = Vec::new();
    loop {
        let after_seq = lines.last().map_or(0, |l| l.seq);
        match call(client, Command::Logs { after_seq }).await? {
            Reply::Logs(page) if page.is_empty() => return Ok(lines),
            Reply::Logs(page) => lines.extend(page),
            _ => bail!("unexpected reply"),
        }
    }
}

/// What `connect` waits for.
enum Progress {
    Up(Box<Status>),
    /// The server's question, and whether the session still waits for it.
    Asked(Challenge, bool),
}

/// `answered` is the question that was just answered; older news may still show it.
fn progress(status: &Status, answered: &mut Option<Challenge>) -> Result<Option<Progress>> {
    let over = matches!(status.state, State::Disconnected | State::Blocked);
    match &status.challenge {
        Some(c) if answered.as_ref() != Some(c) => {
            *answered = Some(c.clone());
            return Ok(Some(Progress::Asked(c.clone(), !over)));
        }
        Some(_) => return Ok(None),
        None => *answered = None,
    }
    match status.state {
        State::Connected | State::Paused => Ok(Some(Progress::Up(Box::new(status.clone())))),
        _ if over => bail!(status.last_error.clone().unwrap_or_else(|| "disconnected".into())),
        _ => Ok(None),
    }
}

/// Send `Connect` and follow the session, answering what it asks.
async fn connect_and_wait(
    client: &mut Client,
    profile_id: &str,
    mut credentials: Credentials,
    from_stdin: bool,
    retry: bool,
) -> Result<Status> {
    let connect = |credentials: &Credentials| Command::Connect {
        retry,
        profile_id: profile_id.to_owned(),
        credentials: credentials.clone(),
    };
    call(client, connect(&credentials)).await?;
    let Reply::Status(mut status) = call(client, Command::Subscribe).await? else { bail!("unexpected reply") };
    let mut answered = None;
    let mut page = None;
    let mut failure = None;
    loop {
        // While the service goes on trying, say why the last attempt failed.
        if retry && status.state == State::Connecting && status.last_error != failure {
            failure.clone_from(&status.last_error);
            if let Some(e) = &failure {
                eprintln!("{}. Trying again; `vpnctl disconnect` stops that.", printable(e));
            }
        }
        if status.sign_in_url != page {
            page = status.sign_in_url.clone();
            if let Some(url) = &page {
                // Printed, never opened: the address is the server's.
                eprintln!("The VPN asks you to sign in with a browser. Open this address:\n  {url}");
            }
        }
        match progress(&status, &mut answered)? {
            Some(Progress::Up(status)) => return Ok(*status),
            Some(Progress::Asked(challenge, live)) => {
                let response = answer(&challenge, from_stdin)?;
                if live {
                    call(client, Command::Respond { response }).await?;
                } else {
                    credentials.response = Some(response);
                    call(client, connect(&credentials)).await?;
                }
            }
            None => {}
        }
        loop {
            if let ServerMsg::Event { event: Event::Status(s) } = client.recv().await? {
                status = s;
                break;
            }
        }
    }
}

/// After an update, this program and the service can be of different versions.
/// A status that cannot be read is no reason to stop: the command that was asked
/// for, such as disconnecting, may still be understood.
async fn version_mismatch(client: &mut Client) -> Option<String> {
    match client.call(Command::Status).await {
        Ok(Reply::Status(status)) => status.mismatch(),
        _ => None,
    }
}

/// Ask for what the profile needs, and connect.
async fn connect(client: &mut Client, profile: &ProfileInfo, how: SignIn) -> Result<Reply> {
    let SignIn { username, proxy_username, password_stdin, no_wait, retry } = how;
    let mut credentials = Credentials::default();
    if profile.needs_credentials {
        credentials.username = match username {
            Some(name) => name,
            // Standard input holds the secrets then, and only those.
            None if password_stdin || !std::io::stdin().is_terminal() => bail!("this profile needs --username"),
            None => prompt("Username", true)?.0.clone(),
        };
        credentials.password = if password_stdin {
            read_secret(&mut std::io::stdin().lock(), "a password")?
        } else {
            prompt_secret("Password")?
        };
        if let Some(challenge) = &profile.static_challenge {
            credentials.response = Some(answer(challenge, password_stdin)?);
        }
    }
    if profile.needs_key_passphrase {
        // Only used on this computer, and it may be empty.
        credentials.key_passphrase = if password_stdin {
            read_line(&mut std::io::stdin().lock())?.unwrap_or_default()
        } else {
            prompt_secret("Private key passphrase")?
        };
    }
    if let Some(proxy) = &profile.sign_in_proxy {
        credentials.proxy_username = match proxy_username {
            Some(name) => name,
            None if password_stdin || !std::io::stdin().is_terminal() => bail!("this profile needs --proxy-username"),
            None => prompt(&format!("Username for the proxy {proxy}"), true)?.0.clone(),
        };
        credentials.proxy_password = if password_stdin {
            read_secret(&mut std::io::stdin().lock(), "a proxy password")?
        } else {
            prompt_secret(&format!("Password for the proxy {proxy}"))?
        };
    }
    if no_wait {
        call(client, Command::Connect { profile_id: profile.id.clone(), credentials, retry }).await
    } else {
        let status = connect_and_wait(client, &profile.id, credentials, password_stdin, retry).await?;
        Ok(Reply::Status(Box::new(status)))
    }
}

async fn run(cli: Cli) -> Result<()> {
    // Before anything that needs the service: it may be what is wrong.
    if let Action::Diagnose { output, no_redact } = cli.action {
        return diagnose::run(output, !no_redact).await;
    }
    // These need no service.
    match &cli.action {
        Action::Completions { shell } => return extras::completions::<Cli>(*shell),
        Action::ManPages { dir } => return extras::man_pages::<Cli>(dir),
        _ => {}
    }
    let address = transport::address();
    let mut client =
        Client::connect(&address).await.map_err(|e| anyhow::anyhow!(unreachable_advice(e.kind(), &address, &e)))?;
    // Only a warning: disconnecting must work all the same.
    if let Some(message) = version_mismatch(&mut client).await {
        if cli.json {
            eprintln!("{}", extras::json_warning(&message));
        } else {
            eprintln!("vpnctl: warning: {message}");
        }
    }
    let replaced = matches!(cli.action, Action::Replace { .. });
    let reply = match cli.action {
        Action::Status => call(&mut client, Command::Status).await?,
        Action::Profiles => call(&mut client, Command::ListProfiles).await?,
        Action::Import { file, name, yes } => {
            let (name, config) = match file.to_str().filter(|f| vpnsuite_fetch::is_url(f)) {
                Some(url) => download(url.to_owned(), name, yes).await?,
                None => {
                    let config = read_config(&file)?;
                    let name = name.or_else(|| Some(file.file_stem()?.to_string_lossy().into_owned()));
                    (name.unwrap_or_default(), config)
                }
            };
            call(&mut client, Command::ImportProfile { name, config }).await?
        }
        Action::Replace { profile, file } => {
            let profile_id = find(&profiles(&mut client).await?, &profile)?.id.clone();
            let config = read_config(&file)?;
            call(&mut client, Command::ReplaceProfile { profile_id, config }).await?
        }
        Action::Rename { profile, name } => {
            let profile_id = find(&profiles(&mut client).await?, &profile)?.id.clone();
            call(&mut client, Command::RenameProfile { profile_id, name }).await?
        }
        Action::Remove { profile } => {
            let profile_id = find(&profiles(&mut client).await?, &profile)?.id.clone();
            call(&mut client, Command::RemoveProfile { profile_id }).await?
        }
        Action::Options { profile, changes } => {
            let list = profiles(&mut client).await?;
            let profile = find(&list, &profile)?;
            match changes.apply(&profile.options) {
                Some(options) => {
                    let profile_id = profile.id.clone();
                    call(&mut client, Command::SetProfileOptions { profile_id, options }).await.map_err(unread)?
                }
                None => {
                    if cli.json {
                        println!("{}", serde_json::to_string(&profile.options)?);
                    } else {
                        print_options(&profile.options);
                    }
                    return Ok(());
                }
            }
        }
        Action::Connect { profile, how } => {
            let list = profiles(&mut client).await?;
            connect(&mut client, find(&list, &profile)?, how).await?
        }
        Action::Reconnect { how } => {
            let Reply::Status(status) = call(&mut client, Command::Status).await? else { bail!("unexpected reply") };
            let id = extras::reconnect_target(&status)?;
            let list = profiles(&mut client).await?;
            connect(&mut client, find(&list, &id)?, how).await?
        }
        Action::Respond { password_stdin } => {
            let Reply::Status(status) = call(&mut client, Command::Status).await? else { bail!("unexpected reply") };
            let over = matches!(status.state, State::Disconnected | State::Blocked);
            let Some(challenge) = status.challenge.as_ref().filter(|_| !over) else {
                bail!("the VPN is not waiting for an answer");
            };
            let response = answer(challenge, password_stdin)?;
            call(&mut client, Command::Respond { response }).await?
        }
        Action::Disconnect => {
            call(&mut client, Command::Subscribe).await?;
            call(&mut client, Command::Disconnect).await?;
            loop {
                match call(&mut client, Command::Status).await? {
                    Reply::Status(s) if s.state == State::Disconnected => break Reply::Status(s),
                    _ => while !matches!(client.recv().await?, ServerMsg::Event { event: Event::Status(_) }) {},
                }
            }
        }
        Action::Pause { duration, dormant } => {
            let duration_secs = duration.as_deref().map(parse_duration).transpose()?;
            call(&mut client, Command::Pause { duration_secs, dormant }).await?;
            call(&mut client, Command::Status).await?
        }
        Action::Resume => {
            call(&mut client, Command::Resume).await?;
            call(&mut client, Command::Status).await?
        }
        Action::Logs { follow } => {
            if follow {
                call(&mut client, Command::Subscribe).await?;
            }
            let lines = all_logs(&mut client).await?;
            if !follow {
                Reply::Logs(lines)
            } else {
                print_logs(&lines);
                let mut last = lines.last().map_or(0, |l| l.seq);
                loop {
                    if let ServerMsg::Event { event: Event::Logs(mut lines) } = client.recv().await? {
                        lines.retain(|l| l.seq > last);
                        last = lines.last().map_or(last, |l| l.seq);
                        print_logs(&lines);
                    }
                }
            }
        }
        Action::LogDetail { duration } => {
            let duration_secs = if duration == "off" { 0 } else { parse_duration(&duration)? };
            call(&mut client, Command::SetLogDetail { duration_secs }).await?;
            call(&mut client, Command::Status).await?
        }
        Action::Stats => {
            let Reply::Status(status) = call(&mut client, Command::Subscribe).await? else { bail!("unexpected reply") };
            let mut note = extras::idle_note(status.state);
            if let Some(text) = note {
                eprintln!("{text}");
            }
            loop {
                let event = client.recv().await?;
                if let ServerMsg::Event { event: Event::Status(status) } = &event {
                    let now = extras::idle_note(status.state);
                    if let Some(text) = now.filter(|_| now != note) {
                        // Below the line of rates, if there is one.
                        eprintln!("{}{text}", if cli.json || note.is_some() { "" } else { "\n" });
                    }
                    note = now;
                }
                if let ServerMsg::Event { event: Event::Telemetry(s) } = event {
                    if cli.json {
                        println!("{}", serde_json::to_string(&s)?);
                    } else {
                        print!(
                            "\r↓ {:>10}/s  ↑ {:>10}/s  total ↓ {} ↑ {}    ",
                            human(s.rx_bytes_per_sec),
                            human(s.tx_bytes_per_sec),
                            human(s.rx_total as f64),
                            human(s.tx_total as f64)
                        );
                        std::io::stdout().flush()?;
                    }
                }
            }
        }
        Action::LeakCheck => call(&mut client, Command::LeakCheck).await?,
        Action::Diagnose { .. } => unreachable!("handled above"),
        Action::Completions { .. } | Action::ManPages { .. } => unreachable!("handled above"),
    };

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&serde_json::to_value(&reply)?["data"])?);
    }
    match &reply {
        Reply::LeakCheck(report) => {
            if !cli.json {
                let text = |e: &Egress| match e {
                    Egress::Tunnel => "through the VPN".to_owned(),
                    Egress::Direct(dev) => format!("direct ({dev})"),
                    Egress::Unreachable => "blocked or unavailable".to_owned(),
                };
                println!("IPv4  {}\nIPv6  {}", text(&report.ipv4), text(&report.ipv6));
                for d in &report.dns {
                    println!("DNS   {} {}", d.server, text(&d.egress));
                }
            }
            if !report.problems.is_empty() {
                bail!("{}", report.problems.join("\n"));
            }
        }
        _ if cli.json => {}
        Reply::Status(s) => print_status(s),
        Reply::Profiles(list) if list.is_empty() => println!("No profiles. Import one with `vpnctl import FILE`."),
        Reply::Profiles(list) => {
            for p in list {
                if let Some(why) = &p.unreadable {
                    println!("{}  {:<30} cannot be used: {why}", p.id, p.name);
                    continue;
                }
                println!("{}  {:<30} {:<9}  {} {}", p.id, p.name, p.kind.label(), p.server, p.transport);
                if let Some(text) = weak_security(p) {
                    println!("{:18}{text}", "");
                }
                if let Some(key) = &p.public_key {
                    println!("{:18}Public key: {key}", "");
                }
            }
        }
        Reply::Imported { profile, warnings } => {
            println!("{} \"{}\" ({})", if replaced { "Replaced" } else { "Imported" }, profile.name, profile.server);
            warnings.iter().for_each(|w| eprintln!("  {w}"));
            if let Some(text) = weak_security(profile) {
                eprintln!("  {text}");
            }
            if let Some(key) = &profile.public_key {
                println!("Public key: {key}");
            }
        }
        Reply::Logs(lines) => print_logs(lines),
        _ => {}
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    if let Some(dir) = crash::user_dir() {
        crash::install("vpnctl", dir);
    }
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            if json {
                eprintln!("{}", extras::json_error(&format!("{e:#}")));
            } else {
                eprintln!("vpnctl: {e:#}");
            }
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_lines_carry_date_and_offset() {
        let line = LogLine {
            seq: 1,
            unix_ms: 1_772_370_309_000,
            severity: vpnsuite_protocol::Severity::Warning,
            message: "m".into(),
        };
        let text = log_line(&line);
        assert!(text.starts_with("2026-0") && text.ends_with(" Warning m"), "{text}");
        assert!(text.as_bytes()[10] == b'T' && matches!(text.as_bytes()[19], b'+' | b'-'), "{text}");
    }

    #[test]
    fn unreachable_service_says_what_to_do() {
        let error = std::io::Error::from(std::io::ErrorKind::NotFound);
        let text = unreachable_advice(std::io::ErrorKind::NotFound, "/x", &error);
        assert!(text.contains("not running") && text.contains("/x"), "{text}");
        let text = unreachable_advice(std::io::ErrorKind::PermissionDenied, "/x", &error);
        assert!(text.contains("may not control") && text.contains("vpnsuite"), "{text}");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90").unwrap(), 90);
        assert_eq!(parse_duration("15m").unwrap(), 900);
        assert_eq!(parse_duration("2h").unwrap(), 7200);
        for bad in ["", "m", "5d", "-3", "99999999999999999999h"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_end_of_the_input_is_not_an_empty_answer() {
        let mut input = "code\r\n\nlast".as_bytes();
        for line in ["code", "", "last"] {
            assert_eq!(read_secret(&mut input, "an answer").unwrap().0, line);
        }
        let e = read_secret(&mut input, "an answer").unwrap_err().to_string();
        assert!(e.contains("an answer needed"), "{e}");
    }

    #[test]
    fn answers_can_be_piped_to_respond() {
        let piped = |args: &[&str]| match Cli::try_parse_from(args).unwrap().action {
            Action::Respond { password_stdin } => password_stdin,
            _ => panic!("{args:?}"),
        };
        assert!(piped(&["vpnctl", "respond", "--password-stdin"]));
        assert!(!piped(&["vpnctl", "respond"]));
    }

    #[test]
    fn each_question_is_answered_once() {
        let question = Challenge { text: "Code".into(), echo: false };
        let status =
            |state, challenge: Option<&Challenge>| Status { state, challenge: challenge.cloned(), ..Status::default() };
        let mut answered = None;
        let mut next = |status: Status| progress(&status, &mut answered);
        let waiting = status(State::Connecting, Some(&question));
        assert!(matches!(next(waiting.clone()), Ok(Some(Progress::Asked(_, true)))));
        assert!(matches!(next(waiting.clone()), Ok(None))); // older news
        assert!(matches!(next(status(State::Connecting, None)), Ok(None)));
        // Asked again, for example after a wrong code.
        let ended = status(State::Disconnected, Some(&question));
        assert!(matches!(next(ended), Ok(Some(Progress::Asked(_, false)))));
        assert!(matches!(next(status(State::Connecting, None)), Ok(None)));
        assert!(matches!(next(status(State::Connected, None)), Ok(Some(Progress::Up(_)))));
        assert!(next(status(State::Disconnected, None)).is_err());
    }

    /// A daemon from the future, which answers the question about its status.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_daemon_of_another_version_is_noticed() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        use vpnsuite_protocol::PROTOCOL_VERSION;
        let cases = [(PROTOCOL_VERSION, None), (PROTOCOL_VERSION + 1, Some("start it again")), (1, Some("Restart"))];
        for (protocol, expected) in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("socket");
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let daemon = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let request = tokio::io::BufReader::new(reader).lines().next_line().await.unwrap().unwrap();
                let id = serde_json::from_str::<serde_json::Value>(&request).unwrap()["id"].as_u64().unwrap();
                let status = Status { protocol, version: "9.9".into(), ..Status::default() };
                let reply = ServerMsg::Reply { id, reply: Reply::Status(Box::new(status)) };
                writer.write_all(format!("{}\n", serde_json::to_string(&reply).unwrap()).as_bytes()).await.unwrap();
                writer // open until the client has read
            });
            let mut client = Client::connect(path.to_str().unwrap()).await.unwrap();
            let found = version_mismatch(&mut client).await;
            match expected {
                None => assert_eq!(found, None),
                Some(words) => assert!(found.as_ref().is_some_and(|m| m.contains(words) && m.contains("9.9"))),
            }
            drop(daemon.await.unwrap());
        }
    }

    /// A status in a form that this program does not know must not keep it from
    /// disconnecting.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unreadable_status_does_not_stop_the_next_command() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut requests = tokio::io::BufReader::new(reader).lines();
            requests.next_line().await.unwrap().unwrap();
            writer.write_all(b"{\"type\":\"from the future\"}\n").await.unwrap();
            let request = requests.next_line().await.unwrap().unwrap();
            let id = serde_json::from_str::<serde_json::Value>(&request).unwrap()["id"].as_u64().unwrap();
            let reply = ServerMsg::Reply { id, reply: Reply::Ok };
            writer.write_all(format!("{}\n", serde_json::to_string(&reply).unwrap()).as_bytes()).await.unwrap();
            writer
        });
        let mut client = Client::connect(path.to_str().unwrap()).await.unwrap();
        assert_eq!(version_mismatch(&mut client).await, None);
        assert!(matches!(call(&mut client, Command::Disconnect).await, Ok(Reply::Ok)));
        drop(daemon.await.unwrap());
    }

    #[test]
    fn sizes() {
        assert_eq!(human(999.0), "999 B");
        assert_eq!(human(1_500_000.0), "1.5 MB");
    }
}
