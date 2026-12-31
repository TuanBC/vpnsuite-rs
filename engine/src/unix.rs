//! Starts the engine on Linux: as root, with the account it has to change to.

use crate::Helper;
use std::io::{self, Error};
use std::path::PathBuf;
use std::process::Stdio;
use tokio::process::{Child, Command};

#[derive(Debug, Clone)]
pub struct Options {
    /// The `ovpn3-engine` program.
    pub program: PathBuf,
    /// Name for the network interface.
    pub interface: String,
    /// The account to run as, which must not be root. By default `nobody`; a
    /// dedicated account is better, because `nobody` may be shared.
    pub uid: u32,
    pub gid: u32,
}

impl Options {
    pub fn new(program: impl Into<PathBuf>, interface: impl Into<String>) -> Self {
        Self { program: program.into(), interface: interface.into(), uid: 65534, gid: 65534 }
    }
}

/// Ends the engine when dropped.
pub struct Process(Child);

impl Process {
    pub fn kill(&mut self) {
        let _ = self.0.start_kill();
    }
}

pub fn start(options: &Options) -> io::Result<Helper> {
    let program = &options.program;
    let mut command = Command::new(program);
    command.arg(&options.interface).arg(options.uid.to_string()).arg(options.gid.to_string());
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child =
        command.spawn().map_err(|e| Error::new(e.kind(), format!("cannot start {}: {e}", program.display())))?;
    Ok(Helper {
        stdin: Box::new(child.stdin.take().ok_or_else(|| Error::other("engine has no stdin"))?),
        output: vec![
            Box::new(child.stdout.take().ok_or_else(|| Error::other("engine has no stdout"))?),
            Box::new(child.stderr.take().ok_or_else(|| Error::other("engine has no stderr"))?),
        ],
        pid: child.id(),
        process: Process(child),
    })
}
