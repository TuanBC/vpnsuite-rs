//! Starts the engine on Linux: as root, with the account it has to change to.

use crate::Helper;
use anyhow::{Context, Result};
use std::path::PathBuf;
use std::process::Stdio;
use tokio::process::{Child, Command};
use vpnsuite_backend::Account;

#[derive(Debug, Clone)]
pub struct Options {
    /// The `ovpn3-engine` program.
    pub program: PathBuf,
    pub dev: String,
    pub account: Account,
}

/// Ends the engine when dropped.
pub struct Process(Child);

impl Process {
    pub fn kill(&mut self) {
        let _ = self.0.start_kill();
    }
}

pub fn start(options: &Options) -> Result<Helper> {
    let program = &options.program;
    let mut command = Command::new(program);
    command.arg(&options.dev).arg(options.account.uid.to_string()).arg(options.account.gid.to_string());
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = command.spawn().with_context(|| format!("cannot start {}", program.display()))?;
    Ok(Helper {
        stdin: Box::new(child.stdin.take().context("engine has no stdin")?),
        output: vec![
            Box::new(child.stdout.take().context("engine has no stdout")?),
            Box::new(child.stderr.take().context("engine has no stderr")?),
        ],
        pid: child.id(),
        process: Process(child),
    })
}
