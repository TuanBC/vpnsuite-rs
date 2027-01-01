//! What is about the command line itself rather than the service: completions,
//! manual pages, errors for scripts, and which profile `reconnect` means.

use anyhow::{Context, Result, bail};
use clap::{Command, CommandFactory};
use std::io::Write;
use std::path::Path;
use vpnsuite_protocol::{State, Status, printable};

const NAME: &str = "vpnctl";

fn command<C: CommandFactory>() -> Command {
    C::command().name(NAME)
}

/// A completion script for `shell` on standard output.
pub fn completions<C: CommandFactory>(shell: clap_complete::Shell) -> Result<()> {
    // Into memory first: a closed pipe is an error, not a panic.
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut command::<C>(), NAME, &mut script);
    std::io::stdout().write_all(&script)?;
    Ok(())
}

/// `vpnctl.1` and a page for every command, into `dir`.
pub fn man_pages<C: CommandFactory>(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    clap_mangen::generate_to(command::<C>(), dir).with_context(|| format!("cannot write to {}", dir.display()))
}

/// What a script that asked for JSON gets instead of the text of an error.
pub fn json_error(message: &str) -> String {
    serde_json::json!({ "error": message }).to_string()
}

/// A warning in the same form, on a line of its own.
pub fn json_warning(message: &str) -> String {
    serde_json::json!({ "warning": message }).to_string()
}

/// The profile that `reconnect` connects. Only while there is no session: ending
/// a live one would open direct access, which is for the user to decide.
pub fn reconnect_target(status: &Status) -> Result<String> {
    let name = status.profile_name.as_deref().map(printable).unwrap_or_default();
    match status.state {
        State::Disconnected | State::Blocked => {
            status.profile_id.clone().context("there is no connection to take up again; use `vpnctl connect PROFILE`")
        }
        _ => bail!(
            "the connection with \"{name}\" is still active; `vpnctl disconnect` ends it, which allows normal traffic \
             until you connect again"
        ),
    }
}

/// Why `stats` has nothing to show for now.
pub fn idle_note(state: State) -> Option<&'static str> {
    match state {
        State::Disconnected => Some("not connected; waiting for a connection (Ctrl+C ends)"),
        State::Blocked => Some("the connection ended and traffic is blocked; waiting for a connection (Ctrl+C ends)"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_session_that_has_ended_is_taken_up_again() {
        let status =
            |state, profile: Option<&str>| Status { state, profile_id: profile.map(Into::into), ..Status::default() };
        for state in [State::Disconnected, State::Blocked] {
            assert_eq!(reconnect_target(&status(state, Some("a"))).unwrap(), "a");
            assert!(reconnect_target(&status(state, None)).is_err());
        }
        use State::{Connected, Connecting, Disconnecting, Paused, Reconnecting};
        for state in [Connecting, Connected, Paused, Reconnecting, Disconnecting] {
            assert!(reconnect_target(&status(state, Some("a"))).is_err(), "{state:?}");
        }
    }

    #[test]
    fn errors_as_json() {
        let text = json_error("a \"b\"\nc");
        assert!(!text.contains('\n'));
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["error"], "a \"b\"\nc");
    }
}
