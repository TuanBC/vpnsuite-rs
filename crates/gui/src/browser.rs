//! Open a sign-in page, after the user has asked for it.

use std::io;
use vpnsuite_protocol::sign_in_host;

/// Hand `url` to the desktop's browser. It comes from a VPN server, so anything
/// but a plain web address is refused, and no shell ever sees it.
pub fn open(url: &str) -> io::Result<()> {
    if sign_in_host(url).is_none() {
        return Err(io::Error::other("this is not a web address"));
    }
    launch(url)
}

#[cfg(unix)]
fn launch(url: &str) -> io::Result<()> {
    use std::process::{Command, Stdio};
    // The app runs as the user; the address was checked and goes as one argument.
    // nosemgrep: semgrep.programs-start-only-where-reviewed
    let mut command = Command::new("xdg-open");
    let mut child = command.arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    // Collect it whenever it ends; the browser may keep it for long.
    std::thread::spawn(move || child.wait());
    Ok(())
}

#[cfg(windows)]
fn launch(url: &str) -> io::Result<()> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (verb, url) = (wide("open"), wide(url));
    // SAFETY: both strings end in a zero and live across the call; the other
    // pointers may be null.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // Documented: values above 32 mean success.
    if result as usize > 32 { Ok(()) } else { Err(io::Error::other("Windows could not open it")) }
}

#[cfg(test)]
mod tests {
    #[test]
    fn refuses_what_is_not_a_web_address() {
        for url in ["file:///etc/passwd", "--help", "https://a@b/", "https://127.0.0.1/"] {
            assert!(super::open(url).is_err(), "{url}");
        }
    }
}
