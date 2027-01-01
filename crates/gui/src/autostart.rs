//! Starting with the desktop session, hidden in the tray: an XDG autostart file
//! on Linux, a `Run` value of the user's registry on Windows.

/// Whether it can be offered: a portable copy may be gone at the next sign-in,
/// and its service does not start with the computer.
pub fn available() -> bool {
    !crate::desktop::portable()
}

#[cfg(unix)]
mod system {
    use std::path::{Path, PathBuf};

    fn file() -> Option<PathBuf> {
        Some(crate::settings::config_dir()?.join("autostart/vpnsuite.desktop"))
    }

    /// A program path as the `Exec` key of a desktop file wants it.
    fn quoted(program: &str) -> String {
        let mut out = String::from("\"");
        for c in program.chars() {
            match c {
                // Escaped for the quoting rule, and again for the string value.
                '"' | '`' | '$' => out.extend(['\\', '\\', c]),
                '\\' => out.push_str("\\\\\\\\"),
                '%' => out.push_str("%%"),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    pub(super) fn entry(program: &str) -> String {
        format!(
            "[Desktop Entry]\nType=Application\nName=VPN Suite\nComment=VPN client, in the tray\n\
             Exec={} --hidden\nIcon=vpnsuite\nTerminal=false\n",
            quoted(program)
        )
    }

    pub(super) fn set_at(file: &Path, program: Option<&str>) -> std::io::Result<()> {
        match program {
            Some(program) => {
                if let Some(dir) = file.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(file, entry(program))
            }
            None => match std::fs::remove_file(file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        }
    }

    pub fn is_enabled() -> bool {
        file().is_some_and(|f| f.exists())
    }

    pub fn set(enabled: bool) -> std::io::Result<()> {
        let file = file().ok_or_else(|| std::io::Error::other("there is no home directory"))?;
        // Written into the user's own autostart entry: it grants nothing.
        // nosemgrep: rust.lang.security.current-exe.current-exe
        let program = std::env::current_exe()?;
        let program = program.to_str().ok_or_else(|| std::io::Error::other("the program path is not text"))?;
        if program.contains(char::is_control) {
            return Err(std::io::Error::other("the program path cannot be written to a desktop file"));
        }
        set_at(&file, enabled.then_some(program))
    }
}

#[cfg(windows)]
mod system {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
    };

    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "VPN Suite";

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    pub fn is_enabled() -> bool {
        let (key, value) = (wide(KEY), wide(VALUE));
        // SAFETY: terminated strings; only the presence of the value is asked.
        let code = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        code == ERROR_SUCCESS
    }

    pub fn set(enabled: bool) -> std::io::Result<()> {
        let (key, value) = (wide(KEY), wide(VALUE));
        let code = if enabled {
            // Written into the user's own Run key: it grants nothing.
            // nosemgrep: rust.lang.security.current-exe.current-exe
            let program = std::env::current_exe()?;
            let command = wide(&format!("\"{}\" --hidden", program.display()));
            // SAFETY: terminated strings, and the size in bytes of the data.
            unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    value.as_ptr(),
                    REG_SZ,
                    command.as_ptr().cast(),
                    (command.len() * 2) as u32,
                )
            }
        } else {
            // SAFETY: terminated strings.
            unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr()) }
        };
        match code {
            ERROR_SUCCESS => Ok(()),
            ERROR_FILE_NOT_FOUND if !enabled => Ok(()),
            code => Err(std::io::Error::from_raw_os_error(code.cast_signed())),
        }
    }
}

pub use system::{is_enabled, set};

#[cfg(all(test, unix))]
mod tests {
    use super::system::{entry, set_at};

    #[test]
    fn written_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("autostart/vpnsuite.desktop");
        set_at(&file, Some("/usr/bin/vpn-gui")).unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("\nExec=\"/usr/bin/vpn-gui\" --hidden\n"), "{text}");
        set_at(&file, None).unwrap();
        set_at(&file, None).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn odd_paths_stay_one_argument() {
        let text = entry("/a b/\"$x\"/100%/vpn-gui");
        assert!(text.contains(r#"Exec="/a b/\\"\\$x\\"/100%%/vpn-gui" --hidden"#), "{text}");
    }
}
