//! What the user prefers, in one small file of their own. Nothing secret.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Pause lengths of the main button, in the order of the list in the settings.
pub const PAUSE_CHOICES: [i32; 5] = [0, 5 * 60, 15 * 60, 60 * 60, 4 * 60 * 60];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// The last choice in the sign-in dialog.
    pub remember: bool,
    pub dormant: bool,
    pub view: i32,
    pub graph_secs: i32,
    pub log_level: i32,
    /// 0 as the system, 1 light, 2 dark.
    pub theme: i32,
    /// Index into [`PAUSE_CHOICES`].
    pub pause_choice: i32,
    pub close_to_tray: bool,
    pub notifications: bool,
    pub connect_on_launch: bool,
    /// The profile that was last connected.
    pub last_profile: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            remember: false,
            dormant: false,
            view: 0,
            graph_secs: 60,
            log_level: 1,
            theme: 0,
            pause_choice: 0,
            close_to_tray: true,
            notifications: true,
            connect_on_launch: false,
            last_profile: None,
        }
    }
}

impl Settings {
    /// Values out of range, as after editing the file by hand, become the usual ones.
    fn checked(mut self) -> Self {
        let usual = Self::default();
        if !(0..=4).contains(&self.view) {
            self.view = usual.view;
        }
        if ![60, 300].contains(&self.graph_secs) {
            self.graph_secs = usual.graph_secs;
        }
        if !(1..=3).contains(&self.log_level) {
            self.log_level = usual.log_level;
        }
        if !(0..=2).contains(&self.theme) {
            self.theme = usual.theme;
        }
        if !(0..PAUSE_CHOICES.len() as i32).contains(&self.pause_choice) {
            self.pause_choice = usual.pause_choice;
        }
        self
    }

    /// The usual settings if there is no file or it cannot be understood.
    pub fn load(path: &Path) -> Self {
        let text = std::fs::read(path).unwrap_or_default();
        serde_json::from_slice::<Self>(&text).unwrap_or_default().checked()
    }

    /// Write to a new file and put it in place of the old one.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let temporary = path.with_extension("new");
        std::fs::write(&temporary, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(temporary, path)
    }

    pub fn pause_secs(&self) -> i32 {
        PAUSE_CHOICES.get(self.pause_choice as usize).copied().unwrap_or(0)
    }
}

/// The directory for this user's configuration.
pub fn config_dir() -> Option<PathBuf> {
    let var = |name| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    #[cfg(unix)]
    return var("XDG_CONFIG_HOME").or_else(|| Some(var("HOME")?.join(".config")));
    #[cfg(windows)]
    return var("APPDATA");
}

pub fn file() -> Option<PathBuf> {
    let name = if cfg!(windows) { "VPN Suite" } else { "vpnsuite" };
    Some(config_dir()?.join(name).join("gui.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_and_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/gui.json");
        assert_eq!(Settings::load(&path), Settings::default());
        let changed = Settings {
            theme: 2,
            pause_choice: 2,
            notifications: false,
            last_profile: Some("abc".into()),
            ..Default::default()
        };
        changed.save(&path).unwrap();
        assert_eq!(Settings::load(&path), changed);
        assert_eq!(changed.pause_secs(), 900);
    }

    #[test]
    fn a_damaged_file_gives_the_usual_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui.json");
        for text in ["", "{", "[1]", r#"{"theme":"dark"}"#] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(Settings::load(&path), Settings::default(), "{text}");
        }
        // Unknown and missing fields are fine; values out of range are not kept.
        std::fs::write(&path, r#"{"view":9,"theme":-1,"graph_secs":7,"pause_choice":99,"new":1,"dormant":true}"#)
            .unwrap();
        assert_eq!(Settings::load(&path), Settings { dormant: true, ..Default::default() });
    }
}
