//! What the user prefers, in one small file of their own. Nothing secret.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// The format of the file that this version writes. Raise it when a setting
/// changes its meaning. Version 0 is the format from before it had a version.
const FORMAT: u64 = 1;

fn read(path: &Path) -> Option<Map<String, Value>> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn from_fields(fields: Map<String, Value>) -> Option<Settings> {
    serde_json::from_value(Value::Object(fields)).ok()
}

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

    /// The usual settings if there is no file or it cannot be understood. What
    /// one setting says does not spoil the others, as after a downgrade.
    pub fn load(path: &Path) -> Self {
        let mut understood = Self::default().fields();
        for (key, value) in read(path).unwrap_or_default() {
            if understood.contains_key(&key) {
                let mut trial = understood.clone();
                trial.insert(key, value);
                if from_fields(trial.clone()).is_some() {
                    understood = trial;
                }
            }
        }
        from_fields(understood).unwrap_or_default().checked()
    }

    fn fields(&self) -> Map<String, Value> {
        match serde_json::to_value(self) {
            Ok(Value::Object(fields)) => fields,
            _ => Map::new(),
        }
    }

    /// Write to a new file and put it in place of the old one. What a newer
    /// version put there is kept, and a file that cannot be read is set aside.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let before = read(path);
        if before.is_none() && path.exists() {
            std::fs::rename(path, path.with_extension("unreadable"))?;
        }
        let mut all = before.unwrap_or_default();
        let found = all.get("version").and_then(Value::as_u64).unwrap_or(0);
        let usual = Self::default().fields();
        for (key, value) in self.fields() {
            // A newer version may mean something else by a setting; it stays
            // unless the user changed it here.
            let foreign = found > FORMAT
                && usual.get(&key) == Some(&value)
                && all.get(&key).is_some_and(|theirs| {
                    let mut trial = usual.clone();
                    trial.insert(key.clone(), theirs.clone());
                    // Not of a kind, or not in a range, that is known here.
                    from_fields(trial).is_none_or(|s| s.checked().fields().get(&key) != Some(theirs))
                });
            if !foreign {
                all.insert(key, value);
            }
        }
        all.insert("version".into(), found.max(FORMAT).into());
        let temporary = path.with_extension("new");
        std::fs::write(&temporary, serde_json::to_vec_pretty(&all)?)?;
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
    fn settings_of_every_format_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui.json");
        for text in [include_str!("../testdata/format-0/gui.json"), include_str!("../testdata/format-1/gui.json")] {
            std::fs::write(&path, text).unwrap();
            let loaded = Settings::load(&path);
            assert_eq!((loaded.theme, loaded.pause_choice, loaded.close_to_tray), (2, 3, false));
            assert_eq!(loaded.last_profile.as_deref(), Some("0123456789abcdef"));
            loaded.save(&path).unwrap();
            assert_eq!(read(&path).unwrap()["version"], FORMAT);
            assert_eq!(Settings::load(&path), loaded);
        }
    }

    #[test]
    fn a_newer_file_keeps_what_this_version_does_not_understand() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui.json");
        std::fs::write(&path, r#"{"version":9,"theme":"solarized","view":2,"log_level":7,"added":[1]}"#).unwrap();
        let mut settings = Settings::load(&path);
        assert_eq!((settings.theme, settings.view), (0, 2));
        settings.dormant = true;
        settings.save(&path).unwrap();
        let written = read(&path).unwrap();
        assert_eq!((&written["version"], &written["theme"]), (&9.into(), &"solarized".into()));
        assert_eq!((&written["added"], &written["dormant"]), (&serde_json::json!([1]), &true.into()));
        assert_eq!(written["log_level"], 7, "a choice that only the newer version has");
        settings.theme = 1;
        settings.save(&path).unwrap();
        assert_eq!(read(&path).unwrap()["theme"], 1, "what the user chooses counts");
    }

    #[test]
    fn a_file_that_cannot_be_read_is_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui.json");
        std::fs::write(&path, "{\"theme\":").unwrap();
        Settings::default().save(&path).unwrap();
        assert_eq!(std::fs::read_to_string(dir.path().join("gui.unreadable")).unwrap(), "{\"theme\":");
        assert_eq!(Settings::load(&path), Settings::default());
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
