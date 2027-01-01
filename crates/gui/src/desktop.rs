//! What the desktop around the program offers.

use std::sync::LazyLock;

/// Whether this is the Windows portable version, which is started by a script
/// next to the programs.
pub fn portable() -> bool {
    static PORTABLE: LazyLock<bool> = LazyLock::new(|| {
        // Only changes the wording of advice.
        cfg!(windows)
            // nosemgrep: rust.lang.security.current-exe.current-exe
            && std::env::current_exe()
                .is_ok_and(|p| p.parent().is_some_and(|dir| dir.join("Start VPN Suite.cmd").exists()))
    });
    *PORTABLE
}

/// Whether something shows tray icons. Without it, a window that is closed to
/// the tray would be gone for good. Stock GNOME has none.
#[cfg(target_os = "linux")]
pub async fn has_tray_host() -> bool {
    const WATCHER: &str = "org.kde.StatusNotifierWatcher";
    let Ok(bus) = zbus::Connection::session().await else { return false };
    let Ok(proxy) = zbus::Proxy::new(&bus, WATCHER, "/StatusNotifierWatcher", WATCHER).await else { return false };
    match proxy.get_property::<bool>("IsStatusNotifierHostRegistered").await {
        Ok(registered) => registered,
        // A watcher that does not say is there, or the property read fails.
        Err(_) => {
            let Ok(dbus) = zbus::fdo::DBusProxy::new(&bus).await else { return false };
            let Ok(name) = WATCHER.try_into() else { return false };
            dbus.name_has_owner(name).await.unwrap_or(false)
        }
    }
}

#[cfg(windows)]
pub async fn has_tray_host() -> bool {
    true
}
