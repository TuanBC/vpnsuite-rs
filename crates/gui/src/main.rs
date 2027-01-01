//! Desktop front end. Everything privileged happens in vpn-daemon.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod autostart;
mod browser;
mod desktop;
mod format;
mod graph;
mod keychain;
mod link;
mod notify;
mod settings;
mod single_instance;
mod ui;

use link::ToUi;
use slint::ComponentHandle;
use std::path::PathBuf;
use std::time::Duration;
use ui::{UI, Ui, deliver, with_ui};

slint::include_modules!();

/// How long a start in the tray waits for one before showing the window.
const TRAY_WAIT: Duration = Duration::from_secs(10);

fn main() -> anyhow::Result<()> {
    let records = vpnsuite_protocol::crash::user_dir();
    if let Some(dir) = &records {
        vpnsuite_protocol::crash::install("vpn-gui", dir.clone());
    }
    let mut hidden = false;
    let mut files = Vec::new();
    // Only options and profiles to open, all chosen by the user who runs this.
    for arg in std::env::args_os() /* nosemgrep: rust.lang.security.args-os.args-os */
        .skip(1)
    {
        match arg.to_str() {
            Some("--hidden") => hidden = true, // start in the tray, for autostart
            Some("--version") => {
                println!("vpn-gui {}", vpnsuite_protocol::VERSION);
                return Ok(());
            }
            _ => files.push(PathBuf::from(arg)),
        }
    }
    // Other copies may hand over files before there is a window to take them.
    let (handover, handed_over) = std::sync::mpsc::channel();
    if !single_instance::acquire(&files, move |files| drop(handover.send(files))) {
        return Ok(());
    }

    let window = AppWindow::new()?;
    window.set_version(vpnsuite_protocol::VERSION.into());
    ui::wire(&window);
    // Closing leaves the program in the tray if there is one; otherwise it
    // ends. The VPN is unaffected either way.
    window.window().on_close_requested(|| {
        if !with_ui(|ui| ui.stays_on_close()).unwrap_or(true) {
            let _ = slint::quit_event_loop();
        }
        slint::CloseRequestResponse::HideWindow
    });

    let link = link::spawn(deliver);
    if !files.is_empty() {
        let _ = link.send(link::ToLink::Import(files));
    }
    if !hidden {
        window.show()?;
    }
    let settings_path = settings::file();
    let settings = settings_path.as_deref().map(settings::Settings::load).unwrap_or_default();
    UI.set(Some(Ui::new(window, link, settings, settings_path)));
    std::thread::spawn(move || handed_over.into_iter().for_each(|files| deliver(ToUi::Open(files))));

    // Not at every start: only after the program was not closed properly.
    if let Some((_, file)) = records.and_then(|dir| vpnsuite_protocol::crash::take_new(&dir, "vpn-gui")) {
        let message = format!("VPN Suite closed unexpectedly last time. What happened is in {}", file.display());
        // A warning: the log, which an error offers to show, has nothing on it.
        deliver(ToUi::Message(link::Kind::Warning, message));
    }

    let clock = slint::Timer::default();
    clock.start(slint::TimerMode::Repeated, Duration::from_millis(500), || {
        with_ui(Ui::every_tick);
    });
    if hidden {
        slint::Timer::single_shot(TRAY_WAIT, || {
            with_ui(|ui| {
                if ui.tray.is_none() {
                    let _ = ui.window.show();
                }
            });
        });
    }
    slint::run_event_loop_until_quit()?;
    UI.set(None);
    Ok(())
}
