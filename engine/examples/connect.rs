//! A small client: `connect ENGINE PROFILE [USERNAME]`, as root, on Linux.
//!
//! The password comes from the environment variable `VPN_PASSWORD`. To stay short, it
//! only sets up the routes that the server names. It does not send all traffic
//! through the VPN, does not touch DNS and does not protect against leaks.

use ovpn_engine::{Config, Engine, Event, Options, TunnelSettings};
use std::process::Command;
use std::sync::Arc;
use tokio::sync::mpsc;

fn ip(args: &[&str]) -> bool {
    println!("+ ip {}", args.join(" "));
    // nosemgrep: programs-start-only-where-reviewed
    Command::new("ip").args(args).status().is_ok_and(|s| s.success())
}

fn set_up(s: &TunnelSettings) -> bool {
    if s.all_ipv4 || s.all_ipv6 {
        println!("The server wants all traffic; this example leaves the default route alone.");
    }
    let addresses = s.addresses.iter().all(|a| ip(&["address", "replace", &a.to_string(), "dev", &s.interface]));
    addresses
        && ip(&["link", "set", &s.interface, "up"])
        && s.routes.iter().all(|r| ip(&["route", "replace", &r.to_string(), "dev", &s.interface]))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // nosemgrep: rust.lang.security.args.args
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [program, profile, rest @ ..] = args.as_slice() else {
        return Err("usage: connect ENGINE PROFILE [USERNAME]".into());
    };
    let config = Config {
        profile: std::fs::read_to_string(profile)?.into(),
        username: rest.first().cloned().unwrap_or_default(),
        password: std::env::var("VPN_PASSWORD").unwrap_or_default().into(),
        ..Config::default()
    };
    let (events, mut inbox) = mpsc::unbounded_channel();
    let engine = Engine::start(&Options::new(program, "ovpn0"), config, Arc::new(move |e| drop(events.send(e))))?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => engine.stop(),
            event = inbox.recv() => match event {
                // The server must stay reachable outside the tunnel. It does here,
                // because the default route stays as it is.
                Some(Event::Protect { id, ip }) => {
                    println!("contacting {ip}");
                    engine.ack(id, true);
                }
                Some(Event::Tunnel { id, settings }) => engine.ack(id, set_up(&settings)),
                Some(Event::Connected { endpoint, .. }) => println!("connected to {endpoint}; Ctrl+C ends"),
                Some(Event::Fatal(failure)) => println!("error: {}", failure.message),
                Some(Event::Exit(Some(reason))) => return Err(reason.into()),
                Some(Event::Exit(None)) | None => return Ok(()),
                Some(_) => {}
            },
        }
    }
}
