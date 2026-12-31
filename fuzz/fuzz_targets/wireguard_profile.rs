//! A WireGuard .conf from anywhere. The daemon stores what it kept and reads that
//! again, so reading it twice must give the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vpnsuite_backend_wireguard::Config;

fuzz_target!(|text: &str| {
    let Ok((config, _)) = Config::parse(text) else { return };
    let _ = config.tunnel("wg0");
    let (again, _) = Config::parse(&config.render()).expect("what was kept can be read again");
    assert_eq!(again, config);
});
