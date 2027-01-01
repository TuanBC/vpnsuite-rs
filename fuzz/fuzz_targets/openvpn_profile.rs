//! A profile file from anywhere. The daemon stores what it kept and reads that
//! again, so reading it twice must give the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vpnsuite_protocol::ProfileKind;
use vpnsuite_protocol::profile::{Profile, decode_base64_profile};

fuzz_target!(|text: &str| {
    let _ = ProfileKind::detect(text);
    let _ = decode_base64_profile(text);
    let Ok((profile, _)) = Profile::parse(text) else { return };
    let _ = (profile.needs_credentials(), profile.needs_key_passphrase(), profile.needs_legacy_ciphers());
    let rendered = profile.render();
    let (again, _) = Profile::parse(&rendered).expect("what was kept can be read again");
    assert_eq!(again, profile);
    // No path of this computer: not in a `<connection>` block, where no directive
    // takes one, nor after "auth-user-pass".
    let mut connection = false;
    for line in rendered.lines() {
        match line {
            "<connection>" => connection = true,
            "</connection>" => connection = false,
            _ => {
                // A quotation mark in an argument is written with a backslash.
                assert!(!connection || !line.replace("\\\"", "").contains(['/', '\\']), "{line:?}");
                assert!(!line.starts_with("auth-user-pass "), "{line:?}");
            }
        }
    }
});
