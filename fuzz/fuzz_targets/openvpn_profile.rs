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
    let (again, _) = Profile::parse(&profile.render()).expect("what was kept can be read again");
    assert_eq!(again, profile);
});
