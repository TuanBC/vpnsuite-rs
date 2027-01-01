//! A message on the daemon's socket, which any program of an allowed user can
//! write to, and the daemon's answers.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vpnsuite_protocol::{Request, ServerMsg};

fuzz_target!(|line: &[u8]| {
    let _ = serde_json::from_slice::<Request>(line);
    let _ = serde_json::from_slice::<ServerMsg>(line);
});
