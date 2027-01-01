//! A line from the engine. Much of it is what the server said: its pushed
//! addresses, routes and DNS, and its messages.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|line: &str| {
    ovpn_engine::fuzz_line(line);
});
