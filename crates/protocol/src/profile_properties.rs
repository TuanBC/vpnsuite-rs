//! Properties of the sanitizer that must hold for any profile, however odd.

use super::*;
use proptest::prelude::*;

/// Never to be found in what reaches the engine: they run programs, load code,
/// name files or open control interfaces.
const FORBIDDEN: &[&str] = &[
    "askpass",
    "auth-user-pass-verify",
    "ca",
    "cd",
    "cert",
    "chroot",
    "client-connect",
    "client-disconnect",
    "config",
    "crl-verify",
    "daemon",
    "down",
    "down-pre",
    "extra-certs",
    "group",
    "http-proxy-user-pass",
    "ipchange",
    "iproute",
    "key",
    "learn-address",
    "log",
    "log-append",
    "management",
    "pkcs11-providers",
    "pkcs12",
    "plugin",
    "route-pre-down",
    "route-up",
    "script-security",
    "status",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "tls-export-cert",
    "tls-verify",
    "tmp-dir",
    "up",
    "up-restart",
    "user",
    "writepid",
];

/// Words that a profile is made of, with what the tokenizer and the renderer
/// could get wrong: quotes, backslashes, comment signs, tags.
fn word() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => prop::sample::select(ALLOWED).prop_map(str::to_owned),
        2 => prop::sample::select(FORBIDDEN).prop_map(str::to_owned),
        1 => prop::sample::select(IGNORED).prop_map(str::to_owned),
        2 => prop::sample::select(&[
            "1", "0", "udp", "tcp-client", "1194", "server", "tun", "tap", "none", "[inline]", "a b", "\"", "'", "\\",
            "#", ";", "<ca>", "</ca>", "<connection>", "--up", "--remote", "\u{feff}", "é", "\t", "",
        ][..])
        .prop_map(str::to_owned),
        1 => "[ -~]{0,12}",
    ]
}

/// A line, with its words as written or quoted the way the renderer does it.
fn line() -> impl Strategy<Value = String> {
    (prop::collection::vec((word(), any::<bool>()), 0..5), prop::sample::select(&["", " ", "--", "\t"][..])).prop_map(
        |(words, start)| {
            let words: Vec<String> = words.into_iter().map(|(w, quoted)| if quoted { quote(&w) } else { w }).collect();
            format!("{start}{}", words.join(" "))
        },
    )
}

fn block() -> impl Strategy<Value = String> {
    let tag = prop_oneof![prop::sample::select(INLINE), prop::sample::select(&["connection", "up", "plugin"][..])];
    let inside = prop::collection::vec(
        prop_oneof![
            line(),
            Just("remote b.example 443 tcp".to_owned()),
            Just("auth-user-pass /etc/shadow".to_owned()),
            Just("-----BEGIN CERTIFICATE-----".to_owned()),
            Just("-----END CERTIFICATE-----".to_owned()),
            Just("# OVPN_ACCESS_SERVER_USERNAME=x".to_owned()),
            "[A-Za-z0-9+/=]{0,20}",
        ],
        0..6,
    );
    (tag, inside, any::<bool>()).prop_map(|(tag, lines, closed)| {
        let end = if closed { format!("\n</{tag}>") } else { String::new() };
        format!("<{tag}>\n{}{end}", lines.join("\n"))
    })
}

fn profile() -> impl Strategy<Value = String> {
    // The proxy's arguments are checked, so chance alone would rarely write one.
    let proxy = prop::sample::select(&["http-proxy p.example 3128", "http-proxy 192.0.2.7 80 none"][..]);
    let connection = prop::sample::select(
        &[
            "<connection>\nremote b.example 443\nauth-user-pass /etc/shadow\nfloat /x\n</connection>",
            "<connection>\nremote b.example\nproto tcp\nroute 10.0.0.0/8\n</connection>",
        ][..],
    );
    let part = prop_oneof![16 => line(), 2 => block(), 1 => proxy.prop_map(str::to_owned), 1 => connection.prop_map(str::to_owned)];
    (prop::collection::vec(part, 0..20), any::<bool>()).prop_map(|(parts, remote)| {
        let base = if remote { "client\nremote a.example 1194\n" } else { "" };
        format!("{base}{}\n", parts.join("\n"))
    })
}

/// Every directive that the engine would read, from the text itself.
fn directive_names(rendered: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut lines = rendered.lines();
    while let Some(line) = lines.next() {
        match opening_tag(line) {
            Some("connection") => {}
            Some(tag) => {
                assert!(INLINE.contains(&tag) || tag == "auth-user-pass", "<{tag}>");
                let close = format!("</{tag}>");
                assert!(lines.any(|l| l == close), "<{tag}> is not closed");
            }
            None if line == "</connection>" => {}
            None => names.extend(tokenize(line).expect("a line that cannot be read").into_iter().next()),
        }
    }
    names
}

fn check(text: &str) -> Result<(), TestCaseError> {
    let Ok((profile, _)) = Profile::parse(text) else { return Ok(()) };
    let rendered = profile.render();
    for name in directive_names(&rendered) {
        prop_assert!(ALLOWED.contains(&name.as_str()), "{name:?} in {rendered:?}");
        prop_assert!(!FORBIDDEN.contains(&name.as_str()), "{name:?} in {rendered:?}");
    }
    prop_assert!(rendered.lines().all(|l| l.len() <= MAX_LINE && !l.contains("OVPN_")));
    // Nor a path: not in a `<connection>` block, nor after "auth-user-pass".
    let mut connection = false;
    for line in rendered.lines() {
        match line {
            "<connection>" => connection = true,
            "</connection>" => connection = false,
            _ if connection => {
                let tokens = tokenize(line).expect("a line that cannot be read");
                prop_assert!(IN_CONNECTION.contains(&tokens[0].as_str()), "{tokens:?}");
                prop_assert!(tokens[1..].iter().all(|a| !a.contains(['/', '\\'])), "{tokens:?}");
            }
            _ => prop_assert!(!line.starts_with("auth-user-pass "), "{line:?}"),
        }
    }
    // A further argument of the proxy could name a file with a password.
    for tokens in rendered.lines().filter(|l| l.starts_with("http-proxy ")).filter_map(|l| tokenize(l).ok()?.into()) {
        prop_assert!(tokens.len() == 3 || tokens[3..] == ["none"], "{tokens:?}");
    }
    let again = Profile::parse(&rendered);
    prop_assert!(again.is_ok(), "{again:?} for {rendered:?}");
    let (again, _) = again.unwrap();
    prop_assert_eq!(&again, &profile, "{:?}", rendered);
    prop_assert_eq!(again.render(), rendered);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn what_is_rendered_holds_nothing_forbidden_and_reads_back_the_same(text in profile()) {
        check(&text)?;
    }

    #[test]
    fn no_text_makes_the_parser_panic(text in "\\PC{0,400}|[ -~\\n\\t<>/\"\\\\]{0,400}") {
        check(&text)?;
    }
}

/// The generator must produce profiles that are accepted, or the properties
/// above check nothing.
#[test]
fn the_generator_makes_profiles_that_pass() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let accepted =
        (0..500).filter(|_| Profile::parse(&profile().new_tree(&mut runner).unwrap().current()).is_ok()).count();
    assert!(accepted > 75, "only {accepted} of 500");
}
