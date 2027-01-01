use super::*;

const FORMAT_0: &str = include_str!("../testdata/format-0/journal.json");
const FORMAT_1: &str = include_str!("../testdata/format-1/journal.json");
const FORMAT_2: &str = include_str!("../testdata/format-2/journal.json");
const FORMAT_3: &str = include_str!("../testdata/format-3/journal.json");

fn journal(content: Option<&str>, backup: Option<&str>) -> (tempfile::TempDir, Journal) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.json");
    if let Some(content) = content {
        fs::write(&path, content).unwrap();
    }
    if let Some(backup) = backup {
        fs::write(beside(&path, ".bak"), backup).unwrap();
    }
    let loaded = Journal::load(path);
    (dir, loaded)
}

fn known() -> Entries {
    parse(FORMAT_1.as_bytes()).unwrap()
}

#[test]
fn journals_of_every_format_are_read_and_upgraded() {
    for text in [FORMAT_0, FORMAT_1] {
        let (dir, j) = journal(Some(text), None);
        assert_eq!((j.problem.as_deref(), &j.entries), (None, &known()));
        assert!(!j.entries.sweep && j.entries.dns.is_some() && j.entries.pins.len() == 1);
        j.save().unwrap();
        let written = fs::read(dir.path().join("journal.json")).unwrap();
        assert_eq!(fs::read(dir.path().join("journal.json.bak")).unwrap(), written);
        let value: Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(value["version"], FORMAT);
        // As after a downgrade: the version before this one ignores what it
        // does not know.
        assert_eq!(serde_json::from_slice::<Entries>(&written).unwrap(), known());
    }
}

#[test]
fn what_is_to_stay_protected_is_read_and_survives_damage() {
    let (_dir, j) = journal(Some(FORMAT_2), None);
    assert_eq!(j.problem, None);
    let protection = j.entries.protect.clone().unwrap();
    assert_eq!((protection.profile.as_str(), protection.local), ("office", true));
    assert_eq!((protection.refused.len(), protection.resolvers.len(), protection.search.len()), (2, 1, 1));
    assert_eq!(Entries { protect: None, ..j.entries.clone() }, known());
    let (_dir, damaged) = journal(Some("garbage"), Some(FORMAT_2));
    assert_eq!(damaged.entries, Entries { sweep: true, ..j.entries });
}

#[test]
fn the_last_addresses_of_servers_are_read() {
    let (_dir, j) = journal(Some(FORMAT_3), None);
    assert_eq!(j.problem, None);
    let protection = j.entries.protect.unwrap();
    assert_eq!(protection.addresses, [("vpn.example.net".to_owned(), vec!["203.0.113.1".parse().unwrap()])]);
    // Format 2 knew none.
    let (_dir, old) = journal(Some(FORMAT_2), None);
    assert_eq!(Protection { addresses: Vec::new(), ..protection }, old.entries.protect.unwrap());
}

#[test]
fn a_damaged_journal_is_replaced_by_its_copy() {
    for bad in ["", "garbage", "[]", r#"{"version":"one"}"#, &FORMAT_1[..FORMAT_1.len() / 2]] {
        let (dir, j) = journal(Some(bad), Some(FORMAT_1));
        assert!(j.problem.unwrap().ends_with("is damaged"), "{bad}");
        assert_eq!(j.entries, Entries { sweep: true, ..known() }, "{bad}");
        assert_eq!(fs::read_to_string(dir.path().join("journal.json.damaged")).unwrap(), bad);
    }
    // Without a copy there is nothing on record, and everything has to be looked for.
    let (_dir, j) = journal(Some("garbage"), Some("garbage"));
    assert_eq!(j.entries, Entries { sweep: true, ..Default::default() });
}

#[test]
fn a_newer_journal_gives_what_it_still_says() {
    let newer = FORMAT_1
        .replace(r#""version": 1,"#, r#""version": 4, "new": 1,"#)
        .replace(r#""interface": "vpnsuite0""#, r#""interface": 7"#);
    let (_dir, j) = journal(Some(&newer), None);
    assert!(j.problem.unwrap().contains("newer version"));
    // The field that changed its form is left out; the rest counts.
    assert_eq!(j.entries, Entries { sweep: true, interface: None, ..known() });
}

#[test]
fn a_journal_that_vanished_or_cannot_be_read_is_not_taken_for_a_clean_start() {
    let (_dir, j) = journal(None, Some(FORMAT_1));
    assert!(j.problem.unwrap().ends_with("is missing"));
    assert_eq!(j.entries, Entries { sweep: true, ..known() });
    // A copy that cannot be understood may have listed changes.
    for copy in ["garbage", r#"{"version":99}"#] {
        let (_dir, j) = journal(None, Some(copy));
        assert!(j.entries.sweep && j.problem.is_some(), "{copy}");
    }
    let (_dir, j) = journal(None, Some("{}"));
    assert_eq!((j.problem, j.entries), (None, Entries::default()));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.json");
    fs::create_dir(&path).unwrap();
    let j = Journal::load(path);
    assert!(j.problem.unwrap().contains("cannot be read") && j.entries.sweep);
}
