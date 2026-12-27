use super::*;
use crate::cli::tests::{adopted_with_zone, fake_roots, fake_server, http, problem};

const RECORDS: &str = "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\n";

/// Each file and directory below `dir`, with the octets of a file.
fn octets(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => {
                all.push((path.clone(), Vec::new()));
                all.extend(octets(&path));
            }
            false => all.push((path.clone(), std::fs::read(&path).unwrap())),
        }
    }
    all.sort();
    all
}

/// Put `text` at `name` in the directory of the keys of the zone `home-arpa`.
#[cfg(debug_assertions)]
fn put_key(roots: &Roots, name: &str, text: &[u8]) {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let directory = roots.state.path.join("secrets/dnssec/home-arpa");
    let mut builder = std::fs::DirBuilder::new();
    builder
        .recursive(true)
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    let mut file = options.open(directory.join(name)).unwrap();
    file.write_all(text).unwrap();
}

/// With the server stopped, the command shows the public key and the DS record of the key file, and no
/// line of the private key and no name of a key file. It changes no key file. Breaks: the key files are
/// not opened; the answer has the text of the file.
#[test]
#[cfg(debug_assertions)]
fn a_stopped_server_shows_the_public_key_alone() {
    let (_dir, roots) = adopted_with_zone(RECORDS);
    let bare: Value = serde_json::from_str(&show(&roots, "home-arpa", true).unwrap()).unwrap();
    assert_eq!(
        (&bare["state"], &bare["keys"]),
        (&"not_signed".into(), &serde_json::json!([]))
    );

    let apex = dns_proto::Name::from_text("home.arpa").unwrap();
    let (file, _) = config::key_file_for_tests(&apex);
    put_key(&roots, "keys.toml", &file);
    put_key(&roots, "keys.retired-1.toml", &file);
    let secrets = roots.state.path.join("secrets");
    let before = octets(&secrets);
    let json = show(&roots, "home-arpa", true).unwrap();
    let text = show(&roots, "home-arpa", false).unwrap();
    assert!(octets(&secrets) == before);

    let answer: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(answer["state"], "key_ready", "{json}");
    assert_eq!(answer["ds"][0]["state"], "wait", "{json}");
    assert_eq!(answer["retired_keys"], 1, "{json}");
    let file = String::from_utf8(file).unwrap();
    // The private key is the longest value of the file.
    let private = file.split('"').max_by_key(|part| part.len()).unwrap();
    assert!(private.len() > 40, "{}", private.len());
    for said in [&json, &text] {
        assert!(!said.contains(private));
        assert!(
            !said.contains(".toml") && !said.contains("secrets"),
            "{said}"
        );
    }
    let ds = answer["ds"][0]["record"].as_str().unwrap();
    assert!(text.contains(&format!("home.arpa. IN DS {ds}\n")), "{text}");
    assert!(
        text.contains(WAIT) && text.contains("with no end: 1."),
        "{text}"
    );
}

/// The entries of the state root of `roots`, but for the `-shm` of the state file and an empty `-wal`, which
/// a read alone can leave.
fn state_octets(roots: &Roots) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let side = |end: &str| roots.state.path.join(format!("{}{end}", state::STATE_FILE));
    let (shm, wal) = (side("-shm"), side("-wal"));
    octets(&roots.state.path)
        .into_iter()
        .filter(|(path, octets)| *path != shm && !(*path == wal && octets.is_empty()))
        .collect()
}

/// With the server stopped, the command changes nothing: it leaves the directory of an interrupted stage,
/// and it refuses an older schema and a command that did not end, each with what to do. Breaks: the
/// command opens the state root as its owner; the end of the last command is not asked.
#[test]
fn a_stopped_server_keeps_every_octet() {
    let (_dir, roots) = adopted_with_zone(RECORDS);
    let staging = roots.state.path.join("generations/.staging.9");
    std::fs::create_dir(&staging).unwrap();
    std::fs::write(staging.join("server.toml"), "half").unwrap();
    let before = state_octets(&roots);
    assert!(before.iter().any(|(path, _)| *path == staging));
    show(&roots, "home-arpa", true).unwrap();
    assert!(state_octets(&roots) == before);

    let ledger = |sql: &str| {
        let file = roots.state.path.join(state::STATE_FILE);
        let store = rusqlite::Connection::open(file).unwrap();
        store.execute_batch(sql).unwrap();
    };
    ledger("UPDATE schema_parts SET version = version - 1 WHERE part = 'control'");
    let before = state_octets(&roots);
    let refused = show(&roots, "home-arpa", true).unwrap_err();
    assert!(refused.contains("Restart the server"), "{refused}");
    assert!(state_octets(&roots) == before);

    ledger("UPDATE schema_parts SET version = version + 1 WHERE part = 'control'");
    let store = state::ControlStore::open(&roots.state.path).unwrap();
    let id = config::CommandId::new("left").unwrap();
    let origin = tadoru_core::ChangeOrigin::Filesystem;
    let at = tadoru_core::UnixSeconds::new(300);
    store
        .record(
            &id,
            &origin,
            &tadoru_core::Acting::server(),
            "left staged",
            at,
        )
        .unwrap();
    store.stage(&id, b"a generation").unwrap();
    drop(store);
    let before = state_octets(&roots);
    let refused = show(&roots, "home-arpa", true).unwrap_err();
    assert!(
        refused.contains("Start the server once, then run this again"),
        "{refused}"
    );
    assert!(state_octets(&roots) == before);
}

/// A zone that no generation has, a word that is no id, and a state root in the hands of another
/// command are refused.
#[test]
fn a_zone_that_is_not_there_is_refused() {
    let (_dir, roots) = adopted_with_zone(RECORDS);
    let missing = show(&roots, "no-such-zone", false).unwrap_err();
    assert!(missing.contains("no-such-zone"), "{missing}");
    assert!(show(&roots, "No Zone", false).is_err());
    let _claim = claim(&roots, "").unwrap();
    let taken = show(&roots, "home-arpa", false).unwrap_err();
    assert!(taken.contains(WAY_OUT), "{taken}");
}

/// The text says what is missing for each reason, and says to add the record only where the server
/// says so. A reason of a later server prints as it is.
/// Breaks: each record waits. A record beside one that waits can go. The two times change places.
#[test]
fn the_text_says_what_a_record_waits_for() {
    let text = |records: Value| {
        let answer = serde_json::json!({"zone": "a-test", "name": "a.test.", "state": "signed",
            "keys": [], "ds": records, "warnings": []});
        let lines = lines(&answer).unwrap();
        let at = lines.iter().position(|line| line.starts_with("DS record"));
        lines[at.unwrap()..].join("\n")
    };
    let ready = serde_json::json!({"tag": 1, "record": "1 13 2 AB", "state": "add_now"});
    let waits = |wait: Value| serde_json::json!({"tag": 2, "record": "2 13 2 CD", "state": "wait", "wait": wait});
    let first = "DS record for the parent zone, state add now:\n  a.test. IN DS 1 13 2 AB";
    let second = "DS record for the parent zone, state wait:\n  a.test. IN DS 2 13 2 CD";
    assert_eq!(
        text(serde_json::json!([ready])),
        format!("{first}\n{ADD_NOW}")
    );
    let other = waits(serde_json::json!({"reason": "later_reason"}));
    let missing = "  missing: later_reason";
    assert_eq!(
        text(serde_json::json!([ready, other])),
        format!("{first}\n{second}\n{missing}\n{WAIT}")
    );
    let times = "2 days and 2 hours of 7 days and 0 hours are over";
    for code in ["caches", "servers"] {
        let wait = serde_json::json!({"reason": code, "proved_seconds": 180_000,
                                      "needed_seconds": 604_800});
        let said = text(serde_json::json!([waits(wait)]));
        assert!(said.contains(times), "{said}");
        let stands = said.contains("the time stands still");
        assert_eq!(stands, code == "servers", "{said}");
    }
    for code in [
        "facts_unknown",
        "not_served",
        "other_key_file",
        "key_change",
        "parent_routed",
        "servers",
        "server_list",
        "other_key",
    ] {
        let said = text(serde_json::json!([waits(
            serde_json::json!({"reason": code})
        )]));
        let has_code = said.contains(&format!("({code})"));
        assert!(has_code && said.ends_with(WAIT), "{said}");
    }
}

/// The text names each server that the answer names, and says where some are left out.
/// Breaks: a server that is left out is not said. A look that is not whole is not said, or its line
/// leaves out the clock. A look with no doubt has no line, or one that is not whole has that line.
#[test]
fn the_text_names_the_servers_that_did_not_confirm() {
    let text = |look: Value| {
        let wait = serde_json::json!({"reason": "servers", "last_look": look});
        let ds =
            serde_json::json!([{"tag": 2, "record": "2 13 2 CD", "state": "wait", "wait": wait}]);
        let answer = serde_json::json!({"zone": "a-test", "name": "a.test.", "state": "signed",
            "keys": [], "ds": ds, "warnings": []});
        let lines = lines(&answer).unwrap();
        let from = lines
            .iter()
            .position(|line| line.starts_with("  last look at "));
        let to = lines.iter().position(|line| line == WAIT).unwrap();
        lines[from.unwrap() + 1..to].to_vec()
    };
    let one = serde_json::json!({"server": "192.0.2.1:53", "reason": "behind", "origin": "ns"});
    let known = "    192.0.2.1:53, named by an NS record of the zone: an older version of the zone \
                 (behind)";
    let whole = serde_json::json!({"at": 500, "whole": true, "unconfirmed": [one], "more": false});
    assert_eq!(text(whole), [known]);
    let short = serde_json::json!({"at": 500, "whole": false, "unconfirmed": [], "more": true,
                                   "withheld": 2});
    let said = text(short);
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(
        said[0].starts_with("    2 more did not confirm."),
        "{said:?}"
    );
    assert!(said[1].contains("than this list can hold"), "{said:?}");
    let not_whole = "    the look could not know, ask or judge each server, for example because the \
                     clock of this host was not confirmed";
    assert_eq!(said[2], not_whole);
    let look = |whole: bool| serde_json::json!({"at": 500, "whole": whole, "unconfirmed": [], "more": false});
    let confirmed = "    each server confirmed at that look, and the next look decides";
    assert_eq!(text(look(true)), [confirmed]);
    assert_eq!(text(look(false)), [not_whole]);
    for (key, value) in [
        ("withheld", serde_json::json!(1)),
        ("more", serde_json::json!(true)),
    ] {
        let mut look = look(true);
        look[key] = value;
        let said = text(look);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_ne!(said[0], confirmed, "{key}");
    }
}

/// A running server is asked over the socket. A code that this build does not know prints as it is, but
/// for the state of a DS record, which is `wait` in the text and stays in the JSON. A refusal gives the
/// words of the server. Breaks: an unknown code ends the command; the text gives the state as it is.
#[test]
fn a_running_server_is_asked() {
    let dir = tempfile::tempdir().unwrap();
    const BODY: &str = r#"{"zone": "a-test", "name": "a.test.", "state": "waits", "stop": "later_stop",
        "hold": {"since": 1792397560, "key_file": "node", "by": "restore"}, "keys": [],
        "ds": [{"tag": 1, "record": "1 13 2 AB", "state": "later_state"}],
        "serial": 9, "source_serial": 7,
        "signatures_end": 1792397560, "renewal": {"due_at": 1792311160, "fault": "key_unreadable"},
        "warnings": [{"code": "expire_too_long", "expire": 604800, "at_most": 561600},
                     {"code": "other_key_file"}, {"code": "other_policy"},
                     {"code": "later_warning"}]}"#;
    let seen = fake_server(dir.path(), |_| {
        http("200 OK", "Content-Type: application/json\r\n", BODY)
    });
    let text = show(&fake_roots(dir.path()), "a-test", false).unwrap();
    let json = show(&fake_roots(dir.path()), "a-test", true).unwrap();
    assert!(json.contains("later_state"), "{json}");
    assert_eq!(
        text.replace(WAIT, "WAIT"),
        "zone a-test (a.test.): waits for its signature, so it answers nothing\n\
         why: later_stop\n\
         held since 2026-10-19 08:12:40 UTC, by a restore. Its key file: node\n\
         serial 9, and its source has 7\n\
         the first signature ends at 2026-10-19 08:12:40 UTC\n\
         new signatures are due at 2026-10-18 08:12:40 UTC\n\
         the last try gave no signatures: its key file does not read. The log of the server has the \
         reason\n\
         DS record for the parent zone, state wait:\n  a.test. IN DS 1 13 2 AB\n\
         WAIT\n\
         warning: the EXPIRE of the SOA record is 7 days. A secondary with no contact can then serve \
         signatures that ended. Use at most 6.5 days\n\
         warning: the key file of the zone is not there or is not the one that signed last, so the \
         server makes no new signed version. Put back that key file before the signatures end\n\
         warning: the table [signing] of the zone asks for other keys than its key file has, so the \
         server makes no new signed version. Put the table back before the signatures end\n\
         warning: later_warning\n"
    );
    let asked = seen.lock().unwrap()[0].clone();
    assert!(
        asked.starts_with("GET http://localhost/api/zones/a-test/signing "),
        "{asked}"
    );

    let dir = tempfile::tempdir().unwrap();
    fake_server(dir.path(), |_| {
        problem("404 Not Found", "not-found", "no zone a-test")
    });
    let refused = show(&fake_roots(dir.path()), "a-test", true).unwrap_err();
    assert!(refused.contains("no zone a-test"), "{refused}");
}
