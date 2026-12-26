use state::{HoldWord, ServedSigned, SigningHold, SigningRows};
use tadoru_core::UnixSeconds;

use super::*;
use crate::command::witness::apex_key;
use crate::command::witness::restore_keys::tests::{Files, id, key, name};

const APEX: &str = "example.com";
const STEP: KeyFileFault = KeyFileFault::Step {
    step: "a look",
    code: Some(5),
};

/// Names that the store protects.
#[derive(Default)]
struct Facts(SigningRows);

impl Facts {
    fn served(mut self, apex: &str, key: Option<KeyFileId>) -> Self {
        self.0.served_signed.push(ServedSigned {
            apex: apex_key(&name(apex)),
            since: UnixSeconds::new(1),
            key: key.map(|key| *key.octets()),
        });
        self
    }

    fn held(mut self, apex: &str) -> Self {
        self.0.holds.push(SigningHold {
            apex: apex_key(&name(apex)),
            word: HoldWord::Node,
            restore: None,
            since: UnixSeconds::new(1),
        });
        self
    }

    fn changing(mut self, apex: &str) -> Self {
        self.0.open.push(apex_key(&name(apex)));
        self
    }

    fn lost(mut self) -> Self {
        self.0.lost = Some(UnixSeconds::new(7));
        self
    }

    fn of(&self) -> Protected {
        Protected::of(&self.0)
    }
}

/// The directory of the zone `example` with `keys.toml` and `keys.toml.next`.
fn slot(current: Option<&[u8]>, next: Option<&[u8]>) -> Files {
    let files = Files::new();
    add(&files, "example", current, next);
    files
}

fn add(files: &Files, zone: &str, current: Option<&[u8]>, next: Option<&[u8]>) {
    let zone = id(zone);
    // This makes the directory too.
    files.put(&zone, current.unwrap_or_default());
    if current.is_none() {
        std::fs::remove_file(files.next_of(&zone).with_extension("")).unwrap();
    }
    if let Some(next) = next {
        std::fs::write(files.next_of(&zone), next).unwrap();
    }
}

fn is_there(files: &Files, zone: &str) -> bool {
    files.next_of(&id(zone)).exists()
}

/// Each thing that can stand at `keys.toml`, against what the store says of the apex in the prepared
/// file. Only a file that the change knows, or a name that no parent can know, lets the prepared one
/// go. A name that is held or changes keeps it, also beside a file that an old receipt names. Breaks:
/// each doubt deletes; a missing file counts as one that does not read; the served key is not asked;
/// the files of the change are not asked; the look at the hold or at the open change is left out.
#[test]
fn the_prepared_file_goes_only_where_nothing_can_need_it() {
    let (from, from_id) = key(APEX);
    let (to, to_id) = key(APEX);
    let (third, _) = key(APEX);
    let (foreign, _) = key("example.net");
    let damaged = b"version = 1\nnot a key file\n".to_vec();
    let known = [from_id, to_id];
    let free = || Facts::default();
    let served = || Facts::default().served(APEX, Some(from_id));
    // The file in place, whether it goes after a change, and whether it goes by the served key.
    type Row<'a> = (&'a str, Option<&'a [u8]>, bool, bool);
    let protected: [Row<'_>; 6] = [
        ("the one of before", Some(&from), true, true),
        ("the one of after", Some(&to), true, false),
        ("another one", Some(&third), false, false),
        ("none", None, false, false),
        ("one of another zone", Some(&foreign), false, false),
        ("a damaged one", Some(&damaged), false, false),
    ];
    for (facts, is_settled) in [
        (served(), true),
        (served().held(APEX), false),
        (served().changing(APEX), false),
    ] {
        for (case, current, after, by_served) in protected {
            for (expected, goes) in [(Some(&known[..]), after), (None, by_served)] {
                let goes = goes && is_settled;
                let files = slot(current, Some(&to));
                let end = drop_next(&files, &facts.of(), &id("example"), expected).unwrap();
                assert_eq!(end == NextFile::Gone, goes, "{case}: {end:?}");
                assert_eq!(is_there(&files, "example"), !goes, "{case}");
            }
        }
    }
    // No resolver saw a key of this name, so only a file that does not read as one of it keeps it.
    for (case, current, _, _) in protected {
        let goes = !case.contains("another zone") && !case.contains("damaged");
        let files = slot(current, Some(&to));
        let end = drop_next(&files, &free().of(), &id("example"), None).unwrap();
        assert_eq!(end == NextFile::Gone, goes, "{case}: {end:?}");
        assert_eq!(is_there(&files, "example"), !goes, "{case}");
    }
    // Nothing is known of any name.
    let files = slot(Some(&from), Some(&to));
    let end = drop_next(&files, &served().lost().of(), &id("example"), Some(&known));
    assert!(matches!(end, Ok(NextFile::Stays(_))));
    assert!(is_there(&files, "example"));
}

/// The apex in the prepared file is the one to judge, and neither that of the file in place nor the
/// id of the directory. Break: judge the apex of `keys.toml`, which is free here.
#[test]
fn the_apex_is_the_one_of_the_prepared_file() {
    let (to, _) = key(APEX);
    let (other, other_id) = key("example.net");
    let facts = Facts::default().served(APEX, None);
    let files = slot(Some(&other), Some(&to));
    for expected in [None, Some(&[other_id][..])] {
        let end = drop_next(&files, &facts.of(), &id("example"), expected);
        assert!(matches!(end, Ok(NextFile::Stays(_))), "{end:?}");
    }
    assert!(is_there(&files, "example"));
}

/// A prepared file that does not read stays, with a file in place that would let it go. Break: delete
/// it by the file in place alone.
#[test]
fn a_prepared_file_that_does_not_read_stays() {
    let (from, from_id) = key(APEX);
    let (whole, _) = key(APEX);
    let half = &whole[..whole.len() - 20];
    for next in [&b"no key file"[..], half, b""] {
        let files = slot(Some(&from), Some(next));
        let facts = Facts::default().served(APEX, Some(from_id));
        let end = drop_next(&files, &facts.of(), &id("example"), Some(&[from_id]));
        assert!(matches!(end, Ok(NextFile::Stays(_))), "{end:?}");
        assert!(is_there(&files, "example"));
    }
}

/// A step that failed is told, so the caller asks again, and the next call ends it. An absence is
/// synced each time, because an earlier call can have deleted the file with no sync. The file in place
/// is synced before the prepared one goes. A directory with a wrong mode is no such step. Breaks: a
/// fault counts as a file that stays; no sync for a file that is gone; no sync of the file in place.
#[test]
fn a_step_that_failed_is_asked_again() {
    let (from, from_id) = key(APEX);
    let (to, _) = key(APEX);
    let facts = Facts::default().served(APEX, Some(from_id));
    let call = |files: &Files| drop_next(files, &facts.of(), &id("example"), Some(&[from_id]));
    for step in ["read_next", "read", "confirm", "discard"] {
        let files = slot(Some(&from), Some(&to));
        *files.fault.lock().unwrap() = Some((step, STEP));
        assert_eq!(call(&files), Err(STEP), "{step}");
        assert!(is_there(&files, "example"), "{step}");
        assert_eq!(call(&files), Ok(NextFile::Gone), "{step}");
        *files.fault.lock().unwrap() = Some(("discard", STEP));
        assert_eq!(call(&files), Err(STEP), "the sync after {step}");
        assert_eq!(call(&files), Ok(NextFile::Gone), "{step}");
    }
    let refused = KeyFileFault::Refused(SecretFault::DirectoryWrongMode);
    for step in ["read_next", "read", "confirm"] {
        let files = slot(Some(&from), Some(&to));
        *files.fault.lock().unwrap() = Some((step, refused));
        assert!(matches!(call(&files), Ok(NextFile::Stays(_))), "{step}");
    }
}

/// The start deletes the prepared file of a name that is served signed with the file in place, and
/// that of a name that nobody can know. It keeps each one of a name that is held or changes, also
/// beside its served key, and the fault of one zone leaves the next one its turn. Breaks: leave out
/// the look at the hold or at the open change; end at the first fault.
#[test]
fn a_start_sweeps_each_settled_name() {
    let (from, from_id) = key(APEX);
    let (to, _) = key(APEX);
    let (free, _) = key("example.org");
    let files = Files::new();
    add(&files, "a-damaged", None, Some(b"no key file"));
    add(&files, "free", None, Some(&free));
    add(&files, "none", Some(&from), None);
    add(&files, "served", Some(&from), Some(&to));
    let left = |facts: Facts, files: Files| {
        sweep(|| Ok(&files as &dyn KeyFiles), &facts.of());
        ["a-damaged", "free", "served"].map(|zone| is_there(&files, zone))
    };
    assert_eq!(
        left(Facts::default().served(APEX, Some(from_id)), files),
        [true, false, false]
    );
    let served = || Facts::default().served(APEX, Some(from_id));
    for facts in [served().held(APEX), served().changing(APEX)] {
        let files = Files::new();
        add(&files, "served", Some(&from), Some(&to));
        let facts = facts.served("example.org", None);
        assert!(left(facts, files)[2]);
    }
}

/// The line of a file that stays names its path and what a person can do. Break: only the zone.
#[test]
fn a_file_that_stays_is_told_with_its_path() {
    let logs = crate::testing::logged(|| say(&id("example"), Ok(NextFile::Stays("a reason"))));
    for word in [
        "secrets/dnssec/example/keys.toml.next",
        "a reason",
        "stop the server",
    ] {
        assert!(logs.contains(word), "{word}: {logs}");
    }
}

/// Where no name is served signed, or the facts are lost, the sweep opens no key file. Break: open
/// them at each start.
#[test]
fn a_node_that_serves_nothing_signed_opens_no_key_file() {
    for facts in [
        Facts::default(),
        Facts::default().held(APEX),
        Facts::default().served(APEX, None).lost(),
    ] {
        let mut opened = false;
        let open = || -> Result<&dyn KeyFiles, _> {
            opened = true;
            Err(STEP)
        };
        sweep(open, &facts.of());
        assert!(!opened);
    }
}

/// Only these two files of the server delete a prepared key file: the rule here, and the restore,
/// whose plan judges it. Break: call `discard` in a third place, whatever the variable is called.
#[test]
fn no_other_place_deletes_a_prepared_key_file() {
    fn walk(at: &std::path::Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            let text = path.to_str().unwrap();
            if path.is_dir() {
                walk(&path, found);
            } else if text.ends_with(".rs")
                && !text.contains("test")
                && std::fs::read_to_string(&path)
                    .unwrap()
                    .replace("generations.discard(", "")
                    .contains(".discard(")
            {
                found.push(path.file_name().unwrap().to_str().unwrap().to_owned());
            }
        }
    }
    let mut found = Vec::new();
    let sources = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    walk(&sources, &mut found);
    found.sort();
    assert_eq!(found, ["next_keys.rs", "restore_keys.rs"]);
}
