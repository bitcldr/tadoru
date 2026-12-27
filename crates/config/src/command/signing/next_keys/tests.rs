use state::{HoldWord, ServedSigned, SigningHold, SigningRows};
use tadoru_core::UnixSeconds;

use super::*;
use crate::command::signing::guard::tests::open_line;
use crate::command::witness::apex_key;
use crate::command::witness::restore_keys::tests::{Files, id, key, name};

const APEX: &str = "example.com";
const STEP: KeyFileFault = KeyFileFault::Step {
    step: "a look",
    code: Some(5),
};

/// Names that the store protects.
#[derive(Default)]
pub(in crate::command::signing) struct Facts(SigningRows);

impl Facts {
    pub(in crate::command::signing) fn served(
        mut self,
        apex: &str,
        key: Option<KeyFileId>,
    ) -> Self {
        self.0.served_signed.push(ServedSigned {
            apex: apex_key(&name(apex)),
            since: UnixSeconds::new(1),
            key: key.map(|key| *key.octets()),
            ds_ready: None,
            brought: None,
            zsk: None,
            started: None,
        });
        self
    }

    pub(in crate::command::signing) fn held(mut self, apex: &str) -> Self {
        self.0.holds.push(SigningHold {
            apex: apex_key(&name(apex)),
            word: HoldWord::Node,
            restore: None,
            since: UnixSeconds::new(1),
        });
        self
    }

    pub(in crate::command::signing) fn changing(mut self, apex: &str) -> Self {
        self.0.targets.push(open_line(&apex_key(&name(apex))));
        self
    }

    pub(in crate::command::signing) fn lost(mut self) -> Self {
        self.0.lost = Some(UnixSeconds::new(7));
        self
    }

    pub(in crate::command::signing) fn of(&self) -> Protected {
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

fn ended(from: Option<KeyFileId>, to: Option<KeyFileId>) -> Option<Ended> {
    Some(Ended { from, to })
}

/// A change that replaces a key of a held name and is refused after it made its file leaves no
/// prepared file, also where the file in place is damaged or none is there. So the same command works
/// after it. Another prepared file stays, and so does each one where another file took the place, or
/// where a change is open. Breaks: the file in place has to read; the prepared file is not compared;
/// the file in place is not compared; the look is not on the disk.
#[test]
fn a_change_that_moved_nothing_leaves_no_prepared_file() {
    let damaged = b"version = 1\nnot a key file\n".to_vec();
    let damaged_id = KeyFileId::read_from(&mut damaged.as_slice()).unwrap();
    let (to, to_id) = key(APEX);
    let (third, third_id) = key(APEX);
    let held = || Facts::default().served(APEX, Some(third_id)).held(APEX);
    let drop = |files: &Files, facts: Facts, ended| {
        let end = drop_next(files, &facts.of(), &id("example"), ended);
        assert_eq!(is_there(files, "example"), end != Ok(NextFile::Gone));
        end
    };
    let change = ended(Some(damaged_id), Some(to_id));
    let files = slot(Some(&damaged), Some(&to));
    assert_eq!(drop(&files, held(), change), Ok(NextFile::Gone));
    assert!(files.octets(&id("example")) == Some(damaged.clone()));
    let first = ended(None, Some(to_id));
    let files = slot(None, Some(&to));
    assert_eq!(drop(&files, held(), first), Ok(NextFile::Gone));

    for (current, next, facts, ended) in [
        (Some(&damaged), &third, held(), change),
        (Some(&third), &to, held(), change),
        (None, &to, held(), change),
        (Some(&damaged), &to, held(), first),
        (Some(&damaged), &to, held().changing(APEX), change),
        (Some(&damaged), &to, held().lost(), change),
        (Some(&damaged), &to, held(), None),
    ] {
        let files = slot(current.map(Vec::as_slice), Some(next));
        assert!(matches!(drop(&files, facts, ended), Ok(NextFile::Stays(_))));
    }
    for step in ["current", "confirm", "discard"] {
        let files = slot(Some(&damaged), Some(&to));
        *files.fault.lock().unwrap() = Some((step, STEP));
        assert_eq!(drop(&files, held(), change), Err(STEP), "{step}");
        assert_eq!(drop(&files, held(), change), Ok(NextFile::Gone), "{step}");
    }
}

/// The file with which the name was last served signed is not the one of a change that never ran: an
/// import can make it again where the zone lost its key file, and then it can be the last copy. So it
/// stays, with the pair and at a held name. Break: the served identity is not asked.
#[test]
fn the_file_that_served_last_never_goes() {
    let (to, to_id) = key(APEX);
    for facts in [
        Facts::default().served(APEX, Some(to_id)),
        Facts::default().served(APEX, Some(to_id)).held(APEX),
    ] {
        let files = slot(None, Some(&to));
        let end = drop_next(
            &files,
            &facts.of(),
            &id("example"),
            ended(None, Some(to_id)),
        );
        assert!(matches!(end, Ok(NextFile::Stays(_))), "{end:?}");
        assert!(is_there(&files, "example"));
    }
}

/// The file of a change that was recorded and never decided goes, also where its name is held and
/// where the file in place does not read. It stays where one thing of these is not so: it reads and has
/// the identity of the row, its name was not last served signed with it, and it is not the file in
/// place. A file that is damaged for good goes too. A step that failed is told, and the next call ends
/// it.
/// Breaks: each of these questions is left out. An empty file or a part of one stays. A name with no file gets no sync.
#[test]
fn the_file_of_a_change_with_no_decision_goes_by_its_identity_alone() {
    let ((from, from_id), (to, to_id), (other, _)) = (key(APEX), key(APEX), key(APEX));
    let damaged = b"no key file".to_vec();
    let held = || Facts::default().served(APEX, Some(from_id)).held(APEX);
    let drop = |files: &Files, facts: Facts| {
        let end = drop_undecided(files, &facts.of(), &id("example"), to_id);
        assert_eq!(is_there(files, "example"), end != Ok(NextFile::Gone));
        end
    };
    for current in [Some(&from), Some(&damaged), None] {
        for facts in [held(), Facts::default().served(APEX, Some(from_id))] {
            let files = slot(current.map(Vec::as_slice), Some(&to));
            assert_eq!(drop(&files, facts), Ok(NextFile::Gone));
            assert!(files.octets(&id("example")).as_ref() == current);
        }
    }
    for damaged in [Vec::new(), to[..to.len() - 20].to_vec()] {
        let files = slot(Some(&from), Some(&damaged));
        assert_eq!(drop(&files, held()), Ok(NextFile::Gone));
        assert!(files.octets(&id("example")).as_ref() == Some(&from));
    }
    for (case, current, next, facts) in [
        ("another file", &from, &other, held()),
        (
            "the last key",
            &from,
            &to,
            Facts::default().served(APEX, Some(to_id)).held(APEX),
        ),
        ("the file in place", &to, &to, held()),
    ] {
        let files = slot(Some(current), Some(next));
        let end = drop(&files, facts);
        assert!(matches!(end, Ok(NextFile::Stays(_))), "{case}: {end:?}");
    }
    let linked = slot(Some(&from), Some(&to));
    let link = KeyFileFault::Refused(SecretFault::Link);
    *linked.fault.lock().unwrap() = Some(("read_next", link));
    let end = drop(&linked, held());
    assert!(matches!(end, Ok(NextFile::Stays(_))), "{end:?}");
    for step in ["read_next", "current", "confirm", "discard"] {
        let files = slot(Some(&from), Some(&to));
        *files.fault.lock().unwrap() = Some((step, STEP));
        let call = || drop_undecided(&files, &held().of(), &id("example"), to_id);
        assert_eq!(call(), Err(STEP), "{step}");
        assert_eq!(call(), Ok(NextFile::Gone), "{step}");
        *files.fault.lock().unwrap() = Some(("discard", STEP));
        assert_eq!(call(), Err(STEP), "the sync after {step}");
    }
}

/// Each thing that can stand at `keys.toml`, against what the store says of the apex in the prepared
/// file. Only a file that the change knows lets the prepared one go. At a name that is neither served nor
/// held, the prepared one is itself the file of the change. A name that is held or changes keeps it, also
/// beside a file that an old receipt names. Breaks: at a free name each prepared file goes;
/// each doubt deletes; a missing file counts as one that does not read; the served key is not asked;
/// the files of the change are not asked; the look at the hold or at the open change is left out.
#[test]
fn the_prepared_file_goes_only_where_nothing_can_need_it() {
    let (from, from_id) = key(APEX);
    let (to, to_id) = key(APEX);
    let (third, _) = key(APEX);
    let (foreign, _) = key("example.net");
    let damaged = b"version = 1\nnot a key file\n".to_vec();
    let known = ended(Some(from_id), Some(to_id));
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
    for (facts, is_settled, is_changing) in [
        (served(), true, false),
        (served().held(APEX), false, false),
        (served().changing(APEX), false, true),
    ] {
        for (case, current, after, by_served) in protected {
            for (expected, goes) in [(known, after), (None, by_served)] {
                // The file of a change whose own one never came into place was in no use.
                let unused = expected.is_some() && case == "the one of before" && !is_changing;
                let goes = goes && is_settled || unused;
                let files = slot(current, Some(&to));
                let end = drop_next(&files, &facts.of(), &id("example"), expected).unwrap();
                assert_eq!(end == NextFile::Gone, goes, "{case}: {end:?}");
                assert_eq!(is_there(&files, "example"), !goes, "{case}");
            }
        }
    }
    // An import can bring the one copy of a key to this name, and a wrong delete loses it. So only the file
    // that a record of this server names goes. One that stays costs a person one step.
    let other = ended(Some(from_id), Some(from_id));
    for (case, current, _, _) in protected {
        let reads = !case.contains("another zone") && !case.contains("damaged");
        for (expected, goes) in [(None, false), (other, false), (known, reads)] {
            let files = slot(current, Some(&to));
            let end = drop_next(&files, &free().of(), &id("example"), expected).unwrap();
            assert_eq!(end == NextFile::Gone, goes, "{case}: {end:?}");
            assert_eq!(is_there(&files, "example"), !goes, "{case}");
        }
    }
    // Nothing is known of any name.
    let files = slot(Some(&from), Some(&to));
    let end = drop_next(&files, &served().lost().of(), &id("example"), known);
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
    for expected in [None, ended(Some(other_id), None)] {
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
        let end = drop_next(
            &files,
            &facts.of(),
            &id("example"),
            ended(Some(from_id), None),
        );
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
    let call = |files: &Files| {
        drop_next(
            files,
            &facts.of(),
            &id("example"),
            ended(Some(from_id), None),
        )
    };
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

/// The start deletes the prepared file of a name that is served signed with the file in place. It keeps
/// each one of a name that is held or changes, also beside its served key. It keeps the one of a free name
/// too: no record names it, so it can be the last copy of a key that a person brought. The fault of one
/// zone leaves the next one its turn. Breaks: leave out the look at the hold, at the open change or at the
/// free name; end at the first fault.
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
        [true, true, false]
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
