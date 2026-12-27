use super::*;
use crate::command::signing::next_keys::tests::Facts;
use crate::command::witness::restore_keys::tests::{Files, id, key, name};

const APEX: &str = "example.com";
const RETIRED: &str = "keys.retired-3.toml";
const STEP: KeyFileFault = KeyFileFault::Step {
    step: "a look",
    code: Some(5),
};

/// The directory of the zone `example` with the files `names`.
fn slot(names: &[(&str, &[u8])]) -> Files {
    let files = Files::new();
    let zone = id("example");
    // This makes the directory too.
    files.put(&zone, b"");
    let keys = files.next_of(&zone).with_extension("");
    std::fs::remove_file(&keys).unwrap();
    for (name, octets) in names {
        std::fs::write(keys.with_file_name(name), octets).unwrap();
    }
    files
}

/// The names in the directory of the zone `example`, in order.
fn names(files: &Files) -> Vec<String> {
    let next = files.next_of(&id("example"));
    let entries = std::fs::read_dir(next.parent().unwrap()).unwrap();
    let mut names: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Run the rule over `files`, and give what it logs.
fn run(files: &Files, facts: Facts) -> String {
    run_in(files, facts, Ok(APEX))
}

/// [`run`], where the generations give each zone the name `zone`.
fn run_in(files: &Files, facts: Facts, zone: Result<&str, &str>) -> String {
    let name_of = |_: &ZoneId| zone.map(name).map_err(String::from);
    let settled = || {
        settle(|| Ok(files as &dyn KeyFiles), &facts.of(), name_of);
    };
    crate::testing::logged(settled)
}

/// The key file with which the zone was last served signed gets its place again, also beside other
/// retired files and a prepared one, and the next start does nothing. Break: only the newest retired
/// file is asked.
#[test]
fn the_served_key_file_gets_its_place_again() {
    let (served, served_id) = key(APEX);
    let (newer, _) = key(APEX);
    let files = slot(&[
        ("keys.retired-9.toml", &newer),
        (RETIRED, &served),
        ("keys.toml.damaged-1", b"no key file"),
        ("keys.toml.next", &newer),
    ]);
    let facts = || Facts::default().served(APEX, Some(served_id));
    let logs = run(&files, facts());
    assert!(
        logs.contains("its name keys.toml again") && logs.contains(RETIRED),
        "{logs}"
    );
    let left = [
        "keys.retired-9.toml",
        "keys.toml",
        "keys.toml.damaged-1",
        "keys.toml.next",
    ];
    assert_eq!(names(&files), left);
    assert!(files.octets(&id("example")) == Some(served));
    assert_eq!(run(&files, facts()), "");
    assert_eq!(names(&files), left);
}

/// Each state that is not sure moves nothing, and one line gives the command. Breaks: the served
/// identity is not compared; the hold or the open change is not asked; the line has no command.
#[test]
fn a_state_that_is_not_sure_moves_nothing_and_is_told() {
    let (old, old_id) = key(APEX);
    let (_, third) = key(APEX);
    let served = |key| Facts::default().served(APEX, key);
    for (case, facts) in [
        ("another key was served", served(Some(third))),
        ("the store knows no key", served(None)),
        ("held", served(Some(old_id)).held(APEX)),
        ("held, and never served", Facts::default().held(APEX)),
        ("an open change", served(Some(old_id)).changing(APEX)),
    ] {
        let files = slot(&[(RETIRED, &old)]);
        let logs = run(&files, facts);
        assert_eq!(names(&files), [RETIRED], "{case}");
        let command = "mv -n secrets/dnssec/example/keys.retired-3.toml \
                       secrets/dnssec/example/keys.toml";
        assert!(logs.contains(command), "{case}: {logs}");
        assert_eq!(logs.lines().count(), 1, "{case}: {logs}");
        let is_own = "it is the one with which its name was last served signed";
        let is_served = ["held", "an open change"].contains(&case);
        assert_eq!(logs.contains(is_own), is_served, "{case}: {logs}");
    }
}

/// A refused file can be the one of the zone, so the line names it before another one that reads, also
/// a newer one, and gives no command for a file that nobody read. It names the other one too. Breaks:
/// the other one comes first; it is not named; the line has a command.
#[test]
fn a_refused_file_is_told_before_another_one() {
    let (own, own_id) = key(APEX);
    let (second, _) = key(APEX);
    for other in [
        None,
        Some("keys.retired-1.toml"),
        Some("keys.retired-9.toml"),
    ] {
        let mut held: Vec<(&str, &[u8])> = vec![(RETIRED, &own)];
        held.extend(other.map(|other| (other, second.as_slice())));
        let files = slot(&held);
        let before = names(&files);
        *files.fault.lock().unwrap() = Some((RETIRED, KeyFileFault::Linked));
        let logs = run(&files, Facts::default().served(APEX, Some(own_id)));
        assert!(
            logs.contains("repair it") && logs.contains(RETIRED),
            "{logs}"
        );
        assert!(!logs.contains("mv -n"), "{logs}");
        for name in ["keys.retired-1.toml", "keys.retired-9.toml"] {
            assert_eq!(logs.contains(name), other == Some(name), "{logs}");
        }
        assert_eq!(logs.lines().count(), 1, "{logs}");
        assert_eq!(names(&files), before);
    }
}

/// The key file of a name in the directory of a zone that has another name now, or whose name nothing
/// says, moves nowhere, and the line gives no command, because it would be the key file of that zone.
/// That is so for a held name and an older file too. The file of the zone beside it still gets its
/// place. Breaks: the zone of the directory is not asked, or is asked after the hold; the line has a
/// command.
#[test]
fn a_file_in_the_directory_of_another_zone_moves_nothing() {
    let (old, old_id) = key(APEX);
    let (_, third) = key(APEX);
    let served = |key| Facts::default().served(APEX, Some(key));
    for zone in [Ok("example.net"), Err("no generation holds it")] {
        for facts in [
            served(old_id),
            served(old_id).held(APEX),
            served(old_id).changing(APEX),
            served(third),
        ] {
            let files = slot(&[(RETIRED, &old)]);
            let logs = run_in(&files, facts, zone);
            assert!(
                logs.contains("not the key file of this zone") && logs.contains(APEX),
                "{logs}"
            );
            assert!(logs.contains(zone.unwrap_or_else(|problem| problem)));
            assert!(!logs.contains("mv -n"), "{logs}");
            assert_eq!(logs.lines().count(), 1, "{logs}");
            assert_eq!(names(&files), [RETIRED]);
        }
    }
    let (foreign, _) = key("example.net");
    let files = slot(&[(RETIRED, &old), ("keys.retired-9.toml", &foreign)]);
    let facts = served(old_id).served("example.net", None);
    run_in(&files, facts, Ok("EXAMPLE.com"));
    assert_eq!(names(&files), ["keys.retired-9.toml", "keys.toml"]);
}

/// A zone with a key file in place, whatever it is, and a name that nothing protects say nothing and
/// move nothing: a retired file is right there. Break: a retired file alone is a reason to act.
#[test]
fn a_retired_file_beside_no_loss_is_left_alone() {
    let (old, old_id) = key(APEX);
    let served = || Facts::default().served(APEX, Some(old_id));
    let files = slot(&[(RETIRED, &old), ("keys.toml", b"no key file")]);
    assert_eq!(run(&files, served()), "");
    assert_eq!(names(&files), [RETIRED, "keys.toml"]);
    let files = slot(&[(RETIRED, &old)]);
    let elsewhere = Facts::default().served("example.net", None);
    assert_eq!(run(&files, elsewhere), "");
    assert_eq!(run(&files, served().lost()), "");
    assert_eq!(names(&files), [RETIRED]);
}

/// A step that failed at one zone moves nothing there and leaves the next zone its turn. A node that
/// protects no name opens no key file. Breaks: end at the first fault; a fault of the disk counts as
/// a file that does not read; open the files at each start.
#[test]
fn a_step_that_failed_stops_no_other_zone() {
    let (old, old_id) = key(APEX);
    for step in ["retired", "read_retired", "put_back"] {
        let files = slot(&[(RETIRED, &old)]);
        let after = id("next");
        files.put(&after, b"");
        let keys = files.next_of(&after).with_extension("");
        std::fs::rename(&keys, keys.with_file_name(RETIRED)).unwrap();
        std::fs::write(keys.with_file_name(RETIRED), &old).unwrap();
        *files.fault.lock().unwrap() = Some((step, STEP));
        let logs = run(&files, Facts::default().served(APEX, Some(old_id)));
        assert!(
            logs.contains("the next start looks again"),
            "{step}: {logs}"
        );
        assert_eq!(names(&files), [RETIRED], "{step}");
        assert!(files.octets(&after) == Some(old.clone()), "{step}");
    }
    let mut opened = false;
    let open = || -> Result<&dyn KeyFiles, _> {
        opened = true;
        Err(STEP)
    };
    assert!(!settle(open, &Facts::default().of(), |_| Ok(name(APEX))));
    assert!(!opened);
}
