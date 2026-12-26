//! A change of keys takes no private key away: a key file can be its only copy.

use super::*;

/// A key file that a person put in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Theirs {
    /// It reads, with another key.
    Foreign,
    /// It does not read.
    Damaged,
}

impl Theirs {
    fn octets(self) -> Vec<u8> {
        match self {
            Self::Foreign => octets_of(&new_file(APEX, 4)),
            Self::Damaged => b"no key file, and maybe a part of one".to_vec(),
        }
    }
}

/// How many files have these octets.
fn copies(keys: &Store, octets: &[u8]) -> usize {
    let names = keys.names().into_iter();
    names
        .filter(|name| keys.octets(name).as_deref() == Some(octets))
        .count()
}

/// A change that does not name the key file in place is refused, with no row, and says how to keep the
/// file. The same change with the name keeps its octets, also over a start. That holds in a hold and
/// outside one, for the file of the zone, for another one, and for one that does not read.
/// Breaks: the new file goes over the one in place. Only a file that reads is asked for.
#[test]
fn a_change_keeps_each_key_file_that_was_in_place() {
    for (holds, theirs) in [
        (false, None),
        (true, None),
        (true, Some(Theirs::Foreign)),
        (true, Some(Theirs::Damaged)),
    ] {
        let case = format!("{holds}, {theirs:?}");
        let zone = Zoned::new();
        drop(zone.start());
        if holds {
            hold(&zone.disk.dir, APEX);
        }
        if let Some(theirs) = theirs {
            zone.keys.put(CURRENT, theirs.octets());
        }
        let server = zone.start();
        let (old, serves) = (zone.keys.octets(CURRENT).unwrap(), server.serves());
        let mut make = |base: &KeyBase<'_>| Ok(new_file(APEX, base.revision));
        let ask = ("a new key", None);
        let refused = server.change_as_asked("k", ask, &mut |_| Ok(()), &mut make);
        let says = refused.unwrap_err().to_string();
        assert!(says.contains("under another name"), "{case}: {says}");
        assert!(!server.has_row("k"), "{case}");
        assert_eq!(zone.keys.names(), [CURRENT], "{case}");
        assert!(zone.keys.octets(CURRENT).as_ref() == Some(&old), "{case}");
        assert_eq!(server.serves(), serves, "{case}");

        let done = server.change("k").unwrap();
        assert_eq!(done.serial.is_none(), holds, "{case}");
        let retired = KeysRow::of(&server.row("k")).unwrap().retired.unwrap();
        for server in [Some(server), None] {
            drop(server.unwrap_or_else(|| zone.start()));
            assert_eq!(zone.keys.identity(CURRENT), Some(done.key), "{case}");
            assert!(zone.keys.octets(&retired).as_ref() == Some(&old), "{case}");
            zone.is_clean(&case);
        }
    }
}

/// Between the decision and the two renames another key file comes in place: before the look of the walk,
/// after it, and after the first rename. No step takes it away, also where a start goes on with the change: the change fails, and each file that was there is there.
/// Breaks: the walk retires what it finds. The new file goes over what is in place.
#[test]
fn a_key_file_that_comes_after_the_decision_stays() {
    for theirs in [Theirs::Foreign, Theirs::Damaged] {
        for step in ["retire", "commit", "look", "retired"] {
            for restarts in [false, true] {
                if restarts && matches!(step, "look" | "retired") {
                    continue;
                }
                let case = format!("{theirs:?}, {step}, {restarts}");
                let zone = Zoned::new();
                let mut server = zone.start();
                let old = zone.keys.octets(CURRENT).unwrap();
                let file = theirs.octets();
                if restarts {
                    zone.keys.fail(step, STEP, usize::MAX);
                    assert!(is_open(&server.change("k")), "{case}");
                    drop(server);
                    zone.keys.put(CURRENT, file.clone());
                    zone.keys.heal();
                    server = zone.start();
                } else {
                    let (keys, file) = (zone.keys.clone(), file.clone());
                    let mut put = Some(move || keys.put(CURRENT, file));
                    if step != "look" {
                        zone.keys.before(step, put.take().unwrap());
                    }
                    let done = server.change_by("k", ("a new key", None), &mut |base| {
                        if let Some(put) = put.take() {
                            // The last call of the look of the walk, after it read the file in place.
                            zone.keys.before("next", put);
                        }
                        Ok(new_file(APEX, base.revision))
                    });
                    assert!(done.is_err(), "{case}");
                }
                server.settle();
                assert_eq!(server.state("k"), CommandState::Failed, "{case}");
                assert!(!zone.disk.is_open(), "{case}");
                assert!(zone.keys.octets(CURRENT).as_ref() == Some(&file), "{case}");
                // The person took the old file away before the first rename, and else it has its name.
                assert_eq!(
                    copies(&zone.keys, &old),
                    usize::from(matches!(step, "commit" | "retired")),
                    "{case}"
                );
                drop(server);
                drop(zone.start());
                assert!(zone.keys.octets(CURRENT) == Some(file), "{case}");
                assert_eq!(
                    copies(&zone.keys, &old),
                    usize::from(matches!(step, "commit" | "retired")),
                    "{case}"
                );
            }
        }
    }
}

/// The next file of a rollover: the keys that `octets` has, in the states of `states`, and new keys for
/// the states that are left. `None` leaves a key out.
fn stepped(octets: &[u8], revision: u64, states: &[Option<RolloverState>]) -> KeyFile {
    let apex = Name::from_text(APEX).unwrap();
    let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
    let read = KeyFile::read_from(&apex, &mut { octets }).unwrap();
    let mut old = read.into_keys().into_iter();
    let mut keys = Vec::new();
    for state in states {
        match (old.next(), state) {
            (Some(key), Some(state)) => keys.push(key.with_state(*state)),
            (None, Some(state)) => {
                keys.push(StoredKey::generate(algorithm, KeyRole::Csk, *state).unwrap());
            }
            (_, None) => {}
        }
    }
    KeyFile::new(revision, &apex, algorithm.into(), KeyMode::Csk, keys).unwrap()
}

/// A step of a rollover that adds a key or changes a state goes over the file in place and leaves no
/// copy. A step that changes nothing that is served is refused outside a hold, for that reason. The
/// step that takes a key out needs the retired name. A caller that names the file gets the
/// copy in each case. All that holds in a hold too, and for a save.
/// Breaks: each change needs a name. A change with fewer keys needs none.
#[test]
fn a_file_with_each_key_of_the_old_one_needs_no_copy() {
    use RolloverState::{Active, Incoming};
    for holds in [false, true] {
        let zone = Zoned::new();
        if holds {
            hold(&zone.disk.dir, APEX);
        }
        let server = zone.start();
        let steps: [(&str, &[_], bool); 3] = [
            ("add", &[Some(Active), Some(Incoming)], true),
            ("states", &[Some(Incoming), Some(Active)], holds),
            ("drop", &[None, Some(Active)], false),
        ];
        for (step, states, takes_none) in steps {
            let case = format!("{holds}, {step}");
            let (old, before) = (zone.keys.octets(CURRENT).unwrap(), zone.keys.names());
            let mut make = |base: &KeyBase<'_>| Ok(stepped(&old, base.revision, states));
            let done = server.change_as_asked(step, (step, None), &mut |_| Ok(()), &mut make);
            assert_eq!(done.is_ok(), takes_none, "{case}");
            assert_eq!(zone.keys.names(), before, "{case}");
            if let Ok(done) = &done {
                assert_eq!(zone.keys.identity(CURRENT), Some(done.key), "{case}");
                assert_eq!(done.serial.is_none(), holds, "{case}");
                continue;
            }
            assert!(!server.has_row(step), "{case}");
            let says = done.unwrap_err().to_string();
            let word = match step {
                "states" => "change nothing that is served",
                _ => "under another name",
            };
            assert!(says.contains(word), "{case}: {says}");
            assert!(zone.keys.octets(CURRENT).as_ref() == Some(&old), "{case}");
            if step == "states" {
                continue;
            }
            let named = zone.keys.identity(CURRENT);
            server.change_by("named", (step, named), &mut make).unwrap();
            assert_eq!(copies(&zone.keys, &old), 1, "{case}");
        }
        let old = zone.keys.octets(CURRENT).unwrap();
        let named = zone.keys.identity(CURRENT);
        let states = [Some(Active), Some(Incoming)];
        let mut make = |base: &KeyBase<'_>| Ok(stepped(&old, base.revision, &states));
        server
            .change_by("kept", ("kept", named), &mut make)
            .unwrap();
        assert_eq!(copies(&zone.keys, &old), 1, "{holds}");
    }
}

/// A file with each key of the old one is decided with no copy, and then another file comes in place.
/// It stays, in the process and where a start goes on with the change.
/// Break: the new file goes over what is in place.
#[test]
fn a_change_with_no_copy_goes_over_the_decided_file_alone() {
    use RolloverState::{Active, Incoming};
    for theirs in [Theirs::Foreign, Theirs::Damaged] {
        for (restarts, at) in [(false, "commit"), (false, "next"), (true, "commit")] {
            let case = format!("{theirs:?}, {restarts}, {at}");
            let zone = Zoned::new();
            let mut server = zone.start();
            let old = zone.keys.octets(CURRENT).unwrap();
            let file = theirs.octets();
            let mut put = (!restarts).then(|| {
                let (keys, file) = (zone.keys.clone(), file.clone());
                move || keys.put(CURRENT, file)
            });
            let mut make = |base: &KeyBase<'_>| {
                if let Some(put) = put.take() {
                    zone.keys.before(at, put);
                }
                Ok(stepped(
                    &old,
                    base.revision,
                    &[Some(Active), Some(Incoming)],
                ))
            };
            if restarts {
                zone.keys.fail("commit", STEP, usize::MAX);
            }
            let done = server.change_as_asked("k", ("add", None), &mut |_| Ok(()), &mut make);
            assert!(done.is_err(), "{case}");
            if restarts {
                assert!(is_open(&done), "{case}");
                drop(server);
                zone.keys.put(CURRENT, file.clone());
                zone.keys.heal();
                server = zone.start();
            }
            server.settle();
            assert_eq!(server.state("k"), CommandState::Failed, "{case}");
            assert!(!zone.disk.is_open(), "{case}");
            assert!(zone.keys.octets(CURRENT) == Some(file), "{case}");
        }
    }
}

/// A change fails beside a damaged file that a person put in place, and that file goes. The key file of
/// the last version stayed under its retired name, so the next start gives it its place again, and the
/// zone is signed with it.
/// Break: the start looks at no retired file.
#[test]
fn a_start_brings_the_kept_key_file_back() {
    let zone = Zoned::new();
    let old = zone.keys.octets(CURRENT).unwrap();
    let server = zone.start();
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_open(&server.change("k")));
    zone.keys.put(CURRENT, Theirs::Damaged.octets());
    zone.keys.heal();
    server.settle();
    assert_eq!(server.state("k"), CommandState::Failed);
    drop(server);
    zone.keys.take(CURRENT);
    assert_eq!(copies(&zone.keys, &old), 1);
    let server = zone.start();
    assert!(zone.keys.octets(CURRENT) == Some(old));
    assert_eq!(server.serves(), Ok(zone.serial));
    let renewed = server.renew(T0 + 12 * DAY);
    assert!(
        matches!(renewed, crate::command::Renewed::Moved { .. }),
        "{renewed:?}"
    );
    assert_eq!(zone.served_key(), Some(zone.from));
}
