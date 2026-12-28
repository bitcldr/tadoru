//! A rollback that makes a zone again over a journal that it kept, in a process that holds the
//! serial witness: before the replay of its start, with the server stopped, and after the replay.
//! A journal that ends in a freeze lets the rollback through, as a command that makes the zone. A
//! journal that the start has not read yet, and a doubt of the freeze state, still refuse it.

use super::freeze::{example_journal, seeded_pair};
use super::generation::{kept_frozen_journal, zone_files};
use super::*;
use crate::command::witness::STOP_FREEZE_UNCERTAIN;
use crate::command::zone_files::freeze::Held;
use tadoru_core::Revision;

/// The words of the refusal of a rollback of `example-test` before the replay reads its journal.
const UNREPLAYED: &str = "zone example-test takes no rollback of its files before the replay of \
                          the start reads its journal";

/// The texts of `example-test` in the configuration root of `dir`, as the batch that makes it again.
fn example_made(dir: &tempfile::TempDir) -> Payload {
    let file = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    let text =
        |name: &str| std::fs::read_to_string(dir.path().join("config").join(file(name))).unwrap();
    Payload::Batch(
        ["zone.toml", "records.zone"]
            .into_iter()
            .map(|name| Payload::CreateFile {
                path: file(name),
                content: text(name),
            })
            .collect(),
    )
}

/// The batch that deletes the zone `id` whole.
fn deleted(id: &str) -> Payload {
    let file = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
    };
    Payload::Batch(vec![file("records.zone"), file("zone.toml")])
}

/// What `manager` answers for the files of zone `id`.
fn held(manager: &ConfigManager, id: &str) -> Held {
    manager.files_held(&zone::ZoneId::new(id).unwrap())
}

/// The revision that runs.
fn running_revision(manager: &ConfigManager) -> u64 {
    (manager.generations.current().unwrap().unwrap()).value()
}

/// Whether `live` serves zone `id` frozen.
fn frozen_in(live: &Live, id: &str) -> bool {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .is_some_and(|zone| zone.frozen().is_some())
}

/// The revisions of [`made_and_deleted`].
struct Revisions {
    /// `example-test` and `lab-test`.
    example: u64,
    /// `a-test`, `example-test` and `lab-test`.
    both: u64,
    /// `a-test` and `lab-test`.
    a: u64,
}

/// A server stopped over two zones that the running revision deleted, with their journals kept:
/// `a-test` over a journal that ends in a freeze at 5, and `example-test` over its journal of one
/// update, which ends in no freeze. Both sort so that `a-test` comes first. With the batch that
/// makes `example-test` again.
fn made_and_deleted() -> (tempfile::TempDir, Revisions, Payload) {
    let dir = seeded_pair();
    let make = example_made(&dir);
    let mut revisions = Revisions {
        example: 0,
        both: 0,
        a: 0,
    };
    offline(&dir, NOW + 60, |manager| {
        revisions.example = running_revision(manager);
        generation(manager, "a", zone_files("a-test", "a.test", 5, 9), NOW + 60);
        revisions.both = running_revision(manager);
        generation(manager, "no-example", deleted("example-test"), NOW + 61);
        revisions.a = running_revision(manager);
        generation(manager, "no-a", deleted("a-test"), NOW + 62);
    });
    kept_frozen_journal(&dir, "a-test", 5);
    (dir, revisions, make)
}

/// Before the replay of a start that holds the witness, a rollback that makes two zones meets the
/// journal of each: `a-test`, frozen, lets it through, and `example-test`, whose journal the start
/// has not read yet, refuses it, and so does a rollback that makes `example-test` alone. The
/// revision stays. In a new process, the rollback that makes `a-test` alone lands as its first
/// write, and the zone is published frozen with its journal as it was. In a third, a command that
/// makes `example-test` lands, as before. Each write under test is the first of its process, after
/// a look at what holds the files. Breaks: a journal that the start has not read let through for
/// a zone that the rollback makes; the frozen zone that comes first ending the check of the
/// rollback, which lands it.
#[test]
fn a_rollback_before_the_replay_meets_the_journal_of_each_zone_that_it_makes() {
    let (dir, revisions, make) = made_and_deleted();
    let (manager, _live, _witness, replayed) = started(&dir, NOW + 100, |manager| {
        assert!(matches!(held(manager, "a-test"), Held::Frozen(_)));
        let unread = held(manager, "example-test");
        assert!(matches!(unread, Held::Unread(_)), "{unread:?}");
        let before = running_revision(manager);
        for (name, to) in [("both", revisions.both), ("example", revisions.example)] {
            let refused = manager
                .submit(
                    crate::command::tests::command(
                        name,
                        Payload::Rollback {
                            to: Revision::new(to),
                        },
                    ),
                    UnixSeconds::new(NOW + 100),
                )
                .unwrap_err();
            assert!(
                refused.to_string().contains(UNREPLAYED),
                "{name}: {refused}"
            );
            assert_eq!(running_revision(manager), before, "{name}");
        }
    });
    replayed.unwrap();
    drop(manager);

    let journal = state_root(&dir)
        .join("zones/a-test")
        .join(zone_store::journal::FILE);
    let bytes = std::fs::read(&journal).unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |manager| {
        assert!(matches!(held(manager, "a-test"), Held::Frozen(_)));
        generation(
            manager,
            "back-a",
            Payload::Rollback {
                to: Revision::new(revisions.a),
            },
            NOW + 200,
        );
    });
    replayed.unwrap();
    assert!(frozen_in(&live, "a-test"));
    assert_eq!(std::fs::read(&journal).unwrap(), bytes);
    drop(manager);

    let (_manager, _live, _witness, replayed) = started(&dir, NOW + 300, |manager| {
        assert!(matches!(held(manager, "example-test"), Held::Unread(_)));
        generation(manager, "make-example", make, NOW + 300);
    });
    replayed.unwrap();
}

/// A doubt of the freeze state that the start cached for a zone still refuses a rollback that makes
/// the zone again after its deletion. `example-test` lost its journal with the server stopped, so
/// the start stops it `freeze-uncertain`, and its deletion in that process keeps the doubt of its
/// id. A zone in doubt refuses its own deletion, so the deletion skips the checks on a thread of
/// its own. The control: a command that makes the zone again lands, and the zone is published
/// stopped `freeze-uncertain`. Break: a doubt let through for a zone that the rollback makes.
#[test]
fn a_rollback_over_a_doubt_cached_before_the_deletion_is_refused() {
    let dir = seeded_pair();
    let make = example_made(&dir);
    std::fs::remove_file(example_journal(&dir)).unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert!(
        stop_in(&live, "example-test")
            .flatten()
            .is_some_and(|stop| stop.starts_with(STOP_FREEZE_UNCERTAIN))
    );
    let with_example = running_revision(&manager);
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::command::hand_edit::uncheck_hand_edits();
                generation(&manager, "delete", deleted("example-test"), NOW + 110);
            })
            .join()
            .unwrap()
    });
    let doubted = held(&manager, "example-test");
    assert!(matches!(doubted, Held::Doubted(_)), "{doubted:?}");
    let before = running_revision(&manager);
    let refused = manager
        .submit(
            crate::command::tests::command(
                "back",
                Payload::Rollback {
                    to: Revision::new(with_example),
                },
            ),
            UnixSeconds::new(NOW + 120),
        )
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("takes no rollback of its files while its freeze state is not certain"),
        "{refused}"
    );
    assert_eq!(running_revision(&manager), before);
    generation(&manager, "make", make, NOW + 130);
    assert!(
        stop_in(&live, "example-test")
            .flatten()
            .is_some_and(|stop| stop.starts_with(STOP_FREEZE_UNCERTAIN))
    );
}

/// The serial at H that `new-test` is frozen at.
const H: u32 = 5;

/// The last serial that `new.test` can serve before its history has no room left, from H on.
const SPENT: u32 = H + 2_147_483_647;

/// A running server that made `new-test` at H and deleted it, with a kept journal frozen at H and
/// the row of `new.test` raised to `last`, its first serial at H. The revision that held the zone.
fn kept_with_row(last: u32) -> (tempfile::TempDir, u64) {
    let (dir, manager, _live) = super::generation::running(1);
    generation(
        &manager,
        "new",
        zone_files("new-test", "new.test", H, 9),
        NOW + 10,
    );
    let made = running_revision(&manager);
    generation(&manager, "delete", deleted("new-test"), NOW + 20);
    kept_frozen_journal(&dir, "new-test", H);
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let mut row = held.rows.get(&wire("new.test")).unwrap().clone();
        assert_eq!(row.first, Serial::new(H));
        row.serial = Serial::new(last);
        held.store
            .record(&[state::WitnessWrite::Serve(row.clone())])
            .unwrap();
        held.rows.insert(row.apex.clone(), row);
    }
    (dir, made)
}

/// A rollback with the server stopped makes `new-test` again over its kept journal frozen at H, and
/// lands: with no witness, the freeze is read from the journal file, and the files of the frozen
/// zone wait outside the configuration root. The start then meets the row of its apex. At the
/// bound, with the row at H + 2^31 - 1, the start stops the zone. Nobody removed its files, and the
/// thaw after the reset of the row reads them, so the next projection writes them into the root.
/// Inside the bound, with the row at H + 100, the zone waits for a thaw with `--serial-bump`, stays
/// frozen, and its files still wait. The journal keeps its freeze through both. Breaks: the freeze
/// of a zone that the rollback makes refused, which refuses the rollback; the waits of a start
/// taken for stops, which bring the files of a frozen zone back; the files of a stopped zone that
/// wait also where nobody removed them.
#[test]
fn a_rollback_with_the_server_stopped_meets_the_witness_at_the_start() {
    for (last, bound) in [(SPENT, true), (H + 100, false)] {
        let (dir, made) = kept_with_row(last);
        let journal = state_root(&dir)
            .join("zones/new-test")
            .join(zone_store::journal::FILE);
        let bytes = std::fs::read(&journal).unwrap();
        offline(&dir, NOW + 30, |manager| {
            assert!(matches!(held(manager, "new-test"), Held::Frozen(_)));
            generation(
                manager,
                "back",
                Payload::Rollback {
                    to: Revision::new(made),
                },
                NOW + 30,
            );
        });
        let root = dir.path().join("config/zones/new-test");
        for name in ["zone.toml", "records.zone"] {
            assert!(
                !root.join(name).exists(),
                "{bound}: {name} before the start"
            );
        }
        let (manager, live, _witness, replayed) = started(&dir, NOW + 40, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "new-test").flatten().unwrap_or_default();
        let id = zone::ZoneId::new("new-test").unwrap();
        let frozen = manager.frozen.lock().unwrap().contains_key(&id);
        match bound {
            true => assert!(
                stop.contains("frozen at serial 5") && !frozen,
                "{stop} {frozen}"
            ),
            false => assert!(stop.contains("--serial-bump") && frozen, "{stop} {frozen}"),
        }
        assert_eq!(std::fs::read(&journal).unwrap(), bytes, "{bound}");
        add_zone(&manager, "other", 5, NOW + 50);
        let running = running_revision(&manager);
        for name in ["zone.toml", "records.zone"] {
            let path = std::path::Path::new("zones/new-test").join(name);
            let in_root = std::fs::read(dir.path().join("config").join(&path)).ok();
            match bound {
                true => assert_eq!(
                    in_root,
                    std::fs::read(
                        manager
                            .generations
                            .directory(Revision::new(running))
                            .join(&path)
                    )
                    .ok(),
                    "{name}"
                ),
                false => assert_eq!(in_root, None, "{name} waits"),
            }
        }
        // From then on, the files of the stopped zone wait as those of a frozen one.
        if bound {
            let meta = dir.path().join("config/zones/new-test/zone.toml");
            let edited = std::fs::read_to_string(&meta).unwrap() + "# a person\n";
            std::fs::write(&meta, &edited).unwrap();
            add_zone(&manager, "third", 5, NOW + 60);
            assert_eq!(std::fs::read_to_string(&meta).unwrap(), edited);
        }
    }
}

/// A server that a start stopped `new-test` in at the bound, after a rollback with the server stopped
/// made the zone again over its frozen journal. The server never wrote the files of the zone into the
/// configuration root since then, and they are not there.
fn stopped_at_the_bound() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, made) = kept_with_row(SPENT);
    offline(&dir, NOW + 30, |manager| {
        let to = Revision::new(made);
        generation(manager, "back", Payload::Rollback { to }, NOW + 30);
    });
    let (manager, live, _witness, replayed) = started(&dir, NOW + 40, |_| {});
    replayed.unwrap();
    let id = zone::ZoneId::new("new-test").unwrap();
    assert!(matches!(manager.files_held(&id), Held::Stopped(_)));
    assert_eq!(in_root(&dir), [None, None]);
    (dir, manager, live)
}

/// The files of `new-test` in the configuration root of `dir`.
fn in_root(dir: &tempfile::TempDir) -> [Option<String>; 2] {
    let root = dir.path().join("config/zones/new-test");
    ["zone.toml", "records.zone"].map(|name| std::fs::read_to_string(root.join(name)).ok())
}

/// A save of a file that is no file of a zone.
fn save_a_note(manager: &ConfigManager, name: &str, now: i64) {
    let note = Payload::CreateFile {
        path: format!("notes/{name}.md").into(),
        content: "x\n".into(),
    };
    generation(manager, name, note, now);
}

/// The addresses of `new-test` as `live` serves it past the serial `last`.
#[cfg(debug_assertions)]
fn addresses_past(live: &Live, last: u32) -> Vec<String> {
    assert_eq!(stop_in(live, "new-test"), Some(None));
    let serial = Serial::new(served(live, "new-test").0);
    assert!(serial.is_ahead_of(Serial::new(last)), "{serial}");
    let zones = live.snapshot().zones.clone();
    let zone = zones.iter().find(|zone| zone.id().as_str() == "new-test");
    zone.unwrap()
        .holds()
        .filter_map(|record| match &record.rdata {
            dns_proto::RData::A(address) => Some(address.to_string()),
            _ => None,
        })
        .collect()
}

/// The whole way that the stop tells: the reset, the thaw with the server stopped and a start, which
/// serves the records of the revision that the rollback took. A person can follow it at once, or after
/// a save, which writes the files into the root. Breaks: each file of a stopped zone waits, and the
/// thaw after the save finds none of them; the thaw reads the root alone, and the one with no save
/// finds none.
#[cfg(debug_assertions)]
#[test]
fn the_way_out_of_a_stop_at_the_bound_ends_with_the_records_of_the_rollback() {
    for saves in [false, true] {
        let (dir, manager, live) = stopped_at_the_bound();
        let stop = stop_in(&live, "new-test").flatten().unwrap();
        let way_out = "after the reset, run `tadoru zone thaw new-test --serial-bump` with the \
                       server still stopped, then start it";
        assert!(stop.contains(way_out), "{stop}");
        if saves {
            save_a_note(&manager, "note", NOW + 50);
        }
        assert_eq!(in_root(&dir)[0].is_some(), saves);
        drop(manager);
        ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .witness()
            .reset_witness("new.test", "uid:1000", UnixSeconds::new(NOW + 60))
            .unwrap();
        offline(&dir, NOW + 70, |manager| {
            super::thaws::thaw(manager, "new-test", NOW + 70, true).unwrap();
        });
        let (_manager, live, _moved) = super::start::a_start(&dir, NOW + 80);
        assert_eq!(addresses_past(&live, SPENT), ["192.0.2.9"], "{saves}");
        assert!(in_root(&dir).iter().all(Option::is_some), "{saves}");
    }
}

/// A server that runs with `new-test` frozen inside the bound, with its row at H + 100, after a
/// rollback with the server stopped made the zone again. Its files are not in the configuration root.
fn frozen_inside_the_bound() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, made) = kept_with_row(H + 100);
    offline(&dir, NOW + 30, |manager| {
        let to = Revision::new(made);
        generation(manager, "back", Payload::Rollback { to }, NOW + 30);
    });
    let (manager, live, _witness, replayed) = started(&dir, NOW + 40, |_| {});
    replayed.unwrap();
    let id = zone::ZoneId::new("new-test").unwrap();
    assert!(matches!(manager.files_held(&id), Held::Frozen(_)));
    assert_eq!(in_root(&dir), [None, None]);
    (dir, manager, live)
}

/// Inside the bound, the thaw that the zone waits for takes the files of the revision, in the server
/// and with it stopped. The zone serves the records of the rollback, and its files are in the root.
/// Break: the thaw reads the root alone.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_takes_the_files_of_the_revision_where_the_root_never_had_them() {
    for in_server in [true, false] {
        let (dir, manager, live) = frozen_inside_the_bound();
        match in_server {
            true => {
                super::thaws::thaw(&manager, "new-test", NOW + 50, true).unwrap();
                assert_eq!(addresses_past(&live, H + 100), ["192.0.2.9"]);
                drop(manager);
            }
            false => {
                drop(manager);
                offline(&dir, NOW + 50, |manager| {
                    super::thaws::thaw(manager, "new-test", NOW + 50, true).unwrap();
                });
            }
        }
        let (_manager, live, _moved) = super::start::a_start(&dir, NOW + 80);
        assert_eq!(addresses_past(&live, H + 100), ["192.0.2.9"], "{in_server}");
        assert!(in_root(&dir).iter().all(Option::is_some), "{in_server}");
    }
}

/// Neither a root with no directory of zones nor a plain file beside the zones is a place that the zone
/// moved to, so the thaw lands. Breaks: a directory that is not there counts as one that cannot be
/// looked at; a plain file counts as a new zone.
#[test]
fn a_thaw_takes_the_files_of_the_revision_where_no_zone_can_have_moved() {
    for has_zones in [true, false] {
        let (dir, manager, _live) = frozen_inside_the_bound();
        let zones = dir.path().join("config/zones");
        match has_zones {
            true => std::fs::write(zones.join("notes"), "x").unwrap(),
            false => std::fs::rename(&zones, dir.path().join("aside")).unwrap(),
        }
        super::thaws::thaw(&manager, "new-test", NOW + 50, true).unwrap();
        assert!(in_root(&dir).iter().all(Option::is_some), "{has_zones}");
    }
}

/// The thaw takes the files of the revision only where nothing says that a person touched them. It
/// refuses, and the zone stays frozen, where the record names a file of the zone, where the record is
/// gone or does not read, where any name is in its directory, and where a new zone can be the zone
/// moved. Once that is as before, the same thaw lands. Breaks: each of them taken for a certain
/// answer.
#[test]
fn a_thaw_refuses_where_a_person_can_have_touched_the_files() {
    type Change = fn(&std::path::Path, &std::path::Path);
    let record = crate::projected::FILE;
    let thaw = "takes no thaw";
    let cases: [(&str, &str, Change); 6] = [
        ("the record names a file", thaw, |_, state| {
            let read = crate::projected::Record::read(state).usable();
            let mut names = read.unwrap();
            names.set(std::path::Path::new("zones/new-test/hosts.zone"), b"x");
            names.write(state).unwrap();
        }),
        ("no record", thaw, |_, state| {
            std::fs::remove_file(state.join(crate::projected::FILE)).unwrap();
        }),
        ("a damaged record", thaw, |_, state| {
            std::fs::write(state.join(crate::projected::FILE), "files = 7\n").unwrap();
        }),
        ("a hidden name", thaw, |zones, _| {
            std::fs::create_dir_all(zones.join("new-test")).unwrap();
            std::fs::write(zones.join("new-test/.swp"), "").unwrap();
        }),
        (
            "an empty directory in it",
            "is a directory inside a zone",
            |zones, _| {
                std::fs::create_dir_all(zones.join("new-test/old")).unwrap();
            },
        ),
        ("a directory that looks moved", thaw, |zones, _| {
            std::fs::create_dir_all(zones.join("moved")).unwrap();
            std::fs::write(zones.join("moved/zone.toml"), "name = \"moved.test\"\n").unwrap();
        }),
    ];
    for (case, says, change) in cases {
        let (dir, manager, _live) = frozen_inside_the_bound();
        let (zones, state) = (dir.path().join("config/zones"), state_root(&dir));
        let kept = std::fs::read(state.join(record)).unwrap();
        change(&zones, &state);
        let refused = super::thaws::thaw(&manager, "new-test", NOW + 50, true);
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains(says), "{case}: {refused}");
        let id = zone::ZoneId::new("new-test").unwrap();
        let held = manager.files_held(&id);
        assert!(matches!(held, Held::Frozen(_)), "{case}: {held:?}");

        std::fs::write(state.join(record), kept).unwrap();
        for name in ["new-test", "moved"] {
            let _ = std::fs::remove_dir_all(zones.join(name));
        }
        let landed = super::thaws::thaw(&manager, "new-test", NOW + 60, true);
        assert!(landed.is_ok(), "{case}: {landed:?}");
    }
}

/// Only a record that reads says that the server never wrote a file. Where the record is gone, or does
/// not read, the files of the stopped zone wait, at each save, and no save makes a record that says
/// so. Break: an unread record counts as one that names no file.
#[test]
fn a_file_of_a_stopped_zone_waits_where_the_record_does_not_read() {
    for damaged in [false, true] {
        let (dir, manager, _live) = stopped_at_the_bound();
        let record = state_root(&dir).join(crate::projected::FILE);
        match damaged {
            true => std::fs::write(&record, "files = 7\n").unwrap(),
            false => std::fs::remove_file(&record).unwrap(),
        }
        for (name, now) in [("first", NOW + 50), ("second", NOW + 60)] {
            save_a_note(&manager, name, now);
            assert_eq!(in_root(&dir), [None, None], "{damaged} {name}");
            let usable = crate::projected::Record::read(&state_root(&dir)).usable();
            assert!(usable.is_none(), "{damaged} {name}");
        }
    }
}

/// Once the server wrote the files, a directory that a person removes stays away, and so does one
/// file. Break: each file that is not there comes back.
#[test]
fn a_removed_file_of_a_stopped_zone_does_not_come_back() {
    let (dir, manager, _live) = stopped_at_the_bound();
    save_a_note(&manager, "first", NOW + 50);
    let [meta, records] = in_root(&dir);
    assert!(meta.is_some() && records.is_some());
    let root = dir.path().join("config/zones/new-test");
    std::fs::remove_file(root.join("records.zone")).unwrap();
    save_a_note(&manager, "second", NOW + 60);
    assert_eq!(in_root(&dir), [meta, None]);
    std::fs::remove_dir_all(&root).unwrap();
    save_a_note(&manager, "third", NOW + 70);
    assert_eq!(in_root(&dir), [None, None]);
}
