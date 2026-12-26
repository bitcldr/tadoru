//! The word of a freeze, a thaw, a checkpoint, a convert and a rollback, for a zone that takes
//! updates. Each refused case has a twin that passes.

use tadoru_core::rights::{Authority, Level, Rights, Section, Touched};

use super::convert::{convert_of, learned};
use super::*;
use crate::command::zone_files::thaw::ThawSerial;
use crate::command::{Checkpointed, Freeze, Thaw};

fn account(sections: &[(Section, Level)], zones: &[(&str, Level)]) -> Authority {
    let mut rights = Rights::default();
    for (section, level) in sections {
        rights.add(&Rights::on_section(*section, *level).unwrap());
    }
    for (zone, level) in zones {
        let apex = dns_proto::Name::from_text(zone).unwrap();
        rights.add(&Rights::on_zone(apex, *level));
    }
    Authority::Account {
        rights,
        proved: false,
        read: std::time::Instant::now(),
    }
}

fn own(level: Level) -> Authority {
    account(&[], &[("example.test", level)])
}

fn other() -> Authority {
    account(&[], &[("other.test", Level::Delete)])
}

fn example(level: Level) -> Touched {
    Touched::Zone(dns_proto::Name::from_text("example.test").unwrap(), level)
}

fn by(authority: Authority) -> crate::command::By {
    (
        crate::command::tests::by_hand(),
        authority,
        tadoru_core::Acting::server(),
    )
}

fn at(now: i64) -> UnixSeconds {
    UnixSeconds::new(now)
}

/// The journal, the revision, and the count of the rows, which a refused command leaves alone.
fn state_of(
    dir: &tempfile::TempDir,
    manager: &ConfigManager,
) -> (Vec<u8>, Option<Revision>, usize) {
    (
        std::fs::read(journal(dir)).unwrap_or_default(),
        manager.generations.current().unwrap(),
        manager.audit(at(0), 1000).unwrap().len(),
    )
}

#[track_caller]
fn lacks<T: std::fmt::Debug>(result: Result<T, CommandError>, wanted: &Touched) {
    match result {
        Err(CommandError::NotAllowed { missing }) => assert_eq!(missing, *wanted),
        other => panic!("a refusal for a right, and not {other:?}"),
    }
}

/// A freeze, a checkpoint and a thaw ask for the zone before anything, with a key and without, and
/// a refusal is kept under no key. The answer of a key goes to nobody who lost the right. Break: ask
/// after the first refusal that a key keeps, or in one of the ways alone.
#[test]
fn a_change_of_the_state_of_a_zone_asks_for_the_zone_first() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let zone = example_test();
    let zones = || manager.zones();
    let modify = example(Level::Modify);
    let as_written = ThawSerial::AsWritten;

    let before = state_of(&dir, &manager);
    lacks(
        zones().freeze(&zone, id("f0"), by(other()), at(300)),
        &modify,
    );
    lacks(
        zones().freeze_keyed(&zone, id("f"), by(other()), at(300)),
        &modify,
    );
    lacks(zones().checkpoint(&zone, by(other()), at(300)), &modify);
    lacks(
        zones().checkpoint_named(&zone, id("c0"), by(other()), at(300)),
        &modify,
    );
    lacks(
        zones().checkpoint_keyed(&zone, id("c"), by(other()), at(300)),
        &modify,
    );
    // The zone is not frozen, which a thaw with a key keeps, and this caller must not hear.
    lacks(
        zones().thaw(&zone, id("t0"), by(other()), at(300), as_written),
        &modify,
    );
    lacks(
        zones().thaw_keyed(&zone, id("t"), by(other()), at(300), as_written),
        &modify,
    );
    // A level too low.
    lacks(
        zones().freeze(&zone, id("f0"), by(own(Level::View)), at(300)),
        &modify,
    );
    assert_eq!(state_of(&dir, &manager), before);

    let made = zones().checkpoint_keyed(&zone, id("c"), by(own(Level::Modify)), at(310));
    assert!(matches!(made.unwrap().checkpointed, Checkpointed::Made(_)));
    let frozen = zones().freeze_keyed(&zone, id("f"), by(own(Level::Modify)), at(320));
    assert!(matches!(frozen, Ok(Freeze::Made(_))), "{frozen:?}");
    let thawed = zones().thaw_keyed(&zone, id("t"), by(own(Level::Modify)), at(330), as_written);
    assert!(matches!(thawed, Ok(Thaw::Made(_))), "{thawed:?}");

    lacks(
        zones().checkpoint_keyed(&zone, id("c"), by(other()), at(340)),
        &modify,
    );
    for name in ["c", "f", "t"] {
        lacks(
            manager.zones().command_of(&id(name), &zone, &by(other())),
            &modify,
        );
        let row = manager
            .zones()
            .command_of(&id(name), &zone, &by(own(Level::Modify)));
        assert!(row.unwrap().is_some(), "{name}");
    }
}

/// A zone that is stopped refuses a freeze at once, before the queue of its updates closes. A caller
/// without the right hears nothing of that. Break: ask after the first hold of the lock alone.
#[test]
fn a_freeze_of_a_stopped_zone_asks_for_the_zone_first() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    manager.locked_for_tests(|locked| {
        let why = Arc::from("a test");
        locked.zone_book().stop_for_tests(example_test(), why);
    });
    let zone = example_test();
    let freeze = |word| {
        manager
            .zones()
            .freeze_keyed(&zone, id("f"), by(word), at(300))
    };
    let before = state_of(&dir, &manager);
    lacks(freeze(other()), &example(Level::Modify));
    assert_eq!(state_of(&dir, &manager), before);
    let stopped = freeze(own(Level::Modify)).unwrap_err().to_string();
    assert!(stopped.contains("the zone is stopped"), "{stopped}");
}

/// A freeze, a checkpoint and a thaw whose rights are 20 seconds old are refused, with a key and without,
/// and the same key lands with the rights of now. A repeat of a checkpoint that landed gets its first
/// answer. Break: compare on one of the ways alone, or before the row of the key.
#[test]
fn a_change_of_the_state_of_a_zone_can_come_too_late() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let (zone, zones) = (example_test(), manager.zones());
    let old = || {
        let Authority::Account { rights, proved, .. } = own(Level::Modify) else {
            panic!("the word of an account");
        };
        let age = std::time::Duration::from_secs(20);
        let read = std::time::Instant::now().checked_sub(age).unwrap();
        by(Authority::Account {
            rights,
            proved,
            read,
        })
    };
    let as_written = ThawSerial::AsWritten;
    let before = state_of(&dir, &manager);
    for refused in [
        zones.freeze(&zone, id("f0"), old(), at(300)).err(),
        zones.freeze_keyed(&zone, id("f"), old(), at(300)).err(),
        zones.checkpoint(&zone, old(), at(300)).err(),
        zones.checkpoint_keyed(&zone, id("c"), old(), at(300)).err(),
        zones
            .thaw(&zone, id("t0"), old(), at(300), as_written)
            .err(),
        zones
            .thaw_keyed(&zone, id("t"), old(), at(300), as_written)
            .err(),
    ] {
        assert!(
            matches!(refused, Some(CommandError::TooLate)),
            "{refused:?}"
        );
    }
    assert_eq!(state_of(&dir, &manager), before);
    let now = || by(own(Level::Modify));
    let made = zones
        .checkpoint_keyed(&zone, id("c"), now(), at(310))
        .unwrap();
    let again = zones
        .checkpoint_keyed(&zone, id("c"), old(), at(315))
        .unwrap();
    let (Checkpointed::Made(made), Checkpointed::Made(again)) =
        (made.checkpointed, again.checkpointed)
    else {
        panic!("a checkpoint and its repeat");
    };
    assert_eq!(made.revision, again.revision);
    let frozen = zones.freeze_keyed(&zone, id("f"), now(), at(320));
    assert!(matches!(frozen, Ok(Freeze::Made(_))), "{frozen:?}");
    let thawed = zones.thaw_keyed(&zone, id("t"), now(), at(330), as_written);
    assert!(matches!(thawed, Ok(Thaw::Made(_))), "{thawed:?}");
}

/// A freeze that comes too late closes no queue of updates. One whose rights get too old between its two
/// locks opens the queue again and leaves the zone as it was. Break: leave out the first comparison or
/// the second.
#[test]
fn a_late_freeze_leaves_the_queue_open() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let (shut, opened) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (dir, manager, _live) = serving_with({
        let (shut, opened) = (Arc::clone(&shut), Arc::clone(&opened));
        move |manager| {
            manager.with_updates_waiting(Box::new(Queue {
                waiting: Box::new(|_: &zone::ZoneId| 0),
                longest: Box::new(|_: &zone::ZoneId| std::time::Duration::ZERO),
                close: Box::new(move |_: &zone::ZoneId| {
                    shut.fetch_add(1, SeqCst);
                }),
                open: Box::new(move |_: &zone::ZoneId| {
                    opened.fetch_add(1, SeqCst);
                }),
            }))
        }
    });
    let aged = |seconds| {
        let Authority::Account { rights, proved, .. } = own(Level::Modify) else {
            panic!("the word of an account");
        };
        let age = std::time::Duration::from_secs(seconds);
        by(Authority::Account {
            rights,
            proved,
            read: std::time::Instant::now().checked_sub(age).unwrap(),
        })
    };
    let (zone, zones) = (example_test(), manager.zones());
    let before = state_of(&dir, &manager);
    let late = |seconds| {
        let refused = zones.freeze_keyed(&zone, id("f"), aged(seconds), at(300));
        assert!(matches!(refused, Err(CommandError::TooLate)), "{refused:?}");
        assert_eq!(state_of(&dir, &manager), before);
    };
    late(20);
    assert_eq!((shut.load(SeqCst), opened.load(SeqCst)), (0, 0));
    crate::command::zone_files::freeze::BETWEEN_LOCKS.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_: &ConfigManager| {
            std::thread::sleep(std::time::Duration::from_millis(2100));
        }));
    });
    late(18);
    assert_eq!((shut.load(SeqCst), opened.load(SeqCst)), (1, 1));
    let frozen = zones.freeze_keyed(&zone, id("f"), aged(0), at(320));
    assert!(matches!(frozen, Ok(Freeze::Made(_))), "{frozen:?}");
}

/// The pointer names a revision that was not published, in which the id has another name. A checkpoint
/// reads the files of that revision, so the name in the snapshot is not enough. Break: ask the snapshot
/// alone.
#[test]
fn a_checkpoint_between_two_revisions_takes_the_section() {
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, live) = serving();
    let before = live.snapshot();
    let renamed = |file: &str, text: &str| {
        let path = format!("zones/example-test/{file}");
        crate::command::tests::replace(&path, &text.replace("example.test", "other.test"))
    };
    let files = vec![
        renamed("zone.toml", ZONE_META),
        renamed("records.zone", ZONE_RECORDS),
    ];
    generation(&manager, "rename", Payload::Batch(files), 200);
    // As after a publish that failed: the revision before serves.
    live.publish((*before).clone());
    let (zone, zones) = (example_test(), manager.zones());
    let section = Touched::Section(Section::Zones, Level::Modify);
    let at_start = state_of(&dir, &manager);
    lacks(
        zones.checkpoint(&zone, by(own(Level::Modify)), at(300)),
        &section,
    );
    lacks(
        zones.freeze(&zone, id("f"), by(own(Level::Modify)), at(300)),
        &section,
    );
    assert_eq!(state_of(&dir, &manager), at_start);
    // The lists of the revision that is not published can lie in the zone.
    let zones_alone = account(&[(Section::Zones, Level::Modify)], &[]);
    let lists = Touched::Section(Section::Blocking, Level::Modify);
    lacks(zones.checkpoint(&zone, by(zones_alone), at(300)), &lists);
    let all = account(
        &[
            (Section::Zones, Level::Modify),
            (Section::Blocking, Level::Modify),
        ],
        &[],
    );
    let sent = zones.checkpoint(&zone, by(all), at(300));
    assert!(
        !matches!(sent, Err(CommandError::NotAllowed { .. })),
        "{sent:?}"
    );
}

/// A thaw brings the files that a person wrote into the server. Their settings and a new name are
/// asked for before their serial is judged, because a key keeps that refusal. Break: ask in the
/// applier alone.
#[test]
fn a_thaw_asks_for_the_settings_that_it_brings() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let zone_dir = dir.path().join("config/zones/example-test");
    let renamed = |name: &str| ZONE_META.replace("example.test", name);
    std::fs::write(zone_dir.join("zone.toml"), renamed("other.test")).unwrap();
    // The serial is behind the freeze, which a thaw refuses in words that a key keeps.
    let records = ZONE_RECORDS.replace("example.test", "other.test");
    std::fs::write(zone_dir.join("records.zone"), &records).unwrap();
    let thaw = |name: &str, word: Authority| {
        manager.zones().thaw_keyed(
            &example_test(),
            id(name),
            by(word),
            at(400),
            ThawSerial::AsWritten,
        )
    };
    let before = state_of(&dir, &manager);
    let section = Touched::Section(Section::Zones, Level::Modify);
    lacks(thaw("t1", own(Level::Delete)), &section);
    let settings = account(&[(Section::Zones, Level::Modify)], &[]);
    lacks(thaw("t1", settings), &example(Level::Delete));
    assert_eq!(state_of(&dir, &manager), before);

    let next = frozen.serial.plus(1);
    let forward = records.replace("( 1 3600", &format!("( {next} 3600"));
    std::fs::write(zone_dir.join("records.zone"), forward).unwrap();
    let both = account(
        &[(Section::Zones, Level::Modify)],
        &[("example.test", Level::Delete)],
    );
    let thawed = thaw("t1", both.clone());
    assert!(matches!(thawed, Ok(Thaw::Made(_))), "{thawed:?}");
    // The answer of the key goes to a caller who has the rights that the thaw took, and not to one who
    // can change the zone by its name of now.
    let settings = account(&[(Section::Zones, Level::Modify)], &[]);
    let row = |word| {
        manager
            .zones()
            .command_of(&id("t1"), &example_test(), &by(word))
    };
    lacks(row(settings.clone()), &example(Level::Delete));
    assert!(row(both).unwrap().is_some());
    // The files of the thaw go with time, and its record stays. Nobody can read the names then, and the
    // zone that was renamed takes the right to delete still.
    for count in 0..14 {
        let text = format!("# {count}\n");
        let later = crate::command::tests::replace("clients.toml", &text);
        generation(&manager, &format!("later-{count}"), later, 500 + count);
    }
    lacks(
        row(settings),
        &Touched::Section(Section::Zones, Level::Delete),
    );
    // The lists of that time went too, so the zone can have been one of them.
    let highest = [
        (Section::Zones, Level::Delete),
        (Section::Blocking, Level::Modify),
    ];
    assert!(row(account(&highest, &[])).unwrap().is_some());
}

/// A rollback takes the mark from the journal of a zone though no file of the zone differs, so it
/// touches the zone: with a journal that the running revision marks, and with one that was made
/// after it. Break: compare the files alone.
#[test]
fn a_rollback_touches_each_zone_that_has_a_journal() {
    for journal_first in [true, false] {
        let (dir, manager, _live) = serving();
        let first = manager.generations.current().unwrap().unwrap();
        let server = || crate::command::tests::replace("server.toml", "max_retries = 7\n");
        if journal_first {
            update_n(&manager, 0, 200);
        }
        generation(&manager, "server", server(), 210);
        if !journal_first {
            update_n(&manager, 0, 220);
        }
        let running = manager.generations.current().unwrap().unwrap();
        let zone_files = |revision| {
            let mut files = manager.files_of(revision).unwrap();
            files.retain(|path, _| path.starts_with("zones"));
            files
        };
        assert_eq!(zone_files(first), zone_files(running));
        let back = |name: &str, word| Command {
            authority: word,
            ..crate::command::tests::command(name, Payload::Rollback { to: first })
        };
        let resolver = (Section::Resolver, Level::Modify);
        let before = state_of(&dir, &manager);
        lacks(
            manager.submit(back("back", account(&[resolver], &[])), at(300)),
            &example(Level::Modify),
        );
        assert_eq!(state_of(&dir, &manager), before);
        let both = account(&[resolver], &[("example.test", Level::Modify)]);
        manager.submit(back("back", both.clone()), at(300)).unwrap();
        // The answer of the key, after the right on the zone went and before.
        lacks(
            manager.submit(back("back", account(&[resolver], &[])), at(310)),
            &example(Level::Modify),
        );
        let again = manager.submit(back("back", both.clone()), at(310));
        assert!(
            matches!(again, Err(CommandError::AlreadyApplied(_))),
            "{again:?}"
        );
        // The next rollback starts from a revision that lists the zone already. Its answer takes the
        // right on the zone as the rollback did.
        generation(&manager, "server-2", server(), 320);
        manager.submit(back("back-2", both), at(330)).unwrap();
        lacks(
            manager.repeat_of(&back("back-2", account(&[resolver], &[]))),
            &example(Level::Modify),
        );
    }
}

/// The same where not even the serial of the zone moves, so the files of the rollback are those that
/// run: a journal that holds a freeze and a thaw and no change, which the running revision marks, and one
/// that a freeze made after that revision, which the ledger alone knows. Break: compare the files alone,
/// or look at the marks of the record alone.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_touches_a_journal_that_changed_no_record() {
    for thawed in [true, false] {
        let (dir, manager, _live) = serving();
        let first = manager.generations.current().unwrap().unwrap();
        let server = crate::command::tests::replace("server.toml", "max_retries = 7\n");
        generation(&manager, "server", server, 200);
        let (zone, zones) = (example_test(), manager.zones());
        let frozen = zones.freeze(&zone, id("f"), by(own(Level::Modify)), at(210));
        assert!(matches!(frozen, Ok(Freeze::Made(_))), "{frozen:?}");
        if thawed {
            let word = by(own(Level::Modify));
            let thawed = zones.thaw(&zone, id("t"), word, at(220), ThawSerial::AsWritten);
            assert!(matches!(thawed, Ok(Thaw::Made(_))), "{thawed:?}");
        }
        let running = manager.generations.current().unwrap().unwrap();
        let marked = !marks_of(&manager, running.value()).zones.is_empty();
        assert_eq!(marked, thawed);
        let back = |word| Command {
            authority: word,
            ..crate::command::tests::command("back", Payload::Rollback { to: first })
        };
        let resolver = (Section::Resolver, Level::Modify);
        let before = state_of(&dir, &manager);
        lacks(
            manager.submit(back(account(&[resolver], &[])), at(300)),
            &example(Level::Modify),
        );
        assert_eq!(state_of(&dir, &manager), before);
        let both = account(&[resolver], &[("example.test", Level::Modify)]);
        manager.submit(back(both), at(300)).unwrap();
    }
}

/// A source of the block lists can read the records of a zone. A checkpoint writes them, alone or in
/// a freeze, so it takes the right on the lists too. Break: ask for the zone alone.
#[test]
fn a_zone_that_a_list_reads_takes_both_rights() {
    let (dir, manager, _live) = serving();
    let source = "[[source]]\nid = \"own\"\npath = \"zones/example-test/records.zone\"\n";
    let named = manager.submit(
        crate::command::tests::command(
            "source",
            crate::command::tests::replace("blocking.toml", source),
        ),
        at(150),
    );
    named.unwrap();
    update_n(&manager, 0, 200);
    let lists = Touched::Section(Section::Blocking, Level::Modify);
    let before = state_of(&dir, &manager);
    let word = || by(own(Level::Modify));
    let zone = example_test();
    lacks(
        manager.zones().freeze(&zone, id("f"), word(), at(300)),
        &lists,
    );
    lacks(manager.zones().checkpoint(&zone, word(), at(300)), &lists);
    assert_eq!(state_of(&dir, &manager), before);
    let both = account(
        &[(Section::Blocking, Level::Modify)],
        &[("example.test", Level::Modify)],
    );
    let frozen = manager.zones().freeze(&zone, id("f"), by(both), at(310));
    assert!(matches!(frozen, Ok(Freeze::Made(_))), "{frozen:?}");
}

/// A convert changes the settings of a zone, and its name stays, under a new id too. Break: ask for
/// a deletion, or for the zone alone.
#[test]
fn a_convert_takes_the_section_and_no_deletion() {
    for to in [None, Some("example-two")] {
        let (_dir, manager, _live) = serving();
        let convert = |name: &str, word| Command {
            authority: word,
            ..crate::command::tests::command(name, convert_of(&manager, learned(), to))
        };
        let section = Touched::Section(Section::Zones, Level::Modify);
        lacks(
            manager.submit(convert("own", own(Level::Delete)), at(200)),
            &section,
        );
        let settings = account(&[(Section::Zones, Level::Modify)], &[]);
        manager
            .submit(convert("settings", settings), at(200))
            .unwrap();
    }
}
