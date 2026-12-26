//! The key `record_expiry` judged at the head of its zone, the files with the journal replayed.
//! Most tests write a frame of notes alone into the journal by hand with `Transaction::change`, as
//! `notes_chains` does. The tests at the end write their notes through the change of records of
//! config.

#[cfg(debug_assertions)]
use super::aging_chains::checkpointed_text;
#[cfg(debug_assertions)]
use super::aging_chains::frames_of;
use super::aging_chains::{files, host};
#[cfg(debug_assertions)]
use dns_proto::Serial;
// The writer of a journal by hand is a hook of a build with debug assertions alone.
#[cfg(debug_assertions)]
use super::aging_chains::rewrite;
use super::*;
use settings::error::Rule;
#[cfg(debug_assertions)]
use zone::journal::Noted;

/// 2027-01-15T08:00:00Z, the time of the checks of these tests.
const NOW: i64 = 1_800_000_000;

/// The `zone.toml` of `example.test` with `record_expiry` set to `on`, before its update rules.
fn meta(on: bool) -> String {
    ZONE_META.replacen(
        "kind = \"primary\"\n",
        &format!("kind = \"primary\"\nrecord_expiry = {on}\n"),
        1,
    )
}

/// The `zone.toml` of `example.test` with `record_expiry` set to `on`, and no update rule, so a
/// revision can change its records.
fn static_meta(on: bool) -> String {
    format!("name = \"example.test\"\nkind = \"primary\"\nrecord_expiry = {on}\n")
}

/// The records of `example.test` with `www` at 60, whose comment opens with `;expires=` and the
/// time `mark`, and `web` with a comment of its own.
fn records(mark: &str) -> String {
    format!(
        "{ZONE_RECORDS}www 60 IN A 192.0.2.80 ;expires={mark} the web\n\
         web IN A 192.0.2.81 ; the old site\n"
    )
}

/// The command that sets `record_expiry` of `example.test` to `value`, as a `PATCH` does.
fn turn(name: &str, value: &str) -> crate::command::Command {
    crate::command::tests::command(
        name,
        Payload::Set {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            setting: String::from("record_expiry"),
            value: String::from(value),
        },
    )
}

/// The refusal of the configuration in `refused`, which must name `record_expiry` and the rule
/// `rule`, or no rule.
fn refusal(refused: Result<impl std::fmt::Debug, CommandError>, rule: Option<Rule>) -> String {
    match refused {
        Err(CommandError::Invalid(error)) => {
            assert_eq!(error.setting.as_deref(), Some("record_expiry"), "{error}");
            assert_eq!(error.rule, rule, "{error}");
            assert!(
                error.file.ends_with("zones/example-test/zone.toml"),
                "{error}"
            );
            error.problem
        }
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// The zone `example.test` that `live` serves.
fn served(live: &Live) -> zone::Zone {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .expect("the zone")
        .clone()
}

/// The expiry time and the comment of `www` at 60 in the zone that `live` serves.
fn www_in(live: &Live) -> (Option<u64>, Option<String>) {
    let zone = served(live);
    let www = host("www", 80, 60);
    (
        zone.expiry_of(&www).map(zone::Expiry::get),
        zone.comment_of(&www)
            .map(|comment| comment.as_str().to_owned()),
    )
}

/// A manager over a new state root that publishes to the live snapshot it gives.
fn serving_manager() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    (dir, manager, live)
}

/// A zone with `record_expiry` from its first revision, its records at `records`, and a journal
/// of one frame of notes alone that gives `www` the notes `notes`, written by
/// `Transaction::change`. Where `damaged`, the head mark holds another checksum, so a start stops
/// the zone for its journal.
#[cfg(debug_assertions)]
fn noted_zone(records: &str, notes: Option<zone::Notes>, damaged: bool) -> tempfile::TempDir {
    journal_zone(&meta(true), records, host("www", 80, 60), notes, damaged)
}

/// [`noted_zone`] with the `zone.toml` `meta`, and the frame of notes on `record`.
#[cfg(debug_assertions)]
fn journal_zone(
    meta: &str,
    records: &str,
    record: dns_proto::Record<'static>,
    notes: Option<zone::Notes>,
    damaged: bool,
) -> tempfile::TempDir {
    let (dir, manager, _live) = serving_manager();
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", meta),
            files("records.zone", records),
        ]),
        100,
    );
    manager
        .zones()
        .submit_update(command("u1", add("x", 9)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note-1", note_at("one"), 210);
    drop(manager);
    let change = zone::Change::default()
        .with_notes(vec![Noted { record, notes }])
        .unwrap();
    let frame =
        Transaction::change(1, (Serial::new(1), Serial::new(1)), 220, [1; 16], &change).unwrap();
    rewrite(&dir, std::slice::from_ref(&frame), damaged);
    dir
}

/// The notes of `comment`, with the expiry time `expiry` where there is one.
#[cfg(debug_assertions)]
fn notes(comment: &str, expiry: Option<u64>) -> Option<zone::Notes> {
    zone::Notes::new(
        zone::RecordComment::new(comment),
        expiry.and_then(zone::Expiry::new),
    )
}

/// The key turned on over a mark of the files at the time of the check is refused, and the refusal
/// names the record and its time. A second earlier, the same mark is still to come: the key turns
/// on, the zone then holds the expiry time, and a warning names the record. Breaks: `<` in place of
/// `<=` in `judge_expiry_turns`, and the first turn passes; read the files without the key in
/// `read_entry`, and the second turn leaves no expiry time.
#[test]
fn the_key_turned_on_over_a_mark_that_has_passed_is_refused() {
    let (_dir, manager, live) = serving_manager();
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", &records("2027-01-15T08:00:00Z")),
        ]),
        100,
    );
    assert_eq!(
        www_in(&live),
        (
            None,
            Some(String::from("expires=2027-01-15T08:00:00Z the web"))
        ),
        "without the key, the mark is the text of a comment"
    );
    let refused = refusal(
        manager.submit(turn("on-at-the-time", "true"), UnixSeconds::new(NOW)),
        Some(Rule::ExpiryPastOn),
    );
    assert!(
        refused.contains(
            "holds an expiry time that has passed: www.example.test. 60 IN A 192.0.2.80 expires \
             at 2027-01-15T08:00:00Z"
        ),
        "{refused}"
    );
    assert!(
        !served(&live).record_expiry(),
        "the refusal changes nothing"
    );

    let logged = crate::testing::logged(|| {
        manager
            .submit(
                turn("on-a-second-before", "true"),
                UnixSeconds::new(NOW - 1),
            )
            .unwrap();
    });
    assert!(served(&live).record_expiry());
    assert_eq!(
        www_in(&live),
        (Some(1_800_000_000), Some(String::from("the web")))
    );
    assert!(logged.contains("record_expiry is on"), "{logged}");
    assert!(
        logged.contains("www.example.test. 60 IN A 192.0.2.80 at 2027-01-15T08:00:00Z"),
        "{logged}"
    );
}

/// A zone made with the key over a mark that has passed is refused too: a zone new to the revision
/// had the key off, both where no generation runs and where the running one holds no such zone.
/// The control: the same zone without the key is taken, with the mark as a comment. Breaks: take
/// a zone that the parent does not hold as one with the key on in `expiry_key_in`, or a revision
/// with no parent in `expiry_turns`.
#[test]
fn a_new_zone_with_the_key_over_a_mark_that_has_passed_is_refused() {
    for parent in [false, true] {
        let (_dir, manager, live) = serving_manager();
        if parent {
            generation(&manager, "first", note_at("first"), 50);
        }
        let made = |name: &str, meta: &str| {
            manager.submit(
                crate::command::tests::command(
                    name,
                    Payload::Batch(vec![
                        files("zone.toml", meta),
                        files("records.zone", &records("2026-01-01T00:00:00Z")),
                    ]),
                ),
                UnixSeconds::new(NOW),
            )
        };
        let refused = refusal(made("with-the-key", &meta(true)), Some(Rule::ExpiryPastOn));
        assert!(
            refused.contains("expires at 2026-01-01T00:00:00Z"),
            "{parent}: {refused}"
        );
        made("without-the-key", &meta(false)).unwrap();
        assert!(!served(&live).record_expiry());
        assert_eq!(www_in(&live).0, None);
    }
}

/// A static zone without the key, then a revision that turns the key on over the records
/// `marked` with their marks, then a rollback to the first revision, which turns it off and is
/// never refused for its times. Gives the revision with the key.
fn keyed_then_off(manager: &ConfigManager, marked: &str) -> u64 {
    let plain = marked.replace(";expires=", "; expires=");
    generation(
        manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", &static_meta(false)),
            files("records.zone", &plain),
        ]),
        100,
    );
    let off = manager.generations.current().unwrap().unwrap();
    generation(
        manager,
        "keyed",
        Payload::Batch(vec![
            crate::command::tests::replace("zones/example-test/zone.toml", &static_meta(true)),
            crate::command::tests::replace("zones/example-test/records.zone", marked),
        ]),
        150,
    );
    let keyed = manager.generations.current().unwrap().unwrap();
    generation(manager, "back-off", Payload::Rollback { to: off }, 200);
    keyed.value()
}

/// A rollback to a revision with the key, after a revision without it, is a revision that turns
/// the key on, and meets the same refusal over a mark that has passed by then.
/// A second before the time, the rollback is taken. Break: take `Payload::Rollback` out of the
/// turns in `expiry_turns`, and the first rollback passes.
#[test]
fn a_rollback_that_turns_the_key_on_over_a_time_that_has_passed_is_refused() {
    let (_dir, manager, live) = serving_manager();
    let marked = records("2027-01-15T08:00:00Z");
    let keyed = keyed_then_off(&manager, &marked);
    assert!(!served(&live).record_expiry());
    let back = |name: &str, now: i64| {
        manager.submit(
            crate::command::tests::command(
                name,
                Payload::Rollback {
                    to: Revision::new(keyed),
                },
            ),
            UnixSeconds::new(now),
        )
    };
    let refused = refusal(back("back-at-the-time", NOW), Some(Rule::ExpiryPastOn));
    assert!(
        refused.contains("www.example.test. 60 IN A 192.0.2.80 expires at 2027-01-15T08:00:00Z"),
        "{refused}"
    );
    assert!(!served(&live).record_expiry());
    back("back-a-second-before", NOW - 1).unwrap();
    assert!(served(&live).record_expiry());
    assert_eq!(www_in(&live).0, Some(1_800_000_000));
}

/// A `PATCH` that turns the key off, with `false` or with `null`, over an expiry time that a frame
/// of the journal gave `www`, is refused, and the key and the time stay: no expiry time of the
/// journal waits in a zone without the key, after a restart too. Break: take the check of a turn
/// off out of `judge_expiry_turns`.
#[cfg(debug_assertions)]
#[test]
fn a_turn_off_over_a_time_of_the_journal_leaves_no_time_in_a_zone_without_the_key() {
    let plain = format!("{ZONE_RECORDS}www 60 IN A 192.0.2.80 ; the web\n");
    let dir = noted_zone(&plain, notes("the web", Some(1_900_000_000)), false);
    let (manager, live, _) = restarted(&dir);
    let unset = crate::command::tests::command(
        "unset",
        Payload::Unset {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            setting: String::from("record_expiry"),
        },
    );
    for (refused, what) in [
        (
            manager.submit(turn("off", "false"), UnixSeconds::new(NOW)),
            "false",
        ),
        (manager.submit(unset, UnixSeconds::new(NOW)), "null"),
    ] {
        match refused {
            Err(CommandError::Invalid(error)) => {
                assert_eq!(
                    error.setting.as_deref(),
                    Some("record_expiry"),
                    "{what}: {error}"
                );
                assert!(error.problem.contains("off"), "{what}: {error}");
            }
            other => panic!("{what}: not a refusal of the configuration: {other:?}"),
        }
        assert!(served(&live).record_expiry(), "{what}");
        assert_eq!(www_in(&live).0, Some(1_900_000_000), "{what}");
    }
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert!(served(&live).record_expiry());
    assert_eq!(www_in(&live).0, Some(1_900_000_000), "after a restart");
}

/// The checkpoint of a zone with the key reads its text back with the key, so it writes
/// the expiry time that a frame of the journal gave `www` as a mark in place, and keeps the rest of
/// the file. A restart serves the time from the file, and the prune then takes the frame. In a zone
/// without the key the same checkpoint is refused, which `notes_chains` holds. Break: read the text
/// back without the key in `read_entry`, and the checkpoint is refused.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_of_a_zone_with_the_key_writes_the_expiry_time_of_the_journal() {
    let plain = format!("{ZONE_RECORDS}www 60 IN A 192.0.2.80 ; the web\n");
    let dir = noted_zone(&plain, notes("the web", Some(1_900_000_000)), false);
    let (manager, live, _) = restarted(&dir);
    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    assert_eq!(
        checkpointed_text(&manager, &applied),
        plain.replace("; the web", ";expires=2030-03-17T17:46:40Z the web")
    );
    assert_eq!(
        www_in(&live),
        (Some(1_900_000_000), Some(String::from("the web")))
    );
    for turn in 0..11 {
        generation(
            &manager,
            &format!("kept-{turn}"),
            note_at(&format!("kept-{turn}")),
            310 + i64::from(turn),
        );
    }
    manager
        .zones()
        .submit_update(command("u2", add("f", 6)), UnixSeconds::new(400))
        .unwrap();
    state::prune_lock::PruneLock::make(&dir.path().join("state")).unwrap();
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager
        .zones()
        .run_one_due_prune(std::time::Instant::now(), false);
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    assert!(
        matches!(ran, Some((_, Ok(crate::command::Pruned::Done { .. })))),
        "{ran:?}"
    );
    assert!(
        frames_of(&dir).iter().all(|frame| frame.noted.is_empty()),
        "the frame of the note is gone"
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(
        www_in(&live),
        (Some(1_900_000_000), Some(String::from("the web"))),
        "after a restart, from the file"
    );
}

/// A key-off zone whose journal gives `www` an expiry time before now, by a frame written with
/// `Transaction::change`: the replay keeps the time whatever the key, so the turn on is refused
/// over the head, though the files hold no mark. The control: a frame with a later
/// time, and the turn on is taken with it. Break: judge the turn on over the zone at its files.
#[cfg(debug_assertions)]
#[test]
fn the_key_turned_on_over_an_expiry_time_of_the_journal_is_refused() {
    let plain = format!("{ZONE_RECORDS}www 60 IN A 192.0.2.80 ; the web\n");
    let www = || host("www", 80, 60);
    let dir = journal_zone(
        &meta(false),
        &plain,
        www(),
        notes("the web", Some(1_700_000_000)),
        false,
    );
    let (manager, live, _) = restarted(&dir);
    let refused = refusal(
        manager.submit(turn("on", "true"), UnixSeconds::new(NOW)),
        Some(Rule::ExpiryPastOn),
    );
    assert!(
        refused.contains("www.example.test. 60 IN A 192.0.2.80 expires at 2023-11-14T22:13:20Z"),
        "{refused}"
    );
    assert!(!served(&live).record_expiry());
    drop(manager);

    let dir = journal_zone(
        &meta(false),
        &plain,
        www(),
        notes("the web", Some(1_900_000_000)),
        false,
    );
    let (manager, live, _) = restarted(&dir);
    manager
        .submit(turn("on", "true"), UnixSeconds::new(NOW))
        .unwrap();
    assert!(served(&live).record_expiry());
    assert_eq!(www_in(&live).0, Some(1_900_000_000));
}

/// A turn on over a zone stopped for its journal is refused as a turn off is: nothing reads the
/// times at its head. Break: take no stop for a turn on in `judge_expiry_turns`.
#[cfg(debug_assertions)]
#[test]
fn a_turn_on_over_a_zone_stopped_for_its_journal_is_refused() {
    let plain = format!("{ZONE_RECORDS}www 60 IN A 192.0.2.80 ; the web\n");
    let dir = journal_zone(
        &meta(false),
        &plain,
        host("www", 80, 60),
        notes("the web", None),
        true,
    );
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let refused = refusal(
        manager.submit(turn("on", "true"), UnixSeconds::new(NOW)),
        None,
    );
    assert!(refused.contains("is stopped for its journal"), "{refused}");
    assert!(!served(&live).record_expiry());
}

/// While the clock gate does not trust the clock, a turn on is refused, a rollback to a revision
/// with the key included, because a clock far behind would take a mark that has passed for one to
/// come. Once a time client sets the clock, the same turn is taken. Break: take
/// no verdict of the clock in `judge_expiry_turns`.
#[test]
fn a_turn_on_waits_for_a_clock_that_the_gate_trusts() {
    let (_dir, manager, live) = serving_manager();
    let marked = records("2030-01-01T00:00:00Z");
    let keyed = keyed_then_off(&manager, &marked);
    let gate = Arc::new(tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        std::time::Instant::now(),
        std::time::Duration::from_secs(3_600),
    ));
    let manager = manager.with_clock(Arc::clone(&gate));
    let back = |name: &str| {
        crate::command::tests::command(
            name,
            Payload::Rollback {
                to: Revision::new(keyed),
            },
        )
    };
    for (refused, what) in [
        (
            manager.submit(turn("on", "true"), UnixSeconds::new(NOW)),
            "a PATCH",
        ),
        (
            manager.submit(back("back-held"), UnixSeconds::new(NOW)),
            "a rollback",
        ),
    ] {
        let refused = refusal(refused, None);
        assert!(
            refused.contains("the clock of this machine is unconfirmed"),
            "{what}: {refused}"
        );
    }
    assert!(!served(&live).record_expiry());
    gate.witness();
    manager.submit(back("back"), UnixSeconds::new(NOW)).unwrap();
    assert!(served(&live).record_expiry());
}

/// A frame of the journal that gives `www` an expiry time, written by `Transaction::change`, then
/// the `PATCH` that turns the key off: refused with `expiry-held`, because the check reads the head
/// and not the files, which hold no mark. The control: a frame that gives `www` a
/// comment alone, and the key turns off. Break: judge the files read with the key alone in
/// `judge_expiry_turns`, with no replay of the journal, and the first turn passes.
#[cfg(debug_assertions)]
#[test]
fn the_key_turned_off_over_an_expiry_time_of_the_journal_is_refused() {
    let plain = format!("{ZONE_RECORDS}www 60 IN A 192.0.2.80 ; the web\n");
    let dir = noted_zone(&plain, notes("the web", Some(1_900_000_000)), false);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(www_in(&live).0, Some(1_900_000_000));
    let refused = refusal(
        manager.submit(turn("off", "false"), UnixSeconds::new(NOW)),
        Some(Rule::ExpiryHeld),
    );
    assert!(
        refused.contains(
            "still holds an expiry time: www.example.test. 60 IN A 192.0.2.80 expires at \
             2030-03-17T17:46:40Z"
        ),
        "{refused}"
    );
    assert!(served(&live).record_expiry(), "the refusal changes nothing");
    // The same refusal for a `PATCH` with `null`, which takes the key out.
    let unset = crate::command::tests::command(
        "unset",
        Payload::Unset {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            setting: String::from("record_expiry"),
        },
    );
    assert!(
        refusal(
            manager.submit(unset, UnixSeconds::new(NOW)),
            Some(Rule::ExpiryHeld)
        )
        .contains("still holds an expiry time")
    );
    drop(manager);

    let dir = noted_zone(&plain, notes("set by the journal", None), false);
    let (manager, live, _) = restarted(&dir);
    manager
        .submit(turn("off", "false"), UnixSeconds::new(NOW))
        .unwrap();
    assert!(!served(&live).record_expiry());
    assert_eq!(
        www_in(&live),
        (None, Some(String::from("set by the journal")))
    );
}

/// A mark of the files with the key on, and no note in the journal: the turn off is refused, as
/// the zone read with the key holds the time. A note of the journal that clears the time of the
/// mark leaves a head with no time, and the turn off is taken, though the files still hold the
/// mark: the zone takes the comment of the note. Breaks: read the files without the key in
/// `one_with_expiry`, and the first turn passes; judge the files alone in `judge_expiry_turns`, and the
/// second is refused.
#[cfg(debug_assertions)]
#[test]
fn the_key_turned_off_judges_a_mark_of_the_files_as_the_journal_left_it() {
    let marked = records("2030-01-01T00:00:00Z");
    let (_dir, manager, live) = serving_manager();
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", &static_meta(true)),
            files("records.zone", &marked),
        ]),
        100,
    );
    assert_eq!(www_in(&live).0, Some(1_893_456_000));
    let refused = refusal(
        manager.submit(turn("off", "false"), UnixSeconds::new(NOW)),
        Some(Rule::ExpiryHeld),
    );
    assert!(
        refused.contains("www.example.test. 60 IN A 192.0.2.80 expires at 2030-01-01T00:00:00Z"),
        "{refused}"
    );
    // The hand edit that deletes the mark and turns the key off in one revision is taken.
    let cleared = marked.replace(";expires=2030-01-01T00:00:00Z ", "; ");
    manager
        .submit(
            crate::command::tests::command(
                "both",
                Payload::Batch(vec![
                    crate::command::tests::replace(
                        "zones/example-test/zone.toml",
                        &static_meta(false),
                    ),
                    crate::command::tests::replace("zones/example-test/records.zone", &cleared),
                ]),
            ),
            UnixSeconds::new(NOW),
        )
        .unwrap();
    assert_eq!(www_in(&live), (None, Some(String::from("the web"))));
    drop(manager);

    let dir = noted_zone(&marked, notes("the web", None), false);
    let (manager, live, _) = restarted(&dir);
    assert_eq!(www_in(&live), (None, Some(String::from("the web"))));
    manager
        .submit(turn("off", "false"), UnixSeconds::new(NOW))
        .unwrap();
    assert!(!served(&live).record_expiry());
    assert_eq!(www_in(&live), (None, Some(String::from("the web"))));
}

/// A zone stopped for its journal has no head that reads, so a turn of its key is refused. Break:
/// take no stop in `judge_expiry_turns`, and the turn passes over a zone whose expiry times nothing
/// read.
#[cfg(debug_assertions)]
#[test]
fn a_turn_of_the_key_over_a_zone_stopped_for_its_journal_is_refused() {
    let plain = format!("{ZONE_RECORDS}www 60 IN A 192.0.2.80 ; the web\n");
    let dir = noted_zone(&plain, notes("the web", Some(1_900_000_000)), true);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let refused = refusal(
        manager.submit(turn("off", "false"), UnixSeconds::new(NOW)),
        None,
    );
    assert!(refused.contains("is stopped for its journal"), "{refused}");
    assert!(served(&live).record_expiry());
}

/// A rollback to a revision without the key, after a revision that turned it on and a frame of
/// the journal that gave `www` an expiry time, is taken, and clears every expiry time: the zone
/// takes the notes of the files that it puts back, where the old mark is the text of a comment
/// again. A restart serves the same. Breaks: judge a rollback as any turn off in
/// `expiry_turns`, and the rollback is refused over the comment that reads as a mark with the key;
/// read every zone with the key in `read_entry`, and the zone keeps the time of its files.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_that_turns_the_key_off_clears_every_expiry_time() {
    let (dir, manager, live) = serving_manager();
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", &meta(false)),
            files("records.zone", &records("2030-01-01T00:00:00Z")),
        ]),
        100,
    );
    let plain = manager.generations.current().unwrap().unwrap();
    manager
        .submit(turn("on", "true"), UnixSeconds::new(150))
        .unwrap();
    assert_eq!(www_in(&live).0, Some(1_893_456_000));
    manager
        .zones()
        .submit_update(command("u1", add("x", 9)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note-1", note_at("one"), 210);
    drop(manager);
    let change = zone::Change::default()
        .with_notes(vec![Noted {
            record: host("www", 80, 60),
            notes: notes("the web", Some(1_900_000_000)),
        }])
        .unwrap();
    let frame =
        Transaction::change(1, (Serial::new(1), Serial::new(1)), 220, [1; 16], &change).unwrap();
    rewrite(&dir, std::slice::from_ref(&frame), false);
    let (manager, live, _) = restarted(&dir);
    assert_eq!(www_in(&live).0, Some(1_900_000_000));

    generation(&manager, "back", Payload::Rollback { to: plain }, 300);
    let held = (
        None,
        Some(String::from("expires=2030-01-01T00:00:00Z the web")),
    );
    assert!(!served(&live).record_expiry());
    assert_eq!(www_in(&live), held);
    assert!(
        served(&live)
            .notes()
            .iter()
            .all(|(_, notes)| notes.expiry().is_none())
    );
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(www_in(&live), held, "after a restart");
}

/// A note of the journal that clears the time of a mark and gives the record, as its comment, the
/// very text that the files give it without the key: `expires=2030-01-01T00:00:00Z the web`. The
/// head holds no time, so the turn off is taken. The control: the journal notes another
/// record and leaves the marked one as the files give it, and the turn off is refused. Break:
/// judge a record whose notes equal those of the files read without the key by its mark, as v1
/// did.
#[cfg(debug_assertions)]
#[test]
fn the_key_turned_off_after_a_note_that_reads_as_the_old_mark_is_taken() {
    let marked = records("2030-01-01T00:00:00Z");
    let text = "expires=2030-01-01T00:00:00Z the web";
    let dir = noted_zone(&marked, notes(text, None), false);
    let (manager, live, _) = restarted(&dir);
    assert_eq!(www_in(&live), (None, Some(String::from(text))));
    manager
        .submit(turn("off", "false"), UnixSeconds::new(NOW))
        .unwrap();
    assert!(!served(&live).record_expiry());
    assert_eq!(www_in(&live), (None, Some(String::from(text))));
    drop(manager);

    let dir = journal_zone(
        &meta(true),
        &marked,
        host("web", 81, 300),
        notes("the new site", None),
        false,
    );
    let (manager, live, _) = restarted(&dir);
    assert_eq!(www_in(&live).0, Some(1_893_456_000));
    let refused = refusal(
        manager.submit(turn("off", "false"), UnixSeconds::new(NOW)),
        Some(Rule::ExpiryHeld),
    );
    assert!(
        refused.contains("www.example.test. 60 IN A 192.0.2.80 expires at 2030-01-01T00:00:00Z"),
        "{refused}"
    );
}

/// One hand edit that turns the key off and adds a `;expires=` mark that does not read with the
/// key is refused, because nothing says which expiry times the files hold. Break: take
/// the files with no read with the key in `expiry_turns`.
#[test]
fn the_key_turned_off_over_a_mark_that_does_not_read_with_the_key_is_refused() {
    let (_dir, manager, live) = serving_manager();
    let marked = records("2030-01-01T00:00:00Z");
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", &static_meta(true)),
            files("records.zone", &marked),
        ]),
        100,
    );
    let bad = format!(
        "{}x IN A 192.0.2.9 ;expires=bad\n",
        marked.replace(";expires=2030-01-01T00:00:00Z ", "; ")
    );
    let refused = refusal(
        manager.submit(
            crate::command::tests::command(
                "both",
                Payload::Batch(vec![
                    crate::command::tests::replace(
                        "zones/example-test/zone.toml",
                        &static_meta(false),
                    ),
                    crate::command::tests::replace("zones/example-test/records.zone", &bad),
                ]),
            ),
            UnixSeconds::new(NOW),
        ),
        None,
    );
    assert!(refused.contains("do not read with the key on"), "{refused}");
    assert!(refused.contains(";expires=bad"), "{refused}");
    assert!(served(&live).record_expiry());
}

/// A zone of ten records whose comments open with `;expires=2030-01-01T00:00:00Z the web`, with
/// `record_expiry = false`, and an update past the base that the running revision marks, so the room of the set counts the bound
/// of its head, which the writers keep. Turned on, each such comment counts 3 octets more: 42 for
/// the time and `the web`, in place of 39 for the whole text. `zone.toml` loses one octet.
#[cfg(debug_assertions)]
fn ten_marks() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving_manager();
    let mut records = String::from(ZONE_RECORDS);
    for last in 10..20u8 {
        records.push_str(&format!(
            "h{last} 60 IN A 192.0.2.{last} ;expires=2030-01-01T00:00:00Z the web\n"
        ));
    }
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", &meta(false)),
            files("records.zone", &records),
        ]),
        100,
    );
    manager
        .zones()
        .submit_update(command("u1", add("x", 9)), UnixSeconds::new(200))
        .unwrap();
    // A generation after the update marks the journal, so the zone has the same base in the
    // running revision and in the turn.
    generation(&manager, "note-1", note_at("one"), 210);
    (dir, manager, live)
}

/// The command that turns `record_expiry` of `example.test` on, as a `PATCH` does.
#[cfg(debug_assertions)]
fn turn_on(name: &str) -> crate::command::Command {
    crate::command::tests::command(
        name,
        Payload::Set {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            setting: String::from("record_expiry"),
            value: String::from("true"),
        },
    )
}

/// The room of the set after the key turns on, and the room before: the turn keeps the journal
/// and counts the head as read with the key.
#[cfg(debug_assertions)]
fn rooms() -> (u64, u64) {
    let (_dir, manager, live) = ten_marks();
    let before = running_room(&manager, &live);
    manager
        .submit(turn_on("on"), UnixSeconds::new(300))
        .unwrap();
    (before, running_room(&manager, &live))
}

/// The room of a generation that turns `record_expiry` on counts the head of the zone as read
/// with the key, though the journal still replays over it. The rooms differ by 29
/// octets, as `ten_marks` says. With the cap one octet under that room, the turn is refused, and
/// at the room it is taken: the journal replays, and the records take their expiry times. Break:
/// take the digest of `zone.toml` from the parent for an unchanged zone in `generation_set`, and
/// the bound that the writers kept for the key off is reused, so the turn passes a cap that it
/// does not fit.
#[cfg(debug_assertions)]
#[test]
fn the_room_of_a_turn_of_the_key_counts_the_head_with_the_key() {
    let (before, after) = rooms();
    assert_eq!(after, before + 29);
    let (_dir, manager, live) = ten_marks();
    manager.set_room_for_tests(u64::MAX, after - 1);
    let refused = invalid(manager.submit(turn_on("on-short"), UnixSeconds::new(300)));
    assert!(
        refused.contains("once each zone with updates is checkpointed"),
        "{refused}"
    );
    assert!(!served(&live).record_expiry());
    manager.set_room_for_tests(u64::MAX, after);
    manager
        .submit(turn_on("on"), UnixSeconds::new(310))
        .unwrap();
    assert!(serves(&live, "x"), "the journal still replays");
    let h10 = host("h10", 10, 60);
    assert_eq!(
        served(&live).expiry_of(&h10).map(zone::Expiry::get),
        Some(1_893_456_000)
    );
}

/// The same turn by a process with no live snapshot and no bound that it keeps, as a command of
/// the command line with the server stopped: the lower bound of the running revision leaves the
/// zone out, because the turn changes how its records read, so the growth is not taken for a
/// set that does not grow. Break: count the zone in `parent_floor` for an unchanged
/// zone whatever its `zone.toml`, and the turn passes a cap that it does not fit.
#[cfg(debug_assertions)]
#[test]
fn the_room_of_a_turn_of_the_key_with_no_bound_kept_leaves_the_zone_out_of_the_floor() {
    let (_, after) = rooms();
    let (dir, manager, _live) = ten_marks();
    drop(manager);
    let mut manager = stopped(&dir);
    manager.live = None;
    manager.recover(UnixSeconds::new(250)).unwrap();
    manager.set_room_for_tests(u64::MAX, after - 1);
    let refused = invalid(manager.submit(turn_on("on-short"), UnixSeconds::new(300)));
    assert!(
        refused.contains("once each zone with updates is checkpointed"),
        "{refused}"
    );
    manager.set_room_for_tests(u64::MAX, after);
    manager
        .submit(turn_on("on"), UnixSeconds::new(310))
        .unwrap();
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "x"), "the journal still replays");
    assert!(served(&live).record_expiry());
}

/// The note of `www` at 60 through the change of records of config, under the key `key`, with
/// `expires_at`, and the comment kept.
fn www_note(
    key: &str,
    expires_at: zone::NoteField<u64>,
) -> crate::command::journal::record_change::RecordSubmission {
    let www = host("www", 80, 60);
    let lists = zone::Lists {
        notes: vec![zone::Note {
            item: zone::Item::new(www.name, www.rdata),
            comment: zone::NoteField::Keep,
            expires_at,
        }],
        ..zone::Lists::default()
    };
    crate::command::journal::record_submit::tests::submission_of(
        "example-test",
        key,
        None,
        "op",
        lists,
    )
}

/// The change of records `sent` at `now`, which lands with the status 200.
fn landed(
    manager: &ConfigManager,
    sent: &crate::command::journal::record_change::RecordSubmission,
    now: i64,
) {
    match manager
        .zones()
        .submit_record_change(sent, &|| UnixSeconds::new(now), &|| true, &|| {
            UnixSeconds::new(now)
        }) {
        crate::command::journal::record_submit::RecordChangeOutcome::Answered(
            crate::command::journal::record_submit::RecordChangeAnswer::Stored(stored),
        ) => assert_eq!(
            stored.status,
            200,
            "{}",
            String::from_utf8_lossy(&stored.body)
        ),
        other => panic!("{other:?}"),
    }
}

/// A zone with the key on from its first revision, with `www` at 60 and `web` at 300.
fn keyed_zone() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving_manager();
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", &static_meta(true)),
            files(
                "records.zone",
                &format!("{ZONE_RECORDS}www 60 IN A 192.0.2.80\nweb IN A 192.0.2.81\n"),
            ),
        ]),
        100,
    );
    (dir, manager, live)
}

/// A note of the route that gives `www` an expiry time lands, and then the `PATCH` that turns the
/// key off is refused with `expiry-held` and the setting `record_expiry`, and the zone keeps the
/// key and the time. The control: the same with no note, and the key turns off.
#[test]
fn a_note_of_the_route_holds_the_key_on() {
    let (_dir, manager, live) = keyed_zone();
    landed(
        &manager,
        &www_note("k1", zone::NoteField::Set(1_900_000_000)),
        NOW,
    );
    assert_eq!(www_in(&live).0, Some(1_900_000_000));
    let refused = refusal(
        manager.submit(turn("off", "false"), UnixSeconds::new(NOW)),
        Some(Rule::ExpiryHeld),
    );
    assert!(refused.contains("still holds an expiry time"), "{refused}");
    assert!(served(&live).record_expiry(), "the refusal changes nothing");
    assert_eq!(www_in(&live).0, Some(1_900_000_000));

    let (_dir, manager, live) = keyed_zone();
    manager
        .submit(turn("off", "false"), UnixSeconds::new(NOW))
        .unwrap();
    assert!(!served(&live).record_expiry());
}

/// A note sets a time, a note clears it, the key turns off, and on again after the old time has
/// passed: each is taken, and the sweep of the zone at a time past the old one removes nothing,
/// because `www` has no time left. The control: the same with no clear, where the key cannot turn
/// off, and the sweep at that time removes `www`.
#[test]
fn a_cleared_time_lets_the_key_turn_off_and_on_and_nothing_goes() {
    let past = 1_850_000_000;
    let late = NOW + 1_000_000_000;
    let (_dir, manager, live) = keyed_zone();
    landed(&manager, &www_note("k1", zone::NoteField::Set(past)), NOW);
    landed(&manager, &www_note("k2", zone::NoteField::Clear), NOW);
    assert_eq!(www_in(&live).0, None);
    manager
        .submit(turn("off", "false"), UnixSeconds::new(NOW))
        .unwrap();
    assert!(!served(&live).record_expiry());
    manager
        .submit(turn("on", "true"), UnixSeconds::new(late))
        .unwrap();
    assert!(served(&live).record_expiry());
    let zone = served(&live);
    let limit = zone::Expiry::new(u64::try_from(late).unwrap()).unwrap();
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(late).unwrap());
    let swept = zone
        .remove_expired(limit, zone::SerialScheme::Increment, at)
        .unwrap();
    assert!(
        matches!(swept.outcome, zone::SweepOutcome::Nothing),
        "nothing is due: {:?}",
        swept.outcome
    );
    assert!(zone.holds().any(|record| *record == host("www", 80, 60)));

    // The control: the time stays, so the key stays on, and the sweep past it takes `www`.
    let (_dir, manager, live) = keyed_zone();
    landed(&manager, &www_note("k1", zone::NoteField::Set(past)), NOW);
    refusal(
        manager.submit(turn("off", "false"), UnixSeconds::new(NOW)),
        Some(Rule::ExpiryHeld),
    );
    let zone = served(&live);
    let swept = zone
        .remove_expired(limit, zone::SerialScheme::Increment, at)
        .unwrap();
    let zone::SweepOutcome::Removes { zone: after, .. } = swept.outcome else {
        panic!("the sweep takes www: {:?}", swept.outcome);
    };
    assert!(!after.holds().any(|record| *record == host("www", 80, 60)));
    assert!(after.holds().any(|record| *record == host("web", 81, 300)));
}

/// The answer of `sent` at `now`, as the row keeps it.
fn stored_of(
    manager: &ConfigManager,
    sent: &crate::command::journal::record_change::RecordSubmission,
    now: i64,
) -> crate::command::journal::record_answer::Stored {
    match manager
        .zones()
        .submit_record_change(sent, &|| UnixSeconds::new(now), &|| true, &|| {
            UnixSeconds::new(now)
        }) {
        crate::command::journal::record_submit::RecordChangeOutcome::Answered(
            crate::command::journal::record_submit::RecordChangeAnswer::Stored(stored),
        ) => stored,
        other => panic!("{other:?}"),
    }
}

/// A note that sets a time at or before the time read under the lock is the stored `422`
/// `expiry-time`, with the title written out, its list `notes`, its index and its excerpt, which
/// quotes no comment, and a repeat of the key gets the same bytes. The control: a time one second
/// later lands.
#[test]
fn a_note_with_a_time_that_has_passed_is_a_stored_expiry_time() {
    let (_dir, manager, live) = keyed_zone();
    let sent = www_note("k1", zone::NoteField::Set(1_800_000_000));
    let first = stored_of(&manager, &sent, NOW);
    let command = String::from_utf8_lossy(&first.body)
        .split("\"command\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_owned();
    assert_eq!(first.status, 422);
    assert_eq!(
        String::from_utf8(first.body.clone()).unwrap(),
        format!(
            "{{\"type\":\"/problems/expiry-time\",\"title\":\"The expiry time is outside the \
             allowed range\",\"status\":422,\"detail\":\"the expiry time is not after the time \
             of the change\",\"rule\":\"expiry-time\",\"command\":\"{command}\",\
             \"list\":\"notes\",\"index\":0,\"excerpt\":\"www.example.test. IN A 192.0.2.80 \
             comment=keep expires_at=1800000000\"}}"
        )
    );
    let again = stored_of(&manager, &sent, NOW + 10);
    assert_eq!((again.status, again.body), (422, first.body));
    landed(
        &manager,
        &www_note("k2", zone::NoteField::Set(1_800_000_001)),
        NOW,
    );
    assert_eq!(www_in(&live).0, Some(1_800_000_001));
}

/// A note that gives the one NS record of the apex an expiry time is the stored `apex-ns-expiry`,
/// with the list `notes` and the index of that note.
#[test]
fn a_note_that_times_every_apex_ns_is_apex_ns_expiry() {
    let (_dir, manager, live) = keyed_zone();
    let ns = dns_proto::Record::new(
        dns_proto::Name::from_text("example.test.").unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(300).unwrap(),
        dns_proto::RData::Ns(dns_proto::Name::from_text("ns.example.test.").unwrap()),
    );
    let www = host("www", 80, 60);
    let lists = zone::Lists {
        notes: vec![
            zone::Note {
                item: zone::Item::new(www.name, www.rdata),
                comment: zone::NoteField::Set(String::from("the web")),
                expires_at: zone::NoteField::Keep,
            },
            zone::Note {
                item: zone::Item::new(ns.name, ns.rdata),
                comment: zone::NoteField::Keep,
                expires_at: zone::NoteField::Set(1_900_000_000),
            },
        ],
        ..zone::Lists::default()
    };
    let sent = crate::command::journal::record_submit::tests::submission_of(
        "example-test",
        "k1",
        None,
        "op",
        lists,
    );
    let refused = stored_of(&manager, &sent, NOW);
    let value: serde_json::Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(refused.status, 422);
    assert_eq!(value["rule"], "apex-ns-expiry");
    assert_eq!(value["list"], "notes");
    assert_eq!(value["index"], 1);
    assert_eq!(www_in(&live).1, None, "nothing of the change lands");
}

/// A merge with `replace` that gives the one NS record of the apex an expiry time is the stored
/// `422` `apex-ns-expiry`, which names the line of the file of its note and quotes that line.
/// Break: the line of a refusal of a merge taken from the edit in place of the file.
#[test]
fn a_merge_that_times_the_last_apex_ns_is_apex_ns_expiry() {
    use crate::command::journal::record_change::{
        CallerId, IdempotencyKey, QuotaScope, RecordSubmission,
    };
    let (_dir, manager, _live) = keyed_zone();
    let line = "@ IN NS ns.example.test. ;expires=2099-01-01T00:00:00Z";
    let sent = RecordSubmission::import(
        zone::ZoneId::new("example-test").unwrap(),
        CallerId::new("acct-1").unwrap(),
        &IdempotencyKey::new("k1").unwrap(),
        (Arc::from(format!("$TTL 300\n{line}\n")), true),
        None,
        (
            String::from("op"),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        QuotaScope::Shared,
    )
    .read_import(dns_proto::Name::from_text("example.test.").unwrap())
    .unwrap();
    let refused = stored_of(&manager, &sent, 200);
    let value: serde_json::Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(
        (refused.status, &value["rule"]),
        (422, &serde_json::json!("apex-ns-expiry")),
        "{value}"
    );
    assert_eq!(
        (&value["list"], &value["line"]),
        (&serde_json::json!("file"), &serde_json::json!(2))
    );
    assert_eq!(value["excerpt"], line);
}
