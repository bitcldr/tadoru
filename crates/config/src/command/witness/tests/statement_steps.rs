//! The steps of a statement of a freeze state, and what it reports.

use super::freeze::{ahead_by_five, example_journal};
#[cfg(debug_assertions)]
use super::statements::frozen_in_doubt;
use super::statements::{decide, in_doubt};
use super::*;
#[cfg(debug_assertions)]
use crate::command::stopped::statement::{StatementStop, stop_next_statement};
use crate::command::{
    JournalCommandError, NextStart, STOP_BOUND, STOP_FENCED, STOP_HISTORY_LOST, Stated,
    StatementDecision, StatementMade,
};
use dns_proto::Serial;
use tadoru_core::UnixSeconds;

/// The time of a statement in these tests.
const AT: i64 = NOW + 80;

/// Decide and make `stated` for `example-test` over `dir` as the command `name`.
pub(super) fn make(
    dir: &tempfile::TempDir,
    stated: Stated,
    name: &str,
) -> Result<StatementMade, JournalCommandError> {
    let StatementDecision::Statement(statement) = decide(dir, stated)? else {
        panic!("a statement to make");
    };
    ConfigManager::open(&roots_of(dir))
        .unwrap()
        .stopped()
        .make_statement(
            statement,
            &crate::command::tests::id(name),
            ("uid:1000", &tadoru_core::Acting::server()),
            UnixSeconds::new(AT),
        )
}

/// The statements of `example-test` in the ledger of `dir`.
pub(super) fn statements_of(dir: &tempfile::TempDir) -> Vec<state::FreezeStatement> {
    ControlStore::open(&state_root(dir))
        .unwrap()
        .freeze_statements_of("example-test")
        .unwrap()
}

/// Run SQL on the serial witness of `dir` with the server stopped.
fn on_witness(dir: &tempfile::TempDir, sql: &str) {
    let connection = rusqlite::Connection::open(state_root(dir).join(state::STATE_FILE)).unwrap();
    connection.execute_batch(sql).unwrap();
}

/// `--not-frozen` records its command `activated` with the journal, the head, the actor and the
/// time, and writes no frame. The next start serves the zone. The control: the same zone with no
/// statement stops `freeze-uncertain`.
#[test]
fn a_statement_that_it_is_not_frozen_lets_the_next_start_serve() {
    for state in [true, false] {
        let dir = in_doubt();
        let before = std::fs::read(example_journal(&dir)).unwrap();
        if state {
            let made = make(&dir, Stated::NotFrozen, "settle").unwrap();
            assert_eq!(made.next, NextStart::Serves);
            assert_eq!(std::fs::read(example_journal(&dir)).unwrap(), before);
            let held = statements_of(&dir);
            assert_eq!(held.len(), 1);
            assert_eq!(
                (
                    held[0].state,
                    held[0].actor.as_str(),
                    held[0].at,
                    held[0].sequence
                ),
                (
                    tadoru_core::CommandState::Activated,
                    "uid:1000",
                    UnixSeconds::new(AT),
                    0
                )
            );
            assert_eq!(held[0].journal, made.journal);
        }
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        assert_eq!(stop.is_none(), state, "{stop:?}");
    }
}

/// `--frozen-at` at the head appends one freeze frame with the digest of the id of its command,
/// at the place that it recorded, and settles its command with that place. The next start serves
/// the zone frozen: an update is refused, and a thaw lands. The control: no statement stops the
/// zone. Break: a frame that carries another digest, which the settle of an earlier run reads.
#[test]
fn a_statement_that_it_is_frozen_appends_one_freeze_frame() {
    let dir = in_doubt();
    let made = make(&dir, Stated::FrozenAt(Serial::new(2)), "frozen").unwrap();
    assert_eq!(made.next, NextStart::ServesFrozen);
    let bytes = std::fs::read(example_journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let [(frame, _)] = reading.transactions.as_slice() else {
        panic!("one frame: {:?}", reading.transactions);
    };
    let id = crate::command::tests::id("frozen");
    assert_eq!(frame.kind, zone::journal::Kind::Freeze);
    assert_eq!((frame.sequence, frame.serial_after), (1, Serial::new(2)));
    assert_eq!(
        frame.command,
        crate::command::journal::updates::command_digest(&id)
    );
    let control = ControlStore::open(&state_root(&dir)).unwrap();
    assert_eq!(
        control.places_of(&id).unwrap(),
        [state::JournalPlace {
            journal: reading.header.id.octets(),
            sequence: 1
        }]
    );
    drop(control);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    let answered = manager
        .zones()
        .submit_update(command("u7", add("d", 4)), UnixSeconds::new(NOW + 110));
    assert!(
        matches!(answered, Err(crate::command::UpdateFailed::Frozen { .. })),
        "{answered:?}"
    );
    super::thaws::thaw(&manager, "example-test", NOW + 120, false).unwrap();
    manager
        .zones()
        .submit_update(command("u8", add("d", 4)), UnixSeconds::new(NOW + 130))
        .unwrap();
}

/// Over a journal that ends in a freeze that stands, `--frozen-at` writes no frame and binds the
/// freeze where it stands: its command is `activated` and holds no place, the place of the freeze
/// stays with the command that wrote it, the journal keeps its octets, and its highest sequence
/// reaches the freeze. A fault just before its transaction leaves no row, and one just after leaves
/// it `activated`, never `failed`.
#[cfg(debug_assertions)]
#[test]
fn a_statement_over_a_freeze_that_stands_writes_no_frame_and_takes_no_place() {
    for stop in [
        None,
        Some(StatementStop::BeforeActivate),
        Some(StatementStop::AfterActivate),
    ] {
        let dir = frozen_in_doubt();
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        let freeze = crate::command::tests::id(&format!("freeze-{}", NOW + 30));
        let places = control.places_of(&freeze).unwrap();
        assert_eq!(places.len(), 1);
        drop(control);
        let before = std::fs::read(example_journal(&dir)).unwrap();
        if let Some(stop) = stop {
            stop_next_statement(stop);
        }
        let made = make(&dir, Stated::FrozenAt(Serial::new(2)), "stated");
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        let id = crate::command::tests::id("stated");
        let row = control.get(&id).unwrap();
        match stop {
            Some(StatementStop::BeforeActivate) => {
                assert!(made.is_err());
                assert_eq!(row, None);
                assert!(statements_of(&dir).is_empty());
            }
            _ => {
                assert_eq!(made.is_ok(), stop.is_none());
                assert_eq!(row.unwrap().state, tadoru_core::CommandState::Activated);
                let held = statements_of(&dir);
                let header = zone::journal::Header::read(&before).unwrap().0;
                assert_eq!(held[0].journal, Some(header.id.octets()));
                assert!(
                    control.highest_sequence(header.id.octets()).unwrap() >= Some(held[0].sequence)
                );
            }
        }
        assert!(control.places_of(&id).unwrap().is_empty());
        assert_eq!(control.places_of(&freeze).unwrap(), places);
        assert_eq!(std::fs::read(example_journal(&dir)).unwrap(), before);
    }
}

/// The stop that the next start over `dir` publishes for `example-test`.
fn stop_at_start(dir: &tempfile::TempDir, now: i64) -> Option<String> {
    let (_manager, live, _witness, replayed) = started(dir, now, |_| {});
    replayed.unwrap();
    stop_in(&live, "example-test").unwrap()
}

/// What a statement reports of the next start, from the row of the apex as the serial witness holds
/// it: a row ahead of the zone moves it past the row; a fenced row, a row past the bound, a row
/// with the mark of a spent history and a lost history with no row each name their stop and its way
/// out; and a frozen zone behind its row names the thaw with `--serial-bump`. Each stop is the text
/// that the next start publishes, word for word, since both come from the same functions. The
/// controls are the rows at the head of the earlier tests, which serve. Breaks: a report that reads
/// no row, and a copy of a text that drops a condition of its way out.
#[test]
fn a_statement_reports_each_stop_that_remains() {
    let dir = in_doubt();
    ahead_by_five(&dir);
    assert_eq!(
        make(&dir, Stated::NotFrozen, "ahead").unwrap().next,
        NextStart::ServesPast {
            served: Serial::new(7)
        }
    );
    let dir = in_doubt();
    ahead_by_five(&dir);
    let NextStart::Stopped(stops) = make(&dir, Stated::FrozenAt(Serial::new(2)), "frozen")
        .unwrap()
        .next
    else {
        panic!("stopped");
    };
    assert!(stops[0].contains("frozen. Run `tadoru zone thaw example-test --serial-bump`"));
    assert_eq!(Some(stops.join(" ")), stop_at_start(&dir, NOW + 100));
    for (sql, word) in [
        ("UPDATE witness SET state = 'fenced'", STOP_FENCED),
        (
            "UPDATE witness SET first = 0, serial = 2147483648",
            STOP_BOUND,
        ),
        (
            "DELETE FROM witness; UPDATE store SET history_lost = 1",
            STOP_HISTORY_LOST,
        ),
        // The mark of a spent history, on a row with room as a hand edit leaves it.
        ("UPDATE witness SET spent_at = 100", STOP_BOUND),
    ] {
        let dir = in_doubt();
        on_witness(&dir, sql);
        let next = make(&dir, Stated::NotFrozen, "stopped").unwrap().next;
        let NextStart::Stopped(stops) = next else {
            panic!("{word}: {next:?}");
        };
        assert!(
            stops.len() == 1 && stops[0].starts_with(&format!("{word}: ")),
            "{stops:?}"
        );
        assert_eq!(
            Some(stops[0].clone()),
            stop_at_start(&dir, NOW + 100),
            "{word}"
        );
    }
}

/// A stop that the replay gives the zone comes before the serial witness in the report: the stated
/// zone takes an update that removes a delegation, and a `[[forward]]` to that name, added as a
/// build before the replay of the check added one, then makes the replay break a check across the
/// files. The report names that stop, which the next start gives. The control: with no forward, the
/// zone serves. With a spent history beside the stop of the replay, the report names both, as the
/// next start does, word for word. Breaks: a report that reads only the row of the witness, and one
/// that gives the stop of the replay alone.
#[test]
fn a_statement_reports_a_stop_of_the_replay_first() {
    for (forward, spent) in [(true, false), (false, false), (true, true)] {
        let dir = in_doubt();
        crate::command::hand_edit::uncheck_hand_edits();
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .with_live(Arc::clone(&live));
        manager.recover(UnixSeconds::new(NOW + 60)).unwrap();
        replay(&manager, &live, true).unwrap();
        let delegated =
            format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
        generation(
            &manager,
            "delegate",
            crate::command::tests::replace("zones/example-test/records.zone", &delegated),
            NOW + 61,
        );
        let delete = crate::command::journal::updates::tests::update(
            &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0],
            b"\x03iot",
        );
        manager
            .zones()
            .submit_update(command("u9", delete), UnixSeconds::new(NOW + 62))
            .unwrap();
        if forward {
            crate::command::journal::updates::tests::generation_of_files(
                &manager,
                "forward",
                crate::command::tests::replace(
                    "server.toml",
                    "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
                ),
                NOW + 63,
            );
        }
        drop(manager);
        // A spent history beside the stop of the replay: the report composes the two as the start
        // does, word for word.
        if spent {
            on_witness(&dir, "UPDATE witness SET spent_at = 100");
        }
        let next = make(&dir, Stated::NotFrozen, "settle").unwrap().next;
        match forward {
            true => {
                let NextStart::Stopped(stops) = next else {
                    panic!("{next:?}");
                };
                assert!(stops[0].contains("across the files"), "{stops:?}");
                let start = stop_at_start(&dir, NOW + 100).unwrap();
                assert!(start.contains("across the files"), "{start}");
                assert_eq!(stops[0].contains("witness-bound: "), spent, "{stops:?}");
                if spent {
                    assert_eq!(stops.join(" "), start);
                }
            }
            false => assert!(!matches!(next, NextStart::Stopped(_)), "{next:?}"),
        }
    }
}

/// `--not-frozen` says that an edit of the files of the zone waits in the configuration root, as
/// the pass of the next start compares the files, since that start takes it in as an edit of a zone
/// that is not frozen. The controls: an unchanged root says nothing, and `--frozen-at` says nothing
/// over the same edit, which then waits for the thaw. Break: a report that never reads the root.
#[test]
fn a_statement_that_it_is_not_frozen_names_an_edit_that_waits() {
    for (edited, stated) in [
        (true, Stated::NotFrozen),
        (false, Stated::NotFrozen),
        (true, Stated::FrozenAt(Serial::new(2))),
    ] {
        let dir = in_doubt();
        if edited {
            let path = dir.path().join("config/zones/example-test/records.zone");
            let text = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, format!("{text}edited IN A 192.0.2.9\n")).unwrap();
        }
        let made = make(&dir, stated, "settle").unwrap();
        assert_eq!(
            made.edit_waits,
            edited && stated == Stated::NotFrozen,
            "{edited} {stated:?}"
        );
    }
}
