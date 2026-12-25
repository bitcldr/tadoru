//! What an operator sees: the line and the metric of one move
//! and of one stop, the health report of a stop, and the warning of a history near its end.

use dns_proto::Serial;
use metrics_exporter_prometheus::PrometheusBuilder;

use super::generation::{records_at, replaced, running};
use super::*;
use crate::telemetry::{SERIAL_MOVES, WITNESS_STOPS};

/// What `run` logs at a warning and above, and the metrics that it records, in the text that
/// `/metrics` serves.
pub(super) fn seen(run: impl FnOnce()) -> (String, String) {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let logged = metrics::with_local_recorder(&recorder, || crate::testing::logged(run));
    (logged, handle.render())
}

/// The lines of `logs` that hold `message`, with the colours of the terminal taken out, so a test
/// reads their fields as `name=value`.
fn lines_of(logs: &str, message: &str) -> Vec<String> {
    logs.lines()
        .map(|line| {
            let mut plain = String::new();
            let mut chars = line.chars();
            while let Some(char) = chars.next() {
                match char {
                    '\u{1b}' => {
                        for end in chars.by_ref() {
                            if end == 'm' {
                                break;
                            }
                        }
                    }
                    other => plain.push(other),
                }
            }
            plain
        })
        .filter(|line| line.contains(message))
        .collect()
}

/// The value of the series `series` in `metrics`, its name with its labels, or `None` where it
/// has no series.
fn value(metrics: &str, series: &str) -> Option<f64> {
    metrics
        .lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
}

/// The value of the gauge of the stops of the witness for `reason`.
fn stops(metrics: &str, reason: &str) -> Option<f64> {
    value(metrics, &format!("{WITNESS_STOPS}{{reason=\"{reason}\"}}"))
}

const MOVED: &str = "moved the serial of a zone past the serial it served";
#[cfg(debug_assertions)]
const LOST: &str = "the serial witness is lost, and every zone with no row stops";
const ARC: &str = "a zone has used most of its serial space";

/// A hand edit that keeps the serial of `lab.test` and changes its records moves the serial past
/// the row. The line names the zone, the apex, both serials, the row and the reason, and the move
/// counts once under its reason. The control: an edit that writes a serial ahead moves nothing,
/// logs no line and counts nothing. Break: drop the count of the line of a generation, and this
/// fails.
#[test]
fn a_move_logs_its_line_and_counts_its_reason() {
    let (_dir, manager, live) = running(1);
    let (logs, metrics) = seen(|| {
        generation(
            &manager,
            "ahead",
            replaced(records_at("lab.test", 2, 8)),
            NOW + 10,
        );
    });
    assert!(lines_of(&logs, MOVED).is_empty(), "{logs}");
    assert!(!metrics.contains(SERIAL_MOVES), "{metrics}");

    let (logs, metrics) = seen(|| {
        generation(
            &manager,
            "same",
            replaced(records_at("lab.test", 2, 9)),
            NOW + 20,
        );
    });
    let (to, _) = served(&live, "lab-test");
    assert!(Serial::new(to).is_ahead_of(Serial::new(2)), "{to}");
    let lines = lines_of(&logs, MOVED);
    assert_eq!(lines.len(), 1, "{logs}");
    holds_fields(
        &lines[0],
        &[
            "zone=lab-test",
            "apex=lab.test.",
            "from=2",
            &format!("to={to}"),
            "witness=2",
            "reason=\"same-serial-other-records\"",
        ],
    );
    assert_eq!(
        value(
            &metrics,
            &format!("{SERIAL_MOVES}{{reason=\"same-serial-other-records\"}}")
        ),
        Some(1.0),
        "{metrics}"
    );
}

/// A lost witness stops each zone with `witness-history-lost`. The start logs the loss with the
/// path and the way out, the gauge counts each zone under that reason and 0 under each other, and
/// the states that the health report reads name each zone stopped, with its reason and its way
/// out. The control: the same start with the file in place stops nothing, and the gauge reads 0
/// under every reason. Break: drop the gauge from the publish of the view, or count a stop under
/// another word, and this fails.
#[cfg(debug_assertions)]
#[test]
fn a_lost_witness_logs_its_line_counts_its_stops_and_names_each_zone() {
    for lost in [false, true] {
        let (dir, manager, _live) = serving();
        add_zone(&manager, "other", 7, 110);
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        if lost {
            state::testing::witness_dropped(&state_root(&dir)).unwrap();
        }
        let mut outcome = None;
        let (logs, metrics) = seen(|| {
            outcome = Some(started(&dir, NOW + 100, |_| {}));
        });
        let (manager, live, _witness, replayed) = outcome.unwrap();
        replayed.unwrap();
        let lines = lines_of(&logs, LOST);
        assert_eq!(lines.len(), usize::from(lost), "{logs}");
        if lost {
            holds_fields(
                &lines[0],
                &[
                    &format!("path={}", state_root(&dir).join("state.sqlite").display()),
                    "way_out=\"stop the server, and run `tadoru zone witness accept`",
                ],
            );
        }
        let lost_zones = if lost { 2.0 } else { 0.0 };
        assert_eq!(
            stops(&metrics, STOP_HISTORY_LOST),
            Some(lost_zones),
            "{metrics}"
        );
        for other in [STOP_BOUND, STOP_FENCED, STOP_FREEZE_UNCERTAIN, STOP_WAITS] {
            assert_eq!(stops(&metrics, other), Some(0.0), "{other}: {metrics}");
        }
        let states = manager.zones().zone_states(&live.snapshot());
        for id in ["example-test", "other-test"] {
            let state = states.iter().find(|(zone, _, _)| zone.as_str() == id);
            match lost {
                true => {
                    let (_, state, reason) = state.unwrap_or_else(|| panic!("{id}: {states:?}"));
                    assert_eq!(*state, crate::ZoneState::Stopped, "{id}");
                    assert!(reason.starts_with("witness-history-lost: "), "{reason}");
                    assert!(reason.contains("tadoru zone witness raise"), "{reason}");
                }
                false => assert!(state.is_none(), "{id}: {states:?}"),
            }
        }
    }
}

/// The history of `lab.test` from its first serial 1 comes near its end. A serial with 2^28
/// serials left past it gives no warning. One with fewer gives the warning once, with the zone,
/// the apex, both serials and what is left, and a later serial nearer the end gives no second
/// one. Each start gives it once again. Break: warn at 2^28 left, warn at each write past the
/// line, or drop the line of the start, and this fails.
#[test]
fn a_history_near_its_end_warns_once_as_it_passes_the_line_and_at_each_start() {
    let (dir, manager, _live) = running(1);
    let line = (1_u32 << 31) - (1 << 28);
    let edit = |id: &str, serial: u32, host: u8, now: i64| {
        seen(|| {
            generation(
                &manager,
                id,
                replaced(records_at("lab.test", serial, host)),
                now,
            );
        })
        .0
    };
    let logs = edit("at-the-line", line, 8, NOW + 10);
    assert!(lines_of(&logs, ARC).is_empty(), "{logs}");
    let logs = edit("past-the-line", line + 1, 7, NOW + 20);
    let lines = lines_of(&logs, ARC);
    assert_eq!(lines.len(), 1, "{logs}");
    holds_fields(
        &lines[0],
        &[
            "zone=lab-test",
            "apex=lab.test.",
            "first=1",
            &format!("serial={}", line + 1),
            &format!("left={}", (1_u32 << 28) - 1),
        ],
    );
    let logs = edit("nearer", line + 5, 6, NOW + 30);
    assert!(lines_of(&logs, ARC).is_empty(), "{logs}");
    drop(manager);

    let mut outcome = None;
    let (logs, _) = seen(|| outcome = Some(started(&dir, NOW + 100, |_| {})));
    outcome.unwrap().3.unwrap();
    let lines = lines_of(&logs, ARC);
    assert_eq!(lines.len(), 1, "{logs}");
    holds_fields(&lines[0], &[&format!("left={}", (1_u32 << 28) - 5)]);
}

/// A write that commits and then fails leaves its row on the disk, which the read after it takes.
/// Where that row brings the history past the line, the read gives the warning once, and the same
/// change again gives none. The control: a write that fails before its commit leaves the row as it
/// was, and gives none. Break: drop the check of the read after a failed write, and this fails.
#[cfg(debug_assertions)]
#[test]
fn a_write_that_fails_after_its_commit_warns_once_for_the_row_that_it_left() {
    use super::generation::manager_rows;

    let (_dir, manager, live) = running(1);
    let line = (1_u32 << 31) - (1 << 28);
    let fail = |after: bool| {
        let held = manager.witness_lock();
        let store = &held.as_ref().unwrap().store;
        match after {
            true => store.fail_next_write_after_commit(),
            false => store.fail_next_write(),
        }
    };
    let refused = |id: &str, now: i64| {
        seen(|| {
            let refused = manager.submit(
                crate::command::tests::command(id, replaced(records_at("lab.test", line + 1, 7))),
                UnixSeconds::new(now),
            );
            assert!(refused.is_err(), "{refused:?}");
        })
        .0
    };
    let serial = || row(&manager_rows(&manager), "lab.test").map(|row| row.serial);

    fail(false);
    let logs = refused("before", NOW + 10);
    assert!(lines_of(&logs, ARC).is_empty(), "{logs}");
    assert_eq!(serial(), Some(Serial::new(1)));

    fail(true);
    let logs = refused("after", NOW + 20);
    let lines = lines_of(&logs, ARC);
    assert_eq!(lines.len(), 1, "{logs}");
    holds_fields(&lines[0], &[&format!("serial={}", line + 1)]);
    assert_eq!(
        serial(),
        Some(Serial::new(line + 1)),
        "the row of the failed write is on the disk"
    );

    let (logs, _) = seen(|| {
        generation(
            &manager,
            "again",
            replaced(records_at("lab.test", line + 1, 7)),
            NOW + 30,
        );
    });
    assert!(lines_of(&logs, ARC).is_empty(), "{logs}");
    assert_eq!(served(&live, "lab-test").0, line + 1);
}

/// A `SerialMove` whose row commits and then fails reads the rows back: the row of the move is on
/// the disk, the copy that `GET /api/zones/{id}` reads gives it, the move gives the warning of a
/// spent arc once as it passes the line, and the zone stays stopped. The row of `lab.test` holds F
/// with exactly 2^28 serials left at its serial 1, so the move to 2 passes the line. Break: return
/// at once from the failed write of a move, and this fails.
#[cfg(debug_assertions)]
#[test]
fn a_move_whose_row_fails_after_its_commit_reads_the_rows_back() {
    use super::waits::{add_lab, edit_lab};

    let first = 1_u32.wrapping_sub((1 << 31) - 1 - (1 << 28));
    let (dir, manager, _live) = serving();
    add_lab(&manager, 1, "increment", 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut held = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
    held.first = Serial::new(first);
    store.write_row_as_is(&held).unwrap();
    drop(store);
    offline(&dir, NOW + 100, |manager| {
        edit_lab(manager, 1, 9, NOW + 100)
    });
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert!(stop_in(&live, "lab-test").unwrap().is_some(), "it waits");

    manager
        .witness_lock()
        .as_ref()
        .unwrap()
        .store
        .fail_next_write_after_commit();
    let mut moved = Vec::new();
    let (logs, _) = seen(|| {
        moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 150))
    });
    assert!(
        matches!(&moved[0].1, MoveOutcome::Stopped(reason) if reason.contains("after the append")),
        "{moved:?}"
    );
    let lines = lines_of(&logs, ARC);
    assert_eq!(lines.len(), 1, "{logs}");
    holds_fields(
        &lines[0],
        &["serial=2", &format!("left={}", (1_u32 << 28) - 1)],
    );
    let apex = dns_proto::Name::from_text("lab.test").unwrap();
    assert_eq!(
        manager.witness().witness_serials(&apex),
        Some((Serial::new(first), Serial::new(2)))
    );
    assert!(
        stop_in(&live, "lab-test").unwrap().is_some(),
        "the stop stays"
    );
    assert_eq!(
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 160)),
        [],
        "no loop"
    );
    drop(manager);
    assert_eq!(
        row(&rows_of(&dir), "lab.test").map(|row| (row.first, row.serial)),
        Some((Serial::new(first), Serial::new(2)))
    );
}

/// A zone that the witness stops and that `zone.toml` then turns off is named `off` by the health
/// report, and the gauge of the stops no longer counts it. The control: before the zone is turned
/// off, the gauge counts it under `witness`. Break: count a zone turned off, and this fails.
#[test]
fn a_stopped_zone_turned_off_leaves_the_gauge() {
    use super::waits::{switch_lab, waiting};

    let (_dir, manager, live) = waiting();
    let (_, metrics) = seen(|| switch_lab(&manager, true, NOW + 110));
    assert!(stop_in(&live, "lab-test").unwrap().is_some(), "it waits");
    assert_eq!(stops(&metrics, STOP_WAITS), Some(1.0), "{metrics}");
    let (_, metrics) = seen(|| switch_lab(&manager, false, NOW + 120));
    assert_eq!(stops(&metrics, STOP_WAITS), Some(0.0), "{metrics}");
    let states = manager.zones().zone_states(&live.snapshot());
    let (_, state, _) = states
        .iter()
        .find(|(zone, _, _)| zone.as_str() == "lab-test")
        .unwrap_or_else(|| panic!("{states:?}"));
    assert_eq!(*state, crate::ZoneState::Off);
}

/// The gauges reach a recorder that comes after the witness is read, as the binary installs its
/// recorder in the publish of the start, after it opens the witness. The rows of `example.test` and
/// `lab.test` stand, and the start writes none, as each zone serves its row, so no write of the
/// store sets the rows. Break: drop the rows from the gauges of a new view, and this fails.
#[test]
fn the_gauges_reach_a_recorder_that_comes_after_the_witness_is_read() {
    let (dir, manager, _live) = running(1);
    drop(manager);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(NOW + 10))
        .unwrap();
    manager.recover(UnixSeconds::new(NOW + 10)).unwrap();
    let (_, metrics) = seen(|| {
        replay(&manager, &live, true).unwrap();
    });
    assert_eq!(
        value(&metrics, state::witness::names::WITNESS_ROWS),
        Some(2.0),
        "{metrics}"
    );
    assert_eq!(stops(&metrics, STOP_FENCED), Some(0.0), "{metrics}");
    assert!(
        !metrics.contains(state::witness::names::WITNESS_SYNC),
        "{metrics}"
    );
}

/// Each reason that the witness builds for a stop reads as its word: the reasons of a row past
/// the bound, of a spent history, of a read back that failed, of the three stops of a judgment,
/// and of the two waits of a move, alone and after another stop. Break: change the word that one
/// of them starts with, and this fails.
#[test]
fn each_reason_of_a_stop_reads_as_its_word() {
    let (dir, _manager, live) = running(1);
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "lab-test")
        .unwrap();
    let unread = state::StoreError::Refused {
        problem: String::from("the disk"),
    };
    let none = crate::command::signing::guard::Protected::default();
    let mut fenced = row(&rows_of(&dir), "lab.test").unwrap().clone();
    fenced.state = WitnessState::Fenced;
    let reasons: Vec<(String, &str)> = vec![
        (
            past_bound_reason(zone.apex(), Serial::new(1), Serial::new(1 << 31), &none),
            STOP_BOUND,
        ),
        (
            spent_reason(zone.apex(), Serial::new(1), Serial::new(5), &none),
            STOP_BOUND,
        ),
        (unread_reason(&unread), STOP_WAITS),
        (
            super::super::gate::stop_text(zone, None, zone::WitnessStop::Bound, &none),
            STOP_BOUND,
        ),
        (
            super::super::gate::stop_text(zone, Some(&fenced), zone::WitnessStop::Fenced, &none),
            STOP_FENCED,
        ),
        (
            super::super::gate::stop_text(zone, None, zone::WitnessStop::HistoryLost, &none),
            STOP_HISTORY_LOST,
        ),
        (
            move_reason(zone, Serial::new(5), false).to_string(),
            STOP_WAITS,
        ),
        (
            move_reason(zone, Serial::new(5), true).to_string(),
            STOP_WAITS,
        ),
    ];
    for (reason, word) in reasons {
        assert_eq!(stop_word(&reason), Some(word), "{reason}");
        let after = with_witness_stop("the journal of zone lab-test does not read", &reason);
        assert_eq!(stop_word(&after), Some(word), "{after}");
    }
}

/// The word of a stop of the witness is the word that starts its reason, with its colon, or the
/// word after another stop. A reason that names no stop of the witness has none, and `witness`
/// does not take a reason that starts with another word of the witness.
#[test]
fn a_stop_reads_as_the_word_of_its_reason() {
    for word in STOP_WORDS {
        assert_eq!(stop_word(&format!("{word}: why")), Some(word), "{word}");
        assert_eq!(
            stop_word(&with_witness_stop(
                "the journal does not read",
                &format!("{word}: why")
            )),
            Some(word),
            "{word} after another stop"
        );
        assert_eq!(
            stop_word(&format!("{word} why")),
            None,
            "{word} with no colon"
        );
    }
    assert_eq!(stop_word("witness-bound: why"), Some(STOP_BOUND));
    assert_eq!(stop_word("the journal does not read"), None);
    assert_eq!(stop_word("witnessed: why"), None);
}

/// Each word of a stop of the witness is one cause, and the cause of a reason is that of its first
/// word, or of the word after another stop. A reason with no such word has none. The gauge counts
/// each cause but `Behind`, which a secondary that waits for the witness at its start holds.
/// Break: drop a word from the table, read the first stop alone, or count `Behind` in the gauge.
#[test]
fn a_reason_names_its_cause_of_the_witness() {
    use super::super::WitnessStop;
    use crate::command::copies::STOP_WITNESS_BEHIND;

    let table = [
        (STOP_BOUND, WitnessStop::Bound),
        (STOP_FENCED, WitnessStop::Fenced),
        (STOP_HISTORY_LOST, WitnessStop::HistoryLost),
        (STOP_WAITS, WitnessStop::Waits),
        (STOP_FREEZE_UNCERTAIN, WitnessStop::FreezeUncertain),
        (STOP_WITNESS_BEHIND, WitnessStop::Behind),
    ];
    for (word, stop) in table {
        assert_eq!(stop.word(), word);
        assert_eq!(
            WitnessStop::of(&format!("{word}: why")),
            Some(stop),
            "{word}"
        );
        let after = with_witness_stop("the journal does not read", &format!("{word}: why"));
        assert_eq!(WitnessStop::of(&after), Some(stop), "{after}");
        assert_eq!(WitnessStop::of(&format!("{word} why")), None, "{word}");
    }
    assert_eq!(WitnessStop::of("unloaded"), None);
    assert_eq!(WitnessStop::of("the journal does not read"), None);
    assert_eq!(stop_word("witness-behind: why"), None);
    let behind = |reason: &str| {
        let (_dir, _manager, live) = super::waits::waiting();
        let id = zone::ZoneId::new("lab-test").unwrap();
        let zones = live
            .snapshot()
            .zones
            .with_stopped(&[(id, Arc::from(reason))]);
        seen(|| set_stop_gauge(&zones)).1
    };
    let metrics = behind(&format!("{STOP_WITNESS_BEHIND}: why"));
    for word in STOP_WORDS {
        assert_eq!(stops(&metrics, word), Some(0.0), "{word}: {metrics}");
    }
    assert_eq!(
        stops(&behind(&format!("{STOP_FENCED}: why")), STOP_FENCED),
        Some(1.0)
    );
}

/// What is left of a history: 2^31 - 1 serials past its first serial, none at its last one, and
/// none past it, across the wrap of the serial space.
#[test]
fn what_is_left_counts_to_the_bound() {
    assert_eq!(arc_left(Serial::new(0), Serial::new(0)), (1 << 31) - 1);
    assert_eq!(arc_left(Serial::new(5), Serial::new(5 + (1 << 31) - 1)), 0);
    assert_eq!(arc_left(Serial::new(5), Serial::new(5 + (1 << 31))), 0);
    assert_eq!(
        arc_left(Serial::new(u32::MAX), Serial::new(9)),
        (1 << 31) - 11
    );
}
