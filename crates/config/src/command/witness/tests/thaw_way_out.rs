//! The way out of a thaw that no frame from its head reaches past its row: the thaw with the server
//! stopped, which holds no witness, and the `SerialMove` of the next start. A reset comes first
//! where the history has no room.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::generation::{kept_frozen_journal, records_at, running, seat_row, zone_files};
use super::thaws::{frames_of, freeze, raise_row, thaw};
use super::*;
use dns_proto::Serial;
use tadoru_core::UnixSeconds;

/// The frozen head of `new-test` in every case of this file.
const H: u32 = 1000;

/// A manager over `dir` with no witness, as the command line has it with the server stopped.
fn stopped(dir: &tempfile::TempDir) -> ConfigManager {
    ConfigManager::open(&roots_of(dir)).unwrap()
}

/// The files of `new-test` in the configuration root of `dir` at H, as an operator writes them
/// before a thaw: the projection leaves the files of a frozen zone alone.
fn root_files(dir: &tempfile::TempDir) {
    let root = dir.path().join("config/zones/new-test");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("zone.toml"),
        "name = \"new.test\"\nkind = \"primary\"\n",
    )
    .unwrap();
    std::fs::write(root.join("records.zone"), records_at("new.test", H, 9)).unwrap();
}

/// A running server with `new-test` made over a journal frozen at H, where `new.test` served
/// `first` first and `witness` last, with the manager that holds the witness.
fn frozen_at_h(first: u32, witness: u32) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = running(1);
    kept_frozen_journal(&dir, "new-test", H);
    seat_row(&manager, "new.test", first);
    generation(
        &manager,
        "new",
        zone_files("new-test", "new.test", H, 9),
        NOW + 10,
    );
    root_files(&dir);
    if witness != first {
        raise_row(&manager, "new.test", witness);
    }
    (dir, manager, live)
}

/// The refusal of the thaw of `new-test` with `--serial-bump` by `manager`.
fn refused_thaw(manager: &ConfigManager) -> String {
    thaw(manager, "new-test", NOW + 20, true)
        .unwrap_err()
        .to_string()
}

/// The thaw with the server stopped, then a start in the order of the binary: the zone serves past
/// `witness`, and its journal holds the freeze, the thaw and the steps of one move after it.
fn thawed_stopped_then_started(dir: &tempfile::TempDir, id: &str, witness: u32, now: i64) {
    offline(dir, now, |manager| {
        thaw(manager, id, now, true).unwrap();
    });
    let (manager, live, _moved) = super::start::a_start(dir, now + 10);
    assert_eq!(stop_in(&live, id), Some(None));
    let serial = served(&live, id).0;
    assert!(
        Serial::new(serial).is_ahead_of(Serial::new(witness)),
        "{serial} {witness}"
    );
    let kinds: Vec<zone::journal::Kind> = frames_of(dir, id).iter().map(|frame| frame.0).collect();
    assert_eq!(
        kinds[..2],
        [zone::journal::Kind::Freeze, zone::journal::Kind::Thaw]
    );
    assert!(kinds.len() > 2, "{kinds:?}");
    drop(manager);
}

/// `OutOfReach` where W lies 2^31 - 1 and 2^31 ahead of H, with room from F = H + 100: the thaw
/// names the thaw with the server stopped and no reset, and that thaw and a start serve the zone
/// past W. The control: W 2^31 - 2 ahead of H, which the thaw passes in one frame at once. Break:
/// name the reset for this case, and the first assertion fails.
#[test]
fn a_thaw_out_of_reach_lands_with_the_server_stopped() {
    for (ahead, reaches) in [
        ((1 << 31) - 2, true),
        ((1 << 31) - 1, false),
        (1 << 31, false),
    ] {
        let witness = H.wrapping_add(ahead);
        let (dir, manager, _live) = frozen_at_h(H + 100, witness);
        if reaches {
            thaw(&manager, "new-test", NOW + 20, true).unwrap();
            continue;
        }
        let refusal = refused_thaw(&manager);
        assert!(
            refusal.contains("`tadoru zone thaw new-test --serial-bump` with the server stopped")
                && !refusal.contains("reset"),
            "{refusal}"
        );
        drop(manager);
        thawed_stopped_then_started(&dir, "new-test", witness, NOW + 30);
    }
}

/// A thaw refused with `Exhausted` where W lies less than 2^31 - 1 ahead of H, as F = 0 with
/// H = W = 2^31 - 1, names the reset alone. The reset with the server stopped, a start, and the
/// thaw lands in one frame. Its control: the same thaw before the reset is refused. Break: name
/// the thaw with the server stopped for this case.
#[test]
fn a_thaw_with_a_spent_history_lands_after_a_reset() {
    let (dir, manager, _live) = running(0);
    generation(
        &manager,
        "last",
        super::generation::replaced(records_at("lab.test", (1 << 31) - 1, 7)),
        NOW + 5,
    );
    freeze(&manager, "lab-test", NOW + 10);
    let edit = dir.path().join("config/zones/lab-test/records.zone");
    std::fs::write(&edit, records_at("lab.test", 5, 9)).unwrap();
    let refusal = thaw(&manager, "lab-test", NOW + 20, true)
        .unwrap_err()
        .to_string();
    assert!(
        refusal.contains("run `tadoru zone witness reset lab.test.`")
            && refusal.contains("start the server, and thaw again")
            && !refusal.contains("with the server stopped"),
        "{refusal}"
    );
    drop(manager);
    stopped(&dir)
        .witness()
        .reset_witness("lab.test", "uid:1000", UnixSeconds::new(NOW + 30))
        .unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 40, |_| {});
    replayed.unwrap();
    thaw(&manager, "lab-test", NOW + 50, true).unwrap();
    assert!(Serial::new(served(&live, "lab-test").0).is_ahead_of(Serial::new((1 << 31) - 1)));
}

/// `Exhausted` where W lies 2^31 - 1 ahead of H, with F = H, which a crash of a bump to the last
/// serial one frame from H leaves: the thaw names the reset and then the thaw with the server
/// stopped, and so does the stop of the start. Both, and a start, serve the zone past W. The
/// control: the reset alone, a start and a thaw in the server, which is refused with the words of a
/// thaw out of reach. Break: give the reset alone for this case.
#[test]
fn a_thaw_with_a_spent_history_out_of_reach_needs_the_reset_and_the_stopped_thaw() {
    for whole in [false, true] {
        let witness = H.wrapping_add((1 << 31) - 1);
        let (dir, manager, _live) = frozen_at_h(H, witness);
        let refusal = refused_thaw(&manager);
        assert!(
            refusal.contains(
                "run `tadoru zone witness reset new.test.`, then run `tadoru zone thaw \
                              new-test --serial-bump` with the server stopped"
            ),
            "{refusal}"
        );
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 25, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "new-test").unwrap().unwrap();
        assert!(
            stop.starts_with(STOP_BOUND)
                && stop.contains("after the reset, run `tadoru zone thaw new-test --serial-bump`"),
            "{stop}"
        );
        drop(manager);
        stopped(&dir)
            .witness()
            .reset_witness("new.test", "uid:1000", UnixSeconds::new(NOW + 30))
            .unwrap();
        match whole {
            true => thawed_stopped_then_started(&dir, "new-test", witness, NOW + 40),
            false => {
                let (manager, _live, _witness, replayed) = started(&dir, NOW + 40, |_| {});
                replayed.unwrap();
                let refusal = refused_thaw(&manager);
                assert!(
                    refusal.contains(
                        "Stop the server, run `tadoru zone thaw new-test --serial-bump` with the \
                         server stopped"
                    ),
                    "{refusal}"
                );
            }
        }
    }
}

/// W lies 2^31 - 1 behind H, and W is not F: a thaw with the server stopped keeps H, and the first
/// start stops the zone with `witness-bound`, since H lies past the bound from F. After a reset,
/// the second start serves H. The control: W = F, where the first start serves H. The zone is made
/// with the server stopped, since a generation that holds the witness refuses a candidate past the
/// bound. Break: a reset that keeps F, and the second start still stops the zone.
#[test]
fn a_thaw_behind_a_row_far_from_its_first_serial_takes_two_rounds() {
    for gap in [5u32, 0] {
        let (dir, manager, _live) = running(1);
        drop(manager);
        kept_frozen_journal(&dir, "new-test", H);
        offline(&dir, NOW + 10, |manager| {
            generation(
                manager,
                "new",
                zone_files("new-test", "new.test", H, 9),
                NOW + 10,
            );
        });
        root_files(&dir);
        let witness = H.wrapping_sub((1 << 31) - 1);
        {
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            let row = |first, serial| WitnessRow {
                spent_at: None,
                apex: wire("new.test"),
                first,
                serial,
                digest: Some([7; 32]),
                digest_version: zone::ContentDigest::VERSION,
                state: WitnessState::Served,
                zone_id: None,
                served_at: UnixSeconds::new(NOW),
                max_expire: Some(604_800),
            };
            let first = witness.wrapping_sub(gap);
            store
                .record(&[state::WitnessWrite::Serve(row(
                    Serial::new(first),
                    Serial::new(first),
                ))])
                .unwrap();
            if gap > 0 {
                store
                    .record(&[state::WitnessWrite::Serve(row(
                        Serial::new(first),
                        Serial::new(witness),
                    ))])
                    .unwrap();
            }
        }
        offline(&dir, NOW + 20, |manager| {
            thaw(manager, "new-test", NOW + 20, true).unwrap();
        });
        let (manager, live, _witness, replayed) = started(&dir, NOW + 30, |_| {});
        replayed.unwrap();
        let first_round = stop_in(&live, "new-test").unwrap();
        drop(manager);
        if gap == 0 {
            assert_eq!(first_round, None);
            continue;
        }
        assert!(
            first_round
                .as_deref()
                .is_some_and(|stop| stop.starts_with(STOP_BOUND)),
            "{first_round:?}"
        );
        stopped(&dir)
            .witness()
            .reset_witness("new.test", "uid:1000", UnixSeconds::new(NOW + 40))
            .unwrap();
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 50, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "new-test"), Some(None));
        assert_eq!(served(&live, "new-test").0, H);
    }
}

/// Put the row of `apex` by hand at F `first` and W `witness`, fenced where `fenced`, as a restore
/// or a crash can leave it.
fn row_by_hand(dir: &tempfile::TempDir, apex: &str, (first, witness): (u32, u32), fenced: bool) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    store
        .write_row_as_is(&WitnessRow {
            spent_at: None,
            apex: wire(apex),
            first: Serial::new(first),
            serial: Serial::new(witness),
            digest: Some([7; 32]),
            digest_version: zone::ContentDigest::VERSION,
            state: match fenced {
                true => WitnessState::Fenced,
                false => WitnessState::Served,
            },
            zone_id: None,
            served_at: UnixSeconds::new(NOW),
            max_expire: Some(604_800),
        })
        .unwrap();
}

/// The words of a refusal of `done`.
fn refused_with<T: std::fmt::Debug>(
    done: Result<T, crate::command::WitnessCommandError>,
) -> String {
    match done {
        Err(crate::command::WitnessCommandError::Refused(words)) => words,
        other => panic!("{other:?}"),
    }
}

/// A frozen zone at H = 0 behind a fenced row at F = 0 and W = 2^31 - 1: no raise has room, so
/// `accept` and `raise` both name the reset, then the thaw with the server stopped, and a start.
/// Run in that order, the zone serves past W. The control: the same zone behind a fenced row at W =
/// 100, where both name a raise from 101 to 2^31 - 2, a start and the thaw, and run in that order
/// the zone serves. Break: name the thaw and then accept for the frozen zone behind its row, as
/// before, and the printed way out never lifts the fence.
#[test]
fn a_frozen_zone_behind_a_fenced_row_gets_a_way_out_that_lands() {
    for spent in [false, true] {
        let (dir, manager, _live) = running(0);
        freeze(&manager, "lab-test", NOW + 5);
        drop(manager);
        let witness = match spent {
            true => (1 << 31) - 1,
            false => 100,
        };
        row_by_hand(&dir, "lab.test", (0, witness), true);
        let accepted = stopped(&dir)
            .witness()
            .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 10))
            .unwrap();
        let (_, why) = &accepted.left_out[0];
        let raised = refused_with(stopped(&dir).witness().raise_witness(
            "lab.test",
            match spent {
                true => Serial::new(5),
                false => Serial::new((1 << 31) - 1),
            },
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 10),
        ));
        match spent {
            true => {
                for words in [why, &raised] {
                    assert!(
                        words.contains("tadoru zone witness reset lab.test.")
                            && words.contains("with the server still stopped"),
                        "{words}"
                    );
                }
                stopped(&dir)
                    .witness()
                    .reset_witness("lab.test", "uid:1000", UnixSeconds::new(NOW + 20))
                    .unwrap();
                thawed_stopped_then_started(&dir, "lab-test", witness, NOW + 30);
            }
            false => {
                assert!(
                    why.contains("raise lab.test. <serial>")
                        && why.contains("from 101 to 2147483646")
                        && why.contains("thaw it with `tadoru zone thaw lab-test --serial-bump`")
                        && !why.contains("reset"),
                    "{why}"
                );
                stopped(&dir)
                    .witness()
                    .raise_witness(
                        "lab.test",
                        Serial::new(101),
                        None,
                        None,
                        "uid:1000",
                        UnixSeconds::new(NOW + 20),
                    )
                    .unwrap();
                let (manager, live, _witness, replayed) = started(&dir, NOW + 30, |_| {});
                replayed.unwrap();
                thaw(&manager, "lab-test", NOW + 40, true).unwrap();
                assert_eq!(stop_in(&live, "lab-test"), Some(None));
                assert!(Serial::new(served(&live, "lab-test").0).is_ahead_of(Serial::new(101)));
            }
        }
    }
}

/// A `raise` of a row with no room past it, W = F + 2^31 - 2, names the reset, and not a highest
/// serial behind W. The reset and the raise then land. The control: W = F + 2^31 - 3, where the
/// raise to W + 1 is taken at once. Break: name F + 2^31 - 2 as the highest serial, which lies
/// behind W.
#[test]
fn a_raise_with_no_room_names_the_reset() {
    for room in [true, false] {
        let (dir, manager, _live) = running(0);
        drop(manager);
        let witness = match room {
            true => (1 << 31) - 3,
            false => (1 << 31) - 2,
        };
        row_by_hand(&dir, "lab.test", (0, witness), false);
        let done = stopped(&dir).witness().raise_witness(
            "lab.test",
            Serial::new(witness + 1),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW),
        );
        if room {
            done.unwrap();
            continue;
        }
        let words = refused_with(done);
        assert!(
            words.contains("tadoru zone witness reset lab.test.") && !words.contains("highest"),
            "{words}"
        );
        stopped(&dir)
            .witness()
            .reset_witness("lab.test", "uid:1000", UnixSeconds::new(NOW + 10))
            .unwrap();
        stopped(&dir)
            .witness()
            .raise_witness(
                "lab.test",
                Serial::new(witness + 1),
                None,
                None,
                "uid:1000",
                UnixSeconds::new(NOW + 20),
            )
            .unwrap();
    }
}

/// `raise_room` gives exactly the serials that a raise past a row takes: ahead of W, with room for
/// one more serial inside the bound from F, and one thaw frame from H where the zone is frozen.
/// Over hand cases across the wrap of 2^32, W behind H among them, and a seeded sample with serials
/// near each edge. Break: start the range at W + 1 alone, and a row behind H across the wrap gives
/// no range.
#[test]
fn the_room_of_a_raise_is_exactly_the_serials_that_it_takes() {
    let takes = |first: u32, witness: u32, head: Option<u32>, serial: u32| {
        Serial::new(serial).is_ahead_of(Serial::new(witness))
            && zone::is_inside_bound(Serial::new(serial.wrapping_add(1)), Serial::new(first))
            && head.is_none_or(|head| zone::thaws_past(Serial::new(head), Serial::new(serial)))
    };
    let within =
        |(low, high): (u32, u32), serial: u32| serial.wrapping_sub(low) <= high.wrapping_sub(low);
    let hold = |first: u32, witness: u32, head: Option<u32>, serial: u32| {
        let room = crate::command::witness::command::raise_room(
            Serial::new(first),
            Serial::new(witness),
            head.map(Serial::new),
        );
        assert_eq!(
            room.is_some_and(|(low, high)| within((low.value(), high.value()), serial)),
            takes(first, witness, head, serial),
            "{first} {witness} {head:?} {serial} {room:?}"
        );
        if let Some((low, high)) = room {
            assert!(takes(first, witness, head, low.value()), "{room:?}");
            assert!(takes(first, witness, head, high.value()), "{room:?}");
        }
    };
    // W eight behind H, across the wrap: the room begins at H.
    let room = crate::command::witness::command::raise_room(
        Serial::new(u32::MAX - 4),
        Serial::new(u32::MAX - 4),
        Some(Serial::new(3)),
    );
    assert_eq!(room.map(|room| room.0), Some(Serial::new(3)));
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut draw = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..100_000 {
        let first = (draw() >> 32) as u32;
        let witness = first.wrapping_add((draw() >> 33) as u32);
        let head = match draw() % 3 {
            0 => None,
            1 => Some((draw() >> 32) as u32),
            _ => Some(witness.wrapping_add((draw() % 9) as u32).wrapping_sub(4)),
        };
        let near = [
            witness.wrapping_add(1),
            first.wrapping_add((1 << 31) - 2),
            head.unwrap_or(0),
            head.unwrap_or(0).wrapping_add((1 << 31) - 2),
        ];
        let serial = match draw() % 3 {
            0 => (draw() >> 32) as u32,
            _ => near[(draw() % 4) as usize]
                .wrapping_add((draw() % 3) as u32)
                .wrapping_sub(1),
        };
        hold(first, witness, head, serial);
    }
}

/// A frozen zone whose row lies behind its head across the wrap of 2^32, H = 3 and F = W = 2^32 -
/// 5, takes a `raise` to H + 1, which the old room refused with the reset. Run to the end, a start
/// and the thaw serve the zone past the raised serial. The control: the row at H, which takes the
/// same raise. Break: start the range at W + 1, and the raise is refused.
#[test]
fn a_raise_past_a_row_behind_the_head_across_the_wrap_lands() {
    for witness in [u32::MAX - 4, 3] {
        let (dir, manager, _live) = running(3);
        freeze(&manager, "lab-test", NOW + 5);
        drop(manager);
        row_by_hand(&dir, "lab.test", (witness, witness), false);
        stopped(&dir)
            .witness()
            .raise_witness(
                "lab.test",
                Serial::new(4),
                None,
                None,
                "uid:1000",
                UnixSeconds::new(NOW + 10),
            )
            .unwrap();
        let (manager, live, _witness, replayed) = started(&dir, NOW + 20, |_| {});
        replayed.unwrap();
        thaw(&manager, "lab-test", NOW + 30, true).unwrap();
        assert_eq!(stop_in(&live, "lab-test"), Some(None));
        assert!(Serial::new(served(&live, "lab-test").0).is_ahead_of(Serial::new(4)));
    }
}

/// A zone made over a kept journal frozen at H, where its apex served W = H + 2^31 - 1 from F = H,
/// has no room past W: the refusal names the zone made with the server stopped, then the reset,
/// then the thaw with the server stopped, and a start. Run in that order, the zone serves past W.
/// The control: F = H + 100, whose refusal names no reset, and whose way out, the zone made and
/// thawed with the server stopped and a start, serves too. Break: name the thaw and the start alone
/// where there is no room, and that start stops the zone at the bound.
#[test]
fn a_zone_made_over_a_frozen_journal_with_no_room_lands_by_its_way_out() {
    for first in [H, H + 100] {
        let witness = H.wrapping_add((1 << 31) - 1);
        let (dir, manager, _live) = running(1);
        kept_frozen_journal(&dir, "new-test", H);
        seat_row(&manager, "new.test", first);
        raise_row(&manager, "new.test", witness);
        let refusal = manager
            .submit(
                crate::command::tests::command("new", zone_files("new-test", "new.test", H, 9)),
                UnixSeconds::new(NOW + 10),
            )
            .unwrap_err()
            .to_string();
        assert_eq!(
            refusal.contains("tadoru zone witness reset new.test."),
            first == H,
            "{refusal}"
        );
        drop(manager);
        offline(&dir, NOW + 20, |manager| {
            generation(
                manager,
                "new-stopped",
                zone_files("new-test", "new.test", H, 9),
                NOW + 20,
            );
        });
        root_files(&dir);
        if first == H {
            stopped(&dir)
                .witness()
                .reset_witness("new.test", "uid:1000", UnixSeconds::new(NOW + 30))
                .unwrap();
        }
        thawed_stopped_then_started(&dir, "new-test", witness, NOW + 40);
    }
}
