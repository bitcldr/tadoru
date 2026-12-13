//! The tests of the ids of the rows: the first id of a start, the bound of 2^53, the ids in
//! memory, and the histories of runs, losses and steps of the clock.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rand::rngs::StdRng;
use rand::{Rng as _, SeedableRng as _};

use super::ids::{
    Again, Began, Exhausted, Ids, Log, MOST_UNSYNCED, RESERVE, Reserved, Withheld, began, first_id,
    next_end,
};

/// 2^53, written out.
const TWO_TO_53: u64 = 9_007_199_254_740_992;

/// 2 December 2025, 18:13:20 UTC, in milliseconds.
const NOW: i64 = 1_764_699_200_000;

/// The clock line of [`NOW`]: `NOW` times 1024.
const NOW_LINE: u64 = 1_807_051_980_800_000;

/// The last range below 2^53 fits, and one id more is refused, by the reserved end, by the clock
/// line and by a clock that overflows. Break: compare with `<` in `first_id`, or drop the check of
/// `next_end`.
#[test]
fn a_range_past_two_to_the_53_is_refused() {
    let last = TWO_TO_53 - 1_048_576;
    assert_eq!(
        first_id(Some(last), None, 0).unwrap(),
        (9_007_199_253_692_416, TWO_TO_53)
    );
    assert!(matches!(
        first_id(Some(last + 1), None, 0),
        Err(Exhausted {
            from: 9_007_199_253_692_417
        })
    ));
    assert_eq!(
        first_id(None, None, 8_796_093_021_184).unwrap(),
        (9_007_199_253_692_416, TWO_TO_53)
    );
    assert!(matches!(
        first_id(None, None, 8_796_093_021_185),
        Err(Exhausted { .. })
    ));
    assert!(matches!(
        first_id(None, None, i64::MAX),
        Err(Exhausted { .. })
    ));
    assert_eq!(first_id(None, None, -5).unwrap(), (1, 1_048_577));
    assert_eq!(next_end(TWO_TO_53 - 10).unwrap(), TWO_TO_53);
    assert!(matches!(next_end(TWO_TO_53), Err(Exhausted { .. })));
}

/// `give` stops at the end, `due` turns once fewer than half a range is left and never at 2^53,
/// and `extend` never lowers the end. The writer reports each sync, so the bound of the ids that
/// no sync covered stays out of the way. Break: give at `next <= end`, turn `due` at `<=`, or let
/// `extend` take an older end.
#[test]
fn the_ids_stop_at_the_end_and_ask_for_more_at_half() {
    let mut ids = Ids::starting(1, 1_048_577);
    ids.start_synced();
    for want in 1..=524_288 {
        assert_eq!(ids.give(), Ok(want));
    }
    assert!(!ids.due(), "half a range is left");
    ids.synced(524_288);
    assert_eq!(ids.give(), Ok(524_289));
    assert!(ids.due());
    while ids.give().is_ok() {}
    assert_eq!(ids.next(), 1_048_577);
    assert_eq!(ids.give(), Err(Withheld::Unreserved));

    ids.extend(Reserved::committed(2_097_153));
    assert_eq!(ids.end(), 2_097_153);
    ids.extend(Reserved::committed(1_048_577));
    assert_eq!(ids.end(), 2_097_153, "an older reservation lowers nothing");
    assert_eq!(ids.give(), Err(Withheld::Unsynced));
    ids.synced(1_048_576);
    assert_eq!(ids.give(), Ok(1_048_577));

    let last = Ids::starting(TWO_TO_53 - 3, TWO_TO_53);
    assert!(!last.due(), "no range is left past 2^53");
}

/// A report of the writer through `Ids::synced`. A report of an id that is not given yet trips the
/// assertion of a debug build, and changes nothing in either build.
fn report(ids: &mut Ids, last: u64) {
    let ahead = last >= ids.next();
    let reported = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ids.synced(last)));
    assert_eq!(reported.is_err(), ahead && cfg!(debug_assertions));
}

/// A run holds at most 2^19 ids that no sync covered: `give` refuses the next one as unsynced, a
/// report of the writer moves the bound, a report below the one before lowers nothing, and a
/// report of an id not given yet changes nothing. Break: compare at `>=` in `give`, let `synced`
/// take a lower report, or let it take an id that was not given.
#[test]
fn the_ids_that_no_sync_covered_stop_at_two_to_the_19() {
    let mut ids = Ids::starting(1_000, 10_000_000);
    ids.start_synced();
    for want in 1_000..1_000 + 524_288 {
        assert_eq!(ids.give(), Ok(want));
    }
    assert_eq!(ids.give(), Err(Withheld::Unsynced));
    assert_eq!(ids.next(), 525_288, "a refused id is not given");

    ids.synced(1_009);
    for want in 525_288..525_293 {
        assert_eq!(ids.give(), Ok(want));
    }
    ids.synced(5);
    for want in 525_293..525_298 {
        assert_eq!(ids.give(), Ok(want), "a lower report lowers nothing");
    }
    assert_eq!(ids.give(), Err(Withheld::Unsynced));

    report(&mut ids, 525_298);
    report(&mut ids, u64::MAX);
    assert_eq!(
        ids.give(),
        Err(Withheld::Unsynced),
        "a report of an id not given yet changes nothing"
    );
    report(&mut ids, 525_297);
    for want in 525_298..525_298 + 1_000 {
        assert_eq!(ids.give(), Ok(want));
    }
}

/// The history that a report from the future broke: the start frame of id 1 synced, then reports
/// of ids that were not given yet, and no frame of rows synced. A restore of the part saved at the
/// start, with every synced frame kept, starts a whole range past the start frame, so every id
/// that the run gave must be below that. Break: let `synced` take an id that was not given, as the
/// last id given.
#[test]
fn a_report_of_an_id_not_given_moves_no_bound() {
    let (first, end) = first_id(None, None, 0).unwrap();
    assert_eq!((first, end), (1, 1_048_577));
    let saved = end;
    let mut ids = Ids::starting(first, end);
    ids.start_synced();
    let mut last = 0;
    for _ in 0..3 {
        while let Ok(id) = ids.give() {
            last = id;
            if ids.due() {
                ids.extend(Reserved::committed(next_end(ids.end()).unwrap()));
            }
        }
        report(&mut ids, u64::MAX);
    }
    assert_eq!(
        last, 524_288,
        "no sync covered a row, so the bound stays at 2^19"
    );
    let (again, _) = first_id(Some(saved), Some(first), 0).unwrap();
    assert_eq!(again, 1_048_578);
    assert!(last < again);
}

/// No id goes out before the writer reports the sync of the start frame. So a run cut before that
/// sync gave nothing, and a start after it with an older part restored, beside a log that holds
/// no frame of the run, gives no id twice. Break: open the bound in `Ids::starting`, or let a
/// second `start_synced` move it.
#[test]
fn no_id_goes_out_before_the_start_frame_is_synced() {
    let (first, end) = first_id(Some(5_000_000), Some(2_000_000), 0).unwrap();
    let mut cut = Ids::starting(first, end);
    for _ in 0..1_000 {
        assert_eq!(cut.give(), Err(Withheld::Unsynced));
    }
    report(&mut cut, first - 1);
    assert_eq!(
        cut.give(),
        Err(Withheld::Unsynced),
        "a report of rows opens nothing"
    );
    assert_eq!(cut.next(), first);

    let (again, again_end) = first_id(Some(4_000_000), Some(2_000_000), 0).unwrap();
    let mut ids = Ids::starting(again, again_end);
    ids.start_synced();
    for want in again..again + 524_288 {
        assert_eq!(ids.give(), Ok(want));
    }
    ids.start_synced();
    assert_eq!(
        ids.give(),
        Err(Withheld::Unsynced),
        "a second call opens no more"
    );
}

/// What happens to the part before a start.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fate {
    Kept,
    Lost,
    /// A copy of the part from an earlier point, as a restore of an older part by hand.
    Older,
}

/// Whether a start can give again an id that an earlier run gave: the part was lost or an older
/// copy came back, and the log lost ids that it synced.
fn may_repeat(fate: Fate, synced_lost: bool) -> bool {
    fate != Fate::Kept && synced_lost
}

/// Over many random histories of runs, losses and steps of the clock, an id comes twice only after
/// a start that [`may_repeat`] lets: one that lost the part, and found the log without ids that it
/// had synced. Each run syncs a start frame with its first id before it gives one, and the newest
/// id of the log counts it, as the start of the log reports it. A run leaves at most
/// [`MOST_UNSYNCED`] ids past what it synced, as [`Ids::give`] holds them. A run
/// after such a start goes on from its ids, so the start is any between the two gives. A start
/// that finds the part lost beside a segment says that the ids can begin again. And every id given
/// is below the end that the part held when it was given. Break: drop the reserved end or the floor
/// past the newest id from `first_id`, or the arm of `Again::Lost` in `began`.
#[test]
fn an_id_comes_twice_only_where_the_part_and_what_the_log_synced_are_both_lost() {
    let mut rng = StdRng::seed_from_u64(0x7172_6964);
    let (mut twice, mut said) = (0usize, 0usize);
    for _ in 0..2_000 {
        let mut part: Option<u64> = None;
        let mut copies: Vec<Option<u64>> = vec![None];
        let mut newest: Option<u64> = None;
        let mut most_synced: Option<u64> = None;
        let mut given: Vec<(u64, u64, usize)> = Vec::new();
        let mut allowed: Vec<bool> = Vec::new();
        let mut now: i64 = rng.random_range(0..3);
        for run in 0..8 {
            let fate = match rng.random_range(0..6) {
                0 => Fate::Lost,
                1 => Fate::Older,
                _ => Fate::Kept,
            };
            match fate {
                Fate::Kept => {}
                Fate::Lost => part = None,
                Fate::Older => part = copies[rng.random_range(0..copies.len())],
            }
            if rng.random_bool(0.2) {
                newest = newest.and_then(|id| id.checked_sub(rng.random_range(0..3 * RESERVE)));
                newest = newest.filter(|id| *id > 0);
            }
            now = match rng.random_range(0..4) {
                0 => now - rng.random_range(0..86_400_000),
                1 => now + rng.random_range(0..2_000),
                _ => now,
            };
            let segment = newest.is_some();
            let log = Log {
                store: None,
                newest,
                made: None,
                remade: false,
            };
            let (first, mut end) = first_id(part, newest, now).unwrap();
            let start_began = began(part, log);
            allowed.push(may_repeat(fate, newest < most_synced));
            part = Some(end);
            copies.push(part);
            // The start frame of the run, synced before its first id goes out.
            newest = Some(newest.unwrap_or(0).max(first));
            most_synced = most_synced.max(newest);

            let count = rng.random_range(0..3 * RESERVE);
            let mut next = first;
            while next < first + count {
                if end - next < RESERVE / 2 {
                    end = next_end(end).unwrap();
                    part = Some(end);
                    copies.push(part);
                }
                let take = (first + count - next).min(RESERVE / 4);
                assert!(next + take <= part.unwrap(), "an id past the reserved end");
                next += take;
            }
            let range = (first, next);
            for (from, to, at) in &given {
                if range.0 < *to && *from < range.1 {
                    twice += 1;
                    assert!(
                        allowed[at + 1..=run].iter().any(|lost| *lost),
                        "an id of run {at} came again in run {run} with no start between that \
                         lost the part and what the log synced"
                    );
                }
            }
            if fate == Fate::Lost && segment {
                said += 1;
                assert_eq!(start_began, Began::Again(Again::Lost));
            }
            if count > 0 {
                given.push((range.0, range.1, run));
                let unsynced = rng.random_range(0..=MOST_UNSYNCED.min(count));
                if unsynced < count {
                    newest = newest.max(Some(first + count - unsynced - 1));
                    most_synced = most_synced.max(newest);
                }
            }
        }
    }
    assert!(
        twice > 0,
        "no history gave an id twice, so the test checks nothing"
    );
    assert!(said > 0);
}

/// Whether the shifted history of the next test gives an id twice. It is the one value that a
/// change of the rule of a start turns.
const THE_SHIFTED_HISTORY_REPEATS: bool = false;

/// The history of a run that syncs no row: a first run syncs ids up to 100 under an end of
/// 1,048,577, with the clock at 1970. A second run starts past the floor, syncs its start frame,
/// gives the waiting row of its first id and is cut before its flush. Then the older copy of the
/// part comes back, with the frames kept, so the newest id of the log is the first id of the start
/// frame. The third run starts a whole range past it. Break: let the newest id of the log leave out
/// the start frame, or drop the floor past the newest id from `first_id`.
#[test]
fn a_run_that_synced_no_row_before_an_older_part_came_back_does_not_repeat() {
    let (first, end) = first_id(None, None, 0).unwrap();
    assert_eq!((first, end), (1, 1_048_577));
    let older = Some(end);
    let (second, _) = first_id(older, Some(100), 0).unwrap();
    assert_eq!(
        second, 1_048_677,
        "the floor is a whole range past the newest frame"
    );
    let waiting = second;
    let newest = Some(100.max(second));
    let (third, _) = first_id(older, newest, 0).unwrap();
    assert_eq!(third, 2_097_254);
    assert_eq!(third <= waiting, THE_SHIFTED_HISTORY_REPEATS);
}

/// The history of the plan pass, with the waiting row of the older end: a first run syncs ids up
/// to 100 under an end of 1,048,577, a second run gives the waiting row 1,048,577 and is cut, and
/// the older part comes back with the frames kept, the clock at 1970. The floor past the newest
/// frame puts the start above that row. Break: drop the floor from `first_id`.
#[test]
fn the_waiting_row_of_an_older_end_does_not_come_again() {
    let (_, end) = first_id(None, None, 0).unwrap();
    assert_eq!(end, 1_048_577);
    let waiting = 1_048_577;
    let (again, _) = first_id(Some(end), Some(100), 0).unwrap();
    assert_eq!(again, 1_048_677);
    assert!(again > waiting);
}

/// Over random histories whose syncs fail for a long time, the real ids of each run stop at the
/// bound of the ids that no sync covered. So a start after the part is lost, or an older copy of it
/// comes back, with every synced frame kept, gives no id twice: the start frame of each run and the
/// frames that a sync covered are in the newest id. Some runs are cut before their start frame
/// syncs, and give nothing. Break: drop the check of `MOST_UNSYNCED` in `give`, or open the bound
/// in `Ids::starting`.
#[test]
fn a_run_whose_syncs_fail_for_long_gives_no_id_twice() {
    let mut rng = StdRng::seed_from_u64(0x7379_6e63);
    for _ in 0..12 {
        let mut part: Option<u64> = None;
        let mut copies: Vec<Option<u64>> = vec![None];
        let mut newest: Option<u64> = None;
        let mut given: Vec<(u64, u64)> = Vec::new();
        for _ in 0..4 {
            match rng.random_range(0..3) {
                0 => part = None,
                1 => part = copies[rng.random_range(0..copies.len())],
                _ => {}
            }
            let (first, end) = first_id(part, newest, 0).unwrap();
            let mut ids = Ids::starting(first, end);
            part = Some(end);
            copies.push(part);
            // A cut before the sync of the start frame leaves no frame of the run.
            if rng.random_bool(0.75) {
                ids.start_synced();
                newest = Some(newest.unwrap_or(0).max(first));
            }
            let tries = rng.random_range(0..3 * RESERVE);
            let mut last = None;
            for n in 0..tries {
                if ids.due() {
                    let next = next_end(ids.end()).unwrap();
                    part = Some(next);
                    copies.push(part);
                    ids.extend(Reserved::committed(next));
                }
                match ids.give() {
                    Ok(id) => last = Some(id),
                    Err(Withheld::Unsynced) => {}
                    Err(Withheld::Unreserved) => panic!("the writer reserved in time"),
                }
                // The syncs fail for long stretches, and now and then one goes through.
                if n % 600_000 == 599_999
                    && rng.random_bool(0.3)
                    && let Some(id) = last
                {
                    ids.synced(id);
                    newest = newest.max(Some(id));
                }
            }
            if let Some(id) = last {
                for (from, to) in &given {
                    assert!(
                        id < *from || *to <= first,
                        "the run from {first} to {id} gave an id of {from} to {to}"
                    );
                }
                given.push((first, id + 1));
            }
        }
    }
}

/// The floor past the newest frame passes every id that no sync covered only while fewer than a
/// range of them stand.
#[test]
fn the_ids_that_no_sync_covered_are_fewer_than_a_range() {
    const { assert!(MOST_UNSYNCED < 1_048_576) };
}

/// After the part and the newest rows are both lost, the clock line keeps the ids apart once the
/// clock moved on by more than a range of ids, and only then. Break: drop the clock line from
/// `first_id`.
#[test]
fn the_clock_line_keeps_the_ids_apart_after_both_losses_once_the_clock_moved_on() {
    let (first, end) = first_id(None, None, NOW).unwrap();
    assert_eq!((first, end), (NOW_LINE, 1_807_051_981_848_576));
    // A run gives 1,000 ids and syncs none, and the part goes with them.
    let given = (first, first + 1_000);
    let (soon, _) = first_id(None, None, NOW).unwrap();
    assert!(soon < given.1, "with the clock still, the ids come again");
    let (later, _) = first_id(None, None, NOW + 2_000).unwrap();
    assert_eq!(later, 1_807_051_982_848_000);
    assert!(later >= end);
}
