//! Step 1 of a redaction deletes a numbered segment that no build can clear while the rollups
//! run: the rollups forget it, and the daily and hourly lists after the job are those of a start
//! of the process after the delete.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::fault_tests::{attach_again, frames_under, hour_of, seal_of, step_until_job, synced};
use super::step_one_tests::redact;
use crate::durable::Tree;
use crate::flow::testing::{HOUR, NOW, Run, frames, free, send, step_shown, taken};
use crate::frame::{self, Before, Body, Kind};
use crate::rollup::{DAY_MS, Months, OwnedLists};

/// The frames of gaps past the last frame of segment 1: more than the index of a trailer holds.
const PAST_BOUNDS: u32 = 2_100;

/// The daily lists of a day: the hours that they miss, the hours that each list names, and the
/// lists.
type Daily = (u32, [u32; 3], OwnedLists);

/// The keys of the names of the hourly lists, by their hour.
type Hourly = BTreeMap<i64, BTreeSet<String>>;

/// The start of the day of [`NOW`].
const DAY: i64 = NOW - NOW.rem_euclid(DAY_MS);

/// A run whose segment 1 holds rows of the hour of [`NOW`] and, from the close of that hour, its
/// hourly lists, which the seal of the hour names. The segment then passes the bound of the
/// index of a trailer and ends in a torn frame of rows: a kept segment whose input is not known,
/// with a number, below the open segment of the next start. The path of segment 1.
fn bounds_segment(run: &mut Run) -> PathBuf {
    send(run, 0, 5, NOW);
    taken(run);
    synced(run);
    step_shown(run, Duration::from_secs(3_600));
    run.step_until("the seal of the hour", Duration::from_secs(600), |_| {
        seal_of(&run.telemetry(), hour_of(NOW))
    });
    assert!(run.stop());
    let (name, _) = frames(&run.telemetry())
        .into_iter()
        .find(|(_, frames)| {
            frames
                .first()
                .and_then(|frame| frame.head)
                .is_some_and(|(_, number)| number == 1)
        })
        .unwrap();
    let path = run.telemetry().join(name);
    let bytes = std::fs::read(&path).unwrap();
    let (mut end, mut last, mut rows_at) = (0, 0, None);
    let mut unpacked = Vec::new();
    while let Ok(frame::Read::Valid { header, .. }) =
        frame::read(&bytes, end, Before::default(), &mut unpacked)
    {
        if header.kind == Kind::TrailerPart {
            break;
        }
        if header.kind == Kind::Rows {
            rows_at = Some(end);
        }
        last = header.number;
        end += header.frame_len();
    }
    let mut kept = bytes[..end].to_vec();
    for n in 1..=PAST_BOUNDS {
        let gap = Body::Gap(frame::Gap {
            from_at: NOW,
            to_at: NOW + 1_000,
            rows: Some(1),
            cause: frame::GapCause::Dropped,
        });
        kept.extend(frame::write(last + n, &gap).unwrap());
    }
    let Ok(frame::Read::Valid { body, .. }) =
        frame::read(&bytes, rows_at.unwrap(), Before::default(), &mut unpacked)
    else {
        panic!("the frame of rows of segment 1 does not read");
    };
    let torn = frame::write(last + PAST_BOUNDS + 1, &body).unwrap();
    kept.extend_from_slice(&torn[..torn.len() - 9]);
    std::fs::write(&path, &kept).unwrap();
    attach_again(run);
    path
}

/// Start the run on its log, send rows of the hour of its clock, and give it the job of a
/// redaction. Wait until step 1 deleted segment 1 at `path`.
fn start_and_redact(run: &mut Run, path: &Path) {
    run.start(free());
    run.until_started();
    assert_eq!(
        run.flow().health().rollups_stopped,
        None,
        "the rollups do not run"
    );
    let at = run.flow().shared().clock.wall_ms();
    send(run, 5, 5, at);
    taken(run);
    synced(run);
    redact(run);
    run.step_until("the delete of segment 1", Duration::from_secs(10), |_| {
        !path.exists()
    });
}

/// The daily lists and the hourly lists that the run writes, once its job set its boundary and
/// the day of [`NOW`] is past: the daily lists of that day, and the keys of the names of the
/// hourly lists in the log, by their hour.
fn lists_after_the_day(run: &Run) -> (Daily, Hourly) {
    step_until_job(run, "the boundary", |job| job.boundary.is_some());
    let now = run.flow().shared().clock.wall_ms();
    let past = u64::try_from((DAY + DAY_MS - now) / 1_000).unwrap();
    run.step(Duration::from_secs(past));
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let daily = |tree: &Tree| {
        Months::read(tree)
            .unwrap()
            .files
            .into_iter()
            .flat_map(|file| file.daily)
            .filter(|daily| daily.day == DAY)
            .map(|daily| (daily.missing, daily.named, daily.lists))
            .collect::<Vec<_>>()
    };
    run.step_until("the daily lists", Duration::from_secs(7_200), |_| {
        !daily(&tree).is_empty()
    });
    let mut daily = daily(&tree);
    assert_eq!(daily.len(), 1);
    let mut hourly = Hourly::new();
    frames_under(&run.telemetry().join("log"), &mut |_, body| {
        if let Body::HourlyLists(lists) = body {
            hourly
                .entry(lists.hour)
                .or_default()
                .extend(lists.lists.names.entries.iter().map(|e| e.key.to_owned()));
        }
    });
    (daily.pop().unwrap(), hourly)
}

/// Step 1 deletes segment 1, a kept segment past the bound of the index whose input is not
/// known, while the rollups run: they forget it, as a prune makes them do. The daily lists of its
/// day miss the hour whose lists it held, and they and the hourly lists are those of a run that
/// starts again after the delete, but for the dark hour that the rule of a hole leaves at that
/// start. Break: leave out the forget of the segment in the rollups.
#[test]
fn a_delete_of_step_1_while_the_rollups_run_leaves_the_lists_of_a_restart() {
    let mut run = Run::new();
    run.start(free());
    run.until_started();
    let path = bounds_segment(&mut run);
    start_and_redact(&mut run, &path);
    let forgot = || {
        run.flow()
            .shared()
            .redaction_hooks
            .step_one_forgot
            .lock()
            .unwrap()
            .clone()
    };
    run.until("the rollups at the delete", |_| forgot().is_some());
    let (before, after) = forgot().unwrap();
    assert!(before.contains(&1), "the rollups did not know segment 1");
    assert!(!after.contains(&1), "the rollups still know segment 1");
    let (daily, hourly) = lists_after_the_day(&run);
    let hour = (hour_of(NOW) - DAY) / HOUR;
    assert_ne!(
        daily.0 & (1 << hour),
        0,
        "the hour of segment 1 is not missing"
    );
    assert!(!hourly.contains_key(&hour_of(NOW)));
    assert!(!daily.2.names.entries.is_empty());
    drop(run);

    let mut again = Run::new();
    again.start(free());
    again.until_started();
    let path = bounds_segment(&mut again);
    start_and_redact(&mut again, &path);
    // The stop comes after the early seal of the job, whose lists the next start keeps: the
    // delete of segment 1 can end before the job writes it.
    again.step_until(
        "the early seal of the job",
        Duration::from_secs(600),
        |_| seal_of(&again.telemetry(), hour_of(NOW) + HOUR),
    );
    assert!(again.stop());
    again.start(free());
    again.until_started();
    // The start meets a hole: step 1 deleted segment 1 under a floor of none, so the hours from
    // its open hour through the bound of the first head left are dark, with no seal. The daily
    // lists miss the last of them too. The first keeps the lists of the early seal of the job.
    let dark = again.flow().health().uncounted.expect("a dark range");
    assert_eq!(
        (dark.from, dark.through),
        (hour_of(NOW) + HOUR, hour_of(NOW) + 2 * HOUR)
    );
    let (again_daily, again_hourly) = lists_after_the_day(&again);
    let mut expected = daily;
    expected.0 |= 1 << ((dark.through - DAY) / HOUR);
    assert_eq!((again_daily, again_hourly), (expected, hourly));
}
