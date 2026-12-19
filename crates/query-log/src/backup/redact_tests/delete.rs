//! A delete of a segment by retention while a backup copies the log: the copy holds `prune.lock`
//! from before its list, so the writer counts a refusal and deletes no segment that the list
//! named until the copy ends. The archive holds each of them, and its restore reads every row.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::fixture::{Freeze, copy_tree_with, freeze_now, synced, tick_until};
use crate::backup::testing::{prune_lock, restored, seals};
use crate::backup::{Point, TREE};
use crate::durable::hooks::Recorder;
use crate::flow::FLUSH_EVERY;
use crate::flow::testing::{NOW, PATIENCE, Run, free, once, row, send as send_at, taken, until};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::retention::{MAX_SEGMENTS, Policy};
use crate::rollup::bench::segment_paths;

/// The hold of `prune.lock` of the state root `root` on the real lock, with each refusal counted
/// in `refused`.
fn counted(root: &Path, refused: &Arc<AtomicUsize>) -> Arc<dyn KeepBackupsOut> {
    let (lock, refused) = (prune_lock(root), Arc::clone(refused));
    Arc::new(move || -> Result<Option<Hold>, crate::StoreError> {
        let held = KeepBackupsOut::try_hold(&lock)?;
        if held.is_none() {
            refused.fetch_add(1, Ordering::AcqRel);
        }
        Ok(held)
    })
}

/// The highest segment that a seal of the state root `root` covers a frame of.
fn covered(root: &Path) -> u64 {
    seals(root)
        .iter()
        .filter_map(|seal| seal.covers)
        .map(|at| at.segment)
        .max()
        .unwrap_or(0)
}

/// A log of a few segments of the hour of [`NOW`] whose seal covers them, and a prune that wants
/// to delete them all but the open one, which a hold of the test keeps out. A backup lets that
/// hold go after its list of the segments, and waits there until the writer counts a refusal of
/// its hold: the hold of the backup keeps it out. The archive holds each segment of the list, and
/// its restore reads every row of the source once. After the backup, the prune deletes them.
/// Break: the backup takes its shared hold of `prune.lock` after the list, so the writer deletes
/// a listed segment and the copy passes it over.
#[test]
fn a_segment_that_retention_deletes_during_a_backup_stays_in_the_archive() {
    let refused = Arc::new(AtomicUsize::new(0));
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.policy = Some(Policy {
        limit: 1 << 40,
        target: 0,
        max_segments: MAX_SEGMENTS,
    });
    let root = run.root.path().to_path_buf();
    let telemetry = run.telemetry();
    run.start(counted(&root, &refused));
    run.until_started();
    let hold: Freeze = Arc::new(Mutex::new(None));
    until("the hold of the test", || freeze_now(&root, &hold));
    let mut from = 0;
    while segment_paths(&telemetry).len() < 4 {
        assert!(from < 20_000, "the log never rolled");
        let on_disk = run.ids_on_disk().len() + 100;
        send_at(&run, from, 100, NOW + 1_000);
        taken(&run);
        synced(&run, on_disk);
        from += 100;
    }
    // The closes of the hours: the seal of the hour of the rows covers the segments, and two
    // hours on the prune after a close finds the hold of the test.
    let mark = refused.load(Ordering::Acquire);
    run.step(Duration::from_secs(3 * 3_600));
    run.step_until(
        "a seal of the segments and a refused prune",
        Duration::from_secs(120),
        |_| covered(&root) >= 3 && refused.load(Ordering::Acquire) > mark,
    );
    let rows = once(&run.ids_on_disk());

    let listed = Arc::new(Mutex::new(Vec::new()));
    let kept_out = Arc::new(Mutex::new(None));
    let staging = copy_tree_with(&root, &Arc::new(AtomicBool::new(false)), {
        let (listed, kept_out) = (Arc::clone(&listed), Arc::clone(&kept_out));
        let (hold, refused) = (Arc::clone(&hold), Arc::clone(&refused));
        let (clock, telemetry) = (Arc::clone(&run.clock), telemetry.clone());
        let (feed, shared) = (run.flow().feed(), Arc::clone(run.flow().shared()));
        move |point| {
            if !matches!(point, Point::Listed) {
                return;
            }
            let named = segment_paths(&telemetry);
            hold.lock().unwrap().take();
            let mark = refused.load(Ordering::Acquire);
            // A row, whose flush ends with a turn of the prune.
            feed.record_stamped(row(shared.clock.wall_ms(), from));
            let began = Instant::now();
            let refusal = loop {
                if refused.load(Ordering::Acquire) > mark {
                    break true;
                }
                if named.iter().any(|path| !telemetry.join(path).exists()) {
                    break false;
                }
                assert!(
                    began.elapsed() < PATIENCE,
                    "no turn of the prune within {PATIENCE:?}"
                );
                clock.step(FLUSH_EVERY);
                std::thread::sleep(Duration::from_millis(5));
            };
            *kept_out.lock().unwrap() = Some(refusal);
            *listed.lock().unwrap() = named;
        }
    });
    let named = listed.lock().unwrap().clone();
    assert!(named.len() >= 4, "{named:?}");
    assert_eq!(
        *kept_out.lock().unwrap(),
        Some(true),
        "the writer deleted a listed segment during the backup"
    );
    for path in &named {
        assert!(
            staging.path().join(TREE).join(path).exists(),
            "the archive misses {path}"
        );
    }

    // After the backup, the prune after the next flush deletes the segments before the open one.
    send_at(&run, from + 1, 1, run.flow().shared().clock.wall_ms());
    taken(&run);
    let gone = telemetry.join(&named[0]);
    tick_until(&run, "the delete after the backup", || {
        !gone.exists() && run.flow().health().retention.is_some()
    });
    assert!(run.stop());

    // The restore reads every row of the source once.
    let mut back = Run::new();
    back.size_bound = 4 << 10;
    back.root = restored(staging.path());
    back.recorder = Recorder::attach(back.root.path());
    back.start(free());
    back.until_started();
    let health = back.flow().health();
    assert!(back.stop());
    assert_eq!(health.writes_stopped, None);
    assert_eq!(health.rollups_stopped, None);
    let back_rows = once(&back.ids_on_disk());
    assert!(back_rows.is_superset(&rows), "the restore lost a row");
}
