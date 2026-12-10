//! Damage to the month files: a file with no valid frame set aside and written again, its crash
//! images, a sync that fails and the start after it, a link that does not happen, and the record
//! of each frame that does not read.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;

use rustix::io::Errno;

use super::bench::Bench;
use super::hour::OPEN_HOUR;
use super::hour_tests::{DAY, row};
use super::month::{MonthRead, Months, NO_COPY, month_days, read_month};
use super::seal_damage_tests::still_writes;
use super::start::{HELD, StartError};
use super::{DAY_MS, HOUR_MS};
use crate::durable::hooks::Recorder;
use crate::durable::{Step, Tree};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::segment::{Aside, Damage, Damaged, Evidence, SET_ASIDE, Stayed, stamp};
use crate::{Column, OneIn};

pub(super) const MINUTE: i64 = 60_000;

/// The month file of November 2026, below the root of the store.
const NOVEMBER: &str = "rollups/2026-11.rollup";

/// 2026-11-20, a day of November whose late question a seal of December corrects.
pub(super) const LATE_DAY: i64 = DAY - 13 * DAY_MS;

fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

pub(super) fn tree(root: &Path) -> Tree {
    Tree::make(root, "telemetry", free()).unwrap()
}

/// `len` bytes of a seeded xorshift, with no magic of a frame in them.
pub(super) fn junk(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut bytes: Vec<u8> = (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    // No `T` of a magic, so no frame starts in them.
    for byte in &mut bytes {
        if *byte == b'T' {
            *byte = b'U';
        }
    }
    bytes
}

pub(super) fn bytes_of(root: &Path, path: &str) -> Option<Vec<u8>> {
    std::fs::read(root.join("telemetry").join(path)).ok()
}

pub(super) fn put(root: &Path, path: &str, bytes: &[u8]) {
    let full = root.join("telemetry").join(path);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(full, bytes).unwrap();
}

/// The names in `set-aside/` of the store under `root`, sorted.
pub(super) fn aside_names(root: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root.join("telemetry").join(SET_ASIDE)) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The name in `set-aside/` of the month file at `path` set aside at `now`.
fn aside_of(path: &str, now: i64) -> String {
    format!(
        "{SET_ASIDE}/{}.damaged-{}",
        path.replace('/', "-"),
        stamp(now)
    )
}

pub(super) fn read(root: &Path, (year, month): (i32, u8)) -> MonthRead {
    read_month(&tree(root), year, month).unwrap().unwrap()
}

/// Whether each day of November is not exact by the month files under `root`.
fn november_not_exact(root: &Path) -> bool {
    let months = Months::read(&tree(root)).unwrap();
    let (first, next) = month_days(2026, 11);
    (first..next)
        .step_by(DAY_MS as usize)
        .all(|day| months.day_not_exact(day))
}

/// A run on a new store at the start of [`DAY`] with a late question of [`LATE_DAY`] and one of
/// the first hour of [`DAY`], closed past that hour: the seal of the first hour of December holds
/// a correction of the late day, and the month file of November marks that day.
fn a_late_question(root: &Path) {
    let mut bench = Bench::fresh(root, DAY + 10 * MINUTE);
    bench.rows(
        vec![row(0, DAY + 5 * MINUTE, Some("a.example"), 2)],
        OneIn::EVERY,
    );
    bench.rows(
        vec![row(0, LATE_DAY + 10 * HOUR_MS, Some("late.example"), 1)],
        OneIn::EVERY,
    );
    bench.rows(
        vec![row(0, DAY + 20 * MINUTE, Some("a.example"), 2)],
        OneIn::EVERY,
    );
    bench.flush(DAY + HOUR_MS + MINUTE);
    let december = read(root, (2026, 12));
    assert!(
        december.seals.iter().any(|(_, seal)| seal
            .corrections
            .iter()
            .any(|one| one.hour == LATE_DAY + 10 * HOUR_MS)),
        "{:?}",
        december.seals
    );
    assert!(read(root, (2026, 11)).marked_days.contains(&LATE_DAY));
}

/// The start of a bench at `now` on the store under `root`, into `sink`.
pub(super) fn start(root: &Path, now: i64, sink: &Damaged) -> Result<Bench, StartError> {
    Bench::try_start_into(root, (now, OPEN_HOUR, 400), free(), None, sink).map(|(bench, _)| bench)
}

/// A month file of November of random bytes, with no valid frame, and a seal of December with a
/// correction of a November day. A start sets aside the file under the name of its path and the
/// second, then writes it again with one mark of its month alone, so every day of November is not
/// exact. In each crash image of the start, the file stands in `rollups/`, its old bytes are in
/// `set-aside/` or in `rollups/`, and a start on the image leaves every day of November not
/// exact, with the old bytes in `set-aside/`. Rows sent after the start land, and a close seals
/// them. Break: set aside the file by form 5, as a segment goes.
#[test]
fn a_month_file_with_no_valid_frame_is_set_aside_and_written_again() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    a_late_question(root.path());
    let old = junk(2048, 3);
    put(root.path(), NOVEMBER, &old);
    // The recorder of the start takes the disk as it is now as its base.
    drop(recorder);
    let recorder = Recorder::attach(root.path());
    let now = DAY + 2 * HOUR_MS + MINUTE;
    let mark = recorder.mark();
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    let name = aside_of(NOVEMBER, now);
    assert_eq!(bytes_of(root.path(), &name), Some(old.clone()));
    let november = read(root.path(), (2026, 11));
    assert!(november.seals.is_empty() && november.daily.is_empty());
    assert!(november.month_marked && !november.torn && !november.damaged);
    assert!(november_not_exact(root.path()));
    assert_eq!(
        sink.asides(),
        [Aside {
            path: NOVEMBER.to_owned(),
            to: Some(name.clone()),
            stayed: None,
        }]
    );
    let (from, to) = (format!("telemetry/{NOVEMBER}"), format!("telemetry/{name}"));
    let mut count = 0;
    recorder.each_image(mark, &mut |image| {
        let places = [image.file(&from), image.file(&to)];
        assert!(places[0].is_some(), "{}", image.describe());
        assert!(
            places.iter().flatten().any(|bytes| *bytes == old),
            "{}",
            image.describe()
        );
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        drop(start(copy.path(), now + 1_000, &Damaged::new()).unwrap());
        assert!(november_not_exact(copy.path()), "{}", image.describe());
        let kept = aside_names(copy.path())
            .iter()
            .filter(|one| bytes_of(copy.path(), &format!("{SET_ASIDE}/{one}")) == Some(old.clone()))
            .count();
        assert_eq!(kept, 1, "{}", image.describe());
        count += 1;
    });
    assert!(count > 4, "{count}");
    still_writes(&mut bench, root.path(), now);
}

/// The write again of a month file that is set aside fails, at the create of its new file, at
/// the write, or at the rename: the start goes on, and the rollups start. The old bytes are in
/// `set-aside/`, and the file keeps them, so every day of November is still not exact. The next
/// start writes the file again. Break: give up the start where the write again fails.
#[test]
fn a_failed_write_of_the_repair_leaves_the_start_going() {
    let new = format!("telemetry/{NOVEMBER}{}", crate::durable::NEW);
    for step in [Step::Create, Step::Write, Step::Rename] {
        let root = tempfile::tempdir().unwrap();
        let recorder = Recorder::attach(root.path());
        a_late_question(root.path());
        let old = junk(2048, 5);
        put(root.path(), NOVEMBER, &old);
        let now = DAY + 2 * HOUR_MS + MINUTE;
        recorder.fail(step, &new, Errno::IO);
        drop(start(root.path(), now, &Damaged::new()).unwrap());
        assert_eq!(
            bytes_of(root.path(), &aside_of(NOVEMBER, now)),
            Some(old.clone()),
            "{step}"
        );
        assert_eq!(bytes_of(root.path(), NOVEMBER), Some(old.clone()), "{step}");
        assert!(november_not_exact(root.path()), "{step}");
        let mut bench = start(root.path(), now + 1_000, &Damaged::new()).unwrap();
        let november = read(root.path(), (2026, 11));
        assert!(november.month_marked && !november.torn, "{step}");
        assert_eq!(aside_names(root.path()).len(), 1, "{step}");
        assert!(november_not_exact(root.path()), "{step}");
        still_writes(&mut bench, root.path(), now + 1_000);
    }
}

/// Four seals in a month file, the first and the third damaged, so an intact seal follows each:
/// the sink lists two frames of the month file, each with its range. A second start on the same
/// sink adds none, and every day of the month is not exact. Break: keep only the first range.
#[test]
fn two_damaged_seals_of_a_month_file_are_two_entries() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), DAY + 10 * MINUTE);
    for hour in 0..5 {
        bench.rows(
            vec![row(
                0,
                DAY + hour * HOUR_MS + 20 * MINUTE,
                Some("a.example"),
                1,
            )],
            OneIn::EVERY,
        );
        bench.flush(DAY + (hour + 1) * HOUR_MS + MINUTE);
    }
    drop(bench);
    let december = read(root.path(), (2026, 12));
    let places = seal_places(&december);
    assert!(
        places.len() >= 4,
        "{places:?} {:?}",
        december
            .seals
            .iter()
            .map(|(_, seal)| ((seal.hour - DAY) / HOUR_MS, seal.hours))
            .collect::<Vec<_>>()
    );
    let path = "rollups/2026-12.rollup";
    let mut bytes = bytes_of(root.path(), path).unwrap();
    for (at, len) in [places[0], places[2]] {
        overwrite(&mut bytes, at + len / 2, 8);
    }
    put(root.path(), path, &bytes);
    let sink = Damaged::new();
    let now = DAY + 5 * HOUR_MS + 2 * MINUTE;
    drop(start(root.path(), now, &sink).unwrap());
    let listed: Vec<Damage> = sink.listed();
    let ranges: Vec<(u64, u64)> = listed
        .iter()
        .map(|damage| match damage.evidence {
            Evidence::MonthFrame { from, to } => (from, to),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        ranges,
        [
            (places[0].0 as u64, places[1].0 as u64),
            (places[2].0 as u64, places[3].0 as u64)
        ]
    );
    assert!(listed.iter().all(|damage| damage.path == path));
    drop(start(root.path(), now + 1_000, &sink).unwrap());
    assert_eq!(sink.listed().len(), 2);
    assert!(read(root.path(), (2026, 12)).month_not_exact());
}

/// The place and the length of each valid seal of `read`, in the order of the file.
pub(super) fn seal_places(read: &MonthRead) -> Vec<(usize, usize)> {
    let mut places = Vec::new();
    let mut at = 0;
    for (bytes, kind) in read.valid_frames() {
        if kind == crate::frame::Kind::Seal {
            places.push((at, bytes.len()));
        }
        at += bytes.len();
    }
    places
}

/// Flip `len` bytes of `bytes` from `at`.
pub(super) fn overwrite(bytes: &mut [u8], at: usize, len: usize) {
    for byte in &mut bytes[at..at + len] {
        *byte ^= 0x5a;
    }
}

/// A store with the late question of [`a_late_question`] and a month file of November of random
/// bytes `old`, with a recorder whose base is the disk after the damage.
fn damaged_november(root: &Path, seed: u64) -> (Arc<Recorder>, Vec<u8>) {
    let recorder = Recorder::attach(root);
    a_late_question(root);
    let old = junk(2048, seed);
    put(root, NOVEMBER, &old);
    drop(recorder);
    (Recorder::attach(root), old)
}

/// The steps of a set aside of a month file and its write again, as a clean start runs them:
/// each sync of a file or a folder.
fn syncs_of_a_set_aside() -> Vec<(Step, String)> {
    let root = tempfile::tempdir().unwrap();
    let (recorder, _) = damaged_november(root.path(), 7);
    let mark = recorder.mark();
    drop(start(root.path(), DAY + 2 * HOUR_MS + MINUTE, &Damaged::new()).unwrap());
    let lines = recorder.lines(mark);
    let base = format!("{}/", root.path().display());
    lines
        .iter()
        .filter_map(|line| {
            let (step, path) = line.split_once(' ')?;
            let step = match step {
                "fsync" => Step::Sync,
                "fdatasync" => Step::SyncData,
                _ => return None,
            };
            let path = path.strip_prefix(&base).unwrap_or(path);
            (path.contains("set-aside") || path.contains("rollups"))
                .then(|| (step, path.to_owned()))
        })
        .collect()
}

/// Each sync of the set aside of a month file and of its write again fails once. A sync of a
/// folder stops the attempt, and a sync of the file of the write again leaves the start going. A
/// start after that, with no cut of the power, finds the old bytes in `set-aside/`
/// or in `rollups/`, ends the set aside, and writes the file again, so every day of November is
/// not exact. In each crash image of that start the old bytes are in `set-aside/` or in
/// `rollups/`. Where the sync of `set-aside/` failed, the start syncs `set-aside/` again, past
/// the syncs of its tree and before the rename of the write again. Rows sent after it land, and a
/// close seals them. Breaks: go on to the write again where the tree stopped; drop the sync of
/// `set-aside/` where its name holds the file.
#[test]
fn a_failed_sync_of_a_set_aside_stops_and_the_next_start_ends_it() {
    let syncs = syncs_of_a_set_aside();
    let first = syncs
        .iter()
        .position(|(_, path)| path == "telemetry/set-aside")
        .expect("a sync of set-aside/");
    let last = syncs
        .iter()
        .rposition(|(_, path)| path.ends_with(crate::durable::NEW))
        .expect("a sync of the write again")
        + 1;
    let now = DAY + 2 * HOUR_MS + MINUTE;
    for (at, (step, path)) in syncs.iter().enumerate().take(last + 1).skip(first) {
        let root = tempfile::tempdir().unwrap();
        let (recorder, old) = damaged_november(root.path(), 11);
        for _ in syncs[..at].iter().filter(|one| **one == syncs[at]) {
            recorder.pass(*step, path);
        }
        recorder.fail(*step, path, Errno::IO);
        let first = start(root.path(), now, &Damaged::new());
        match path.ends_with(crate::durable::NEW) {
            // A sync of the file of the write again stops no tree: the start goes on.
            true => drop(first.unwrap()),
            false => assert!(
                matches!(first, Err(StartError::Stop(_))),
                "{path}: {:?}",
                first.err()
            ),
        }
        recorder.restart();
        let mark = recorder.mark();
        let mut bench = start(root.path(), now + 1_000, &Damaged::new()).unwrap();
        let kept: Vec<String> = aside_names(root.path())
            .into_iter()
            .filter(|one| bytes_of(root.path(), &format!("{SET_ASIDE}/{one}")) == Some(old.clone()))
            .collect();
        assert_eq!(kept.len(), 1, "{path}: {kept:?}");
        let november = read(root.path(), (2026, 11));
        assert!(november.month_marked && !november.torn, "{path}");
        assert!(november_not_exact(root.path()), "{path}");
        let lines = recorder.lines(mark);
        if path == "telemetry/set-aside" {
            // The tree of the start syncs each folder as it opens: the sync of the set aside is
            // the one past the first step that is no sync of the tree.
            let first = lines
                .iter()
                .position(|one| !one.starts_with("fsync "))
                .expect("a step past the syncs of the tree");
            let renamed = lines
                .iter()
                .position(|one| one.starts_with("rename telemetry/rollups/2026-11.rollup"))
                .expect("the rename of the write again");
            assert!(
                lines[first..renamed]
                    .iter()
                    .any(|one| one == "fsync telemetry/set-aside"),
                "{lines:?}"
            );
        }
        let (from, to) = (
            format!("telemetry/{NOVEMBER}"),
            format!("telemetry/{SET_ASIDE}/{}", kept[0]),
        );
        recorder.each_image(mark, &mut |image| {
            assert!(
                [image.file(&from), image.file(&to)]
                    .iter()
                    .flatten()
                    .any(|bytes| *bytes == old),
                "{path}: {}",
                image.describe()
            );
        });
        still_writes(&mut bench, root.path(), now + 1_000);
    }
}

/// The month file of October 2026, below the root of the store.
const OCTOBER: &str = "rollups/2026-10.rollup";

/// 2026-10-20, a day of October.
const OCTOBER_DAY: i64 = DAY - 44 * DAY_MS;

/// Whether each day of the month of `month` is not exact by the month files under `root`.
pub(super) fn month_not_exact(root: &Path, (year, month): (i32, u8)) -> bool {
    let months = Months::read(&tree(root)).unwrap();
    let (first, next) = month_days(year, month);
    (first..next)
        .step_by(DAY_MS as usize)
        .all(|day| months.day_not_exact(day))
}

/// The lines of the log of this thread at the warning level and above, until the guard drops.
pub(super) fn captured() -> (
    tracing::subscriber::DefaultGuard,
    Arc<std::sync::Mutex<Vec<u8>>>,
) {
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    (tracing::subscriber::set_default(subscriber), kept.0)
}

/// A month file of October with no valid frame, where the link into `set-aside/` does not
/// happen: `set-aside/` holds 16 files, and then the link fails with `EXDEV`. In each pass the
/// file keeps its bytes, every day of October is not exact, one warning names the file, and the
/// sink lists it with the reason. Then the known limit, as before the set aside: a late question
/// of an October day, and a close that marks it, write the file again with no copy of its bytes,
/// and the close does not fail. The same for the month file of the current month, which the
/// close opens. Break: write the file again where the link did not happen.
#[test]
fn a_month_file_that_is_not_set_aside_keeps_its_bytes_until_its_month_is_written() {
    for full in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let recorder = Recorder::attach(root.path());
        drop(Bench::fresh(root.path(), DAY + 10 * MINUTE));
        let old = junk(2048, 13);
        put(root.path(), OCTOBER, &old);
        // The recorder of the start takes the disk as it is now as its base.
        drop(recorder);
        let recorder = Recorder::attach(root.path());
        if full {
            for n in 0..16 {
                put(root.path(), &format!("{SET_ASIDE}/other-{n}"), b"other");
            }
        } else {
            recorder.fail(Step::Link, &format!("telemetry/{OCTOBER}"), Errno::XDEV);
        }
        let sink = Damaged::new();
        let (guard, logged) = captured();
        let mut bench = start(root.path(), DAY + 2 * HOUR_MS, &sink).unwrap();
        drop(guard);
        assert_eq!(bytes_of(root.path(), OCTOBER), Some(old.clone()), "{full}");
        assert!(month_not_exact(root.path(), (2026, 10)));
        let text = String::from_utf8(logged.lock().unwrap().clone()).unwrap();
        assert_eq!(
            text.lines().filter(|line| line.contains(OCTOBER)).count(),
            1,
            "{text}"
        );
        let asides = sink.asides();
        assert_eq!(asides.len(), 1, "{asides:?}");
        assert_eq!(asides[0].path, OCTOBER);
        match full {
            true => assert_eq!(asides[0].stayed, Some(Stayed::Full)),
            false => assert!(
                matches!(&asides[0].stayed, Some(Stayed::Failed(why)) if !why.is_empty()),
                "{asides:?}"
            ),
        }
        // The known limit: the mark of a late question writes the file again, with no copy.
        bench.rows(
            vec![row(0, OCTOBER_DAY + HOUR_MS, Some("late.example"), 1)],
            OneIn::EVERY,
        );
        bench.rows(
            vec![row(0, DAY + 2 * HOUR_MS + MINUTE, Some("a.example"), 2)],
            OneIn::EVERY,
        );
        let closed = bench.flush(DAY + 3 * HOUR_MS + MINUTE);
        assert_eq!(closed, super::close::Closed::Done, "{full}");
        let october = read(root.path(), (2026, 10));
        assert!(october.month_marked && !october.torn, "{full}");
        assert!(month_not_exact(root.path(), (2026, 10)));
        assert!(
            !aside_names(root.path())
                .iter()
                .any(|name| name.contains("2026-10"))
        );
        assert_eq!(sink.asides().len(), 1);
    }
    // The month file of the current month, with `set-aside/` full: the close opens it.
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    drop(Bench::fresh(root.path(), DAY + 10 * MINUTE));
    for n in 0..16 {
        put(root.path(), &format!("{SET_ASIDE}/other-{n}"), b"other");
    }
    let december = "rollups/2026-12.rollup";
    put(root.path(), december, &junk(2048, 17));
    let sink = Damaged::new();
    let mut bench = start(root.path(), DAY + 2 * HOUR_MS, &sink).unwrap();
    bench.rows(
        vec![row(0, DAY + 2 * HOUR_MS + MINUTE, Some("a.example"), 2)],
        OneIn::EVERY,
    );
    assert_eq!(
        bench.flush(DAY + 3 * HOUR_MS + MINUTE),
        super::close::Closed::Done
    );
    let read = read(root.path(), (2026, 12));
    assert!(read.month_marked && !read.torn && !read.seals.is_empty());
    assert_eq!(sink.asides()[0].stayed, Some(Stayed::Full));
}

/// The text of the log that `logged` holds.
fn text_of(logged: &std::sync::Mutex<Vec<u8>>) -> String {
    String::from_utf8(logged.lock().unwrap().clone()).unwrap()
}

/// A month file of October with no valid frame, which a start kept out of a full `set-aside/`.
/// Then the first step of a redaction deletes the files of `set-aside/`, and the start with the
/// purge of the job writes the file again with one mark of its month and no copy: `set-aside/`
/// stays empty, one warning names the file, and the sink says why. Rows sent after it land, and
/// a close seals them. Break: keep a copy in `set-aside/` also in a start with a purge.
#[test]
fn a_start_with_a_purge_writes_a_month_file_again_with_no_copy() {
    let root = tempfile::tempdir().unwrap();
    drop(Bench::fresh(root.path(), DAY + 10 * MINUTE));
    let old = junk(2048, 19);
    put(root.path(), OCTOBER, &old);
    for n in 0..16 {
        put(root.path(), &format!("{SET_ASIDE}/other-{n}"), b"other");
    }
    let now = DAY + 2 * HOUR_MS;
    let sink = Damaged::new();
    drop(start(root.path(), now, &sink).unwrap());
    assert_eq!(sink.asides()[0].stayed, Some(Stayed::Full));
    assert_eq!(bytes_of(root.path(), OCTOBER), Some(old));
    // The first step of the redaction deletes the files of `set-aside/`.
    let folder = root.path().join("telemetry").join(SET_ASIDE);
    for name in aside_names(root.path()) {
        std::fs::remove_file(folder.join(name)).unwrap();
    }
    let sink = Damaged::new();
    let (guard, logged) = captured();
    let (mut bench, _) = Bench::try_start_into(
        root.path(),
        (now + 1_000, OPEN_HOUR, 400),
        free(),
        Some((&[Column::Name], None)),
        &sink,
    )
    .unwrap();
    drop(guard);
    assert!(
        aside_names(root.path()).is_empty(),
        "{:?}",
        aside_names(root.path())
    );
    let october = read(root.path(), (2026, 10));
    assert!(october.month_marked && !october.torn && !october.damaged);
    assert_eq!(october.valid_frames().count(), 1);
    assert!(month_not_exact(root.path(), (2026, 10)));
    let text = text_of(&logged);
    assert_eq!(
        text.lines().filter(|line| line.contains(OCTOBER)).count(),
        1,
        "{text}"
    );
    let asides = sink.asides();
    assert_eq!(asides.len(), 1, "{asides:?}");
    assert_eq!(asides[0].path, OCTOBER);
    assert_eq!(asides[0].to, None);
    assert_eq!(asides[0].stayed, Some(Stayed::Failed(NO_COPY.to_owned())));
    still_writes(&mut bench, root.path(), now + 1_000);
}

/// Two month files with no valid frame, and a backup that holds the lock, so the start takes no
/// hold: each file keeps its bytes, one warning names each, and the sink says why for each.
/// Break: set aside nothing and say nothing where no hold is free.
#[test]
fn a_start_with_no_free_hold_names_each_file_that_it_does_not_set_aside() {
    let root = tempfile::tempdir().unwrap();
    drop(Bench::fresh(root.path(), DAY + 10 * MINUTE));
    let september = "rollups/2026-09.rollup";
    let files = [(september, junk(2048, 23)), (OCTOBER, junk(2048, 29))];
    for (path, bytes) in &files {
        put(root.path(), path, bytes);
    }
    let held: Arc<dyn KeepBackupsOut> = Arc::new(|| Ok(None));
    let sink = Damaged::new();
    let (guard, logged) = captured();
    let started = Bench::try_start_into(
        root.path(),
        (DAY + 2 * HOUR_MS, OPEN_HOUR, 400),
        held,
        None,
        &sink,
    );
    drop(guard);
    drop(started.unwrap());
    let text = text_of(&logged);
    let asides = sink.asides();
    assert_eq!(asides.len(), files.len(), "{asides:?}");
    for (path, bytes) in &files {
        assert_eq!(bytes_of(root.path(), path).as_ref(), Some(bytes), "{path}");
        assert_eq!(
            text.lines().filter(|line| line.contains(path)).count(),
            1,
            "{path}: {text}"
        );
        let aside = asides.iter().find(|one| one.path == *path).expect(path);
        assert_eq!(aside.to, None);
        assert_eq!(aside.stayed, Some(Stayed::Failed(HELD.to_owned())));
    }
    assert!(aside_names(root.path()).is_empty());
}
