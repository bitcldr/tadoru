//! The month files: their names, their appends and reads, the repair of a torn tail with one mark
//! of the month, damage and a later version, a write and a sync that fail, and the crash images
//! of the appends.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use rustix::io::Errno;

use super::hour_tests::DAY;
use super::lists::{OwnedList, OwnedLists};
use super::month::{
    MonthError, MonthFile, MonthRead, Months, month_days, month_of, month_path, months,
    parse_month, read_month, repair,
};
use super::{DAY_MS, HOUR_MS};
use crate::durable::hooks::Recorder;
use crate::durable::images::Image;
use crate::durable::{Step, Tree};
use crate::frame::{self, Body, Counters, DailyLists, Mark, Position, Seal};
use crate::keep_out::{Hold, KeepBackupsOut};

/// The year and the month of [`DAY`]: 2026-12.
const MONTH: (i32, u8) = (2026, 12);

/// The path of the month file of [`MONTH`], below the base of the recorder.
const PATH: &str = "telemetry/rollups/2026-12.rollup";

fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

pub(super) fn store() -> (tempfile::TempDir, Arc<Recorder>, Tree) {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    (root, recorder, tree)
}

/// The seal of the hour `hour` of [`DAY`], with `queries` questions, covering frame `frame` of
/// segment 1.
pub(super) fn seal(hour: i64, queries: u64, frame: u32) -> Seal {
    Seal {
        hour: DAY + hour * HOUR_MS,
        hours: 1,
        counters: Counters {
            queries,
            ..Counters::default()
        },
        devices: 1,
        percentiles: Some([1, 2, 3]),
        devices_estimated: false,
        times_estimated: false,
        early: false,
        purged: false,
        sampling: frame::Sampling::default(),
        origin: None,
        early_parts: 0,
        lists: None,
        covers: Some(Position { segment: 1, frame }),
        corrections: Vec::new(),
    }
}

fn read(tree: &Tree) -> MonthRead {
    read_month(tree, MONTH.0, MONTH.1).unwrap().unwrap()
}

fn open(tree: &Tree) -> MonthFile {
    let found = read_month(tree, MONTH.0, MONTH.1).unwrap();
    MonthFile::open(tree, MONTH.0, MONTH.1, found.as_ref()).unwrap()
}

fn seal_body(seal: Seal) -> Body<'static> {
    Body::Seal(Box::new(seal))
}

/// The bytes of the month file of [`MONTH`].
fn bytes_of(root: &tempfile::TempDir) -> Vec<u8> {
    std::fs::read(root.path().join(PATH)).unwrap()
}

fn write_bytes(root: &tempfile::TempDir, bytes: &[u8]) {
    std::fs::write(root.path().join(PATH), bytes).unwrap();
}

#[test]
fn a_month_file_has_one_name_for_each_month() {
    assert_eq!(month_of(DAY), MONTH);
    assert_eq!(month_path(2026, 12), "rollups/2026-12.rollup");
    assert_eq!(parse_month("2026-12.rollup"), Some(MONTH));
    for name in [
        "2026-13.rollup",
        "2026-1.rollup",
        "26-12.rollup",
        "2026-12.roll",
        "1969-12.rollup",
    ] {
        assert_eq!(parse_month(name), None, "{name}");
    }
    let (first, next) = month_days(2026, 12);
    assert_eq!(month_of(first), MONTH);
    assert_eq!(month_of(first - 1), (2026, 11));
    assert_eq!(month_of(next), (2027, 1));
    assert_eq!((next - first) / DAY_MS, 31);
}

#[test]
fn a_month_file_takes_appends_and_reads_them_back() {
    let (_root, _recorder, tree) = store();
    let mut file = open(&tree);
    assert_eq!(file.append(&seal_body(seal(0, 5, 3))).unwrap(), 0);
    assert_eq!(file.append(&Body::Mark(Mark::Day(DAY))).unwrap(), 1);
    let lists = OwnedLists {
        names: OwnedList {
            entries: vec![("a.example".into(), 5, 0)],
            other: 0,
            whole: true,
        },
        ..OwnedLists::default()
    };
    let daily = Body::DailyLists(Box::new(DailyLists {
        day: DAY,
        missing: 1 << 23,
        named: [0; 3],
        origin: None,
        lists: lists.view(),
    }));
    assert_eq!(file.append(&daily).unwrap(), 2);
    file.sync().unwrap();
    assert_eq!(file.durable_end(), file.written_end());
    assert!(!file.takes_mark(DAY) && file.takes_mark(DAY + DAY_MS));
    let found = read(&tree);
    assert_eq!(found.seals, vec![(0, seal(0, 5, 3))]);
    assert_eq!(found.daily.len(), 1);
    assert_eq!((found.daily[0].day, found.daily[0].missing), (DAY, 1 << 23));
    assert_eq!(found.daily[0].lists, lists);
    assert!(found.day_not_exact(DAY) && !found.day_not_exact(DAY + DAY_MS));
    assert!(!found.month_not_exact() && !found.needs_repair());
    assert_eq!(found.next_number, 3);
    assert_eq!(months(&tree).unwrap(), vec![MONTH]);
    // The file opens again for appends at its end, with the next number.
    drop(file);
    let mut file = open(&tree);
    assert_eq!(file.append(&seal_body(seal(1, 2, 4))).unwrap(), 3);
}

#[test]
fn a_torn_tail_is_written_again_with_one_mark_of_the_month() {
    let (root, _recorder, tree) = store();
    let mut file = open(&tree);
    file.append(&seal_body(seal(0, 5, 3))).unwrap();
    file.append(&Body::Mark(Mark::Day(DAY))).unwrap();
    file.append(&seal_body(seal(1, 7, 4))).unwrap();
    file.sync().unwrap();
    drop(file);
    let whole = bytes_of(&root);
    // A cut of the power in the append of a fourth frame.
    let next = frame::write(3, &seal_body(seal(2, 1, 5))).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&next[..next.len() / 2]);
    write_bytes(&root, &torn);
    let found = read(&tree);
    assert!(found.torn && found.needs_repair() && found.month_not_exact());
    assert!(matches!(
        MonthFile::open(&tree, MONTH.0, MONTH.1, Some(&found)),
        Err(MonthError::Kept(..))
    ));
    let out = tree.backups_out().unwrap().unwrap();
    repair(&tree, &out, &found, None).unwrap();
    let repaired = read(&tree);
    assert!(!repaired.torn && repaired.month_marked && repaired.day_not_exact(DAY + DAY_MS));
    // The seals keep their numbers, the mark of the day goes for the mark of the month.
    assert_eq!(repaired.seals, vec![(0, seal(0, 5, 3)), (2, seal(1, 7, 4))]);
    assert!(repaired.marked_days.is_empty());
    assert_eq!(repaired.next_number, 4);
    // Torn again and repaired again: still one mark of the month, and no larger file.
    let mut file = open(&tree);
    assert!(
        !file.takes_mark(DAY + DAY_MS),
        "a month with a month mark takes no day mark"
    );
    file.append(&seal_body(seal(2, 1, 5))).unwrap();
    file.sync().unwrap();
    drop(file);
    let size = bytes_of(&root).len();
    for _ in 0..3 {
        let mut torn = bytes_of(&root);
        torn.extend_from_slice(&next[..10]);
        write_bytes(&root, &torn);
        let found = read(&tree);
        repair(&tree, &out, &found, None).unwrap();
        assert_eq!(bytes_of(&root).len(), size);
    }
    let marks = count_marks(&bytes_of(&root));
    assert_eq!(marks, 1);
}

/// The mark frames of a month file.
fn count_marks(bytes: &[u8]) -> usize {
    let mut at = 0;
    let mut marks = 0;
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, body }) =
            frame::read(bytes, at, frame::Before::default(), &mut unpacked)
        else {
            break;
        };
        marks += usize::from(matches!(body, Body::Mark(_)));
        at += header.frame_len();
    }
    marks
}

#[test]
fn a_frame_that_does_not_read_makes_every_day_not_exact() {
    let (root, _recorder, tree) = store();
    let mut file = open(&tree);
    file.append(&seal_body(seal(0, 5, 3))).unwrap();
    file.append(&seal_body(seal(1, 6, 4))).unwrap();
    file.append(&seal_body(seal(2, 7, 5))).unwrap();
    file.sync().unwrap();
    drop(file);
    let mut bytes = bytes_of(&root);
    let first = frame::write(0, &seal_body(seal(0, 5, 3))).unwrap().len();
    // Damage the body of the second frame.
    bytes[first + 120] ^= 0xff;
    write_bytes(&root, &bytes);
    let found = read(&tree);
    assert!(found.damaged && !found.torn && found.month_not_exact());
    assert!(found.day_not_exact(DAY + 9 * DAY_MS));
    // The frames after the damage still read, and the file still takes appends.
    assert_eq!(found.seals, vec![(0, seal(0, 5, 3)), (2, seal(2, 7, 5))]);
    let mut file = MonthFile::open(&tree, MONTH.0, MONTH.1, Some(&found)).unwrap();
    assert!(!file.takes_mark(DAY));
    assert_eq!(file.append(&seal_body(seal(3, 1, 6))).unwrap(), 3);
}

#[test]
fn a_frame_of_a_later_version_keeps_the_file_as_it_is() {
    let (root, _recorder, tree) = store();
    let mut file = open(&tree);
    file.append(&seal_body(seal(0, 5, 3))).unwrap();
    file.sync().unwrap();
    drop(file);
    let mut later = frame::write(1, &seal_body(seal(1, 1, 4))).unwrap();
    later[6..8].copy_from_slice(&2u16.to_le_bytes());
    let crc = frame::crc_for(&later).unwrap();
    later[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    let mut bytes = bytes_of(&root);
    bytes.extend_from_slice(&later);
    write_bytes(&root, &bytes);
    let found = read(&tree);
    assert!(found.later && !found.needs_repair());
    assert!(matches!(
        MonthFile::open(&tree, MONTH.0, MONTH.1, Some(&found)),
        Err(MonthError::Kept(..))
    ));
    let out = tree.backups_out().unwrap().unwrap();
    assert!(repair(&tree, &out, &found, None).is_err());
    assert_eq!(bytes_of(&root), bytes);
}

#[test]
fn a_write_that_fails_is_cut_back_and_a_sync_that_fails_is_repaired() {
    let (root, recorder, tree) = store();
    let mut file = open(&tree);
    file.append(&seal_body(seal(0, 5, 3))).unwrap();
    file.sync().unwrap();
    let size = bytes_of(&root).len();
    recorder.short(PATH, 7);
    assert!(file.append(&seal_body(seal(1, 6, 4))).is_err());
    assert_eq!(
        bytes_of(&root).len(),
        size,
        "the part of the frame is cut back"
    );
    assert_eq!(file.append(&seal_body(seal(1, 6, 4))).unwrap(), 1);
    recorder.fail(Step::SyncData, PATH, Errno::IO);
    file.sync().unwrap();
    assert_eq!(read(&tree).seals.len(), 2);
    // A sync whose repair fails too leaves the file broken.
    file.append(&seal_body(seal(2, 7, 5))).unwrap();
    recorder.fail(Step::SyncData, PATH, Errno::IO);
    recorder.fail(Step::SyncData, PATH, Errno::IO);
    assert!(file.sync().is_err());
    assert!(matches!(
        file.append(&seal_body(seal(3, 1, 6))),
        Err(MonthError::Broken(_))
    ));
}

#[test]
fn the_last_seal_is_by_the_order_of_the_log_and_a_seal_written_twice_counts_once() {
    let (_root, _recorder, tree) = store();
    let mut december = open(&tree);
    december.append(&seal_body(seal(0, 5, 3))).unwrap();
    // A crash made the writer write the seal of hour 1 twice.
    december.append(&seal_body(seal(1, 6, 4))).unwrap();
    december.append(&seal_body(seal(1, 6, 4))).unwrap();
    december.sync().unwrap();
    // After a step of the clock back, the seal of hour 2 went into the file of November.
    let mut november = MonthFile::open(&tree, 2026, 11, None).unwrap();
    november.append(&seal_body(seal(2, 7, 9))).unwrap();
    november.sync().unwrap();
    let months = Months::read(&tree).unwrap();
    assert_eq!(months.files.len(), 2);
    let seals: Vec<Seal> = months.seals().into_iter().cloned().collect();
    assert_eq!(seals, vec![seal(0, 5, 3), seal(1, 6, 4), seal(2, 7, 9)]);
    assert_eq!(months.last(), Some(&seal(2, 7, 9)));
    assert_eq!(months.later(), None);
    assert!(!months.day_not_exact(DAY));
}

#[test]
fn each_crash_image_of_the_appends_keeps_each_synced_seal() {
    let (_root, recorder, tree) = store();
    let mut file = open(&tree);
    let from = recorder.mark();
    let mut synced: Vec<(usize, usize)> = Vec::new();
    for hour in 0..3 {
        file.append(&Body::Mark(Mark::Day(DAY + hour * DAY_MS)))
            .unwrap();
        file.append(&seal_body(seal(hour, 1 + hour as u64, 3 + hour as u32)))
            .unwrap();
        file.sync().unwrap();
        synced.push((recorder.mark(), hour as usize + 1));
    }
    let mut images = 0;
    recorder.each_image(from, &mut |image: &Image| {
        images += 1;
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
        let promised = synced
            .iter()
            .filter(|(mark, _)| *mark <= image.cut)
            .map(|(_, seals)| *seals)
            .max()
            .unwrap_or(0);
        let Some(found) = read_month(&tree, MONTH.0, MONTH.1).unwrap() else {
            assert_eq!(promised, 0, "a synced seal went with its file");
            return;
        };
        if found.needs_repair() {
            let out = tree.backups_out().unwrap().unwrap();
            repair(&tree, &out, &found, None).unwrap();
        }
        let found = read(&tree);
        assert!(!found.torn && !found.later);
        assert!(found.seals.len() >= promised, "a synced seal is lost");
        for (n, (_, read)) in found.seals.iter().enumerate() {
            assert_eq!(*read, seal(n as i64, 1 + n as u64, 3 + n as u32));
        }
        // A mark that a cut can lose came with the seal after it, or the month is marked.
        for (n, _) in found.seals.iter().enumerate() {
            assert!(found.day_not_exact(DAY + n as i64 * DAY_MS));
        }
        // The file takes appends again after the start.
        let mut file = MonthFile::open(&tree, MONTH.0, MONTH.1, Some(&found)).unwrap();
        file.append(&seal_body(seal(9, 1, 20))).unwrap();
        file.sync().unwrap();
    });
    assert!(images > 10, "{images} images");
}

/// The read of a start keeps only what it uses: the seals with no corrections and no types or
/// codes, the days of the daily lists with no lists, the bytes of the corrections of each day,
/// and no bytes of the file where it needs no repair. Break: keep the whole read at a start.
#[test]
fn the_read_of_a_start_keeps_only_what_it_uses() {
    let (root, _recorder, tree) = store();
    let mut file = open(&tree);
    let mut corrected = seal(3, 5, 3);
    corrected.counters.types = vec![(1, 5)];
    corrected.corrections = vec![frame::Correction {
        hour: DAY + HOUR_MS,
        counters: Counters {
            queries: 2,
            ..Counters::default()
        },
        sampling: frame::Sampling::default(),
    }];
    file.append(&seal_body(corrected.clone())).unwrap();
    let lists = OwnedLists {
        names: OwnedList {
            entries: vec![("a.example".into(), 5, 0)],
            other: 0,
            whole: true,
        },
        ..OwnedLists::default()
    };
    let daily = Body::DailyLists(Box::new(DailyLists {
        day: DAY - DAY_MS,
        missing: 0,
        named: [0; 3],
        origin: None,
        lists: lists.view(),
    }));
    file.append(&daily).unwrap();
    file.sync().unwrap();
    drop(file);
    let whole = Months::read(&tree).unwrap();
    let summary = Months::summary(&tree).unwrap();
    let (whole, summary) = (&whole.files[0], &summary.files[0]);
    assert_eq!(whole.seals[0].1, corrected);
    let (_, kept) = &summary.seals[0];
    assert!(kept.corrections.is_empty() && kept.counters.types.is_empty());
    assert_eq!(
        (kept.hour, kept.counters.queries, kept.covers),
        (corrected.hour, 5, corrected.covers)
    );
    assert_eq!(summary.correction_bytes, whole.correction_bytes);
    assert_eq!(
        summary.correction_bytes.get(&DAY).copied(),
        Some(super::month::corrections_len(&corrected))
    );
    assert_eq!(whole.daily[0].lists, lists);
    assert_eq!(
        (summary.daily[0].day, summary.daily[0].lists.clone()),
        (DAY - DAY_MS, OwnedLists::default())
    );
    assert!(whole.held_bytes() > 0);
    assert_eq!(summary.held_bytes(), 0);
    // A file that needs a repair keeps its bytes for it.
    let mut torn = bytes_of(&root);
    torn.extend_from_slice(&[1, 2, 3]);
    write_bytes(&root, &torn);
    assert!(Months::summary(&tree).unwrap().files[0].held_bytes() > 0);
}

/// The file of the last seal is the file that holds it, not the newest file. After a step of the
/// clock back the last seal is in November, beside a December file of older seals. Where a crash
/// wrote that seal again in December, the later month holds it. With no seal there is no file.
/// Break: the newest file by its name, or the first file that holds the seal.
#[test]
fn the_file_of_the_last_seal_is_the_file_that_holds_it() {
    let (_root, _recorder, tree) = store();
    assert_eq!(Months::read(&tree).unwrap().last_file(), None);
    let mut december = open(&tree);
    december
        .append(&Body::Mark(Mark::Day(DAY + DAY_MS)))
        .unwrap();
    december.sync().unwrap();
    assert_eq!(Months::read(&tree).unwrap().last_file(), None);
    december.append(&seal_body(seal(0, 5, 3))).unwrap();
    december.sync().unwrap();
    assert_eq!(Months::read(&tree).unwrap().last_file(), Some(MONTH));
    let mut november = MonthFile::open(&tree, 2026, 11, None).unwrap();
    november.append(&seal_body(seal(2, 7, 9))).unwrap();
    november.sync().unwrap();
    assert_eq!(Months::read(&tree).unwrap().last_file(), Some((2026, 11)));
    assert_eq!(
        Months::summary(&tree).unwrap().last_file(),
        Some((2026, 11))
    );
    december.append(&seal_body(seal(2, 7, 9))).unwrap();
    december.sync().unwrap();
    assert_eq!(Months::read(&tree).unwrap().last_file(), Some(MONTH));
}

/// A refusal of the room names the file, the need and the half, and counts as no space, so a seal
/// waits as it does on a full disk. A read that meets it gives the fault of no room. Break:
/// `no_space` false for it, or another kind of fault.
#[test]
fn a_refusal_of_the_room_reads_and_counts_as_no_space() {
    let error = MonthError::NoRoom {
        path: month_path(MONTH.0, MONTH.1),
        need: 4096,
        half: 67_108_864,
    };
    assert_eq!(
        error.to_string(),
        "rollups/2026-12.rollup takes no write: the month files of the rollups need 4096 octets \
         more, past the 67108864 octets of their half of telemetry_memory_mib"
    );
    assert!(error.no_space());
    assert_eq!(
        crate::reads::Fault::from(error).kind(),
        crate::reads::FaultKind::NoRoom
    );
}
