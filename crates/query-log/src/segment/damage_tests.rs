//! Damage at a start: a frame of a sealed segment that does not read, a trailer or a footer that
//! does not read, damaged bytes between valid frames, and a segment with no valid frame, which
//! moves into `set-aside/` by form 5 under the hold of a backup. Also the bounds of `set-aside/`,
//! its names in one second, the end of a move that a cut stopped, and a head that a cut stopped,
//! which goes as an empty file goes. The rest of the log still reads and takes writes after each.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::io::Errno;

use super::damaged::{Aside, Damaged, Evidence, Stayed};
use super::read::{self, First, Footing, Reading, Trailing};
use super::start_tests::{FIRST, begin, ids, later, read_file, segment_paths, shape_of};
use super::tests::{DAY, HOUR, STORE, free, opened, rows, store};
use super::*;
use crate::HOUR_MS;
use crate::cursor::{Cursor, Direction, Order, Page, Sort};
use crate::durable::{SetAside, Step, Tree};
use crate::frame::{self, Body, HEADER_BYTES, Head, HeadBound, IndexEntry, Kind, MAX_BODY};
use crate::index::INDEX_CACHE;
use crate::reads::testing::{Asked, TestLog, read as read_page};

/// 2026-12-04 10:15:00.250 UTC, in milliseconds: a fixed clock in a day after the segments.
const NOW: i64 = DAY + 34 * HOUR + 15 * 60_000 + 250;
/// The second of [`NOW`].
const STAMP: &str = "20261204T101500Z";
/// A segment of the day before [`FIRST`].
const OLD: &str = "log/2026/12/02/001.seg";

/// Bytes of a seeded generator: no frame starts in them.
fn junk(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// Write `bytes` as the file `path` of `tree`, with its folders, synced.
fn put(tree: &Tree, path: &str, bytes: &[u8]) {
    if let Some((folder, _)) = path.rsplit_once('/') {
        tree.make_folders(folder).unwrap();
    }
    let file = tree.create(path).unwrap();
    file.write_at(0, bytes).unwrap();
    file.sync_data().unwrap();
}

/// The frame of a head of the store of the tests.
fn head(segment: u64) -> Vec<u8> {
    frame::write(
        0,
        &Body::Head(Head {
            store: STORE,
            segment,
            opened_at: DAY,
            bound: HeadBound::Unknown,
        }),
    )
    .unwrap()
}

/// A file of `len` bytes: a head with a byte of its body flipped, then bytes of `junk`.
fn damaged_head(len: usize) -> Vec<u8> {
    let mut file = head(9);
    file[HEADER_BYTES + 1] ^= 0xff;
    let rest = len - file.len();
    file.extend(junk(rest, 7));
    file
}

/// The name in `set-aside/` of the segment at `path` set aside in the second `stamp`.
fn aside_of(path: &str, stamp: &str) -> String {
    format!("set-aside/{}.damaged-{stamp}", path.replace('/', "-"))
}

fn exists(root: &Path, path: &str) -> bool {
    root.join("telemetry").join(path).exists()
}

/// The names in the folder `folder` of the tree under `root`, in their order.
fn names_in(root: &Path, folder: &str) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root.join("telemetry").join(folder)) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The start of the tests at `now`, into `sink`.
fn begin_into(tree: &Tree, now: i64, sink: &Damaged) -> Log {
    start_into(tree, &config(now), sink).unwrap()
}

fn config(now: i64) -> Start {
    Start {
        store: STORE,
        now,
        covered: None,
        size_bound: segment_bytes(1024),
        bound: crate::frame::HeadBound::Unknown,
    }
}

/// The aside that the sink lists for a move of `path` to `to` that ended.
fn moved(path: &str, to: &str) -> Aside {
    Aside {
        path: path.to_owned(),
        to: Some(to.to_owned()),
        stayed: None,
    }
}

/// The index of the segment at `path` from its trailer, and whether its footer marks damage, where
/// it is sealed.
fn sealed_index(tree: &Tree, path: &str) -> Option<(Vec<IndexEntry>, bool)> {
    let reading = Reading::open(tree, path).unwrap().unwrap();
    let first = read::first(&reading).unwrap();
    match read::footing(&reading).unwrap() {
        Footing::Valid(footer) => match read::trailing(&reading, footer, first).unwrap() {
            Trailing::Sealed(sealed) => Some((sealed.entries, sealed.damaged)),
            _ => None,
        },
        _ => None,
    }
}

/// The entries of the frames of rows of the file at `path`, by a scan.
fn rows_entries(root: &Path, path: &str) -> Vec<IndexEntry> {
    read::scan(&read_file(root, path))
        .entries
        .into_iter()
        .filter(|entry| entry.kind == Kind::Rows)
        .collect()
}

/// Change each of `len` bytes of the file at `path` from `at`, by bytes of `junk`.
fn overwrite(root: &Path, path: &str, at: usize, len: usize) {
    let full = root.join("telemetry").join(path);
    let mut file = std::fs::read(&full).unwrap();
    for (byte, by) in file[at..at + len].iter_mut().zip(junk(len, at as u64)) {
        *byte ^= by | 1;
    }
    std::fs::write(&full, file).unwrap();
}

/// The log of this thread at the info level and above, kept in memory, until the guard drops.
fn captured() -> (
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
    // A second dispatcher for the whole binary, so a callsite that another thread met first still
    // reads as wanted here.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    (tracing::subscriber::set_default(subscriber), kept.0)
}

/// The lines of `logged` that name `path`.
fn lines_naming(logged: &std::sync::Mutex<Vec<u8>>, path: &str) -> Vec<String> {
    String::from_utf8(logged.lock().unwrap().clone())
        .unwrap()
        .lines()
        .filter(|line| line.contains(path))
        .map(str::to_owned)
        .collect()
}

const NEWEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Descending,
};
const OLDEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Ascending,
};

fn page_ids(page: &Page) -> Vec<u64> {
    page.rows.iter().map(|row| row.id as u64).collect()
}

/// A frame of rows of a sealed segment that no longer reads: the start reads no frame of
/// that segment, so it cuts and seals nothing. A walk of the whole range in each order gives each
/// row of the other frames once, and counts the rows of that frame as unreadable. New rows land
/// in the open segment and read. Break: drop the count of the rows of a frame that does not read
/// in the walk.
#[test]
fn a_frame_of_a_sealed_segment_that_does_not_read_is_passed_over_and_counted() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    for frame in 0..3 {
        log.wait(&seconds(DAY + frame * 20_000, 10), &[1]);
        log.flush();
    }
    log.open_at(DAY + 100_000);
    log.wait(&seconds(DAY + 100_000, 10), &[1]);
    log.flush();
    log.stop();
    let (_, place) = log.sealed[0];
    let path = place.path();
    let root = log.tree.path().parent().unwrap().to_path_buf();
    let frames = rows_entries(&root, &path);
    let hit = frames[1].clone();
    // 16 bytes in the body of the second frame of rows.
    overwrite(&root, &path, hit.offset as usize + HEADER_BYTES + 8, 16);
    let before = read_file(&root, &path);
    let started = super::start(&log.tree, &config(DAY + 200_000)).unwrap();
    assert!(started.report.cut.is_empty());
    assert!(started.report.resealed.is_empty());
    assert!(started.report.damaged.is_empty());
    assert_eq!(shape_of(&started, &path), Shape::Sealed);
    assert_eq!(read_file(&root, &path), before);
    let reads = Arc::new(crate::reads::Reads::new(
        Arc::clone(&log.tree),
        crate::index::Catalog::of_start(&started),
    ));
    let mut open = started.open;
    open.append(&rows(41, 10, DAY + 200_000)).unwrap();
    open.sync().unwrap();
    let snapshots = Arc::new(std::sync::Mutex::new(Arc::new(crate::reads::Published {
        open: Some(open.number()),
        frames: vec![Arc::from(open.entries().to_vec())],
        names: None,
        synced: Some(50),
        chunks: Vec::new(),
        issued: 50,
    })));
    let lost: BTreeSet<u64> = (hit.first_id..=hit.last_id).collect();
    let every: Vec<u64> = (1..=50).filter(|id| !lost.contains(id)).collect();
    for order in [NEWEST, OLDEST] {
        let page = read_page(
            &reads,
            &snapshots,
            Asked::every(order, Cursor::Newest, 1000),
        )
        .unwrap();
        let mut want = every.clone();
        if order == NEWEST {
            want.reverse();
        }
        assert_eq!(page_ids(&page), want, "{order:?}");
        assert_eq!(page.unreadable, u64::from(hit.rows), "{order:?}");
    }
}

/// Times a second apart from `at`.
fn seconds(at: i64, count: usize) -> Vec<i64> {
    (0..count as i64).map(|n| at + n * 1_000).collect()
}

/// A trailer part of a sealed segment that is not the newest no longer reads, and its
/// footer does. The start seals it again by form 2: its new trailer reads with the same index,
/// its footer marks no damage, every row reads once and no gap is written. The sink lists the
/// trailer once, before the seal again: a start whose seal again fails lists it too. Break:
/// `settle` gives `Read::Broken` as unsealed, with no seal again.
#[test]
fn a_trailer_that_does_not_read_behind_a_footer_that_reads_is_rebuilt() {
    let (root, recorder, tree) = store();
    let mut old = opened(&tree, DAY - 24 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
    old.append(&rows(4, 3, DAY - 23 * HOUR)).unwrap();
    old.seal(Rule::Day).unwrap();
    let mut open = opened(&tree, DAY, 2);
    open.append(&rows(7, 2, DAY)).unwrap();
    open.sync().unwrap();
    drop(open);
    let (index, marked) = sealed_index(&tree, OLD).unwrap();
    assert!(!marked);
    let file = read_file(root.path(), OLD);
    let part = read::scan(&file).trailer_start.unwrap() as usize;
    overwrite(root.path(), OLD, part + HEADER_BYTES + 4, 8);
    assert!(sealed_index(&tree, OLD).is_none());
    // A seal again that fails at the create of its copy: the sink lists the trailer already.
    let copy = format!("telemetry/{OLD}{}", crate::durable::NEW);
    recorder.fail(Step::Create, &copy, Errno::IO);
    let sink = Damaged::new();
    assert!(start_into(&tree, &config(DAY + HOUR), &sink).is_err());
    let footer = (file.len() - frame::FOOTER_BYTES) as u64;
    let listed: Vec<Evidence> = sink.listed().iter().map(|damage| damage.evidence).collect();
    assert_eq!(listed, [Evidence::Trailer { footer }]);
    let log = begin_into(&tree, DAY + HOUR, &sink);
    assert_eq!(log.report.resealed, [OLD.to_owned()]);
    assert!(log.report.gaps.is_empty());
    assert_eq!(sink.listed().len(), 1);
    let (again, marked) = sealed_index(&tree, OLD).unwrap();
    assert!(!marked);
    let numbers = |entries: &[IndexEntry]| {
        entries
            .iter()
            .map(|entry| (entry.number, entry.offset, entry.first_id, entry.last_id))
            .collect::<Vec<_>>()
    };
    assert_eq!(numbers(&again), numbers(&index));
    let mut open = log.open;
    open.append(&rows(9, 2, DAY + HOUR)).unwrap();
    open.sync().unwrap();
    assert_eq!(ids(&tree), (1..=10).collect());
}

/// A footer whose CRC fails: (a) of a sealed segment that is not the newest, which the start
/// seals again by form 2 with the same index; (b) of the newest segment, sealed with no segment
/// after it, which the start seals again after the next one opens and takes the appends. Every
/// row reads once in both, and the sink lists nothing: the frames before the footer are whole.
/// Break: `settle` gives `Read::Scanned` of a segment that is not the newest as unsealed.
#[test]
fn a_footer_that_does_not_read_is_sealed_again_and_lists_no_damage() {
    // A byte of the place of the first part, so the CRC of the footer fails.
    let footer_of = |root: &Path, path: &str| {
        let len = read_file(root, path).len();
        overwrite(root, path, len - frame::FOOTER_BYTES + 2, 1);
    };
    // (a) Not the newest.
    let (root, _recorder, tree) = store();
    let mut old = opened(&tree, DAY - 24 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
    old.seal(Rule::Day).unwrap();
    opened(&tree, DAY, 2);
    let (index, _) = sealed_index(&tree, OLD).unwrap();
    footer_of(root.path(), OLD);
    assert!(sealed_index(&tree, OLD).is_none());
    let sink = Damaged::new();
    let log = begin_into(&tree, DAY + HOUR, &sink);
    assert_eq!(log.report.resealed, [OLD.to_owned()]);
    assert_eq!(sealed_index(&tree, OLD).unwrap(), (index, false));
    assert_eq!(sink.listed(), []);
    let mut open = log.open;
    open.append(&rows(4, 2, DAY + HOUR)).unwrap();
    open.sync().unwrap();
    assert_eq!(ids(&tree), (1..=5).collect());
    // (b) The newest, sealed, with a cut before the head of the next.
    let (root, _recorder, tree) = store();
    let mut newest = opened(&tree, DAY, 1);
    newest.append(&rows(1, 3, DAY)).unwrap();
    newest.seal(Rule::Size).unwrap();
    let (index, _) = sealed_index(&tree, FIRST).unwrap();
    footer_of(root.path(), FIRST);
    let sink = Damaged::new();
    let log = begin_into(&tree, DAY + HOUR, &sink);
    assert_eq!(log.report.resealed, [FIRST.to_owned()]);
    assert_eq!(sealed_index(&tree, FIRST).unwrap(), (index, false));
    assert_eq!(log.open.place().path(), "log/2026/12/03/002.seg");
    assert_eq!(sink.listed(), []);
    let mut open = log.open;
    open.append(&rows(4, 2, DAY + HOUR)).unwrap();
    open.sync().unwrap();
    assert_eq!(ids(&tree), (1..=5).collect());
}

/// Five frames of rows in a segment, with the middle of the second overwritten and frames after
/// it intact. The segment, the range of the damage, and the rows of the frames that read.
fn five_frames(root: &Path, tree: &Tree, at: i64, number: u64) -> (String, (u64, u64)) {
    let mut segment = opened(tree, at, number);
    for frame in 0..5 {
        segment
            .append(&rows(frame * 4 + 1, 4, at + frame as i64 * 10_000))
            .unwrap();
    }
    segment.sync().unwrap();
    let path = segment.place().path();
    drop(segment);
    let frames = rows_entries(root, &path);
    let hit = frames[1].clone();
    let next = frames[2].offset;
    overwrite(root, &path, hit.offset as usize + HEADER_BYTES + 4, 16);
    (path, (hit.offset, next))
}

/// Damaged bytes between valid frames: (a) in the open segment, which a start does not
/// cut before the frames after them, and which the seal marks; (b) in a segment that is not the
/// newest, whose seal again keeps them and marks them. The report holds the range, and the rows of
/// the other frames read with no row of the range. Break: drop the push of the range in the scan.
#[test]
fn damaged_bytes_between_valid_frames_are_kept_and_marked() {
    // (a) The open segment.
    let (root, _recorder, tree) = store();
    let (path, range) = five_frames(root.path(), &tree, DAY, 1);
    let log = begin(&tree, DAY + HOUR, None);
    assert!(log.report.cut.is_empty());
    assert_eq!(log.report.damaged, [(path.clone(), range.0, range.1)]);
    assert_eq!(log.open.place().path(), path);
    let mut open = log.open;
    open.append(&rows(21, 2, DAY + HOUR)).unwrap();
    open.sync().unwrap();
    let want: BTreeSet<u64> = (1..=4).chain(9..=22).collect();
    assert_eq!(ids(&tree), want);
    open.seal(Rule::Day).unwrap();
    let (_, marked) = sealed_index(&tree, &path).unwrap();
    assert!(marked);
    let log = begin(&tree, DAY + 25 * HOUR, None);
    let known = log
        .segments
        .iter()
        .find(|known| known.place.path() == path)
        .unwrap();
    assert_eq!(known.last_input, Some(DAMAGED_INPUT));
    assert_eq!(ids(&tree), want);
    // (b) Not the newest.
    let (root, _recorder, tree) = store();
    let (path, range) = five_frames(root.path(), &tree, DAY - 24 * HOUR, 1);
    opened(&tree, DAY, 2);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.report.damaged, [(path.clone(), range.0, range.1)]);
    assert_eq!(log.report.resealed, std::slice::from_ref(&path));
    let (_, marked) = sealed_index(&tree, &path).unwrap();
    assert!(marked);
    let file = read_file(root.path(), &path);
    assert_eq!(read::scan(&file).damaged, [range]);
    assert_eq!(ids(&tree), (1..=4).chain(9..=20).collect());
}

/// Two segments with no valid frame, `001.seg` of two days, set aside in one second under a
/// fixed clock: one holds bytes with no magic, one a damaged head and bytes after it. Each keeps
/// its bytes under a name of its whole path, the report and the sink name both, and one warning
/// names each. Break: make the name of the file name alone.
#[test]
fn two_segments_with_no_valid_frame_of_two_days_set_aside_in_one_second_keep_two_files() {
    let (root, _recorder, tree) = store();
    let random = junk(4096, 1);
    let headed = damaged_head(4096);
    put(&tree, OLD, &random);
    put(&tree, FIRST, &headed);
    let sink = Damaged::new();
    let (guard, logged) = captured();
    let log = begin_into(&tree, NOW, &sink);
    drop(guard);
    let (old_to, first_to) = (aside_of(OLD, STAMP), aside_of(FIRST, STAMP));
    assert_eq!(
        names_in(root.path(), "set-aside"),
        [
            old_to.trim_start_matches("set-aside/"),
            first_to.trim_start_matches("set-aside/")
        ]
    );
    assert_eq!(read_file(root.path(), &old_to), random);
    assert_eq!(read_file(root.path(), &first_to), headed);
    assert!(!exists(root.path(), OLD));
    assert!(!exists(root.path(), FIRST));
    assert_eq!(
        log.report.set_aside,
        [
            (OLD.to_owned(), old_to.clone()),
            (FIRST.to_owned(), first_to.clone())
        ]
    );
    assert_eq!(
        sink.asides(),
        [moved(OLD, &old_to), moved(FIRST, &first_to)]
    );
    assert!(log.segments.is_empty());
    for path in [OLD, FIRST] {
        assert_eq!(lines_naming(&logged, path).len(), 1, "{path}");
    }
    // The log takes writes.
    let mut open = log.open;
    open.append(&rows(1, 2, NOW)).unwrap();
    open.sync().unwrap();
    assert_eq!(ids(&tree), [1, 2].into());
}

/// A name taken in the same second takes the next number: `.3` where the name and `.2` stand,
/// whose files keep their bytes. Where each of the 16 names stands, the file stays in `log/`, and
/// the log says why. Break: stop at the first name that is taken.
#[test]
fn a_name_taken_in_the_same_second_takes_the_next_number_up_to_sixteen() {
    let (root, _recorder, tree) = store();
    let name = aside_of(OLD, STAMP);
    put(&tree, &name, b"one");
    put(&tree, &format!("{name}.2"), b"two");
    let random = junk(4096, 2);
    put(&tree, OLD, &random);
    let sink = Damaged::new();
    let log = begin_into(&tree, NOW, &sink);
    let third = format!("{name}.3");
    assert_eq!(log.report.set_aside, [(OLD.to_owned(), third.clone())]);
    assert_eq!(read_file(root.path(), &third), random);
    assert_eq!(read_file(root.path(), &name), b"one");
    assert_eq!(read_file(root.path(), &format!("{name}.2")), b"two");
    // Each of the 16 names is taken, by a folder, which holds no file.
    let (root, _recorder, tree) = store();
    tree.make_folders(&name).unwrap();
    for n in 2..=16 {
        tree.make_folders(&format!("{name}.{n}")).unwrap();
    }
    put(&tree, OLD, &random);
    let sink = Damaged::new();
    let (guard, logged) = captured();
    let log = begin_into(&tree, NOW, &sink);
    drop(guard);
    assert_eq!(read_file(root.path(), OLD), random);
    assert_eq!(shape_of(&log, OLD), Shape::Kept(Kept::NoHead));
    assert_eq!(sink.asides()[0].stayed, Some(Stayed::Names));
    let lines = lines_naming(&logged, OLD);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("Names"), "{lines:?}");
}

/// A backup holds `prune.lock` at the start: the start gives a log and moves nothing, and the
/// file stays as one with no head. A start with the lock free moves it. Break: refuse the start
/// where no hold is taken.
#[test]
fn a_backup_that_holds_the_lock_keeps_the_file_until_the_next_start() {
    let root = tempfile::tempdir().unwrap();
    let held = Arc::new(AtomicBool::new(true));
    let tree = Tree::make(
        root.path(),
        "telemetry",
        crate::flow::testing::switch(Arc::clone(&held)),
    )
    .unwrap();
    let random = junk(4096, 3);
    put(&tree, OLD, &random);
    let sink = Damaged::new();
    let log = begin_into(&tree, NOW, &sink);
    assert_eq!(shape_of(&log, OLD), Shape::Kept(Kept::NoHead));
    assert_eq!(read_file(root.path(), OLD), random);
    assert!(log.report.set_aside.is_empty());
    assert_eq!(sink.asides(), []);
    drop(log);
    held.store(false, Ordering::Release);
    let log = begin_into(&tree, NOW, &sink);
    let to = aside_of(OLD, STAMP);
    assert_eq!(log.report.set_aside, [(OLD.to_owned(), to.clone())]);
    assert_eq!(read_file(root.path(), &to), random);
}

/// Each crash image of a set aside holds the file in `log/`, in `set-aside/`, or in both,
/// never in neither, and its bytes whole. A start on each image leaves no file with no valid frame
/// in `log/`, and only that one name in `set-aside/`. A cut in the write of the head of the new
/// segment can leave zeros of its size, which the start on the image deletes as a cut. Breaks:
/// unlink before the sync of `set-aside/`; set aside a file of zeros of the size of a head.
#[test]
fn each_image_of_a_set_aside_holds_the_file_in_one_folder_at_least() {
    let (_root, recorder, tree) = store();
    let random = junk(4096, 4);
    put(&tree, OLD, &random);
    let mark = recorder.mark();
    let log = begin(&tree, NOW, None);
    assert_eq!(log.report.set_aside.len(), 1);
    let (from, to) = (
        format!("telemetry/{OLD}"),
        format!("telemetry/{}", aside_of(OLD, STAMP)),
    );
    let mut count = 0;
    recorder.each_image(mark, &mut |image| {
        let places = [image.file(&from), image.file(&to)];
        assert!(
            places
                .iter()
                .all(|place| place.is_none_or(|bytes| bytes == random)),
            "{}",
            image.describe()
        );
        assert!(places.iter().any(Option::is_some), "{}", image.describe());
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
        begin(&tree, NOW + 3_000, None);
        for path in segment_paths(&tree) {
            let reading = Reading::open(&tree, &path).unwrap().unwrap();
            assert!(
                matches!(read::first(&reading).unwrap(), First::Head(..)),
                "{path}, in {}",
                image.describe()
            );
        }
        let names = names_in(copy.path(), "set-aside");
        assert_eq!(names.len(), 1, "{names:?}, in {}", image.describe());
        assert_eq!(
            read_file(copy.path(), &format!("set-aside/{}", names[0])),
            random,
            "{}",
            image.describe()
        );
        count += 1;
    });
    assert!(count > 4, "{count}");
}

/// A cut between the link and the unlink leaves the file with two names. A start in a
/// later second ends the move: `set-aside/` holds the one name of the file, and none of the later
/// second. Break: give `Taken` where the name at `to` is the same file.
#[test]
fn a_cut_between_the_link_and_the_unlink_is_ended_by_the_next_start() {
    let (_root, recorder, tree) = store();
    let random = junk(4096, 5);
    put(&tree, OLD, &random);
    let mark = recorder.mark();
    begin(&tree, NOW, None);
    let name = aside_of(OLD, STAMP);
    let (from, to) = (format!("telemetry/{OLD}"), format!("telemetry/{name}"));
    let half = recorder
        .images(mark)
        .into_iter()
        .find(|image| image.same_file(&from, &to))
        .expect("an image with both names");
    let copy = tempfile::tempdir().unwrap();
    half.write_to(copy.path()).unwrap();
    let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
    let log = begin(&tree, NOW + 5_000, None);
    assert_eq!(log.report.set_aside, [(OLD.to_owned(), name.clone())]);
    assert!(!exists(copy.path(), OLD));
    assert_eq!(
        names_in(copy.path(), "set-aside"),
        [name.trim_start_matches("set-aside/")]
    );
    assert_eq!(read_file(copy.path(), &name), random);
}

/// The sync of `set-aside/` fails after the link, so the start fails. The process starts
/// again with no cut of the power, and the start ends the move: it syncs `set-aside/` before the
/// unlink, so no image of the power cut after it holds the file in neither folder. Break: drop
/// that sync from the end of a move that a cut stopped.
#[test]
fn a_failed_sync_of_set_aside_is_synced_again_before_the_unlink_that_ends_the_move() {
    let (root, recorder, tree) = store();
    let random = junk(4096, 6);
    put(&tree, OLD, &random);
    recorder.fail(Step::Sync, "telemetry/set-aside", Errno::IO);
    assert!(start_into(&tree, &config(NOW), &Damaged::new()).is_err());
    drop(tree);
    recorder.restart();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let mark = recorder.mark();
    let log = begin(&tree, NOW + 2_000, None);
    let name = aside_of(OLD, STAMP);
    assert_eq!(log.report.set_aside, [(OLD.to_owned(), name.clone())]);
    let lines = recorder.lines(mark);
    let at = |line: &str| lines.iter().position(|one| one == line);
    let synced = at("fsync telemetry/set-aside").expect("a sync of set-aside/");
    let unlinked = at(&format!("unlink telemetry/{OLD}")).expect("the unlink");
    assert!(synced < unlinked, "{lines:?}");
    let (from, to) = (format!("telemetry/{OLD}"), format!("telemetry/{name}"));
    recorder.each_image(mark, &mut |image| {
        let places = [image.file(&from), image.file(&to)];
        assert!(places.iter().any(Option::is_some), "{}", image.describe());
        assert!(
            places
                .iter()
                .all(|place| place.is_none_or(|bytes| bytes == random)),
            "{}",
            image.describe()
        );
    });
}

/// A sync of `set-aside/` that fails after the link stops the tree, so `set_aside` gives the stop
/// and no stay: the file has both names, and the move is not done. The sink holds the move as
/// unfinished, and no warning says that the file stays in `log/`. Break: turn the stop after a
/// failed step into a stay.
#[test]
fn a_set_aside_whose_sync_stops_the_tree_fails_and_names_no_stay() {
    let (root, recorder, tree) = store();
    let random = junk(4096, 16);
    put(&tree, OLD, &random);
    let source = {
        let reading = Reading::open(&tree, OLD).unwrap().unwrap();
        Source::of(&reading.fstat().unwrap())
    };
    let sink = Damaged::new();
    let out = super::tests::out(&tree);
    recorder.fail(Step::Sync, "telemetry/set-aside", Errno::IO);
    let (_guard, logged) = captured();
    let error = set_aside(&tree, &out, OLD, source, NOW, None, &sink).unwrap_err();
    assert!(
        matches!(error, crate::durable::DurableError::Stopped { .. }),
        "{error}"
    );
    let name = aside_of(OLD, STAMP);
    assert_eq!(
        sink.asides(),
        [Aside {
            path: OLD.to_owned(),
            to: Some(name.clone()),
            stayed: Some(Stayed::Unfinished),
        }]
    );
    assert_eq!(lines_naming(&logged, OLD), Vec::<String>::new());
    assert_eq!(read_file(root.path(), OLD), random);
    assert_eq!(read_file(root.path(), &name), random);
}

/// Only a segment with no valid frame goes: a damaged head with valid frames after it, a file
/// with no valid frame and an intact frame of a later version, and a scan whose budget runs out
/// each stay as they are. An empty file is deleted. Break: take any kept file whose scan found no
/// valid frame.
#[test]
fn only_a_segment_with_no_valid_frame_goes_to_set_aside() {
    let (root, _recorder, tree) = store();
    // 1: a damaged head, with valid frames after it.
    let mut one = damaged_head(head(9).len());
    one.extend(frame::write(1, &rows(1, 2, DAY - 48 * HOUR)).unwrap());
    let one_path = "log/2026/12/01/001.seg";
    put(&tree, one_path, &one);
    // 2: no valid frame, and an intact frame of a later version.
    let mut two = junk(300, 8);
    two.extend(later(3));
    put(&tree, OLD, &two);
    // 3: a scan whose budget runs out.
    let candidates: usize = 40_000;
    let template = frame::write(2, &rows(4, 1, DAY)).unwrap();
    let mut three = Vec::new();
    for n in 0..candidates {
        let mut header = template[..32].to_vec();
        let left = ((candidates - n) * 32).saturating_sub(HEADER_BYTES) as u32;
        header[8..12].copy_from_slice(&(HEADER_BYTES as u32).to_le_bytes());
        header[12..16].copy_from_slice(&left.min(MAX_BODY as u32).to_le_bytes());
        header[16..20].copy_from_slice(&0u32.to_le_bytes());
        three.extend_from_slice(&header);
    }
    put(&tree, FIRST, &three);
    // 4: an empty file.
    let four = "log/2026/12/03/002.seg";
    put(&tree, four, &[]);
    let sink = Damaged::new();
    let log = begin_into(&tree, NOW, &sink);
    assert_eq!(shape_of(&log, one_path), Shape::Kept(Kept::NoHead));
    assert_eq!(shape_of(&log, OLD), Shape::Kept(Kept::Later));
    assert_eq!(shape_of(&log, FIRST), Shape::Kept(Kept::Unknown));
    assert_eq!(read_file(root.path(), one_path), one);
    assert_eq!(read_file(root.path(), OLD), two);
    assert_eq!(read_file(root.path(), FIRST), three);
    assert_eq!(log.report.empty_deleted, [four.to_owned()]);
    assert!(log.report.set_aside.is_empty());
    assert_eq!(sink.asides(), []);
    assert_eq!(names_in(root.path(), "set-aside"), [] as [String; 0]);
}

/// `set-aside/` holds 16 files: one more file with no valid frame stays in `log/`, one
/// warning names it, and the sink lists it as full. Break: drop the check of the count.
#[test]
fn a_full_set_aside_keeps_the_file_in_the_log() {
    let (root, _recorder, tree) = store();
    for n in 0..SET_ASIDE_FILES {
        put(&tree, &format!("set-aside/other-{n}"), b"x");
    }
    let random = junk(4096, 9);
    put(&tree, OLD, &random);
    let sink = Damaged::new();
    let (guard, logged) = captured();
    let log = begin_into(&tree, NOW, &sink);
    drop(guard);
    assert_eq!(read_file(root.path(), OLD), random);
    assert_eq!(shape_of(&log, OLD), Shape::Kept(Kept::NoHead));
    assert_eq!(
        sink.asides(),
        [Aside {
            path: OLD.to_owned(),
            to: None,
            stayed: Some(Stayed::Full),
        }]
    );
    assert_eq!(lines_naming(&logged, OLD).len(), 1);
    assert_eq!(names_in(root.path(), "set-aside").len(), SET_ASIDE_FILES);
}

/// The files of `set-aside/` take its bound of bytes, an eighth of the log: one more file
/// stays in `log/` with the reason. With room again, the next start moves it. Break: drop the
/// check of the bytes.
#[test]
fn a_set_aside_past_its_bound_of_bytes_keeps_the_file_in_the_log() {
    let (root, _recorder, tree) = store();
    let limit = 64 << 20;
    crate::retention::bind(&tree, crate::retention::Policy::of(limit, 1 << 20)).unwrap();
    let bound = set_aside_bytes(limit);
    put(&tree, "set-aside/one", &vec![1; (bound / 2) as usize]);
    put(&tree, "set-aside/two", &vec![2; (bound / 2) as usize]);
    let random = junk(4096, 10);
    put(&tree, OLD, &random);
    let sink = Damaged::new();
    let log = begin_into(&tree, NOW, &sink);
    assert_eq!(shape_of(&log, OLD), Shape::Kept(Kept::NoHead));
    assert_eq!(sink.asides()[0].stayed, Some(Stayed::Bytes));
    assert_eq!(read_file(root.path(), OLD), random);
    drop(log);
    std::fs::remove_file(root.path().join("telemetry/set-aside/two")).unwrap();
    let log = begin_into(&tree, NOW, &sink);
    assert_eq!(log.report.set_aside.len(), 1);
    assert!(sink.asides()[0].moved());
}

/// A cut between the link and the unlink, with 16 files in `set-aside/`, the name of the file
/// one of them. A backup hold moves nothing. The next start ends the move, though `set-aside/` is
/// full: the file is gone from `log/`, and `set-aside/` holds one name of it and 16 files. Break:
/// check the count before the look for a name of the same file.
#[test]
fn a_move_that_a_cut_stopped_ends_at_the_bound_of_set_aside() {
    let root = tempfile::tempdir().unwrap();
    let held = Arc::new(AtomicBool::new(true));
    let tree = Tree::make(
        root.path(),
        "telemetry",
        crate::flow::testing::switch(Arc::clone(&held)),
    )
    .unwrap();
    for n in 1..SET_ASIDE_FILES {
        put(&tree, &format!("set-aside/other-{n}"), b"x");
    }
    let random = junk(4096, 11);
    put(&tree, OLD, &random);
    let name = aside_of(OLD, STAMP);
    let telemetry = root.path().join("telemetry");
    std::fs::hard_link(telemetry.join(OLD), telemetry.join(&name)).unwrap();
    let log = begin(&tree, NOW + 9_000, None);
    assert_eq!(shape_of(&log, OLD), Shape::Kept(Kept::NoHead));
    drop(log);
    held.store(false, Ordering::Release);
    let log = begin(&tree, NOW + 9_000, None);
    assert_eq!(log.report.set_aside, [(OLD.to_owned(), name.clone())]);
    assert!(!exists(root.path(), OLD));
    assert_eq!(names_in(root.path(), "set-aside").len(), SET_ASIDE_FILES);
    assert_eq!(read_file(root.path(), &name), random);
}

/// A link of the set aside that fails with `EIO`, and then with `EXDEV`: the start gives a
/// log and the writes go on. The file stays in `log/` with no head, and the sink lists it with the
/// reason. A stopped tree still fails the start. Break: pass the error of the link up.
#[test]
fn a_set_aside_that_fails_keeps_the_file_and_the_start_goes_on() {
    for errno in [Errno::IO, Errno::XDEV] {
        let (root, recorder, tree) = store();
        let random = junk(4096, 12);
        put(&tree, OLD, &random);
        recorder.fail(Step::Link, &format!("telemetry/{OLD}"), errno);
        let sink = Damaged::new();
        let log = begin_into(&tree, NOW, &sink);
        assert_eq!(shape_of(&log, OLD), Shape::Kept(Kept::NoHead));
        assert_eq!(read_file(root.path(), OLD), random);
        let asides = sink.asides();
        assert_eq!(asides.len(), 1);
        assert!(
            matches!(&asides[0].stayed, Some(Stayed::Failed(why)) if !why.is_empty()),
            "{asides:?}"
        );
        let mut open = log.open;
        open.append(&rows(1, 2, NOW)).unwrap();
        open.sync().unwrap();
        assert_eq!(ids(&tree), [1, 2].into(), "{errno:?}");
    }
    // A stopped tree: the sync of `set-aside/` fails.
    let (_root, recorder, tree) = store();
    put(&tree, OLD, &junk(4096, 13));
    recorder.fail(Step::Sync, "telemetry/set-aside", Errno::IO);
    assert!(start_into(&tree, &config(NOW), &Damaged::new()).is_err());
}

/// The cuts of a head, which held no input, go as an empty file goes: a file shorter
/// than the least frame of a head, and a prefix of a head. The files with no valid frame that are
/// no cut go to `set-aside/`: zeros, a whole head with a byte of its body flipped and zeros after
/// it, and a head whose length runs past the end with more bytes than the most of a head. Breaks:
/// (a) `settle` turns no cut head into an empty file; (b) `head_cut` also for a file of zeros of any
/// length; (c) also for a first frame refused for its CRC; (d) drop the bound of the most of a
/// head.
#[test]
fn a_head_that_a_cut_stopped_goes_as_an_empty_file_and_other_files_with_no_frame_are_set_aside() {
    let (root, _recorder, tree) = store();
    let whole = head(9);
    let short = junk(read::min_head_len() - 1, 14);
    let prefix = whole[..whole.len() - 3].to_vec();
    let zeros = vec![0; 4 << 20];
    // A head append that a cut stopped at its full length leaves the same: a CRC that fails, with
    // zeros after it. Its bytes are no longer than the most of a head.
    let mut flipped = whole.clone();
    flipped[HEADER_BYTES + 2] ^= 0xff;
    flipped.resize(read::max_head_len(), 0);
    let mut long = whole[..HEADER_BYTES].to_vec();
    long[12..16].copy_from_slice(&(MAX_BODY as u32).to_le_bytes());
    let mut rows_frame = frame::write(1, &rows(1, 4, DAY)).unwrap();
    rows_frame[HEADER_BYTES + 3] ^= 0xff;
    long.extend(rows_frame);
    assert!(long.len() > read::max_head_len());
    let files = [
        ("log/2026/12/01/001.seg", &short),
        ("log/2026/12/01/002.seg", &prefix),
        ("log/2026/12/02/001.seg", &zeros),
        ("log/2026/12/02/002.seg", &flipped),
        ("log/2026/12/02/003.seg", &long),
    ];
    for (path, bytes) in files {
        put(&tree, path, bytes);
    }
    let sink = Damaged::new();
    let log = begin_into(&tree, NOW, &sink);
    assert_eq!(
        log.report.empty_deleted,
        ["log/2026/12/01/001.seg", "log/2026/12/01/002.seg"]
    );
    let moved: Vec<&str> = log
        .report
        .set_aside
        .iter()
        .map(|(path, _)| path.as_str())
        .collect();
    assert_eq!(
        moved,
        [
            "log/2026/12/02/001.seg",
            "log/2026/12/02/002.seg",
            "log/2026/12/02/003.seg"
        ]
    );
    for (path, bytes) in &files[2..] {
        assert_eq!(&read_file(root.path(), &aside_of(path, STAMP)), *bytes);
    }
    assert_eq!(sink.listed(), []);
}

/// A file of zeros no longer than the most of a head is a cut of a head write, which left its
/// size on the disk and none of its bytes: it goes as an empty file goes, at the least and the most
/// of a head and between them. One byte more is no cut, and goes to `set-aside/`. Break: drop the
/// rule of zeros from `head_cut`.
#[test]
fn a_file_of_zeros_of_the_size_of_a_head_goes_as_an_empty_file_goes() {
    let (root, _recorder, tree) = store();
    let (least, most) = (read::min_head_len(), read::max_head_len());
    let cuts = [
        ("log/2026/12/01/001.seg", vec![0; least]),
        ("log/2026/12/01/002.seg", vec![0; least.midpoint(most)]),
        ("log/2026/12/01/003.seg", vec![0; most]),
    ];
    let past = vec![0; most + 1];
    for (path, bytes) in &cuts {
        put(&tree, path, bytes);
    }
    put(&tree, "log/2026/12/02/001.seg", &past);
    let sink = Damaged::new();
    let log = begin_into(&tree, NOW, &sink);
    assert_eq!(
        log.report.empty_deleted,
        cuts.iter().map(|(path, _)| *path).collect::<Vec<_>>()
    );
    assert_eq!(
        log.report.set_aside,
        [(
            "log/2026/12/02/001.seg".to_owned(),
            aside_of("log/2026/12/02/001.seg", STAMP)
        )]
    );
    assert_eq!(
        read_file(root.path(), &aside_of("log/2026/12/02/001.seg", STAMP)),
        past
    );
    assert_eq!(names_in(root.path(), "set-aside").len(), 1);
    assert_eq!(sink.listed(), []);
}

/// The bounds of a head hold every head: the frame of a head of any store, number and time is no
/// shorter than the least, and no longer than the most. Break: take the most from a head of small
/// numbers.
#[test]
fn every_head_lies_within_the_bounds_of_a_head() {
    let (least, most) = (read::min_head_len(), read::max_head_len());
    assert!(least >= HEADER_BYTES && most >= least, "{least} {most}");
    let mut state = 0x1234_5678_9abc_def1_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for n in 0..2_000 {
        let mut store = [0; 16];
        for pair in store.chunks_mut(8) {
            pair.copy_from_slice(&next().to_le_bytes());
        }
        if n % 3 == 0 {
            store = [(n % 256) as u8; 16];
        }
        let segment = next() >> (next() % 64);
        let opened_at = (next() as i64) >> (next() % 64);
        // Each state of the bound, and an hour of every length of varint, at the start of an hour.
        let hour = ((next() as i64) >> (next() % 64)).div_euclid(HOUR_MS) * HOUR_MS;
        let bound = match n % 4 {
            0 => HeadBound::Unknown,
            1 => HeadBound::Empty,
            policy => HeadBound::Open {
                hour,
                policy: policy == 3,
            },
        };
        let frame = frame::write(
            0,
            &Body::Head(Head {
                store,
                segment,
                opened_at,
                bound,
            }),
        )
        .unwrap();
        assert!(
            (least..=most).contains(&frame.len()),
            "{} for {store:?} {segment} {opened_at} {bound:?}",
            frame.len()
        );
        assert!(!read::head_cut(&frame[..frame.len()]));
        assert!(read::head_cut(&frame[..frame.len() - 1]));
    }
}

/// The second name of a file by `Tree::link_aside`: a link and a sync of the folder of the new
/// name, and no unlink. A second call where the name holds the file syncs that folder alone. A name
/// that another file holds is taken. Into the account from outside it, the file is charged once.
/// Break: drop the sync of the folder of the new name where it holds the file.
#[test]
fn a_link_aside_gives_a_second_name_and_ends_where_the_name_holds_the_file() {
    let (root, recorder, tree) = store();
    put(&tree, "rollups/2026-11.rollup", b"month");
    let to = "set-aside/rollups-2026-11.rollup.damaged-20261204T101500Z";
    let out = super::tests::out(&tree);
    let mark = recorder.mark();
    assert_eq!(
        tree.link_aside(&out, "rollups/2026-11.rollup", to).unwrap(),
        SetAside::Moved
    );
    assert_eq!(
        recorder.lines(mark),
        [
            String::from("mkdir telemetry/set-aside"),
            String::from("fsync telemetry"),
            format!("link telemetry/rollups/2026-11.rollup telemetry/{to}"),
            String::from("fsync telemetry/set-aside"),
        ]
    );
    assert_eq!(read_file(root.path(), "rollups/2026-11.rollup"), b"month");
    assert_eq!(read_file(root.path(), to), b"month");
    let mark = recorder.mark();
    assert_eq!(
        tree.link_aside(&out, "rollups/2026-11.rollup", to).unwrap(),
        SetAside::Moved
    );
    assert_eq!(recorder.lines(mark), ["fsync telemetry/set-aside"]);
    put(&tree, "rollups/2026-10.rollup", b"other");
    let mark = recorder.mark();
    assert_eq!(
        tree.link_aside(&out, "rollups/2026-10.rollup", to).unwrap(),
        SetAside::Taken
    );
    assert_eq!(recorder.lines(mark), [] as [String; 0]);
    // Into the account of the log, from outside it.
    let account =
        crate::retention::bind(&tree, crate::retention::Policy::of(64 << 20, 1 << 20)).unwrap();
    let before = account.usage().bytes;
    let into = "log/2026/12/04/009.seg";
    tree.make_folders("log/2026/12/04").unwrap();
    assert_eq!(
        tree.link_aside(&out, "rollups/2026-10.rollup", into)
            .unwrap(),
        SetAside::Moved
    );
    let charged = account.usage().bytes;
    assert!(charged > before, "{before} {charged}");
    assert!(account.generation(into).is_some());
    assert_eq!(
        tree.link_aside(&out, "rollups/2026-10.rollup", into)
            .unwrap(),
        SetAside::Moved
    );
    assert_eq!(account.usage().bytes, charged);
}

/// Each of the 16 names is tried once, in order, up to the sixteenth, and a set aside with no
/// account has no bound of bytes. Break: drop the sixteenth name.
#[test]
fn the_names_of_one_second_run_from_the_first_to_sixteen() {
    let (_root, _recorder, tree) = store();
    let random = junk(4096, 15);
    put(&tree, OLD, &random);
    let source = {
        let reading = Reading::open(&tree, OLD).unwrap().unwrap();
        Source::of(&reading.fstat().unwrap())
    };
    for n in 1..SET_ASIDE_FILES {
        let name = if n == 1 {
            aside_of(OLD, STAMP)
        } else {
            format!("{}.{n}", aside_of(OLD, STAMP))
        };
        tree.make_folders(&name).unwrap();
    }
    let sink = Damaged::new();
    let out = super::tests::out(&tree);
    let aside = set_aside(&tree, &out, OLD, source, NOW, None, &sink).unwrap();
    assert_eq!(aside, moved(OLD, &format!("{}.16", aside_of(OLD, STAMP))));
    assert_eq!(stamp(NOW), STAMP);
    assert_eq!(stamp(-1), "19691231T235959Z");
}

/// The ten kinds of structure that the seeded loop over the log and the month files hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hit {
    Rows,
    Counts,
    Gap,
    Start,
    Head,
    TrailerPart,
    Footer,
    Seal,
    DailyLists,
    Mark,
}

/// A place that the loop can hit: the file, and the range of its bytes.
#[derive(Debug, Clone)]
struct Target {
    path: String,
    from: usize,
    to: usize,
}

/// The rows of a bench that start at `at`, one a second.
fn bench_rows(count: u64, at: i64) -> Vec<crate::frame::Row<'static>> {
    match rows(1, count, at) {
        Body::Rows(rows) => rows,
        _ => unreachable!(),
    }
}

/// A log of three segments, one for each of three days, and the month files of November and
/// December, written by the bench of the rollups under `root`. Each segment holds frames of rows,
/// a counts frame, a gap and a start frame. The first two are sealed. The month files hold seals
/// and daily lists, and December holds the mark of a day of a late question.
fn three_segments(root: &Path) {
    use crate::frame::{CountGroup, Counters};
    use crate::rollup::Log as _;
    use crate::rollup::bench::Bench;
    let first = DAY - 3 * 24 * HOUR;
    let mut bench = Bench::fresh(root, first + 9 * HOUR);
    for day in 0..3 {
        let base = first + day * 24 * HOUR + 9 * HOUR;
        bench.log.now = base;
        for hour in 0..3 {
            let at = base + hour * HOUR + 5 * 60_000;
            bench.rows(bench_rows(4, at), crate::OneIn::EVERY);
            bench.counts(vec![CountGroup {
                hour: base + hour * HOUR,
                counters: Counters {
                    queries: 3,
                    ..Counters::default()
                },
            }]);
            bench.log.append(&super::tests::gap(at + 10_000)).unwrap();
            let next = bench.next_id;
            let open = bench.log.open.as_mut().unwrap();
            open.append_start(next, at + 20_000).unwrap();
            if day == 1 && hour == 1 {
                // A late question of the first hour of the day: a mark of the day.
                bench.rows(bench_rows(1, base + 30 * 60_000), crate::OneIn::EVERY);
            }
            bench.flush(at + HOUR);
        }
    }
    bench.flush(first + 2 * 24 * HOUR + 14 * HOUR);
}

/// The places of the files under `root` that the hits of `kind` take.
fn targets(root: &Path, kind: Hit) -> Vec<Target> {
    let tree = Tree::make(root, "telemetry", free()).unwrap();
    let mut found = Vec::new();
    match kind {
        Hit::Seal | Hit::DailyLists | Hit::Mark => {
            let want = match kind {
                Hit::Seal => Kind::Seal,
                Hit::DailyLists => Kind::DailyLists,
                _ => Kind::Mark,
            };
            for month in [11, 12] {
                let read = crate::rollup::read_month(&tree, 2026, month)
                    .unwrap()
                    .unwrap();
                let mut at = 0;
                for (bytes, one) in read.valid_frames() {
                    if one == want {
                        found.push(Target {
                            path: read.path.clone(),
                            from: at,
                            to: at + bytes.len(),
                        });
                    }
                    at += bytes.len();
                }
            }
        }
        _ => {
            let paths = segment_paths(&tree);
            let sealed = paths.len() - 1;
            for (n, path) in paths.iter().enumerate() {
                let bytes = read_file(root, path);
                let entries = read::scan(&bytes).entries;
                let mut take = |from: usize, to: usize| {
                    found.push(Target {
                        path: path.clone(),
                        from,
                        to,
                    });
                };
                let want = match kind {
                    Hit::Rows => Kind::Rows,
                    Hit::Counts => Kind::Counts,
                    Hit::Gap => Kind::Gap,
                    Hit::Start => Kind::Start,
                    // A head, a trailer part and a footer of the two sealed segments.
                    _ if n == sealed => continue,
                    Hit::Head => Kind::Head,
                    _ => {
                        let end = entries
                            .iter()
                            .filter(|entry| entry.kind != Kind::TrailerPart)
                            .map(|entry| (entry.offset + u64::from(entry.length)) as usize)
                            .max()
                            .unwrap();
                        let footer = bytes.len() - frame::FOOTER_BYTES;
                        match kind {
                            Hit::TrailerPart => take(end, footer),
                            _ => take(footer, bytes.len()),
                        }
                        continue;
                    }
                };
                for entry in entries.iter().filter(|entry| entry.kind == want) {
                    let from = entry.offset as usize;
                    take(from, from + entry.length as usize);
                }
            }
        }
    }
    assert!(!found.is_empty(), "{kind:?}");
    found
}

/// The ids of the rows of the frames of rows of each segment under `root` that meet the bytes
/// from `from` to `to` of `path`.
fn rows_met(root: &Path, path: &str, (from, to): (usize, usize)) -> BTreeSet<u64> {
    read::scan(&read_file(root, path))
        .entries
        .iter()
        .filter(|entry| entry.kind == Kind::Rows)
        .filter(|entry| {
            let start = entry.offset as usize;
            start < to && from < start + entry.length as usize
        })
        .flat_map(|entry| entry.first_id..=entry.last_id)
        .collect()
}

/// The ids of every frame of rows of each segment under `root`, by segment.
fn ids_by_segment(root: &Path) -> Vec<(String, BTreeSet<u64>)> {
    let tree = Tree::make(root, "telemetry", free()).unwrap();
    segment_paths(&tree)
        .into_iter()
        .map(|path| {
            let ids = rows_met(root, &path, (0, usize::MAX));
            (path, ids)
        })
        .collect()
}

/// Copy the files and the folders under `from` into `to`.
fn copy_tree(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A seeded loop over ten kinds of structure of a log of three segments and two month files:
/// a frame of rows, a counts frame, a gap and a start frame of any segment, a head, a trailer
/// part and a footer of a sealed segment, and a seal, a daily lists frame and a mark of a month file. Each kind takes
/// eight hits, each of 1 to 64 seeded bytes at a seeded place. Each case runs a start, ten new
/// rows and a stop. Each start gives a log, and cuts at no frame that an intact frame follows,
/// and the new rows read. A hit of a frame of rows, a counts frame, a gap or a start frame: each
/// row of the other frames reads once, and the rows that do not read are at most the rows that
/// the hit met. A head: its file stays as it is, and the other segments read. A trailer part or
/// a footer: every row reads once. A seal, daily lists or a mark: no day of that month file is
/// exact. Break: end the scan of a segment as a torn tail at a frame that does not read, with an
/// intact frame after it.
#[test]
fn a_seeded_loop_of_hits_over_every_structure_keeps_the_rest_of_the_log() {
    use crate::rollup::bench::{Bench, STORE as BENCH_STORE};
    let base = tempfile::tempdir().unwrap();
    three_segments(base.path());
    let all = ids_by_segment(base.path());
    let every: BTreeSet<u64> = all.iter().flat_map(|(_, ids)| ids.clone()).collect();
    assert!(every.len() > 30, "{}", every.len());
    let kinds = [
        Hit::Rows,
        Hit::Counts,
        Hit::Gap,
        Hit::Start,
        Hit::Head,
        Hit::TrailerPart,
        Hit::Footer,
        Hit::Seal,
        Hit::DailyLists,
        Hit::Mark,
    ];
    let now = DAY + 10 * HOUR;
    for (k, kind) in kinds.into_iter().enumerate() {
        let places = targets(base.path(), kind);
        for n in 0..8u64 {
            let seed = junk(24, (k as u64) * 1_000 + n + 1);
            let pick = |at: usize| u64::from_le_bytes(seed[at..at + 8].try_into().unwrap());
            let target = &places[(pick(0) % places.len() as u64) as usize];
            let span = target.to - target.from;
            let at = target.from + (pick(8) % span as u64) as usize;
            let case = tempfile::tempdir().unwrap();
            copy_tree(base.path(), case.path());
            let full = case.path().join("telemetry").join(&target.path);
            let size = std::fs::metadata(&full).unwrap().len() as usize;
            let len = (1 + (pick(16) % 64) as usize).min(size - at);
            let what = format!("{kind:?} {n}: {} at {at} for {len}", target.path);
            let met = rows_met(case.path(), &target.path, (at, at + len));
            overwrite(case.path(), &target.path, at, len);
            let hit_bytes = read_file(case.path(), &target.path);
            // The start of the log, and its reads with ten new rows.
            let tree = Arc::new(Tree::make(case.path(), "telemetry", free()).unwrap());
            let begin = Start {
                store: BENCH_STORE,
                now,
                covered: None,
                size_bound: segment_bytes(1024),
                bound: crate::frame::HeadBound::Unknown,
            };
            let started = super::start(&tree, &begin).unwrap();
            // A cut only of the file hit, and with no frame after it that the hit did not touch:
            // the frames of the file before the hit, past the cut and clear of the bytes hit.
            for (path, from, _) in &started.report.cut {
                assert_eq!(*path, target.path, "{what}");
                let intact = read_file(base.path(), &target.path);
                let after = read::scan(&intact)
                    .entries
                    .iter()
                    .filter(|entry| entry.offset >= *from)
                    .filter(|entry| {
                        let end = entry.offset + u64::from(entry.length);
                        end <= at as u64 || entry.offset >= (at + len) as u64
                    })
                    .count();
                assert_eq!(after, 0, "{what}: a cut at {from} of {path}");
            }
            let first = started.report.newest().map_or(1, |newest| newest + 1);
            let reads = Arc::new(crate::reads::Reads::new(
                Arc::clone(&tree),
                crate::index::Catalog::of_start(&started),
            ));
            let mut open = started.open;
            open.append(&rows(first, 10, now)).unwrap();
            open.sync().unwrap();
            let last = first + 9;
            let snapshots = Arc::new(std::sync::Mutex::new(Arc::new(crate::reads::Published {
                open: Some(open.number()),
                frames: vec![Arc::from(open.entries().to_vec())],
                names: None,
                synced: Some(last),
                chunks: Vec::new(),
                issued: last,
            })));
            let page = read_page(
                &reads,
                &snapshots,
                Asked::every(OLDEST, Cursor::Newest, 1000),
            )
            .unwrap();
            drop(open);
            let read: Vec<u64> = page_ids(&page);
            let once: BTreeSet<u64> = read.iter().copied().collect();
            assert_eq!(once.len(), read.len(), "{what}: a row read twice");
            assert!((first..=last).all(|id| once.contains(&id)), "{what}");
            let old: BTreeSet<u64> = once.iter().copied().filter(|id| *id < first).collect();
            match kind {
                Hit::Rows | Hit::Counts | Hit::Gap | Hit::Start => {
                    let want: BTreeSet<u64> = every.difference(&met).copied().collect();
                    assert!(
                        old.is_superset(&want),
                        "{what}: {:?}",
                        want.difference(&old)
                    );
                    assert!(old.is_subset(&every), "{what}");
                    assert!(
                        page.unreadable <= met.len() as u64,
                        "{what}: {}",
                        page.unreadable
                    );
                }
                Hit::Head => {
                    assert_eq!(read_file(case.path(), &target.path), hit_bytes, "{what}");
                    let others: BTreeSet<u64> = all
                        .iter()
                        .filter(|(path, _)| *path != target.path)
                        .flat_map(|(_, ids)| ids.clone())
                        .collect();
                    assert!(old.is_superset(&others), "{what}");
                }
                Hit::TrailerPart | Hit::Footer => assert_eq!(old, every, "{what}"),
                Hit::Seal | Hit::DailyLists | Hit::Mark => assert_eq!(old, every, "{what}"),
            }
            drop((reads, tree));
            // The start of the rollups, ten new rows and a stop.
            let (mut bench, _) = Bench::try_start_into(
                case.path(),
                (now + 60_000, crate::rollup::OPEN_HOUR, 400),
                free(),
                None,
                &Damaged::new(),
            )
            .unwrap();
            bench.rows(bench_rows(10, now + 120_000), crate::OneIn::EVERY);
            bench.flush(now + 180_000);
            drop(bench);
            if matches!(kind, Hit::Seal | Hit::DailyLists | Hit::Mark) {
                let tree = Tree::make(case.path(), "telemetry", free()).unwrap();
                let months = crate::rollup::Months::read(&tree).unwrap();
                let month: u8 = target.path[13..15].parse().unwrap();
                let (from, to) = crate::rollup::month_days(2026, month);
                let exact: Vec<i64> = (from..to)
                    .step_by(24 * HOUR as usize)
                    .filter(|day| !months.day_not_exact(*day))
                    .collect();
                assert!(exact.is_empty(), "{what}: {exact:?}");
            }
        }
    }
}

/// An empty file, a head cut before its write, whose delete a backup holds back at the start:
/// the start keeps it as a file of no byte, which holds no input and so stands covered, for the
/// prune to take later as a file with no number, and not as a file whose head does not read.
/// Break: keep it as a file with no head.
#[test]
fn an_empty_file_that_a_backup_keeps_stays_as_empty() {
    let root = tempfile::tempdir().unwrap();
    let held = Arc::new(AtomicBool::new(false));
    let tree = Tree::make(
        root.path(),
        "telemetry",
        crate::flow::testing::switch(Arc::clone(&held)),
    )
    .unwrap();
    put(&tree, "log/2026/12/01/001.seg", &[]);
    put(&tree, "log/2026/12/02/001.seg", &head(1));
    held.store(true, Ordering::Release);
    let sink = Damaged::new();
    let log = begin_into(&tree, NOW, &sink);
    assert_eq!(
        shape_of(&log, "log/2026/12/01/001.seg"),
        Shape::Kept(Kept::Empty)
    );
    let empty = log
        .segments
        .iter()
        .find(|known| known.place.path() == "log/2026/12/01/001.seg")
        .unwrap();
    assert!(empty.input_known && empty.covered(None), "{empty:?}");
    assert!(log.report.empty_deleted.is_empty(), "{:?}", log.report);
    assert!(exists(root.path(), "log/2026/12/01/001.seg"));
}
