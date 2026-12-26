#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::path::Path;

use zone::journal::Header;

use super::super::hooks::RETRACT_FAILS_AT;
use super::super::tests::{header, transaction, zone};
use super::super::{FAIL_NEXT_APPEND, FAIL_NEXT_SYNC, FILE, KEEP_NEXT_TAIL, TEAR_NEXT_APPEND};
use super::*;

/// The length of a file in the cache and on the disk. The disk takes a length only from a sync
/// that works, and only where the length changed in the cache since the last sync. A sync that
/// fails forgets the change, as Linux does.
struct Model {
    cache: Cell<u64>,
    disk: Cell<u64>,
    changed: Cell<bool>,
    /// The calls that still work before one fails, where one is to fail.
    fails_at: Cell<Option<usize>>,
    /// The length on the disk after each call, were the power cut there.
    cuts: RefCell<Vec<u64>>,
}

impl Model {
    /// A file with a frame that ends at `long`, after its sync failed and it was cut back to
    /// `end`, with a sync that failed too.
    fn forgot(end: u64, long: u64) -> Self {
        Self {
            cache: Cell::new(end),
            disk: Cell::new(long),
            changed: Cell::new(false),
            fails_at: Cell::new(None),
            cuts: RefCell::default(),
        }
    }

    fn call(&self) -> std::io::Result<()> {
        match self.fails_at.get() {
            Some(0) => {
                self.fails_at.set(None);
                Err(std::io::Error::other("a disk that fails"))
            }
            left => {
                self.fails_at.set(left.map(|left| left - 1));
                Ok(())
            }
        }
    }
}

impl Lengths for Model {
    fn set_length(&self, length: u64) -> std::io::Result<()> {
        self.call()?;
        if self.cache.replace(length) != length {
            self.changed.set(true);
        }
        self.cuts.borrow_mut().push(self.disk.get());
        Ok(())
    }

    fn sync(&self) -> std::io::Result<()> {
        let changed = self.changed.replace(false);
        self.call()?;
        if changed {
            self.disk.set(self.cache.get());
        }
        self.cuts.borrow_mut().push(self.disk.get());
        Ok(())
    }
}

/// After a sync that failed, the length in the cache is the old one and the disk holds the frame.
/// The take-back puts the old length on the disk. A sync alone, or one length and a sync, does not.
/// Breaks: `end_at` with one length. `end_at` with no sync.
#[test]
fn a_frame_that_only_the_disk_holds_is_taken_back() {
    let alone = Model::forgot(100, 180);
    alone.sync().unwrap();
    alone.set_length(100).unwrap();
    alone.sync().unwrap();
    assert_eq!(alone.disk.get(), 180, "the model forgets");

    let disk = Model::forgot(100, 180);
    end_at(&disk, 100).unwrap();
    assert_eq!((disk.cache.get(), disk.disk.get()), (100, 100));
    assert_eq!(*disk.cuts.borrow(), [180, 180, 100]);
}

/// Where one call fails, the take-back says so, and the next try takes the frame.
/// Break: the error of one call is dropped.
#[test]
fn a_take_back_that_failed_is_made_again() {
    for fails in 0..3 {
        let disk = Model::forgot(100, 180);
        disk.fails_at.set(Some(fails));
        assert!(end_at(&disk, 100).is_err(), "call {fails}");
        assert_eq!(disk.disk.get(), 180, "call {fails}");
        end_at(&disk, 100).unwrap();
        assert_eq!(disk.disk.get(), 100, "call {fails}");
    }
}

fn octets(zones: &Path) -> Vec<u8> {
    std::fs::read(zones.join(zone().as_str()).join(FILE)).unwrap()
}

/// A journal with one transaction, in a directory that goes with the test.
fn one_frame() -> (tempfile::TempDir, std::path::PathBuf, Journal) {
    let dir = tempfile::tempdir().unwrap();
    let zones = dir.path().join("zones");
    let mut journal = Journal::create(&zones, &header()).unwrap();
    journal.append(&transaction(1)).unwrap();
    (dir, zones, journal)
}

/// Whatever an append left, the take-back leaves the file as it was before it, and the same handle
/// appends again. A frame that went in whole is taken back too.
/// Breaks: the tail stays unknown. The end or the sequence stays the one after the append.
#[test]
fn the_same_handle_appends_after_a_take_back() {
    for left in ["nothing", "half", "a whole frame", "an answered append"] {
        let (_dir, zones, mut journal) = one_frame();
        let (before, held) = (journal.before(), octets(&zones));
        match left {
            "nothing" => FAIL_NEXT_APPEND.with(|fail| fail.set(true)),
            "half" => TEAR_NEXT_APPEND.with(|tear| tear.set(true)),
            "a whole frame" => FAIL_NEXT_SYNC.with(|fail| fail.set(true)),
            _ => {}
        }
        KEEP_NEXT_TAIL.with(|keep| keep.set(true));
        let whole = left == "an answered append";
        assert_eq!(journal.append(&transaction(2)).is_ok(), whole, "{left}");
        KEEP_NEXT_TAIL.with(|keep| keep.set(false));
        assert_eq!(octets(&zones) != held, left != "nothing", "{left}");
        journal.retract(&before).unwrap();
        assert_eq!(octets(&zones), held, "{left}");
        assert_eq!((journal.sequence(), journal.tail()), (1, Tail::None));
        assert_eq!(journal.before(), before);
        journal.append(&transaction(2)).unwrap();
        let (opened, read) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((opened.sequence(), read.frames.len()), (2, 2), "{left}");
        assert_eq!(opened.tail(), Tail::None);
    }
}

/// An append of a signed zone that failed leaves the file as the failure left it, and the journal takes
/// no append. The take-back then says that no frame is there.
/// Break: the append cuts the file.
#[test]
fn a_signed_append_that_failed_leaves_the_file() {
    for left in ["nothing", "half", "a whole frame"] {
        let (_dir, zones, mut journal) = one_frame();
        let (before, held) = (journal.before(), octets(&zones));
        match left {
            "nothing" => FAIL_NEXT_APPEND.set(true),
            "half" => TEAR_NEXT_APPEND.set(true),
            _ => FAIL_NEXT_SYNC.set(true),
        }
        let encoded = journal.encode(&[transaction(2)]).unwrap();
        let (last, checksum) = encoded.last().unwrap();
        assert_eq!(last, 2);
        assert!(journal.append_signed(encoded).is_err(), "{left}");
        assert_eq!(octets(&zones) != held, left != "nothing", "{left}");
        assert!(journal.append(&transaction(2)).is_err(), "{left}");
        journal.retract(&before).unwrap();
        assert_eq!(octets(&zones), held, "{left}");
        let encoded = journal.encode(&[transaction(2)]).unwrap();
        assert_eq!(journal.append_signed(encoded).unwrap(), [checksum]);
    }
}

/// Where a call fails, the journal takes no append, whatever the append before it left, and the next
/// try makes all three calls again.
/// Breaks: the tail stays as it was over the calls. The tail is cleared before the calls.
#[test]
fn a_take_back_that_fails_leaves_the_journal_closed() {
    for (whole, fails) in (0..3).flat_map(|fails| [(true, fails), (false, fails)]) {
        let (_dir, zones, mut journal) = one_frame();
        let (before, held) = (journal.before(), octets(&zones));
        FAIL_NEXT_SYNC.with(|fail| fail.set(!whole));
        KEEP_NEXT_TAIL.with(|keep| keep.set(!whole));
        assert_eq!(journal.append(&transaction(2)).is_ok(), whole);
        for again in [fails, 2] {
            RETRACT_FAILS_AT.with(|at| at.set(Some(again)));
            journal.retract(&before).unwrap_err();
            assert_eq!(journal.tail(), Tail::Unknown, "{whole}, call {fails}");
            let left = octets(&zones);
            assert!(matches!(
                journal.append(&transaction(3)),
                Err(JournalFileError::Tail { .. })
            ));
            assert_eq!(octets(&zones), left, "{whole}, call {fails}");
        }
        // The try that works makes three calls.
        RETRACT_FAILS_AT.with(|at| at.set(Some(3)));
        journal.retract(&before).unwrap();
        assert_eq!(RETRACT_FAILS_AT.with(|at| at.take()), Some(0));
        assert_eq!(octets(&zones), held, "{whole}, call {fails}");
        journal.append(&transaction(2)).unwrap();
        let (opened, read) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((opened.tail(), read.frames.len()), (Tail::None, 2));
    }
}

/// The stand of another journal takes nothing, also where it is inside this one.
/// Break: no look at the id of the journal.
#[test]
fn the_stand_of_another_journal_takes_nothing() {
    let other = tempfile::tempdir().unwrap();
    let header = Header {
        id: zone::journal::JournalId::new([9; 16]),
        ..header()
    };
    let other = Journal::create(&other.path().join("zones"), &header).unwrap();
    let (_dir, zones, mut journal) = one_frame();
    let held = octets(&zones);
    assert!(other.before().end < journal.before().end);
    journal.retract(&other.before()).unwrap_err();
    assert_eq!(octets(&zones), held);
    assert_eq!((journal.sequence(), journal.tail()), (1, Tail::None));
}

/// A power cut between the two lengths leaves one octet, which reads as a short frame, and the next
/// take-back takes it. Break: the first length is far past the end.
#[test]
fn a_cut_between_the_two_lengths_reads_as_a_short_frame() {
    let (_dir, zones, mut journal) = one_frame();
    let (before, held) = (journal.before(), octets(&zones));
    // The first length works, and the second one does not.
    RETRACT_FAILS_AT.with(|at| at.set(Some(1)));
    journal.retract(&before).unwrap_err();
    drop(journal);
    let (mut opened, read) = Journal::open(&zones, &zone()).unwrap();
    assert_eq!((opened.tail(), read.frames.len()), (Tail::Short, 1));
    assert_eq!(opened.before(), before);
    opened.retract(&opened.before()).unwrap();
    assert_eq!(octets(&zones), held);
}

/// No octet of a damaged frame goes, and none of a file that ends before `before`.
/// Breaks: no look at the tail. No look at the end.
#[test]
fn a_take_back_takes_no_damage_and_no_other_file() {
    let (_dir, zones, journal) = one_frame();
    let one = journal.before();
    drop(journal);
    let path = zones.join(zone().as_str()).join(FILE);
    let mut bytes = octets(&zones);
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&path, &bytes).unwrap();
    let (mut damaged, _) = Journal::open(&zones, &zone()).unwrap();
    assert_eq!(damaged.tail(), Tail::Damaged);
    assert!(matches!(
        damaged.retract(&one),
        Err(JournalFileError::Tail { .. })
    ));
    assert_eq!(octets(&zones), bytes);

    // The same journal, in a file that ends before.
    let header = header();
    let (long, short) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut longer = Journal::create(&long.path().join("zones"), &header).unwrap();
    longer.append(&transaction(1)).unwrap();
    let others = short.path().join("zones");
    let mut empty = Journal::create(&others, &header).unwrap();
    let held = octets(&others);
    empty.retract(&longer.before()).unwrap_err();
    assert_eq!(octets(&others), held);
}

/// A place in a journal is the one that the writer had there, for the base and each transaction,
/// and no other number has a place. Break: the header is not counted.
#[test]
fn a_place_in_a_journal_is_the_one_of_its_writer() {
    let (_dir, zones, mut journal) = one_frame();
    let first = journal.before();
    journal.append(&transaction(2)).unwrap();
    let last = journal.before();
    let (_, octets, reading) = Journal::open_octets(&zones, &zone()).unwrap().unwrap();
    assert_eq!(Before::at(&reading, 1), Some(first));
    assert_eq!(Before::at(&reading, 2), Some(last));
    assert_eq!(usize::try_from(last.end()).unwrap(), octets.len());
    let base = Before::at(&reading, reading.header.base).unwrap();
    journal.retract(&base).unwrap();
    let (_, octets, reading) = Journal::open_octets(&zones, &zone()).unwrap().unwrap();
    assert_eq!(usize::try_from(base.end()).unwrap(), octets.len());
    assert_eq!(Before::at(&reading, 1), None);
}

/// A writer reads its own file again, and only where that file still has the name. Breaks: it
/// opens the name; it does not ask whose the name is.
#[test]
fn the_octets_again_are_of_the_open_file_at_its_name() {
    let (_dir, zones, mut journal) = one_frame();
    journal.append(&transaction(2)).unwrap();
    assert_eq!(
        journal.octets_again(&zones, &zone()).unwrap(),
        octets(&zones)
    );
    journal.append(&transaction(3)).unwrap();
    let path = zones.join(zone().as_str()).join(FILE);
    std::fs::copy(&path, path.with_file_name("copy")).unwrap();
    std::fs::rename(path.with_file_name("copy"), &path).unwrap();
    let other = journal.octets_again(&zones, &zone());
    assert!(
        matches!(other, Err(JournalFileError::Replaced { .. })),
        "{other:?}"
    );
    std::fs::remove_file(&path).unwrap();
    let gone = journal.octets_again(&zones, &zone());
    assert!(
        matches!(gone, Err(JournalFileError::Replaced { .. })),
        "{gone:?}"
    );
}
