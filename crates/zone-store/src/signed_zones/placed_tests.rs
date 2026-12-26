//! The write of a version in three steps, and the rename that reads no body.

use super::tests::*;
use super::*;
use crate::place::hooks::{BODIES, FAIL, FAIL_SYNC_OF, Fail, SYNCED};

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use dns_proto::Serial;
use zone::journal::JournalId;
use zone::signed_file::{Base, Change};

const GO: &dyn Fn() -> bool = &|| false;

fn staged(root: &Path, served: u32) -> Staged {
    stage(root, &id(), &encoded(5, served), &made(), GO).unwrap()
}

fn sealed(root: &Path, served: u32) -> Sealed {
    seal(staged(root, served), &made()).unwrap()
}

fn placed(root: &Path, served: u32) -> Placed {
    place(sealed(root, served)).unwrap()
}

/// Run `then` after the next sync of `at`, once.
fn after_sync_of(at: PathBuf, then: impl FnOnce() + 'static) {
    let mut then = Some(then);
    SYNCED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
            if path == at
                && let Some(then) = then.take()
            {
                then();
            }
        }));
    });
}

fn no_hook() {
    SYNCED.with(|hook| hook.borrow_mut().take());
}

fn bodies() -> usize {
    BODIES.with(Cell::get)
}

/// What another process does with a file that this one wrote.
#[derive(Debug, Clone, Copy)]
enum Swap {
    Another,
    Shorter,
    OtherHeader,
    OtherDirectory,
}

const SWAPS: [Swap; 4] = [
    Swap::Another,
    Swap::Shorter,
    Swap::OtherHeader,
    Swap::OtherDirectory,
];

impl Swap {
    fn run(self, path: &Path) {
        let mut octets = std::fs::read(path).unwrap();
        match self {
            Self::Another => {
                let other = path.with_extension("other");
                std::fs::write(&other, octets).unwrap();
                std::fs::rename(&other, path).unwrap();
            }
            Self::Shorter => {
                octets.pop();
                std::fs::write(path, octets).unwrap();
            }
            // It reads, and it is of another key.
            Self::OtherHeader => {
                let other = Made {
                    key: [8; 32],
                    ..made()
                };
                let (_, header) = encoded(5, 100).bodied().header(&other).unwrap();
                octets[..header.len()].copy_from_slice(&header);
                std::fs::write(path, octets).unwrap();
            }
            Self::OtherDirectory => {
                let zone = path.parent().unwrap();
                let away = zone.with_extension("away");
                std::fs::rename(zone, &away).unwrap();
                std::fs::create_dir(zone).unwrap();
                std::fs::hard_link(away.join(path.file_name().unwrap()), path).unwrap();
            }
        }
    }
}

/// The three steps give the file of `prepare`, for each form of the base and each kind of change,
/// also where the header of another turn was as long. A header of another length gives its exact
/// length and leaves nothing, and a second stage with it works. Breaks: a length that is worked out
/// with no base; the header of the first turn; no look at the length.
#[test]
fn the_three_steps_write_the_file_of_a_prepare() {
    let row = |digest| Base::Row {
        serial: Serial::new(99),
        digest_version: 1,
        digest,
    };
    let command = |length: usize| Change::Decision {
        command: "c".repeat(length),
    };
    let frame = Change::Journal {
        journal: JournalId::new([7; 16]),
        sequence: 3,
        checksum: [4; 32],
        command: [5; 16],
    };
    let changes = [
        Change::Renewal,
        frame,
        Change::Release { audit: [6; 16] },
        command(1),
        command(128),
    ];
    let mut lengths = std::collections::BTreeSet::new();
    let first = encoded(5, 100).bodied().header(&made()).unwrap().1.len();
    for base in [Base::NoRow, row(None), row(Some([9; 32]))] {
        for change in changes.clone() {
            let named = Made {
                base,
                change,
                ..made()
            };
            let dir = tempfile::tempdir().unwrap();
            let expected = tempfile::tempdir().unwrap();
            let header = prepare(expected.path(), &id(), &encoded(5, 100), &named).unwrap();
            let length = encoded(5, 100).bodied().header(&named).unwrap().1.len();
            lengths.insert(length);
            if length != first {
                let refused = seal(staged(dir.path(), 100), &named).unwrap_err();
                assert!(
                    matches!(refused, SealError::OtherLength { needs } if needs == length),
                    "{refused}"
                );
                assert_eq!(held(dir.path()), []);
            }
            // Another header of this length.
            let other = Made {
                key: [8; 32],
                ..named.clone()
            };
            let staged = stage(dir.path(), &id(), &encoded(5, 100), &other, GO).unwrap();
            let sealed = seal(staged, &named).unwrap();
            assert_eq!(*sealed.header(), header);
            assert!(!file(dir.path(), NEXT).exists());
            let placed = place(sealed).unwrap();
            assert_eq!(*placed.header(), header);
            assert_eq!(held(dir.path()), held(expected.path()));
            assert_eq!(header_at(dir.path(), Which::Next), Some(header));
        }
    }
    assert_eq!(lengths.len(), 15, "{lengths:?}");
}

/// A version that stands is found before an octet is written, and again at the rename. Breaks: leave
/// out the first look; a rename over what is there.
#[test]
fn a_version_that_stands_is_not_written_over() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let second = sealed(root, 101);
    let first = prepared(root, 5, 100);
    let refused = place(second).unwrap_err();
    assert!(
        matches!(&refused, PrepareError::NextStands(Some(header)) if **header == first),
        "{refused}"
    );
    let before = held(root);
    assert_eq!(before.len(), 1);
    after_sync_of(root.join("zones"), || panic!("something was written"));
    let refused = stage(root, &id(), &encoded(5, 101), &made(), &|| {
        panic!("a write")
    });
    no_hook();
    assert!(matches!(refused, Err(PrepareError::NextStands(Some(_)))));
    assert_eq!(held(root), before);
}

/// Each step syncs what it wrote before a name says that it is there, and the header is in the file
/// at the sync of `seal`. One call of `prepare` syncs the file once. Breaks: leave out the sync of
/// `seal`; write the header after it.
#[test]
fn the_file_is_synced_with_its_header_before_it_has_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let watch = |seen: &Rc<RefCell<Vec<(bool, bool)>>>| {
        let (seen, next) = (Rc::clone(seen), file(&root, NEXT));
        SYNCED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
                if path.extension().is_some_and(|end| end == "tmp") {
                    let mut file = std::fs::File::open(path).unwrap();
                    let is_whole = Header::read_from(&mut file).is_ok();
                    seen.borrow_mut().push((is_whole, next.exists()));
                }
            }));
        });
    };
    watch(&seen);
    let staged = staged(&root, 100);
    assert_eq!(seen.take(), [(false, false)]);
    let sealed = seal(staged, &made()).unwrap();
    assert_eq!(seen.take(), [(true, false)]);
    place(sealed).unwrap();
    assert_eq!(seen.take(), []);
    discard_next(&root, &id()).unwrap();
    prepared(&root, 5, 100);
    assert_eq!(seen.take(), [(true, false)]);
    no_hook();
}

/// A stop ends the write between two pieces, and after the last one, and leaves no file. Breaks: ask
/// once for the whole body; leave out the last question.
#[test]
fn a_stop_ends_the_write_of_a_body() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let encoded = encoded(5, 100);
    let asked = Cell::new(0);
    let run = |after: usize| {
        asked.set(0);
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() > after
        };
        stage_in(root, &id(), &encoded, &made(), &stop, 100)
    };
    let whole = run(usize::MAX).unwrap();
    let questions = asked.get();
    // Before each piece, and at the end.
    let length = whole.file.metadata().unwrap().len() as usize;
    assert_eq!(questions, length.div_ceil(100) + 1);
    assert!(questions > 5, "{questions}");
    drop(whole);
    for after in 0..questions {
        let refused = run(after).unwrap_err();
        assert!(matches!(refused, PrepareError::Stopped), "{refused}");
        assert_eq!(asked.get(), after + 1);
        assert_eq!(held(root), []);
    }
    // A step that is given up leaves nothing.
    drop(sealed(root, 100));
    assert_eq!(held(root), []);
}

/// The temporary file of the zone.
fn temporary(root: &Path) -> PathBuf {
    let listed = std::fs::read_dir(root.join("zones/corp")).unwrap();
    let mut found = listed
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|end| end == "tmp"));
    let one = found.next().unwrap();
    assert_eq!(found.next(), None);
    one
}

/// A new temporary file whose identity does not read is not deleted, because the name can stand for
/// another file by then. The write is refused, and the sweep of a start deletes the file. Break:
/// delete it by the name alone.
#[test]
fn a_temporary_file_with_no_identity_waits_for_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("zones/corp")).unwrap();
    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Named));
    let refused = stage(root, &id(), &encoded(5, 100), &made(), &|| false);
    assert!(
        matches!(refused, Err(PrepareError::Place(_))),
        "{refused:?}"
    );
    assert_eq!(FAIL.with(|fail| fail.borrow_mut().take()), None);
    let left = temporary(root);
    assert_eq!(left.metadata().unwrap().len(), 0);
    let name = left.file_name().unwrap().to_str().unwrap();
    assert_eq!(remove_strays(root, &id()).unwrap(), [name]);
    assert!(!left.exists());
}

/// One end of a write in a state root. It gives the path of the file of another process.
type End<'e> = &'e dyn Fn(&Path) -> PathBuf;

/// Each end of a write deletes the file of this process alone: a stop, a write or a sync that fails,
/// a file that is given up before and after its header, and a header of another length. A file that
/// another process put at the name stays, with its octets. Breaks: a delete by the name alone, at
/// the drop and after a failed write.
#[test]
fn an_end_of_a_write_leaves_the_file_of_another_process() {
    let other = |root: &Path| {
        let path = temporary(root);
        let new = path.with_extension("other");
        std::fs::write(&new, "of another process").unwrap();
        std::fs::rename(&new, &path).unwrap();
        path
    };
    let fail = |step| FAIL.with(|fail| *fail.borrow_mut() = Some(step));
    let long = Made {
        change: Change::Decision {
            command: "c".repeat(100),
        },
        ..made()
    };
    let ends: [(&str, End<'_>); 6] = [
        ("a stop", &|root| {
            let (asked, path) = (Cell::new(0), RefCell::new(None));
            let stop = || {
                asked.set(asked.get() + 1);
                if asked.get() == 3 {
                    *path.borrow_mut() = Some(other(root));
                }
                asked.get() == 3
            };
            let refused = stage_in(root, &id(), &encoded(5, 100), &made(), &stop, 100);
            assert!(matches!(refused, Err(PrepareError::Stopped)));
            path.take().unwrap()
        }),
        ("a stop at the end", &|root| {
            let path = RefCell::new(None);
            let stop = || {
                let is_whole = temporary(root).metadata().unwrap().len() > 0;
                if is_whole {
                    *path.borrow_mut() = Some(other(root));
                }
                is_whole
            };
            let refused = stage(root, &id(), &encoded(5, 100), &made(), &stop);
            assert!(matches!(refused, Err(PrepareError::Stopped)));
            path.take().unwrap()
        }),
        ("a sync that fails", &|root| {
            let path = RefCell::new(None);
            let stop = || {
                // The write asks once before its one piece, and its sync comes after that.
                if path.borrow().is_none() {
                    *path.borrow_mut() = Some(other(root));
                    fail(Fail::FileSync);
                }
                false
            };
            let refused = stage(root, &id(), &encoded(5, 100), &made(), &stop);
            assert!(matches!(refused, Err(PrepareError::Place(_))));
            path.take().unwrap()
        }),
        ("no header", &|root| {
            let staged = staged(root, 100);
            let path = other(root);
            drop(staged);
            path
        }),
        ("a header that is not written", &|root| {
            let staged = staged(root, 100);
            let path = other(root);
            fail(Fail::Write);
            let refused = seal(staged, &made());
            assert!(matches!(refused, Err(SealError::Prepare(_))));
            path
        }),
        ("a header of another length", &|root| {
            let staged = staged(root, 100);
            let path = other(root);
            let refused = seal(staged, &long);
            assert!(matches!(refused, Err(SealError::OtherLength { .. })));
            path
        }),
    ];
    for (name, end) in ends {
        let dir = tempfile::tempdir().unwrap();
        let path = end(dir.path());
        assert!(FAIL.with(|fail| fail.borrow().is_none()), "{name}");
        let left = std::fs::read_to_string(&path);
        assert_eq!(left.unwrap(), "of another process", "{name}");
    }
}

/// What came to the name of the file, right before the rename of `place` and right after it, is an
/// error, and the file of another process is not deleted. Breaks: the look before the rename alone;
/// the one after it alone; one of the four parts of the proof.
#[test]
fn a_file_that_changed_around_its_rename_is_not_placed() {
    for swap in SWAPS {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let sealed = sealed(root, 100);
        let temporary = file(root, sealed.0.slot.temporary());
        swap.run(&temporary);
        let refused = place(sealed).unwrap_err();
        let is_changed =
            |error: &PrepareError| matches!(error, PrepareError::Place(PlaceError::Changed(_)));
        assert!(is_changed(&refused), "{swap:?}: {refused}");
        assert!(!file(root, NEXT).exists(), "{swap:?}");
        // The file of this process goes, and that of another one stays.
        let stays = matches!(swap, Swap::Another | Swap::OtherDirectory);
        assert_eq!(temporary.exists(), stays, "{swap:?}");

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let sealed = self::sealed(root, 100);
        let next = file(root, NEXT);
        after_sync_of(root.join("zones/corp"), move || swap.run(&next));
        let refused = place(sealed).unwrap_err();
        no_hook();
        assert!(is_changed(&refused), "{swap:?}: {refused}");
        assert!(file(root, NEXT).exists(), "{swap:?}");
    }
}

/// The placed file becomes the committed one with no read of a body, over an older version too, and
/// a second call says the same. Breaks: take `settle`; let the buffer of the header read on.
#[test]
fn a_placed_file_is_settled_and_no_body_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for served in [100, 101] {
        let placed = placed(root, served);
        let before = bodies();
        for _ in 0..2 {
            settle_placed(&placed).unwrap();
            assert_eq!(bodies(), before);
            assert!(!file(root, NEXT).exists());
        }
        assert_eq!(
            header_at(root, Which::Committed).as_ref(),
            Some(placed.header())
        );
        // The last read of the file ended at its header.
        let read = (&placed.0.proved.held).stream_position().unwrap();
        assert_eq!(read, placed.0.length - placed.header().octets());
    }
}

/// A file that is not as it was placed is not committed, at either name, and the full settle judges
/// what is there. Breaks: the name alone; no look at the length, the header or the directory; no look
/// after the rename.
#[test]
fn a_placed_file_that_changed_is_not_settled() {
    for swap in SWAPS {
        for name in [NEXT, COMMITTED] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let placed = placed(root, 100);
            if name == COMMITTED {
                settle_placed(&placed).unwrap();
            }
            swap.run(&file(root, name));
            let refused = settle_placed(&placed).unwrap_err();
            assert!(
                matches!(refused, PlacedError::NotThisFile),
                "{swap:?} at {name}: {refused}"
            );
            assert!(file(root, name).exists(), "{swap:?} at {name}");
        }
        // It changes after the last sync of the rename.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let placed = placed(root, 100);
        let committed = file(root, COMMITTED);
        after_sync_of(root.to_owned(), move || swap.run(&committed));
        let refused = settle_placed(&placed).unwrap_err();
        no_hook();
        // The rename itself finds another file at the name, as a step, and the next call says it.
        let again = settle_placed(&placed).unwrap_err();
        assert!(
            matches!(again, PlacedError::NotThisFile),
            "{swap:?}: {refused}, then {again}"
        );
    }
    // Another version came to the first name after the rename.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let placed = placed(root, 100);
    settle_placed(&placed).unwrap();
    prepared(root, 6, 101);
    let refused = settle_placed(&placed).unwrap_err();
    assert!(matches!(refused, PlacedError::NotThisFile), "{refused}");
    // A directory in the way of the rename stays, and nothing moves.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let placed = self::placed(root, 100);
    std::fs::create_dir(file(root, COMMITTED)).unwrap();
    let refused = settle_placed(&placed).unwrap_err();
    assert!(
        matches!(
            refused,
            PlacedError::Settle(SettleError::Place(PlaceError::Directory(_)))
        ),
        "{refused}"
    );
    assert!(file(root, NEXT).exists());
}

/// A sync that fails after the rename is a step to run again: the next calls find the file at its
/// new name, read no body, and sync each directory. Break: look at `signed.next` alone.
#[test]
fn a_sync_that_failed_after_the_rename_is_run_again() {
    for at in ["zones/corp", "zones", ""] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let placed = placed(root, 100);
        let directory = match at {
            "" => root.to_owned(),
            at => root.join(at),
        };
        let before = bodies();
        for _ in 0..2 {
            FAIL_SYNC_OF.with(|next| *next.borrow_mut() = Some(directory.clone()));
            let refused = settle_placed(&placed).unwrap_err();
            assert!(
                matches!(
                    refused,
                    PlacedError::Settle(SettleError::Place(PlaceError::Io { .. }))
                ),
                "{refused}"
            );
        }
        let synced = Rc::new(RefCell::new(Vec::new()));
        let seen = Rc::clone(&synced);
        SYNCED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
                seen.borrow_mut().push(path.to_owned());
            }));
        });
        settle_placed(&placed).unwrap();
        no_hook();
        assert_eq!(synced.borrow().len(), 3);
        assert_eq!(bodies(), before);
        assert_eq!(
            header_at(root, Which::Committed).as_ref(),
            Some(placed.header())
        );
    }
}

/// A power cut after each sync of the three steps leaves no `signed.next`, or a whole one. Break: the
/// name before the header.
#[test]
fn a_cut_leaves_no_version_or_a_whole_one() {
    let mut found = [0, 0];
    for cut in 0..8 {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_owned();
        std::fs::create_dir_all(root.join("zones/corp")).unwrap();
        let disk = Disk::watch(&root);
        let after = Rc::new(RefCell::new(None));
        let record = SYNCED.with(|hook| hook.borrow_mut().take()).unwrap();
        let (kept, seen, at) = (Rc::clone(&after), Rc::clone(&disk), root.clone());
        let (mut record, mut count) = (record, 0);
        SYNCED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
                record(path);
                if count == cut {
                    *kept.borrow_mut() = Some(seen.borrow().cut(&at));
                }
                count += 1;
            }));
        });
        let placed = placed(&root, 100);
        no_hook();
        let Some(after) = after.take() else {
            continue;
        };
        match header_at(after.path(), Which::Next) {
            None => found[0] += 1,
            Some(header) => {
                assert_eq!(header, *placed.header(), "after sync {cut}");
                found[1] += 1;
            }
        }
        remove_strays(after.path(), &id()).unwrap();
        assert!(held(after.path()).iter().all(|(name, _)| name == NEXT));
    }
    assert!(found[0] >= 2 && found[1] >= 1, "{found:?}");
}
