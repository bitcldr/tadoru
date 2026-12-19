//! A start in memory under a runtime root that replaced the one of its store, in one boot: the
//! record keeps the store under the old root as its old copy, rather than write the new root over
//! it. The record keeps one old copy only, and says so where it cannot keep another. Each test
//! checks that the old store keeps its bytes. The mount is a temporary directory with a fake of its
//! kind and figures, as in `place_file_start_tests.rs`.
//!
//! The lines of a start come from [`placing::record`], which these tests call on their own thread,
//! under a subscriber that keeps the log, with the same steps as the writer. The
//! report of the health comes from a start of the writer after it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::old_copy::{Read, hook as read_hook};
use super::place_file::{self, BootId, Cleanup, PLACE_FILE, Recorded, Step, hook};
use super::place_file_start_tests::{
    Roots, asked, directory, identity, named, recorded, roots, rows, started, tmpfs,
};
use super::placing::{self, HeldAt, Pending, Runs, boot_for_tests};
use super::*;

const BOOT: BootId = BootId::from_bytes([7; 16]);
const OTHER_BOOT: BootId = BootId::from_bytes([8; 16]);

/// The words that open the line of a replaced root, and of an old copy that the record cannot keep,
/// as `placing::REPLACED` and `placing::UNKEPT` give them.
const REPLACED_WORDS: &str =
    "the runtime root is another directory than the one that held the query log";
const UNKEPT_WORDS: &str = "the record of the query log keeps one old copy only";

/// Every byte of each file under `directory`, by name.
fn bytes_under(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<(String, Vec<u8>)> = std::fs::read_dir(directory)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    all.sort();
    all
}

/// A store in memory with a row, in the boot [`BOOT`], stopped. Gives the directory of its id.
fn in_memory_with_a_row(roots: &Roots) -> PathBuf {
    boot_for_tests::set(&roots.state, Some(BOOT));
    let telemetry = started(asked(roots, Storage::Memory));
    telemetry.log.record_stamped(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    directory(roots, recorded(roots).place.id())
}

/// Rename the runtime root aside to `aside`, and make a new empty directory at its path, as a
/// person can in one boot. Gives the directory of the old store aside.
fn replace_the_runtime_root(roots: &Roots, store: &Path, aside: &str) -> PathBuf {
    let aside = roots._dir.path().join(aside);
    std::fs::rename(&roots.runtime, &aside).unwrap();
    std::fs::create_dir(&roots.runtime).unwrap();
    std::fs::set_permissions(&roots.runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    aside.join(store.file_name().unwrap())
}

/// The log of this thread at the info level and above, kept in memory, until the guard drops.
fn captured() -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<u8>>>) {
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);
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

/// What a record of the place for `asked` gives, and the lines of the log that it said: the steps
/// of the writer before the open of the store, on this thread.
struct Told {
    record: placing::Record,
    watch_before: bool,
    lines: Vec<String>,
}

impl Told {
    fn count(&self, words: &str) -> usize {
        self.lines
            .iter()
            .filter(|line| line.contains(words))
            .count()
    }

    /// The one line with `words`, which must come once.
    fn line(&self, words: &str) -> &str {
        assert_eq!(self.count(words), 1, "{:#?}", self.lines);
        self.lines.iter().find(|line| line.contains(words)).unwrap()
    }
}

/// The record of the place for `asked` as the start of a log of segments makes it: the prepare,
/// the settle of the tree, and the record of its place (`LogStore`, step 4).
fn record_of(asked: &Asked) -> Told {
    let (guard, log) = captured();
    let prepared = placing::prepare(asked).unwrap();
    let placed = match mount::settle_tree(&prepared.asked) {
        Ok(placed) => placed,
        Err(mount::TreeOff::Off(off)) => panic!("the tree did not settle: {off:?}"),
        Err(mount::TreeOff::BelowLeast { room }) => {
            panic!("a room of {} MiB is below the least", room.mib())
        }
    };
    let record = placing::record(prepared.keeping.as_ref().unwrap(), placed.at());
    drop(guard);
    let lines = String::from_utf8(log.lock().unwrap().clone())
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    Told {
        record,
        watch_before: prepared.watch.is_some(),
        lines,
    }
}

/// The report of a start, where the old place does not read and no directory is named.
fn unread(telemetry: &crate::Running) -> String {
    match telemetry.store.old_copy() {
        Some(OldCopy::Unread {
            problem,
            directory: None,
            ..
        }) => problem,
        other => panic!("{other:?}"),
    }
}

/// The cleanup of the store that `before` names.
fn of(before: &Recorded) -> Cleanup {
    Cleanup {
        place: before.place,
        identity: before.identity,
        boot: before.boot,
        runtime_root: before.runtime_root,
    }
}

/// The case of the task: the runtime root renamed aside and a new one made at its path, in one
/// boot. The start makes its directory anew under the new root, and the record keeps the store
/// under the old one as its old copy, with the root that held it, in a text of version 3. The line
/// comes once, with the name of the directory and that the store starts empty. The health keeps the
/// old copy as a place that does not read, with no directory. A restart under the new root writes
/// nothing and keeps the report. Breaks: write the new root over the record, and the cleanup is
/// none; drop a cleanup in the root that runs at the restart, and it ends.
#[test]
fn a_start_under_a_replaced_root_keeps_the_store_of_the_old_one() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = in_memory_with_a_row(&roots);
    let before = recorded(&roots);
    let aside = replace_the_runtime_root(&roots, &store, "run-aside");
    let kept = bytes_under(&aside);

    let told = record_of(&asked(&roots, Storage::Memory));
    assert!(told.record.off.is_none(), "{:?}", told.record.off);
    assert!(told.record.watch.is_some());
    let line = told.line(REPLACED_WORDS);
    assert!(line.contains(" WARN "), "{line}");
    assert!(
        line.contains(&format!(
            "directory_name={}",
            before.place.id().directory_name()
        )),
        "{line}"
    );
    assert!(line.contains("starts_empty=true"), "{line}");
    assert_eq!(told.count(UNKEPT_WORDS), 0);
    assert_eq!(told.count("was gone in this boot"), 0);
    let after = recorded(&roots);
    assert_eq!(after.place, before.place);
    assert_eq!(after.identity, identity(&store));
    assert_eq!(after.runtime_root, Some(identity(&roots.runtime)));
    assert_eq!(after.cleanup, Some(of(&before)));
    let text = std::fs::read_to_string(roots.state.join(PLACE_FILE)).unwrap();
    assert!(text.contains("version = 3\n"), "{text}");

    let inode = identity(&roots.state.join(PLACE_FILE));
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(
        unread(&telemetry),
        "the runtime root is another directory than the one that held the copy, so the copy can \
         still be at its old path"
    );
    drop(telemetry);
    assert_eq!(identity(&roots.state.join(PLACE_FILE)), inode);
    assert_eq!(recorded(&roots), after);
    assert_eq!(bytes_under(&aside), kept);
}

/// The store moved into the new root by hand keeps its directory: it is the store, so no old copy
/// is kept and no line of a replaced root comes. The record takes the new root. Break: drop the
/// check of the directory, and the store that runs is kept as its own old copy.
#[test]
fn a_store_moved_into_the_new_root_is_no_old_copy() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = in_memory_with_a_row(&roots);
    let before = recorded(&roots);
    let aside = replace_the_runtime_root(&roots, &store, "run-aside");
    std::fs::rename(&aside, &store).unwrap();

    let told = record_of(&asked(&roots, Storage::Memory));
    assert_eq!(told.count(REPLACED_WORDS), 0, "{:#?}", told.lines);
    let after = recorded(&roots);
    assert_eq!(after.cleanup, None);
    assert_eq!(after.identity, before.identity);
    assert_eq!(after.runtime_root, Some(identity(&roots.runtime)));
}

/// Another boot, and a boot that is not known: the root is not compared, so no old copy is kept,
/// and the line of a reboot comes where the boot changed. Break: drop the condition of the boot.
#[test]
fn another_boot_or_one_not_known_keeps_no_old_copy() {
    for boot in [Some(OTHER_BOOT), None] {
        let roots = roots();
        let _fake = tmpfs(&roots);
        let store = in_memory_with_a_row(&roots);
        replace_the_runtime_root(&roots, &store, "run-aside");
        boot_for_tests::set(&roots.state, boot);
        let told = record_of(&asked(&roots, Storage::Memory));
        assert_eq!(told.count(REPLACED_WORDS), 0, "{boot:?} {:#?}", told.lines);
        assert_eq!(recorded(&roots).cleanup, None, "{boot:?}");
        assert_eq!(told.count("went with a reboot"), 1, "{boot:?}");
    }
}

/// The record keeps one old copy only. Here it keeps the copy on the disk that a change to memory
/// left, and the runtime root is then replaced: the copy on the disk stays recorded and reported,
/// and the line of an old copy that the record cannot keep comes once, with the name of the store
/// under the old root, and no line that promises its report. A record that fails
/// before its rename leaves the file as found, says neither line, and the look before the open
/// still holds the copy on the disk. Breaks: let the new evidence replace the
/// copy on the disk; say the line of a replaced root where the record cannot keep it.
#[test]
fn a_record_that_keeps_a_copy_on_the_disk_says_that_it_cannot_keep_another() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    boot_for_tests::set(&roots.state, Some(BOOT));
    let telemetry = started(asked(&roots, Storage::Disk));
    telemetry.log.record_stamped(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let store = in_memory_with_a_row(&roots);
    let before = recorded(&roots);
    let on_the_disk = before.cleanup.unwrap();
    assert_eq!(on_the_disk.place.root(), Root::State);
    let aside = replace_the_runtime_root(&roots, &store, "run-aside");
    let kept = bytes_under(&aside);

    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let failed = record_of(&asked(&roots, Storage::Memory));
    assert!(failed.record.off.is_some());
    assert!(failed.record.watch.is_none());
    assert!(failed.watch_before);
    assert_eq!(failed.count(REPLACED_WORDS), 0, "{:#?}", failed.lines);
    assert_eq!(failed.count(UNKEPT_WORDS), 0, "{:#?}", failed.lines);
    assert_eq!(recorded(&roots), before);

    let told = record_of(&asked(&roots, Storage::Memory));
    assert!(told.record.off.is_none());
    assert_eq!(told.count(REPLACED_WORDS), 0, "{:#?}", told.lines);
    let line = told.line(UNKEPT_WORDS);
    assert!(
        line.contains(&format!(
            "directory_name={}",
            before.place.id().directory_name()
        )),
        "{line}"
    );
    assert!(line.contains("root=runtime"), "{line}");
    assert_eq!(recorded(&roots).cleanup, Some(on_the_disk));
    let telemetry = started(asked(&roots, Storage::Memory));
    assert!(
        matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_))),
        "{:?}",
        telemetry.store.old_copy()
    );
    drop(telemetry);
    assert_eq!(bytes_under(&aside), kept);
}

/// The old root back at its path with the server stopped, after a start under the new one: the
/// start opens the store of before, which is no old copy now, and keeps the store under the root of
/// between as its old copy. Break: keep the pending record of before whatever runs, and the look
/// finds the store that runs, ends the record, and the store of between is lost.
#[test]
fn the_old_root_back_at_its_path_keeps_the_store_of_between() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = in_memory_with_a_row(&roots);
    let first = recorded(&roots);
    replace_the_runtime_root(&roots, &store, "run-aside");
    drop(record_of(&asked(&roots, Storage::Memory)));
    let between = recorded(&roots);
    assert_eq!(between.cleanup, Some(of(&first)));

    std::fs::rename(&roots.runtime, roots._dir.path().join("run-between")).unwrap();
    std::fs::rename(roots._dir.path().join("run-aside"), &roots.runtime).unwrap();
    let told = record_of(&asked(&roots, Storage::Memory));
    assert_eq!(told.count(REPLACED_WORDS), 1, "{:#?}", told.lines);
    let after = recorded(&roots);
    assert_eq!(after.identity, first.identity);
    assert_eq!(after.cleanup, Some(of(&between)));
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert!(unread(&telemetry).contains("another directory"));
}

/// A change to the disk from a store under a replaced root: the record keeps the store that ran
/// last, under the new root, and says once that it no longer keeps the store under the old root,
/// which a look still cannot read. Break: drop the line, and the store under the old root goes
/// unreported with no word.
#[test]
fn a_change_to_the_disk_says_the_older_copy_that_it_drops() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = in_memory_with_a_row(&roots);
    let first = recorded(&roots);
    let aside = replace_the_runtime_root(&roots, &store, "run-aside");
    let kept = bytes_under(&aside);
    drop(record_of(&asked(&roots, Storage::Memory)));
    let between = recorded(&roots);

    let told = record_of(&asked(&roots, Storage::Disk));
    let line = told.line(UNKEPT_WORDS);
    assert!(
        line.contains(&format!(
            "directory_name={}",
            first.place.id().directory_name()
        )),
        "{line}"
    );
    assert_eq!(recorded(&roots).cleanup, Some(of(&between)));
    assert_eq!(bytes_under(&aside), kept);
}

/// A record that fails, before the rename and then again, leaves the file as found and the log off,
/// with no line of a replaced root: the file does not keep the old store yet. A retry that writes
/// it keeps the old store and says the line once. A rename whose sync of the state root fails keeps
/// the log off, holds the new record, and watches it, so the old store is reported meanwhile; the
/// next start writes nothing. The old store keeps its bytes. Breaks: say the line
/// before the write; run the log on a record that is not durable.
#[test]
fn a_record_of_a_replaced_root_that_fails_is_taken_again() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = in_memory_with_a_row(&roots);
    let before = recorded(&roots);
    let aside = replace_the_runtime_root(&roots, &store, "run-aside");
    let kept = bytes_under(&aside);

    for _ in 0..2 {
        hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
        let failed = record_of(&asked(&roots, Storage::Memory));
        assert!(
            matches!(failed.record.off, Some(Off::PlaceUnrecorded { .. })),
            "{:?}",
            failed.record.off
        );
        assert!(failed.record.watch.is_none());
        assert_eq!(failed.count(REPLACED_WORDS), 0, "{:#?}", failed.lines);
        assert_eq!(recorded(&roots), before);
    }
    let told = record_of(&asked(&roots, Storage::Memory));
    assert!(told.record.off.is_none());
    assert_eq!(told.count(REPLACED_WORDS), 1);
    assert_eq!(recorded(&roots).cleanup, Some(of(&before)));

    // Again from the record of before, with a sync that fails after the rename.
    place_file::write(&roots.state, &before).unwrap();
    hook::arm(&roots.state, Step::SyncDirectory, hook::Outcome::Fail);
    let synced = record_of(&asked(&roots, Storage::Memory));
    assert!(
        matches!(synced.record.off, Some(Off::PlaceUnrecorded { .. })),
        "{:?}",
        synced.record.off
    );
    let watch = synced.record.watch.as_ref().unwrap();
    assert_eq!(watch.recorded.cleanup, Some(of(&before)));
    assert_eq!(synced.count(REPLACED_WORDS), 1);
    let after = recorded(&roots);
    assert_eq!(after.cleanup, Some(of(&before)));
    let inode = identity(&roots.state.join(PLACE_FILE));
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert!(unread(&telemetry).contains("another directory"));
    drop(telemetry);
    assert_eq!(identity(&roots.state.join(PLACE_FILE)), inode);
    assert_eq!(bytes_under(&aside), kept);
}

/// A reboot after a start under a replaced root: the look ends the record, since the reboot took
/// the old store. Break: judge the root before the boot.
#[test]
fn a_reboot_ends_the_record_of_a_replaced_root() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = in_memory_with_a_row(&roots);
    replace_the_runtime_root(&roots, &store, "run-aside");
    drop(record_of(&asked(&roots, Storage::Memory)));
    assert!(recorded(&roots).cleanup.is_some());
    boot_for_tests::set(&roots.state, Some(OTHER_BOOT));
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(telemetry.store.old_copy(), None);
    drop(telemetry);
    assert_eq!(recorded(&roots).cleanup, None);
}

/// The store that runs has the id of the old store, under the new root. A read that fails at its
/// directory, before or after the store opens, never names that directory as an old copy: the
/// report names one only where the look proved it the directory of the record, apart from the store
/// that runs. The control: the old root back at its path, with the store that runs elsewhere, names
/// the old directory where a read of an entry in it fails. Break: name the directory at the name on
/// any failure.
#[test]
fn a_read_that_fails_never_names_the_store_that_runs() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = in_memory_with_a_row(&roots);
    replace_the_runtime_root(&roots, &store, "run-aside");
    drop(record_of(&asked(&roots, Storage::Memory)));
    let replaced = recorded(&roots);
    let file = store.join("log");

    for (path, read) in [
        (&store, Read::Open),
        (&store, Read::Overlap),
        (&file, Read::Entry),
    ] {
        read_hook::fail_read_at(path, read);
        // Before the open: the look of a restore, with no store that runs.
        let looked = placing::old_copy_of(&roots.state, &roots.runtime, replaced, None);
        assert!(
            matches!(
                looked,
                Some(OldCopy::Unread {
                    directory: None,
                    ..
                })
            ),
            "{read:?} {looked:?}"
        );
        // After the open: the start, with the store that runs.
        let telemetry = started(asked(&roots, Storage::Memory));
        assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready, "{read:?}");
        match telemetry.store.old_copy() {
            Some(OldCopy::Unread {
                directory: None, ..
            }) => {}
            other => panic!("{read:?} {other:?}"),
        }
        drop(telemetry);
        read_hook::clear(path);
    }

    // The control: a record of the store under the root of now, whose old copy is the directory
    // at that name, apart from any store that runs.
    let control = Recorded {
        cleanup: Some(of(&replaced)),
        ..replaced
    };
    let old = Recorded {
        cleanup: Some(Cleanup {
            identity: identity(&store),
            runtime_root: Some(identity(&roots.runtime)),
            ..of(&replaced)
        }),
        ..control
    };
    read_hook::fail_read_at(&file, Read::Entry);
    let looked = placing::old_copy_of(&roots.state, &roots.runtime, old, None);
    read_hook::clear(&file);
    match looked {
        Some(OldCopy::Unread {
            directory: Some(directory),
            ..
        }) => assert_eq!(directory, store),
        other => panic!("{other:?}"),
    }
}

/// The rules of the pending record, each written by hand: the root, the found record and its
/// pending record, the boot, the runtime root and the directory, with an older cleanup in memory,
/// the old root back at its path, and an older copy of another id under the runtime root that holds
/// the store, which its path does not hold. Break: any rule left
/// out changes a row; hold a cleanup by its runtime root alone, with no id, and the last changes.
#[test]
fn the_pending_record_follows_its_rules() {
    let (a, b, c) = ((1, 10), (1, 11), (1, 12));
    let (r1, r2, r3) = ((1, 100), (1, 101), (1, 102));
    let state = (2, 1);
    let id = StoreId::from_bytes([0x24; 16]);
    let x = Some(BOOT);
    let y = Some(OTHER_BOOT);
    let memory = |identity, root, boot| Cleanup {
        place: Place::new(Root::Runtime, id),
        identity,
        boot,
        runtime_root: Some(root),
    };
    let disk = Cleanup {
        place: Place::new(Root::State, id),
        identity: state,
        boot: x,
        runtime_root: None,
    };
    let found_in = |cleanup: Cleanup, pending: Option<Cleanup>| Recorded {
        place: cleanup.place,
        identity: cleanup.identity,
        boot: cleanup.boot,
        runtime_root: cleanup.runtime_root,
        state_root: Some(state),
        cleanup: pending,
    };
    let runs = |directory, runtime_root, boot| Runs {
        root: Root::Runtime,
        id,
        memory: Some(HeldAt {
            directory,
            runtime_root,
        }),
        boot,
    };
    let on_the_disk = Runs {
        root: Root::State,
        id,
        memory: None,
        boot: x,
    };
    let kept = |cleanup| Pending {
        cleanup: Some(cleanup),
        unkept: None,
        replaced: false,
    };
    let none = Pending::default();
    let replaced = |cleanup, unkept| Pending {
        cleanup: Some(cleanup),
        unkept,
        replaced: true,
    };
    let unkept = |cleanup, unkept| Pending {
        cleanup: Some(cleanup),
        unkept: Some(unkept),
        replaced: false,
    };
    let rows: Vec<(&str, Option<Recorded>, Runs, Pending)> = vec![
        ("no file", None, runs(a, r1, x), none),
        (
            "a change to memory",
            Some(found_in(disk, None)),
            runs(a, r1, x),
            kept(disk),
        ),
        (
            "a change to memory over the copy of before, which runs",
            Some(found_in(disk, Some(memory(a, r1, x)))),
            runs(a, r1, x),
            kept(disk),
        ),
        (
            "a change to memory over another copy in memory",
            Some(found_in(disk, Some(memory(a, r1, x)))),
            runs(b, r2, x),
            unkept(disk, memory(a, r1, x)),
        ),
        (
            "a change to memory over a copy of another boot",
            Some(found_in(disk, Some(memory(a, r1, y)))),
            runs(b, r2, x),
            kept(disk),
        ),
        (
            "a replaced root",
            Some(found_in(memory(a, r1, x), None)),
            runs(b, r2, x),
            replaced(memory(a, r1, x), None),
        ),
        (
            "a replaced root over a copy on the disk",
            Some(found_in(memory(a, r1, x), Some(disk))),
            runs(b, r2, x),
            replaced(disk, Some(memory(a, r1, x))),
        ),
        (
            "a second replaced root over an older copy in memory",
            Some(found_in(memory(b, r2, x), Some(memory(a, r1, x)))),
            runs(c, r3, x),
            replaced(memory(a, r1, x), Some(memory(b, r2, x))),
        ),
        (
            "the old root back at its path",
            Some(found_in(memory(b, r2, x), Some(memory(a, r1, x)))),
            runs(a, r1, x),
            replaced(memory(b, r2, x), None),
        ),
        (
            "the old root back at its path, with the old copy deleted",
            Some(found_in(memory(b, r2, x), Some(memory(a, r1, x)))),
            runs(c, r1, x),
            replaced(memory(b, r2, x), None),
        ),
        (
            "an older copy of another id under the runtime root that holds the store",
            Some(found_in(
                memory(b, r2, x),
                Some(Cleanup {
                    place: Place::new(Root::Runtime, StoreId::from_bytes([0x25; 16])),
                    identity: (1, 13),
                    boot: x,
                    runtime_root: Some(r3),
                }),
            )),
            runs(c, r3, x),
            replaced(
                Cleanup {
                    place: Place::new(Root::Runtime, StoreId::from_bytes([0x25; 16])),
                    identity: (1, 13),
                    boot: x,
                    runtime_root: Some(r3),
                },
                Some(memory(b, r2, x)),
            ),
        ),
        (
            "a restart under the new root",
            Some(found_in(memory(b, r2, x), Some(memory(a, r1, x)))),
            runs(b, r2, x),
            kept(memory(a, r1, x)),
        ),
        (
            "the store moved into the new root",
            Some(found_in(memory(a, r1, x), None)),
            runs(a, r2, x),
            none,
        ),
        (
            "a new directory under the same root",
            Some(found_in(memory(a, r1, x), None)),
            runs(b, r1, x),
            none,
        ),
        (
            "another boot",
            Some(found_in(memory(a, r1, x), None)),
            runs(b, r2, y),
            none,
        ),
        (
            "a boot not known",
            Some(found_in(memory(a, r1, None), None)),
            runs(b, r2, None),
            none,
        ),
        (
            "a record with no runtime root",
            Some(Recorded {
                runtime_root: None,
                ..found_in(memory(a, r1, x), None)
            }),
            runs(b, r2, x),
            none,
        ),
        (
            "a change to the disk over an older copy in memory",
            Some(found_in(memory(b, r2, x), Some(memory(a, r1, x)))),
            on_the_disk,
            unkept(memory(b, r2, x), memory(a, r1, x)),
        ),
        (
            "a change to the disk over the copy on the disk, which runs",
            Some(found_in(memory(a, r1, x), Some(disk))),
            on_the_disk,
            kept(memory(a, r1, x)),
        ),
    ];
    for (case, found, runs, want) in rows {
        assert_eq!(
            placing::pending_record(found.as_ref(), &runs),
            want,
            "{case}"
        );
    }
}

/// The old copy deleted by hand under the old root, and the old root then back at its path with
/// the server stopped: the start makes its directory anew there, at the path of that old copy. The
/// old copy is gone, so the record keeps the store of between as its old copy, says the line of a
/// replaced root once, and no line of an old copy that it cannot keep. The look then keeps the
/// record. Break: keep the old copy by its identity alone, and the record keeps
/// it at the path of the store that runs, whose first look ends the record as an overlap, so the
/// store of between is never reported.
#[test]
fn the_old_root_back_without_its_copy_keeps_the_store_of_between() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = in_memory_with_a_row(&roots);
    let aside = replace_the_runtime_root(&roots, &store, "run-aside");
    drop(record_of(&asked(&roots, Storage::Memory)));
    let between = recorded(&roots);
    std::fs::remove_dir_all(&aside).unwrap();
    std::fs::rename(&roots.runtime, roots._dir.path().join("run-between")).unwrap();
    std::fs::rename(roots._dir.path().join("run-aside"), &roots.runtime).unwrap();

    let told = record_of(&asked(&roots, Storage::Memory));
    assert_eq!(told.count(REPLACED_WORDS), 1, "{:#?}", told.lines);
    assert!(told.line(REPLACED_WORDS).contains("starts_empty=true"));
    assert_eq!(told.count(UNKEPT_WORDS), 0, "{:#?}", told.lines);
    assert_eq!(recorded(&roots).cleanup, Some(of(&between)));
    let telemetry = started(asked(&roots, Storage::Memory));
    assert!(unread(&telemetry).contains("another directory"));
    drop(telemetry);
    assert_eq!(recorded(&roots).cleanup, Some(of(&between)));
}

/// A change to the disk drops an older copy in memory whose directory a person deleted in this
/// boot: a look finds it gone, so no line of an old copy that the record cannot keep comes. Break:
/// say the line whatever the look finds.
#[test]
fn an_older_copy_that_is_gone_is_not_said() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = in_memory_with_a_row(&roots);
    let ran = recorded(&roots);
    let gone = roots
        .runtime
        .join(StoreId::from_bytes([0x55; 16]).directory_name());
    std::fs::create_dir(&gone).unwrap();
    let older = Cleanup {
        place: Place::new(Root::Runtime, StoreId::from_bytes([0x55; 16])),
        identity: identity(&gone),
        boot: Some(BOOT),
        runtime_root: Some(identity(&roots.runtime)),
    };
    std::fs::remove_dir(&gone).unwrap();
    place_file::write(
        &roots.state,
        &Recorded {
            cleanup: Some(older),
            ..ran
        },
    )
    .unwrap();

    let told = record_of(&asked(&roots, Storage::Disk));
    assert_eq!(told.count(UNKEPT_WORDS), 0, "{:#?}", told.lines);
    assert_eq!(recorded(&roots).cleanup, Some(of(&ran)));
    assert!(store.exists());
}

/// A copy in memory of another boot is gone, whatever stands at its name now, before any read: a
/// directory at its name with the identity that the record keeps, as the system can give it again
/// after a reboot, and a read in it that fails, never name that directory, at a start or in the
/// look of a restore. Break: read the old place before the judgement of the boot,
/// and the failure names the directory of this boot as the old copy.
#[test]
fn a_copy_of_another_boot_is_gone_before_any_read() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = in_memory_with_a_row(&roots);
    drop(started(asked(&roots, Storage::Disk)));
    let changed = recorded(&roots);
    assert_eq!(changed.cleanup.unwrap().identity, identity(&store));
    boot_for_tests::set(&roots.state, Some(OTHER_BOOT));
    let file = store.join("log");
    read_hook::fail_read_at(&file, Read::Entry);
    let looked = placing::old_copy_of(&roots.state, &roots.runtime, changed, None);
    let telemetry = started(asked(&roots, Storage::Disk));
    let reported = telemetry.store.old_copy();
    drop(telemetry);
    read_hook::clear(&file);
    assert_eq!(looked, None);
    assert_eq!(reported, None);
    assert_eq!(recorded(&roots).cleanup, None);
}
