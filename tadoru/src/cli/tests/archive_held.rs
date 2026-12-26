//! Tests of the hold of `prune.lock` by a backup beside a running server, from its first look at the
//! state root to its end, and by a restore with `--yes`, from before the finish of a publication.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use super::*;
use crate::cli::archive::hooks::{self, set};
use crate::cli::archive::{backup, backup_reporting};
use crate::cli::restore::hooks::{BEFORE_THE_PRUNE_LOCK, PRUNE_WAITS};
use crate::cli::restore::restore;
use crate::cli::tests::{adopted, fake_server, http, owned};

/// An adopted node that runs beside the test: its lock held, the lock of the prune made and a
/// server on its socket. The claim comes back so a test can let it go.
fn running() -> (tempfile::TempDir, Roots, state::Owner) {
    let (dir, roots) = adopted();
    let claim = owned(&roots.state.path);
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
    fake_server(&roots.runtime.path, |_| http("200 OK", "", ""));
    (dir, roots, claim)
}

/// The backup of `roots` beside its server to `archive`, with its report.
fn backed_beside(roots: &Roots, archive: &Path) -> (Result<(), String>, String) {
    let mut said = Vec::new();
    let backed = backup_reporting(
        roots,
        Some(archive.to_path_buf()),
        false,
        None,
        "0.1.0",
        &mut said,
    );
    (backed.map(drop), String::from_utf8(said).unwrap())
}

/// Whether another process or thread can take the lock of the prune of `roots` now.
fn free(roots: &Roots) -> bool {
    state::prune_lock::PruneLock::try_take(&roots.state.path)
        .unwrap()
        .is_some()
}

/// A backup beside a running server checks the access lists of the state root under its share, and
/// refuses before the manager opens and before it makes a staging folder. The owner lock is held, so
/// no take of the state root checks it for the backup. Break: no check after the share.
#[test]
fn a_backup_beside_a_server_refuses_an_open_secret_before_the_manager() {
    let (dir, roots, _claim) = running();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let opened = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&opened);
    set(&hooks::BEFORE_THE_MANAGER, move || {
        seen.store(true, Ordering::SeqCst);
    });
    state::set_opened_for_tests(Some(roots.state.path.clone()));
    let (backed, said) = backed_beside(&roots, &out.join("backup.tar.gz"));
    let refused = backed.unwrap_err();
    assert!(refused.contains("has a list of a test"), "{refused}");
    assert!(!opened.load(Ordering::SeqCst), "the manager opened: {said}");
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
    assert!(free(&roots), "the share stayed");

    state::set_opened_for_tests(None);
    let (backed, _) = backed_beside(&roots, &out.join("backup.tar.gz"));
    backed.unwrap();
}

/// The lines of an archive that another account can read: a volume and the passphrase, a list with
/// its command, whose path is absolute and one word of a shell, and an error, which prints no repair. Break: the
/// path of the command as it is.
#[test]
fn each_line_of_an_open_archive_says_what_is_known() {
    use state::Exposed;
    let archive = Path::new("/Volumes/My disk/it's a.tar.gz");
    let line = |how| crate::cli::archive::opened_line(archive, &how);
    let word = r"'/Volumes/My disk/it'\''s a.tar.gz'";

    let volume = line(Exposed::Volume(PathBuf::from("/Volumes/My disk")));
    assert!(
        volume.contains("each account of this machine can read the archive")
            && volume.contains("A passphrase seals the secrets"),
        "{volume}"
    );
    let list = line(Exposed::List);
    assert!(list.contains(&format!("chmod -N {word} removes")), "{list}");
    let dashed = crate::cli::archive::opened_line(Path::new("-a.tar.gz"), &Exposed::List);
    let absolute = std::env::current_dir().unwrap().join("-a.tar.gz");
    let absolute = crate::cli::config_command::shell_quoted(absolute.to_str().unwrap());
    for command in ["ls -le", "chmod -N"] {
        let command = format!("{command} {absolute} ");
        assert!(dashed.contains(&command), "{dashed}");
    }
    let unread = line(Exposed::Unread(String::from("a fault")));
    assert!(
        unread.contains("could not read") && unread.contains("a fault"),
        "{unread}"
    );
    assert!(!unread.contains("chmod") && !volume.contains("chmod"));
}

/// The hold covers the reads of the backup: right after `verified_current`, the lock of the prune
/// is held. Break: the share taken in the copy alone, after the reads.
#[test]
fn the_share_covers_the_reads_of_a_backup() {
    let (dir, roots, _claim) = running();
    let held = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&held);
    let looked = roots.clone();
    set(&hooks::AFTER_THE_CURRENT, move || {
        seen.store(!free(&looked), Ordering::SeqCst);
    });
    let (backed, said) = backed_beside(&roots, &dir.path().join("backup.tar.gz"));
    backed.unwrap();
    assert!(
        held.load(Ordering::SeqCst),
        "the lock was free at the reads: {said}"
    );
}

/// A restore that holds the lock exclusive and stops after its mark: the backup asks for the share
/// and waits, which the wait of the lock tells, and refuses at its first check of the mark, before
/// it opens the manager or makes a staging folder. Breaks: the first check of the mark before the
/// share, and a share with no wait line.
#[test]
fn a_backup_waits_for_a_restore_and_refuses_its_mark() {
    let (dir, roots, _claim) = running();
    let (holding, held) = mpsc::channel();
    let (waits, waited) = mpsc::channel::<()>();
    let restoring = {
        let roots = roots.clone();
        std::thread::spawn(move || {
            let hold = state::prune_lock::PruneLock::take_waiting(&roots.state.path, || {})
                .unwrap()
                .expect("made");
            std::fs::write(state::backup::unfinished_path(&roots.state.path), "a mark").unwrap();
            holding.send(()).unwrap();
            waited
                .recv_timeout(Duration::from_secs(60))
                .expect("the backup waits");
            drop(hold);
        })
    };
    held.recv().unwrap();
    let after = Arc::new(AtomicBool::new(false));
    let manager = Arc::new(AtomicBool::new(false));
    set(&hooks::SHARE_WAITS, {
        let after = Arc::clone(&after);
        move || {
            assert!(!after.load(Ordering::SeqCst));
            waits.send(()).unwrap();
        }
    });
    set(&hooks::AFTER_THE_SHARE, {
        let after = Arc::clone(&after);
        move || after.store(true, Ordering::SeqCst)
    });
    set(&hooks::BEFORE_THE_MANAGER, {
        let manager = Arc::clone(&manager);
        move || manager.store(true, Ordering::SeqCst)
    });
    let archive = dir.path().join("backup.tar.gz");
    let (backed, _) = backed_beside(&roots, &archive);
    restoring.join().unwrap();
    let refused = backed.expect_err("a mark");
    assert!(refused.contains("did not finish"), "{refused}");
    assert!(after.load(Ordering::SeqCst), "no share was taken");
    assert!(!manager.load(Ordering::SeqCst), "the manager opened");
    assert!(!archive.exists());
    let staged: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with('.'))
        .collect();
    assert!(staged.is_empty(), "{staged:?}");
}

/// The end: between the close of the manager and the drop of the share, the share still holds,
/// and the process holds no descriptor of the state file or its side files. A restore that asks
/// for the lock there gets it once the backup returned, and the archive stages whole. Breaks: the
/// share let go at the end of the copy, as before, and the share let go before the manager closes.
#[cfg(target_os = "linux")]
#[test]
fn a_backup_holds_the_share_to_its_end_and_closes_the_manager_first() {
    let (dir, roots, _claim) = running();
    let state_file = roots.state.path.join(state::STATE_FILE);
    let looked = roots.clone();
    let (sent, got) = mpsc::channel();
    set(&hooks::BEFORE_THE_SHARE_GOES, move || {
        assert!(!free(&looked), "the share went before its end");
        let names: Vec<PathBuf> = ["", "-wal", "-shm"]
            .iter()
            .map(|side| PathBuf::from(format!("{}{side}", state_file.display())))
            .collect();
        for fd in std::fs::read_dir("/proc/self/fd").unwrap() {
            if let Ok(target) = std::fs::read_link(fd.unwrap().path()) {
                assert!(!names.contains(&target), "{} is open", target.display());
            }
        }
        let roots = looked.clone();
        let waiter = std::thread::spawn(move || {
            let hold = state::prune_lock::PruneLock::take_waiting(&roots.state.path, || {})
                .unwrap()
                .expect("made");
            std::fs::write(state::backup::unfinished_path(&roots.state.path), "a mark").unwrap();
            drop(hold);
        });
        sent.send(waiter).unwrap();
    });
    let archive = dir.path().join("backup.tar.gz");
    let (backed, said) = backed_beside(&roots, &archive);
    backed.unwrap();
    got.recv().unwrap().join().unwrap();
    assert!(state::backup::unfinished(&roots.state.path), "{said}");
    state::backup::stage(&archive, "0.1.0", None).unwrap();
}

/// A restore that runs whole right after the online decision, before the share, leaves no mark,
/// and the backup then reads the installation of that restore whole. The node runs revision 2 when
/// the backup starts, and the restore of an archive of revision 2 records a revision of its own, 3:
/// the manifest of the archive names 3, its pointer reads 3, and its ledger holds the row of that
/// restore at 3, read through the manager of new roots that the archive restores. Breaks: the
/// running revision read before the share, as before, which names 2, and an archive with no ledger.
#[test]
fn a_backup_reads_whole_the_installation_of_a_restore_before_its_share() {
    let (dir, roots, claim) = running();
    let first = dir.path().join("first.tar.gz");
    drop(claim);
    let before = crate::cli::tests::blocking_revision(&open(&roots).unwrap(), "next", false, 200);
    backup(&roots, Some(first.clone()), false, None, "0.1.0").unwrap();
    let claim = std::rc::Rc::new(std::cell::RefCell::new(Some(owned(&roots.state.path))));
    let kept = std::rc::Rc::clone(&claim);
    let restored = roots.clone();
    set(&hooks::BEFORE_THE_SHARE, move || {
        drop(kept.borrow_mut().take());
        restore(&restored, &first, None, true, "0.1.0").unwrap();
        *kept.borrow_mut() = Some(owned(&restored.state.path));
    });
    let archive = dir.path().join("backup.tar.gz");
    let (backed, said) = backed_beside(&roots, &archive);
    backed.unwrap();
    drop(claim.borrow_mut().take());
    let running = open(&roots)
        .unwrap()
        .generations()
        .current()
        .unwrap()
        .unwrap();
    assert_ne!(
        running, before,
        "the restore recorded no revision of its own"
    );
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    assert_eq!(staged.manifest.revision.value(), running, "{said}");
    let pointer =
        std::fs::read_to_string(staged.directory.path().join("state/generations/current")).unwrap();
    assert_eq!(
        state::backup::pointer_reads(&pointer),
        Some(running.value())
    );
    drop(staged);
    // The ledger of the archive holds the row of that restore at the revision that it names: the
    // archive restored onto new roots, its history read through the manager.
    let fresh = |name: &str| config::Decided {
        path: dir.path().join("fresh").join(name),
        source: config::Source::Flag,
    };
    std::fs::create_dir_all(dir.path().join("fresh")).unwrap();
    let other = Roots {
        config: fresh("config"),
        state: fresh("state"),
        runtime: fresh("run"),
    };
    restore(&other, &archive, None, true, "0.1.0").unwrap();
    let history = open(&other)
        .unwrap()
        .audit(UnixSeconds::new(0), 100)
        .unwrap();
    let row = history
        .iter()
        .find(|row| row.revision == Some(running))
        .expect("the ledger of the archive records the revision of the restore");
    assert!(row.id.to_string().starts_with("restore:"), "{}", row.id);
}

/// A backup beside a running server with no `prune.lock` refuses before it reads anything, with
/// the words of the missing file: the manager never opens, and no archive is written. Break: a
/// share that goes on with no hold, which the copy then refuses only after the reads.
#[test]
fn a_backup_beside_a_server_refuses_a_missing_lock_of_the_prune() {
    let (dir, roots, _claim) = running();
    std::fs::remove_file(roots.state.path.join(state::prune_lock::FILE)).unwrap();
    let manager = Arc::new(AtomicBool::new(false));
    set(&hooks::BEFORE_THE_MANAGER, {
        let manager = Arc::clone(&manager);
        move || manager.store(true, Ordering::SeqCst)
    });
    let archive = dir.path().join("backup.tar.gz");
    let (backed, _) = backed_beside(&roots, &archive);
    let refused = backed.expect_err("no lock of the prune");
    assert!(refused.contains("is missing"), "{refused}");
    assert!(
        !manager.load(Ordering::SeqCst),
        "the backup read the state root with no hold"
    );
    assert!(!archive.exists());
}

/// The reader of a pointer in `state` and the reader of the generation store in `config` give one
/// answer for each text.
#[test]
fn the_two_readers_of_a_pointer_agree() {
    let dir = tempfile::tempdir().unwrap();
    let generations = dir.path().join("generations");
    std::fs::create_dir_all(&generations).unwrap();
    for text in [
        "3",
        "3\n",
        " 3 \n",
        "03",
        "x",
        "",
        "-1",
        "3 4",
        "18446744073709551615",
        "18446744073709551616",
    ] {
        std::fs::write(generations.join("current"), text).unwrap();
        let config = config::Generations::new(dir.path())
            .current()
            .ok()
            .flatten();
        assert_eq!(
            state::backup::pointer_reads(text),
            config.map(Revision::value),
            "{text:?}"
        );
    }
}

/// A restore with `--yes` takes the lock of the prune before it finishes a publication: a start
/// that a stop cut short left the old state file aside and its marker in place. While a backup
/// holds the share, the restore waits with the marker still there and no state file, so it has
/// replaced nothing. Once the backup lets the share go, it finishes the publication and the
/// restore. A preview does not wait. Break: `prune_held` after `publication`.
#[test]
fn a_restore_takes_the_lock_of_the_prune_before_the_publication() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
    let root = roots.state.path.clone();
    rusqlite::Connection::open(root.join(state::STATE_FILE))
        .unwrap()
        .execute_batch("DROP TABLE times")
        .unwrap();
    state::publish::stop_after_the_move_of_the_file();
    state::state_file::open_at_start(&root, &mut |_| {}).unwrap_err();
    assert!(root.join(state::publish::MARKER).exists());
    assert!(!root.join(state::STATE_FILE).exists());
    let share = state::prune_lock::PruneLock::share(&root)
        .unwrap()
        .expect("made");
    restore(&roots, &archive, None, false, "0.1.0").unwrap();
    let (waits, waited) = mpsc::channel();
    let restoring = {
        let roots = roots.clone();
        let archive = archive.clone();
        let root = root.clone();
        std::thread::spawn(move || {
            PRUNE_WAITS.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let stood = root.join(state::publish::MARKER).exists()
                        && !root.join(state::STATE_FILE).exists();
                    waits.send(stood).unwrap();
                }));
            });
            restore(&roots, &archive, None, true, "0.1.0")
        })
    };
    let stood = waited
        .recv_timeout(Duration::from_secs(60))
        .expect("the restore waits");
    assert!(stood, "the publication was finished before the hold");
    drop(share);
    restoring.join().unwrap().unwrap();
    assert!(!root.join(state::publish::MARKER).exists());
    assert!(root.join(state::STATE_FILE).exists());
}

/// A state root swapped right before the restore takes the lock of the prune: the restore takes
/// the lock of the directory that it pinned, where a backup holds the share, and so waits. After
/// the wait it finds the path naming another directory and refuses, and the marker of that other
/// directory keeps its bytes. Breaks: the take by the path, which finds the free lock of the other
/// directory and does not wait, and no check of the root before the publication.
#[test]
fn a_restore_takes_the_lock_of_the_state_root_that_it_pinned() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
    let share = state::prune_lock::PruneLock::share(&roots.state.path)
        .unwrap()
        .expect("made");
    let moved = dir.path().join("state.moved");
    let (waits, waited) = mpsc::channel();
    let restoring = {
        let roots = roots.clone();
        let archive = archive.clone();
        let moved = moved.clone();
        std::thread::spawn(move || {
            let path = roots.state.path.clone();
            BEFORE_THE_PRUNE_LOCK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    std::fs::rename(&path, &moved).unwrap();
                    std::fs::create_dir(&path).unwrap();
                    state::prune_lock::PruneLock::make(&path).unwrap();
                    std::fs::write(path.join("state.sqlite.aside.new"), "other").unwrap();
                }));
            });
            PRUNE_WAITS.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || waits.send(()).unwrap()));
            });
            restore(&roots, &archive, None, true, "0.1.0")
        })
    };
    waited
        .recv_timeout(Duration::from_secs(60))
        .expect("the restore waits for the share of the root that it pinned");
    drop(share);
    let refused = restoring.join().unwrap().expect_err("another root");
    assert!(
        refused.contains("is no longer the directory that this run started with"),
        "{refused}"
    );
    assert_eq!(
        std::fs::read(roots.state.path.join("state.sqlite.aside.new")).unwrap(),
        b"other"
    );
}

/// A restore that waits for its passphrase on a pipe holds no lock of the prune, so a backup
/// beside it is not held up. Break: `prune_held` before the read of the passphrase.
#[test]
fn a_restore_reads_its_passphrase_before_it_takes_the_lock_of_the_prune() {
    let (dir, roots) = adopted();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
    let pipe = dir.path().join("pipe");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap();
    assert!(made.success());
    let restoring = {
        let roots = roots.clone();
        let pipe = pipe.clone();
        std::thread::spawn(move || restore(&roots, &archive, Some(&pipe), true, "0.1.0"))
    };
    // The open of the pipe to write returns once the restore opened it to read: from then on the
    // restore waits for its passphrase.
    let mut writer = std::fs::OpenOptions::new().write(true).open(&pipe).unwrap();
    assert!(
        free(&roots),
        "the restore holds the lock of the prune while it waits"
    );
    std::io::Write::write_all(&mut writer, b"a long enough passphrase").unwrap();
    drop(writer);
    restoring.join().unwrap().unwrap();
}

/// A backup with the lock leaves out an older revision with two spellings of a directory and says
/// so on a line of its own. A restore of the archive finishes, and a rollback to that revision is
/// refused. Control: the running revision is in the archive.
#[test]
fn a_backup_says_which_clashing_revision_it_leaves_out() {
    let (dir, roots) = adopted();
    let older = open(&roots)
        .unwrap()
        .generations()
        .current()
        .unwrap()
        .unwrap();
    let running = crate::cli::tests::blocking_revision(&open(&roots).unwrap(), "next", false, 200);
    for name in ["Notes/a.md", "notes/b.md"] {
        let path = roots.state.path.join(format!("generations/{older}/{name}"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "a note\n").unwrap();
    }
    let archive = dir.path().join("backup.tar.gz");
    let mut said = Vec::new();
    backup_reporting(
        &roots,
        Some(archive.clone()),
        false,
        None,
        "0.1.0",
        &mut said,
    )
    .unwrap();
    let said = String::from_utf8(said).unwrap();
    assert!(
        said.contains(&format!(
            "revision {older} is not in the archive: generations/{older}/Notes/a.md and \
             generations/{older}/notes/b.md name one directory in two cases"
        )),
        "{said}"
    );
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    assert_eq!(staged.manifest.revision.value(), running);
    drop(staged);
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let refused =
        crate::cli::config_command::rollback(&roots, older.value()).expect_err("left out");
    assert!(!refused.is_empty());
}

/// A backup reads its passphrase before it takes the share: while it waits on a pipe for its
/// passphrase, the lock of the prune is free, so no restore, start or prune waits for it. Break:
/// the read of the passphrase after the share.
#[test]
fn a_backup_reads_its_passphrase_before_the_share() {
    let (dir, roots, _claim) = running();
    let pipe = dir.path().join("pipe");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap();
    assert!(made.success());
    let backing = {
        let roots = roots.clone();
        let pipe = pipe.clone();
        let archive = dir.path().join("backup.tar.gz");
        std::thread::spawn(move || {
            let mut said = Vec::new();
            backup_reporting(
                &roots,
                Some(archive),
                false,
                Some(&pipe),
                "0.1.0",
                &mut said,
            )
        })
    };
    // The open of the pipe to write returns once the backup opened it to read.
    let mut writer = std::fs::OpenOptions::new().write(true).open(&pipe).unwrap();
    assert!(
        free(&roots),
        "the backup holds the lock of the prune while it waits"
    );
    std::io::Write::write_all(&mut writer, b"a long enough passphrase").unwrap();
    drop(writer);
    backing.join().unwrap().unwrap();
}

/// The wait of a backup for the share says so once, however long the lock stays held: a thread holds
/// the lock exclusive through many tries of the backup. Break: the line said at each try.
#[test]
fn a_backup_says_once_that_it_waits() {
    let (dir, roots, _claim) = running();
    let (holding, held) = mpsc::channel();
    let (waits, waited) = mpsc::channel::<()>();
    let holder = {
        let roots = roots.clone();
        std::thread::spawn(move || {
            let hold = state::prune_lock::PruneLock::take_waiting(&roots.state.path, || {})
                .unwrap()
                .expect("made");
            holding.send(()).unwrap();
            // Held through many tries of the backup after it first found the lock held.
            waited.recv().unwrap();
            std::thread::sleep(Duration::from_millis(500));
            drop(hold);
        })
    };
    held.recv().unwrap();
    set(&hooks::SHARE_WAITS, move || waits.send(()).unwrap());
    hooks::WAITED.with(|waited| waited.set(0));
    let (backed, said) = backed_beside(&roots, &dir.path().join("backup.tar.gz"));
    holder.join().unwrap();
    backed.unwrap();
    assert_eq!(hooks::WAITED.with(std::cell::Cell::get), 1, "{said}");
}

/// The waits for the lock of the prune have a bound: a backup beside a running server and a
/// restore with `--yes`, each with a bound of 300 ms on the thread that runs it, refuse where another
/// holds the lock past it, name who can hold it, and write nothing. Each runs on a thread of its
/// own, so a wait with no bound fails this test in 10 s, and hangs nothing. Break: a wait with no
/// bound.
#[test]
fn the_waits_for_the_lock_of_the_prune_have_a_bound() {
    let bounded = |run: Box<dyn FnOnce() -> Result<(), String> + Send>| {
        let (sent, got) = mpsc::channel();
        std::thread::spawn(move || {
            state::prune_lock::hooks::set_wait_bound(Some(Duration::from_millis(300)));
            let _ = sent.send(run());
        });
        got.recv_timeout(Duration::from_secs(10))
            .expect("the wait has a bound")
    };
    let (dir, roots, claim) = running();
    let exclusive = state::prune_lock::PruneLock::try_take(&roots.state.path)
        .unwrap()
        .expect("free");
    let archive = dir.path().join("backup.tar.gz");
    let backing = {
        let roots = roots.clone();
        let archive = archive.clone();
        Box::new(move || backed_beside(&roots, &archive).0)
    };
    let refused = bounded(backing).expect_err("held past the bound");
    assert!(refused.contains("is still held after"), "{refused}");
    assert!(
        refused.contains("by an exclusive hold, of a restore, a start or a prune"),
        "{refused}"
    );
    assert!(!archive.exists());
    drop(exclusive);
    drop(claim);
    let first = dir.path().join("first.tar.gz");
    backup(&roots, Some(first.clone()), false, None, "0.1.0").unwrap();
    let share = state::prune_lock::PruneLock::share(&roots.state.path)
        .unwrap()
        .expect("made");
    let restoring = {
        let roots = roots.clone();
        Box::new(move || restore(&roots, &first, None, true, "0.1.0"))
    };
    let refused = bounded(restoring).expect_err("held past the bound");
    assert!(refused.contains("is still held after"), "{refused}");
    assert!(refused.contains("by a backup"), "{refused}");
    assert!(!state::backup::unfinished(&roots.state.path));
    drop(share);
}

/// A state root moved while the backup waits for the share, with another put at its path: the
/// backup takes the lock of the old directory, finds that the path names another, and refuses
/// before it reads anything. Break: no check of the directory of the hold.
#[test]
fn a_backup_refuses_a_state_root_moved_while_it_waits() {
    let (dir, roots, _claim) = running();
    let (holding, held) = mpsc::channel();
    let (moved, swapped) = mpsc::channel::<()>();
    let holder = {
        let roots = roots.clone();
        std::thread::spawn(move || {
            let hold = state::prune_lock::PruneLock::take_waiting(&roots.state.path, || {})
                .unwrap()
                .expect("made");
            holding.send(()).unwrap();
            swapped.recv().unwrap();
            drop(hold);
        })
    };
    held.recv().unwrap();
    let path = roots.state.path.clone();
    let aside = dir.path().join("state.moved");
    set(&hooks::SHARE_WAITS, move || {
        std::fs::rename(&path, &aside).unwrap();
        std::fs::create_dir(&path).unwrap();
        moved.send(()).unwrap();
    });
    let manager = Arc::new(AtomicBool::new(false));
    set(&hooks::BEFORE_THE_MANAGER, {
        let manager = Arc::clone(&manager);
        move || manager.store(true, Ordering::SeqCst)
    });
    let archive = dir.path().join("backup.tar.gz");
    let (backed, _) = backed_beside(&roots, &archive);
    holder.join().unwrap();
    let refused = backed.expect_err("another directory");
    assert!(
        refused.contains("is no longer the directory whose prune.lock"),
        "{refused}"
    );
    assert!(!manager.load(Ordering::SeqCst));
    assert!(!archive.exists());
}

/// What `run` logs at `INFO` and above on this thread.
fn logged(run: impl FnOnce()) -> String {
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
    // A second dispatcher alive for the test binary, so a callsite that the thread of another
    // test meets first is still wanted here.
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
    tracing::subscriber::with_default(subscriber, run);
    String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned()
}

/// The generation prune of the server deletes no old generation while a backup holds the share,
/// says on an info line that prune.lock is busy, and the next change after the backup ends deletes
/// it. Breaks: a prune that takes no lock, and a line that names a backup alone, where a start, a
/// restore or the prune of a journal can hold it too.
#[test]
fn the_prune_of_the_generations_waits_for_a_backup() {
    let (_dir, roots) = adopted();
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
    let manager = open(&roots).unwrap();
    let first = manager.generations().current().unwrap().unwrap();
    let mut at = 200;
    let mut change = |manager: &ConfigManager, id: String| {
        at += 1;
        crate::cli::tests::blocking_revision(manager, &id, at % 2 == 0, at)
    };
    let share = state::prune_lock::PruneLock::share(&roots.state.path)
        .unwrap()
        .expect("made");
    let said = logged(|| {
        for at in 0..config::generation::KEEP + 2 {
            change(&manager, format!("held-{at}"));
        }
    });
    assert!(said.contains("prune.lock is busy"), "{said}");
    let first_dir = roots.state.path.join(format!("generations/{first}"));
    assert!(
        first_dir.exists(),
        "a generation went while a backup held the share"
    );
    drop(share);
    crate::free_locks::await_free_locks(&roots.state.path);
    change(&manager, String::from("after"));
    assert!(
        !first_dir.exists(),
        "the change after the backup deleted no old generation"
    );
}

/// A state root swapped right after the restore finished a publication by the path: the restore
/// finds the path naming another directory, refuses with words that say that a publication there
/// may have been finished, and writes no mark, in the directory that it pinned or in the other.
/// Break: no check of the root after the finish.
#[test]
fn a_restore_refuses_a_state_root_swapped_after_its_finish() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
    let root = roots.state.path.clone();
    rusqlite::Connection::open(root.join(state::STATE_FILE))
        .unwrap()
        .execute_batch("DROP TABLE times")
        .unwrap();
    state::publish::stop_after_the_move_of_the_file();
    state::state_file::open_at_start(&root, &mut |_| {}).unwrap_err();
    let moved = dir.path().join("state.moved");
    let (path, aside) = (root.clone(), moved.clone());
    crate::cli::restore::hooks::set(&crate::cli::restore::hooks::AFTER_THE_FINISH, move || {
        std::fs::rename(&path, &aside).unwrap();
        std::fs::create_dir(&path).unwrap();
    });
    let refused = restore(&roots, &archive, None, true, "0.1.0").expect_err("another root");
    assert!(
        refused.contains("is no longer the directory that this run started with"),
        "{refused}"
    );
    assert!(
        refused.contains("a start or a salvage there began"),
        "{refused}"
    );
    assert!(!refused.contains("Nothing was replaced"), "{refused}");
    assert!(!state::backup::unfinished(&moved));
    assert!(!state::backup::unfinished(&root));
}

/// The generation prune goes on with no lock only where no start made the lock file: a lock file
/// that does not open, such as a directory at its name, deletes no old generation. Break: every
/// refusal of the lock taken as a missing file.
#[test]
fn the_prune_of_the_generations_needs_a_missing_lock_to_go_on_with_none() {
    let (_dir, roots) = adopted();
    std::fs::create_dir(roots.state.path.join(state::prune_lock::FILE)).unwrap();
    let manager = open(&roots).unwrap();
    let first = manager.generations().current().unwrap().unwrap();
    for at in 0..config::generation::KEEP + 2 {
        let id = format!("odd-{at}");
        crate::cli::tests::blocking_revision(&manager, &id, at % 2 == 0, 300 + at as i64);
    }
    assert!(
        roots
            .state
            .path
            .join(format!("generations/{first}"))
            .exists(),
        "a generation went with no lock"
    );
}

/// The words of a restore that finds the path of the state root naming another directory after
/// its finish say what the finish did there, for each answer: nothing, the marker of a start, or
/// the marker of a restore of this archive, with the same selection or another, which a start
/// refuses and whose mark still stands. A first run found no mark, so it promises none. Breaks: the
/// words of the marker of a start for every marker, and those of a run again for a first run.
#[test]
fn the_words_after_a_swap_say_what_the_finish_did() {
    use crate::cli::restore::Run;
    use crate::cli::restore_watch::swapped_after_the_finish;
    use state::publish::{Finished, RestoreFinished};
    let error = "the path no longer names it";
    let nothing = swapped_after_the_finish(error, &RestoreFinished::Nothing, Run::Again);
    assert_eq!(nothing, format!("{error}. Nothing was replaced"));
    let start = swapped_after_the_finish(
        error,
        &RestoreFinished::Other(Finished::MarkerDeleted),
        Run::Again,
    );
    assert!(
        start.contains("a start or a salvage there began"),
        "{start}"
    );
    assert!(
        start.contains("Nothing of this archive was placed"),
        "{start}"
    );
    for this in [
        RestoreFinished::Same(Finished::MarkerDeleted),
        RestoreFinished::Reselected {
            finished: Finished::MarkerDeleted,
            marked: Vec::new(),
        },
    ] {
        let said = swapped_after_the_finish(error, &this, Run::Again);
        assert!(
            said.contains("an earlier restore of this archive there built"),
            "{said}"
        );
        assert!(said.contains("A start refuses that publication"), "{said}");
        assert!(said.contains("still stands"), "{said}");
        assert!(!said.contains("Nothing of this archive"), "{said}");
        assert!(!said.contains("as a start there would finish"), "{said}");
        let first = swapped_after_the_finish(error, &this, Run::First);
        assert!(!first.contains("still stands"), "{first}");
        assert!(first.contains("a start may not refuse"), "{first}");
    }
}
