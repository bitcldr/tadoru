//! Tests of the watch of the state root by a backup: a state root that moved away and back at any
//! point of the run gives no archive, and the reads go by the real path.

use super::*;
use crate::cli::archive::backup_reporting;
use crate::cli::archive::hooks::{self, Hook, set};
use crate::cli::tests::{adopted, fake_server, http, owned};

/// The backup of `roots` to `archive`, with its report.
fn backed(roots: &Roots, archive: &Path) -> (Result<(), String>, String) {
    let mut said = Vec::new();
    let done = backup_reporting(
        roots,
        Some(archive.to_path_buf()),
        false,
        None,
        "0.1.0",
        &mut said,
    );
    (done.map(drop), String::from_utf8(said).unwrap())
}

/// A copy of the whole directory `from` at `to`.
pub(super) fn copied(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let at = to.join(entry.file_name());
        match entry.file_type().unwrap().is_dir() {
            true => copied(&entry.path(), &at),
            false => drop(std::fs::copy(entry.path(), at).unwrap()),
        }
    }
}

/// Move the state root at `root` away and put `other` at its path.
pub(super) fn put_in(root: &Path, other: &Path) {
    std::fs::rename(root, root.with_extension("aside")).unwrap();
    std::fs::rename(other, root).unwrap();
}

/// Undo [`put_in`].
pub(super) fn put_back(root: &Path, other: &Path) {
    std::fs::rename(root, other).unwrap();
    std::fs::rename(root.with_extension("aside"), root).unwrap();
}

/// Another directory stands at the path of the state root for a part of the backup, and the state
/// root is back before the archive is written. Every step works in both, since the other one is a
/// whole copy, so only the watch tells. No archive is written, an archive of before keeps its
/// bytes, and the words name the move. It holds beside a server and with it stopped, and with it
/// stopped also with no `prune.lock`. Breaks: no look before the rename, and the watch begun after
/// the claim, which the first span tells.
#[test]
fn a_state_root_that_moved_away_and_back_gives_no_archive() {
    let spans: [(&'static Hook, &'static Hook); 4] = [
        (&hooks::BEFORE_THE_CLAIM, &hooks::BEFORE_THE_SHARE),
        (&hooks::BEFORE_THE_SHARE, &hooks::AFTER_THE_SHARE),
        (&hooks::AFTER_THE_SHARE, &hooks::BEFORE_THE_MANAGER),
        (&hooks::BEFORE_THE_MANAGER, &hooks::AFTER_THE_CURRENT),
    ];
    for (at, (out, back)) in spans.into_iter().enumerate() {
        for (online, old) in [(true, true), (false, true), (false, false)] {
            let case = format!("span {at}, online {online}, an old archive {old}");
            let (dir, roots) = adopted();
            let root = roots.state.path.clone();
            if online {
                state::prune_lock::PruneLock::make(&root).unwrap();
            }
            let other = dir.path().join("other");
            copied(&root, &other);
            let _claims = online.then(|| {
                fake_server(&roots.runtime.path, |_| http("200 OK", "", ""));
                (owned(&root), owned(&other))
            });
            let out_folder = dir.path().join("out");
            std::fs::create_dir(&out_folder).unwrap();
            let archive = out_folder.join("backup.tar.gz");
            if old {
                std::fs::write(&archive, "the archive of before").unwrap();
            }
            set(out, {
                let (root, other) = (root.clone(), other.clone());
                move || put_in(&root, &other)
            });
            set(back, {
                let (root, other) = (root.clone(), other.clone());
                move || put_back(&root, &other)
            });

            let (done, _) = backed(&roots, &archive);

            let refused = done.expect_err(&case);
            assert!(
                refused.contains(&format!(
                    "the state root {} was moved while this ran",
                    root.canonicalize().unwrap().display()
                )),
                "{case}: {refused}"
            );
            // A lock that the backup took in the other directory refuses before anything is
            // written: the lock of the state root in the first span, and the share in the second.
            let locked_there = (at, online) == (0, false) || (at, online) == (1, true);
            let said = match locked_there {
                true => "Nothing was written",
                false => "No archive was written",
            };
            assert!(refused.contains(said), "{case}: {refused}");
            assert_eq!(
                refused.matches("was moved while this ran").count(),
                1,
                "{case}: {refused}"
            );
            let left: Vec<_> = std::fs::read_dir(&out_folder)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            match old {
                true => {
                    assert_eq!(left, ["backup.tar.gz"], "{case}");
                    assert_eq!(std::fs::read(&archive).unwrap(), b"the archive of before");
                }
                false => assert!(left.is_empty(), "{case}: {left:?}"),
            }
            // The state root is whole, and the next backup works.
            backed(&roots, &archive).0.expect(&case);
        }
    }
}

/// A step that fails after a move says the move beside its own reason, since it can have failed in
/// the other directory. The same failure with no move says nothing of one. Break: the error of the
/// step passed on as it is.
#[test]
fn a_failure_after_a_move_says_the_move_too() {
    for moved in [true, false] {
        let (dir, roots) = adopted();
        let root = roots.state.path.clone();
        let other = dir.path().join("other");
        std::fs::create_dir(&other).unwrap();
        set(&hooks::AFTER_THE_SHARE, move || {
            if moved {
                put_in(&root, &other);
                put_back(&root, &other);
            }
            std::fs::write(state::backup::unfinished_path(&root), "a mark").unwrap();
        });
        let archive = dir.path().join("backup.tar.gz");
        let refused = backed(&roots, &archive).0.unwrap_err();
        assert!(refused.contains("did not finish"), "{refused}");
        assert_eq!(
            refused.contains("was moved while this ran"),
            moved,
            "{refused}"
        );
        assert!(!archive.exists());
    }
}

/// A link above the state root that names another directory once the backup runs leads it nowhere:
/// every read goes by the path that the watch resolved. The other directory is empty, so one read
/// there fails the backup. Break: the given roots passed on in place of the real ones.
#[test]
fn a_link_above_the_state_root_is_followed_once() {
    let (dir, mut roots) = adopted();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::rename(&roots.state.path, real.join("state")).unwrap();
    let empty = dir.path().join("empty");
    std::fs::create_dir_all(empty.join("state")).unwrap();
    let link = dir.path().join("current");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    roots.state.path = link.join("state");
    set(&hooks::BEFORE_THE_CLAIM, move || {
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&empty, &link).unwrap();
    });
    let archive = dir.path().join("backup.tar.gz");
    backed(&roots, &archive).0.unwrap();
    assert!(archive.exists());
    let left = std::fs::read_dir(dir.path().join("empty/state")).unwrap();
    assert_eq!(left.count(), 0, "the backup worked in the other directory");
}

/// A state root ready for a move, with the other directory, and a folder of the archive with an
/// archive of before. The backup stages beside it, or in `TMPDIR` where the folder is open to the
/// group.
struct Ready {
    dir: tempfile::TempDir,
    roots: Roots,
    other: PathBuf,
    archive: PathBuf,
}

impl Ready {
    fn new(beside: bool) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, roots) = adopted();
        let other = dir.path().join("other");
        std::fs::create_dir(&other).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let mode = if beside { 0o700 } else { 0o770 };
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(mode)).unwrap();
        let archive = out.join("backup.tar.gz");
        std::fs::write(&archive, "the archive of before").unwrap();
        Self {
            dir,
            roots,
            other,
            archive,
        }
    }

    /// Set `hook` to move the state root away and back.
    fn move_at(&self, hook: &'static Hook) {
        let (root, other) = (self.roots.state.path.clone(), self.other.clone());
        set(hook, move || {
            put_in(&root, &other);
            put_back(&root, &other);
        });
    }

    /// The archive of before stands alone in its folder.
    fn kept(&self) {
        let out = self.dir.path().join("out");
        let left: Vec<_> = std::fs::read_dir(&out)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["backup.tar.gz"]);
        assert_eq!(
            std::fs::read(&self.archive).unwrap(),
            b"the archive of before"
        );
    }
}

/// A move away and back once the archive is packed, right before the last looks, still gives no
/// archive, whether the backup stages beside the archive or in `TMPDIR`. No staging and no partial
/// archive stays. Break: the last look of the watch before the copies.
#[test]
fn a_move_after_the_packing_gives_no_archive() {
    for beside in [true, false] {
        for point in [&hooks::BEFORE_THE_LAST_READS, &hooks::AFTER_THE_LAST_READS] {
            let ready = Ready::new(beside);
            ready.move_at(point);
            let (done, said) = backed(&ready.roots, &ready.archive);
            let refused = done.unwrap_err();
            assert_eq!(said.contains("It stages in TMPDIR"), !beside, "{said}");
            assert!(
                refused.contains("was moved while this ran")
                    && refused.contains("No archive was written"),
                "{refused}"
            );
            ready.kept();
            let staging = said
                .split_once("the backup stages in ")
                .and_then(|(_, rest)| rest.split_once(", which"))
                .unwrap()
                .0;
            assert!(!Path::new(staging).exists(), "{staging}");
        }
    }
}

/// Last reads that fail and a move are both in the error: no report of an archive comes after it
/// to say the reads. With no move the archive is written, and the error of the reads alone comes.
/// Break: the error of the move alone.
#[test]
fn last_reads_that_fail_and_a_move_are_both_said() {
    for moved in [true, false] {
        let ready = Ready::new(true);
        hooks::UNREAD.with(|why| *why.borrow_mut() = Some(String::from("the ledger did not read")));
        if moved {
            ready.move_at(&hooks::BEFORE_THE_LAST_READS);
        }
        let (done, _) = backed(&ready.roots, &ready.archive);
        let refused = done.unwrap_err();
        assert!(refused.contains("the ledger did not read"), "{refused}");
        assert_eq!(
            refused.contains("was moved while this ran"),
            moved,
            "{refused}"
        );
        match moved {
            true => ready.kept(),
            false => assert_ne!(
                std::fs::read(&ready.archive).unwrap(),
                b"the archive of before"
            ),
        }
    }
}

/// A move after the last look has no part in the archive, so an error of a later step does not say
/// it: the archive is written. Here the folder of the archive no longer opens for its sync. As root
/// every folder opens, so the test proves nothing there and says so. Break: a look at the watch
/// after each error.
#[test]
fn an_error_after_the_last_look_says_no_move() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root opens every folder");
        return;
    }
    let ready = Ready::new(true);
    let (root, other) = (ready.roots.state.path.clone(), ready.other.clone());
    let out = ready.dir.path().join("out");
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    set(&hooks::AFTER_THE_LAST_LOOK, {
        let out = out.clone();
        move || {
            put_in(&root, &other);
            put_back(&root, &other);
            std::fs::set_permissions(&out, mode(0o300)).unwrap();
        }
    });
    let (done, _) = backed(&ready.roots, &ready.archive);
    std::fs::set_permissions(&out, mode(0o700)).unwrap();
    let refused = done.unwrap_err();
    assert!(
        refused.contains("flushing the folder of the archive"),
        "{refused}"
    );
    assert!(!refused.contains("moved while this ran"), "{refused}");
    assert_ne!(
        std::fs::read(&ready.archive).unwrap(),
        b"the archive of before"
    );
}

/// The state root whose lock a stopped backup holds moved away, and a whole copy of it stands at
/// its path. The write refuses for the lock that it got, before it stages and before the watch is
/// asked, so an archive that would take the name of that lock leaves it the same file. Break: hand
/// no lock to the write.
#[test]
fn an_archive_over_the_lock_that_the_backup_holds_is_refused() {
    use std::os::unix::fs::MetadataExt as _;
    let (dir, roots) = adopted();
    let root = roots.state.path.clone();
    let other = dir.path().join("other");
    copied(&root, &other);
    let aside = root.with_extension("aside");
    let node = std::fs::metadata(root.join("owner.lock")).unwrap().ino();
    set(&hooks::AFTER_THE_CURRENT, {
        let (root, other) = (root.clone(), other.clone());
        move || put_in(&root, &other)
    });
    let refused = backed(&roots, &aside.join("owner.lock")).0.unwrap_err();
    assert!(
        refused.contains("is not the directory whose lock this backup holds"),
        "{refused}"
    );
    let lock = aside.join("owner.lock");
    assert_eq!(std::fs::metadata(&lock).unwrap().ino(), node);
    assert_eq!(std::fs::read(&lock).unwrap(), b"");
    drop(dir);
}
