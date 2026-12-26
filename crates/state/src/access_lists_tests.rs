//! The tests of the check of the access control lists. Each system runs the walk with lists that a
//! test gives, and a Mac also runs it with lists that it sets on the files.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::hooks;
use super::walk::{self, DEEPEST, PAUSES, WAITS};
use super::{Entry, Exposed, KeyLook, Reads};
use crate::Owner;
use crate::StoreError;
use crate::auth_lock::{AuthLock, Shared};
use crate::owner::testing;
use crate::prune_lock::PruneLock;

/// Reads with the lists that `list` gives, on volumes that count owners, with no wait.
fn reads(list: impl FnMut(&Path) -> std::io::Result<Vec<Entry>> + 'static) -> Reads {
    Reads {
        list: Box::new(list),
        volume: Box::new(|_, _| Ok(None)),
        pause: Box::new(|_| {}),
    }
}

/// Give the checks on this thread the lists of `list`.
fn give(list: impl FnMut(&Path) -> std::io::Result<Vec<Entry>> + 'static) {
    hooks::reads::give(Some(reads(list)));
}

/// Lists with an entry that lets another account read `open`, and no entry elsewhere.
fn opening(open: &Path) -> impl FnMut(&Path) -> std::io::Result<Vec<Entry>> + 'static {
    let open = open.to_path_buf();
    move |path| {
        Ok(match path == open {
            true => vec![entry(true, READ)],
            false => Vec::new(),
        })
    }
}

/// A take of a state root, or a hold of an account command, let go at once.
type Take = fn(&Path) -> Result<(), StoreError>;

/// The three ways to hold a state root that check it.
const TAKES: [Take; 3] = [
    |root| Owner::take(root).map(drop),
    |root| Owner::take_existing(root).map(drop),
    |root| AuthLock::share_now(root).map(drop),
];

/// The refusal of `take` of `root`. A child of another test can hold a copy of the lock for a
/// moment.
fn refusal_of(take: Take, root: &Path) -> (PathBuf, String) {
    loop {
        match take(root) {
            Err(StoreError::Owned { .. }) => std::thread::yield_now(),
            found => return refused(found),
        }
    }
}

/// The rights of `sys/acl.h`, each with whether it opens a file and whether it opens a folder.
const RIGHTS: [(u32, &str, bool, bool); 14] = [
    (1 << 1, "read", true, true),
    (1 << 2, "write", true, true),
    (1 << 3, "execute or search", false, true),
    (1 << 4, "delete", true, true),
    (1 << 5, "append or add a folder", true, true),
    (1 << 6, "delete a child", true, true),
    (1 << 7, "read the attributes", false, false),
    (1 << 8, "write the attributes", false, false),
    (1 << 9, "read the extended attributes", false, false),
    (1 << 10, "write the extended attributes", false, false),
    (1 << 11, "read the list", false, false),
    (1 << 12, "write the list", true, true),
    (1 << 13, "change the owner", true, true),
    (1 << 20, "synchronize", false, false),
];

fn entry(allow: bool, rights: u32) -> Entry {
    Entry {
        allow,
        rights,
        heirs: false,
    }
}

const READ: u32 = 1 << 1;

/// A state root with each kind of secret, and with files that hold none. Gives the folder, the real
/// path of the root, and each path that the check judges.
fn root() -> (tempfile::TempDir, PathBuf, Vec<PathBuf>) {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap().join("state");
    std::fs::create_dir(&root).unwrap();
    for file in [
        "secrets/dnssec/z1/keys.toml",
        "secrets/dnssec/z1/keys.toml.next",
        "secrets/tsig/keys.toml",
        "secrets/node/a_password",
        "pki/acme/accounts/a/key.pem",
        "pki/self-signed/1/key.pem",
        "pki/transfer-client/1/key.pem",
        "state.sqlite",
        "state.sqlite-wal",
        "state.sqlite.damaged",
        "state.sqlite.restore",
        "setup-token",
        "restore-unfinished",
        ".restore-stage-0123456789abcdef/a",
        "cluster/node-key.pem",
        "a-name-of-a-later-build",
        "telemetry/log/1.seg",
        "zones/z1/updates.jnl",
        "generations/current",
        "overwritten/a",
        "blocklists/a.bin",
        "cache/snapshot.bin",
        "logs/a.log",
    ] {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "").unwrap();
    }
    let mut judged = vec![root.clone()];
    let mut folders = vec![root.clone()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            let top = path.strip_prefix(&root).unwrap().to_str().unwrap();
            if [
                "telemetry",
                "zones",
                "generations",
                "overwritten",
                "blocklists",
                "cache",
                "logs",
            ]
            .contains(&top)
            {
                continue;
            }
            if path.is_dir() {
                folders.push(path.clone());
            }
            judged.push(path);
        }
    }
    judged.sort();
    (dir, root, judged)
}

/// The walk of `root` with `lists`, on each system.
fn walked(
    root: &Path,
    lists: impl FnMut(&Path) -> std::io::Result<Vec<Entry>> + 'static,
) -> Result<(), StoreError> {
    let opened = crate::flock::directory(root).unwrap();
    walk::check(opened.as_fd(), root, &mut reads(lists))
}

/// The words of a refusal, with the path that it names.
fn refused<T: std::fmt::Debug>(found: Result<T, StoreError>) -> (PathBuf, String) {
    match found {
        Err(StoreError::Unopenable { path, problem }) => (path, problem),
        other => panic!("not refused: {other:?}"),
    }
}

/// Breaks: a deny entry counts; the search of a folder left out; the execute of a file counts.
#[test]
fn an_allow_entry_opens_by_its_rights_and_a_deny_entry_never() {
    for (right, name, file, folder) in RIGHTS {
        assert_eq!(entry(true, right).opens(false), file, "{name}, a file");
        assert_eq!(entry(true, right).opens(true), folder, "{name}, a folder");
        assert!(!entry(false, right).opens(false), "deny {name}, a file");
        assert!(!entry(false, right).opens(true), "deny {name}, a folder");
    }
    let everything = RIGHTS.iter().fold(0, |all, (right, ..)| all | right);
    assert!(!entry(false, everything).opens(true));
    assert!(!entry(true, 0).opens(true));
}

/// The check reads the list of the root, of each secret and of each name that it does not know, and
/// not of what holds no secret. Break: `pki` in the names left out.
#[test]
fn each_name_but_the_ones_with_no_secret_is_judged() {
    let (_dir, root, judged) = root();
    let read = Rc::new(RefCell::new(Vec::new()));
    let seen = Rc::clone(&read);
    walked(&root, move |path| {
        seen.borrow_mut().push(path.to_path_buf());
        Ok(vec![entry(false, READ), entry(true, 1 << 7)])
    })
    .unwrap();
    let mut read = read.take();
    read.sort();
    assert_eq!(read, judged);
    assert!(judged.len() > 25, "{judged:#?}");
}

/// The names left out are left out at the top alone: a folder of that name inside `secrets/` can
/// hold a secret. Break: the names left out at each depth.
#[test]
fn a_name_left_out_at_the_top_is_judged_below_it() {
    let (_dir, root, _) = root();
    let inner = root.join("secrets/zones");
    std::fs::create_dir(&inner).unwrap();
    let (path, _) = refused(walked(&root, opening(&inner)));
    assert_eq!(path, inner);
}

/// An entry on each judged path, one at a time, stops the take of the state root by a start and by
/// a command, and the hold of an account command. The refusal names the path and the one command
/// that repairs it, with the state root as an absolute path. Off macOS, where a test gives the
/// lists. Breaks: no check in `take_in`; none in `share_now`; the path as the caller gave it.
#[test]
fn an_entry_on_each_secret_stops_each_holder() {
    let (_dir, root, judged) = root();
    drop(testing::take(&root).unwrap());
    let cwd = std::env::current_dir().unwrap();
    let up: PathBuf = cwd.components().skip(1).map(|_| "..").collect();
    let relative = up.join(root.strip_prefix("/").unwrap());
    for open in judged {
        for take in TAKES {
            give(opening(&open));
            let (path, problem) = refusal_of(take, &relative);
            assert_eq!(path, open);
            let repair = format!("with chmod -RN {}, then run this again", root.display());
            assert!(problem.contains(&repair), "{problem}");
            let look = format!("ls -led {} shows it", open.display());
            assert!(problem.contains(&look), "{problem}");
            assert!(!problem.contains('\n'), "{problem}");
        }
    }
    // The refusal let the locks go, and with no entry each holder goes on.
    give(|_| Ok(vec![entry(false, READ)]));
    drop(testing::take(&root).unwrap());
    give(|_| Ok(Vec::new()));
    assert!(matches!(
        AuthLock::share_now(&root).unwrap(),
        Shared::Held(_)
    ));
}

/// Off macOS a take does not look at the secrets: it passes over a root and a folder that no walk
/// can list, and the same root refuses once a test gives it lists. Break: the walk runs on each
/// system.
#[cfg(not(target_os = "macos"))]
#[test]
fn off_macos_a_take_looks_at_no_secret() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (_dir, root, _) = root();
    drop(testing::take(&root).unwrap());
    let secrets = root.join("secrets");
    let mode = |mode| std::fs::set_permissions(&secrets, PermissionsExt::from_mode(mode)).unwrap();
    mode(0o000);
    let taken = testing::take(&root).map(drop);
    let held = AuthLock::share_now(&root).map(drop);
    give(|_| Ok(Vec::new()));
    let walked = Owner::take(&root).map(drop);
    mode(0o700);
    taken.unwrap();
    held.unwrap();
    assert_eq!(refused(walked).0, secrets);
}

/// A name that takes another file during each read of its list refuses, and one that changes once is
/// looked at again. Break: no second look at the name.
#[test]
fn a_name_that_changes_during_the_read_is_not_trusted() {
    let (dir, root, _) = root();
    let (key, spare) = (
        root.join("secrets/tsig/keys.toml"),
        dir.path().join("spare"),
    );
    let swaps = |most: usize| {
        let (key, spare, mut swaps) = (key.clone(), spare.clone(), 0);
        move |path: &Path| {
            if path == key && swaps < most {
                swaps += 1;
                std::fs::write(&spare, "").unwrap();
                std::fs::rename(&spare, &key).unwrap();
            }
            Ok(Vec::new())
        }
    };
    walked(&root, swaps(1)).unwrap();
    let (path, problem) = refused(walked(&root, swaps(usize::MAX)));
    assert_eq!(path, key);
    assert!(problem.starts_with("changed each time"), "{problem}");
}

/// A name that goes during the check is passed over, with the error of its list, and an error of a
/// list that stands refuses. Break: each error of a list passed over.
#[test]
fn a_name_that_goes_passes_and_a_list_that_does_not_read_refuses() {
    let (_dir, root, _) = root();
    let key = root.join("secrets/tsig/keys.toml");
    let fails = |goes: bool| {
        let key = key.clone();
        move |path: &Path| {
            if path != key {
                return Ok(Vec::new());
            }
            if goes {
                std::fs::remove_file(path).unwrap();
            }
            Err(std::io::Error::other("a fault"))
        }
    };
    let (path, problem) = refused(walked(&root, fails(false)));
    assert_eq!(path, key);
    assert!(problem.ends_with("does not read: a fault"), "{problem}");
    walked(&root, fails(true)).unwrap();
}

/// A link is not followed, and a tree deeper than the bound refuses. Break: no bound.
#[test]
fn a_link_is_passed_over_and_a_deep_tree_refuses() {
    let (dir, root, _) = root();
    std::os::unix::fs::symlink(dir.path(), root.join("link")).unwrap();
    let link = root.join("link");
    walked(&root, move |path| {
        assert!(!path.starts_with(&link), "{}", path.display());
        Ok(Vec::new())
    })
    .unwrap();
    let mut deep = root.join("deep");
    for _ in 1..DEEPEST {
        deep.push("d");
    }
    std::fs::create_dir_all(deep.parent().unwrap()).unwrap();
    walked(&root, |_| Ok(Vec::new())).unwrap();
    std::fs::create_dir(&deep).unwrap();
    assert_eq!(refused(walked(&root, |_| Ok(Vec::new()))).0, deep);
}

/// Each printed path is one argument for a shell. Break: the path as it is.
#[test]
fn a_path_with_a_space_or_a_quote_is_quoted_in_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path())
        .unwrap()
        .join("it's a root");
    std::fs::create_dir(&root).unwrap();
    let (_, problem) = refused(walked(&root, |_| Ok(vec![entry(true, READ)])));
    let quoted = root.to_str().unwrap().replace('\'', r"'\''");
    assert!(
        problem.contains(&format!("chmod -RN '{quoted}', then")),
        "{problem}"
    );
    let (path, problem) = refused::<()>(Err(walk::no_owners(
        &root,
        "the state root",
        Path::new("/Volumes/My disk"),
    )));
    assert_eq!(path, root);
    assert!(
        problem.contains("Move the state root to the internal disk, or turn the owners on")
            && problem.contains("sudo diskutil enableOwnership '/Volumes/My disk'. After that command, the account of the \
                 server must own the state root"),
        "{problem}"
    );
}

/// A folder of the state root on a volume that ignores owners stops each holder, before the check
/// reads a list below it, although the state root is on a volume that counts them. The refusal
/// names that folder, both ways out and who must own the files. A state root on such a volume
/// refuses too, before any list is read. Breaks: no look at the volume of a folder; none at that of
/// the root; the root named for the folder.
#[test]
fn a_volume_below_the_state_root_that_ignores_owners_stops_each_holder() {
    let (_dir, root, _) = root();
    drop(testing::take(&root).unwrap());
    for (mounted, what) in [
        (root.join("secrets/node"), "this folder"),
        (root.clone(), "the state root"),
    ] {
        for take in TAKES {
            let read = Rc::new(RefCell::new(Vec::new()));
            let (seen, at) = (Rc::clone(&read), mounted.clone());
            let mut given = reads(move |path| {
                seen.borrow_mut().push(path.to_path_buf());
                Ok(Vec::new())
            });
            given.volume = Box::new(move |open, path| {
                let same = rustix::fs::fstat(open).unwrap().st_ino
                    == rustix::fs::stat(path).unwrap().st_ino;
                assert!(same, "the open folder is not {}", path.display());
                Ok((path == at).then(|| PathBuf::from("/Volumes/No Owners")))
            });
            hooks::reads::give(Some(given));
            let (path, problem) = refusal_of(take, &root);
            assert_eq!(path, mounted);
            for words in [
                format!("Move {what} to the internal disk"),
                String::from("sudo diskutil enableOwnership '/Volumes/No Owners'."),
                format!("the account of the server must own {what}"),
            ] {
                assert!(problem.contains(&words), "{problem}");
            }
            let below = |path: &PathBuf| path.starts_with(&mounted) && *path != mounted;
            assert!(!read.borrow().iter().any(below), "{read:?}");
        }
    }
}

/// A folder that this process cannot list refuses with its path and the reason, also where another
/// user owns it: `/proc/1/fd` of the first process, which only root lists. Break: such a folder of
/// another user passes, as one with no secret.
#[cfg(target_os = "linux")]
#[test]
fn a_folder_of_another_user_that_does_not_list_refuses() {
    let parent = rustix::fs::open(
        "/proc/1",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let path = Path::new("/proc/1/fd");
    let judged = rustix::fs::stat(path).unwrap();
    if judged.st_uid == rustix::process::geteuid().as_raw() {
        return;
    }
    let found = walk::entered(parent.as_fd(), "fd".as_ref(), path, &judged);
    let (named, problem) = refused(found.map(drop));
    assert_eq!(named, path);
    assert!(
        problem.starts_with("does not open")
            && problem.contains("ermission denied")
            && problem.contains("the top of a volume, use a folder below the top"),
        "{problem}"
    );
}

/// A writer that puts a new key at its name three times during an account command does not stop the
/// command: the check waits a little longer before each look, by the waits that this test takes. A
/// name that never settles refuses after the last wait. Breaks: no wait; a bound of three looks; no
/// bound.
#[test]
fn an_account_command_waits_out_a_name_that_a_writer_replaces() {
    let (dir, root, _) = root();
    drop(testing::take(&root).unwrap());
    let key = root.join("secrets/tsig/keys.toml");
    for (most, waits) in [(3, PAUSES.get(..3).unwrap()), (usize::MAX, &PAUSES[..])] {
        let (at, spare, mut swaps) = (key.clone(), dir.path().join("spare"), 0);
        let mut given = reads(move |path| {
            if path == at && swaps < most {
                swaps += 1;
                std::fs::write(&spare, "").unwrap();
                std::fs::rename(&spare, &at).unwrap();
            }
            Ok(Vec::new())
        });
        let waited = Rc::new(RefCell::new(Vec::new()));
        let seen = Rc::clone(&waited);
        given.pause = Box::new(move |pause| seen.borrow_mut().push(pause));
        hooks::reads::give(Some(given));
        let held = AuthLock::share_now(&root);
        assert_eq!(*waited.borrow(), waits);
        match most {
            3 => assert!(matches!(held.unwrap(), Shared::Held(_))),
            _ => assert_eq!(refused(held).0, key),
        }
    }
    let all: std::time::Duration = PAUSES.iter().sum();
    assert!(all < std::time::Duration::from_secs(1));
}

/// The look at the key that a reader opened at `named`.
fn key_look(root: &Path, named: &Path) -> Result<KeyLook, StoreError> {
    let key = std::fs::File::open(named).unwrap();
    super::check_key(root, key.as_fd())
}

/// An open key of TLS that is in the state root is judged, also in a folder that the walk leaves
/// out and where a link from outside named it, and it passes once the list goes. A key outside the
/// state root passes with no read of a list. Break: the names left out of the walk left out here.
#[test]
fn a_configured_key_in_the_state_root_is_judged_wherever_it_is() {
    let (dir, root, _) = root();
    let key = root.join("cache/tls/key.pem");
    std::fs::create_dir(key.parent().unwrap()).unwrap();
    std::fs::write(&key, "").unwrap();
    let link = dir.path().join("key.pem");
    std::os::unix::fs::symlink(&key, &link).unwrap();

    give(opening(&key));
    walked(&root, opening(&key)).unwrap();
    for named in [&key, &link] {
        let (path, problem) = refused(key_look(&root, named));
        assert_eq!(path, key);
        let repair = format!("chmod -RN {}, then", root.display());
        assert!(problem.contains(&repair), "{problem}");
    }
    give(|_| Ok(Vec::new()));
    assert_eq!(key_look(&root, &link).unwrap(), KeyLook::Passes);

    give(|_| Err(std::io::Error::other("a fault")));
    let (_, problem) = refused(key_look(&root, &link));
    assert!(problem.ends_with("does not read: a fault"), "{problem}");
    assert!(!problem.contains("chmod"), "{problem}");

    let mut given = reads(|_| Ok(Vec::new()));
    given.volume = Box::new(|_, _| Ok(Some(PathBuf::from("/Volumes/Disk"))));
    hooks::reads::give(Some(given));
    let (path, problem) = refused(key_look(&root, &link));
    assert_eq!(path, key);
    assert!(
        problem.contains("enableOwnership /Volumes/Disk"),
        "{problem}"
    );

    let mut given = reads(|path| unreachable!("a list of {}", path.display()));
    given.volume = Box::new(|_, path| unreachable!("a volume of {}", path.display()));
    hooks::reads::give(Some(given));
    let outside = dir.path().join("outside.pem");
    std::fs::write(&outside, "").unwrap();
    assert_eq!(key_look(&root, &outside).unwrap(), KeyLook::Passes);
}

/// The look is at the open key. Where another file takes its name before the look or during it, the
/// list at the name says nothing of the open file, so the look says that it was replaced, whatever
/// that list holds. Breaks: the list at the name trusted for the open file.
#[test]
fn a_configured_key_that_another_file_replaces_is_not_judged_by_its_list() {
    let (dir, root, _) = root();
    let (name, spare) = (root.join("cache/key.pem"), dir.path().join("spare"));
    let replace = {
        let name = name.clone();
        move || {
            std::fs::write(&spare, "").unwrap();
            std::fs::rename(&spare, &name).unwrap();
        }
    };
    replace();
    let before = std::fs::File::open(&name).unwrap();
    replace();
    give(|_| Ok(Vec::new()));
    let look = super::check_key(&root, before.as_fd()).unwrap();
    assert_eq!(look, KeyLook::Replaced);

    for entries in [Vec::new(), vec![entry(true, READ)]] {
        let replace = replace.clone();
        give(move |_| {
            replace();
            Ok(entries.clone())
        });
        assert_eq!(key_look(&root, &name).unwrap(), KeyLook::Replaced);
    }
}

/// One walk waits two seconds at most for all its names, although each name settles inside its own
/// looks, and then refuses. Six names that change six times each still pass. Break: a budget for
/// each name.
#[test]
fn the_names_of_one_walk_share_the_time_of_its_waits() {
    for (changing, passes) in [(6, true), (8, false)] {
        let (dir, root, _) = root();
        let folder = root.join("secrets/node");
        for name in 0..changing {
            std::fs::write(folder.join(format!("{name}.changes")), "").unwrap();
        }
        let (spare, mut swaps) = (
            dir.path().join("spare"),
            std::collections::HashMap::<PathBuf, usize>::new(),
        );
        let mut given = reads(move |path| {
            if path.extension().is_some_and(|end| end == "changes") {
                let swapped = swaps.entry(path.to_path_buf()).or_default();
                if *swapped < PAUSES.len() {
                    *swapped += 1;
                    std::fs::write(&spare, "").unwrap();
                    std::fs::rename(&spare, path).unwrap();
                }
            }
            Ok(Vec::new())
        });
        let waited = Rc::new(RefCell::new(std::time::Duration::ZERO));
        let seen = Rc::clone(&waited);
        given.pause = Box::new(move |pause| *seen.borrow_mut() += pause);
        let opened = crate::flock::directory(&root).unwrap();
        let found = walk::check(opened.as_fd(), &root, &mut given);
        assert!(*waited.borrow() <= WAITS, "{waited:?}");
        match passes {
            true => found.unwrap(),
            false => assert!(refused(found).1.starts_with("changed each time")),
        }
    }
}

/// The holder of the lock of the prune, as a backup beside a running server, gets the refusal of a
/// start, although the owner lock is held. A state root that another folder replaced refuses before
/// a list is read. Breaks: no check; the path trusted with no look at the folder.
#[test]
fn a_backup_beside_a_server_gets_the_refusal_of_a_start() {
    let (dir, root, _) = root();
    let owner = testing::take(&root).unwrap();
    PruneLock::make(&root).unwrap();
    let held = PruneLock::share(&root).unwrap().unwrap();
    let key = root.join("secrets/node/a_password");
    give(opening(&key));
    let beside = refused(held.check_lists(&root));
    drop(owner);
    assert_eq!(beside, refusal_of(TAKES[0], &root));
    assert_eq!(beside.0, key);

    std::fs::rename(&root, dir.path().join("moved")).unwrap();
    std::fs::create_dir(&root).unwrap();
    give(|path| unreachable!("a list of {}", path.display()));
    let (path, problem) = refused(held.check_lists(&root));
    assert_eq!(path, root);
    assert!(
        problem.starts_with("is no longer the directory"),
        "{problem}"
    );
}

/// What lets another account at an archive: its volume, an entry of its list, or an error, which is
/// no entry. Break: an error of the list counts as an entry.
#[test]
fn an_archive_says_how_another_account_gets_at_it() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("it's an archive");
    let file = std::fs::File::create(&archive).unwrap();
    let found = |given| {
        hooks::reads::give(Some(given));
        super::exposed(file.as_fd(), &archive)
    };
    assert_eq!(found(reads(|_| Ok(vec![entry(false, READ)]))), []);
    assert_eq!(found(reads(opening(&archive))), [Exposed::List]);
    let fault = || Exposed::Unread(String::from("a fault"));
    assert_eq!(
        found(reads(|_| Err(std::io::Error::other("a fault")))),
        [fault()]
    );
    let mut both = reads(opening(&archive));
    both.volume = Box::new(|_, _| Ok(Some(PathBuf::from("/Volumes/Disk"))));
    let volume = Exposed::Volume(PathBuf::from("/Volumes/Disk"));
    assert_eq!(found(both), [volume, Exposed::List]);
    let mut unread = reads(|_| Ok(Vec::new()));
    unread.volume = Box::new(|_, _| Err(std::io::Error::other("a fault")));
    assert_eq!(found(unread), [fault()]);
}

/// The lists of macOS itself, which only a Mac runs.
#[cfg(target_os = "macos")]
mod on_a_mac {
    use super::*;

    fn set(path: &Path, entry: exacl::AclEntry) {
        exacl::setfacl(&[path], &[entry], None).unwrap();
    }

    fn everyone(allow: bool, rights: exacl::Perm, flags: Option<exacl::Flag>) -> exacl::AclEntry {
        match allow {
            true => exacl::AclEntry::allow_group("everyone", rights, flags),
            false => exacl::AclEntry::deny_group("everyone", rights, flags),
        }
    }

    /// An entry that lets each account read stops a start, a command and an account command, on the
    /// root, on a folder and on a key. The printed command repairs it. A deny entry passes.
    #[test]
    fn a_list_that_opens_a_secret_stops_each_holder_until_the_printed_command_ran() {
        let (_dir, root, _) = root();
        for open in ["", "secrets", "secrets/tsig/keys.toml", "state.sqlite"] {
            let open = match open {
                "" => root.clone(),
                name => root.join(name),
            };
            set(&open, everyone(false, exacl::Perm::DELETE, None));
            drop(testing::take(&root).unwrap());
            set(&open, everyone(true, exacl::Perm::READ, None));
            let (path, problem) = refused(testing::take(&root));
            assert_eq!(path, open);
            assert_eq!(refused(testing::take_existing(&root)).0, open);
            assert_eq!(refused(AuthLock::share_now(&root)).0, open);
            let (_, command) = problem.split_once("with chmod -RN ").unwrap();
            let (command, _) = command.split_once(", then").unwrap();
            let ran = std::process::Command::new("sh")
                .args(["-c", &format!("chmod -RN {command}")])
                .status()
                .unwrap();
            assert!(ran.success());
            drop(testing::take(&root).unwrap());
        }
    }

    /// A new file takes the entry of its folder that goes to the heirs, and the check finds it on
    /// the file where the folder has no list any more.
    #[test]
    fn a_list_that_a_file_inherits_is_found() {
        let (_dir, root, _) = root();
        let folder = root.join("secrets/node");
        let heirs = exacl::Flag::FILE_INHERIT | exacl::Flag::ONLY_INHERIT;
        set(&folder, everyone(true, exacl::Perm::READ, Some(heirs)));
        assert_eq!(refused(testing::take(&root)).0, folder);
        let secret = folder.join("new");
        std::fs::write(&secret, "").unwrap();
        std::fs::set_permissions(&secret, PermissionsExt::from_mode(0o600)).unwrap();
        exacl::setfacl(&[&folder], &[], None).unwrap();
        assert_eq!(refused(testing::take(&root)).0, secret);
    }

    /// The state root that `TADORU_NO_OWNERS_STATE` names, on a volume that ignores owners.
    #[test]
    #[ignore = "it needs a volume mounted with no owners"]
    fn a_volume_that_ignores_owners_is_refused() {
        let root = std::env::var_os("TADORU_NO_OWNERS_STATE").unwrap();
        let root = Path::new(&root);
        let opened = crate::flock::directory(root).unwrap();
        let (_, problem) = refused(super::super::check(opened.as_fd(), root));
        assert!(problem.contains("diskutil enableOwnership"), "{problem}");
        println!("{problem}");
    }
}
