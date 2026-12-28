//! The file of the seal key: what a start reads, the one way in which a key is made, and what stops it.

use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use state::owner::Owner;
use tadoru_core::totp::TotpSeed;

use super::super::files::hooks::When;
use super::*;

/// The syncs of a key, in their order.
const SYNCS: [Step; 4] = [
    Step::SyncSeal,
    Step::SyncAccounts,
    Step::SyncSecrets,
    Step::SyncRoot,
];

const HANG: Duration = Duration::from_secs(20);

fn directory(root: &Path) -> PathBuf {
    root.join("secrets/accounts")
}

fn file(root: &Path) -> PathBuf {
    directory(root).join(NAME)
}

fn temporary(root: &Path) -> PathBuf {
    directory(root).join(TEMPORARY)
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The two directories, as the server makes them.
fn directories(root: &Path) {
    std::fs::create_dir_all(directory(root)).unwrap();
    set_mode(&root.join("secrets"), 0o700);
    set_mode(&directory(root), 0o700);
}

fn put(root: &Path, octets: &[u8]) {
    directories(root);
    std::fs::write(file(root), octets).unwrap();
    set_mode(&file(root), 0o600);
}

/// What a start gives over `root`.
fn started(root: &Path) -> Seal {
    let seal = Seal::read_at_start(Files::new(root.to_owned()));
    seal.files.faults.clear();
    seal
}

/// `sealing` seals with the key that is in the file of `root` now and that the server holds.
fn assert_seals(root: &Path, seal: &Seal, sealing: &SealingKey) {
    let factor = state::FactorId::new([7; 16]);
    let seed = TotpSeed::new([9; TotpSeed::LEN]);
    let sealed = sealing.seal(&seed, "a", &factor).unwrap();
    let on_disk = SealKey::of_octets(&std::fs::read(file(root)).unwrap()).unwrap();
    for key in [&on_disk, &*seal.key().unwrap()] {
        let opened = key.open(&sealed, "a", &factor).unwrap();
        assert_eq!(opened.expose(), seed.expose());
    }
}

fn refused(seal: &Seal) -> NoSealingKey {
    seal.sealing().map(drop).unwrap_err()
}

/// The variable that names the state root of a child process.
const CHILD_ROOT: &str = "TADORU_TEST_SEAL_KEY_ROOT";
/// The umask of the child, in octal.
const CHILD_UMASK: &str = "TADORU_TEST_SEAL_KEY_UMASK";

/// Run the test `name` of this file in a process of its own over `root`.
fn child(name: &str, root: &Path) -> std::process::Command {
    let (_, module) = module_path!().split_once("::").unwrap();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", &format!("{module}::{name}"), "--test-threads=1"])
        .env(CHILD_ROOT, root);
    command
}

/// The first ask makes the file with 32 octets and the mode 0600, below directories of 0700, and leaves no
/// temporary file. A start alone makes nothing. Later asks and a new start give the same key.
#[test]
fn the_first_ask_makes_the_key() {
    let root = tempfile::tempdir().unwrap();
    let seal = started(root.path());
    assert!(seal.key().is_none());
    assert!(!root.path().join("secrets").exists(), "a start made it");
    let sealing = seal.sealing().unwrap();
    assert_seals(root.path(), &seal, &sealing);
    let octets = std::fs::read(file(root.path())).unwrap();
    assert_eq!(octets.len(), 32);
    assert_eq!(mode(&file(root.path())), 0o600);
    for path in [root.path().join("secrets"), directory(root.path())] {
        assert_eq!(mode(&path), 0o700);
    }
    assert!(!temporary(root.path()).exists());
    for seal in [seal, started(root.path())] {
        assert_seals(root.path(), &seal, &seal.sealing().unwrap());
        assert_eq!(std::fs::read(file(root.path())).unwrap(), octets);
    }
}

/// A process that is killed after its key is durable and before any row leaves a key that the next process
/// takes for its first seal, with not one octet changed. It proves a restart, and not a power cut. Break: make a new
/// key where no row needs the old one.
#[test]
fn a_kill_before_the_first_row_leaves_a_key_that_the_next_start_uses() {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = PathBuf::from(root);
        let owner = Owner::take(&root).unwrap();
        let _sealing = Seal::open(&owner).unwrap().sealing().unwrap();
        std::fs::write(root.join("ready"), "").unwrap();
        std::thread::sleep(HANG);
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let name = "a_kill_before_the_first_row_leaves_a_key_that_the_next_start_uses";
    let mut running = child(name, root.path()).spawn().unwrap();
    let until = std::time::Instant::now() + HANG;
    while !root.path().join("ready").exists() && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    running.kill().unwrap();
    running.wait().unwrap();
    assert!(root.path().join("ready").exists(), "the child made no key");
    let octets = std::fs::read(file(root.path())).unwrap();

    let owner = Owner::take(root.path()).unwrap();
    let seal = Seal::open(&owner).unwrap();
    assert_seals(root.path(), &seal, &seal.sealing().unwrap());
    assert_eq!(std::fs::read(file(root.path())).unwrap(), octets);
}

/// No key to seal with comes before the file, `secrets/accounts/`, `secrets/` and the state root synced, in this
/// order, and before the look at the names after them. It holds for a new key, for one that the start read, which an
/// earlier run can have left with no sync, and for one that came after the start. Each one that fails gives none,
/// and the next ask gives the same key. Breaks, each alone: give the key before the syncs; leave them out for a key
/// that the start read; leave them out for one that came later.
#[test]
fn a_key_seals_only_after_every_sync() {
    for (before, after) in [(false, false), (true, false), (false, true)] {
        let what = format!("before the start: {before}, after it: {after}");
        let begin = |root: &Path| {
            if before {
                put(root, &[5; 32]);
            }
            let seal = started(root);
            if after {
                put(root, &[5; 32]);
            }
            seal
        };
        let root = tempfile::tempdir().unwrap();
        let seal = begin(root.path());
        seal.sealing().unwrap();
        let seen = seal.files.faults.seen();
        let first = seen.iter().position(|step| *step == SYNCS[0]).expect(&what);
        assert_eq!(seen[first..first + 4], SYNCS, "{what}");
        assert_eq!(seen.last(), Some(&Step::Look), "{what}");
        assert_eq!(seen.contains(&Step::PlaceSeal), !before && !after);

        for step in SYNCS {
            let root = tempfile::tempdir().unwrap();
            let seal = begin(root.path());
            seal.files.faults.fail(step, When::Before);
            let answer = refused(&seal);
            assert!(
                matches!(answer, NoSealingKey::NotDurable(failed) if failed.step == step),
                "{what}: {answer:?}"
            );
            let octets = std::fs::read(file(root.path())).unwrap();
            seal.files.faults.clear();
            assert_seals(root.path(), &seal, &seal.sealing().unwrap());
            assert_eq!(
                std::fs::read(file(root.path())).unwrap(),
                octets,
                "{what}: {step:?}"
            );
        }
    }
}

/// Whatever the umask is, the file has 0600 and each directory that the making made has 0700. The first case has
/// the right directories already, so it shows the file alone. A umask that takes the read bit of a directory
/// stops the making before any file is there. Each case is a child process, so no other test gets its umask. Breaks,
/// each alone: take out the `fchmod` of the file; the one of a directory.
#[test]
fn the_modes_are_right_under_a_hard_umask() {
    let name = "the_modes_are_right_under_a_hard_umask";
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let umask = std::env::var(CHILD_UMASK).unwrap();
        rustix::process::umask(Mode::from_raw_mode(
            rustix::fs::RawMode::from_str_radix(&umask, 8).unwrap(),
        ));
        let made = started(Path::new(&root)).sealing();
        std::process::exit(if made.is_ok() { 0 } else { 3 });
    }
    for (umask, there, makes) in [
        ("277", true, true),
        ("277", false, true),
        ("377", false, true),
        ("777", false, false),
    ] {
        // The super-user opens a directory whatever its mode is.
        if !makes && rustix::process::geteuid().is_root() {
            continue;
        }
        let root = tempfile::tempdir().unwrap();
        if there {
            directories(root.path());
        }
        let status = child(name, root.path())
            .env(CHILD_UMASK, umask)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(if makes { 0 } else { 3 }), "{umask}");
        if makes {
            assert_eq!(mode(&file(root.path())), 0o600, "{umask}");
            assert_eq!(mode(&directory(root.path())), 0o700, "{umask}");
        }
        assert_eq!(mode(&root.path().join("secrets")) == 0o700, makes);
        // A directory that nothing can read stops the drop of the temporary root.
        set_mode(&root.path().join("secrets"), 0o700);
    }
}

/// What makes a name in the state root a key that does not read.
type Damage = fn(&Path);

/// Each file that is no key, and each directory above it that is not the server's: the start does not wait and
/// holds no key, the ask says why, nothing is made, and what is there stays. Breaks: take a file that does not read
/// for one that is not there; open it without the flag that does not wait for a pipe.
#[test]
fn a_file_that_does_not_read_is_never_replaced() {
    let cases: [(&str, SealFault, Damage); 14] = [
        ("a link", SealFault::File(SecretFault::Link), |root| {
            put(root, &[5; 32]);
            std::fs::rename(file(root), root.join("elsewhere")).unwrap();
            symlink(root.join("elsewhere"), file(root)).unwrap();
        }),
        (
            "a link to nothing",
            SealFault::File(SecretFault::Link),
            |root| {
                directories(root);
                symlink(root.join("nothing"), file(root)).unwrap();
            },
        ),
        ("a pipe", SealFault::File(SecretFault::NotAFile), |root| {
            directories(root);
            let made = std::process::Command::new("mkfifo")
                .arg(file(root))
                .status();
            assert!(made.unwrap().success());
        }),
        (
            "a directory",
            SealFault::File(SecretFault::NotAFile),
            |root| {
                directories(root);
                std::fs::create_dir(file(root)).unwrap();
            },
        ),
        (
            "a second name",
            SealFault::File(SecretFault::HardLink),
            |root| {
                put(root, &[5; 32]);
                std::fs::hard_link(file(root), root.join("elsewhere")).unwrap();
            },
        ),
        (
            "a wide mode",
            SealFault::File(SecretFault::WrongMode),
            |root| {
                put(root, &[5; 32]);
                set_mode(&file(root), 0o640);
            },
        ),
        ("no octet", SealFault::WrongLength, |root| put(root, &[])),
        ("31 octets", SealFault::WrongLength, |root| {
            put(root, &[5; 31])
        }),
        ("33 octets", SealFault::WrongLength, |root| {
            put(root, &[5; 33])
        }),
        ("zeros", SealFault::Zero, |root| put(root, &[0; 32])),
        (
            "a wide directory",
            SealFault::File(SecretFault::DirectoryWrongMode),
            |root| {
                put(root, &[5; 32]);
                set_mode(&directory(root), 0o755);
            },
        ),
        (
            "a wide directory with no key",
            SealFault::File(SecretFault::DirectoryWrongMode),
            |root| {
                directories(root);
                set_mode(&root.join("secrets"), 0o755);
            },
        ),
        (
            "a linked directory",
            SealFault::File(SecretFault::DirectoryLink),
            |root| {
                put(root, &[5; 32]);
                std::fs::rename(directory(root), root.join("elsewhere")).unwrap();
                symlink(root.join("elsewhere"), directory(root)).unwrap();
            },
        ),
        (
            "a file for a directory",
            SealFault::File(SecretFault::DirectoryNotADirectory),
            |root| {
                std::fs::write(root.join("secrets"), "").unwrap();
            },
        ),
    ];
    for (what, fault, damage) in cases {
        let root = tempfile::tempdir().unwrap();
        damage(root.path());
        let before = tree(root.path());
        let (done, ended) = std::sync::mpsc::channel();
        let path = root.path().to_owned();
        std::thread::spawn(move || {
            let seal = started(&path);
            let _ = done.send((seal.key().is_none(), refused(&seal), refused(&seal)));
        });
        let (none, first, second) = ended
            .recv_timeout(HANG)
            .unwrap_or_else(|_| panic!("{what}: the start or the ask waits"));
        assert!(none, "{what}");
        assert_eq!(first, NoSealingKey::Unread(fault), "{what}");
        assert_eq!(second, first, "{what}");
        assert_eq!(tree(root.path()), before, "{what}: something changed");
    }
}

/// Each path below `root` with its inode, its mode and its octets.
fn tree(root: &Path) -> Vec<(PathBuf, u64, u32, Option<Vec<u8>>)> {
    let mut found = Vec::new();
    let mut below = vec![root.to_owned()];
    while let Some(directory) = below.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            if metadata.is_dir() {
                below.push(path.clone());
            }
            let octets = metadata.is_file().then(|| std::fs::read(&path).unwrap());
            found.push((path, metadata.ino(), metadata.mode(), octets));
        }
    }
    found.sort();
    found
}

/// A key that another program puts in place between the look and the rename stays as it is, and it is the key.
/// Break: rename over the name.
#[test]
fn a_key_that_appears_before_the_rename_stays() {
    let root = tempfile::tempdir().unwrap();
    let seal = started(root.path());
    let path = root.path().to_owned();
    (seal.files.faults).before_step(Step::PlaceSeal, move || put(&path, &[5; 32]));
    let sealing = seal.sealing().unwrap();
    assert_eq!(std::fs::read(file(root.path())).unwrap(), [5; 32]);
    assert_seals(root.path(), &seal, &sealing);
    assert!(!temporary(root.path()).exists());
}

/// A file system that has no rename which refuses a name that exists gives no key and no file, and the reason
/// names it. Break: rename in the plain way there.
#[test]
fn no_key_is_made_without_the_exclusive_rename() {
    for code in NO_EXCLUSIVE_RENAME {
        let root = tempfile::tempdir().unwrap();
        let seal = started(root.path());
        let code = code.raw_os_error();
        (seal.files.faults).fail_with(Step::PlaceSeal, When::Before, code);
        assert_eq!(refused(&seal), NoSealingKey::NoExclusiveRename, "{code}");
        assert!(!file(root.path()).exists() && !temporary(root.path()).exists());
        assert!(seal.key().is_none());
        // Nothing was there, so another file system at this place later takes a key.
        seal.files.faults.clear();
        seal.sealing().unwrap();
    }
}

/// A step before the rename that fails leaves no file, and the next ask makes the key. A rename that gave an error
/// and took is a key. Where a look cannot tell, the answer is not known, and no other key takes the place of one
/// that then goes. Break: take the error of a rename for one that did not take.
#[test]
fn an_error_of_a_step_leaves_no_doubt_of_the_key() {
    for step in [
        Step::MakeDirectory,
        Step::Create,
        Step::Write,
        Step::SyncFile,
        Step::PlaceSeal,
    ] {
        let root = tempfile::tempdir().unwrap();
        let seal = started(root.path());
        seal.files.faults.fail(step, When::Before);
        let answer = refused(&seal);
        assert!(
            matches!(answer, NoSealingKey::Unmade(failed) if failed.step == step),
            "{answer:?}"
        );
        assert!(!file(root.path()).exists() && !temporary(root.path()).exists());
        seal.files.faults.clear();
        seal.sealing().unwrap();
    }

    let root = tempfile::tempdir().unwrap();
    let seal = started(root.path());
    seal.files.faults.fail(Step::PlaceSeal, When::After);
    assert_seals(root.path(), &seal, &seal.sealing().unwrap());

    let root = tempfile::tempdir().unwrap();
    let seal = started(root.path());
    seal.files.faults.fail(Step::PlaceSeal, When::After);
    seal.files.faults.fail(Step::Look, When::Before);
    assert!(matches!(refused(&seal), NoSealingKey::Unknown(_)));
    assert!(seal.key().is_none());
    seal.files.faults.clear();
    std::fs::remove_file(file(root.path())).unwrap();
    assert_eq!(refused(&seal), NoSealingKey::WasThere);
    assert!(!file(root.path()).exists());
}

/// A name that moves while the syncs run gives no key to seal with, because the syncs reached another place than
/// the names show: `secrets/`, `secrets/accounts/` and the file, each moved aside with an equal one in its place,
/// the directory moved aside with none, and a second name of the file. Break: look only below the descriptors that
/// are open.
#[test]
fn a_name_that_moves_during_the_syncs_gives_no_key() {
    let again = |root: &Path| put(root, &[5; 32]);
    let moves: [(&str, Damage); 5] = [
        ("secrets", |root| {
            std::fs::rename(root.join("secrets"), root.join("aside")).unwrap();
            put(root, &[5; 32]);
        }),
        ("accounts", |root| {
            std::fs::rename(directory(root), root.join("aside")).unwrap();
            put(root, &[5; 32]);
        }),
        ("accounts, and none in its place", |root| {
            std::fs::rename(directory(root), root.join("aside")).unwrap();
        }),
        ("the file", |root| {
            std::fs::rename(file(root), root.join("aside")).unwrap();
            put(root, &[5; 32]);
        }),
        ("a second name", |root| {
            std::fs::hard_link(file(root), root.join("aside")).unwrap();
        }),
    ];
    for (what, moved) in moves {
        let root = tempfile::tempdir().unwrap();
        again(root.path());
        let seal = started(root.path());
        let path = root.path().to_owned();
        (seal.files.faults).before_step(Step::SyncRoot, move || moved(&path));
        assert_eq!(refused(&seal), NoSealingKey::Moved, "{what}");
    }
}

/// A write into the file while the syncs run keeps its inode and its name, and the syncs can put its octets on the
/// disk. So no key to seal with comes where the file holds other octets by then, or none that are a key. Break:
/// look at the name of the file alone.
#[test]
fn a_file_that_is_written_during_the_syncs_gives_no_key() {
    for there in [false, true] {
        for (octets, instead) in [
            (vec![6; 32], Instead::Another),
            (vec![6; 31], Instead::Unread(SealFault::WrongLength)),
        ] {
            let root = tempfile::tempdir().unwrap();
            if there {
                put(root.path(), &[5; 32]);
            }
            let seal = started(root.path());
            let path = file(root.path());
            (seal.files.faults).before_step(Step::SyncSeal, move || {
                let inode = std::fs::metadata(&path).unwrap().ino();
                std::fs::write(&path, octets).unwrap();
                assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
            });
            let answer = refused(&seal);
            assert_eq!(answer, NoSealingKey::NotTheHeld(instead), "there: {there}");
        }
    }
}

/// A start over a path that names a pipe by then refuses and does not wait for a writer. Break: open the root with
/// no word that it must be a directory.
#[test]
fn a_pipe_in_place_of_the_root_does_not_hold_a_start() {
    let above = tempfile::tempdir().unwrap();
    let root = above.path().join("state");
    std::fs::create_dir(&root).unwrap();
    let owner = Owner::take(&root).unwrap();
    std::fs::rename(&root, above.path().join("moved")).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&root).status();
    assert!(made.unwrap().success());
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(Seal::open(&owner).map(drop).unwrap_err().step);
    });
    let step = ended.recv_timeout(HANG).expect("the start waits");
    assert_eq!(step, Step::OpenRoot);
}

/// The key goes to the state root that the server locked, also where its path names another directory by then, and
/// nothing comes to the other one. A start whose path names another one already refuses. Break: open the root by
/// its path at each ask.
#[test]
fn the_key_stays_in_the_root_that_the_server_locked() {
    let above = tempfile::tempdir().unwrap();
    let (root, moved) = (above.path().join("state"), above.path().join("moved"));
    std::fs::create_dir(&root).unwrap();
    let owner = Owner::take(&root).unwrap();
    let seal = Seal::open(&owner).unwrap();
    std::fs::rename(&root, &moved).unwrap();
    std::fs::create_dir(&root).unwrap();
    assert_seals(&moved, &seal, &seal.sealing().unwrap());
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    let refused = Seal::open(&owner).map(drop).unwrap_err();
    assert_eq!(refused.step, Step::RootMoved);
}

/// What the server does by what it holds and what the file is now. Only a server that never saw a file makes a
/// key. A key that it holds still opens seeds while its file is another one, does not read or is gone, and the log
/// says to put the file back. Breaks: one word for a file that was never there and one that did not read; let a
/// new file take the place of the key that is held.
#[test]
fn only_a_server_that_never_saw_a_file_makes_a_key() {
    let remove = |root: &Path| std::fs::remove_file(file(root)).unwrap();
    let short = SealFault::WrongLength;

    // Never there, then a file that reads, and one that does not.
    let root = tempfile::tempdir().unwrap();
    let seal = started(root.path());
    put(root.path(), &[5; 32]);
    assert_seals(root.path(), &seal, &seal.sealing().unwrap());
    let root = tempfile::tempdir().unwrap();
    let seal = started(root.path());
    put(root.path(), &[5; 3]);
    assert_eq!(refused(&seal), NoSealingKey::Unread(short));
    remove(root.path());
    assert_eq!(refused(&seal), NoSealingKey::WasThere, "it was there");

    // Did not read at the start, then gone: no new key until a restart. Then back: it is taken.
    let root = tempfile::tempdir().unwrap();
    put(root.path(), &[5; 3]);
    let seal = started(root.path());
    assert_eq!(refused(&seal), NoSealingKey::Unread(short));
    remove(root.path());
    assert_eq!(refused(&seal), NoSealingKey::WasThere);
    assert!(!file(root.path()).exists());
    put(root.path(), &[6; 32]);
    assert_seals(root.path(), &seal, &seal.sealing().unwrap());
    remove(root.path());
    started(root.path()).sealing().unwrap();

    // Held: the same file goes on, and each other one stops an enrollment alone.
    let root = tempfile::tempdir().unwrap();
    put(root.path(), &[5; 32]);
    let seal = started(root.path());
    let holds = || {
        seal.key()
            .unwrap()
            .is(&SealKey::of_octets(&[5; 32]).unwrap())
    };
    let changes: [(Damage, Instead); 3] = [
        (|root| put(root, &[6; 32]), Instead::Another),
        (
            |root| put(root, &[5; 3]),
            Instead::Unread(SealFault::WrongLength),
        ),
        (
            |root| std::fs::remove_file(file(root)).unwrap(),
            Instead::Gone,
        ),
    ];
    for (change, instead) in changes {
        change(root.path());
        let mut answer = None;
        let log = crate::secrets::tests::logged_as(settings::LogFormat::Text, || {
            answer = Some(refused(&seal));
        });
        assert_eq!(answer, Some(NoSealingKey::NotTheHeld(instead)));
        assert!(
            log.contains("ERROR") && log.contains("Put the old file back"),
            "{log}"
        );
        assert!(holds(), "{instead:?}");
        put(root.path(), &[5; 32]);
        assert_seals(root.path(), &seal, &seal.sealing().unwrap());
    }
}

/// A start removes the temporary file of a making that stopped and says so, takes nothing from it, and warns about
/// a key that does not read. No line has an octet of a file. Break: read the temporary file as the key.
#[test]
fn a_start_removes_the_temporary_file_and_warns_about_a_bad_key() {
    let root = tempfile::tempdir().unwrap();
    directories(root.path());
    std::fs::write(temporary(root.path()), [5; 32]).unwrap();
    let start = |root: &Path| {
        let mut seal = None;
        let log = crate::secrets::tests::logged_as(settings::LogFormat::Text, || {
            seal = Some(started(root));
        });
        (seal.unwrap(), log)
    };
    let (seal, log) = start(root.path());
    assert!(seal.key().is_none() && !temporary(root.path()).exists());
    assert!(log.contains("removed the temporary file"), "{log}");
    assert!(!log.contains("WARN"), "{log}");

    let mark = b"mark-of-a-key-that-is-far-too-long-for-a-key";
    put(root.path(), mark);
    let (seal, log) = start(root.path());
    assert!(seal.key().is_none());
    assert!(
        log.contains("WARN") && log.contains("wrong_length"),
        "{log}"
    );
    assert!(log.contains(PATH), "{log}");
    assert!(!log.contains("mark-of-a-key"), "{log}");
}

/// Two asks at once make one key: the task takes the second one after the first is done, and both seal with the
/// key of the file. After the stop an ask says so, and one that the task dropped is lost. Break: make the key
/// outside the task.
#[tokio::test]
async fn two_asks_at_once_make_one_key() {
    let root = tempfile::tempdir().unwrap();
    let running = crate::secrets::tests::started(root.path());
    let (reached, release) = running.files.faults.hold(Step::PlaceSeal);
    let ask = || {
        let secrets = running.secrets.clone();
        tokio::spawn(async move { secrets.sealing_key().await })
    };
    let first = ask();
    tokio::time::timeout(HANG, reached).await.unwrap().unwrap();
    let second = ask();
    // The task took the first one, so the second one alone is in the queue.
    let waits = async {
        while running.secrets.asks.capacity() == crate::secrets::WAITING {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let queued = tokio::time::timeout(HANG, waits).await;
    queued.expect("the second ask did not come");
    release.send(()).unwrap();
    let seal = running.secrets.seal.clone();
    for asked in [first, second] {
        assert_seals(root.path(), &seal, &asked.await.unwrap().unwrap());
    }
    let seen = running.files.faults.seen();
    let renames = seen.iter().filter(|step| **step == Step::PlaceSeal);
    assert_eq!(renames.count(), 1);
    assert!(running.secrets.seal_key().unwrap().is(&seal.key().unwrap()));

    let secrets = running.secrets.clone();
    running.stopper.stop().await;
    let answer = secrets.sealing_key().await.map(drop).unwrap_err();
    assert_eq!(answer, NoSealingKey::Stopping);
    let (dropping, reader) = crate::secrets::tests::dropping();
    let answer = dropping.sealing_key().await.map(drop).unwrap_err();
    assert_eq!(answer, NoSealingKey::Lost);
    drop(dropping);
    assert_eq!(reader.await.unwrap(), 1);
}

/// The removal takes the file by its name, whatever it holds: a key, a file of another length or mode, a file with
/// a second name, and a link, whose target stays. It takes the temporary file too, and answers whether a key was
/// there. The next start then makes another key. Breaks: read the file first, or follow the link.
#[test]
fn a_removal_takes_the_file_whatever_it_holds() {
    for case in ["key", "short", "mode", "linked", "link", "none", "leftover"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let kept = root.join("kept");
        directories(root);
        std::fs::write(&kept, [9; 32]).unwrap();
        match case {
            "key" => put(root, &[3; 32]),
            "short" => put(root, &[3; 5]),
            "mode" => {
                put(root, &[3; 32]);
                set_mode(&file(root), 0o644);
            }
            "linked" => std::fs::hard_link(&kept, file(root)).unwrap(),
            "link" => symlink(&kept, file(root)).unwrap(),
            "leftover" => std::fs::write(temporary(root), [3; 9]).unwrap(),
            _ => {}
        }
        let was_there = !matches!(case, "none" | "leftover");
        let owner = Owner::take(root).unwrap();
        assert_eq!(remove(&owner).unwrap(), was_there, "{case}");
        assert!(std::fs::symlink_metadata(file(root)).is_err(), "{case}");
        assert!(!temporary(root).exists(), "{case}");
        assert_eq!(std::fs::read(&kept).unwrap(), [9; 32], "{case}");
        assert!(!remove(&owner).unwrap(), "{case}: a second run");

        let seal = started(root);
        let sealing = seal.sealing().unwrap();
        assert_seals(root, &seal, &sealing);
        assert_ne!(std::fs::read(file(root)).unwrap(), [3; 32], "{case}");
    }
    let empty = tempfile::tempdir().unwrap();
    let owner = Owner::take(empty.path()).unwrap();
    assert!(!remove(&owner).unwrap(), "no directory of secrets");
}

/// A directory at the name stays, and the removal fails. A removal that a step stopped fails too, and the next one
/// ends it, with the sync also where the file went before. Break: leave the sync out where no file was there.
#[test]
fn a_removal_that_failed_ends_at_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    directories(dir.path());
    std::fs::create_dir(file(dir.path())).unwrap();
    let files = Files::new(dir.path().to_owned());
    assert_eq!(remove_of(&files).unwrap_err().step, Step::Remove);
    std::fs::remove_dir(file(dir.path())).unwrap();

    for (step, when, there) in [
        (Step::RemoveLeftover, When::Before, true),
        (Step::Remove, When::Before, true),
        (Step::Remove, When::After, false),
        (Step::SyncAccounts, When::Before, false),
        (Step::SyncRoot, When::Before, false),
    ] {
        put(dir.path(), &[3; 32]);
        files.faults.fail(step, when);
        remove_of(&files).unwrap_err();
        assert_eq!(file(dir.path()).exists(), there, "{step:?} {when:?}");
        files.faults.clear();
        assert_eq!(remove_of(&files).unwrap(), there, "{step:?} {when:?}");
        assert!(
            files.faults.seen().contains(&Step::SyncAccounts),
            "{step:?}"
        );
        files.faults.clear();
    }
}
