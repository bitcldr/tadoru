//! The backup and the restore of the TSIG key file, `secrets/tsig/keys.toml`. It is held to the
//! rules of `secrets/node/`: a backup with no passphrase refuses, one with a passphrase seals it,
//! and a restore puts it back with its mode. The file is written by hand, not by `front`, which
//! depends on `state`: the backup reads only the bytes and the path, and the restore sets the mode
//! from the path, so a file of the right shape is enough.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tadoru_core::Revision;

use state::backup::{Carry, PinnedRoot, What, put_in_place, stage, write};

const FILE: &str = "secrets/tsig/keys.toml";
const MARKER: &str = "zq7tsigsecretoctetsmarker";
const TEXT: &str = "# secrets/tsig/keys.toml: written by the server.\n\
    [[key]]\nname = \"xfer.example.\"\nalgorithm = \"hmac-sha256\"\n\
    secret = \"zq7tsigsecretoctetsmarker\"\n";

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Writes `text` at `relative` with `file_mode`, and every directory above it with `dir_mode`.
fn put(root: &Path, relative: &str, text: &str, file_mode: u32, dir_mode: u32) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    for directory in path.parent().unwrap().ancestors() {
        if directory == root {
            break;
        }
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(dir_mode)).unwrap();
    }
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(file_mode)).unwrap();
}

/// A state root with a generation, the databases, and the key file at the given modes.
fn server(with_file: bool, file_mode: u32, dir_mode: u32) -> (tempfile::TempDir, What) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    put(
        &root,
        "generations/1/server.toml",
        "max_retries = 4\n",
        0o640,
        0o755,
    );
    put(&root, "generations/current", "1", 0o600, 0o755);
    if with_file {
        put(&root, FILE, TEXT, file_mode, dir_mode);
    }
    drop(ledger(&root));
    state::prune_lock::PruneLock::make(&root).unwrap();
    let what = What {
        carry: Carry::Everything,
        state_root: root,
        telemetry: false,
        passphrase: Some(tadoru_core::Secret::new("a long enough passphrase")),
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    (dir, what)
}

fn stream(archive: &Path) -> Vec<u8> {
    use std::io::Read;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(archive).unwrap())
        .read_to_end(&mut bytes)
        .unwrap();
    bytes
}

fn wiped(what: &What) -> PinnedRoot {
    std::fs::remove_dir_all(&what.state_root).unwrap();
    std::fs::create_dir_all(&what.state_root).unwrap();
    PinnedRoot::open(&what.state_root).unwrap()
}

/// The key file is a sealed entry, and no byte of its secret is in the archive in the clear.
/// Break: take `secrets` out of `SECRET_DIRECTORIES`: the entry is not in the archive at all.
#[test]
fn an_archive_carries_the_key_file_encrypted() {
    let (dir, what) = server(true, 0o600, 0o700);
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let entry = backed
        .manifest
        .entries
        .iter()
        .find(|entry| entry.path == Path::new(FILE))
        .expect("the key file is not in the archive");
    assert!(entry.encrypted, "the key file is marked plain");
    assert!(
        !stream(&archive)
            .windows(MARKER.len())
            .any(|window| window == MARKER.as_bytes()),
        "the secret is in the archive in the clear"
    );
}

/// A backup with no passphrase is refused once the file exists, and writes no archive. With no
/// key file it works, as before.
/// Break: let a missing passphrase through for `secrets/`.
#[test]
fn a_backup_with_no_passphrase_is_refused() {
    let (dir, mut what) = server(true, 0o600, 0o700);
    what.passphrase = None;
    let archive = dir.path().join("backup.tar.gz");
    let error = write(&what, &archive).expect_err("no passphrase");
    assert!(error.to_string().contains("passphrase"), "{error}");
    assert!(!archive.exists(), "an archive was left");

    let (dir, mut what) = server(false, 0, 0);
    what.passphrase = None;
    write(&what, &dir.path().join("backup.tar.gz")).unwrap();
}

/// A restore with the passphrase puts the file back as itself at 0600 in directories at 0700,
/// whatever the modes were before: the real file (0600, 0700) and a loose one (0644, 0755), each
/// into a wiped root and over a root that still holds it.
/// Breaks, each alone: give a secret path the mode of a configuration file (0640), by dropping
/// `in_secret_directory` from the mode choice of `put_file`; take the repair of an existing
/// directory out of `restored_directory`.
#[test]
fn a_restore_puts_it_back_with_its_mode() {
    for (file_mode, dir_mode) in [(0o600, 0o700), (0o644, 0o755)] {
        for wipe in [true, false] {
            let (dir, what) = server(true, file_mode, dir_mode);
            let archive = dir.path().join("backup.tar.gz");
            write(&what, &archive).unwrap();
            let pinned = if wipe {
                wiped(&what)
            } else {
                PinnedRoot::open(&what.state_root).unwrap()
            };
            let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
            assert!(staged.sealed.is_empty());
            put_in_place(&staged, &pinned).unwrap();

            let root: PathBuf = what.state_root.clone();
            let label = format!("wipe {wipe}, from {file_mode:o}");
            assert_eq!(
                std::fs::read_to_string(root.join(FILE)).unwrap(),
                TEXT,
                "{label}"
            );
            assert_eq!(mode(&root.join(FILE)), 0o600, "{label}");
            for directory in ["secrets", "secrets/tsig"] {
                assert_eq!(mode(&root.join(directory)), 0o700, "{label}: {directory}");
            }
        }
    }
}

/// A restore without the passphrase leaves the file sealed and writes nothing over the key file
/// that the node has. A wrong passphrase is refused at the stage.
/// Break: write a sealed entry as it stands, or accept any passphrase.
#[test]
fn a_restore_needs_the_passphrase() {
    let (dir, what) = server(true, 0o600, 0o700);
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let pinned = wiped(&what);
    put(
        &what.state_root,
        FILE,
        "the own file of this node\n",
        0o600,
        0o700,
    );

    let staged = stage(&archive, "0.1.0", None).unwrap();
    // The accounts of the state file are sealed too.
    assert_eq!(
        staged.sealed,
        vec![state::backup::accounts_entry(), PathBuf::from(FILE)]
    );
    put_in_place(&staged, &pinned).unwrap();
    let own = || std::fs::read_to_string(what.state_root.join(FILE)).unwrap();
    assert_eq!(own(), "the own file of this node\n");

    let wrong = tadoru_core::Secret::new("not the passphrase");
    let error = stage(&archive, "0.1.0", Some(&wrong)).expect_err("that does not open it");
    assert!(error.to_string().contains("passphrase"), "{error}");
    assert_eq!(own(), "the own file of this node\n");
}

/// The ledger of the state file of `state_root`, made as a start makes it where none stands.
fn ledger(state_root: &std::path::Path) -> state::ControlStore {
    let mut opened = state::state_file::open_at_start(state_root, &mut |_| {}).unwrap();
    opened.control().unwrap()
}
