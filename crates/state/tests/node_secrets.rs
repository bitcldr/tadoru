//! The backup and the restore of the secrets of a node: `secrets/node/` and `pki/self-signed/`.
//! Neither exists in use yet, so these tests hold what the
//! backup does with them before the code that writes them lands.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tadoru_core::Revision;

use state::backup::{Carry, PinnedRoot, What, put_in_place, stage, write};

const PASSWORD: &str = "the-pkcs12-password-zq7";
const KEY: &str = "-----BEGIN PRIVATE KEY-----zq7selfsignedkey";
const CHAIN: &str = "-----BEGIN CERTIFICATE-----zq7selfsignedchain";

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn put(root: &Path, relative: &str, text: &str, file_mode: u32) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    // Directories wide open, so a restore that leaves an existing one alone is seen.
    for directory in path.parent().unwrap().ancestors() {
        if directory == root {
            break;
        }
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(file_mode)).unwrap();
}

/// A state root with a generation, the databases, and the files that `which` names.
fn server(files: &[(&str, &str)]) -> (tempfile::TempDir, What) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    put(
        &root,
        "generations/1/server.toml",
        "max_retries = 4\n",
        0o640,
    );
    put(&root, "generations/current", "1", 0o600);
    for (relative, text) in files {
        put(&root, relative, text, 0o644);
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

const NODE: (&str, &str) = ("secrets/node/tls_pkcs12_password", PASSWORD);
const SELF_SIGNED: [(&str, &str); 3] = [
    ("pki/self-signed/7/key.pem", KEY),
    ("pki/self-signed/7/chain.pem", CHAIN),
    ("pki/self-signed/current", "7 zq7currentmarker"),
];

fn both() -> Vec<(&'static str, &'static str)> {
    let mut files = vec![NODE];
    files.extend(SELF_SIGNED);
    files
}

/// The whole decompressed tar stream of `archive`: headers, manifest and every entry.
fn stream(archive: &Path) -> Vec<u8> {
    use std::io::Read;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(archive).unwrap())
        .read_to_end(&mut bytes)
        .unwrap();
    bytes
}

/// Every file under `secrets/` and `pki/` of `root`, with its mode and its content.
fn secrets_of(root: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
    fn walk(root: &Path, at: &Path, out: &mut Vec<(PathBuf, u32, Vec<u8>)>) {
        let Ok(entries) = std::fs::read_dir(root.join(at)) else {
            return;
        };
        for entry in entries {
            let relative = at.join(entry.unwrap().file_name());
            if root.join(&relative).is_dir() {
                walk(root, &relative, out);
            } else {
                let bytes = std::fs::read(root.join(&relative)).unwrap();
                out.push((relative.clone(), mode(&root.join(&relative)), bytes));
            }
        }
    }
    let mut out = Vec::new();
    for top in ["secrets", "pki"] {
        walk(root, Path::new(top), &mut out);
    }
    out.sort();
    out
}

/// An archive carries both, as sealed entries, and no byte of either is in it in the clear.
/// Break: take `pki` or `secrets` out of `SECRET_DIRECTORIES`: the entries are missing or plain.
#[test]
fn an_archive_carries_both_encrypted() {
    let (dir, what) = server(&both());
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();

    let everything = stream(&archive);
    for (relative, text) in both() {
        let entry = backed
            .manifest
            .entries
            .iter()
            .find(|entry| entry.path == Path::new(relative))
            .unwrap_or_else(|| panic!("{relative} is not in the archive"));
        assert!(entry.encrypted, "{relative} is marked plain");
        // Every marker is long, so a chance match in the sealed bytes cannot happen.
        assert!(
            !everything
                .windows(text.len())
                .any(|window| window == text.as_bytes()),
            "{relative} is in the archive in the clear"
        );
    }
}

/// A backup with no passphrase is refused once either exists, and the refusal writes no archive.
/// Break: let a missing passphrase through for `secrets/node/` or `pki/self-signed/`.
#[test]
fn a_backup_with_no_passphrase_is_refused_once_either_exists() {
    let alone: [(&str, Vec<(&str, &str)>); 2] = [
        ("secrets/node", vec![NODE]),
        ("pki/self-signed", SELF_SIGNED.to_vec()),
    ];
    for (name, files) in alone {
        let (dir, mut what) = server(&files);
        what.passphrase = None;
        let archive = dir.path().join("backup.tar.gz");
        let error = write(&what, &archive).expect_err(name);
        assert!(error.to_string().contains("passphrase"), "{name}: {error}");
        assert!(!archive.exists(), "{name}: an archive was left");
    }

    // With neither, a backup with no passphrase works, as before.
    let (dir, mut what) = server(&[]);
    what.passphrase = None;
    write(&what, &dir.path().join("backup.tar.gz")).unwrap();
}

fn wiped(what: &What) -> PinnedRoot {
    std::fs::remove_dir_all(&what.state_root).unwrap();
    std::fs::create_dir_all(&what.state_root).unwrap();
    PinnedRoot::open(&what.state_root).unwrap()
}

/// A restore with the passphrase puts both back as themselves, files at 0600 in directories at
/// 0700, whatever the modes were before. The sources are at 0644 in directories at 0755, and the
/// second run restores over a root that still holds them there, with no wipe.
/// Breaks, each alone: take the `fchmod` out of `put_file`, so a file keeps 0600 only by its
/// creation and the umask decides the rest; and take the repair of an existing directory out of
/// `restored_directory`, so a directory at 0755 stays there.
#[test]
fn a_restore_puts_them_back_with_their_modes() {
    for wipe in [true, false] {
        let (dir, what) = server(&both());
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let pinned = if wipe {
            wiped(&what)
        } else {
            for (relative, _) in both() {
                assert_eq!(mode(&what.state_root.join(relative)), 0o644, "{relative}");
            }
            assert_eq!(mode(&what.state_root.join("secrets/node")), 0o755);
            PinnedRoot::open(&what.state_root).unwrap()
        };

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        assert!(staged.sealed.is_empty());
        put_in_place(&staged, &pinned).unwrap();

        let root: PathBuf = what.state_root.clone();
        for (relative, text) in both() {
            assert_eq!(
                std::fs::read_to_string(root.join(relative)).unwrap(),
                text,
                "wipe {wipe}"
            );
            assert_eq!(mode(&root.join(relative)), 0o600, "wipe {wipe}: {relative}");
        }
        for directory in [
            "secrets",
            "secrets/node",
            "pki",
            "pki/self-signed",
            "pki/self-signed/7",
        ] {
            assert_eq!(
                mode(&root.join(directory)),
                0o700,
                "wipe {wipe}: {directory}"
            );
        }
    }
}

/// A restore without the passphrase leaves both sealed in the archive and writes neither, and the
/// secret files that the node already has stay as they are, with their own content. A wrong
/// passphrase is refused at the stage, and the secrets of the root are the same after it.
/// Break: write a sealed entry as it stands, delete the secrets of a root that the archive could
/// not open, or accept any passphrase.
#[test]
fn a_restore_puts_them_back_only_with_the_passphrase() {
    let (dir, what) = server(&both());
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let pinned = wiped(&what);
    // The node's own secrets, which are not the ones of the archive.
    put(
        &what.state_root,
        "secrets/node/tls_pkcs12_password",
        "the own password of this node",
        0o600,
    );
    put(
        &what.state_root,
        "pki/self-signed/9/key.pem",
        "the own key of this node",
        0o600,
    );
    let own = secrets_of(&what.state_root);
    assert_eq!(own.len(), 2);

    let staged = stage(&archive, "0.1.0", None).unwrap();
    let mut left = staged.sealed.clone();
    left.sort();
    // The accounts of the state file are sealed too.
    let mut expected: Vec<PathBuf> = both().iter().map(|(path, _)| PathBuf::from(path)).collect();
    expected.push(state::backup::accounts_entry());
    expected.sort();
    assert_eq!(left, expected);
    put_in_place(&staged, &pinned).unwrap();
    assert_eq!(
        secrets_of(&what.state_root),
        own,
        "a restore without the passphrase changed the secrets of the node"
    );

    let wrong = tadoru_core::Secret::new("not the passphrase");
    let error = stage(&archive, "0.1.0", Some(&wrong)).expect_err("that does not open it");
    assert!(error.to_string().contains("passphrase"), "{error}");
    assert_eq!(secrets_of(&what.state_root), own, "a refused stage wrote");
}

/// The ledger of the state file of `state_root`, made as a start makes it where none stands.
fn ledger(state_root: &std::path::Path) -> state::ControlStore {
    let mut opened = state::state_file::open_at_start(state_root, &mut |_| {}).unwrap();
    opened.control().unwrap()
}
