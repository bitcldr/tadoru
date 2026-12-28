//! The key of the second factors in an archive: what a backup leaves out and what it refuses, the order of its copies,
//! and the names that no archive has.

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use tadoru_core::UnixSeconds;
use tadoru_core::totp::{TotpSeed, TotpStep};

use super::super::server_secrets::NO_PASSPHRASE;
use super::super::tests::{a_server, placed, with_listed};
use super::super::*;
use super::*;
use crate::{SealKey, SealingKey};

const SEED: [u8; TotpSeed::LEN] = *b"THE SEED OF ALICE ()";
const KEY: [u8; SealKey::LEN] = *b"THE KEY OF THE SECOND FACTORS ()";

/// [`a_server`] with no secret, and a passphrase that costs little.
fn node() -> (tempfile::TempDir, What, PathBuf) {
    let cheap = mac::Cost {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };
    mac::WRITE_COST.with(|cost| cost.set(Some(cheap)));
    let (dir, what) = a_server();
    std::fs::remove_dir_all(what.state_root.join("secrets")).unwrap();
    let archive = dir.path().join("backup.tar.gz");
    (dir, what, archive)
}

fn put(root: &Path, relative: &str, octets: &[u8]) {
    let file = root.join(relative);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, octets).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// What the first enrollment of `name` does: the key file first, and then the row that needs it.
fn enrolls(root: &Path, name: &str) {
    if !root.join(SEAL_KEY_FILE).exists() {
        put(root, SEAL_KEY_FILE, &KEY);
    }
    let key = SealKey::of_octets(&KEY).unwrap();
    let store = crate::state_file::testing::command_store(root).unwrap();
    let by = tadoru_core::Acting::cli("test", "test");
    let at = UnixSeconds::new(1);
    let account = store
        .create_account(
            name,
            tadoru_core::Role::Viewer,
            None,
            None,
            crate::Vouch::Host,
            &by,
            at,
        )
        .unwrap()
        .unwrap()
        .id;
    let id = crate::FactorId::new([7; 16]);
    let factor = crate::SecondFactor {
        id,
        sealed: SealingKey::of_durable(Arc::new(key))
            .seal(&TotpSeed::new(SEED), &account, &id)
            .unwrap(),
        confirmed_at: Some(UnixSeconds::new(1)),
        last_step: TotpStep::new(0),
        created_at: UnixSeconds::new(1),
    };
    crate::auth::put_second_factor(&store, &account, &factor).unwrap();
}

fn staged(what: &What, archive: &Path) -> Staged {
    stage(archive, "0.1.0", what.passphrase.as_ref()).unwrap()
}

/// The octets of all files of an archive, unpacked.
fn unpacked(archive: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let file = std::fs::File::open(archive).unwrap();
    let mut reading = tar::Archive::new(flate2::read::GzDecoder::new(file));
    let mut found = Vec::new();
    for entry in reading.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().into_owned();
        let mut octets = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut octets).unwrap();
        found.push((path, octets));
    }
    found
}

fn holds(octets: &[u8], part: &[u8]) -> bool {
    octets.windows(part.len()).any(|window| window == part)
}

/// A backup with no passphrase works beside the key alone, with its temporary file or without. The archive has neither
/// file, no octet of the key and no seed in the clear, and the backup says that the key stayed out. The control: with
/// one more secret, whatever its name, the same backup is refused by that name. Breaks: refuse for the key; pass over
/// all of `secrets/accounts/`; say nothing.
#[test]
fn a_backup_with_no_passphrase_leaves_the_key_out() {
    let (_dir, mut what, archive) = node();
    what.passphrase = None;
    let root = what.state_root.clone();
    put(&root, TEMPORARY, &KEY);
    assert_eq!(write(&what, &archive).unwrap().seal_key_left_out, None);
    enrolls(&root, "alice");
    let backed = write(&what, &archive).unwrap();
    assert_eq!(backed.seal_key_left_out, Some(root.join(SEAL_KEY_FILE)));
    let files = unpacked(&archive);
    assert!(
        files
            .iter()
            .any(|(path, _)| path.ends_with("parts/auth.sqlite"))
    );
    for (path, octets) in &files {
        let path = path.display();
        assert!(!path.to_string().contains("secrets"), "{path}");
        assert!(!holds(octets, &KEY) && !holds(octets, &SEED), "{path}");
    }
    drop(staged(&what, &archive));
    std::fs::remove_file(&archive).unwrap();

    for more in [
        "secrets/accounts/seal.key.old",
        "secrets/accounts/Seal.key",
        "secrets/accounts/seal.key.tmp",
        "secrets/seal.key",
        "secrets/tsig/key",
    ] {
        put(&root, more, b"MARKER");
        let words = write(&what, &archive).expect_err(more).to_string();
        assert!(
            words.contains(NO_PASSPHRASE) && words.contains(more),
            "{words}"
        );
        assert!(!archive.exists());
        std::fs::remove_file(root.join(more)).unwrap();
    }
    // The exact name, and no regular file: a link to the key, and a directory with a file.
    let key = root.join(SEAL_KEY_FILE);
    std::fs::rename(&key, root.join("moved")).unwrap();
    std::os::unix::fs::symlink(root.join("moved"), &key).unwrap();
    let words = write(&what, &archive).expect_err("a link").to_string();
    assert!(words.contains(SEAL_KEY_FILE), "{words}");
    std::fs::remove_file(&key).unwrap();
    put(&root, "secrets/accounts/seal.key/below", b"MARKER");
    let words = write(&what, &archive).expect_err("below").to_string();
    assert!(words.contains(SEAL_KEY_FILE), "{words}");
}

/// A first enrollment that comes while the backup runs, after the copy of the accounts: with a passphrase, each seed that
/// the archive has opens with the key that it has. With none, the second look sees the key, and the archive says that it
/// stayed out. The control enrolls before the backup. Break: take the word of the first look
/// alone.
#[test]
fn a_first_enrollment_in_the_middle_of_a_backup_gives_seeds_that_open() {
    for before in [true, false] {
        for sealed in [true, false] {
            let (_dir, mut what, archive) = node();
            if !sealed {
                what.passphrase = None;
            }
            let root = what.state_root.clone();
            if before {
                enrolls(&root, "alice");
            }
            let at = root.clone();
            hooks::AFTER_DATABASES.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || enrolls(&at, "bob")));
            });
            let backed = write(&what, &archive).unwrap();
            let left_out = (!sealed).then(|| root.join(SEAL_KEY_FILE));
            assert_eq!(backed.seal_key_left_out, left_out, "{before} {sealed}");

            let staged = staged(&what, &archive);
            let factors = factors_of(&staged.accounts().unwrap());
            assert_eq!(factors.len(), usize::from(before), "{before} {sealed}");
            let key = staged.seal_key().map(|file| std::fs::read(file).unwrap());
            assert_eq!(key.is_some(), sealed, "{before} {sealed}");
            if let Some(key) = key {
                let key = SealKey::of_octets(&key).unwrap();
                assert!(factors.iter().all(|factor| factor.opens(Some(&key))));
            }
        }
    }
}

/// A first enrollment that comes after the walk of the secrets found no key: the accounts were copied before, so the
/// archive has no seed with no key. Break: copy the accounts after the secrets.
#[test]
fn an_enrollment_after_the_walk_of_the_secrets_is_in_no_archive() {
    let (_dir, what, archive) = node();
    let root = what.state_root.clone();
    put(&root, "secrets/tsig/key", b"another secret");
    let at = root.clone();
    let mut enrolled = false;
    hooks::READING.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_: &Path| {
            if !std::mem::replace(&mut enrolled, true) {
                enrolls(&at, "alice");
            }
        }));
    });
    let backed = write(&what, &archive);
    hooks::READING.with(|hook| *hook.borrow_mut() = None);
    backed.unwrap();
    assert!(root.join(SEAL_KEY_FILE).exists());
    let staged = staged(&what, &archive);
    assert_eq!(staged.seal_key(), None);
    assert!(factors_of(&staged.accounts().unwrap()).is_empty());
}

fn factors_of(accounts: &Path) -> Vec<crate::auth::second_factor::SealedFactor> {
    let connection = rusqlite::Connection::open(accounts).unwrap();
    crate::auth::second_factor::all_on(&connection).unwrap()
}

/// With a passphrase the key goes in sealed, and its temporary file does not go in at all. Break: carry the temporary
/// file.
#[test]
fn an_archive_with_a_passphrase_has_the_key_and_not_its_temporary_file() {
    let (_dir, what, archive) = node();
    enrolls(&what.state_root, "alice");
    put(&what.state_root, TEMPORARY, &KEY);
    let backed = write(&what, &archive).unwrap();
    assert_eq!(backed.seal_key_left_out, None);
    let entries: Vec<_> = (backed.manifest.entries.iter())
        .filter(|entry| entry.path.starts_with("secrets"))
        .map(|entry| (entry.path.clone(), entry.encrypted))
        .collect();
    assert_eq!(entries, [(PathBuf::from(SEAL_KEY_FILE), true)]);
    for (path, octets) in unpacked(&archive) {
        assert!(!holds(&octets, &KEY), "{}", path.display());
    }
    assert_eq!(
        std::fs::read(staged(&what, &archive).seal_key().unwrap()).unwrap(),
        KEY
    );
}

/// No archive takes a name of the key for something else. The exact name passes this check, and so does another name
/// beside it. Break: leave the check out of the entries of an archive.
#[test]
fn an_archive_with_another_form_of_the_name_is_refused() {
    let (dir, what, archive) = node();
    write(&what, &archive).unwrap();
    for (name, why) in [
        (TEMPORARY, Some(UNCOMMITTED_REFUSAL)),
        (
            "secrets/accounts/.seal.key.tmp/below",
            Some(UNCOMMITTED_REFUSAL),
        ),
        ("secrets/accounts/.Seal.key.tmp", Some(UNCOMMITTED_REFUSAL)),
        ("secrets/accounts", Some(DIRECTORY_REFUSAL)),
        ("secrets/accounts/seal.key/below", Some(BELOW_REFUSAL)),
        ("secrets/accounts/SEAL.key", Some(CASE_REFUSAL)),
        ("secrets/accounts/\u{17f}eal.key", Some(CASE_REFUSAL)),
        ("secrets/Accounts/seal.key", Some(CASE_REFUSAL)),
        ("secrets/Accounts", Some(CASE_REFUSAL)),
        (SEAL_KEY_FILE, None),
        ("secrets/accounts/other.key", None),
        ("secrets/tsig/seal.key", None),
        ("generations/1/accounts/Seal.key", None),
    ] {
        assert_eq!(refused_in_an_archive(Path::new(name)), why, "{name}");
        let Some(why) = why else { continue };
        let crafted = dir.path().join("crafted.tar.gz");
        with_listed(&archive, &crafted, name, b"planted");
        let words = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .map(drop)
            .expect_err(name)
            .to_string();
        // The check of letters outside ASCII comes first, and refuses that name with its own words.
        let why = if name.is_ascii() {
            why
        } else {
            "outside ASCII"
        };
        assert!(words.contains(why), "{name}: {words}");
    }
}

/// The exact name is no pass by itself: a directory there, also an empty one, and a file with a second name refuse a
/// backup with no passphrase, for the key and for its temporary file. The second name here lies in a generation, which
/// an archive carries as it is. The look before the copies and the one after them each refuse, with no archive left.
/// The control: the same names with one regular file each pass. Breaks: ask only for the type; walk into the
/// directory; leave the count of the names to the first look.
#[test]
fn a_backup_with_no_passphrase_passes_over_a_file_with_one_name_alone() {
    for name in [SEAL_KEY_FILE, TEMPORARY] {
        for second in [false, true] {
            for late in [false, true] {
                let (_dir, mut what, archive) = node();
                what.passphrase = None;
                let root = what.state_root.clone();
                put(&root, name, &KEY);
                write(&what, &archive).unwrap();
                std::fs::remove_file(&archive).unwrap();
                let file = root.join(name);
                let odd = move || match second {
                    true => {
                        let other = root.join("generations/1/other");
                        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
                        std::fs::hard_link(&file, other).unwrap();
                    }
                    false => {
                        std::fs::remove_file(&file).unwrap();
                        std::fs::create_dir(&file).unwrap();
                    }
                };
                match late {
                    false => odd(),
                    true => hooks::AFTER_DATABASES.with(|hook| {
                        *hook.borrow_mut() = Some(Box::new(odd));
                    }),
                }
                let words = write(&what, &archive).expect_err(name).to_string();
                let why = if late {
                    "while the backup ran"
                } else {
                    NO_PASSPHRASE
                };
                assert!(
                    words.contains(why) && words.contains(name),
                    "{name} {second} {late}: {words}"
                );
                assert!(!archive.exists(), "{name} {second} {late}");
            }
        }
    }
}

/// Where a directory that folds names lists the key, its directory or both in another spelling, the preview and the
/// restore still leave the key, and say nothing of it. The hook stands for the folding: the look finds what the listing
/// names. One spelling has a character that a folding directory leaves out, so no rule of letters finds it. A pipe
/// beside the key stops nothing, as beside one with the exact name. A second name of the key in its directory stays then
/// too, and one in another directory goes, with that directory. The control, with no hook: the same entries are other
/// files, and go. Breaks: compare the names alone in the sweep, in the look for blockers, in the preview of the files or
/// in the one of the directories; keep each entry with the inode of the key; take one of two matches for a stray file.
#[test]
fn the_key_stays_where_the_listing_spells_its_path_in_another_way() {
    for listed in [
        "secrets/accounts/Seal.key",
        "secrets/accounts/seal\u{200d}.key",
        "secrets/Accounts/seal.key",
        "secrets/ACCOUNTS/\u{17f}eal.\u{212a}ey",
    ] {
        for folds in [true, false] {
            let (_dir, what, archive) = node();
            let root = &what.state_root;
            put(root, "secrets/tsig/key", b"another secret");
            write(&what, &archive).unwrap();
            put(root, listed, &KEY);
            if !folds && root.join(SEAL_KEY_FILE).exists() {
                // The disk of this test folds case, and has no entry for the control.
                continue;
            }
            let (file, second) = (root.join(listed), root.join("secrets/old/key"));
            let own = file.parent().unwrap();
            // Only a directory that the archive does not carry can be stopped by a pipe.
            let goes = !folds && !own.ends_with("accounts");
            let (beside, pipe) = (own.join("beside"), own.join("pipe"));
            let exact = file.ends_with("seal.key");
            if !exact {
                std::fs::hard_link(&file, &beside).unwrap();
            }
            let made = std::process::Command::new("mkfifo").arg(&pipe).status();
            assert!(made.unwrap().success());
            std::fs::create_dir(second.parent().unwrap()).unwrap();
            std::fs::hard_link(&file, &second).unwrap();
            hooks::SEAL_KEY_AT.with(|at| at.set(folds.then_some(listed)));
            let staged = staged(&what, &archive);
            let pinned = PinnedRoot::open(root).unwrap();
            let blockers = sweep_blockers(&staged, &pinned).unwrap();
            assert_eq!(blockers.len(), usize::from(goes), "{listed}: {blockers:?}");
            if goes {
                std::fs::remove_file(&pipe).unwrap();
            }
            let files = would_remove(&staged, root).unwrap();
            let directories = would_remove_directories(&staged, root).unwrap();
            let ran = placed(&staged, root);
            hooks::SEAL_KEY_AT.with(|at| at.set(None));
            ran.unwrap();

            assert_eq!(files.contains(&file), !folds, "{listed}: {files:?}");
            assert_eq!(
                files.contains(&beside),
                !folds && !exact,
                "{listed}: {files:?}"
            );
            assert!(files.contains(&second), "{listed}: {files:?}");
            assert_eq!(
                directories.iter().any(|at| at == own),
                goes,
                "{listed}: {directories:?}"
            );
            assert_eq!(
                std::fs::read(&file).ok(),
                folds.then(|| KEY.to_vec()),
                "{listed}"
            );
            assert_eq!(beside.exists(), folds && !exact, "{listed}");
            assert_eq!(own.exists(), !goes, "{listed}");
            assert!(!second.parent().unwrap().exists(), "{listed}");
            assert!(root.join("secrets/tsig/key").exists(), "{listed}");
        }
    }
}

/// The exact name wins. A second name of the key beside it, in another case, is an ordinary file: it is in the preview
/// and goes, also where the archive replaces the key, so no copy of the old key stays. Break: ask for the inode with the
/// exact name there.
#[test]
fn a_second_name_beside_the_exact_one_goes() {
    for replaces in [true, false] {
        let (_dir, what, archive) = node();
        let root = &what.state_root;
        put(root, "secrets/tsig/key", b"another secret");
        if replaces {
            enrolls(root, "alice");
        }
        write(&what, &archive).unwrap();
        let old = [9; SealKey::LEN];
        put(root, SEAL_KEY_FILE, &old);
        let (key, second) = (
            root.join(SEAL_KEY_FILE),
            root.join("secrets/accounts/Seal.key"),
        );
        if second.exists() {
            // The disk of this test folds case, and has one entry for both names.
            continue;
        }
        std::fs::hard_link(&key, &second).unwrap();
        let staged = staged(&what, &archive);
        assert_eq!(
            would_remove(&staged, root).unwrap(),
            std::slice::from_ref(&second)
        );
        placed(&staged, root).unwrap();
        assert!(!second.exists());
        let wanted = if replaces { KEY } else { old };
        assert_eq!(std::fs::read(&key).unwrap(), wanted, "{replaces}");
    }
}

/// Of the directory of the key, a run that takes over names each entry by itself, once, however deep the file in it lies.
/// The key is not in the answer, also where the listing spells it and its directory in another way, for which the hook
/// stands. Breaks: name the entry of `secrets/`; go on in a directory that has its name in the answer; compare the names
/// alone.
#[test]
fn a_takeover_names_each_entry_beside_the_key() {
    for listed in [
        SEAL_KEY_FILE,
        "secrets/accounts/Seal.key",
        "secrets/Accounts/Seal.key",
    ] {
        let (_dir, mut what, archive) = node();
        what.passphrase = None;
        write(&what, &archive).unwrap();
        let root = &what.state_root;
        put(root, listed, &KEY);
        let own = root.join(listed).parent().unwrap().to_path_buf();
        for file in ["old/a", "old/deep/b", "notes"] {
            put(&own, file, &KEY);
        }
        for file in ["secrets/tsig/a", "secrets/tsig/b"] {
            put(root, file, &KEY);
        }
        hooks::SEAL_KEY_AT.with(|at| at.set(Some(listed)));
        let pinned = PinnedRoot::open(root).unwrap();
        let left = takeover::secrets_left(&staged(&what, &archive), &pinned);
        hooks::SEAL_KEY_AT.with(|at| at.set(None));
        // By the canonical path, which a directory that folds case takes too.
        let named = ["accounts/notes", "accounts/old", "tsig"];
        let named = named.map(|name| root.join("secrets").join(name));
        assert_eq!(left.unwrap(), named, "{listed}");
    }
}
