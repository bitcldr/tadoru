//! The key files of the signed zones through a backup and a stage: which octets the judge reads
//! and the archive seals, what stays out, and the bound before an entry is opened.

use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::backup::tests::{a_server, rewrite_with, with_listed};
use crate::backup::{Backed, SECRET_DIRECTORIES, What, manifest_of, stage, write_with};

/// A judge that takes each file that starts with `good`, and keeps what it saw.
#[derive(Default)]
struct Judge {
    seen: Vec<(String, Vec<u8>)>,
    /// What runs in the judgment of the first file.
    first: Option<Box<dyn FnOnce()>>,
}

impl Report for Judge {
    fn key_file(&mut self, zone: &str, octets: &[u8]) -> Result<(), String> {
        self.seen.push((zone.to_owned(), octets.to_vec()));
        if let Some(run) = self.first.take() {
            run();
        }
        match octets.starts_with(b"good") {
            true => Ok(()),
            false => Err(String::from("it does not read")),
        }
    }
}

fn put(root: &Path, relative: &str, octets: &[u8]) {
    let path = root.join("secrets/dnssec").join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, octets).unwrap();
}

/// A state root with a serial witness, where the archive can carry key files.
fn witnessed() -> (tempfile::TempDir, What) {
    let (dir, mut what) = a_server();
    crate::state_file::testing::witness(&what.state_root).unwrap();
    what.witness = true;
    (dir, what)
}

fn keys_in(backed: &Backed) -> Vec<&str> {
    let entries = backed.manifest.entries.iter();
    entries.filter_map(|entry| zone_of(&entry.path)).collect()
}

/// Break: another file of the directory of a zone, or an id that no zone has.
#[test]
fn only_the_key_file_of_a_zone_is_one() {
    assert_eq!(
        zone_of(Path::new("secrets/dnssec/a-1/keys.toml")),
        Some("a-1")
    );
    let long = format!("secrets/dnssec/{}/keys.toml", "a".repeat(ZONE_ID_LIMIT + 1));
    for path in [
        "secrets/dnssec",
        "secrets/dnssec/keys.toml",
        "secrets/dnssec//keys.toml",
        "secrets/dnssec/a",
        "secrets/dnssec/a/keys.toml.next",
        "secrets/dnssec/a/keys.retired-1.toml",
        "secrets/dnssec/a/keys.toml/b",
        "secrets/dnssec/a/b/keys.toml",
        "secrets/dnssec/../keys.toml",
        "secrets/dnssec/A/keys.toml",
        "secrets/DNSSEC/a/keys.toml",
        "secrets/dnssec/a/KEYS.toml",
        "secrets/tsig/a/keys.toml",
        &long,
    ] {
        assert_eq!(zone_of(Path::new(path)), None, "{path}");
    }
    assert!(SECRET_DIRECTORIES.contains(&"secrets"));
}

/// The archive carries the key file of each zone that the judge takes, sealed, with the octets that
/// it saw. The next and the retired files, a link, a directory and a file that the judge refuses
/// stay out, and the last three are named. Breaks: take each file of the directory, follow a link,
/// and seal what the judge refused.
#[test]
fn a_backup_carries_the_key_files_that_read() {
    let (dir, what) = witnessed();
    let root = &what.state_root;
    put(root, "a/keys.toml", b"good a");
    put(root, "a/keys.toml.next", b"good next");
    put(root, "a/keys.retired-1.toml", b"good retired");
    put(root, "b/keys.toml", b"bad");
    put(root, "c/keys.toml/x", b"good");
    put(root, "d/x", b"good");
    std::os::unix::fs::symlink("../a/keys.toml", root.join("secrets/dnssec/d/keys.toml")).unwrap();
    std::os::unix::fs::symlink("a", root.join("secrets/dnssec/e")).unwrap();
    put(root, "empty/keys.retired-1.toml", b"good");
    let archive = dir.path().join("backup.tar.gz");
    let mut judge = Judge::default();
    let backed = write_with(&what, &archive, &mut judge).unwrap();
    assert_eq!(keys_in(&backed), ["a"]);
    let seen: Vec<_> = judge.seen.iter().map(|(zone, _)| zone.as_str()).collect();
    assert_eq!(seen, ["a", "b"]);
    let left: Vec<_> = backed
        .keys_left_out
        .files
        .iter()
        .map(|(path, _)| path.strip_prefix(root.join("secrets/dnssec")).unwrap())
        .collect();
    let named = ["b/keys.toml", "c/keys.toml", "d/keys.toml", "e/keys.toml"];
    assert_eq!(left, named.map(Path::new));
    assert!(!backed.keys_left_out.no_witness && !backed.manifest.signing_lost());

    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let keys = staged.signing().keys;
    let [(id, StagedKey::At(path))] = keys.as_slice() else {
        panic!("{keys:?}");
    };
    assert_eq!(
        (id.as_str(), std::fs::read(path).unwrap()),
        ("a", b"good a".to_vec())
    );
    // No word of the loss in the text of an archive that lost nothing, so the fingerprint of the
    // mark of its restore is that of an older build.
    let text = serde_json::to_string(&backed.manifest).unwrap();
    assert!(!text.contains("signing"));
    let sealed = stage(&archive, "0.1.0", None).unwrap();
    assert_eq!(
        sealed.signing().keys,
        [(String::from("a"), StagedKey::Sealed)]
    );
}

/// A file of the limit goes in, and one octet more stays out before the judge, whatever its length.
/// Break: the bound after the read.
#[test]
fn a_key_file_past_the_limit_is_not_read_whole() {
    let (dir, what) = witnessed();
    let root = &what.state_root;
    let mut octets = b"good".to_vec();
    octets.resize(KEY_FILE_LIMIT, b'x');
    put(root, "a/keys.toml", &octets);
    octets.push(b'x');
    put(root, "b/keys.toml", &octets);
    std::fs::File::create(root.join("secrets/dnssec/b/huge")).unwrap();
    put(root, "c/keys.toml", b"");
    let huge = std::fs::File::options()
        .write(true)
        .open(root.join("secrets/dnssec/c/keys.toml"))
        .unwrap();
    huge.set_len(1 << 40).unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let mut judge = Judge::default();
    let backed = write_with(&what, &archive, &mut judge).unwrap();
    assert_eq!(keys_in(&backed), ["a"]);
    assert_eq!(judge.seen.len(), 1);
    assert_eq!(backed.keys_left_out.files.len(), 2);
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(matches!(
        staged.signing().keys.as_slice(),
        [(_, StagedKey::At(_))]
    ));
}

/// An entry of an archive that is longer than a sealed key file stays sealed, so a run opens no
/// more than a key file can hold. Breaks: open each entry, and name the passphrase first.
#[test]
fn an_entry_past_the_limit_stays_sealed() {
    let (dir, what) = witnessed();
    let archive = dir.path().join("backup.tar.gz");
    write_with(&what, &archive, &mut Judge::default()).unwrap();
    let [plain, crafted] = ["plain.tar.gz", "crafted.tar.gz"].map(|name| dir.path().join(name));
    let path = "secrets/dnssec/a/keys.toml";
    // It is no sealed file at all, so its open fails with an error where the run tries it.
    let long = vec![b'x'; KEY_FILE_LIMIT + SEAL_OCTETS as usize + 1];
    let sealed = |bytes: &[u8]| {
        with_listed(&archive, &plain, path, bytes);
        let mut manifest = manifest_of(&plain).unwrap();
        let entry = manifest.entries.last_mut().unwrap();
        assert_eq!(entry.path, Path::new(path));
        entry.encrypted = true;
        rewrite_with(&plain, &crafted, &manifest);
    };
    sealed(&long);
    let staged = stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
    let too_long = [(String::from("a"), StagedKey::TooLong)];
    assert_eq!(staged.signing().keys, too_long);
    // A passphrase would not help, so a run with none does not ask for one.
    let staged = stage(&crafted, "0.1.0", None).unwrap();
    assert_eq!(staged.signing().keys, too_long);
    sealed(&long[1..]);
    stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap_err();
}

/// A key file that is replaced while the backup judges it: the archive has the octets that the
/// judge saw. One that a retirement took away before a new one came is found by the second look.
/// Breaks: read the file again for the seal, and no second look.
#[test]
fn a_key_that_changes_during_the_backup_is_whole() {
    let (dir, what) = witnessed();
    let root = what.state_root.clone();
    put(&root, "a/keys.toml", b"good old");
    put(&root, "b/keys.retired-1.toml", b"good retired");
    let archive = dir.path().join("backup.tar.gz");
    let replaced = root.clone();
    let mut judge = Judge {
        first: Some(Box::new(move || put(&replaced, "a/keys.toml", b"bad new"))),
        ..Judge::default()
    };
    crate::backup::hooks::KEY_FILE_GONE.with(|hook| {
        let run = move || put(&root, "b/keys.toml", b"good again");
        *hook.borrow_mut() = Some(Box::new(run));
    });
    let backed = write_with(&what, &archive, &mut judge).unwrap();
    assert_eq!(keys_in(&backed), ["a", "b"]);
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let octets: Vec<_> = staged
        .signing()
        .keys
        .into_iter()
        .map(|(_, key)| match key {
            StagedKey::At(path) => std::fs::read(path).unwrap(),
            key => panic!("{key:?}"),
        })
        .collect();
    assert_eq!(octets, [b"good old".to_vec(), b"good again".to_vec()]);
}

/// A key file that stood when the backup copied the witness and that went away before its own copy is
/// named, because the witness can say that its zone was served signed. So it is where the whole
/// directory went, also with every other secret. With no witness it counts as a key that stands
/// here. Breaks: list the key files after the witness alone, pass over one that is gone, and count
/// the keys only where a directory of secrets still stands.
#[cfg(debug_assertions)]
#[test]
fn a_key_that_goes_away_during_the_backup_is_named() {
    let (dir, mut what) = witnessed();
    let root = what.state_root.clone();
    let archive = dir.path().join("backup.tar.gz");
    for (witness, gone) in [
        (true, "secrets/dnssec/b"),
        (true, "secrets/dnssec"),
        (true, "secrets"),
        (false, "secrets/dnssec/b"),
        (false, "secrets/dnssec"),
        (false, "secrets"),
    ] {
        what.witness = witness;
        put(&root, "b/keys.toml", b"good");
        put(&root, "c/keys.retired-1.toml", b"good");
        let (gone, at) = (root.join(gone), root.join("secrets/dnssec/b/keys.toml"));
        crate::backup::hooks::AFTER_GENERATIONS.with(|hook| {
            let run = move || std::fs::remove_dir_all(gone).unwrap();
            *hook.borrow_mut() = Some(Box::new(run));
        });
        let backed = write_with(&what, &archive, &mut Judge::default()).unwrap();
        assert!(keys_in(&backed).is_empty());
        let left = &backed.keys_left_out;
        assert_eq!(left.no_witness, !witness);
        assert_eq!(backed.manifest.signing_lost(), !witness);
        let named: Vec<_> = left.files.iter().map(|(path, _)| path).collect();
        assert_eq!(named, if witness { vec![&at] } else { Vec::new() });
    }
}

/// A secret that a stage opens is for its owner alone, whatever mode the archive gave its file.
/// Break: keep the mode of the archive.
#[test]
fn an_opened_secret_in_a_stage_is_for_its_owner_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (path, name) = (dir.path().join("keys.toml"), Path::new("secrets/a"));
    crate::backup::seal_bytes(b"good a", &path, &[7; 32], name).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    crate::backup::open_sealed(&path, &[7; 32], name).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"good a");
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
}

/// With no copy of the serial witness, no key file goes in, also one that reads, and the archive
/// says so in an entry, which a build that does not know it refuses. A node with no key file, or
/// with no directory for one, says nothing. Breaks: seal the keys all the same, leave the word out,
/// and take each node with no witness for one that signed.
#[test]
fn no_key_goes_in_without_the_witness() {
    let (dir, mut what) = witnessed();
    what.witness = false;
    let archive = dir.path().join("backup.tar.gz");
    for directory in ["secrets", "secrets/dnssec/a"] {
        std::fs::create_dir_all(what.state_root.join(directory)).unwrap();
        let backed = write_with(&what, &archive, &mut Judge::default()).unwrap();
        assert_eq!(backed.keys_left_out, KeysLeftOut::default());
        assert!(!backed.manifest.signing_lost());
    }
    for octets in [&b"good"[..], b"bad"] {
        put(&what.state_root, "a/keys.toml", octets);
        let mut judge = Judge::default();
        let backed = write_with(&what, &archive, &mut judge).unwrap();
        assert!(keys_in(&backed).is_empty() && judge.seen.is_empty());
        assert!(backed.keys_left_out.no_witness && backed.manifest.signing_lost());
        let entry = Path::new("parts/signing-lost");
        assert!(
            backed
                .manifest
                .entries
                .iter()
                .any(|found| found.path == entry)
        );
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        assert!(staged.manifest.signing_lost() && staged.signing().lost);
    }
}

/// A link at `secrets` that comes after the walk of a backup leads to no key file outside the state
/// root: none is judged or sealed, and the archive says what it lacks.
/// Break: open `secrets/dnssec` by its path.
#[test]
fn a_link_at_the_secrets_gives_no_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let (root, outside) = (dir.path().join("state"), dir.path().join("outside"));
    std::fs::create_dir(&root).unwrap();
    put(&outside, "a-1/keys.toml", b"good MARKER");
    std::os::unix::fs::symlink(outside.join("secrets"), root.join("secrets")).unwrap();
    let held = opened(rustix::fs::CWD, &root).unwrap().unwrap();
    let mut judge = Judge::default();
    let left = carried(
        (&held, &root),
        (true, BTreeSet::new()),
        &mut judge,
        &mut |relative, _| panic!("sealed {}", relative.display()),
    )
    .unwrap();
    assert!(judge.seen.is_empty());
    assert_eq!(left.files.len(), 1, "{left:?}");
    assert_eq!(left.files[0].0, root.join("secrets/dnssec"));
}
