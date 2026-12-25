//! The keys of the signed zones over a backup and a restore: an archive that names another path
//! there than a key file is refused, and the keys of the node stay through a restore that owns
//! `secrets/`. The paths of `zones/` are refused with them.

use super::*;
use std::path::PathBuf;

use crate::backup::left::{Left, Why, left_at};
use crate::backup::tests::{a_server, placed, with_listed, with_unlisted};
use crate::backup::{
    PinnedRoot, owned_names, stage, sweep_blockers, takeover, would_remove,
    would_remove_directories, write,
};

/// The directory of these keys and every path below it, in any case, and no name beside it.
#[test]
fn the_directory_of_the_keys_is_known_in_any_case() {
    for path in [
        "secrets/dnssec",
        "secrets/dnssec/a/keys.toml",
        "secrets/DNSSEC/a",
        "Secrets/dnssec",
        "./secrets/dnssec",
    ] {
        assert_eq!(holds(Path::new(path)), path != "./secrets/dnssec", "{path}");
    }
    for path in [
        "secrets",
        "secrets/dnssecs/a",
        "secretsx/dnssec",
        "secrets/tsig/dnssec",
        "generations/secrets/dnssec",
        "/secrets/dnssec",
        "",
    ] {
        assert!(!holds(Path::new(path)), "{path}");
    }
}

/// An archive that lists and holds a path of the keys of the signed zones that no backup writes, or
/// a file of a zone, in any case, is refused with the words of its rule. The control: a zone of a
/// generation stages. Breaks: leave out the test of the keys, or that of `zones`, in the check of
/// the paths.
#[test]
fn an_archive_with_a_key_or_a_file_of_a_zone_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    let of_a_zone = "is a file of the zones of the node";
    for (path, words) in [
        ("secrets/dnssec/a/keys.toml.next", REFUSAL),
        ("secrets/dnssec/a/keys.retired-1.toml", REFUSAL),
        ("secrets/dnssec/A/keys.toml", REFUSAL),
        ("secrets/DNSSEC/a/keys.toml", REFUSAL),
        ("secrets/dnssec", REFUSAL),
        ("zones/a/signed.zone", of_a_zone),
        ("ZONES/a/signed.next", of_a_zone),
        ("zones/a/journal", of_a_zone),
    ] {
        with_listed(&archive, &crafted, path, b"planted\n");
        let refused = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .expect_err(path)
            .to_string();
        assert!(refused.contains(words), "{path}: {refused}");
    }
    with_listed(
        &archive,
        &crafted,
        "generations/1/zones/a/records.zone",
        b"; a zone\n",
    );
    stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
}

/// The names under the keys of the node in [`with_keys`], relative to the state root.
const KEYS: [&str; 2] = ["secrets/dnssec/a/keys.toml", "secrets/dnssec/b/keys.toml"];

/// The octets of each file of [`KEYS`] under `root`.
fn octets(root: &Path) -> Vec<Vec<u8>> {
    KEYS.iter()
        .map(|key| std::fs::read(root.join(key)).unwrap())
        .collect()
}

/// Put the files of [`KEYS`] under `root`, an empty directory beside them and a link.
fn with_keys(root: &Path) {
    for key in KEYS {
        let path = root.join(key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, key).unwrap();
    }
    std::fs::create_dir(root.join("secrets/dnssec/empty")).unwrap();
    std::os::unix::fs::symlink("a", root.join("secrets/dnssec/link")).unwrap();
}

/// A backup with no judge writes no key of a signed zone. A restore whose archive carries a TSIG
/// key owns `secrets/`: it removes the other files there and keeps the keys, their directories and
/// the link beside them, and neither the preview, the blockers, the look of a takeover nor
/// `left_at` says otherwise. Breaks: leave the test of the keys out of the backup,
/// `would_remove_directories`, the blockers, the sweep of a directory or the takeover, each alone.
#[test]
fn a_restore_that_owns_the_secrets_keeps_the_keys_of_the_node() {
    let (dir, what) = a_server();
    let root = &what.state_root;
    with_keys(root);
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let listed = |start: &str| {
        let mut entries = backed.manifest.entries.iter();
        entries.any(|entry| entry.path.starts_with(start))
    };
    assert!(listed("secrets/tsig") && !listed("secrets/dnssec"));

    let other = root.join("secrets/tsig/other");
    std::fs::write(&other, "a key that the archive lacks").unwrap();
    let before = octets(root);
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(owned_names(&staged).contains(&"secrets"));
    assert_eq!(
        would_remove(&staged, root).unwrap().as_slice(),
        std::slice::from_ref(&other)
    );
    let going = would_remove_directories(&staged, root).unwrap();
    assert!(going.is_empty(), "{going:?}");
    let pinned = PinnedRoot::open(root).unwrap();
    assert!(sweep_blockers(&staged, &pinned).unwrap().is_empty());
    assert!(takeover::secrets_left(&staged, &pinned).unwrap().is_empty());
    let decides = Left::Unknown(Why::SideEffect);
    assert_eq!(left_at(&staged, &pinned, Path::new(KEYS[0])), decides);

    placed(&staged, root).unwrap();
    assert!(!other.exists());
    assert_eq!(octets(root), before);
    assert!(root.join("secrets/dnssec/empty").is_dir());
    assert!(root.join("secrets/dnssec/link").is_symlink());
}

/// A staged archive whose one secret is a key of a signed zone owns no directory of the secrets and
/// places nothing of it: each secret of the node stays. The test takes the entry of another secret
/// out of a staged manifest. Breaks: leave the test of the keys
/// out of `owned_names`, `owned_directories` or `placed`, each alone.
#[test]
fn a_key_of_a_signed_zone_alone_owns_no_secret_of_the_node() {
    let (dir, what) = a_server();
    let root = &what.state_root;
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let mut staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let entries = &mut staged.manifest.entries;
    let tsig = entries
        .iter()
        .position(|entry| entry.path.starts_with("secrets"))
        .unwrap();
    entries[tsig].path = PathBuf::from(KEYS[0]);
    let node = ["secrets/tsig/key", "secrets/node/a", "pki/a", "cluster/a"];
    for path in node {
        std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        std::fs::write(root.join(path), path).unwrap();
    }
    assert_eq!(owned_names(&staged), ["generations"]);
    assert!(would_remove(&staged, root).unwrap().is_empty());
    placed(&staged, root).unwrap();
    for path in node {
        assert_eq!(std::fs::read(root.join(path)).unwrap(), path.as_bytes());
    }
    assert!(!root.join("secrets/dnssec").exists());
}

/// An entry there that the archive holds and its manifest does not list gets the words of the keys
/// too, and one of `zones/` those of the zones, as the listed ones do. Break: leave either test out
/// of the walk of what was unpacked.
#[test]
fn an_unlisted_entry_of_a_key_or_a_zone_is_refused_with_the_same_words() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    for (path, words) in [
        ("secrets/dnssec/a/keys.toml", REFUSAL),
        ("secrets/DNSSEC/a/keys.toml", REFUSAL),
        ("secrets/dnssec", REFUSAL),
        ("zones/a/signed.zone", "is a file of the zones of the node"),
        ("ZONES/a/journal", "is a file of the zones of the node"),
    ] {
        with_unlisted(&archive, &crafted, |writing| {
            let mut header = tar::Header::new_gnu();
            header.set_size(8);
            header.set_mode(0o640);
            header.set_cksum();
            let path = Path::new("state").join(path);
            writing
                .append_data(&mut header, path, &b"planted\n"[..])
                .unwrap();
        });
        let refused = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .expect_err(path)
            .to_string();
        assert!(refused.contains(words), "{path}: {refused}");
    }
}

/// The names under `root/relative`, with the octets of each file, at any depth.
fn tree_of(root: &Path, relative: &str) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let mut found = Vec::new();
    let mut waiting = vec![root.join(relative)];
    while let Some(next) = waiting.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_symlink() || path.is_file() {
                found.push((path.clone(), std::fs::read(&path).ok()));
            } else {
                found.push((path.clone(), None));
                waiting.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The directory of the keys is known by what it is on the disk. Where `secrets/` folds case, a
/// look for `dnssec` finds a directory that the listing spells `dn\u{17f}sec`, with a long s that no
/// fold of ASCII takes for an s: the hook of the look stands for that. The preview, the blockers, the
/// takeover, `left_at`, the sweep and the backup leave it as it is, and the stale TSIG key goes.
/// Break: compare the name of the listing in place of the device and the inode.
#[test]
fn the_keys_stay_where_the_listing_spells_their_directory_in_another_way() {
    const LISTED: &str = "dn\u{17f}sec";
    let (dir, what) = a_server();
    let root = &what.state_root;
    let archive = dir.path().join("backup.tar.gz");
    with_keys(root);
    let secrets = root.join("secrets");
    std::fs::rename(secrets.join("dnssec"), secrets.join(LISTED)).unwrap();
    let relative = format!("secrets/{LISTED}");
    let before = tree_of(root, &relative);
    crate::backup::hooks::KEYS_NAME.with(|name| name.set(Some(LISTED)));

    let backed = write(&what, &archive).unwrap();
    let mut entries = backed.manifest.entries.iter();
    assert!(!entries.any(|entry| entry.path.starts_with(&relative)));
    let other = root.join("secrets/tsig/other");
    std::fs::write(&other, "a key that the archive lacks").unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert_eq!(
        would_remove(&staged, root).unwrap().as_slice(),
        std::slice::from_ref(&other)
    );
    assert!(would_remove_directories(&staged, root).unwrap().is_empty());
    let pinned = PinnedRoot::open(root).unwrap();
    assert!(sweep_blockers(&staged, &pinned).unwrap().is_empty());
    let left = takeover::secrets_left(&staged, &pinned).unwrap();
    assert!(left.is_empty(), "{left:?}");
    let key = Path::new(&relative).join("a/keys.toml");
    assert_eq!(
        left_at(&staged, &pinned, &key),
        Left::Unknown(Why::SideEffect)
    );
    placed(&staged, root).unwrap();
    crate::backup::hooks::KEYS_NAME.with(|name| name.set(None));
    assert!(!other.exists());
    assert_eq!(tree_of(root, &relative), before);
}

/// The control on the disk of the test: a directory `DNSSEC` is the directory of the keys where the
/// file system folds case, and stays. Where it does not, it is another directory, which no part of
/// the server reads, and the restore that owns `secrets/` removes it as any other, while
/// `secrets/dnssec` beside it stays. Breaks: fold the name in the sweep, or in `left_at`.
#[test]
fn another_directory_in_upper_case_is_swept_where_the_disk_tells_them_apart() {
    let (dir, what) = a_server();
    let root = &what.state_root;
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let upper = root.join("secrets/DNSSEC");
    std::fs::create_dir_all(&upper).unwrap();
    std::fs::write(upper.join("a"), "a file").unwrap();
    let folds = root.join("secrets/dnssec").exists();
    if !folds {
        with_keys(root);
    }
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let removing = would_remove(&staged, root).unwrap();
    assert_eq!(removing.contains(&upper.join("a")), !folds);
    let pinned = PinnedRoot::open(root).unwrap();
    let left = left_at(&staged, &pinned, Path::new("secrets/DNSSEC/a"));
    assert_eq!(left == Left::Removed, !folds, "{left:?}");
    placed(&staged, root).unwrap();
    assert_eq!(upper.exists(), folds);
    if !folds {
        assert_eq!(octets(root), KEYS.map(|key| key.as_bytes().to_vec()));
    }
}

/// A directory of the keys that this user cannot open stops no part of a backup, a preview, a
/// takeover or a restore. The backup alone tries it, for the key files, and names it as left out.
/// Break: leave out what is below it only after the walk of it, in any of them.
#[test]
fn a_directory_of_the_keys_that_does_not_open_stops_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (dir, what) = a_server();
    let root = &what.state_root;
    with_keys(root);
    let keys = root.join("secrets/dnssec");
    let mode = |mode| {
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o000);
    let archive = dir.path().join("backup.tar.gz");
    let ran = || -> Result<Vec<PathBuf>, crate::StoreError> {
        write(&what, &archive)?;
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref())?;
        let pinned = PinnedRoot::open(root)?;
        let mut found = would_remove(&staged, root)?;
        found.extend(would_remove_directories(&staged, root)?);
        found.extend(sweep_blockers(&staged, &pinned)?);
        found.extend(takeover::secrets_left(&staged, &pinned)?);
        placed(&staged, root)?;
        Ok(found)
    };
    let found = ran();
    mode(0o700);
    assert_eq!(found.unwrap(), Vec::<PathBuf>::new());
    assert_eq!(octets(root), KEYS.map(|key| key.as_bytes().to_vec()));
}

/// The takeover names each entry of `secrets/` that would stay, and never `secrets/` as a whole nor
/// the directory of the keys, so a person who moves what it names moves no key. Once they are gone,
/// it names nothing. Break: name the directory `secrets/`.
#[test]
fn a_takeover_names_what_to_move_and_never_the_keys() {
    let (dir, what) = a_server();
    let root = &what.state_root;
    let archive = dir.path().join("backup.tar.gz");
    std::fs::remove_dir_all(root.join("secrets")).unwrap();
    write(&what, &archive).unwrap();
    with_keys(root);
    for path in ["secrets/node/deep/a", "secrets/node/b", "secrets/tsig/key"] {
        std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        std::fs::write(root.join(path), path).unwrap();
    }
    std::fs::create_dir(root.join("secrets/void")).unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let pinned = PinnedRoot::open(root).unwrap();
    let named = [root.join("secrets/node"), root.join("secrets/tsig")];
    assert_eq!(takeover::secrets_left(&staged, &pinned).unwrap(), named);
    for path in &named {
        std::fs::remove_dir_all(path).unwrap();
    }
    let left = takeover::secrets_left(&staged, &pinned).unwrap();
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(octets(root), KEYS.map(|key| key.as_bytes().to_vec()));
}

/// A directory of keys that comes to its place after the look of the restore stays, where none stood
/// and where another one stood: the hook moves it there while the sweep is still in the
/// generations. Break: the device and the inode alone, without the exact path.
#[test]
fn keys_that_come_after_the_look_stay() {
    use crate::backup::hooks::LISTED;
    for stood in [false, true] {
        let (dir, what) = a_server();
        let root = what.state_root.clone();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let saved = dir.path().join("saved");
        with_keys(&root);
        let place = root.join("secrets/dnssec");
        std::fs::rename(&place, &saved).unwrap();
        if stood {
            std::fs::create_dir(&place).unwrap();
            std::fs::write(place.join("old"), "an old key").unwrap();
        }
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let mut waits = Some((saved, dir.path().join("old")));
        LISTED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |at: &Path| {
                if at != Path::new("generations") {
                    return;
                }
                let Some((saved, old)) = waits.take() else {
                    return;
                };
                if place.exists() {
                    std::fs::rename(&place, old).unwrap();
                }
                std::fs::rename(saved, &place).unwrap();
            }));
        });
        placed(&staged, &root).unwrap();
        LISTED.with(|hook| *hook.borrow_mut() = None);
        assert_eq!(
            octets(&root),
            KEYS.map(|key| key.as_bytes().to_vec()),
            "{stood}"
        );
        assert_eq!(dir.path().join("old").exists(), stood);
    }
}

/// The directory of the keys changes its name with the directory beside it between the look at that
/// name and its open, in each walk. No walk reads or deletes a key there, and the other directory
/// stays too, under the name of the keys. Breaks: leave the second look out of the sweep, the
/// blockers, the walks by the path or the takeover, each alone, or look for the directory again
/// between the blockers and the sweep.
#[test]
fn keys_that_change_their_name_before_the_open_stay() {
    use crate::backup::hooks::JUDGED;
    type Walk = fn(&crate::backup::Staged, &crate::backup::What, &Path) -> Vec<PathBuf>;
    let walks: [(&str, usize, Walk); 7] = [
        ("the blockers", 0, |staged, what, _| {
            sweep_blockers(staged, &PinnedRoot::open(&what.state_root).unwrap()).unwrap()
        }),
        ("the blockers of the restore", 0, |staged, what, _| {
            placed(staged, &what.state_root).unwrap();
            Vec::new()
        }),
        ("the sweep", 1, |staged, what, _| {
            placed(staged, &what.state_root).unwrap();
            Vec::new()
        }),
        ("the files of the preview", 0, |staged, what, _| {
            would_remove(staged, &what.state_root).unwrap()
        }),
        ("the directories of the preview", 0, |staged, what, _| {
            would_remove_directories(staged, &what.state_root).unwrap()
        }),
        ("the takeover", 0, |staged, what, _| {
            takeover::secrets_left(staged, &PinnedRoot::open(&what.state_root).unwrap()).unwrap()
        }),
        ("the backup", 1, |_, what, dir| {
            let backed = write(what, &dir.join("again.tar.gz")).unwrap();
            let entries = backed.manifest.entries.into_iter().map(|entry| entry.path);
            entries
                .filter(|path| path.starts_with("secrets/beside"))
                .collect()
        }),
    ];
    for (walk, after, run) in walks {
        let (dir, what) = a_server();
        let root = what.state_root.clone();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        with_keys(&root);
        let (keys, beside) = (root.join("secrets/dnssec"), root.join("secrets/beside"));
        std::fs::create_dir(&beside).unwrap();
        std::fs::write(beside.join("a"), "a file").unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let mut left = after;
        let (from, to, by) = (keys.clone(), beside.clone(), root.join("swap"));
        let mut done = false;
        JUDGED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |at: &Path| {
                if at != Path::new("secrets/beside") || done {
                    return;
                }
                if left > 0 {
                    left -= 1;
                    return;
                }
                done = true;
                std::fs::rename(&from, &by).unwrap();
                std::fs::rename(&to, &from).unwrap();
                std::fs::rename(&by, &to).unwrap();
            }));
        });
        let found = run(&staged, &what, dir.path());
        JUDGED.with(|hook| *hook.borrow_mut() = None);
        assert_eq!(found, Vec::<PathBuf>::new(), "{walk}");
        for (key, name) in KEYS.iter().zip(["a", "b"]) {
            let now = std::fs::read(beside.join(name).join("keys.toml"));
            assert_eq!(now.unwrap(), key.as_bytes(), "{walk}");
        }
        assert_eq!(std::fs::read(keys.join("a")).unwrap(), b"a file", "{walk}");
    }
}

/// A file at the path of the directory of the keys stays, and its second name elsewhere is an
/// ordinary secret: the sweep removes it, and a takeover names it. Break: take a file for the
/// directory by its device and inode.
#[test]
fn a_second_name_of_a_file_at_the_path_of_the_keys_is_no_key() {
    let (dir, what) = a_server();
    let root = &what.state_root;
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let (place, other) = (
        root.join("secrets/dnssec"),
        root.join("secrets/tsig/old.key"),
    );
    std::fs::write(&place, "a file").unwrap();
    std::fs::hard_link(&place, &other).unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    placed(&staged, root).unwrap();
    assert!(!other.exists());
    assert_eq!(std::fs::read(&place).unwrap(), b"a file");

    let empty = dir.path().join("empty.tar.gz");
    let secrets = root.join("secrets");
    std::fs::rename(&secrets, dir.path().join("aside")).unwrap();
    write(&what, &empty).unwrap();
    std::fs::rename(dir.path().join("aside"), &secrets).unwrap();
    std::fs::remove_file(root.join("secrets/tsig/key")).unwrap();
    std::fs::hard_link(&place, &other).unwrap();
    let staged = stage(&empty, "0.1.0", what.passphrase.as_ref()).unwrap();
    let pinned = PinnedRoot::open(root).unwrap();
    let left = takeover::secrets_left(&staged, &pinned).unwrap();
    assert_eq!(left, [root.join("secrets/tsig")]);
}
