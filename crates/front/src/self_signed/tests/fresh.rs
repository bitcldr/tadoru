//! The new directories that a make puts in place by a rename: the names that a start takes for
//! ones that a stopped make left, what it removes, and a make whose new directory a start removed.

use super::*;

/// Only `.<name>.<digits>-<digits>.new` is a new directory of `name`. Break: a looser match, so a
/// start removes another entry of the state root or of `pki/`.
#[test]
fn only_the_name_of_a_new_directory_reads_as_one() {
    for (entry, fresh) in [
        (".pki.12-0.new", true),
        (".pki.1-340.new", true),
        (".pki.12-0.new.new", false),
        (".pki.-0.new", false),
        (".pki.12-.new", false),
        (".pki.12.new", false),
        (".pki.1a-0.new", false),
        ("pki.12-0.new", false),
        (".pki.12-0", false),
        (".pkix.12-0.new", false),
        (".self-signed.12-0.new", false),
        (".current.tmp", false),
        ("pki", false),
    ] {
        assert_eq!(is_fresh_of(entry, "pki"), fresh, "{entry}");
    }
    assert!(is_fresh_of(".self-signed.7-1.new", "self-signed"));
    assert!(!is_fresh_of(".self-signed.7-1.new", "transfer-client"));
}

/// A start removes each empty new directory that a stopped make left, of `pki/` in the state root
/// and of its own store in `pki/`, and keeps one that holds an entry, a file or a link of such a
/// name, and the new directory of another store. Break: no removal at the start, or one that
/// removes what is not an empty directory of its own.
#[test]
fn a_start_removes_the_empty_new_directories_that_a_stop_left() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    commit(&store, 1, &key, A);
    drop(store);
    let pki = root.path().join("pki");
    let outside = tempfile::tempdir().unwrap();
    for gone in [".pki.1-0.new", ".pki.2-5.new"] {
        std::fs::create_dir(root.path().join(gone)).unwrap();
    }
    std::fs::create_dir(pki.join(".self-signed.3-0.new")).unwrap();
    std::fs::create_dir(root.path().join(".pki.4-0.new")).unwrap();
    std::fs::write(root.path().join(".pki.4-0.new").join("kept"), "kept").unwrap();
    std::fs::write(root.path().join(".pki.5-0.new"), "a file").unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join(".pki.6-0.new")).unwrap();
    std::fs::create_dir(pki.join(".transfer-client.7-0.new")).unwrap();
    let (_store, opened) = Store::open(root.path()).unwrap();
    assert_eq!(opened.serving.unwrap().serial, serial(A));
    let names = |dir: &Path| {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with('.'))
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        names(root.path()),
        [".pki.4-0.new", ".pki.5-0.new", ".pki.6-0.new"]
    );
    assert_eq!(names(&pki), [".transfer-client.7-0.new"]);
    assert!(outside.path().exists());
}

/// A make whose new directory a start removed before its mode was set looks again and makes
/// another, and the store opens whole. Break: no second look, so the make fails.
#[test]
fn a_make_whose_new_directory_went_makes_another() {
    let root = tempfile::tempdir().unwrap();
    let faults = Faults::default();
    let (reached, release) = faults.pause(Step::MakeDirectory);
    let (store, _) = Store::open_with_faults(root.path(), LOCK_BOUND, faults).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let making = {
        let store = store.clone();
        std::thread::spawn(move || {
            let (key, chain) = pair(&key, A);
            store.write(store.stamp(1).unwrap(), &key, &chain)
        })
    };
    reached.recv_timeout(AT_MOST).unwrap();
    let left: Vec<PathBuf> = std::fs::read_dir(root.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(left.len(), 1, "{left:?}");
    std::fs::remove_dir(&left[0]).unwrap();
    release.send(()).unwrap();
    let pending = joined(making).unwrap();
    store.commit(&pending).unwrap();
    assert_eq!(mode(&root.path().join("pki")), 0o700);
    let (_again, opened) = Store::open(root.path()).unwrap();
    assert_eq!(opened.serving.unwrap().serial, serial(A));
}

/// A `pki/` that another maker put in place while this make set the mode of its own new one stays:
/// the rename into place replaces nothing, the new one goes, and the store opens in that `pki/`,
/// whether it is empty or holds the entry of another store. Break: a plain rename, which puts the
/// new directory over an empty `pki/` and fails over one that holds an entry.
#[test]
fn a_pki_that_another_maker_put_in_place_first_stays() {
    use std::os::unix::fs::MetadataExt as _;
    for marked in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let faults = Faults::default();
        let (reached, release) = faults.pause(Step::MakeDirectory);
        let (store, _) = Store::open_with_faults(root.path(), LOCK_BOUND, faults).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let making = {
            let store = store.clone();
            std::thread::spawn(move || {
                let (key, chain) = pair(&key, A);
                store.write(store.stamp(1).unwrap(), &key, &chain)
            })
        };
        reached.recv_timeout(AT_MOST).unwrap();
        let pki = root.path().join("pki");
        std::fs::create_dir(&pki).unwrap();
        std::fs::set_permissions(&pki, std::fs::Permissions::from_mode(0o700)).unwrap();
        if marked {
            std::fs::write(pki.join("marker"), "another store").unwrap();
        }
        let first = std::fs::metadata(&pki).unwrap().ino();
        release.send(()).unwrap();
        let pending = joined(making).unwrap();
        store.commit(&pending).unwrap();
        assert_eq!(
            std::fs::metadata(&pki).unwrap().ino(),
            first,
            "marked: {marked}"
        );
        if marked {
            assert_eq!(
                std::fs::read_to_string(pki.join("marker")).unwrap(),
                "another store"
            );
        }
        let hidden: Vec<String> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with('.'))
            .collect();
        assert!(hidden.is_empty(), "marked: {marked}: {hidden:?}");
        let (_again, opened) = Store::open(root.path()).unwrap();
        assert_eq!(
            opened.serving.unwrap().serial,
            serial(A),
            "marked: {marked}"
        );
    }
}
