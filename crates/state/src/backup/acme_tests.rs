//! A backup copies the ACME store, `pki/acme/`, in tries: it keeps a try where each file is the
//! published file that its name named at the read, and where `current` names a certificate whose
//! three files the try holds. A writer here writes as `acme::Store` does: each file through a
//! temporary file and a rename, a new certificate whole before the rename of `current`, then a
//! prune.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Write as _;
use std::sync::{Arc, Mutex};

use rand::{Rng as _, SeedableRng as _};

use super::acme::hooks::{self, Point};
use super::tests::{a_server, placed};
use super::*;

/// Where the store is, in the archive.
const STORE: &str = "pki/acme";

/// The temporary file that `file_io::atomic::write_bytes` writes beside `at`, by its name.
fn temporary_of(at: &Path, count: u64) -> PathBuf {
    let name = at.file_name().unwrap().to_string_lossy();
    at.with_file_name(format!(".{name}.{}.{count}.tmp", std::process::id()))
}

/// Write `bytes` at `at` as the writer of the store does: a temporary file, then a rename.
fn atomic(at: &Path, bytes: &[u8]) {
    let temporary = temporary_of(at, 0);
    std::fs::write(&temporary, bytes).unwrap();
    std::fs::rename(&temporary, at).unwrap();
}

/// A whole certificate directory `serial` of the store, by the writer.
fn certificate(store: &Path, serial: &str) {
    let directory = store.join("certificates").join(serial);
    std::fs::create_dir_all(&directory).unwrap();
    for file in ["chain.pem", "key.pem", "order.toml"] {
        atomic(&directory.join(file), format!("{file} {serial}").as_bytes());
    }
}

/// Renew to `serial`, as a renewal of the writer does: the new directory whole, `current` at it,
/// then a prune of each directory but it and `previous`.
fn renew(store: &Path, serial: &str, previous: &str) {
    certificate(store, serial);
    atomic(&store.join("current"), format!("{serial}\n").as_bytes());
    for entry in std::fs::read_dir(store.join("certificates")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() != serial && entry.file_name() != previous {
            std::fs::remove_dir_all(entry.path()).unwrap();
        }
    }
}

/// The store under the state root of `what`: an account, two certificates A and B, `current` at
/// B, and `challenges.toml`.
fn a_store(what: &What) -> PathBuf {
    let store = what.state_root.join(STORE);
    std::fs::create_dir_all(store.join("accounts/ca.test-0a0b0c0d")).unwrap();
    atomic(
        &store.join("accounts/ca.test-0a0b0c0d/key.pem"),
        b"account key",
    );
    certificate(&store, "0a-01");
    certificate(&store, "0b-01");
    atomic(&store.join("current"), b"0b-01\n");
    atomic(&store.join("challenges.toml"), b"");
    store
}

/// The paths of the archive under `pki/acme`, sorted.
fn carried(backed: &Backed) -> Vec<String> {
    let mut paths: Vec<String> = backed
        .manifest
        .entries
        .iter()
        .filter(|entry| entry.path.starts_with(STORE))
        .map(|entry| entry.path.display().to_string())
        .collect();
    paths.sort();
    paths
}

/// The paths of a store with an account, `challenges.toml`, `current` and these certificates.
fn a_store_of(serials: &[&str]) -> Vec<String> {
    let mut paths = vec![
        format!("{STORE}/accounts/ca.test-0a0b0c0d/key.pem"),
        format!("{STORE}/challenges.toml"),
        format!("{STORE}/current"),
    ];
    for serial in serials {
        for file in ["chain.pem", "key.pem", "order.toml"] {
            paths.push(format!("{STORE}/certificates/{serial}/{file}"));
        }
    }
    paths.sort();
    paths
}

/// What a backup did: its answer, and each try that paused, by its number.
struct Ran {
    backed: Result<Backed, StoreError>,
    paused: Vec<u32>,
}

/// Back `what` up into `archive`, with `run` at each point of the copy of the store and no pauses.
/// A backup that fails leaves no archive.
fn backed_with(what: &What, archive: &Path, mut run: impl FnMut(Point<'_>) + 'static) -> Ran {
    let paused = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&paused);
    hooks::pause(false);
    hooks::run_at(Some(Box::new(move |point: Point<'_>| {
        if let Point::Pausing(at) = point {
            seen.lock().unwrap().push(at);
        }
        run(point);
    })));
    let backed = write(what, archive);
    hooks::run_at(None);
    hooks::pause(true);
    if backed.is_err() {
        assert!(!archive.exists(), "a refusal writes no archive");
    }
    let paused = paused.lock().unwrap().clone();
    Ran { backed, paused }
}

/// The store of `archive`, restored into a new state root under `dir`: each file and its bytes.
fn restored(dir: &Path, what: &What, archive: &Path) -> BTreeMap<String, Vec<u8>> {
    let staged = stage(archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let target = dir.join("restored");
    placed(&staged, &target).unwrap();
    let mut found = BTreeMap::new();
    let mut walk = vec![target.join(STORE)];
    while let Some(directory) = walk.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk.push(path);
            } else {
                let relative = path.strip_prefix(&target).unwrap().display().to_string();
                found.insert(relative, std::fs::read(&path).unwrap());
            }
        }
    }
    found
}

/// A renewal between the listing and the read: it makes C, moves `current` to C and prunes all but
/// C and B, between the listing and the read of `current`. The first try finds `current` renamed
/// over and goes again. The second holds C whole beside `current` at C, and B, and a restore of it
/// serves C. With A there the prune removes it too; with B alone it removes nothing, and only the
/// check of `current` sees the renewal. Break: keep a try whose `current` no longer names the file
/// read (the checks of the identity and the times of a file in `changed`); the archive of B alone
/// then holds `current` at B, and the assert at C fails.
#[test]
fn a_renewal_between_the_listing_and_the_read_goes_in_whole() {
    for with_a in [true, false] {
        let (dir, what) = a_server();
        let store = a_store(&what);
        if !with_a {
            std::fs::remove_dir_all(store.join("certificates/0a-01")).unwrap();
        }
        let mut renewal = Some(store.clone());
        let archive = dir.path().join("archive.tar.gz");
        let ran = backed_with(&what, &archive, move |point| {
            if point == Point::Reading(1, &Path::new(STORE).join("current"))
                && let Some(store) = renewal.take()
            {
                renew(&store, "0c-01", "0b-01");
            }
        });
        let backed = ran.backed.unwrap();
        assert_eq!(ran.paused, [1], "one try again, with A {with_a}");
        assert_eq!(backed.acme_unserved, None);
        assert_eq!(carried(&backed), a_store_of(&["0b-01", "0c-01"]));
        let found = restored(dir.path(), &what, &archive);
        assert_eq!(found[&format!("{STORE}/current")], b"0c-01\n");
        for file in ["chain.pem", "key.pem", "order.toml"] {
            assert_eq!(
                found[&format!("{STORE}/certificates/0c-01/{file}")],
                format!("{file} 0c-01").as_bytes()
            );
        }
    }
}

/// A prune during the walk of a try is a change, wherever it lands: before the `stat` of the
/// directory of A, before its open, before the `stat` of a file in it, and before the open of that
/// file. The next try holds the store without A, and no refusal names a link.
/// Break: treat a name that is gone as a failure.
#[test]
fn a_prune_during_the_walk_is_a_change() {
    let a = format!("{STORE}/certificates/0a-01");
    let key = format!("{a}/key.pem");
    let points: [fn(&Path) -> Point<'_>; 4] = [
        |path| Point::Collecting(1, path),
        |path| Point::Opening(1, path),
        |path| Point::Collecting(1, path),
        |path| Point::Opening(1, path),
    ];
    for (point, at) in points.into_iter().zip([&a, &a, &key, &key]) {
        let (dir, what) = a_server();
        let store = a_store(&what);
        let at = PathBuf::from(at);
        let mut prune = Some(store.join("certificates/0a-01"));
        let ran = backed_with(&what, &dir.path().join("archive.tar.gz"), move |reached| {
            if reached == point(&at)
                && let Some(prune) = prune.take()
            {
                std::fs::remove_dir_all(prune).unwrap();
            }
        });
        let backed = ran.backed.unwrap();
        assert_eq!(ran.paused, [1]);
        assert_eq!(carried(&backed), a_store_of(&["0b-01"]));
    }
}

/// A name swapped between its `stat` and its open reads what the open found, which the name names
/// to the end of the try: `challenges.toml` written again, and the directory of B swapped for a
/// copy. The first try holds, with the new bytes. A kind that changed between the two is a change
/// (`the_store_swapped_for_a_link_is_a_change`).
#[test]
fn a_name_swapped_between_its_stat_and_its_open_reads_what_the_open_found() {
    for (swap, read) in [
        ("challenges.toml", "challenges.toml"),
        ("certificates/0b-01", "certificates/0b-01/order.toml"),
    ] {
        let (dir, what) = a_server();
        let store = a_store(&what);
        let at = Path::new(STORE).join(swap);
        let mut done = false;
        let archive = dir.path().join("archive.tar.gz");
        let ran = backed_with(&what, &archive, move |point| {
            if point == Point::Opening(1, &at) && !done {
                done = true;
                if swap == "challenges.toml" {
                    atomic(&store.join(swap), b"swapped");
                } else {
                    std::fs::rename(store.join(swap), store.join("b.aside")).unwrap();
                    std::fs::create_dir_all(store.join(swap)).unwrap();
                    for file in ["chain.pem", "key.pem", "order.toml"] {
                        atomic(&store.join(swap).join(file), b"swapped");
                    }
                    std::fs::remove_dir_all(store.join("b.aside")).unwrap();
                }
            }
        });
        let backed = ran.backed.unwrap();
        assert!(ran.paused.is_empty(), "{swap}");
        assert_eq!(carried(&backed), a_store_of(&["0a-01", "0b-01"]), "{swap}");
        let found = restored(dir.path(), &what, &archive);
        assert_eq!(found[&format!("{STORE}/{read}")], b"swapped", "{swap}");
    }
}

/// A write in place to a file after its read is a change, because its size changed. The next try
/// holds the new bytes. Break: drop the compare of the size and the times in `unchanged`; the
/// archive then holds the bytes from before the write.
#[test]
fn a_write_in_place_after_the_read_is_a_change() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let at = Path::new(STORE).join("challenges.toml");
    let mut done = false;
    let archive = dir.path().join("archive.tar.gz");
    let ran = backed_with(&what, &archive, move |point| {
        if point == Point::Verifying(1, &at) && !done {
            done = true;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(store.join("challenges.toml"))
                .unwrap();
            file.write_all(b"[[challenge]]\n").unwrap();
        }
    });
    ran.backed.unwrap();
    assert_eq!(ran.paused, [1]);
    let found = restored(dir.path(), &what, &archive);
    assert_eq!(
        found[&format!("{STORE}/challenges.toml")],
        b"[[challenge]]\n"
    );
}

/// A file written again under its name after its read, as `save_renewal` writes `order.toml`, is a
/// change, and so is a directory swapped under its name after the walk. The next try holds the new
/// bytes. Break: drop both checks of a file, its identity and its times (a rename over a name also
/// changes the time of change of the file that it replaces), or the check of each directory under
/// its parent; the archive then holds the bytes from before.
#[test]
fn a_name_written_again_after_the_read_is_a_change() {
    for (at, changes) in [
        (
            "certificates/0b-01/order.toml",
            "certificates/0b-01/order.toml",
        ),
        ("certificates/0b-01", "certificates/0b-01"),
    ] {
        let (dir, what) = a_server();
        let store = a_store(&what);
        let point_at = Path::new(STORE).join(at);
        let mut done = false;
        let archive = dir.path().join("archive.tar.gz");
        let ran = backed_with(&what, &archive, move |point| {
            if point == Point::Verifying(1, &point_at) && !done {
                done = true;
                if changes.ends_with("order.toml") {
                    atomic(&store.join(changes), b"order.toml 0b-01 renewed");
                } else {
                    std::fs::rename(store.join(changes), store.join("b.aside")).unwrap();
                    let fresh = store.join(changes);
                    std::fs::create_dir_all(&fresh).unwrap();
                    for file in ["chain.pem", "key.pem", "order.toml"] {
                        atomic(
                            &fresh.join(file),
                            format!("{file} 0b-01 renewed").as_bytes(),
                        );
                    }
                }
            }
        });
        ran.backed.unwrap();
        assert_eq!(ran.paused, [1], "{at}");
        let found = restored(dir.path(), &what, &archive);
        assert_eq!(
            found[&format!("{STORE}/certificates/0b-01/order.toml")],
            b"order.toml 0b-01 renewed",
            "{at}"
        );
    }
}

/// The store is the directory that the listing of `pki/` found. Swapped for another directory after
/// the walk, it is a change: put back before the next try, that try holds it, with what it holds
/// then; left swapped, the backup is refused after the last try, rather than taking the other
/// directory, which the walk of `pki/` may have taken too. Break: no check of the store under
/// `pki/`; the first try then holds, with the bytes from before.
#[test]
fn the_store_swapped_after_the_walk_is_a_change() {
    for put_back in [true, false] {
        let (dir, what) = a_server();
        let store = a_store(&what);
        let aside = store.with_file_name("acme.aside");
        let archive = dir.path().join("archive.tar.gz");
        let ran = backed_with(&what, &archive, move |point| {
            if point == Point::Verifying(1, Path::new(STORE)) {
                std::fs::rename(&store, &aside).unwrap();
                a_store_at(&store);
            }
            if point == Point::Pausing(1) && put_back {
                std::fs::remove_dir_all(&store).unwrap();
                std::fs::rename(&aside, &store).unwrap();
                atomic(&store.join("challenges.toml"), b"after");
            }
        });
        if put_back {
            ran.backed.unwrap();
            assert_eq!(ran.paused, [1]);
            let found = restored(dir.path(), &what, &archive);
            assert_eq!(found[&format!("{STORE}/challenges.toml")], b"after");
        } else {
            let refused = ran.backed.expect_err("another store");
            assert!(
                refused.to_string().contains("on each of its 5 tries"),
                "{refused}"
            );
        }
    }
}

/// [`a_store`] at `store`.
fn a_store_at(store: &Path) {
    std::fs::create_dir_all(store.join("accounts/ca.test-0a0b0c0d")).unwrap();
    atomic(
        &store.join("accounts/ca.test-0a0b0c0d/key.pem"),
        b"account key",
    );
    certificate(store, "0a-01");
    certificate(store, "0b-01");
    atomic(&store.join("current"), b"0b-01\n");
}

/// A store that changes on each try refuses the backup after the last, with words that say so and
/// no archive. Break: keep the last try, or try without end (the run asserts five tries at most).
#[test]
fn a_store_that_keeps_changing_is_refused() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let tries = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&tries);
    let ran = backed_with(&what, &dir.path().join("archive.tar.gz"), move |point| {
        if let Point::Reading(at, path) = point
            && path.ends_with("challenges.toml")
        {
            assert!(at <= acme::TRIES, "no try past the last");
            seen.lock().unwrap().push(at);
            atomic(
                &store.join("challenges.toml"),
                format!("try {at}").as_bytes(),
            );
        }
    });
    let refused = ran.backed.expect_err("a store that keeps changing");
    assert!(
        refused.to_string().contains("on each of its 5 tries"),
        "{refused}"
    );
    assert_eq!(*tries.lock().unwrap(), [1, 2, 3, 4, 5]);
    assert_eq!(ran.paused, [1, 2, 3, 4]);
}

/// A store that holds still with `current` at no whole certificate goes in as it is after the last
/// try, and the answer names `current`: a `current` at no directory, at a directory with a file
/// missing, and of text that names none. Break: refuse it, try it once alone, or answer no path.
#[test]
fn a_current_at_no_whole_certificate_goes_in_as_it_is() {
    for (pointer, missing) in [
        (&b"0c-01\n"[..], None),
        (&b"0b-01\n"[..], Some("certificates/0b-01/key.pem")),
        (&b"../outside\n"[..], None),
    ] {
        let (dir, what) = a_server();
        let store = a_store(&what);
        atomic(&store.join("current"), pointer);
        if let Some(missing) = missing {
            std::fs::remove_file(store.join(missing)).unwrap();
        }
        let ran = backed_with(&what, &dir.path().join("archive.tar.gz"), |_| {});
        let backed = ran.backed.unwrap();
        assert_eq!(ran.paused, [1, 2, 3, 4]);
        assert_eq!(backed.acme_unserved, Some(store.join("current")));
        let mut wanted = a_store_of(&["0a-01", "0b-01"]);
        if let Some(missing) = missing {
            wanted.retain(|path| !path.ends_with(missing));
        }
        assert_eq!(carried(&backed), wanted);
    }
    // A whole store answers no path.
    let (dir, what) = a_server();
    a_store(&what);
    let ran = backed_with(&what, &dir.path().join("archive.tar.gz"), |_| {});
    assert_eq!(ran.backed.unwrap().acme_unserved, None);
    assert!(ran.paused.is_empty());
}

/// The temporary files of a write stay out of the archive: one that a crash left, one that a write
/// makes and writes on in place while a try runs, and one that a failed write removes. A rename of
/// one over a name is a change of that name. Break: carry a temporary file as a published one.
#[test]
fn the_temporary_files_of_a_write_stay_out() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    std::fs::write(temporary_of(&store.join("current"), 7), b"0c-01\n").unwrap();
    std::fs::write(
        temporary_of(&store.join("certificates/0b-01/order.toml"), 8),
        b"half",
    )
    .unwrap();
    let challenges = store.join("challenges.toml");
    let (making, failing) = (temporary_of(&challenges, 9), temporary_of(&challenges, 10));
    let toml = Path::new(STORE).join("challenges.toml");
    let ran = backed_with(&what, &dir.path().join("archive.tar.gz"), move |point| {
        // Before the store is listed, so the listing finds both.
        if point == Point::Opening(1, Path::new(STORE)) {
            std::fs::write(&making, b"part").unwrap();
            std::fs::write(&failing, b"part").unwrap();
        }
        if point == Point::Reading(1, &toml) {
            std::fs::remove_file(&failing).unwrap();
        }
        if point == Point::Verifying(1, &toml) {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&making)
                .unwrap();
            file.write_all(b" and more").unwrap();
        }
    });
    let backed = ran.backed.unwrap();
    assert!(ran.paused.is_empty(), "no published file changed");
    assert_eq!(carried(&backed), a_store_of(&["0a-01", "0b-01"]));

    // The rename of a temporary file over `challenges.toml` after its read.
    let (dir, what) = a_server();
    let store = a_store(&what);
    let challenges = store.join("challenges.toml");
    let temporary = temporary_of(&challenges, 11);
    let toml = Path::new(STORE).join("challenges.toml");
    let archive = dir.path().join("archive.tar.gz");
    let ran = backed_with(&what, &archive, move |point| {
        if point == Point::Reading(1, &toml) {
            std::fs::write(&temporary, b"renamed in").unwrap();
        }
        if point == Point::Verifying(1, &toml) && temporary.exists() {
            std::fs::rename(&temporary, &challenges).unwrap();
        }
    });
    ran.backed.unwrap();
    assert_eq!(ran.paused, [1]);
    let found = restored(dir.path(), &what, &archive);
    assert_eq!(found[&format!("{STORE}/challenges.toml")], b"renamed in");
}

/// The names of temporary files, as `file_io::atomic::write_bytes` makes them, and names that are
/// not.
#[test]
fn a_temporary_file_is_told_by_its_name() {
    for name in [
        ".current.1.2.tmp",
        ".order.toml.4242.17.tmp",
        ".a.b.c.0.0.tmp",
    ] {
        assert!(acme::temporary(OsStr::new(name)), "{name}");
    }
    for name in [
        "current",
        "current.1.2.tmp",
        ".current.1.2",
        ".current..2.tmp",
        ".current.1..tmp",
        ".current.x.2.tmp",
        "..1.2.tmp",
        ".1.tmp",
        ".tmp",
    ] {
        assert!(!acme::temporary(OsStr::new(name)), "{name}");
    }
}

/// On a node with ACME alone, and no store of the certificate that the node makes, `pki/` swapped
/// under its name while the store is copied refuses the backup at the end. Break:
/// return with no check of `pki/` where that store is missing.
#[test]
fn a_swap_of_pki_on_a_node_with_acme_alone_refuses() {
    let (dir, what) = a_server();
    a_store(&what);
    let pki = what.state_root.join("pki");
    let mut done = false;
    let ran = backed_with(&what, &dir.path().join("archive.tar.gz"), move |point| {
        if point == Point::Verifying(1, Path::new(STORE)) && !done {
            done = true;
            std::fs::rename(&pki, pki.with_file_name("pki.aside")).unwrap();
            std::fs::create_dir_all(pki.join("acme")).unwrap();
        }
    });
    let refused = ran.backed.expect_err("pki moved");
    // Its own words, not those of the store of the certificate that the node makes, which this
    // node does not have.
    assert!(
        refused
            .to_string()
            .contains("changed while the backup copied it: pki/ under the state root is no longer"),
        "{refused}"
    );
}

/// A link at `pki/acme` from the start is no store: the walk of `pki/` skips it, as it skips each
/// link, and nothing of its target goes in. Break: follow it.
#[test]
fn a_link_at_pki_acme_from_the_start_is_skipped() {
    let (dir, what) = a_server();
    let outside = dir.path().join("outside");
    a_store_at(&outside);
    std::fs::create_dir_all(what.state_root.join("pki")).unwrap();
    std::fs::write(what.state_root.join("pki/node.key"), "a node key").unwrap();
    std::os::unix::fs::symlink(&outside, what.state_root.join(STORE)).unwrap();
    let ran = backed_with(&what, &dir.path().join("archive.tar.gz"), |_| {});
    let backed = ran.backed.unwrap();
    assert!(carried(&backed).is_empty());
    assert_eq!(backed.acme_unserved, None);
}

/// The store swapped for a link while a try runs is a change: put back before the next try, that
/// try holds the store and nothing of the link's target; left as a link, the backup is refused
/// after the last try. Break: follow the link at the open of the store, or keep the try.
#[test]
fn the_store_swapped_for_a_link_is_a_change() {
    for put_back in [true, false] {
        let (dir, what) = a_server();
        let store = a_store(&what);
        let outside = dir.path().join("outside");
        a_store_at(&outside);
        atomic(&outside.join("challenges.toml"), b"outside");
        let aside = store.with_file_name("acme.aside");
        let current = Path::new(STORE).join("current");
        let archive = dir.path().join("archive.tar.gz");
        let ran = backed_with(&what, &archive, move |point| {
            if point == Point::Collecting(1, &current) {
                std::fs::rename(&store, &aside).unwrap();
                std::os::unix::fs::symlink(&outside, &store).unwrap();
            }
            if point == Point::Pausing(1) && put_back {
                std::fs::remove_file(&store).unwrap();
                std::fs::rename(&aside, &store).unwrap();
            }
        });
        if put_back {
            let backed = ran.backed.unwrap();
            assert_eq!(ran.paused, [1]);
            assert_eq!(carried(&backed), a_store_of(&["0a-01", "0b-01"]));
            let found = restored(dir.path(), &what, &archive);
            assert_eq!(found[&format!("{STORE}/challenges.toml")], b"");
        } else {
            let refused = ran.backed.expect_err("a link at the store");
            assert!(
                refused.to_string().contains("on each of its 5 tries"),
                "{refused}"
            );
        }
    }
}

/// A directory in `pki/` that spells the store in another case is walked once, as before, where it
/// is another directory and the store is not there. Beside the store, on a volume that tells case
/// apart, the two are a pair of names that a restore refuses, so the backup refuses before its
/// rename. Where the volume ignores case it is the store, which goes in once, as `pki/acme`. Each
/// spelling is made first in its turn, so with `ACME` first the listing finds `ACME` as the name on
/// the disk where the volume ignores case.
/// There a renewal between the listing and the read of `current` is a change that the next try
/// gets past, under the canonical paths. No path goes in twice. Break: take the exact name `acme`
/// alone as the store; on a volume that ignores case, the store made as `ACME` then goes in by the
/// walk as `pki/ACME`, with no try again.
#[test]
fn a_store_name_in_another_case_is_the_store_or_is_walked_once() {
    for upper_first in [false, true] {
        let (dir, what) = a_server();
        let pki = what.state_root.join("pki");
        std::fs::create_dir_all(&pki).unwrap();
        let (upper, lower) = (pki.join("ACME"), pki.join("acme"));
        if upper_first {
            a_store_at(&upper);
        } else {
            a_store_at(&lower);
            std::fs::create_dir_all(&upper).unwrap();
        }
        let first = if upper_first { &upper } else { &lower };
        atomic(&first.join("challenges.toml"), b"");
        atomic(&upper.join("challenges.toml"), b"");
        std::fs::write(upper.join("x"), "beside").unwrap();
        // Whether the volume ignores case: `acme` then names `ACME`.
        let blind = {
            use std::os::unix::fs::MetadataExt as _;
            match (std::fs::metadata(&upper), std::fs::metadata(&lower)) {
                (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
                _ => false,
            }
        };
        // The store, where there is one: the directory made first.
        let mut renewal = Some(if upper_first {
            upper.clone()
        } else {
            lower.clone()
        });
        let archive = dir.path().join("archive.tar.gz");
        let ran = backed_with(&what, &archive, move |point| {
            if point == Point::Reading(1, &Path::new(STORE).join("current"))
                && let Some(store) = renewal.take()
            {
                renew(&store, "0c-01", "0b-01");
            }
        });
        // On a volume that tells case apart, `acme` beside `ACME` is a pair of names that a
        // restore refuses on every volume, so the backup refuses before its rename.
        if !blind && !upper_first {
            assert_eq!(ran.paused, [1]);
            let refused = ran.backed.expect_err("two spellings of the store");
            let refused = refused.to_string();
            assert!(
                refused.contains("name one directory in two cases"),
                "{refused}"
            );
            assert!(
                refused.contains("A restore refuses such a pair"),
                "{refused}"
            );
            assert!(
                refused.contains("move aside the one of the two"),
                "{refused}"
            );
            assert!(!refused.contains("Run it again"), "{refused}");
            assert!(!refused.contains("written by version"), "{refused}");
            assert!(!archive.exists(), "an archive was written");
            continue;
        }
        let backed = ran.backed.unwrap();
        let mut all: Vec<String> = backed
            .manifest
            .entries
            .iter()
            .filter(|entry| entry.path.starts_with("pki"))
            .map(|entry| entry.path.display().to_string())
            .collect();
        let count = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), count, "no path twice");
        let mut wanted = if blind {
            // The store, with C from the second try, under the canonical paths.
            assert_eq!(ran.paused, [1], "upper first {upper_first}");
            let mut paths = a_store_of(&["0b-01", "0c-01"]);
            paths.push(format!("{STORE}/x"));
            paths
        } else {
            // No store at all: `ACME` is another directory, walked once by its names.
            assert!(ran.paused.is_empty());
            let mut paths: Vec<String> = a_store_of(&["0a-01", "0b-01"])
                .iter()
                .map(|path| path.replacen("pki/acme", "pki/ACME", 1))
                .collect();
            paths.push(String::from("pki/ACME/x"));
            paths
        };
        wanted.sort();
        assert_eq!(all, wanted, "upper first {upper_first}, blind {blind}");
    }
}

/// A store that `pki/acme` names only once the backup has opened `pki/`, made right before the
/// listing of `pki/` at the point where v1 had looked for the store, is still the store: it is
/// copied in tries, so a renewal between its listing and the read of `current` goes in whole.
/// Break: v1 itself, with this one point added after its look; the
/// walk of `pki/` then copies the store by its names, and the archive holds `current` at C with no
/// C. Also: no reservation of the store.
#[test]
fn a_store_made_before_the_listing_of_pki_is_copied_in_tries() {
    let (dir, what) = a_server();
    let pki = what.state_root.join("pki");
    std::fs::create_dir_all(&pki).unwrap();
    std::fs::write(pki.join("node.key"), "a node key").unwrap();
    let store = what.state_root.join(STORE);
    let mut made = Some(store.clone());
    let mut renewal = Some(store);
    let archive = dir.path().join("archive.tar.gz");
    let ran = backed_with(&what, &archive, move |point| {
        if point == Point::Walking
            && let Some(made) = made.take()
        {
            std::fs::create_dir_all(made.join("certificates")).unwrap();
            certificate(&made, "0b-01");
            atomic(&made.join("current"), b"0b-01\n");
        }
        if point == Point::Reading(1, &Path::new(STORE).join("current"))
            && let Some(store) = renewal.take()
        {
            renew(&store, "0c-01", "0b-01");
        }
    });
    let backed = ran.backed.unwrap();
    assert_eq!(ran.paused, [1]);
    let found = restored(dir.path(), &what, &archive);
    assert_eq!(found[&format!("{STORE}/current")], b"0c-01\n");
    for file in ["chain.pem", "key.pem", "order.toml"] {
        assert!(found.contains_key(&format!("{STORE}/certificates/0c-01/{file}")));
    }
    assert_eq!(backed.acme_unserved, None);
}

/// The limit of the promise: the checks hold against the writer of the server,
/// which never renames a directory of the store. Something else that renames the directory of B
/// aside after the walk, puts another in its place while the try reads, and puts B back before the
/// check goes unseen: the try holds, with the bytes of B, though its names named the other files
/// at the read. The manual says that only the server writes `pki/`. No check of the copy can see
/// it, so this test has no break; it fails where a check is added that does.
#[test]
fn an_outside_swap_and_back_of_a_directory_goes_unseen() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let b = store.join("certificates/0b-01");
    let aside = store.join("certificates/b.aside");
    let first = Path::new(STORE).join("certificates/0b-01/chain.pem");
    let archive = dir.path().join("archive.tar.gz");
    let ran = backed_with(&what, &archive, move |point| {
        if point == Point::Reading(1, &first) {
            std::fs::rename(&b, &aside).unwrap();
            std::fs::create_dir_all(&b).unwrap();
            for file in ["chain.pem", "key.pem", "order.toml"] {
                std::fs::write(b.join(file), "outside").unwrap();
            }
        }
        if point == Point::Verifying(1, Path::new(STORE)) {
            std::fs::remove_dir_all(&b).unwrap();
            std::fs::rename(&aside, &b).unwrap();
        }
    });
    ran.backed.unwrap();
    assert!(ran.paused.is_empty(), "the swap and back is not seen");
    let found = restored(dir.path(), &what, &archive);
    assert_eq!(
        found[&format!("{STORE}/certificates/0b-01/chain.pem")],
        b"chain.pem 0b-01"
    );
}

/// A `stat` of the check that fails for another reason than a name that is gone fails the backup at
/// once, with no pause and no words about a store that kept changing: here a
/// directory of the store that loses its permission to search before the check of its files. Break:
/// treat each error of the check as a change.
#[test]
fn a_check_that_cannot_stat_fails_at_once() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, what) = a_server();
    let store = a_store(&what);
    let b = store.join("certificates/0b-01");
    let probe = b.join("chain.pem");
    let first = Path::new(STORE).join("certificates/0b-01/chain.pem");
    let locked = b.clone();
    let ran = backed_with(&what, &dir.path().join("archive.tar.gz"), move |point| {
        if point == Point::Verifying(1, &first) {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
    });
    std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Root searches it anyway, and the test proves nothing there.
    std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o000)).unwrap();
    let root = std::fs::metadata(&probe).is_ok();
    std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o700)).unwrap();
    if root {
        return;
    }
    let refused = ran.backed.expect_err("a check that cannot stat");
    assert!(
        refused.to_string().contains("ermission denied"),
        "{refused}"
    );
    assert!(!refused.to_string().contains("tries"), "{refused}");
    assert!(ran.paused.is_empty());
}

/// `current` with more than one newline at its end names its certificate, as `acme::Store::current`
/// reads it, so the first try holds and the archive is no store at nothing.
/// Break: take one newline off alone.
#[test]
fn a_current_with_two_newlines_names_its_certificate() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    atomic(&store.join("current"), b"0b-01\n\n");
    let ran = backed_with(&what, &dir.path().join("archive.tar.gz"), |_| {});
    let backed = ran.backed.unwrap();
    assert!(ran.paused.is_empty());
    assert_eq!(backed.acme_unserved, None);
}

/// Of two tries that held still with `current` at no whole certificate, the second goes in, even
/// where each later try saw a change, so the refusal says only what is true: that the store
/// changed on each of its tries. The two snapshots differ in
/// `challenges.toml`, and the archive holds exactly the second. Break: decide by the last try alone,
/// as v1 did (the backup is then refused), or keep the first such try (the archive then holds the
/// first snapshot).
#[test]
fn the_last_try_still_with_current_at_nothing_goes_in_though_later_tries_change() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    atomic(&store.join("current"), b"0c-01\n");
    let challenges = store.join("challenges.toml");
    let archive = dir.path().join("archive.tar.gz");
    let ran = backed_with(&what, &archive, move |point| {
        // Between the first and the second try, both still.
        if point == Point::Pausing(1) {
            atomic(&challenges, b"the second snapshot");
        }
        if let Point::Reading(at, path) = point
            && at > 2
            && path.ends_with("challenges.toml")
        {
            atomic(&challenges, format!("try {at}").as_bytes());
        }
    });
    let backed = ran.backed.unwrap();
    assert_eq!(ran.paused, [1, 2, 3, 4]);
    assert_eq!(backed.acme_unserved, Some(store.join("current")));
    let mut wanted = BTreeMap::new();
    for path in a_store_of(&["0a-01", "0b-01"]) {
        let relative = path.strip_prefix(&format!("{STORE}/")).unwrap();
        let bytes = match relative {
            "challenges.toml" => b"the second snapshot".to_vec(),
            "current" => b"0c-01\n".to_vec(),
            "accounts/ca.test-0a0b0c0d/key.pem" => b"account key".to_vec(),
            other => {
                let (serial, file) = other
                    .strip_prefix("certificates/")
                    .unwrap()
                    .split_once('/')
                    .unwrap();
                format!("{file} {serial}").into_bytes()
            }
        };
        wanted.insert(path, bytes);
    }
    assert_eq!(restored(dir.path(), &what, &archive), wanted);
}

/// A file that does not open for want of permission fails the backup at once, as before, and is
/// no change to try again. Break: try again on any error.
#[test]
fn a_file_that_does_not_open_fails_at_once() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, what) = a_server();
    let store = a_store(&what);
    let challenges = store.join("challenges.toml");
    std::fs::set_permissions(&challenges, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&challenges).is_ok() {
        // Root opens it anyway, and the test proves nothing there.
        return;
    }
    let ran = backed_with(&what, &dir.path().join("archive.tar.gz"), |_| {});
    let refused = ran.backed.expect_err("a file that does not open");
    assert!(!refused.to_string().contains("tries"), "{refused}");
    assert!(ran.paused.is_empty());
}

/// The writer, in steps, for [`random_writes_leave_current_at_a_whole_certificate`]: each step
/// one operation on the disk, as the writer of the store makes them.
struct Writer {
    store: PathBuf,
    steps: std::collections::VecDeque<Step>,
    /// Each set of bytes that a name of the store was published with, by the rename that published
    /// it.
    published: BTreeMap<String, BTreeSet<Vec<u8>>>,
    serial: u32,
    count: u64,
}

/// One operation on the disk.
enum Step {
    MakeDirectory(PathBuf),
    /// A temporary file made and its first part written.
    Begin(PathBuf, Vec<u8>),
    /// The rest written in place.
    Finish(PathBuf, Vec<u8>),
    /// The rename over the name, which publishes it.
    Rename(PathBuf, PathBuf),
    /// A write that failed removes its temporary file.
    Remove(PathBuf),
    /// The prune of each certificate but these two.
    Prune(String, String),
}

impl Writer {
    /// The steps of one write of `bytes` at `at`, which fails where `fails` says.
    fn write(&mut self, at: PathBuf, bytes: Vec<u8>, fails: bool) {
        self.count += 1;
        let temporary = temporary_of(&at, self.count);
        let half = bytes.len() / 2;
        self.steps
            .push_back(Step::Begin(temporary.clone(), bytes[..half].to_vec()));
        self.steps
            .push_back(Step::Finish(temporary.clone(), bytes[half..].to_vec()));
        if fails {
            self.steps.push_back(Step::Remove(temporary));
        } else {
            self.steps.push_back(Step::Rename(temporary, at));
        }
    }

    /// Queue one change of the store that the writer makes.
    fn plan(&mut self, rng: &mut rand::rngs::StdRng) {
        let current = std::fs::read_to_string(self.store.join("current")).unwrap_or_default();
        let current = current.trim_end().to_owned();
        // A store with no certificate gets one first.
        let pick = match current.is_empty() {
            true => 0,
            false => rng.random_range(0..4),
        };
        match pick {
            0 => {
                self.serial += 1;
                let serial = format!("{:02x}-01", self.serial);
                let directory = self.store.join("certificates").join(&serial);
                self.steps.push_back(Step::MakeDirectory(directory.clone()));
                for file in ["chain.pem", "key.pem", "order.toml"] {
                    let bytes = format!("{file} {serial}").into_bytes();
                    self.write(directory.join(file), bytes, false);
                }
                self.write(
                    self.store.join("current"),
                    format!("{serial}\n").into_bytes(),
                    false,
                );
                self.steps.push_back(Step::Prune(serial, current));
            }
            1 => {
                let at = self
                    .store
                    .join("certificates")
                    .join(&current)
                    .join("order.toml");
                let bytes = format!("order.toml {current} {}", rng.random::<u32>()).into_bytes();
                self.write(at, bytes, false);
            }
            2 => {
                let bytes = format!("challenge {}", rng.random::<u32>()).into_bytes();
                self.write(self.store.join("challenges.toml"), bytes, false);
            }
            _ => {
                let bytes = format!("failed {}", rng.random::<u32>()).into_bytes();
                self.write(self.store.join("challenges.toml"), bytes, true);
            }
        }
    }

    /// Make the next step, where there is one.
    fn step(&mut self) {
        let Some(step) = self.steps.pop_front() else {
            return;
        };
        match step {
            Step::MakeDirectory(at) => std::fs::create_dir_all(at).unwrap(),
            Step::Begin(at, bytes) => std::fs::write(at, bytes).unwrap(),
            Step::Finish(at, bytes) => std::fs::OpenOptions::new()
                .append(true)
                .open(at)
                .unwrap()
                .write_all(&bytes)
                .unwrap(),
            Step::Rename(from, to) => {
                std::fs::rename(from, &to).unwrap();
                let root = self.store.parent().unwrap().parent().unwrap();
                let relative = to.strip_prefix(root).unwrap().display().to_string();
                let bytes = std::fs::read(&to).unwrap();
                self.published.entry(relative).or_default().insert(bytes);
            }
            Step::Remove(at) => std::fs::remove_file(at).unwrap(),
            Step::Prune(keep, previous) => {
                for entry in std::fs::read_dir(self.store.join("certificates")).unwrap() {
                    let entry = entry.unwrap();
                    if entry.file_name() != keep.as_str() && entry.file_name() != previous.as_str()
                    {
                        std::fs::remove_dir_all(entry.path()).unwrap();
                    }
                }
            }
        }
    }
}

/// The copy of the store against a writer that makes random changes in its steps, at random
/// points of each try, over many seeds. At each read, the test notes what the name of the file
/// names then. A copy that holds has `current` at a certificate whose three files it holds; each
/// file holds the bytes that its name named at the read of the try that held, bytes that a rename
/// published under that name; no temporary file goes in; and no answer names a `current` at
/// nothing, because the writer never leaves one. A copy that fails does so only as a store that
/// changed on each try. Enough seeds hold that the property is not met by refusals alone. Break:
/// drop the check of a file in `changed`, or treat a name that is gone as a failure. The check of a
/// directory guards against a writer outside this model, which never renames one, and the leave-out
/// of temporary files has a test of its own.
#[test]
fn random_writes_leave_current_at_a_whole_certificate() {
    let mut held = 0;
    for seed in 0..300_u64 {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path().join("state");
        let store = state_root.join(STORE);
        std::fs::create_dir_all(&store).unwrap();
        let mut writer = Writer {
            store: store.clone(),
            steps: std::collections::VecDeque::new(),
            published: BTreeMap::new(),
            serial: 0,
            count: 0,
        };
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        writer.plan(&mut rng);
        while !writer.steps.is_empty() {
            writer.step();
        }
        writer.write(store.join("challenges.toml"), b"none".to_vec(), false);
        while !writer.steps.is_empty() {
            writer.step();
        }
        let writer = Arc::new(Mutex::new(writer));
        let at_points = Arc::clone(&writer);
        // What each name named at each read, by the try and the path: its inode and its bytes.
        let reads = Arc::new(Mutex::new(BTreeMap::new()));
        let noted = Arc::clone(&reads);
        let root = state_root.clone();
        let mut chance = rand::rngs::StdRng::seed_from_u64(seed ^ 0x5eed);
        // How often the writer starts a change at a point: from a quiet store to a busy one.
        let busy = [0.01, 0.05, 0.3][(seed % 3) as usize];
        hooks::pause(false);
        hooks::run_at(Some(Box::new(move |point: Point<'_>| {
            if let Point::Reading(at, path) = point {
                use std::os::unix::fs::MetadataExt as _;
                let named = root.join(path);
                let now = std::fs::symlink_metadata(&named)
                    .ok()
                    .map(|metadata| metadata.ino())
                    .zip(std::fs::read(&named).ok());
                noted
                    .lock()
                    .unwrap()
                    .insert((at, path.display().to_string()), now);
            }
            let mut writer = at_points.lock().unwrap();
            if writer.steps.is_empty() && chance.random_bool(busy) {
                writer.plan(&mut chance);
            }
            for _ in 0..chance.random_range(0..3) {
                writer.step();
            }
        })));
        let pki_path = state_root.join("pki");
        let pki = crate::flock::directory(&pki_path).unwrap();
        let found =
            rustix::fs::statat(&pki, "acme", rustix::fs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
        let mut copied = BTreeMap::new();
        let answer = acme::copy(&pki, &found, &state_root, &mut |relative, bytes| {
            copied.insert(relative.display().to_string(), bytes.to_vec());
            Ok(())
        });
        hooks::run_at(None);
        hooks::pause(true);
        let writer = writer.lock().unwrap();
        let reads = reads.lock().unwrap();
        match answer {
            Ok(unserved) => {
                held += 1;
                assert_eq!(unserved, None, "seed {seed}");
                let current = &copied[&format!("{STORE}/current")];
                let serial = String::from_utf8_lossy(current).trim_end().to_owned();
                for file in ["chain.pem", "key.pem", "order.toml"] {
                    let path = format!("{STORE}/certificates/{serial}/{file}");
                    assert!(
                        copied.contains_key(&path),
                        "seed {seed}: {path} of {copied:?}"
                    );
                }
                // The try that held is the last that read.
                let last = reads.keys().map(|(at, _)| *at).max().unwrap();
                for (path, bytes) in &copied {
                    let read = reads.get(&(last, path.clone()));
                    assert!(
                        matches!(read, Some(Some((_, named))) if named == bytes),
                        "seed {seed}: {path} holds other bytes than its name named at its read"
                    );
                    assert!(
                        writer.published[path].contains(bytes),
                        "seed {seed}: {path} holds bytes that no rename published"
                    );
                }
                let read_in_last = reads.keys().filter(|(at, _)| *at == last).count();
                assert_eq!(read_in_last, copied.len(), "seed {seed}");
            }
            Err(refused) => assert!(
                refused.to_string().contains("on each of its 5 tries"),
                "seed {seed}: {refused}"
            ),
        }
    }
    eprintln!("{held} of 300 seeds held");
    assert!(held >= 150, "only {held} of 300 seeds held");
}
