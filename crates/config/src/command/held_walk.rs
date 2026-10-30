//! Tests of the walk of the config root through held directories (`05-file-watcher.md`,
//! ADR-030). A hook makes each change in the window itself, between one step of the walk and the
//! next, so no test sleeps or races a thread.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use super::walk_set;
use crate::error::ConfigError;
use crate::walk::{Point, hook};

/// A config root, and beside it a directory outside the root that holds files of the same names
/// with other bytes. Every byte outside holds the word `outside`.
fn tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("notes")).unwrap();
    std::fs::create_dir_all(root.join("zones/home-arpa")).unwrap();
    std::fs::write(root.join("notes/a.md"), "inside a\n").unwrap();
    std::fs::write(root.join("server.toml"), "# inside\n").unwrap();
    std::fs::write(
        root.join("zones/home-arpa/zone.toml"),
        "name = \"home.arpa\"\n",
    )
    .unwrap();
    std::fs::write(root.join("zones/home-arpa/records.zone"), "; inside\n").unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    for name in ["a.md", "zone.toml", "records.zone", "secret.toml"] {
        std::fs::write(outside.join(name), "outside\n").unwrap();
    }
    (dir, root, outside)
}

/// Each file the visitor saw: its path and its bytes.
type Seen = Vec<(PathBuf, Vec<u8>)>;

/// The walk of `root`, and every file it handed the visitor, whatever it answered at the end.
fn walked(root: &Path) -> (Result<(), ConfigError>, Seen) {
    let mut seen = Vec::new();
    let done = walk_set(root, |path, contents, _| {
        seen.push((path, contents));
        Ok(())
    });
    (done, seen)
}

/// No file the visitor saw came from outside the root.
fn nothing_outside(seen: &[(PathBuf, Vec<u8>)]) {
    for (path, contents) in seen {
        assert!(
            !contents.starts_with(b"outside"),
            "{} was read from outside the root",
            path.display()
        );
    }
}

/// Move `at` to `moved`, and put a link to `to` in its place.
fn swap(at: &Path, moved: &Path, to: &Path) {
    std::fs::rename(at, moved).unwrap();
    symlink(to, at).unwrap();
}

/// A hook that runs `change` once, at the step `at` and the point `point`.
fn once_at(at: PathBuf, point: Point, change: impl FnOnce() + 'static) -> crate::walk::Hooked {
    let mut change = Some(change);
    hook(move |path, reached| {
        if path == at
            && reached == point
            && let Some(change) = change.take()
        {
            change();
        }
    })
}

/// A directory swapped for a link after the walk saw it as a directory and before it opened it
/// is refused, and nothing outside is read. A walk by path listed the target of the link here.
/// Without the swap the walk reads the file inside.
#[test]
fn a_directory_swapped_for_a_link_before_its_open_is_refused() {
    let (dir, root, outside) = tree();
    let (done, seen) = walked(&root);
    done.unwrap();
    assert!(
        seen.iter()
            .any(|(path, bytes)| path == Path::new("notes/a.md") && bytes == b"inside a\n"),
        "{seen:?}"
    );

    let at = root.join("notes");
    let moved = dir.path().join("moved");
    let _hooked = once_at(at.clone(), Point::Directory, move || {
        swap(&at, &moved, &outside)
    });
    let (done, seen) = walked(&root);
    let error = done.expect_err("the link was followed").to_string();
    assert!(
        error.contains("notes") && error.contains("symbolic link"),
        "{error}"
    );
    nothing_outside(&seen);
}

/// The case the task names: the directory of a file is swapped for a link after its listing and
/// before the open of the file. The file opens relative to the directory that was listed, and the
/// name of that directory no longer names it, so the walk is refused. A walk by path read the file
/// outside here.
#[test]
fn a_directory_swapped_for_a_link_after_its_listing_is_refused() {
    let (dir, root, outside) = tree();
    let at = root.join("zones/home-arpa");
    let moved = dir.path().join("moved");
    let _hooked = once_at(at.join("records.zone"), Point::File, move || {
        swap(&at, &moved, &outside);
    });
    let (done, seen) = walked(&root);
    let error = done.expect_err("the swap was not seen").to_string();
    assert!(
        error.contains("zones/home-arpa") && error.contains("symbolic link"),
        "{error}"
    );
    nothing_outside(&seen);
}

/// A file swapped for a link between its look and its open is refused by the open.
#[test]
fn a_file_swapped_for_a_link_before_its_open_is_refused() {
    let (_dir, root, outside) = tree();
    let at = root.join("server.toml");
    let _hooked = once_at(at.clone(), Point::File, move || {
        std::fs::remove_file(&at).unwrap();
        symlink(outside.join("secret.toml"), &at).unwrap();
    });
    let (done, seen) = walked(&root);
    let error = done.expect_err("the link was followed").to_string();
    assert!(
        error.contains("server.toml") && error.contains("symbolic link"),
        "{error}"
    );
    nothing_outside(&seen);
}

/// A directory moved, removed or replaced while the walk read it stops the walk, and the same
/// walk with no change passes.
#[test]
fn a_directory_changed_while_it_is_read_stops_the_walk() {
    type Change = fn(&Path);
    let changes: [(&str, Change); 4] = [
        ("nothing", |_| {}),
        ("moved", |at| {
            std::fs::rename(at, at.with_file_name("lab-arpa")).unwrap();
        }),
        ("removed", |at| std::fs::remove_dir_all(at).unwrap()),
        ("replaced", |at| {
            std::fs::remove_dir_all(at).unwrap();
            std::fs::create_dir(at).unwrap();
        }),
    ];
    for (what, change) in changes {
        let (_dir, root, _) = tree();
        let at = root.join("zones/home-arpa");
        let _hooked = once_at(at.clone(), Point::Listed, move || change(&at));
        let (done, _) = walked(&root);
        match (what, done) {
            ("nothing", Ok(())) => {}
            ("nothing", Err(error)) => panic!("nothing changed and the walk said {error}"),
            (_, Ok(())) => panic!("{what}: the walk passed"),
            (_, Err(error)) => {
                let error = error.to_string();
                assert!(
                    error.contains("zones/home-arpa")
                        && error.contains("changed while it was read"),
                    "{what}: {error}"
                );
            }
        }
    }
}

/// A name that is a file or nothing at the open of a directory says which, and neither is called
/// a link.
#[test]
fn a_name_that_is_no_directory_at_its_open_says_what_it_is() {
    type Change = fn(&Path);
    let changes: [(&str, Change); 2] = [
        ("is not a directory", |at| {
            std::fs::remove_dir_all(at).unwrap();
            std::fs::write(at, "a file now\n").unwrap();
        }),
        ("No such file", |at| std::fs::remove_dir_all(at).unwrap()),
    ];
    for (said, change) in changes {
        let (_dir, root, _) = tree();
        let at = root.join("notes");
        let _hooked = once_at(at.clone(), Point::Directory, move || change(&at));
        let error = walked(&root)
            .0
            .expect_err("the change was not seen")
            .to_string();
        assert!(
            error.contains("notes") && error.contains(said) && !error.contains("symbolic link"),
            "{said}: {error}"
        );
    }
}

/// Every tree reads as what was written: each file whose name the walk does not skip, with its
/// bytes, and a refusal for a tree with a link or a pipe at a name the walk does not skip. The
/// expected value comes from what each tree wrote, never from the walk. An emacs lock link is a
/// skipped name, so it never refuses a tree.
#[test]
fn every_tree_reads_as_what_was_written() {
    use rand::{Rng as _, SeedableRng as _};

    let mut kinds = [0usize; 2];
    for seed in 0..200 {
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir(&root).unwrap();
        let mut wanted = std::collections::BTreeMap::new();
        let mut planted = false;
        let mut directories = vec![PathBuf::new()];
        for n in 0..rng.random_range(1..12) {
            let within = directories[rng.random_range(0..directories.len())].clone();
            let at = root.join(&within);
            match rng.random_range(0..10) {
                0..=4 => {
                    let name = format!("f{n}.toml");
                    let bytes = format!("# {seed} {n}\n");
                    std::fs::write(at.join(&name), &bytes).unwrap();
                    wanted.insert(within.join(name), bytes.into_bytes());
                }
                5 | 6 if within.components().count() < 3 => {
                    let name = PathBuf::from(format!("d{n}"));
                    std::fs::create_dir(at.join(&name)).unwrap();
                    directories.push(within.join(name));
                }
                7 => {
                    let name = [
                        format!(".hidden{n}"),
                        format!("kept{n}~"),
                        format!("save{n}.tmp"),
                    ][rng.random_range(0..3)]
                    .clone();
                    std::fs::write(at.join(name), "skipped\n").unwrap();
                    symlink("/etc", at.join(format!(".#lock{n}"))).unwrap();
                }
                8 if !planted => {
                    planted = true;
                    symlink(dir.path(), at.join(format!("l{n}"))).unwrap();
                }
                9 if !planted => {
                    planted = true;
                    let made = std::process::Command::new("mkfifo")
                        .arg(at.join(format!("p{n}")))
                        .status()
                        .expect("mkfifo runs on every Unix");
                    assert!(made.success(), "mkfifo said {made}");
                }
                _ => {}
            }
        }
        kinds[usize::from(planted)] += 1;
        let (done, seen) = walked(&root);
        match (planted, done) {
            (true, Err(_)) => {}
            (true, Ok(())) => panic!("seed {seed}: a link or a pipe was read"),
            (false, Err(error)) => panic!("seed {seed}: {error}"),
            (false, Ok(())) => {
                let seen: std::collections::BTreeMap<PathBuf, Vec<u8>> = seen.into_iter().collect();
                assert_eq!(seen, wanted, "seed {seed}");
            }
        }
    }
    // Both kinds of tree came up, so neither arm of the match is dead.
    assert!(kinds[0] > 20 && kinds[1] > 20, "{kinds:?}");
}

/// An entry added beside a directory while the walk reads it stops the walk: a zone directory
/// added to `zones/`, and a file added to the config root, which has no parent to look it up in.
/// The walk compares the times of each directory it listed with those of the moment its listing
/// began. The same walk with no change passes, in
/// `a_directory_changed_while_it_is_read_stops_the_walk`.
#[test]
fn an_entry_added_while_its_directory_is_read_stops_the_walk() {
    let cases: [(&str, &str, &str); 2] = [
        ("zones/home-arpa", "zones/new-arpa", "zones"),
        ("notes", "added.toml", ""),
    ];
    for (at, added, named) in cases {
        let (_dir, root, _) = tree();
        let (path, new) = (root.join(at), root.join(added));
        let _hooked = once_at(path, Point::Listed, move || {
            // A tick of a coarse clock, so the times of the directory can differ.
            std::thread::sleep(std::time::Duration::from_millis(20));
            if new.extension().is_some() {
                std::fs::write(&new, "# added\n").unwrap();
            } else {
                std::fs::create_dir(&new).unwrap();
            }
        });
        let error = walked(&root)
            .0
            .expect_err("the change was not seen")
            .to_string();
        assert!(
            error.contains(&format!(
                "{}, ",
                root.join(named).components().collect::<PathBuf>().display()
            )) && error.contains("changed while it was read"),
            "{added}: {error}"
        );
    }
}
