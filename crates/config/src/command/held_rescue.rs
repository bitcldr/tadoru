//! Tests of the copies of overwritten edits through held directories. A copy is kept in
//! `overwritten` of the state root, a link there or at the root is refused, and a copy never
//! replaces another one.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use super::tests::{command, manager, replace};
use super::*;

/// A manager whose running revision wrote `server.toml`, with a save of `text` in it since, so
/// the next command that writes `server.toml` overwrites that save.
fn with_a_save(text: &str) -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    manager
        .submit(
            command("c1", replace("server.toml", "# running\n")),
            UnixSeconds::new(100),
        )
        .unwrap();
    std::fs::write(dir.path().join("config/server.toml"), text).unwrap();
    (dir, manager)
}

/// The names in `directory`, sorted, or none where it is not there.
fn names_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .map(|listing| {
            listing
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// A link at `state/overwritten` takes no copy out of the state root. The command keeps serving,
/// its projection is refused with the link named, and the save stays in the config root. `create_dir_all` and a write by the path put the copy in `outside`.
#[test]
fn a_link_at_the_copies_writes_nothing_outside_and_keeps_the_edit() {
    let (dir, manager) = with_a_save("# my save\n");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    symlink(&outside, dir.path().join("state/overwritten")).unwrap();

    let applied = manager
        .submit(
            command("c2", replace("server.toml", "# c2\n")),
            UnixSeconds::new(200),
        )
        .unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(applied.revision)
    );
    assert!(names_in(&outside).is_empty(), "a copy went outside");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("config/server.toml")).unwrap(),
        "# my save\n"
    );
    let error = keep_copy(
        &dir.path().join("state"),
        Path::new("server.toml"),
        b"x",
        COPIES,
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("overwritten") && error.contains("symbolic link"),
        "{error}"
    );
}

/// `overwritten` swapped for a link after it opens, right before the copy is linked: the copy
/// lands in the directory that was opened, which moved, and the look after it refuses. Nothing
/// goes through the link. A write by the path wrote `outside/server.toml`.
#[test]
fn a_directory_swapped_for_a_link_after_its_open_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let copies = state.join(RESCUED);
    std::fs::create_dir_all(&copies).unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    let moved = dir.path().join("moved");
    let at = copies.join("server.toml");
    let (from, to, away) = (copies.clone(), outside.clone(), moved.clone());
    let fired = std::rc::Rc::new(std::cell::Cell::new(false));
    let raised = std::rc::Rc::clone(&fired);
    let hooked = crate::walk::hook(move |path, point| {
        if !raised.get() && point == crate::walk::Point::File && path == at {
            raised.set(true);
            std::fs::rename(&from, &away).unwrap();
            symlink(&to, &from).unwrap();
        }
    });
    let done = keep_copy(&state, Path::new("server.toml"), b"# mine\n", COPIES);
    drop(hooked);
    assert!(fired.get(), "the hook never ran");
    let error = done.unwrap_err().to_string();
    assert!(error.contains("overwritten"), "{error}");
    assert!(
        names_in(&outside).is_empty(),
        "the copy went through the link"
    );
    assert_eq!(names_in(&moved), ["server.toml"]);
}

/// A state root that is gone is refused by its name and not made again, and so is one that is a
/// link. `create_dir_all` made the first and followed the second.
#[test]
fn a_state_root_that_is_gone_or_a_link_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let error = keep_copy(&state, Path::new("server.toml"), b"x", COPIES)
        .unwrap_err()
        .to_string();
    assert!(error.contains("is not there"), "{error}");
    assert!(!state.exists(), "the state root was made again");

    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    symlink(&elsewhere, &state).unwrap();
    let error = keep_copy(&state, Path::new("server.toml"), b"x", COPIES)
        .unwrap_err()
        .to_string();
    assert!(error.contains("symbolic link"), "{error}");
    assert!(names_in(&elsewhere).is_empty(), "the link was followed");
}

/// Two writers that share one state root and pick one name at the same moment keep two copies.
/// Each holds at a barrier at the step of the first name, so both chose it before either
/// publishes. A choice by `exists()` and a publish by `replace_file`, which reaches the same step
/// before its rename, keeps one copy every time.
#[test]
fn two_writers_of_one_name_keep_two_copies() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let first = state.join(RESCUED).join("server.toml");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let writers: Vec<_> = ["# one\n", "# two\n"]
        .into_iter()
        .map(|text| {
            let (state, first, barrier) = (state.clone(), first.clone(), barrier.clone());
            std::thread::spawn(move || {
                let waited = std::cell::Cell::new(false);
                let _hooked = crate::walk::hook(move |path, point| {
                    if !waited.get() && point == crate::walk::Point::File && path == first {
                        waited.set(true);
                        barrier.wait();
                    }
                });
                keep_copy(&state, Path::new("server.toml"), text.as_bytes(), COPIES).unwrap()
            })
        })
        .collect();
    let kept: Vec<PathBuf> = writers.into_iter().map(|w| w.join().unwrap()).collect();
    assert_ne!(kept[0], kept[1]);
    let mut texts: Vec<String> = kept
        .iter()
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect();
    texts.sort();
    assert_eq!(texts, ["# one\n", "# two\n"]);
    assert_eq!(
        names_in(&state.join(RESCUED)),
        ["server.toml", "server.toml.1"]
    );
}

/// Where every name of a file is taken, no copy is kept and nothing is replaced, for two writers
/// one after the other: each is refused and says how many copies there are. An overflow name that
/// the last writer replaced lost the copy of the writer before.
#[test]
fn past_the_bound_no_copy_replaces_another() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let copies = state.join(RESCUED);
    std::fs::create_dir_all(&copies).unwrap();
    for name in ["server.toml", "server.toml.1", "server.toml.2"] {
        std::fs::write(copies.join(name), name).unwrap();
    }
    for text in [b"# one\n", b"# two\n"] {
        let error = keep_copy(&state, Path::new("server.toml"), text, 3)
            .unwrap_err()
            .to_string();
        assert!(error.contains("holds 3 copies"), "{error}");
    }
    assert_eq!(
        names_in(&copies),
        ["server.toml", "server.toml.1", "server.toml.2"]
    );
    for name in ["server.toml", "server.toml.1", "server.toml.2"] {
        assert_eq!(std::fs::read_to_string(copies.join(name)).unwrap(), name);
    }
}

/// A copy whose directories cannot be flushed is no copy yet: the projection is refused, the save
/// stays in the config root, and the command keeps serving. The state root is flushed first,
/// after `overwritten` is made, and `overwritten` once the copy is linked, so the first failing
/// leaves no copy and the second leaves one that is not yet durable. The control, with flushes
/// that work, writes the command's text and keeps the copy. A flush that only warned wrote over
/// the save, and a flush of `overwritten` alone left its own name to chance.
#[test]
fn a_copy_whose_directories_cannot_be_flushed_keeps_the_edit() {
    for failing in [Some(0), Some(1), None] {
        let (dir, manager) = with_a_save("# my save\n");
        let copies = dir.path().join("state/overwritten");
        assert!(!copies.exists(), "{failing:?}");
        if let Some(passed) = failing {
            crate::walk::fail_sync_after(passed);
        }
        let applied = manager
            .submit(
                command("c2", replace("server.toml", "# c2\n")),
                UnixSeconds::new(200),
            )
            .unwrap();
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(applied.revision)
        );
        let there = std::fs::read_to_string(dir.path().join("config/server.toml")).unwrap();
        let wanted = if failing.is_some() {
            "# my save\n"
        } else {
            "# c2\n"
        };
        assert_eq!(there, wanted, "{failing:?}");
        let copy = std::fs::read_to_string(copies.join("server.toml")).ok();
        let kept = (failing != Some(0)).then(|| String::from("# my save\n"));
        assert_eq!(copy, kept, "{failing:?}");
    }
}

/// At the bound, with every name of a file taken, no copy is kept, and the refusal says what
/// follows at once: the save stays in its file, and the next pass takes it for a new change, which
/// undoes the command. The control, with one name free, keeps the copy, and the command stays.
/// A refusal that promised a later copy hid that the next pass undoes the command.
#[test]
fn at_the_bound_the_save_stays_and_the_next_pass_takes_it() {
    for free in [false, true] {
        let (dir, manager) = with_a_save("# my save\n");
        let manager = std::sync::Arc::new(manager);
        let copies = dir.path().join("state/overwritten");
        std::fs::create_dir(&copies).unwrap();
        std::fs::write(copies.join("server.toml"), "old\n").unwrap();
        for n in 1..COPIES {
            std::fs::write(copies.join(format!("server.toml.{n}")), "old\n").unwrap();
        }
        if free {
            std::fs::remove_file(copies.join("server.toml.9999")).unwrap();
        } else {
            let error = keep_copy(
                &dir.path().join("state"),
                Path::new("server.toml"),
                b"x",
                COPIES,
            )
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("holds 10000 copies")
                    && error.contains("the next pass takes it for a new change"),
                "{error}"
            );
        }
        manager
            .submit(
                command("c2", replace("server.toml", "# c2\n")),
                UnixSeconds::new(200),
            )
            .unwrap();
        let running = manager.generations().current().unwrap().unwrap();
        let done = crate::watcher::Reconciler::new(std::sync::Arc::clone(&manager))
            .reconcile(UnixSeconds::new(300))
            .unwrap();
        let server = std::fs::read_to_string(dir.path().join("config/server.toml")).unwrap();
        if free {
            assert!(done.applied.is_empty(), "{done:?}");
            assert_eq!(server, "# c2\n");
            assert_eq!(
                std::fs::read_to_string(copies.join("server.toml.9999")).unwrap(),
                "# my save\n"
            );
        } else {
            assert_eq!(done.applied.len(), 1, "{done:?}");
            assert_eq!(
                manager.generations().current().unwrap(),
                Some(Revision::new(running.value() + 1))
            );
            assert_eq!(server, "# my save\n");
        }
    }
}

/// A `\` in a path is flattened as a `/` is, so `notes/a\b.md` and `notes/a_b.md` take one
/// name, and the second copy takes the next one. Both texts stay, each under its own name.
#[test]
fn two_paths_that_flatten_alike_keep_two_copies() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let first = keep_copy(&state, Path::new("notes/a\\b.md"), b"back\n", COPIES).unwrap();
    let second = keep_copy(&state, Path::new("notes/a_b.md"), b"under\n", COPIES).unwrap();
    let copies = state.join(RESCUED);
    assert_eq!(first, copies.join("notes_a_b.md"));
    assert_eq!(second, copies.join("notes_a_b.md.1"));
    assert_eq!(std::fs::read_to_string(&first).unwrap(), "back\n");
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "under\n");
}

/// A missing `overwritten` is made `0750`, the copy is `0640`, and nothing of the save is lost.
#[test]
fn a_missing_directory_of_copies_is_made_0750() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, manager) = with_a_save("# my save\n");
    let copies = dir.path().join("state/overwritten");
    assert!(!copies.exists());
    manager
        .submit(
            command("c2", replace("server.toml", "# c2\n")),
            UnixSeconds::new(200),
        )
        .unwrap();
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&copies), 0o750);
    assert_eq!(mode(&copies.join("server.toml")), 0o640);
}
