//! Tests of the projection through held directories. The
//! projection runs holding the lock of the applier, so a link followed there writes the
//! configuration outside the config root, and a pipe read there holds every command.

use std::os::unix::fs::symlink;
use std::path::PathBuf;

use super::tests::{command, manager};
use super::*;

/// A hook that, once, at the open of `notes/a.md` in the config root, moves `notes` to `moved` and
/// puts a link to `outside` in its place, and the flag it raises when it did.
fn swap_notes_at(
    dir: &tempfile::TempDir,
    point: crate::walk::Point,
    at: &str,
) -> (crate::walk::Hooked, std::rc::Rc<std::cell::Cell<bool>>) {
    let notes = dir.path().join("config/notes");
    let outside = dir.path().join("outside");
    let moved = dir.path().join("moved");
    let at = dir.path().join("config").join(at);
    let fired = std::rc::Rc::new(std::cell::Cell::new(false));
    let raised = std::rc::Rc::clone(&fired);
    let hooked = crate::walk::hook(move |path, reached| {
        if !raised.get() && reached == point && path == at {
            raised.set(true);
            std::fs::rename(&notes, &moved).unwrap();
            symlink(&outside, &notes).unwrap();
        }
    });
    (hooked, fired)
}

/// The names in `outside`, which no write may reach.
fn outside_names(dir: &tempfile::TempDir) -> Vec<std::ffi::OsString> {
    std::fs::read_dir(dir.path().join("outside"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect()
}

/// A directory of the config root swapped for a link right before the projection reads the file
/// in it takes no write out of the root. The read opens relative to the directory it holds, and
/// the write meets the link and refuses it, so the command lands and its projection fails. A
/// write by the path wrote `outside/a.md`.
#[test]
fn a_projection_writes_nothing_through_a_directory_swapped_for_a_link() {
    let (dir, manager) = manager();
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1))
    );
    std::fs::create_dir(dir.path().join("config/notes")).unwrap();
    std::fs::create_dir(dir.path().join("outside")).unwrap();

    let (hooked, fired) = swap_notes_at(&dir, crate::walk::Point::File, "notes/a.md");
    let done = manager.submit(
        command(
            "c1",
            Payload::CreateFile {
                path: PathBuf::from("notes/a.md"),
                content: "# mine\n".into(),
            },
        ),
        UnixSeconds::new(200),
    );
    drop(hooked);
    assert!(fired.get(), "the hook never ran, so nothing was swapped");
    match done {
        Err(error) => {
            let error = error.to_string();
            assert!(
                error.contains("notes") && error.contains("symbolic link"),
                "{error}"
            );
        }
        // The revision lands before its projection, which then fails with a log line.
        Ok(applied) => assert_eq!(applied.revision, 2),
    }
    assert!(
        outside_names(&dir).is_empty(),
        "the projection wrote outside"
    );
}

/// A file that a refused deletion puts back is not written through a directory swapped for a
/// link before it opens: the look at whether the file is there meets the link and refuses it. A
/// look and a write by the path wrote `outside/a.md`.
#[test]
fn a_file_put_back_is_not_written_through_a_directory_swapped_for_a_link() {
    let (dir, manager) = manager();
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1))
    );
    manager
        .submit(
            command(
                "c1",
                Payload::CreateFile {
                    path: PathBuf::from("notes/a.md"),
                    content: "# mine\n".into(),
                },
            ),
            UnixSeconds::new(200),
        )
        .unwrap();
    std::fs::remove_file(dir.path().join("config/notes/a.md")).unwrap();
    std::fs::create_dir(dir.path().join("outside")).unwrap();

    let (hooked, fired) = swap_notes_at(&dir, crate::walk::Point::Directory, "notes");
    let done = manager.restore_missing(&[PathBuf::from("notes/a.md")]);
    drop(hooked);
    assert!(fired.get(), "the hook never ran, so nothing was swapped");
    let error = done.expect_err("the link was followed").to_string();
    assert!(
        error.contains("notes") && error.contains("symbolic link"),
        "{error}"
    );
    assert!(
        outside_names(&dir).is_empty(),
        "the file was put back outside"
    );
}

/// A pipe where a file of the config root belongs is refused by the projection at once rather
/// than read, and the command says which file.
#[test]
fn a_projection_refuses_a_pipe_without_waiting() {
    let (dir, manager) = manager();
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1))
    );
    let pipe = dir.path().join("config/server.toml");
    std::fs::remove_file(&pipe).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .expect("mkfifo runs on every Unix");
    assert!(made.success(), "mkfifo said {made}");

    let (sent, got) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let done = manager
            .reproject()
            .map(|_| ())
            .map_err(|error| error.to_string());
        let _ = sent.send(done);
        drop(dir);
    });
    let done = got
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the projection waited on the pipe");
    let error = done.expect_err("a pipe is no file to read");
    assert!(
        error.contains("server.toml") && error.contains("not a regular file"),
        "{error}"
    );
}
