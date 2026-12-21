//! The projection of a generation into the config root: what it writes, and what it keeps of an edit.

use super::tests::*;
use super::*;

/// Only what differs is written. A projection that touched every file on
/// every command would make the watcher see its own work as a new edit.
#[test]
fn projecting_writes_only_what_differs() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");

    manager
        .submit(
            command("c1", replace("server.toml", "# first\n")),
            UnixSeconds::new(100),
        )
        .unwrap();
    let untouched = std::fs::metadata(root.join("node.toml"))
        .unwrap()
        .modified()
        .unwrap();

    let revision = manager.generations.current().unwrap().unwrap();
    let generation = manager.recorded_generation(revision).unwrap().unwrap();

    // Running it again over a finished projection does nothing at all.
    let again = manager.project(&generation, Overwrite::Edits).unwrap();
    assert!(
        again.is_empty(),
        "a second projection wrote something: {again:?}"
    );
    assert_eq!(
        std::fs::metadata(root.join("node.toml"))
            .unwrap()
            .modified()
            .unwrap(),
        untouched,
        "a file that did not change was rewritten"
    );
}

/// An edit that arrives while a command is being applied is overwritten,
/// because an editor holds no lock. What it must not do is lose the text.
#[test]
fn an_edit_the_projection_overwrites_is_kept() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");

    manager
        .submit(
            command("c1", replace("server.toml", "# from a command\n")),
            UnixSeconds::new(100),
        )
        .unwrap();

    // Somebody saves. Nothing records it: the watcher is not what this test
    // is about, and this is exactly the window where it would not have.
    std::fs::write(root.join("server.toml"), "# typed by a person\n").unwrap();

    // A second command lands, and its projection overwrites that save.
    manager
        .submit(
            command("c2", replace("node.toml", "# and node too\n")),
            UnixSeconds::new(200),
        )
        .unwrap();

    let kept: Vec<PathBuf> = std::fs::read_dir(dir.path().join("state").join(RESCUED))
        .expect("nothing was kept at all")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert_eq!(kept.len(), 1, "the edit was not kept: {kept:?}");
    assert_eq!(
        std::fs::read_to_string(&kept[0]).unwrap(),
        "# typed by a person\n"
    );
    assert!(
        kept[0].to_string_lossy().contains("server.toml"),
        "the copy does not say which file it was: {}",
        kept[0].display()
    );

    // And the config root is back to what is running.
    assert_eq!(
        std::fs::read_to_string(root.join("server.toml")).unwrap(),
        "# from a command\n"
    );
}

/// Two edits of one file that are both overwritten become two copies, not
/// one written over the other.
#[test]
fn two_overwritten_edits_are_two_copies() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");
    manager
        .submit(
            command("c1", replace("server.toml", "# running\n")),
            UnixSeconds::new(100),
        )
        .unwrap();

    for (n, text) in ["# first save\n", "# second save\n"].iter().enumerate() {
        std::fs::write(root.join("server.toml"), text).unwrap();
        manager
            .submit(
                command(
                    &format!("c{}", n + 2),
                    replace("node.toml", &format!("# {n}\n")),
                ),
                UnixSeconds::new(200),
            )
            .unwrap();
    }

    let kept: Vec<PathBuf> = std::fs::read_dir(dir.path().join("state").join(RESCUED))
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert_eq!(kept.len(), 2, "one copy overwrote the other: {kept:?}");

    let mut texts: Vec<String> = kept
        .iter()
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect();
    texts.sort();
    assert_eq!(texts, vec!["# first save\n", "# second save\n"]);
}

/// A file that matches the previous generation was nobody's edit, so
/// overwriting it keeps no copy. Otherwise every command through the API
/// would leave one.
#[test]
fn an_ordinary_overwrite_keeps_no_copy() {
    let (dir, manager) = manager();
    manager
        .submit(
            command("c1", replace("server.toml", "# first\n")),
            UnixSeconds::new(100),
        )
        .unwrap();
    manager
        .submit(
            command("c2", replace("server.toml", "# second\n")),
            UnixSeconds::new(200),
        )
        .unwrap();

    let rescued = dir.path().join("state").join(RESCUED);
    assert!(
        !rescued.exists() || std::fs::read_dir(&rescued).unwrap().next().is_none(),
        "an ordinary command left a copy behind"
    );
}

/// A projection interrupted by a crash is finished at the next start.
///
/// What that leaves is a config root still holding the **previous**
/// generation's text, which is how it is told apart from a save.
#[test]
fn a_projection_left_half_done_is_finished_at_startup() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");
    manager
        .submit(
            command("c1", replace("server.toml", "# first\n")),
            UnixSeconds::new(100),
        )
        .unwrap();
    manager
        .submit(
            command("c2", replace("server.toml", "# second\n")),
            UnixSeconds::new(200),
        )
        .unwrap();

    // What a crash between the flip and the projection leaves: the config
    // root still holds revision 1's text, and the record still says so,
    // because it is written as each file lands.
    let previous = std::fs::read(
        manager
            .generations
            .directory(Revision::new(1))
            .join("server.toml"),
    )
    .unwrap();
    std::fs::write(root.join("server.toml"), &previous).unwrap();
    let mut written = record(&manager.roots.state.path);
    written.set(Path::new("server.toml"), &previous);
    written.write(&manager.roots.state.path).unwrap();

    manager.recover(UnixSeconds::new(300)).unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("server.toml")).unwrap(),
        "# second\n",
        "the config root was left out of step"
    );
}

/// An edit made while the server was stopped is left for the reconcile.
///
/// The spec promises the reconcile picks it up and turns it into a
/// command. Projecting over it at startup would throw the save away before
/// anything could. Found by review.
#[test]
fn an_edit_made_while_stopped_is_left_for_the_reconcile() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");
    manager
        .submit(
            command("c1", replace("server.toml", "# first\n")),
            UnixSeconds::new(100),
        )
        .unwrap();
    manager
        .submit(
            command("c2", replace("server.toml", "# second\n")),
            UnixSeconds::new(200),
        )
        .unwrap();

    // Somebody edits while it is not running. This matches no generation.
    std::fs::write(root.join("server.toml"), "# typed while it was down\n").unwrap();

    manager.recover(UnixSeconds::new(300)).unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("server.toml")).unwrap(),
        "# typed while it was down\n",
        "startup wrote over an edit the reconcile was going to pick up"
    );

    // And no copy was kept, because nothing was lost.
    let rescued = dir.path().join("state").join(RESCUED);
    assert!(
        !rescued.exists() || std::fs::read_dir(&rescued).unwrap().next().is_none(),
        "an edit that was left alone was also copied"
    );
}

/// A save that races a command is overwritten and kept; one made while the
/// server was down is left alone. Same predicate, opposite action.
#[test]
fn the_two_projections_differ_only_in_what_they_do_about_an_edit() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");
    manager
        .submit(
            command("c1", replace("server.toml", "# first\n")),
            UnixSeconds::new(100),
        )
        .unwrap();

    let revision = manager.generations.current().unwrap().unwrap();
    let generation = manager.recorded_generation(revision).unwrap().unwrap();

    std::fs::write(root.join("server.toml"), "# a save\n").unwrap();
    let left = manager.project(&generation, Overwrite::NotEdits).unwrap();
    assert_eq!(left.left, vec![PathBuf::from("server.toml")]);
    assert!(left.written.is_empty());
    assert_eq!(
        std::fs::read_to_string(root.join("server.toml")).unwrap(),
        "# a save\n"
    );

    let taken = manager.project(&generation, Overwrite::Edits).unwrap();
    assert_eq!(taken.rescued.len(), 1);
    assert_eq!(taken.written, vec![PathBuf::from("server.toml")]);
    assert_eq!(
        std::fs::read_to_string(root.join("server.toml")).unwrap(),
        "# first\n"
    );
}

/// The projection will not read or write through anything but a plain file
/// in plain directories.
///
/// A pipe blocks the writer for as long as nobody writes to it, and this
/// runs holding the one lock there is, so it would stop every command. A
/// link is followed out of the config root and then written through.
/// Found by review.
#[cfg(unix)]
#[test]
fn the_projection_refuses_a_path_it_should_not_write_through() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");
    manager
        .submit(
            command("c1", replace("server.toml", "# running\n")),
            UnixSeconds::new(100),
        )
        .unwrap();

    let revision = manager.generations.current().unwrap().unwrap();
    let generation = manager.recorded_generation(revision).unwrap().unwrap();

    // A link where the file should be, pointing outside the root.
    let elsewhere = dir.path().join("elsewhere.toml");
    std::fs::write(&elsewhere, "# not the config root\n").unwrap();
    std::fs::remove_file(root.join("server.toml")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.join("server.toml")).unwrap();

    let error = manager
        .project(&generation, Overwrite::Edits)
        .expect_err("that is a link");
    assert!(error.to_string().contains("symbolic link"), "{error}");
    assert_eq!(
        std::fs::read_to_string(&elsewhere).unwrap(),
        "# not the config root\n",
        "it wrote through the link"
    );
}

/// A directory standing where a file belongs is refused rather than read.
#[test]
fn the_projection_refuses_something_that_is_not_a_file() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");
    manager
        .submit(
            command("c1", replace("server.toml", "# running\n")),
            UnixSeconds::new(100),
        )
        .unwrap();

    let revision = manager.generations.current().unwrap().unwrap();
    let generation = manager.recorded_generation(revision).unwrap().unwrap();

    std::fs::remove_file(root.join("server.toml")).unwrap();
    std::fs::create_dir(root.join("server.toml")).unwrap();

    let error = manager
        .project(&generation, Overwrite::Edits)
        .expect_err("that is a directory");
    assert!(error.to_string().contains("regular file"), "{error}");
}

/// A save that races a file being deleted is kept too. Removing the file
/// takes its text with it.
#[test]
fn an_edit_removed_by_a_deletion_is_kept() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");

    manager
        .submit(
            command(
                "add",
                Payload::CreateFile {
                    path: PathBuf::from("notes/example.md"),
                    content: "# a note\n".into(),
                },
            ),
            UnixSeconds::new(100),
        )
        .unwrap();

    // Somebody edits the zone while a delete is on its way.
    std::fs::write(root.join("notes/example.md"), "# edited before it went\n").unwrap();

    manager
        .submit(
            command(
                "remove",
                Payload::DeleteFile {
                    path: PathBuf::from("notes/example.md"),
                },
            ),
            UnixSeconds::new(200),
        )
        .unwrap();

    let kept: Vec<PathBuf> = std::fs::read_dir(dir.path().join("state").join(RESCUED))
        .expect("nothing was kept")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert_eq!(kept.len(), 1, "the edit went with the file: {kept:?}");
    assert_eq!(
        std::fs::read_to_string(&kept[0]).unwrap(),
        "# edited before it went\n"
    );
    assert!(!root.join("notes/example.md").exists());
}

/// Two projections that fail in a row leave the config root further back
/// than the parent of what is running. Comparing against the parent then
/// reads that stale text as somebody's edit, and the reconcile puts an old
/// configuration back. The marker is what stops it. Found by review.
#[test]
fn a_run_of_failed_projections_does_not_turn_stale_text_into_an_edit() {
    let (dir, manager) = manager();
    let root = dir.path().join("config");

    manager
        .submit(
            command("c1", replace("server.toml", "# a\n")),
            UnixSeconds::new(100),
        )
        .unwrap();

    // Two more revisions land, and neither projection reaches the disk.
    for (n, text) in [(2, "# b\n"), (3, "# c\n")] {
        manager
            .submit(
                command(&format!("c{n}"), replace("server.toml", text)),
                UnixSeconds::new(100),
            )
            .unwrap();
    }
    // What the failures leave: revision 1's text, and a record saying this
    // server wrote it.
    std::fs::write(root.join("server.toml"), "# a\n").unwrap();
    let mut written = record(&manager.roots.state.path);
    written.set(Path::new("server.toml"), b"# a\n");
    written.write(&manager.roots.state.path).unwrap();

    manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("server.toml")).unwrap(),
        "# c\n",
        "stale text was read as an edit and left"
    );
}

/// The record names what each file holds, and moves as each one lands.
#[test]
fn the_record_says_what_this_server_wrote() {
    let (_dir, manager) = manager();
    // A first boot records what `prepare` wrote, so the defaults are known
    // to be this server's own work before any command runs.
    let start = record(&manager.roots.state.path);
    assert!(!start.is_empty());
    assert!(start.matches(
        Path::new("node.toml"),
        Some(&std::fs::read(manager.roots.config.path.join("node.toml")).unwrap())
    ));

    manager
        .submit(
            command("c1", replace("server.toml", "# first\n")),
            UnixSeconds::new(100),
        )
        .unwrap();
    let written = record(&manager.roots.state.path);
    assert!(written.matches(Path::new("server.toml"), Some(b"# first\n")));
    assert!(!written.matches(Path::new("server.toml"), Some(b"# somebody\n")));

    manager
        .submit(
            command("c2", replace("server.toml", "# second\n")),
            UnixSeconds::new(200),
        )
        .unwrap();
    assert!(
        record(&manager.roots.state.path).matches(Path::new("server.toml"), Some(b"# second\n"))
    );
}
