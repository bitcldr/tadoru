//! A rename by hand in ASCII case alone, and the rename back. On a disk that ignores case both
//! names reach one file, so what this server wrote under the old name must not outlive the rename.

use super::*;

/// Whether the disk of `dir` takes two names in another case for one file.
fn ignores_case(dir: &tempfile::TempDir) -> bool {
    std::fs::write(dir.path().join("Case"), "").unwrap();
    let ignores = dir.path().join("cASE").exists();
    std::fs::remove_file(dir.path().join("Case")).unwrap();
    if !ignores {
        eprintln!("this disk tells the two names apart, so the fault cannot show here");
    }
    ignores
}

/// The notes, by name with their text: those that run, and those on the disk.
type Notes = Vec<(String, String)>;

fn both(dir: &tempfile::TempDir, manager: &ConfigManager) -> (Notes, Notes) {
    let revision = manager.generations().current().unwrap().unwrap();
    let running = manager.files_of(revision).unwrap();
    let on_disk = crate::command::read_set(&config(dir)).unwrap();
    let names = |set: &crate::generation::FileSet| {
        set.iter()
            .map(|(path, (text, _))| {
                let text = String::from_utf8(text.to_vec()).unwrap();
                (path.display().to_string(), text)
            })
            .filter(|(path, _)| path.contains(".md"))
            .collect()
    };
    (names(&running), names(&on_disk))
}

fn recorded(dir: &tempfile::TempDir) -> Vec<String> {
    crate::projected::Record::read(&dir.path().join("state"))
        .usable()
        .unwrap()
        .paths()
        .map(|path| path.display().to_string())
        .filter(|path| path.contains(".md"))
        .collect()
}

/// One note, with the text of these tests.
fn mine(path: &str) -> Notes {
    vec![(path.into(), "# mine\n".into())]
}

fn pass(reconciler: &Reconciler, at: i64) {
    let done = reconciler.reconcile(UnixSeconds::new(at)).unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
}

/// A file renamed to another case and back, a pass after each. The file and its text are in the
/// root and in the running revision, and the record holds the name of the moment alone. The same
/// for a directory with a file in it. Break: look with [`crate::walk::there_below`] alone, and on a
/// disk that ignores case the file is gone from both after the rename back.
#[test]
fn a_rename_in_case_and_back_keeps_the_file() {
    for (one, other, from, to) in [
        (
            "notes/old.md",
            "notes/Old.md",
            "notes/old.md",
            "notes/Old.md",
        ),
        ("notes/a.md", "Notes/a.md", "notes", "Notes"),
    ] {
        let (dir, manager, reconciler) = setup();
        ignores_case(&dir);
        first_revision(&manager);
        let root = config(&dir);
        std::fs::create_dir_all(root.join("notes")).unwrap();
        std::fs::write(root.join(one), "# mine\n").unwrap();
        pass(&reconciler, 200);

        std::fs::rename(root.join(from), root.join(to)).unwrap();
        pass(&reconciler, 300);
        assert_eq!(both(&dir, &manager), (mine(other), mine(other)));
        assert_eq!(recorded(&dir), [other]);

        std::fs::rename(root.join(to), root.join(from)).unwrap();
        pass(&reconciler, 400);
        assert_eq!(both(&dir, &manager), (mine(one), mine(one)));
        assert_eq!(recorded(&dir), [one]);
    }
}

/// A revision that runs `notes/Old.md`, with an entry of the record for `notes/old.md` beside the
/// one that the server wrote.
fn with_the_old_entry() -> (tempfile::TempDir, Arc<ConfigManager>, Reconciler) {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let (root, state) = (config(&dir), dir.path().join("state"));
    std::fs::create_dir_all(root.join("notes")).unwrap();
    std::fs::write(root.join("notes/Old.md"), "# mine\n").unwrap();
    pass(&reconciler, 200);
    let mut record = crate::projected::Record::read(&state).usable().unwrap();
    record.set(Path::new("notes/old.md"), b"# mine\n");
    record.write(&state).unwrap();
    assert_eq!(recorded(&dir), ["notes/Old.md", "notes/old.md"]);
    (dir, manager, reconciler)
}

/// The old name leaves the record also where the projection fails later on, at a link in the config
/// root. Break: drop the entry at the end of the projection alone.
#[test]
fn the_old_name_goes_before_a_step_that_fails() {
    let (dir, manager, _reconciler) = with_the_old_entry();
    let root = config(&dir);
    std::os::unix::fs::symlink("nowhere", root.join("linked.md")).unwrap();
    assert!(
        crate::command::read_set(&root).is_err(),
        "the walk refuses it"
    );
    let _ = manager.recover(UnixSeconds::new(300));
    assert_eq!(recorded(&dir), ["notes/Old.md"]);
}

/// The old name leaves the record also where the rename comes while the projection runs, after its
/// first look. Break: look at the start of the projection alone, and on a disk that ignores case the
/// old name stays.
#[test]
fn the_old_name_goes_where_the_rename_comes_in_the_projection() {
    let (dir, manager, _reconciler) = with_the_old_entry();
    let notes = config(&dir).join("notes");
    std::fs::rename(notes.join("Old.md"), notes.join("old.md")).unwrap();
    let renamed = std::rc::Rc::new(std::cell::Cell::new(false));
    let seen = std::rc::Rc::clone(&renamed);
    let hooked = crate::walk::hook(move |path, at| {
        if at == crate::walk::Point::File
            && path.ends_with("config/notes/Old.md")
            && !seen.replace(true)
        {
            std::fs::rename(notes.join("old.md"), notes.join("Old.md")).unwrap();
        }
    });
    manager.recover(UnixSeconds::new(300)).unwrap();
    drop(hooked);
    assert!(renamed.get(), "the hook never ran");
    assert_eq!(recorded(&dir), ["notes/Old.md"]);
}

/// An entry of a path that the generation holds in no case stays while the disk still finds the
/// file: a deletion that did not finish is this server's to finish. Break: drop each entry whose
/// exact name is not on the disk.
#[test]
fn an_entry_with_no_other_spelling_in_the_generation_stays() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let root = config(&dir);
    if !ignores_case(&dir) {
        return;
    }
    std::fs::write(root.join("Stray.md"), "# mine\n").unwrap();
    let state = dir.path().join("state");
    let mut record = crate::projected::Record::read(&state).usable().unwrap();
    record.set(Path::new("stray.md"), b"# mine\n");
    record.write(&state).unwrap();
    // The projection of a start, which leaves the stray file for the first pass.
    drop(reconciler);
    manager.recover(UnixSeconds::new(300)).unwrap();
    assert!(recorded(&dir).contains(&"stray.md".to_string()));
}

/// The look by the exact name of each step.
#[test]
fn a_name_counts_byte_for_byte() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("Notes")).unwrap();
    std::fs::write(dir.path().join("Notes/a.md"), "x").unwrap();
    let named = |path: &str| crate::walk::named_below(dir.path(), Path::new(path));
    assert!(named("Notes/a.md").unwrap());
    assert!(named("Notes").unwrap());
    for path in ["notes/a.md", "Notes/A.md", "Notes/b.md", "gone/a.md"] {
        assert!(!named(path).unwrap(), "{path}");
    }
    assert!(named("Notes/a.md/x").is_err(), "a file is no directory");
    assert!(named("../x").is_err());
}
