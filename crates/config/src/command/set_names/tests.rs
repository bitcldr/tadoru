//! Tests of the names of a set: the rule
//! alone, then through the write path, a hand edit and a first boot.

use super::super::tests::{command, id, manager, replace};
use super::super::*;

/// The words of a new part outside ASCII.
const OUTSIDE: &str = "has a name outside ASCII that the running revision does not hold";

/// [`check_set_names`] over the config root `/c`, with `held` and `set` as text.
fn checked(held: &[&str], set: &[&str]) -> Result<(), settings::ConfigError> {
    let mut set: Vec<&Path> = set.iter().map(Path::new).collect();
    set.sort();
    check_set_names(Path::new("/c"), held.iter().map(Path::new), set)
}

/// The file and the problem of a refusal of [`checked`].
fn refused(held: &[&str], set: &[&str]) -> (PathBuf, String) {
    let error = checked(held, set).expect_err("refused");
    (error.file, error.problem)
}

/// The test of the line, by the rule: `ſ.md` (long s) beside `s.md` is refused, and so are the
/// Kelvin sign, a decomposed `é` and a part outside ASCII below an ASCII directory. The control:
/// `t.md` beside `s.md`. Break: hold the first part alone to ASCII, and `notes/ſ.md` is taken.
#[test]
fn a_new_name_outside_ascii_is_refused() {
    for new in ["ſ.md", "\u{212a}.md", "e\u{301}.md", "notes/ſ.md"] {
        let (file, problem) = refused(&["s.md"], &["s.md", new]);
        assert_eq!(file, Path::new("/c").join(new), "{new}");
        assert!(problem.starts_with(OUTSIDE), "{new}: {problem}");
    }
    checked(&["s.md"], &["s.md", "t.md"]).unwrap();
}

/// A name outside ASCII that the running revision holds stays, and so does a new file below a
/// held directory outside ASCII. A rename to another spelling outside ASCII is refused, and so is
/// a held file outside ASCII taken as a directory. The documented gap: a held `ſ.md` beside a new
/// ASCII `s.md` is taken, because telling them apart needs the Unicode tables that the check does
/// without. Break: hold every path to ASCII, and the held names are refused.
#[test]
fn a_held_name_outside_ascii_stays() {
    let held = ["notes-é.md", "notes-é/a.md", "ſ.md"];
    checked(&held, &held).unwrap();
    checked(
        &held,
        &["notes-é.md", "notes-é/a.md", "notes-é/new.md", "ſ.md"],
    )
    .unwrap();
    // The gap, named as such: the reverse alias of a held name and a new ASCII one.
    checked(&held, &["notes-é.md", "notes-é/a.md", "s.md", "ſ.md"]).unwrap();
    let (file, problem) = refused(&held, &["notes-è.md", "notes-é/a.md", "ſ.md"]);
    assert_eq!(file, Path::new("/c/notes-è.md"));
    assert!(problem.starts_with(OUTSIDE), "{problem}");
    let (file, _) = refused(&["a-é"], &["a-é/x"]);
    assert_eq!(file, Path::new("/c/a-é/x"));
}

/// Two paths of the set that differ in ASCII case alone are refused, and the new one is named. A
/// rename of a path in ASCII that changes the case alone, a delete and a create, leaves one of
/// them, and is taken. A path outside ASCII has no such rename: `Notes-é.md` is a name that the
/// running revision does not hold. Break: fold no case, and `notes.md` beside `Notes.md` is taken.
#[test]
fn two_paths_that_differ_in_case_alone_are_refused() {
    let (file, problem) = refused(&["notes.md"], &["Notes.md", "notes.md"]);
    assert_eq!(file, Path::new("/c/Notes.md"));
    assert_eq!(
        problem,
        "differs from notes.md in case alone, and a volume that ignores case takes the two for \
         one file or directory. Keep one of them"
    );
    let (file, _) = refused(&["Notes.md"], &["Notes.md", "notes.md"]);
    assert_eq!(file, Path::new("/c/notes.md"));
    checked(&["Notes.md"], &["notes.md"]).unwrap();
    let (file, problem) = refused(&["notes-é.md"], &["Notes-é.md"]);
    assert_eq!(file, Path::new("/c/Notes-é.md"));
    assert!(problem.starts_with(OUTSIDE), "{problem}");
}

/// The fold holds every entry on the way to a file, with its kind: `Notes/a.md` beside `notes/b.md`
/// is refused, and so is a file `notes` beside `NOTES/a.md`, each naming the new spelling. The
/// control: `notes/a.md` beside `notes/b.md`, one directory spelled one way. Break: fold whole
/// paths alone, and both pairs are taken.
#[test]
fn a_directory_in_another_case_is_refused() {
    let (file, problem) = refused(&["Notes/a.md"], &["Notes/a.md", "notes/b.md"]);
    assert_eq!(file, Path::new("/c/notes"));
    assert!(
        problem.starts_with("differs from Notes in case alone"),
        "{problem}"
    );
    let (file, problem) = refused(&["notes"], &["NOTES/a.md", "notes"]);
    assert_eq!(file, Path::new("/c/NOTES"));
    assert!(
        problem.starts_with("differs from notes in case alone"),
        "{problem}"
    );
    checked(&["notes/a.md"], &["notes/a.md", "notes/b.md"]).unwrap();
    // One spelling as a file and a directory is not a matter of case: the stage refuses it.
    checked(&["notes"], &["notes", "notes/a.md"]).unwrap();
}

/// A file `notes` and a file `notes/a.md` in one set is refused at the stage, not as a name in
/// another case, so the refusal does not claim a case that is not there.
#[test]
fn one_spelling_as_a_file_and_a_directory_is_refused_at_the_stage() {
    let (_dir, manager) = adopted();
    lands(&manager, "file", create("notes"));
    let error = manager
        .submit(
            command("below", create("notes/a.md")),
            UnixSeconds::new(200),
        )
        .expect_err("refused");
    assert!(!error.to_string().contains("case alone"), "{error}");
}

/// A pair in another case that the running revision holds whole stays, as the rule that keeps what
/// it holds: the set as it is, or with one of the pair gone, or with a file added below a held pair
/// of directories in a spelling it holds. A group that gains a spelling is refused, and so does one
/// whose held file is taken as a directory. Break: refuse every group of two spellings, and the
/// held pair refuses a change of anything.
#[test]
fn a_held_pair_in_another_case_stays() {
    let held = ["Notes.md", "notes.md", "server.toml"];
    checked(&held, &held).unwrap();
    checked(&held, &["Notes.md", "server.toml"]).unwrap();
    let (file, _) = refused(&held, &["NOTES.md", "Notes.md", "notes.md", "server.toml"]);
    assert_eq!(file, Path::new("/c/NOTES.md"));
    // A held spelling taken as a directory is an entry the group did not hold.
    let (file, _) = refused(&held, &["Notes.md", "notes.md/a.md", "server.toml"]);
    assert_eq!(file, Path::new("/c/notes.md"));
    let directories = ["Notes/a.md", "notes/b.md"];
    checked(&directories, &["Notes/a.md", "notes/b.md", "notes/c.md"]).unwrap();
    let (file, _) = refused(&directories, &["NOTES/c.md", "Notes/a.md", "notes/b.md"]);
    assert_eq!(file, Path::new("/c/NOTES"));
}

/// A manager with revision 1 adopted.
fn adopted() -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1))
    );
    (dir, manager)
}

fn create(path: &str) -> Payload {
    Payload::CreateFile {
        path: PathBuf::from(path),
        content: "# a note\n".into(),
    }
}

fn delete(path: &str) -> Payload {
    Payload::DeleteFile {
        path: PathBuf::from(path),
    }
}

/// The names of the directories of `generations/`, sorted.
fn generation_dirs(manager: &ConfigManager) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(manager.roots.state.path.join("generations"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The revision that `payload` makes, under the name `name`.
fn lands(manager: &ConfigManager, name: &str, payload: Payload) -> u64 {
    (manager
        .submit(command(name, payload), UnixSeconds::new(200))
        .unwrap_or_else(|error| panic!("{name}: {error}"))
        .revision)
        .value()
}

/// The refusal of `payload` under the name `name`, which leaves a failed row, the pointer where it
/// was and no new generation, and spends its revision.
fn refusal(manager: &ConfigManager, name: &str, payload: Payload) -> settings::ConfigError {
    let (pointer, before) = (
        manager.generations.current().unwrap(),
        generation_dirs(manager),
    );
    let error = match manager.submit(command(name, payload), UnixSeconds::new(200)) {
        Err(CommandError::Invalid(error)) => error,
        other => panic!("{name}: {other:?}"),
    };
    let row = manager.control.get(&id(name)).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed, "{name}");
    assert!(row.revision.is_some(), "{name}: a revision is spent");
    assert_eq!(manager.generations.current().unwrap(), pointer, "{name}");
    assert_eq!(generation_dirs(manager), before, "{name}");
    error
}

/// The test of the line through the write path: revision 2 holds `s.md`, and a create of `ſ.md`
/// or of `notes/ſ.md` is refused with the file and the setting `payload`, after the record of the
/// command and before the stage. The control: `t.md` lands, at the revision after the two spent.
/// Break: hold the first part alone to ASCII, as the check of a manifest does, and `notes/ſ.md`
/// lands.
#[test]
fn the_write_path_refuses_a_new_name_outside_ascii() {
    let (_dir, manager) = adopted();
    assert_eq!(lands(&manager, "s", create("s.md")), 2);
    for (name, path) in [("long-s", "ſ.md"), ("below", "notes/ſ.md")] {
        let error = refusal(&manager, name, create(path));
        assert_eq!(error.file, manager.roots.config.path.join(path));
        assert_eq!(error.setting.as_deref(), Some("payload"));
        assert!(error.problem.starts_with(OUTSIDE), "{}", error.problem);
    }
    assert_eq!(lands(&manager, "t", create("t.md")), 5);
}

/// A revision that an older build wrote with names outside ASCII: every change beside them lands,
/// and so do an edit and a delete of one, a new file below a held directory, the documented gap
/// of a new ASCII `s.md` beside a held `ſ.md`, and a rollback to that revision. A rename to another
/// spelling outside ASCII is refused. Break: hold every path of the set to ASCII, and the change of
/// `server.toml` is refused.
#[test]
fn the_write_path_keeps_the_names_of_the_running_revision() {
    let (_dir, manager) = adopted();
    crate::older_build_for_tests(&manager, true);
    let older = Payload::Batch(vec![
        create("notes-é.md"),
        create("notes-é/a.md"),
        create("ſ.md"),
    ]);
    let held = lands(&manager, "older", older);
    crate::older_build_for_tests(&manager, false);
    lands(&manager, "server", replace("server.toml", "# a change\n"));
    lands(&manager, "edit", replace("notes-é.md", "# edited\n"));
    lands(&manager, "below", create("notes-é/new.md"));
    lands(&manager, "gap", create("s.md"));
    let rename = Payload::Batch(vec![delete("notes-é.md"), create("notes-è.md")]);
    let error = refusal(&manager, "rename", rename);
    assert_eq!(error.file, manager.roots.config.path.join("notes-è.md"));
    lands(&manager, "delete", delete("notes-é.md"));
    lands(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(held),
        },
    );
}

/// `notes.md` beside a held `Notes.md` is refused through the write path, and a rename that
/// changes the case alone lands. Break: fold no case, and the create lands.
#[test]
fn the_write_path_refuses_two_names_that_differ_in_case_alone() {
    let (_dir, manager) = adopted();
    lands(&manager, "upper", create("Notes.md"));
    let error = refusal(&manager, "lower", create("notes.md"));
    assert_eq!(error.file, manager.roots.config.path.join("notes.md"));
    let rename = Payload::Batch(vec![delete("Notes.md"), create("notes.md")]);
    lands(&manager, "rename", rename);
}

/// A revision of an older build that holds `Notes.md` and `notes.md`, and the directories `Notes/`
/// and `notes/`: a change of `server.toml` lands, and so do a delete of one of the files and a new
/// file in a held spelling of the directory, and a delete of a file in one of the directories. The
/// control: a new `NOTES.md`, and a new file in `NOTES/`, are refused. Break: refuse every group of
/// two spellings, and the change of `server.toml` is refused.
#[test]
fn the_write_path_keeps_a_held_pair_in_another_case() {
    let (_dir, manager) = adopted();
    crate::older_build_for_tests(&manager, true);
    let older = Payload::Batch(vec![
        create("Notes.md"),
        create("notes.md"),
        create("Notes/a.md"),
        create("notes/b.md"),
    ]);
    lands(&manager, "older", older);
    crate::older_build_for_tests(&manager, false);
    lands(&manager, "server", replace("server.toml", "# a change\n"));
    lands(&manager, "below", create("notes/c.md"));
    let error = refusal(&manager, "upper", create("NOTES.md"));
    assert_eq!(error.file, manager.roots.config.path.join("NOTES.md"));
    let error = refusal(&manager, "upper-directory", create("NOTES/d.md"));
    assert_eq!(error.file, manager.roots.config.path.join("NOTES"));
    lands(&manager, "delete", delete("notes.md"));
    lands(&manager, "delete-below", delete("Notes/a.md"));
}

/// A rename by hand that changes the case of a name alone, in a pass of the config root, lands in
/// one revision: the pass carries the removal and the addition as one change. The reverse rename is
/// the control, and so is a directory renamed with two files in it. Break: one command per file,
/// and the addition, which sorts first, is refused beside the held name.
#[test]
fn a_rename_by_hand_that_changes_the_case_alone_lands() {
    let (_dir, manager) = adopted();
    let manager = Arc::new(manager);
    let reconciler = crate::watcher::Reconciler::new(Arc::clone(&manager));
    let root = manager.roots.config.path.clone();
    std::fs::write(root.join("notes.md"), "# a note\n").unwrap();
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/a.md"), "# a\n").unwrap();
    std::fs::write(root.join("docs/b.md"), "# b\n").unwrap();
    let passed = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(passed.refused.is_empty(), "{passed:?}");
    for (from, to) in [
        ("notes.md", "Notes.md"),
        ("Notes.md", "notes.md"),
        ("docs", "Docs"),
    ] {
        std::fs::rename(root.join(from), root.join(to)).unwrap();
        let passed = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
        assert!(passed.refused.is_empty(), "{from} -> {to}: {passed:?}");
        assert_eq!(passed.applied.len(), 1, "{from} -> {to}: {passed:?}");
        let files = manager.files_of(passed.applied[0].1).unwrap();
        assert!(
            files.keys().any(|path| path.starts_with(to)),
            "{from} -> {to}"
        );
        assert!(
            !files.keys().any(|path| path.starts_with(from)),
            "{from} -> {to}"
        );
    }
}

/// Two renames by hand in one pass that share no entry are two commands. A revision of an older
/// build holds `Notes.md`, `notes.md` and `readme.md`; one pass renames `notes.md` to a new
/// spelling `NOTES.md`, which is refused, `readme.md` to `README.md` and `docs/` with two files to
/// `Docs/`. The two others land, each in a command of its own. Break: one command for every rename
/// of the pass, and the refusal takes the other two with it.
#[test]
fn a_refused_rename_by_hand_holds_up_no_other() {
    let (_dir, manager) = adopted();
    let manager = Arc::new(manager);
    let reconciler = crate::watcher::Reconciler::new(Arc::clone(&manager));
    let root = manager.roots.config.path.clone();
    for name in [
        "Notes.md",
        "notes.md",
        "readme.md",
        "docs/a.md",
        "docs/b.md",
    ] {
        std::fs::create_dir_all(root.join(name).parent().unwrap()).unwrap();
        std::fs::write(root.join(name), "# a note\n").unwrap();
    }
    crate::older_build_for_tests(&manager, true);
    let passed = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    crate::older_build_for_tests(&manager, false);
    assert!(passed.refused.is_empty(), "{passed:?}");
    for (from, to) in [
        ("notes.md", "NOTES.md"),
        ("readme.md", "README.md"),
        ("docs", "Docs"),
    ] {
        std::fs::rename(root.join(from), root.join(to)).unwrap();
    }
    let passed = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert_eq!(passed.refused.len(), 1, "{passed:?}");
    assert!(passed.refused[0].1.contains("NOTES.md"), "{passed:?}");
    assert_eq!(passed.applied.len(), 2, "{passed:?}");
    let revision = manager.generations.current().unwrap().unwrap();
    let files = manager.files_of(revision).unwrap();
    for (path, held) in [
        ("README.md", true),
        ("readme.md", false),
        ("Docs/a.md", true),
        ("Docs/b.md", true),
        ("docs/a.md", false),
        ("NOTES.md", false),
        ("notes.md", true),
        ("Notes.md", true),
    ] {
        assert_eq!(
            files.contains_key(Path::new(path)),
            held,
            "{path}: {files:?}"
        );
    }
}

/// A hand edit that adds `ſ.md` to the config root is refused at its pass, at a start and after
/// it, and the running revision stays. The control: a hand edit that adds `t.md` lands. Break: run
/// the rule for a command of the API alone, not for a change of the files, and the hand edit
/// lands.
#[test]
fn a_hand_edit_with_a_new_name_outside_ascii_is_refused() {
    let (_dir, manager) = adopted();
    let manager = Arc::new(manager);
    let reconciler = crate::watcher::Reconciler::new(Arc::clone(&manager));
    std::fs::write(manager.roots.config.path.join("ſ.md"), "# a note\n").unwrap();
    for at_start in [true, false] {
        let passed = match at_start {
            true => reconciler.reconcile_at_start(UnixSeconds::new(300)),
            false => reconciler.reconcile(UnixSeconds::new(400)),
        }
        .unwrap();
        assert!(passed.applied.is_empty(), "{at_start}: {passed:?}");
        assert!(
            passed.refused.iter().any(|(_, why)| why.contains(OUTSIDE)),
            "{at_start}: {passed:?}"
        );
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(Revision::new(1))
        );
    }
    std::fs::remove_file(manager.roots.config.path.join("ſ.md")).unwrap();
    std::fs::write(manager.roots.config.path.join("t.md"), "# a note\n").unwrap();
    let passed = reconciler.reconcile(UnixSeconds::new(500)).unwrap();
    assert_eq!(passed.applied.len(), 1, "{passed:?}");
}

/// A first boot holds no revision, so a config root with a name outside ASCII is refused at its
/// adoption, and no revision runs. The control: the same root with an ASCII name is adopted.
/// Break: hold the config root of a first boot as the running revision, and the name lands.
#[test]
fn a_first_boot_refuses_a_name_outside_ascii() {
    for name in ["ſ.md", "s.md"] {
        let (_dir, manager) = manager();
        std::fs::write(manager.roots.config.path.join(name), "# a note\n").unwrap();
        let adopted = manager.adopt(UnixSeconds::new(100));
        match name {
            "ſ.md" => {
                let error = adopted.expect_err("refused");
                assert!(error.to_string().contains(OUTSIDE), "{error}");
                assert_eq!(manager.generations.current().unwrap(), None);
            }
            _ => assert_eq!(adopted.unwrap(), Some(Revision::new(1))),
        }
    }
}

/// Where a volume takes two names of a generation for one file, the generation fails its check,
/// even with the same content: the check walks the directory, and the entry that nothing meets is a
/// file that is gone. A volume that folds is not at hand here, so the collapse is made by deleting
/// one name, as such a volume lists one entry for the two. The control: the generation as written
/// verifies.
#[test]
fn a_generation_whose_two_names_land_on_one_file_fails_its_check() {
    let (_dir, manager) = adopted();
    crate::older_build_for_tests(&manager, true);
    let pair = Payload::Batch(vec![create("s.md"), create("ſ.md")]);
    let revision = lands(&manager, "pair", pair);
    crate::older_build_for_tests(&manager, false);
    let generation = manager
        .recorded_generation(Revision::new(revision))
        .unwrap()
        .unwrap();
    manager.generations.verify(&generation).unwrap();
    std::fs::remove_file(
        manager
            .generations
            .directory(Revision::new(revision))
            .join("ſ.md"),
    )
    .unwrap();
    let error = manager.generations.verify(&generation).unwrap_err();
    assert!(
        error
            .problem
            .contains("is in what was recorded for the generation and not in the generation"),
        "{error}"
    );
}
