//! Tests of a command that names a file that the walk of the config root skips:
//! a name that starts with `.`, or ends with `~` or `.tmp`, or
//! `bootstrap.toml` at the top. The stage used to write such a file and the manifest record it, and
//! the next command, which reads the set by the walk, dropped it.

use std::path::{Path, PathBuf};

use super::tests::{command, id, manager, replace};
use super::*;

/// The tail of every refusal of a skipped name.
const TAIL: &str = ", and the walk of the config root skips such a name, so a command cannot \
                    write this path. Choose another name";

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

/// The names of the directories of `generations/`, sorted.
fn generation_dirs(manager: &ConfigManager) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(manager.roots.state.path.join("generations"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The refusal of `payload`, which must be the words of an invalid configuration.
fn refusal(manager: &ConfigManager, name: &str, payload: Payload) -> ConfigError {
    match manager.submit(command(name, payload), UnixSeconds::new(200)) {
        Err(CommandError::Invalid(error)) => error,
        other => panic!("{name}: {other:?}"),
    }
}

/// Each rule of the walk, by a literal name: the refusal names the file and the rule, the pointer
/// and the directories of the generations stay as they were, and the command is a failed row whose
/// revision number is spent, so the next change is revision 8.
#[test]
fn a_file_under_a_name_the_walk_skips_is_refused_and_nothing_moves() {
    let (_dir, manager) = adopted();
    let before = generation_dirs(&manager);
    let starts = "has a name that starts with `.`";
    let bootstrap = "is bootstrap.toml or a path inside it, and that file says where the roots \
                     are and is no file of a revision";
    let cases = [
        (".x", starts),
        ("x~", "has a name that ends with `~`"),
        ("x.tmp", "has a name that ends with `.tmp`"),
        ("bootstrap.toml", bootstrap),
        ("bootstrap.toml/x", bootstrap),
        ("notes/.x", starts),
    ];
    for (n, (path, rule)) in cases.iter().enumerate() {
        let name = format!("skip-{n}");
        let error = refusal(&manager, &name, create(path));
        assert_eq!(error.file, manager.roots.config.path.join(path), "{path}");
        assert_eq!(error.setting.as_deref(), Some("payload"), "{path}");
        assert_eq!(error.problem, format!("{rule}{TAIL}"), "{path}");
        let row = manager.control.get(&id(&name)).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{path}");
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(Revision::new(1)),
            "{path}"
        );
        assert_eq!(generation_dirs(&manager), before, "{path}");
    }
    let applied = manager
        .submit(
            command("after", replace("server.toml", "# after\n")),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert_eq!(applied.revision, 2 + cases.len() as u64);
}

/// A change, a removal and a replace of such a name meet the same words, and not the words of a
/// file that is not there.
#[test]
fn every_payload_that_names_a_skipped_file_is_refused_the_same_way() {
    let (_dir, manager) = adopted();
    let payloads = [
        (".server.toml", replace(".server.toml", "# x\n")),
        (
            "x.tmp",
            Payload::Set {
                path: PathBuf::from("x.tmp"),
                setting: "max_retries".into(),
                value: "3".into(),
            },
        ),
        (
            "x~",
            Payload::Unset {
                path: PathBuf::from("x~"),
                setting: "max_retries".into(),
            },
        ),
        (
            ".x",
            Payload::DeleteFile {
                path: PathBuf::from(".x"),
            },
        ),
    ];
    for (n, (path, payload)) in payloads.into_iter().enumerate() {
        let error = refusal(&manager, &format!("kind-{n}"), payload);
        assert!(error.problem.ends_with(TAIL), "{path}: {error}");
        assert_eq!(error.file, manager.roots.config.path.join(path));
    }
}

/// A batch with one such file is refused whole: the good file does not land either.
#[test]
fn a_batch_with_one_skipped_name_is_refused_whole() {
    let (_dir, manager) = adopted();
    let batch = Payload::Batch(vec![create("notes.md"), create("notes.md~")]);
    let error = refusal(&manager, "batch", batch);
    assert_eq!(
        error.problem,
        format!("has a name that ends with `~`{TAIL}")
    );
    let files = manager.files_of(Revision::new(1)).unwrap();
    assert!(!files.contains_key(Path::new("notes.md")));
}

/// The dry run answers the same refusal and writes no row.
#[test]
fn the_dry_run_answers_the_same_refusal() {
    let (_dir, manager) = adopted();
    let checked = manager.check(&command("dry", create("x~")), false, UnixSeconds::new(200));
    match checked.outcome {
        Err(CommandError::Invalid(error)) => {
            assert_eq!(
                error.problem,
                format!("has a name that ends with `~`{TAIL}")
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(manager.control.get(&id("dry")).unwrap().is_none());
}

/// The edges of the rule: case counts, a dot after `.tmp` is another name, a slash at the end is
/// dropped by the path, and a path that leaves the root or starts with `./` keeps the words of a
/// path of a file set. `zones/a/bootstrap.toml` is a control: the zone rule refuses it, and not
/// this one, because the rule of `bootstrap.toml` is about the top.
#[test]
fn the_edges_of_the_rule() {
    let (_dir, manager) = adopted();
    for (n, path) in [".X", "X~", "x.tmp/"].into_iter().enumerate() {
        let error = refusal(&manager, &format!("edge-{n}"), create(path));
        assert!(error.problem.ends_with(TAIL), "{path}: {error}");
    }
    for (n, path) in ["Bootstrap.toml", "x.tmp."].into_iter().enumerate() {
        manager
            .submit(
                command(&format!("kept-{n}"), create(path)),
                UnixSeconds::new(300),
            )
            .unwrap_or_else(|error| panic!("{path}: {error}"));
    }
    let left = refusal(&manager, "left", create("../.x"));
    assert!(
        left.problem
            .contains("leaves the generation's own directory"),
        "{left}"
    );
    let here = refusal(&manager, "here", create("./.x"));
    assert!(here.problem.contains("holds a `.` component"), "{here}");
    let zone = refusal(&manager, "zone", create("zones/a/bootstrap.toml"));
    assert!(zone.problem.contains("is not a file of a zone"), "{zone}");
}

/// A name that is not UTF-8 is read as text with a stand-in, as the walk reads it, so one that ends
/// in `~` is refused.
#[cfg(unix)]
#[test]
fn a_name_that_is_not_text_and_ends_in_a_tilde_is_refused() {
    use std::os::unix::ffi::OsStrExt as _;
    let (_dir, manager) = adopted();
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(b"x\xff~"));
    let payload = Payload::CreateFile {
        path,
        content: String::new(),
    };
    let error = refusal(&manager, "not-text", payload);
    assert_eq!(
        error.problem,
        format!("has a name that ends with `~`{TAIL}")
    );
}

/// A delete of a path that leaves the config root is refused by the rule of a path, as an invalid
/// change, before the walk of the set is asked whether the file is there. It used to answer that
/// the file is missing. The path rule comes first for every payload, so a delete is no exception.
#[test]
fn a_delete_of_a_path_that_leaves_the_root_is_an_invalid_change() {
    let (_dir, manager) = adopted();
    let delete = Payload::DeleteFile {
        path: PathBuf::from("../plain"),
    };
    let error = refusal(&manager, "outside", delete);
    assert!(
        error
            .problem
            .contains("leaves the generation's own directory"),
        "{error}"
    );
}

/// The first member of a batch that is refused is the one named, in the order of the batch.
#[test]
fn a_batch_names_its_first_skipped_member() {
    let (_dir, manager) = adopted();
    let batch = Payload::Batch(vec![create("z~"), create(".a")]);
    let error = refusal(&manager, "order", batch);
    assert_eq!(error.file, manager.roots.config.path.join("z~"));
}

/// A revision that a build before this refusal wrote, with `.notes` in its record: the scan of the
/// running record names it, the next change leaves it out, a rollback to it is refused with words
/// that say why and a path under the state root, and the copy that the projection wrote stays in
/// the config root, which nothing deletes. The switch of an older build needs debug assertions.
#[cfg(debug_assertions)]
#[test]
fn a_revision_an_older_build_wrote_with_such_a_file() {
    let (_dir, manager) = manager();
    crate::older_build_for_tests(&manager, true);
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1))
    );
    let legacy = manager
        .submit(command("legacy", create(".notes")), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(legacy.revision, 2);
    assert_eq!(
        manager.skipped_in_current().unwrap(),
        Some(SkippedFiles {
            revision: Revision::new(2),
            paths: vec![PathBuf::from(".notes")],
        })
    );

    manager
        .submit(
            command("next", replace("server.toml", "# next\n")),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert_eq!(manager.skipped_in_current().unwrap(), None);
    assert!(
        !manager
            .files_of(Revision::new(3))
            .unwrap()
            .contains_key(Path::new(".notes"))
    );
    assert!(manager.roots.config.path.join(".notes").exists());

    let rollback = Payload::Rollback {
        to: Revision::new(2),
    };
    let error = refusal(&manager, "back", rollback);
    // Under the state root, so the words show no directory of the machine.
    assert_eq!(error.file, PathBuf::from("generations/2/.notes"));
    assert_eq!(
        error.problem,
        "has a name that starts with `.`, and the walk of the config root skips such a name. \
         Revision 2 was recorded with the file, so a rollback cannot put back all that it held. \
         Choose another revision"
    );
}
