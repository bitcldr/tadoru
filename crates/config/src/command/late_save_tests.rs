//! A save that comes in the last moment before the server writes a file back or removes it. The
//! hook of the walk makes the save in the window itself, and each test holds that it ran.

use std::cell::Cell;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::tests::{command, manager, record, replace, roots_of};
use super::*;
use crate::testing::logged;
use crate::walk::{Hooked, Point, hook, without_exchange, without_links};

const SAVED: &str = "# saved in the last moment\n";

/// Run `change` once, at `point` of the file `name`. The cell says whether it ran.
fn once(point: Point, name: &'static str, change: impl FnOnce(&Path) + 'static) -> Once {
    let fired = Rc::new(Cell::new(false));
    let seen = Rc::clone(&fired);
    let mut change = Some(change);
    let hooked = hook(move |path, at| {
        if at == point
            && path.ends_with(name)
            && let Some(change) = change.take()
        {
            seen.set(true);
            change(path);
        }
    });
    Once { fired, hooked }
}

struct Once {
    fired: Rc<Cell<bool>>,
    hooked: Hooked,
}

impl Once {
    fn ran(self) {
        assert!(self.fired.get(), "the hook never ran");
        drop(self.hooked);
    }
}

/// Save as an editor does that writes a new file and renames it over the old one.
fn save_by_rename(path: &Path, text: &str) {
    let beside = path.with_extension("editor");
    std::fs::write(&beside, text).unwrap();
    std::fs::rename(beside, path).unwrap();
}

/// The copies in `overwritten`, by name, with their text.
fn copies(dir: &tempfile::TempDir) -> Vec<(String, String)> {
    let mut kept: Vec<(String, String)> = std::fs::read_dir(dir.path().join("state").join(RESCUED))
        .map(|listing| {
            listing
                .map(|entry| {
                    let entry = entry.unwrap();
                    (
                        entry.file_name().to_string_lossy().into_owned(),
                        std::fs::read_to_string(entry.path()).unwrap(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    kept.sort();
    kept
}

/// The hidden names in `directory`.
fn hidden(directory: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            crate::walk::name_behind(path.file_name().unwrap()).is_some()
                || path.extension().is_some_and(|end| end == "tmp")
        })
        .collect()
}

fn text(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path).unwrap()
}

/// A manager whose first command wrote `server.toml`.
fn running() -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    submit(&manager, "c1", replace("server.toml", "# running\n"));
    (dir, manager)
}

fn submit(manager: &ConfigManager, name: &str, payload: Payload) {
    manager
        .submit(command(name, payload), UnixSeconds::new(100))
        .unwrap();
}

/// The last save before the write is in `overwritten`, the log names it, and the root holds the
/// revision: for an editor that writes into the file, and for one that renames a new file over it.
/// Break: compare the bytes that the look before read, and the save is lost with no line.
#[test]
fn a_save_right_before_the_write_is_kept() {
    let saves: [fn(&Path, &str); 2] = [
        |path, text| std::fs::write(path, text).unwrap(),
        save_by_rename,
    ];
    for save in saves {
        let (dir, manager) = running();
        let saved = once(Point::Renaming, "config/server.toml", move |path| {
            save(path, SAVED);
        });
        let said = logged(|| submit(&manager, "c2", replace("server.toml", "# c2\n")));
        saved.ran();

        let root = dir.path().join("config");
        assert_eq!(text(root.join("server.toml")), "# c2\n");
        assert_eq!(
            copies(&dir),
            [("server.toml".to_string(), SAVED.to_string())]
        );
        assert!(said.contains("was saved in the moment before"), "{said}");
        assert!(said.contains("overwritten/server.toml"), "{said}");
        assert_eq!(hidden(&root), Vec::<PathBuf>::new());
        assert!(
            record(&dir.path().join("state")).matches(Path::new("server.toml"), Some(b"# c2\n"))
        );
    }
}

/// The same right before a removal. Break: unlink the name, as before.
#[test]
fn a_save_right_before_the_removal_is_kept() {
    let (dir, manager) = running();
    submit(
        &manager,
        "c2",
        Payload::CreateFile {
            path: "notes.md".into(),
            content: "# a note\n".into(),
        },
    );
    let saved = once(Point::Taking, "config/notes.md", |path| {
        save_by_rename(path, SAVED);
    });
    let said = logged(|| {
        submit(
            &manager,
            "c3",
            Payload::DeleteFile {
                path: "notes.md".into(),
            },
        )
    });
    saved.ran();

    let root = dir.path().join("config");
    assert!(!root.join("notes.md").exists());
    assert_eq!(copies(&dir), [("notes.md".to_string(), SAVED.to_string())]);
    assert!(said.contains("overwritten/notes.md"), "{said}");
    assert_eq!(hidden(&root), Vec::<PathBuf>::new());
}

/// An edit that the look found, and a second save after its copy: two copies and two lines.
#[test]
fn an_edit_and_a_later_save_are_two_copies() {
    let (dir, manager) = running();
    std::fs::write(dir.path().join("config/server.toml"), "# an edit\n").unwrap();
    let saved = once(Point::Renaming, "config/server.toml", |path| {
        std::fs::write(path, SAVED).unwrap();
    });
    let said = logged(|| submit(&manager, "c2", replace("server.toml", "# c2\n")));
    saved.ran();
    assert_eq!(
        copies(&dir),
        [
            ("server.toml".to_string(), "# an edit\n".to_string()),
            ("server.toml.1".to_string(), SAVED.to_string()),
        ]
    );
    assert!(said.contains("an edit was overwritten"), "{said}");
    assert!(said.contains("was saved in the moment before"), "{said}");
}

/// Where no copy can be made, nobody deletes the save. The refusal names the hidden file that
/// holds it, for a write and for a removal, and no line says that the text is kept. Break: delete
/// the taken file before the copy.
#[test]
fn a_late_save_with_no_copy_stays_and_the_refusal_says_where() {
    let (dir, manager) = running();
    submit(
        &manager,
        "c2",
        Payload::CreateFile {
            path: "notes.md".into(),
            content: "# a note\n".into(),
        },
    );
    let root = dir.path().join("config");
    symlink(
        dir.path().join("nowhere"),
        dir.path().join("state").join(RESCUED),
    )
    .unwrap();
    for (n, name, point, payload) in [
        (
            0,
            "server.toml",
            Point::Renaming,
            replace("server.toml", "# c3\n"),
        ),
        (
            1,
            "notes.md",
            Point::Taking,
            Payload::DeleteFile {
                path: "notes.md".into(),
            },
        ),
    ] {
        let end: &'static str = if n == 0 {
            "config/server.toml"
        } else {
            "config/notes.md"
        };
        let saved = once(point, end, |path| save_by_rename(path, SAVED));
        let said = logged(|| submit(&manager, &format!("kept-{n}"), payload));
        saved.ran();
        let left = hidden(&root);
        assert_eq!(left.len(), n + 1, "{left:?}");
        let mine = left
            .iter()
            .find(|path| crate::walk::name_behind(path.file_name().unwrap()) == Some(name))
            .unwrap();
        assert_eq!(text(mine), SAVED);
        assert!(said.contains(&mine.display().to_string()), "{said}");
        assert!(!said.contains("the text of the save is kept"), "{said}");
        assert!(!said.contains("The edit stays in its file"), "{said}");
    }
}

/// A stop between the write and the copy leaves the save under a hidden name. The next start
/// copies it to `overwritten`, says so and deletes the hidden file. The running text of the same file
/// goes with no copy. Break: leave the names alone, or take the text of any file for known.
#[test]
fn a_start_settles_what_a_stop_left() {
    let (dir, manager) = running();
    let root = dir.path().join("config");
    drop(manager);
    let taken = root.join(".server.toml.4711.0123456789abcdef.tadoru.tmp");
    std::fs::write(&taken, SAVED).unwrap();
    std::fs::write(
        root.join(".server.toml.4711.0123456789abcde0.tadoru.tmp"),
        "# running\n",
    )
    .unwrap();
    // The same text beside another file is a save of that file.
    std::fs::write(
        root.join(".node.toml.4711.0123456789abcde1.tadoru.tmp"),
        "# running\n",
    )
    .unwrap();
    // No name of this form: a file of a person, or of another program.
    std::fs::write(
        root.join(".server.toml.4711.0123456789abcdef.tmp"),
        "# running\n",
    )
    .unwrap();
    std::fs::write(root.join(".server.toml.swp"), "# an editor\n").unwrap();
    std::fs::write(
        root.join(".server.toml.x.0123456789abcdef.tadoru.tmp"),
        "# mine\n",
    )
    .unwrap();

    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let said = logged(|| {
        manager.recover(UnixSeconds::new(200)).unwrap();
    });
    assert_eq!(
        copies(&dir),
        [
            ("node.toml".to_string(), "# running\n".to_string()),
            ("server.toml".to_string(), SAVED.to_string()),
        ]
    );
    assert!(said.contains("was left under a hidden name"), "{said}");
    assert!(!taken.exists());
    let mut names: Vec<String> = std::fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with('.'))
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            ".server.toml.4711.0123456789abcdef.tmp",
            ".server.toml.swp",
            ".server.toml.x.0123456789abcdef.tadoru.tmp",
        ]
    );
}

/// A write that took a save and could not copy it leaves what a stop at that moment leaves. The
/// next start, with the way to the copies open again, keeps the save in `overwritten`.
#[test]
fn a_stop_before_the_copy_loses_no_save() {
    let (dir, manager) = running();
    let state = dir.path().join("state");
    symlink(dir.path().join("nowhere"), state.join(RESCUED)).unwrap();
    let saved = once(Point::Renaming, "config/server.toml", |path| {
        std::fs::write(path, SAVED).unwrap();
    });
    submit(&manager, "c2", replace("server.toml", "# c2\n"));
    saved.ran();
    std::fs::remove_file(state.join(RESCUED)).unwrap();
    drop(manager);

    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(
        copies(&dir),
        [("server.toml".to_string(), SAVED.to_string())]
    );
    assert_eq!(text(dir.path().join("config/server.toml")), "# c2\n");
    assert_eq!(hidden(&dir.path().join("config")), Vec::<PathBuf>::new());
}

/// An editor that empties the file and writes the text a moment later: the write takes the file in
/// between. Its second look finds the text. Break: delete after the first read.
#[test]
fn an_editor_that_still_writes_is_read_again() {
    use std::io::Write as _;
    let (dir, manager) = running();
    let mut open: Option<std::fs::File> = None;
    let fired = Rc::new(Cell::new(0));
    let seen = Rc::clone(&fired);
    let hooked = hook(move |path, at| {
        if !path.ends_with("config/server.toml") {
            return;
        }
        match at {
            Point::Renaming => {
                open = Some(std::fs::File::create(path).unwrap());
                seen.set(seen.get() + 1);
            }
            Point::Judged => {
                if let Some(mut file) = open.take() {
                    file.write_all(SAVED.as_bytes()).unwrap();
                    seen.set(seen.get() + 1);
                }
            }
            _ => {}
        }
    });
    submit(&manager, "c2", replace("server.toml", "# c2\n"));
    drop(hooked);
    assert_eq!(fired.get(), 2, "the hooks never ran");
    assert!(
        copies(&dir).iter().any(|(_, text)| text == SAVED),
        "{:?}",
        copies(&dir)
    );
}

/// A refused deletion puts the file back only where nothing is: a file that arrived after the look
/// stays, and the next pass takes it. Break: write over it.
#[test]
fn a_file_that_arrives_where_one_is_put_back_stays() {
    let (dir, manager) = running();
    let file = dir.path().join("config/server.toml");
    std::fs::remove_file(&file).unwrap();
    let arrived = once(Point::File, "config/server.toml", |path| {
        std::fs::write(path, SAVED).unwrap();
    });
    let done = manager
        .restore_missing(&[PathBuf::from("server.toml")])
        .unwrap();
    arrived.ran();
    assert!(done.written.is_empty(), "{done:?}");
    assert_eq!(text(&file), SAVED);
    assert!(copies(&dir).is_empty());
}

/// The same on a disk that takes no hard link and has no rename that refuses a taken name. The log
/// says once what such a disk can lose. Break: rename with no look, or say nothing.
#[test]
fn a_file_that_arrives_stays_on_a_disk_with_no_exclusive_step() {
    let (dir, manager) = running();
    let file = dir.path().join("config/server.toml");
    std::fs::remove_file(&file).unwrap();
    let arrived = once(Point::Placing, "config/server.toml", |path| {
        std::fs::write(path, SAVED).unwrap();
    });
    let put_back = || {
        manager
            .restore_missing(&[PathBuf::from("server.toml")])
            .unwrap()
            .written
    };
    let both = || {
        assert!(put_back().is_empty());
        assert_eq!(text(&file), SAVED);
        // The control: with nothing in its way, the file is put back.
        std::fs::remove_file(&file).unwrap();
        assert_eq!(put_back(), [PathBuf::from("server.toml")]);
        assert_eq!(text(&file), "# running\n");
    };
    let said = logged(|| without_exchange(|| without_links(both)));
    arrived.ran();
    assert_eq!(
        said.matches("cannot exchange two files").count(),
        1,
        "{said}"
    );
    assert_eq!(hidden(&dir.path().join("config")), Vec::<PathBuf>::new());
}

/// A new file of a revision and a file that appears under its name in the window: the revision
/// lands, and the text is kept.
#[test]
fn a_file_that_appears_where_a_new_one_is_written_is_kept() {
    let (dir, manager) = running();
    let arrived = once(Point::Renaming, "config/notes.md", |path| {
        std::fs::write(path, SAVED).unwrap();
    });
    submit(
        &manager,
        "c2",
        Payload::CreateFile {
            path: "notes.md".into(),
            content: "# a note\n".into(),
        },
    );
    arrived.ran();
    assert_eq!(text(dir.path().join("config/notes.md")), "# a note\n");
    assert_eq!(copies(&dir), [("notes.md".to_string(), SAVED.to_string())]);
}

/// The same, where the file appears after the write found nothing at the name. The write takes it as
/// any other file. Break: rename over the name there.
#[test]
fn a_file_that_appears_after_the_name_was_free_is_kept() {
    for exchange in [true, false] {
        let (dir, manager) = running();
        let arrived = once(Point::Placing, "config/notes.md", |path| {
            std::fs::write(path, SAVED).unwrap();
        });
        let make = || {
            submit(
                &manager,
                "c2",
                Payload::CreateFile {
                    path: "notes.md".into(),
                    content: "# a note\n".into(),
                },
            );
        };
        match exchange {
            true => make(),
            false => without_exchange(make),
        }
        arrived.ran();
        assert_eq!(text(dir.path().join("config/notes.md")), "# a note\n");
        assert_eq!(copies(&dir), [("notes.md".to_string(), SAVED.to_string())]);
        assert_eq!(hidden(&dir.path().join("config")), Vec::<PathBuf>::new());
    }
}

/// On a disk that cannot exchange two names, a save before the last look is kept, a new file is
/// written, and the log says once, for all writes, what such a disk can lose. Break: say it at
/// each write, or never.
#[test]
fn a_disk_with_no_exchange_keeps_a_save_before_the_last_look() {
    let (dir, manager) = running();
    let said = logged(|| {
        without_exchange(|| {
            let saved = once(Point::Renaming, "config/server.toml", |path| {
                save_by_rename(path, SAVED);
            });
            submit(&manager, "c2", replace("server.toml", "# c2\n"));
            saved.ran();
            assert_eq!(text(dir.path().join("config/server.toml")), "# c2\n");
            assert_eq!(
                copies(&dir),
                [("server.toml".to_string(), SAVED.to_string())]
            );

            submit(
                &manager,
                "c3",
                Payload::CreateFile {
                    path: "notes.md".into(),
                    content: "# a note\n".into(),
                },
            );
            assert_eq!(text(dir.path().join("config/notes.md")), "# a note\n");
            assert_eq!(hidden(&dir.path().join("config")), Vec::<PathBuf>::new());
        })
    });
    assert_eq!(
        said.matches("cannot exchange two files").count(),
        1,
        "{said}"
    );
}

/// On such a disk a failed copy stops the write, and the save stays in its own file.
#[test]
fn a_disk_with_no_exchange_writes_nothing_over_a_save_with_no_copy() {
    let (dir, manager) = running();
    symlink(
        dir.path().join("nowhere"),
        dir.path().join("state").join(RESCUED),
    )
    .unwrap();
    without_exchange(|| {
        let saved = once(Point::Renaming, "config/server.toml", |path| {
            std::fs::write(path, SAVED).unwrap();
        });
        let said = logged(|| submit(&manager, "c2", replace("server.toml", "# c2\n")));
        saved.ran();
        let file = dir.path().join("config/server.toml");
        assert_eq!(text(&file), SAVED);
        assert!(said.contains("The save is at"), "{said}");
        assert_eq!(hidden(&dir.path().join("config")), Vec::<PathBuf>::new());
    });
}

/// A directory that somebody puts at the name in the window is no file to read. It stays whole
/// under the hidden name, and the refusal names it.
#[test]
fn a_directory_at_the_name_is_never_deleted() {
    let (dir, manager) = running();
    let put = once(Point::Renaming, "config/server.toml", |path| {
        std::fs::remove_file(path).unwrap();
        std::fs::create_dir(path).unwrap();
        std::fs::write(path.join("inside"), "x").unwrap();
    });
    let said = logged(|| submit(&manager, "c2", replace("server.toml", "# c2\n")));
    put.ran();
    let left = hidden(&dir.path().join("config"));
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(text(left[0].join("inside")), "x");
    assert!(said.contains(&left[0].display().to_string()), "{said}");
}

/// An ordinary write and an ordinary removal keep no copy, say nothing of a save and leave no
/// hidden name. The name of a file can have 255 bytes for both. Break: copy every taken file.
#[test]
fn an_ordinary_write_and_removal_keep_nothing() {
    let (dir, manager) = running();
    let long = format!("{}.md", "n".repeat(252));
    let said = logged(|| {
        submit(
            &manager,
            "c2",
            Payload::CreateFile {
                path: PathBuf::from(&long),
                content: "# one\n".into(),
            },
        );
        submit(&manager, "c3", replace(&long, "# two\n"));
        submit(
            &manager,
            "c4",
            Payload::DeleteFile {
                path: PathBuf::from(&long),
            },
        );
    });
    assert!(copies(&dir).is_empty(), "{:?}", copies(&dir));
    assert!(!said.contains("was saved in the moment"), "{said}");
    let root = dir.path().join("config");
    assert!(!root.join(&long).exists());
    assert_eq!(hidden(&root), Vec::<PathBuf>::new());
}

/// Make each copy fail from now on: a link stands where `overwritten` is.
fn no_copies(state: &Path) {
    let folder = state.join(RESCUED);
    if folder.exists() {
        std::fs::rename(&folder, state.join("copies-before")).unwrap();
    }
    symlink(state.join("nowhere"), folder).unwrap();
}

/// Another file at the hidden name, after the first one was judged, is judged too. Break: delete
/// after the first read.
#[test]
fn a_file_put_at_the_hidden_name_is_read_too() {
    let (dir, manager) = running();
    let root = dir.path().join("config");
    let put = once(Point::Judged, "config/server.toml", move |_| {
        let taken = hidden(&root).pop().unwrap();
        save_by_rename(&taken, SAVED);
    });
    submit(&manager, "c2", replace("server.toml", "# c2\n"));
    put.ran();
    assert_eq!(
        copies(&dir),
        [("server.toml".to_string(), SAVED.to_string())]
    );
    assert_eq!(hidden(&dir.path().join("config")), Vec::<PathBuf>::new());
}

/// The same after the last read, which opened the first file. Break: delete by the name with no look
/// at what it names.
#[test]
fn a_file_put_at_the_hidden_name_after_the_last_read_is_read_too() {
    let (dir, manager) = running();
    let root = dir.path().join("config");
    let put = once(Point::Deleting, "config/server.toml", move |_| {
        let taken = hidden(&root).pop().unwrap();
        save_by_rename(&taken, SAVED);
    });
    submit(&manager, "c2", replace("server.toml", "# c2\n"));
    put.ran();
    assert_eq!(
        copies(&dir),
        [("server.toml".to_string(), SAVED.to_string())]
    );
    assert_eq!(hidden(&dir.path().join("config")), Vec::<PathBuf>::new());
}

/// A text of the same length, written into the taken file after it was judged, with the time of
/// the last write put back. Break: compare the length and
/// the time of the last write, and read no byte again.
#[test]
fn a_save_that_puts_its_time_back_is_read_again() {
    let (dir, manager) = running();
    let root = dir.path().join("config");
    let put = once(Point::Judged, "config/server.toml", move |_| {
        let taken = hidden(&root).pop().unwrap();
        let time = std::fs::metadata(&taken).unwrap().modified().unwrap();
        std::fs::write(&taken, "# RUNNING\n").unwrap();
        let file = std::fs::File::options().write(true).open(&taken).unwrap();
        file.set_modified(time).unwrap();
        assert_eq!(file.metadata().unwrap().modified().unwrap(), time);
    });
    submit(&manager, "c2", replace("server.toml", "# c2\n"));
    put.ran();
    assert_eq!(
        copies(&dir),
        [("server.toml".to_string(), "# RUNNING\n".to_string())]
    );
}

/// A write whose late save has no copy is still a write, and the record says so. Without its entry
/// a deletion by hand reads as a write that the server did not finish, and the file comes back.
/// Break: give the refusal before the record.
#[test]
fn a_write_whose_late_save_has_no_copy_is_recorded() {
    let (dir, manager) = running();
    let state = dir.path().join("state");
    no_copies(&state);
    let arrived = once(Point::Renaming, "config/notes.md", |path| {
        std::fs::write(path, SAVED).unwrap();
    });
    submit(
        &manager,
        "c2",
        Payload::CreateFile {
            path: "notes.md".into(),
            content: "# a note\n".into(),
        },
    );
    arrived.ran();
    assert_eq!(text(dir.path().join("config/notes.md")), "# a note\n");
    assert!(record(&state).matches(Path::new("notes.md"), Some(b"# a note\n")));

    // The same for a removal.
    let saved = once(Point::Taking, "config/notes.md", |path| {
        save_by_rename(path, SAVED);
    });
    submit(
        &manager,
        "c3",
        Payload::DeleteFile {
            path: "notes.md".into(),
        },
    );
    saved.ran();
    assert!(!dir.path().join("config/notes.md").exists());
    assert!(record(&state).matches(Path::new("notes.md"), None));
}

/// A save with no copy, and a record that cannot be written right after it. The log names the hidden
/// file of the save, and the record too. Break: return the error of the record first.
#[test]
fn a_record_that_fails_hides_no_save() {
    for (point, payload) in [
        (Point::Renaming, replace("notes.md", "# c3\n")),
        (
            Point::Taking,
            Payload::DeleteFile {
                path: "notes.md".into(),
            },
        ),
    ] {
        let (dir, manager) = running();
        submit(
            &manager,
            "c2",
            Payload::CreateFile {
                path: "notes.md".into(),
                content: "# a note\n".into(),
            },
        );
        let state = dir.path().join("state");
        let before = state.clone();
        let saved = once(point, "config/notes.md", move |path| {
            save_by_rename(path, SAVED);
            no_copies(&before);
            // No file takes the place of a directory that holds something.
            let record = before.join("projected.toml");
            std::fs::remove_file(&record).unwrap();
            std::fs::create_dir_all(record.join("in-the-way")).unwrap();
        });
        let said = logged(|| {
            let _ = manager.submit(command("c3", payload), UnixSeconds::new(100));
        });
        saved.ran();
        let left = hidden(&dir.path().join("config"));
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(text(&left[0]), SAVED);
        assert!(said.contains(&left[0].display().to_string()), "{said}");
        assert!(
            said.contains("could not record what this server wrote"),
            "{said}"
        );
    }
}

/// An edit is copied, and a save right after it has no copy. The log names the copy of the edit,
/// whether the write happened all the same or not. Break: say nothing of the copy on an error.
#[test]
fn the_copy_of_an_edit_is_named_where_the_write_fails() {
    for exchange in [true, false] {
        let (dir, manager) = running();
        let state = dir.path().join("state");
        std::fs::write(dir.path().join("config/server.toml"), "# an edit\n").unwrap();
        let before = state.clone();
        let saved = once(Point::Renaming, "config/server.toml", move |path| {
            std::fs::write(path, SAVED).unwrap();
            no_copies(&before);
        });
        let write = || submit(&manager, "c2", replace("server.toml", "# c2\n"));
        let said = logged(|| match exchange {
            true => write(),
            false => without_exchange(write),
        });
        saved.ran();
        assert_eq!(text(state.join("copies-before/server.toml")), "# an edit\n");
        assert!(said.contains("overwritten/server.toml"), "{said}");
        assert_eq!(said.contains("an edit was overwritten"), exchange, "{said}");
        assert_eq!(
            said.contains("an edit was copied before a write"),
            !exchange,
            "{said}"
        );
    }
}

/// A hidden file that a start cannot copy keeps its name, however many starts come. Once a copy can
/// be made, it has the name of the file that the text belongs to. Break: move the file to a new
/// hidden name first.
#[test]
fn a_hidden_file_with_no_copy_keeps_its_name_for_the_next_start() {
    let (dir, manager) = running();
    drop(manager);
    let (root, state) = (dir.path().join("config"), dir.path().join("state"));
    let taken = root.join(".server.toml.4711.0123456789abcdef.tadoru.tmp");
    std::fs::write(&taken, SAVED).unwrap();
    no_copies(&state);
    for at in [200, 300] {
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        let said = logged(|| {
            manager.recover(UnixSeconds::new(at)).unwrap();
        });
        assert_eq!(hidden(&root), std::slice::from_ref(&taken));
        assert_eq!(text(&taken), SAVED);
        assert!(said.contains("and it stays there"), "{said}");
    }
    std::fs::remove_file(state.join(RESCUED)).unwrap();
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(UnixSeconds::new(400)).unwrap();
    assert_eq!(
        copies(&dir),
        [("server.toml".to_string(), SAVED.to_string())]
    );
    assert_eq!(hidden(&root), Vec::<PathBuf>::new());
}

/// A long name is cut in its hidden name, and then it can be the name of another file. A text that
/// the other file holds is still a save, and is copied. Break: take the cut name for the whole one.
#[test]
fn a_cut_name_is_never_taken_for_another_file() {
    let (dir, manager) = manager();
    let other = format!("{}.md", "n".repeat(177));
    submit(
        &manager,
        "c1",
        Payload::CreateFile {
            path: PathBuf::from(&other),
            content: "# other\n".into(),
        },
    );
    drop(manager);
    let root = dir.path().join("config");
    let long = format!("{other}-and-more.md");
    let name = crate::walk::hidden_beside(std::ffi::OsStr::new(&long));
    assert_eq!(crate::walk::name_behind(&name), Some(other.as_str()));
    std::fs::write(root.join(name), "# other\n").unwrap();

    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(copies(&dir), [(other, "# other\n".to_string())]);
    assert_eq!(hidden(&root), Vec::<PathBuf>::new());
}

/// A refused deletion is put back on a disk that takes no hard link, and a new file of a revision is
/// written there. Break: publish by a hard link alone.
#[test]
fn a_disk_with_no_hard_links_gets_its_files() {
    let (dir, manager) = running();
    let file = dir.path().join("config/server.toml");
    std::fs::remove_file(&file).unwrap();
    without_links(|| {
        let done = manager
            .restore_missing(&[PathBuf::from("server.toml")])
            .unwrap();
        assert_eq!(done.written, [PathBuf::from("server.toml")]);
        assert_eq!(text(&file), "# running\n");
        submit(
            &manager,
            "c2",
            Payload::CreateFile {
                path: "notes.md".into(),
                content: "# a note\n".into(),
            },
        );
        assert_eq!(text(dir.path().join("config/notes.md")), "# a note\n");
    });
    assert_eq!(hidden(&dir.path().join("config")), Vec::<PathBuf>::new());
}
