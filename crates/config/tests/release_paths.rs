//! The paths of production code that cross the test hooks of `config`, in a build of the crate with
//! neither `cfg(test)` nor debug assertions, where each hook is its fallback. CI runs it as
//! `cargo test --release -p config --test release_paths`: a test of the crate itself builds it with
//! `cfg(test)` and runs the real hooks. Each test takes an ordinary path through one module
//! `hooks` and checks the ordinary result, so a fallback that turns a fault on fails it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use config::{ChangeOrigin, Command, CommandId, ConfigManager, Decided, Payload, Roots, Source};
use tadoru_core::{CommandState, UnixSeconds};

/// Each file under `dir`, at any depth, or none where it is not there.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => found.extend(files_under(&path)),
            false => found.push(path),
        }
    }
    found
}

/// The three roots of a server in `dir`.
fn roots_in(dir: &Path) -> Roots {
    let decided = |name: &str| Decided {
        path: dir.join(name),
        source: Source::Flag,
    };
    Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// A first adoption, a save of `node.toml`, a pass of the watcher over a hand edit and the
/// recovery of a second open cross the hooks of the root of the applier (`command::hooks`): the
/// state file of an open, the points of a crash of a save and of its stage, the steps between the
/// commands of a pass, the place of the telemetry store that a `node.toml` asks for, the switch of
/// an older build and the count of files, the time at which a command finished, the fault of a
/// projection and the fault of the read of the ledger at a recovery. With each fallback, each
/// command is activated at its own time, and the config root holds what it wrote.
/// Break: a fallback of `projection_fails` that gives an error leaves the config root behind, a
/// fallback of `finished_later` that adds a second moves the time of the row, and a fallback of
/// `max_files` of 0 refuses every set.
#[test]
fn a_save_a_pass_and_a_start_go_through_every_fallback_of_the_applier() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    let first = manager
        .adopt(UnixSeconds::new(100))
        .unwrap()
        .expect("the first start adopts the root");

    let node = roots.config.path.join(settings::node::FILE);
    let saved = format!(
        "{}# A note of the operator.\n",
        std::fs::read_to_string(&node).unwrap()
    );
    let id = CommandId::new("save-node").unwrap();
    let applied = manager
        .submit(
            Command {
                id: id.clone(),
                origin: ChangeOrigin::Api {
                    user: String::from("admin"),
                },
                revision: None,
                payload: Payload::ReplaceFile {
                    path: PathBuf::from(settings::node::FILE),
                    content: saved.clone(),
                },
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    assert!(applied.revision > first);
    assert_eq!(std::fs::read_to_string(&node).unwrap(), saved);
    let row = manager
        .command_of(&id)
        .unwrap()
        .expect("the row of the save");
    assert_eq!(row.state, CommandState::Activated);
    assert_eq!(row.finished_at, Some(UnixSeconds::new(200)));

    let notes = roots.config.path.join("notes.md");
    std::fs::write(&notes, "# Notes\n").unwrap();
    let reconciled = config::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(300))
        .unwrap();
    assert_eq!(reconciled.applied.len(), 1, "{:?}", reconciled.refused);
    let (_, passed) = reconciled.applied[0].clone();
    assert!(passed > applied.revision);
    drop(manager);

    let manager = ConfigManager::open(&roots).unwrap();
    let recovered = manager.recover(UnixSeconds::new(400)).unwrap();
    assert!(recovered.is_empty(), "nothing was left to recover");
    assert_eq!(manager.verified_current().unwrap(), Some(passed));
    assert_eq!(std::fs::read_to_string(&notes).unwrap(), "# Notes\n");
}

/// A save over a hand edit that no pass read yet, a save of a file in a new directory, a listing of
/// the generations and a pass of the watcher cross the hooks of the store, of the walk and of the
/// record of the lists that a pass owes (`generation::hooks`, `walk::hooks`,
/// `watcher::pending::hooks`) that a save and a pass reach: the step before the pointer, a listing
/// whose entries read, each point of a step of the walk, the sync of the directory of the copy that
/// the projection keeps of the edit, and the read and the flush of the record. With each fallback,
/// the edit has its copy, the file is in the config root, every revision lists, and the pass
/// applies the edit.
/// Not reached: the faults of a discard (`discard_fails`, `removal_fails`), which only a discard
/// of a generation reaches, and no save here discards one. The write of the record of the lists
/// that a pass owes is in the next test.
/// Break: a fallback of `listing_fails` that gives an error fails the listing. A fallback of
/// `sync_fails` of the walk that says yes fails the copy of the edit, so the save leaves the config
/// root behind. A fallback of `flush_fails` of the record that gives an error fails the pass, and
/// a fallback of `before_pointer` that panics fails the save.
#[test]
fn the_store_the_walk_and_a_pass_go_through_the_fallbacks_that_they_reach() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    let first = manager
        .adopt(UnixSeconds::new(100))
        .unwrap()
        .expect("the first start adopts the root");

    // A hand edit of `node.toml` that no pass read, and a save of the file over it: the projection
    // keeps a copy of the edit before it writes the saved text.
    let node = roots.config.path.join(settings::node::FILE);
    let running = std::fs::read_to_string(&node).unwrap();
    std::fs::write(&node, format!("{running}# An edit by hand.\n")).unwrap();
    let saved = format!("{running}# A note of the operator.\n");
    let over = manager
        .submit(
            Command {
                id: CommandId::new("save-over-an-edit").unwrap(),
                origin: ChangeOrigin::Api {
                    user: String::from("admin"),
                },
                revision: None,
                payload: Payload::ReplaceFile {
                    path: PathBuf::from(settings::node::FILE),
                    content: saved.clone(),
                },
            },
            UnixSeconds::new(150),
        )
        .unwrap();
    assert_eq!(std::fs::read_to_string(&node).unwrap(), saved);
    let copies = files_under(&roots.state.path.join(state::backup::COPIES));
    assert_eq!(copies.len(), 1, "one copy of the edit: {copies:?}");
    assert!(
        std::fs::read_to_string(&copies[0])
            .unwrap()
            .ends_with("# An edit by hand.\n")
    );

    let applied = manager
        .submit(
            Command {
                id: CommandId::new("save-notes").unwrap(),
                origin: ChangeOrigin::Api {
                    user: String::from("admin"),
                },
                revision: None,
                payload: Payload::CreateFile {
                    path: PathBuf::from("notes/today.md"),
                    content: String::from("# Today\n"),
                },
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    let written = roots.config.path.join("notes/today.md");
    assert_eq!(std::fs::read_to_string(&written).unwrap(), "# Today\n");

    std::fs::write(&written, "# Today, by hand\n").unwrap();
    let reconciled = config::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(300))
        .unwrap();
    assert_eq!(reconciled.applied.len(), 1, "{:?}", reconciled.refused);
    let (_, passed) = reconciled.applied[0].clone();
    assert_eq!(
        manager.kept().unwrap(),
        vec![first, over.revision, applied.revision, passed]
    );
    assert_eq!(manager.verified_current().unwrap(), Some(passed));
}

/// A pass of the watcher over a hand edit that changes `blocking.toml` and a list of bytes that is
/// not text writes the record of the lists that the pass owes before its commands, and deletes it
/// after them (`watcher::pending::hooks`): the write, the flush and the read of the record. With
/// each fallback, the pass applies both commands, the running revision holds the bytes of the list,
/// and no record is left on the state root.
/// Break: a fallback of `publish_fails` that gives an error fails the write of the record, so the
/// pass applies nothing.
#[test]
fn a_pass_that_owes_a_list_writes_its_record_through_the_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    manager
        .adopt(UnixSeconds::new(100))
        .unwrap()
        .expect("the first start adopts the root");
    let list = "blocklists/x.txt";
    let made = |name: &str, path: &str, content: &str| Command {
        id: CommandId::new(name).unwrap(),
        origin: ChangeOrigin::Api {
            user: String::from("admin"),
        },
        revision: None,
        payload: Payload::CreateFile {
            path: PathBuf::from(path),
            content: content.to_owned(),
        },
    };
    manager
        .submit(made("list", list, "old.example\n"), UnixSeconds::new(150))
        .unwrap();
    let blocking = roots.config.path.join(settings::blocking::FILE);
    let source = format!("[[source]]\nid = \"home\"\npath = \"{list}\"\n");
    let payload = match blocking.exists() {
        true => Payload::ReplaceFile {
            path: PathBuf::from(settings::blocking::FILE),
            content: source,
        },
        false => Payload::CreateFile {
            path: PathBuf::from(settings::blocking::FILE),
            content: source,
        },
    };
    manager
        .submit(
            Command {
                id: CommandId::new("source").unwrap(),
                origin: ChangeOrigin::Api {
                    user: String::from("admin"),
                },
                revision: None,
                payload,
            },
            UnixSeconds::new(160),
        )
        .unwrap();

    // One edit by hand takes the source away and writes the list as Latin-1 bytes, so the list is
    // owed from the change of `blocking.toml` to its own command.
    let latin = b"caf\xe9.example\n";
    std::fs::write(&blocking, b"").unwrap();
    std::fs::write(roots.config.path.join(list), latin).unwrap();
    let reconciled = config::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(200))
        .unwrap();
    assert_eq!(reconciled.applied.len(), 2, "{:?}", reconciled.refused);
    let running = manager.verified_current().unwrap().unwrap();
    assert_eq!(
        manager
            .file_of(running, std::path::Path::new(list))
            .unwrap()
            .as_deref(),
        Some(&latin[..])
    );
    assert!(
        !roots.state.path.join(state::backup::PENDING_LISTS).exists(),
        "no record is left"
    );
}
