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
        .adopt(100)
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
            200,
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
        .reconcile(300)
        .unwrap();
    assert_eq!(reconciled.applied.len(), 1, "{:?}", reconciled.refused);
    let (_, passed) = reconciled.applied[0].clone();
    assert!(passed > applied.revision);
    drop(manager);

    let manager = ConfigManager::open(&roots).unwrap();
    let recovered = manager.recover(400).unwrap();
    assert!(recovered.is_empty(), "nothing was left to recover");
    assert_eq!(manager.verified_current().unwrap(), Some(passed));
    assert_eq!(std::fs::read_to_string(&notes).unwrap(), "# Notes\n");
}
