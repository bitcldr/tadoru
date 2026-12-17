//! Where the query log runs, read from the revision that the start runs. The writer of the log
//! settles it on its own thread, so no check of a mount holds the start
//! (`query_log::mount`).

use std::path::PathBuf;
use std::sync::Arc;

/// The place that `node` of the running revision asks for, with the retention of its `server`, so
/// the counts are judged as the first commit sets them.
///
/// The id of the directory in memory, and the effective place, come from `telemetry.place`, which
/// the writer reads and writes on its own thread.
///
/// A refusal stops the start before the query log opens: the start takes the state root again as
/// its place where `telemetry.place` names the runtime root or does not read, and the state root
/// holds a file that a rewrite of the query log held aside, which the sweep of the start left alone.
pub(crate) fn asked(
    roots: &config::Roots,
    node: &config::Node,
    server: &config::Server,
) -> Result<query_log::Asked, String> {
    let asked = query_log::Asked {
        storage: node.telemetry_storage(),
        room: node.telemetry_memory_mib(),
        id: query_log::IdFrom::PlaceFile,
        retention: crate::retention(server),
        state_root: roots.state.path.clone(),
        runtime_root: roots.runtime.path.clone(),
    };
    taken_back(&asked)?;
    // Once at the start, from the node that it serves: a stored room under the least that a change
    // takes still loads.
    if let Some(warning) = node.small_room_warning() {
        tracing::warn!(setting = "telemetry_memory_mib", "{warning}");
    }
    Ok(asked)
}

/// The place that `asked` names, as the process keeps it for the wait of a restart: the
/// storage, and in memory the room.
pub(crate) fn served(asked: &query_log::Asked) -> tadoru_core::TelemetryServed {
    match asked.storage {
        query_log::Storage::Disk => tadoru_core::TelemetryServed::Disk,
        query_log::Storage::Memory => tadoru_core::TelemetryServed::Memory {
            mib: asked.room.mib(),
        },
    }
}

/// Refuse a start that takes the state root as the place of the query log beside a file that a
/// rewrite held aside there and that no sweep sorted out. Where `telemetry.place` names the state
/// root or is missing, the sweep of the start sorted it out already.
fn taken_back(asked: &query_log::Asked) -> Result<(), String> {
    use query_log::place_file::QueryLogRoot;
    if asked.storage != query_log::Storage::Disk {
        return Ok(());
    }
    if query_log::place_file::query_log_root(&asked.state_root) == QueryLogRoot::State {
        return Ok(());
    }
    let asides = state::rewrite::asides(&asked.state_root, state::rewrite::Store::Telemetry)
        .map_err(|error| {
            format!(
                "the start takes the query log in the state root again, and could not look for \
                 what a rewrite of it held aside: {error}"
            )
        })?;
    match asides.is_empty() {
        true => Ok(()),
        false => Err(format!(
            "the state root {} holds {}, which a rewrite of the query log left while the store \
             ran there, and this start takes that store again. Keep the file with the rows that \
             you need under the name {}, delete the other, and start the server again",
            asked.state_root.display(),
            asides.join(", "),
            query_log::FILE
        )),
    }
}

/// The hold that keeps `tadoru backup` off the query log while a start moves a damaged file aside:
/// `prune.lock` of the state root, exclusive and with no wait. A backup holds it shared while it
/// copies the databases.
pub(crate) struct BackupsOut {
    state_root: PathBuf,
}

impl query_log::KeepBackupsOut for BackupsOut {
    fn try_hold(&self) -> Result<Option<query_log::Hold>, state::StoreError> {
        state::prune_lock::PruneLock::try_take(&self.state_root)
            .map(|held| held.map(|lock| Box::new(lock) as query_log::Hold))
    }
}

/// Give `asked` to the start of the log, with `privacy` of the same revision, whether the step of
/// the start made the part of the log again from a loss, and the hold of [`BackupsOut`] for the
/// state root of `roots`.
pub(crate) fn place(
    placer: &mut query_log::Placer,
    asked: query_log::Asked,
    privacy: query_log::Privacy,
    remade: bool,
    roots: &config::Roots,
) {
    let keep_out = BackupsOut {
        state_root: roots.state.path.clone(),
    };
    placer.place(asked, privacy, remade, Arc::new(keep_out));
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use query_log::KeepBackupsOut as _;

    /// The hold is busy while a backup shares `prune.lock`, and it is held once the backup let go.
    /// Break: take the lock shared in `try_hold`, and the hold beside a backup is held.
    #[test]
    fn the_hold_is_busy_while_a_backup_shares_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        state::prune_lock::PruneLock::make(dir.path()).unwrap();
        let out = super::BackupsOut {
            state_root: dir.path().to_path_buf(),
        };
        let backup = state::prune_lock::PruneLock::share(dir.path())
            .unwrap()
            .unwrap();
        assert!(out.try_hold().unwrap().is_none(), "a backup holds it");
        drop(backup);
        let held = out.try_hold().unwrap();
        assert!(held.is_some(), "no backup holds it");
        assert!(
            state::prune_lock::PruneLock::try_take(dir.path())
                .unwrap()
                .is_none(),
            "the hold keeps another taker out"
        );
        drop(held);
        assert!(
            state::prune_lock::PruneLock::try_take(dir.path())
                .unwrap()
                .is_some()
        );
    }

    /// A state root with no `prune.lock` is the refusal of the lock, passed through as it is, never
    /// a hold. Break: map every error to a busy lock.
    #[test]
    fn a_missing_lock_file_is_its_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let out = super::BackupsOut {
            state_root: dir.path().to_path_buf(),
        };
        let error = out.try_hold().err().unwrap().to_string();
        assert!(error.contains("prune.lock"), "{error}");
        assert!(
            error.contains(
                "is missing. The server makes it at its start, and nothing else does, so start \
                 the server again, which makes it"
            ),
            "{error}"
        );
    }
}
