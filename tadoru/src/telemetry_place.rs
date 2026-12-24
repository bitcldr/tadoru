//! Where the query log runs, read from the revision that the start runs. The writer of the log
//! settles it on its own thread, so no check of a mount holds the start
//! (`query_log::mount`).

use std::path::PathBuf;
use std::sync::Arc;

/// The place that `node` of the running revision asks for, with the retention of its `server`, so
/// the counts are judged as the first commit sets them.
///
/// The id of the directory in memory, and the effective place, come from `telemetry.place`, which
/// the writer reads and writes on its own thread. The files of the old query log in the state
/// root, `telemetry.sqlite` with its copies and its side files, refuse nothing: no store reads them.
pub(crate) fn asked(
    roots: &config::Roots,
    node: &settings::Node,
    server: &settings::Server,
) -> query_log::Asked {
    let asked = query_log::Asked {
        storage: node.telemetry_storage(),
        room: node.telemetry_memory_mib(),
        id: query_log::IdFrom::PlaceFile,
        retention: crate::retention(server),
        state_root: roots.state.path.clone(),
        runtime_root: roots.runtime.path.clone(),
    };
    // Once at the start, from the node that it serves: a stored room under the least that a change
    // takes still loads.
    if let Some(warning) = node.small_room_warning() {
        tracing::warn!(setting = "telemetry_memory_mib", "{warning}");
    }
    asked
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

/// The retention that the store of `asked` starts with, as the process keeps it for the wait of a
/// restart: the days of its rows and of its counts, and its room in MiB.
pub(crate) fn retention_served(asked: &query_log::Asked) -> tadoru_core::RetentionServed {
    const DAY: u64 = 24 * 60 * 60;
    const MIB: u64 = 1024 * 1024;
    let whole = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
    tadoru_core::RetentionServed {
        days: whole(asked.retention.max_age.as_secs() / DAY),
        mib: whole(asked.retention.max_bytes / MIB),
        stats_days: whole(asked.retention.stats_max_age.as_secs() / DAY),
    }
}

/// The hold that keeps `tadoru backup` off the tree of the query log while a step of the log moves
/// or removes a file: `prune.lock` of the state root, exclusive and with no wait. A backup holds it
/// shared while it copies the tree.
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
        crate::free_locks::await_free_locks(dir.path());
        let held = out.try_hold().unwrap();
        assert!(held.is_some(), "no backup holds it");
        assert!(
            state::prune_lock::PruneLock::try_take(dir.path())
                .unwrap()
                .is_none(),
            "the hold keeps another taker out"
        );
        drop(held);
        crate::free_locks::await_free_locks(dir.path());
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
