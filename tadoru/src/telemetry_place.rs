//! Where the query log runs, read from the revision that the start runs. The writer of the log
//! settles it on its own thread, so no check of a mount holds the start
//! (`query_log::mount`).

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
