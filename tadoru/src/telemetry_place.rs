//! Where the query log runs, read from the revision that the start runs (task 15 of
//! `11-console-parity/04-logs-and-stats.md`). The writer of the log settles it on its own thread,
//! so no check of a mount holds the start (`state::telemetry::mount`).

/// The place that `node` of the running revision asks for, with the retention of its `server`, so
/// the counts are judged as the first commit sets them.
///
/// The id of the directory in memory, and the effective place, come from `telemetry.place`, which
/// the writer reads and writes on its own thread (task 16). `node.toml` cannot ask for memory until
/// task 19.
pub(crate) fn asked(
    roots: &config::Roots,
    node: &config::Node,
    server: &config::Server,
) -> state::telemetry::Asked {
    state::telemetry::Asked {
        storage: node.telemetry_storage(),
        room: node.telemetry_memory_mib(),
        id: state::telemetry::IdFrom::PlaceFile,
        retention: crate::retention(server),
        state_root: roots.state.path.clone(),
        runtime_root: roots.runtime.path.clone(),
    }
}
