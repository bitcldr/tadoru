/// Rows written to the query log.
pub const ROWS: &str = "dns_querylog_rows_total";
/// Frames of the query log that an index names and that do not read: each once in a run, and
/// again at each sighting once the run keeps [`crate::segment::DAMAGE_KEYS`] pieces of evidence.
pub const DAMAGED_FRAMES: &str = "dns_querylog_damaged_frames_total";
/// Rows the query path could not queue, or the writer could not write, by [`REASON`].
pub const DROPPED: &str = "dns_querylog_dropped_total";
/// The label of [`DROPPED`] that says why a row was lost.
pub const REASON: &str = "reason";
/// The queue was full.
pub const QUEUE_FULL: &str = "queue_full";
/// The query log is not running: its database did not open, or its writer has ended.
pub const LOG_OFF: &str = "log_off";
/// A batch did not commit.
pub const WRITE_FAILED: &str = "write_failed";
/// A store in memory had no room for the batch, or SQLite found its mount full.
pub const STORE_FULL: &str = "store_full";
/// A store in memory could not measure its room.
pub const STORE_UNMEASURED: &str = "store_unmeasured";
/// How much disk the query log takes.
pub const BYTES: &str = "dns_querylog_bytes";
/// The size of the write-ahead log of the query log, at the last prune pass. The prune by size
/// does not count it on the disk.
pub const WAL_BYTES: &str = "dns_querylog_wal_bytes";
/// 1 while the query log owes a scrub of its files after a redaction or a start, and 0 once it
/// ended.
pub const SCRUB_PENDING: &str = "dns_querylog_scrub_pending";
/// Each scrub that ended, by [`OUTCOME`].
pub const SCRUBS: &str = "dns_querylog_scrubs_total";
/// The label of [`SCRUBS`]: `complete`, or `limited` for a file without auto-vacuum.
pub const OUTCOME: &str = "outcome";
