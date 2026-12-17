use crate::frame::Kind;

/// Rows written to the query log: the store of segments counts the rows of each frame once a sync
/// covers it.
pub const ROWS: &str = "dns_querylog_rows_total";
/// Frames of the query log that an index names and that do not read: each once in a run, and
/// again at each sighting once the run keeps 16,384 pieces of evidence.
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
/// How much disk the query log takes. In the store of segments, the charge of the account for the
/// files under `log/`: the segments, `set-aside/`, and the files that a prune deleted while a read
/// still holds them.
pub const BYTES: &str = "dns_querylog_bytes";
/// The size of the write-ahead log of the database of the query log of today, at the last prune
/// pass. The prune by size does not count it on the disk. The store of segments has none.
pub const WAL_BYTES: &str = "dns_querylog_wal_bytes";
/// 1 while the database of the query log of today owes a scrub of its files after a redaction or
/// a start, and 0 once it ended. The store of segments has none.
pub const SCRUB_PENDING: &str = "dns_querylog_scrub_pending";
/// Each scrub of the database of the query log of today that ended, by [`OUTCOME`].
pub const SCRUBS: &str = "dns_querylog_scrubs_total";
/// The label of [`SCRUBS`]: `complete`, or `limited` for a file without auto-vacuum.
pub const OUTCOME: &str = "outcome";
/// The segment files of the log that the account counts.
pub const SEGMENTS: &str = "dns_querylog_segments";
/// Frames that the writer appended to the segments and a sync covered, by [`KIND`]. The head of a
/// new segment counts at the next sync of the writer. The frames that a start writes, and the gaps
/// that the writer writes after a panic, are not counted.
pub const FRAMES: &str = "dns_querylog_frames_total";
/// The label of [`FRAMES`]: the kind of the frame.
pub const KIND: &str = "kind";
/// The time of each sync of the frames that the writer appended to the open segment, its repair
/// included, in seconds. The sync of the head of a new segment and the syncs of a seal are not
/// timed.
pub const SYNC_SECONDS: &str = "dns_querylog_sync_seconds";
/// The bucket edges of [`SYNC_SECONDS`], in seconds: from a sync of a fast disk to a stall of an
/// SD card.
pub const SYNC_SECONDS_BUCKETS: &[f64] = &[0.001, 0.005, 0.025, 0.1, 0.5, 2.5, 10.0];

/// The label of [`KIND`] for a frame of `kind`.
pub(crate) const fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Head => "head",
        Kind::Rows => "rows",
        Kind::Counts => "counts",
        Kind::Gap => "gap",
        Kind::Run => "run",
        Kind::HourlyLists => "hourly_lists",
        Kind::TrailerPart => "trailer_part",
        Kind::Seal => "seal",
        Kind::DailyLists => "daily_lists",
        Kind::Mark => "mark",
        Kind::Start => "start",
        Kind::Job => "job",
    }
}
