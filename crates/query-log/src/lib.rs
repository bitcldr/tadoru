//! The query log and its statistics: `telemetry.sqlite`, its writer thread, its folds and its
//! reads, and `telemetry.place`, which says where the store runs.
//!
//! `telemetry.sqlite`: a row per query answered, and what it costs.
//!
//! The highest-volume writer in the server, holding the data that matters least.
//! That pair decides everything here. It has its own database so a long dashboard
//! read cannot stall a write of another store. It uses `synchronous=NORMAL`,
//! because half a second of a query log is not worth what a flush per batch
//! costs. And the queue in front of it drops rather than waits, because a query
//! log that applies back pressure to the query path has turned a full disk into a
//! DNS outage.
//!
//! One writer, on a thread of its own, with a connection that never leaves it. A
//! `spawn_blocking` per row would spend more on scheduling than on writing.
//! Readers get a second connection, opened read-only.
//!
//! Where each part lives:
//!
//! - `writer`: the handle that the query path holds, and the turns of the writer thread. Its
//!   children are `writer::opening`, how the thread gets its connection, and `writer::redaction`,
//!   the redaction of a column.
//! - `reader`: the reads of the rows and of the hours.
//! - `fold`: the fold of the rows into the hours. `folding` runs it off the writer thread.
//! - `prune`: one pass of the prune. Its steps over the hours and over the rows are
//!   `prune::buckets` and `prune::rows`.
//! - This file: the types that the parts share, the schema and its migrations, the start and the
//!   reports of the store, and the measures of its file.

// A public item that names a type of a private module, or a type that no path outside the crate
// names, is a way past the surface of the reads.
#![deny(private_interfaces, unnameable_types)]

use std::net::IpAddr;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use dns_proto::InfoCode;
use rusqlite::Connection;
#[cfg(all(debug_assertions, feature = "test-support"))]
use rusqlite::params;
use sqlite_base::error;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use tadoru_core::Transport;

pub use crate::error::StoreError;
#[cfg(test)]
use crate::open::open;
use crate::open::{Durability, Freed, Migration, Steps, open_committing_with};
pub use crate::row::{QueryFacts, QueryRow};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry";

mod address;
mod answers;
mod column;
mod count;
mod counted;
#[cfg(test)]
mod counted_review_tests;
#[cfg(test)]
mod counted_tests;
#[cfg(test)]
mod counted_upkeep_tests;
mod cursor;
mod hour;
mod kept;
#[cfg(test)]
mod kept_tests;
mod runs;
pub use answers::{
    BlockedRanked, BlockedTop, Breakdown, Hourly, Latency, OTHER, REMAINDER, Ranked, RankedTop,
    TOP_CODES_PER_HOUR, TOP_TYPES_PER_HOUR, Tallied, Top, Transports,
};
pub use column::Column;
pub use count::{OneIn, QueryCount};
pub(crate) use hour::{Bucket, Tally, blocked_of, bucket_of, tally_of, top_of};
#[cfg(test)]
use hour::{IN_BAND, band_reads, holding, in_band};
pub use kept::Kept;
pub mod backup;
pub mod bands;
#[cfg(test)]
mod bands_fold_tests;
#[cfg(test)]
mod bands_tests;
pub mod flow;
// The inside of the segment log: the frames, the segments, the rollups, the index, retention and
// the durable layer. They give rows, lists and files with no lease of the barrier of a redaction,
// so they are no way in from outside the crate, but for the benches through their door. The frames
// also open to a fuzz build, for the fuzz targets of their reads.
#[cfg(any(fuzzing, feature = "bench-internals"))]
pub mod frame;
#[cfg(not(any(fuzzing, feature = "bench-internals")))]
pub(crate) mod frame;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub mod gate;
#[cfg(test)]
mod handle_tests;
#[cfg(test)]
mod labels_tests;
mod row;
#[cfg(test)]
mod row_tests;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;

pub(crate) mod admit;
#[cfg(all(test, target_os = "linux"))]
mod admit_tests;
#[cfg(test)]
mod budget_tests;
mod checks;
#[cfg(test)]
mod count_tests;
mod damage;
#[cfg(test)]
mod damage_tests;
#[cfg(test)]
mod defer_tests;
#[cfg(test)]
mod dropped_tests;
#[cfg(feature = "bench-internals")]
pub mod durable;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod durable;
/// A hold of the syncs of the files under a folder, for the tests of the crates that use the log.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use durable::counts::{SyncHold, hold_syncs_for_tests};

/// Every row that a full queue of the flow of `store` lost since its start, which only goes up,
/// for the tests of the crates that use the log. None where no flow runs.
#[cfg(all(debug_assertions, feature = "test-support"))]
#[must_use]
pub fn lost_to_a_full_queue_for_tests(store: &LogStore) -> Option<u64> {
    let flow = store.flow().ok()?;
    Some(flow.shared_of_tests().dropped.lost_to_a_full_queue())
}

/// A build without debug assertions has no count for the tests. The twin makes such a build fail
/// to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn lost_to_a_full_queue_for_tests() {}
mod filter;
mod fold;
#[cfg(all(test, target_os = "linux"))]
mod fold_room_tests;
#[cfg(test)]
mod fold_tests;
mod folding;
#[cfg(test)]
mod folding_tests;
#[cfg(test)]
mod form_tests;
pub(crate) mod guard;
#[cfg(all(test, target_os = "linux"))]
mod guard_tests;
mod handle;
#[cfg(all(test, target_os = "linux"))]
mod held_tests;
#[cfg(test)]
mod hourly_tests;
mod keep_out;
mod latency;
#[cfg(test)]
mod latency_tests;
#[cfg(test)]
mod lists_tests;
mod live;
#[cfg(test)]
mod live_tests;
#[cfg(test)]
mod live_top_tests;
#[cfg(test)]
mod measure_tests;
pub(crate) mod mount;
#[cfg(all(test, target_os = "linux"))]
mod mount_tests;
mod open;
#[cfg(all(test, target_os = "linux"))]
mod place_start_tests;

#[cfg(feature = "bench-internals")]
pub mod index;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod index;
#[cfg(test)]
mod migration_tests;
#[cfg(test)]
mod names_since_tests;
mod old_copy;
#[cfg(all(test, target_os = "linux"))]
mod old_copy_tests;
mod page;
mod pages;
#[cfg(test)]
mod pages_tests;
pub mod part;
#[cfg(test)]
mod part_tests;
mod place;
pub mod place_file;
#[cfg(all(test, target_os = "linux"))]
mod place_file_start_tests;
#[cfg(test)]
mod place_file_tests;
#[cfg(test)]
mod place_tests;
pub mod placing;
mod prune;
#[cfg(test)]
mod prune_tests;
mod reader;
mod reasons;
// The raw reads and stats give rows and lists with no body and no lease past the call, so they are
// no way in from outside the crate, but for the benches, through their door.
#[cfg(feature = "bench-internals")]
pub mod reads;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod reads;
pub use index::Carried;
pub use reads::{
    Ask, BodyChunk, BodyHold, Busy, CHUNK_BYTES, Fault, FaultKind, PageBody, READ_THREADS,
    READ_TIME, ReadError,
};
// The fixtures of the shape of a page, for the tests of the route in `api`. A debug build alone
// holds them, as it holds every hook of `test-support`.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use reads::{page_json, seeded_page};
#[cfg(all(test, target_os = "linux"))]
mod record_closed_tests;
mod recount;
#[cfg(test)]
mod recount_tests;
#[cfg(test)]
mod redact_exact_tests;
#[cfg(test)]
mod redact_figure_tests;
#[cfg(test)]
mod redact_fold_tests;
#[cfg(test)]
mod redact_room_tests;
#[cfg(test)]
mod redact_walk_tests;
#[cfg(all(test, target_os = "linux"))]
mod replaced_root_tests;
pub(crate) mod reset;
#[cfg(all(test, target_os = "linux"))]
mod reset_found_tests;
#[cfg(all(test, target_os = "linux"))]
mod reset_tests;
#[cfg(feature = "bench-internals")]
pub mod retention;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod retention;
#[cfg(feature = "bench-internals")]
pub mod rollup;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod rollup;
mod room;
#[cfg(all(test, target_os = "linux"))]
mod root_identity_tests;
mod scrub;
#[cfg(test)]
pub(crate) mod scrub_tests;
#[cfg(feature = "bench-internals")]
pub mod segment;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod segment;
mod share;
pub mod store;
pub use store::{LogStore, Placer, Running, STOP_WAIT, Unready};
#[cfg(test)]
mod stall_tests;
#[cfg(test)]
mod start_tests;
#[cfg(all(test, target_os = "linux"))]
mod state_root_binding_tests;
#[cfg(feature = "bench-internals")]
pub mod stats;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod stats;
#[cfg(test)]
#[path = "store/image_tests.rs"]
mod store_image_tests;
pub use stats::{
    BlockedBody, HourStats, HourlyBody, LatencyBody, Rounded, STATS_AT_ONCE, StatsError, TopBody,
    VIEW_EVERY,
};
// The raw stats, for the benches alone.
#[cfg(feature = "bench-internals")]
pub use stats::{Stats, View};
// The fixtures of the shapes of the answers of the stats, for the tests of the routes in `api`.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use stats::{
    blocked_json, hours_json, latency_json, seeded_blocked, seeded_hours, seeded_latency,
    seeded_top, top_json,
};
pub mod faults;
#[cfg(test)]
mod tallies_tests;
#[cfg(test)]
mod target_tests;
#[cfg(any(test, feature = "test-support"))]
#[cfg_attr(not(test), allow(dead_code, reason = "only the tests call it"))]
pub mod test_pages;
#[cfg(test)]
mod turn_tests;
#[cfg(all(test, target_os = "linux"))]
mod unfit_tests;
mod upkeep;
mod writer;

/// Writes a query log of an older build under `state_root`: the schema of `version` (9 to 14)
/// and `rows` rows with a name in mixed case. For the tests of what a restore says of an
/// archive's query log, which cannot reach the migrations.
#[cfg(all(debug_assertions, feature = "test-support"))]
#[allow(
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "a fixture of the tests, which fail loudly"
)]
pub fn write_old_log(state_root: &Path, version: usize, rows: i64) {
    let connection = crate::open::open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..version],
    )
    .expect("the older schema opens");
    let key = if version < 10 { "rowid" } else { "id" };
    for id in 1..=rows {
        connection
            .execute(
                &format!(
                    "INSERT INTO queries ({key}, at, name, qtype, rcode, answers, elapsed_us, source)
                     VALUES (?1, ?2, ?3, 1, 0, 1, 10, 'forwarded')"
                ),
                params![id, 3_600 + id, format!("Host-{id:06}.Example.")],
            )
            .expect("a row of the older schema writes");
    }
}

/// Outside the tests, and outside the feature `test-support` in a build with debug assertions, a
/// gate does nothing.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
#[path = "gate_off.rs"]
pub(crate) mod gate;

pub use cursor::{Cursor, Direction, Logged, MAX_EXAMINED, MAX_PAGE, Order, Page, Position, Sort};
pub use damage::{DAMAGED_BEFORE_COPY, found_damaged};
pub use filter::{Filter, MAX_VALUES, NameFilter, NamePart, Values};
pub use fold::{AGGREGATE_EVERY, Folded, TOP_PER_HOUR};
use handle::Dropped;
pub use handle::QueryLog;
pub use keep_out::{Hold, KeepBackupsOut};
use live::Live;
pub use live::{LIVE_EVERY, LIVE_ROWS, LIVE_WAIT};
pub use mount::{Asked, IdFrom, Off};
pub use old_copy::{Left, LeftFile, OldCopy};
pub use place::{BadStoreId, Effective, Place, Room, Root, Storage, StoreId, Unfit};
#[cfg(test)]
use prune::rows::prune_beside;
pub use reader::{Answered, LIVE_HOURS, Reader};
pub use reasons::{Emptied, Full, Unmeasured};
pub use reset::MARKER as RESET_MARKER;
// How long a row is kept and how much room the log takes: a value of the settings, in
// `tadoru-core` so that `config` reads it with no edge to this crate. Its path here stays.
pub use tadoru_core::query_log_settings::Retention;
pub use writer::Writer;
use writer::opening::{count_while_off, place_in_thread};
use writer::{Ended, said_ready, write_rows};

/// The file name inside the state root.
pub const FILE: &str = "telemetry.sqlite";

/// How many rows wait in memory before the query path starts dropping them.
///
/// An ordinary row is about 200 bytes, so a full queue of them is under a
/// megabyte. The bounds below cap one row near 18 kilobytes, which puts the
/// worst case near 75 megabytes: every row of the queue would have to carry a
/// name of escaped bytes, a full alias chain and a full path. Review corrected the
/// first version of this note, which called the worst case a few hundred
/// kilobytes. The path of an answer added 8 kilobytes to the bound of a row. The depth absorbs a burst, and it stops a stalled writer from
/// growing into the server's memory. The turn of the writer holds up to [`BATCH_MOST`] rows more,
/// which it took off the queue, so the worst case of both is near 110 megabytes.
pub const QUEUE_DEPTH: usize = 4096;

/// How many rows a turn of the writer waits for, up to [`BATCH_WAIT`], before it writes them.
pub const BATCH: usize = 256;

/// The most rows that one turn of the writer of a store on the disk writes, in one transaction.
/// Once a turn holds [`BATCH`] rows, it takes the rows that already wait on the queue, with no wait,
/// up to this many. So a fixed cost of a turn, such as a delete of the prune that waits for the
/// disk, is shared by every row that waited behind it, and the writer keeps up with more rows a
/// second. Half the queue, so the rows that a turn holds beside a full queue stay within the bound
/// of its memory. A store in memory keeps [`BATCH`] a turn: its checks of the room, of the
/// allowance of a fold and of the prune run at each turn, and its writes wait for no disk.
pub const BATCH_MOST: usize = QUEUE_DEPTH / 2;

/// How long the writer waits for a batch to fill before writing what it has.
///
/// This is what bounds how much a crash loses, and it is why this database does
/// not flush on every batch.
pub const BATCH_WAIT: Duration = Duration::from_millis(500);

/// How often rows past the limits are removed.
///
/// On a timer rather than on insert. Deleting inside the ingestion transaction
/// would put the pruning cost on the query path.
pub const PRUNE_EVERY: Duration = Duration::from_secs(60);

/// How often the writer looks again at an old copy that a change of place left, so the report and
/// the pending record end soon after a person deletes the copy.
pub const OLD_COPY_EVERY: Duration = Duration::from_secs(60);

/// An old copy that is still there, or a pending record whose end did not write yet: its record,
/// the report that the log told last, and when the writer looked.
#[derive(Debug)]
struct Watching {
    watch: old_copy::Watch,
    told: Option<OldCopy>,
    last: Instant,
}

/// What the writer may write, which a change can move.
///
/// The pipeline already leaves out what is turned off, and this is the last point
/// before the disk. Both, because a query in flight read the old settings and
/// finishes after the change: without this, a row written a moment after
/// `store_names` was turned off still carries a name, and a redaction that ran in
/// between has been undone. Found by review.
#[derive(Debug)]
pub(crate) struct Switches {
    /// Both switches in one value, as two bits. Two atomics let a row see a name
    /// allowed and a client refused when the operator had turned both off, which is
    /// a configuration that never existed. Found by review, and it is the same
    /// mistake the retention pair made.
    switches: AtomicU8,
}

/// Which facts a row of the query log may hold: the settings `store_names` and `store_clients`,
/// read together.
///
/// One value and not two arguments, so a call site names each switch, and every column of one row
/// answers the same reading of both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Privacy {
    /// Whether a row holds the name that was asked for, and everything else that is a name: the
    /// upstream, the rule, the name and the chain of a block, and the path.
    pub store_names: bool,
    /// Whether a row holds who asked: the address, the relay, the client name, the groups and the
    /// transport.
    pub store_clients: bool,
}

impl Privacy {
    /// Both switches on, which is the default of `server.toml`.
    pub const STORE_ALL: Self = Self {
        store_names: true,
        store_clients: true,
    };
}

/// The bit that says a name may be written.
const NAMES: u8 = 0b001;

/// The bit that says a client address may be written.
const CLIENTS: u8 = 0b010;

/// The bit that says a generation has spoken.
///
/// The store opens before the configuration is read, so there is a moment when this
/// does not know what may be written. Nothing sensitive is written in it, and no
/// aggregate is built from what is already there: a top list built in that moment
/// would carry names the running configuration had turned off. Found by review.
const KNOWN: u8 = 0b100;

impl Default for Switches {
    /// Nothing, until a generation says otherwise.
    ///
    /// Fail closed. The store opens before the configuration is read, and its first
    /// folding pass can run before the first commit, so defaulting to "write
    /// everything" meant a top list built from names the running configuration had
    /// turned off. Found by review.
    fn default() -> Self {
        Self {
            switches: AtomicU8::new(0),
        }
    }
}

impl Switches {
    /// Write these from the next row on.
    pub(crate) fn set(&self, privacy: Privacy) {
        let mut switches = KNOWN;
        if privacy.store_names {
            switches |= NAMES;
        }
        if privacy.store_clients {
            switches |= CLIENTS;
        }
        self.switches.store(switches, Ordering::Relaxed);
    }

    /// Both switches from one read.
    ///
    /// One row asks once. Two reads can straddle a change, and a switch covers several
    /// columns, so two reads wrote a row that held the address of a client and dropped
    /// its name. Found by review.
    pub(crate) fn reading(&self) -> Privacy {
        let switches = self.switches.load(Ordering::Relaxed);
        Privacy {
            store_names: switches & NAMES != 0,
            store_clients: switches & CLIENTS != 0,
        }
    }

    /// Whether a generation has said what may be written.
    fn known(&self) -> bool {
        self.switches.load(Ordering::Relaxed) & KNOWN != 0
    }
}

/// The retention the writer is using, which a change can move.
///
/// The writer reads it once a pass and a change writes it from another thread.
#[derive(Debug)]
pub struct Limits {
    /// Every bound behind one lock, so a pruning pass gets a set that was
    /// written together. Two atomics gave one pass an old age and a new size,
    /// which is a configuration that never existed. Found by review.
    ///
    /// A lock is free here: it is read once a pass and written once a change, and
    /// neither is the query path.
    current: std::sync::Mutex<Current>,
}

impl Current {
    /// The retention asked, with `max_bytes` held to the bound of a store in memory.
    fn bounded(self) -> Retention {
        Retention {
            max_bytes: self.room.map_or(self.retention.max_bytes, |room| {
                self.retention.max_bytes.min(room.data_bytes())
            }),
            ..self.retention
        }
    }

    /// [`Self::bounded`], or why the counts of `stats_max_age` do not fit the room of a store in
    /// memory ([`Retention::at`]).
    fn judged(self) -> Result<Retention, Unfit> {
        match self.room {
            None => Ok(self.retention),
            Some(room) => self.retention.at(Storage::Memory, room),
        }
    }
}

/// The bounds, and whether a generation gave them.
#[derive(Debug, Clone, Copy)]
struct Current {
    retention: Retention,
    /// The room of a store in memory, from its place on, fixed until a restart. Three quarters of
    /// it bound `max_bytes`, and the counts of `stats_max_age` must fit a quarter of that. `None`
    /// on the disk.
    room: Option<Room>,
    /// False until the first [`Limits::set`]. The store opens before the configuration is read,
    /// with bounds that stand in for it, and a prune with those could delete what a larger
    /// configured bound keeps.
    given: bool,
}

impl Limits {
    fn new(retention: Retention) -> Self {
        Self {
            current: std::sync::Mutex::new(Current {
                retention,
                room: None,
                given: false,
            }),
        }
    }

    /// Use these from the next pass on.
    pub fn set(&self, retention: Retention) {
        let mut current = self.locked();
        current.retention = retention;
        current.given = true;
    }

    /// Bound the data to three quarters of `room` from now on, whatever a later [`Self::set`]
    /// asks: the store is in memory, and `room` stays its room until a restart.
    fn bound(&self, room: Room) {
        self.locked().room = Some(room);
    }

    fn get(&self) -> Retention {
        self.locked().bounded()
    }

    /// The bounds of one pass, read once, or `None` while no generation has given any. No pass
    /// prunes with the bounds that stand in until then. The writer reads
    /// [`Self::judged_for_a_pass`], and the tests that prune by hand this.
    #[cfg(test)]
    fn for_a_pass(&self) -> Option<Retention> {
        let current = *self.locked();
        current.given.then_some(current.bounded())
    }

    /// [`Self::for_a_pass`] with the judgment of the counts on the room of a store in memory, from
    /// the same read, so the check of a pass and its prune use one set of bounds. On the disk the
    /// counts always fit.
    fn judged_for_a_pass(&self) -> Option<Result<Retention, Unfit>> {
        let current = *self.locked();
        current.given.then(|| current.judged())
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, Current> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Where an answer came from.
///
/// One column and not several flags: a query has exactly one of these outcomes,
/// and a pair of booleans can express states that cannot happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Answered from the cache.
    Cache,
    /// Answered from the cache past the answer's time to live, because no current answer came
    /// (RFC 8767). A row with it says which names an outage touched.
    Stale,
    /// Made from the spans of denials the server proved before, with no entry stored under the name
    /// and no query upstream (RFC 8198).
    Synthesized,
    /// Asked upstream.
    Forwarded,
    /// Walked from the root, in the recursive mode.
    Recursed,
    /// Answered from this server's own data.
    Local,
    /// Refused by policy.
    Blocked,
}

impl Source {
    /// Every source, in the order the manual lists them. A new source stops the match of the
    /// test `every_source_reads_back_from_its_label` from building, so this list gains it too.
    pub const ALL: [Self; 7] = [
        Self::Cache,
        Self::Stale,
        Self::Synthesized,
        Self::Forwarded,
        Self::Recursed,
        Self::Local,
        Self::Blocked,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Stale => "stale",
            Self::Synthesized => "synthesized",
            Self::Forwarded => "forwarded",
            Self::Recursed => "recursed",
            Self::Local => "local",
            Self::Blocked => "blocked",
        }
    }

    /// The source that a label names, or `None` for one this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "cache" => Some(Self::Cache),
            "stale" => Some(Self::Stale),
            "synthesized" => Some(Self::Synthesized),
            "forwarded" => Some(Self::Forwarded),
            "recursed" => Some(Self::Recursed),
            "local" => Some(Self::Local),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// Why `block_group`, `block_list` and `block_rule` are empty, when they are.
///
/// A query nobody blocked and a query the policy never ran for both leave those three columns
/// empty, and this is the column that tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyState {
    /// The policy ran. A query it blocked names the list and the rule, and one it did not is
    /// simply a name no rule matched.
    #[default]
    Applied,
    /// The client is in `bypass`, so the policy never ran for this query.
    Bypassed,
    /// The policy was off for every client, from the disable switch.
    Disabled,
    /// The client's group carries `blocking = false`, so nothing was tested for it.
    ///
    /// Its own value rather than `Bypassed`. Three settings turn the test off and an operator
    /// fixes each one in a different place, so a row that named only two of them sent somebody
    /// to read the wrong file.
    GroupOff,
}

impl PolicyState {
    /// Every policy, in the order the manual lists them, held as [`Source::ALL`] is.
    pub const ALL: [Self; 4] = [
        Self::Applied,
        Self::Bypassed,
        Self::Disabled,
        Self::GroupOff,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Bypassed => "bypassed",
            Self::Disabled => "disabled",
            Self::GroupOff => "group-off",
        }
    }

    /// The policy that a label names, or `None` for one this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "applied" => Some(Self::Applied),
            "bypassed" => Some(Self::Bypassed),
            "disabled" => Some(Self::Disabled),
            "group-off" => Some(Self::GroupOff),
            _ => None,
        }
    }
}

/// Which kind of rule blocked the query.
///
/// It is the `block_origin` column, beside `block_list`.
/// A source id alone cannot say it: a
/// source called `baseline` collides with the word below, and `block_list` already means "which
/// list matched", so a group name in it makes one column mean two things.
///
/// It is empty for a query nobody blocked. `PolicyState` says why a blocked row is absent, the same
/// as for `block_list` and `block_rule`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockOrigin {
    /// A blocklist source. `block_list` carries its id.
    Source,
    /// A top-level entry of `blocking.toml`, which every group that tests anything reads.
    Baseline,
    /// An entry of the client's own group in `clients.toml`.
    Group,
    /// A `[[regex]]` rule of `blocking.toml`.
    ///
    /// `block_list` is empty for one of these, because a pattern belongs to a revision rather
    /// than to a published list. `block_rule` carries the pattern as it was written.
    Regex,
    /// Mozilla's canary domain, answered by this server rather than by a rule.
    ///
    /// `block_list` and `block_rule` are both empty, because no list holds this name and no
    /// operator wrote it. So "why did Firefox stop using DNS over HTTPS" has an answer in the
    /// log.
    Canary,
    /// A start-up name of Apple Private Relay, refused because the operator asked for that.
    ///
    /// Empty list and empty rule, for the reason [`BlockOrigin::Canary`] gives.
    PrivateRelay,
}

impl BlockOrigin {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Baseline => "baseline",
            Self::Group => "group",
            Self::Regex => "regex",
            Self::Canary => "canary",
            Self::PrivateRelay => "private-relay",
        }
    }

    /// The value that a label names, or `None` for one this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "source" => Some(Self::Source),
            "baseline" => Some(Self::Baseline),
            "group" => Some(Self::Group),
            "regex" => Some(Self::Regex),
            "canary" => Some(Self::Canary),
            "private-relay" => Some(Self::PrivateRelay),
            _ => None,
        }
    }
}

/// One row of the log as a read gives it back: the columns as the store holds them.
///
/// The query path records a [`QueryRow`], and this is what a page, a range and every route read.
/// Nothing turns one of these into a row to record, so building one outside this crate writes
/// nothing. A column is `None` where the privacy settings left it out when the row was written,
/// where an older build wrote no such column, or where a redaction cleared it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRow {
    /// When the query arrived, in milliseconds since the Unix epoch.
    pub at: i64,
    pub client: Option<IpAddr>,
    /// What the operator calls the client that asked, when `clients.toml` names one.
    ///
    /// The name and not the id, because an id is where a name sits in one revision's
    /// table and a row outlives that revision. `default` is a name like any other.
    pub client_name: Option<String>,
    /// The group whose policy the client that asked ran under, by the name that `clients.toml`
    /// gave it when the query came: `default` for a client with no group. The name and not the
    /// id, for the reason `client_name` gives, so a row keeps a group renamed or removed later.
    ///
    /// `store_clients` covers it, because a group of one machine is that machine's name.
    /// `None` for a row written with the
    /// switch off, and for a row from before migration 11.
    pub client_group: Option<String>,
    /// The peer that relayed the query, where a header named the client in `client`: a load
    /// balancer with a PROXY header, or a proxy with an HTTP header. `None` for a query that came
    /// from its client.
    ///
    /// `store_clients` covers it as it covers `client`, because the address of a relay can name
    /// one machine as well.
    pub via: Option<IpAddr>,
    pub name: Option<String>,
    pub qtype: u16,
    pub rcode: u16,
    pub answers: u32,
    /// How long the client waited, in microseconds.
    pub elapsed_us: u64,
    pub source: Source,
    /// Which upstream answered, when one did: the address of the server whose reply the answer
    /// came from. `store_names` covers it, because the servers of a `[[forward]]` name the suffix
    /// that the name is under.
    pub upstream: Option<String>,
    /// The DNSSEC validation state.
    pub dnssec: Option<String>,
    /// Why `block_group`, `block_list` and `block_rule` are empty, when they are.
    pub policy: PolicyState,
    /// Which client group's policy applied.
    pub block_group: Option<String>,
    /// Which kind of rule blocked it, beside the list that holds the rule.
    ///
    /// It names a kind of rule rather than a machine or a name, so neither privacy switch
    /// covers it.
    pub block_origin: Option<BlockOrigin>,
    pub block_list: Option<String>,
    pub block_rule: Option<String>,
    /// The name that matched, when it is not the one asked for. A blocked answer
    /// is often blocked because of a name further along an alias chain, and "why
    /// was this blocked" cannot be answered without it.
    pub block_name: Option<String>,
    /// The alias chain the answer followed, as JSON. Read whole and never joined
    /// against, so a normalized table would be a row per hop on the highest
    /// volume writer here.
    pub chain: Option<String>,
    /// The Extended DNS Error codes the client received, in wire order. Empty for an answer
    /// that carried none, and `None` for a row written before the column existed, whose codes
    /// nobody recorded.
    ///
    /// The numbers and not the text. The text holds a list name, a rule or a note, and the
    /// other columns hold those under the privacy switches. A number is neither a machine nor a
    /// name, so neither switch covers it.
    pub extended_errors: Option<Vec<u16>>,
    /// Whether the row records a question or a dynamic update. Under neither privacy switch: it
    /// names a kind of request, and neither a machine nor a name.
    pub kind: Kind,
    /// The path of the answer, as JSON: each exchange that forwarding or recursion had with a
    /// server for this query. `None`
    /// where no resolution sent anything, and for a row from before migration 13.
    ///
    /// `store_names` covers it, because the steps name the zones that a walk crossed and the
    /// servers of a `[[forward]]` name a suffix. Past [`MAX_PATH_TEXT`], [`QueryRow::new`]
    /// leaves it out whole, because a cut JSON object is a column that no reader can parse.
    pub path: Option<String>,
    /// The transport that the query came over. A query on `doh.sock` came over HTTPS. `None` for
    /// a row written with `store_clients` off, and for a row from before migration 14.
    ///
    /// `store_clients` covers it, as it covers `via`: on a network with one client of DNS over
    /// HTTPS, the transport names that machine.
    pub transport: Option<Transport>,
    /// Whether the response that the client got has the AA bit (RFC 1035 section 4.1.1). A zone of
    /// this server sets it, an answer that a zone began and an upstream finished included, such
    /// as an alias in the zone to a name outside it. `Some(false)` for an update. `None` for a row
    /// from before migration 14. Under neither privacy switch: it names neither a machine nor a
    /// name.
    pub authoritative: Option<bool>,
}

/// What kind of request a row records: a question, or a dynamic update (opcode 5).
///
/// One column, so a later kind, such as a transfer or a NOTIFY, is one more word rather than one
/// more column. Every row before migration 9 recorded a question, so that is what such a row reads.
///
/// A new word comes with a migration of its own, even one that changes no table. The migration
/// raises the schema version, so an older build refuses the file at open, naming both versions,
/// rather than opening it and failing on each row of the new kind. A row with a word this build
/// does not know still reads as unreadable, for a file that a build wrote without the migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    /// A question, which is every row before migration 9.
    #[default]
    Query,
    /// A dynamic update. The row names the zone of its zone section in `name`, with type SOA,
    /// and the code of its answer. An update that did not read has no name.
    Update,
}

impl Kind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Update => "update",
        }
    }

    /// The value that a label names, or `None` for one this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "query" => Some(Self::Query),
            "update" => Some(Self::Update),
            _ => None,
        }
    }
}

/// The writer thread is not there, which is what a caller needs to be told.
#[derive(Debug)]
struct Gone;

impl std::fmt::Display for Gone {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the query log's writer is not running")
    }
}

impl std::error::Error for Gone {}

/// Every migration, in order. Append only; never edit one that has shipped.
const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: "
        CREATE TABLE queries (
            at           INTEGER NOT NULL,
            client       TEXT,
            name         TEXT,
            qtype        INTEGER NOT NULL,
            rcode        INTEGER NOT NULL,
            answers      INTEGER NOT NULL,
            elapsed_us   INTEGER NOT NULL,
            source       TEXT    NOT NULL,
            upstream     TEXT,
            dnssec       TEXT,
            block_group  TEXT,
            block_list   TEXT,
            block_rule   TEXT,
            block_name   TEXT,
            chain        TEXT
        ) STRICT;

        -- The three shapes of the question people ask. Each index is a cost on
        -- every insert, which is why there are three and not one per column.
        CREATE INDEX queries_by_time ON queries (at);
        CREATE INDEX queries_by_client ON queries (client, at);
        CREATE INDEX queries_by_name ON queries (name, at);

        -- When rows were dropped, and how many. A range query that overlaps one
        -- of these is incomplete, and saying so is part of the answer rather than
        -- a footnote to it.
        -- `lost` rather than `rows`, because `ROWS` is a keyword in SQLite and a
        -- column named after one parses in some places and not in others.
        -- An interval rather than one moment. The writer notices a drop after it
        -- happened, so a single timestamp would put the gap at the moment it was
        -- written down and leave the interval it really fell in looking complete.
        -- Found by review.
        CREATE TABLE drops (
            first_at INTEGER NOT NULL,
            last_at  INTEGER NOT NULL,
            lost     INTEGER NOT NULL
        ) STRICT;

        CREATE INDEX drops_by_time ON drops (last_at, first_at);
    ",
    },
    Migration {
        version: 2,
        statements: "
        -- What was cleared, when, and by whom. Turning a privacy setting off stops new rows
        -- carrying a value, and an operator can ask for the old ones to be cleared as well. That is
        -- a thing somebody did, so it is written down.
        --
        -- Here rather than in the configuration audit log, because that log records
        -- configuration commands and this changes state rather than configuration.
        CREATE TABLE redactions (
            id          INTEGER PRIMARY KEY,
            at          INTEGER NOT NULL,
            -- `name` or `client`. Read back into a type, so a value this build does
            -- not know is a refusal rather than something taken for one of these.
            column_name TEXT    NOT NULL,
            -- How many rows changed.
            rows        INTEGER NOT NULL,
            -- Who asked: an account name, or the command line.
            who         TEXT    NOT NULL
        ) STRICT;
    ",
    },
    Migration {
        version: 3,
        statements: "
        -- What happened in one hour, from the rows of that hour. The query log answers about one
        -- client or one name; these answer about all of them at once, which is what a dashboard
        -- asks.
        --
        -- The hour is the key, so a bucket is addressable rather than found by a
        -- range, and folding one hour twice writes the same row.
        CREATE TABLE stats_hourly (
            -- The start of the hour, in milliseconds since the Unix epoch.
            hour        INTEGER PRIMARY KEY,
            queries     INTEGER NOT NULL,
            -- Refused by policy.
            blocked     INTEGER NOT NULL,
            -- Answered from the cache.
            cached      INTEGER NOT NULL,
            -- Answered SERVFAIL, which is what a resolution that failed looks like
            -- to the client.
            failed      INTEGER NOT NULL,
            -- The distribution, not an average. A small number of very slow answers
            -- is what a person notices, and it barely moves a mean.
            p50_us      INTEGER NOT NULL,
            p95_us      INTEGER NOT NULL,
            p99_us      INTEGER NOT NULL
        ) STRICT;

        -- The busiest clients of each hour, and the busiest names. Bounded per
        -- bucket, with one row carrying the rest: a network asking for a hundred
        -- thousand names in an hour would otherwise write a hundred thousand rows
        -- an hour, which is the query log again with extra steps.
        --
        -- The remainder row is keyed `other`. That is not an address and not a
        -- name, so it cannot collide with a real one.
        CREATE TABLE stats_clients (
            hour        INTEGER NOT NULL,
            client      TEXT    NOT NULL,
            queries     INTEGER NOT NULL,
            blocked     INTEGER NOT NULL,

            PRIMARY KEY (hour, client)
        ) STRICT;

        CREATE TABLE stats_domains (
            hour        INTEGER NOT NULL,
            name        TEXT    NOT NULL,
            queries     INTEGER NOT NULL,
            blocked     INTEGER NOT NULL,

            PRIMARY KEY (hour, name)
        ) STRICT;

        -- How far the folding has reached. Stored, so a restart resumes rather
        -- than rebuilding, and one row because there is one answer.
        CREATE TABLE stats_watermark (
            id            INTEGER PRIMARY KEY CHECK (id = 1),
            -- The identifier of the newest row that has been folded, which is
            -- **insertion** order and not the row's own time. Rows are written in
            -- the order the answers finished, and a row's time is when its query
            -- arrived, so a slow query is inserted after rows with a later time. A
            -- watermark on the time skipped it for ever. Found by review.
            folded_rowid  INTEGER NOT NULL
        ) STRICT;
    ",
    },
    Migration {
        version: 4,
        statements: "
        -- Why `block_list` and `block_rule` are empty, when they are: a query nobody blocked, or
        -- one the policy never ran for at all. `applied` by default, which is what every row before
        -- this migration meant without a column to say so.
        ALTER TABLE queries ADD COLUMN policy TEXT NOT NULL DEFAULT 'applied';
    ",
    },
    Migration {
        version: 5,
        statements: "
        -- Which client the operator named, beside the address the query came from. The name rather
        -- than the number: a number means nothing once the file changes, and a reader of one row
        -- must not need the revision it was written under.
        --
        -- Nullable, because `store_clients = false` leaves out who asked, and because every
        -- row written before this migration has no name to give.
        ALTER TABLE queries ADD COLUMN client_name TEXT;
    ",
    },
    Migration {
        version: 6,
        statements: "
        -- Which kind of rule blocked it, beside the list that holds the rule. A source id alone
        -- cannot say it, because a source called `baseline` collides with the word for an
        -- operator's own entry.
        --
        -- Nullable and with no default, unlike `policy`. A query nobody blocked has no origin,
        -- and a row written before this migration has none either. `applied` was the truth
        -- about every older row, and no word is the truth here.
        ALTER TABLE queries ADD COLUMN block_origin TEXT;
    ",
    },
    Migration {
        version: 7,
        statements: "
        -- The Extended DNS Error codes the client received, as numbers in wire order and separated
        -- by commas. The text of each code is not stored: it holds a list name, a rule or a note,
        -- and the columns that hold those follow the privacy switches.
        --
        -- Nullable, with empty text for an answer that carried no code. The builds just before
        -- this migration sent codes and did not record them, so an empty default says `none`
        -- about rows that carried some. Review found it: nothing written is the truth.
        ALTER TABLE queries ADD COLUMN extended_errors TEXT;
    ",
    },
    Migration {
        version: 8,
        statements: "
        -- The peer that relayed the query, where a header named the client in `client`.
        -- `store_clients` covers it as it covers `client`.
        --
        -- Nullable, because a query that came from its client has no relay, and because every
        -- row written before this migration has none to give.
        ALTER TABLE queries ADD COLUMN via TEXT;
    ",
    },
    Migration {
        version: 9,
        statements: "
        -- What kind of request the row records: `query`, or `update` for a dynamic update. `query`
        -- by default, which is what every row before this migration recorded: no build before this
        -- migration wrote a row for an update.
        ALTER TABLE queries ADD COLUMN kind TEXT NOT NULL DEFAULT 'query';
    ",
    },
    Migration {
        version: 10,
        statements: "
        -- An identifier that no row gets twice. The table had no `INTEGER PRIMARY KEY`, so a new
        -- row took the largest rowid plus one, and a prune that removed the largest rowid let the
        -- next row take it again. The watermark of the folding then skipped the new rows.
        -- `AUTOINCREMENT` keeps the largest identifier ever given.
        --
        -- SQLite cannot add a primary key to a table, so the table is copied whole, in the one
        -- transaction of this step: the file is at version 9 with the old table, or at 10 with
        -- the new one, and never between.
        CREATE TABLE queries_new (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            at              INTEGER NOT NULL,
            client          TEXT,
            name            TEXT,
            qtype           INTEGER NOT NULL,
            rcode           INTEGER NOT NULL,
            answers         INTEGER NOT NULL,
            elapsed_us      INTEGER NOT NULL,
            source          TEXT    NOT NULL,
            upstream        TEXT,
            dnssec          TEXT,
            block_group     TEXT,
            block_list      TEXT,
            block_rule      TEXT,
            block_name      TEXT,
            chain           TEXT,
            policy          TEXT    NOT NULL DEFAULT 'applied',
            client_name     TEXT,
            block_origin    TEXT,
            extended_errors TEXT,
            via             TEXT,
            kind            TEXT    NOT NULL DEFAULT 'query'
        ) STRICT;

        -- Each row keeps its rowid as its identifier, so the watermark still names the same row.
        -- The name goes to lower case, as `lower` folds it: ASCII alone, as DNS compares names
        -- (RFC 4343). Both lists name every column, so no value lands in another column by its
        -- place.
        INSERT INTO queries_new
            (id, at, client, name, qtype, rcode, answers, elapsed_us, source, upstream, dnssec,
             block_group, block_list, block_rule, block_name, chain, policy, client_name,
             block_origin, extended_errors, via, kind)
        SELECT rowid, at, client, lower(name), qtype, rcode, answers, elapsed_us, source,
               upstream, dnssec, block_group, block_list, block_rule, block_name, chain, policy,
               client_name, block_origin, extended_errors, via, kind
          FROM queries ORDER BY rowid;

        -- The indexes after the copy, so SQLite sorts each once rather than inserting into it
        -- row by row.
        DROP TABLE queries;
        ALTER TABLE queries_new RENAME TO queries;
        CREATE INDEX queries_by_time ON queries (at);
        CREATE INDEX queries_by_client ON queries (client, at);
        CREATE INDEX queries_by_name ON queries (name, at);

        -- The high-water mark: the larger of the largest identifier and the watermark. So no new
        -- row gets an identifier at or below the watermark, in an empty table too. Written here
        -- rather than left to the copy and the rename, so the row does not hang on how SQLite
        -- carries the sequence through a rename.
        DELETE FROM sqlite_sequence WHERE name IN ('queries', 'queries_new');
        INSERT INTO sqlite_sequence (name, seq)
        SELECT 'queries',
               MAX(COALESCE((SELECT MAX(id) FROM queries), 0),
                   COALESCE((SELECT folded_rowid FROM stats_watermark WHERE id = 1), 0));

        -- The repair. A watermark past every row of a table that has rows means the defect hit
        -- this store: rows took old rowids, and the folding skipped them. From 0, the next passes
        -- rebuild every hour that has rows. An empty table has nothing to fold, and the sequence
        -- above keeps its new rows past the watermark.
        UPDATE stats_watermark SET folded_rowid = 0
         WHERE id = 1
           AND EXISTS (SELECT 1 FROM queries)
           AND folded_rowid > (SELECT MAX(id) FROM queries);
    ",
    },
    Migration {
        version: 11,
        statements: "
        -- The group of the client that asked, for every query, beside `block_group`, which names
        -- the group of a blocked query alone. The name and not a number, as for `client_name`: a
        -- group has no number that outlives its revision. Nullable, because `store_clients = false`
        -- leaves out who asked, and a row written before this migration has no group to give. No
        -- index: a filter reads it inside the walk of another index, and an index here sorts the
        -- whole table in this step.
        ALTER TABLE queries ADD COLUMN client_group TEXT;

        -- The names that builds since migration 10 wrote as the client sent them, before
        -- `write_batch` folded each name to lower case. `lower` folds ASCII alone, as migration 10
        -- and `write_batch` do. The `WHERE` writes only a row that changes, so a log that holds
        -- none is read and not written. A missing name stays missing, because `NULL <> NULL` is not
        -- true. The prepare of this step checks the room that the fold needs (`room.rs`).
        UPDATE queries SET name = lower(name) WHERE name <> lower(name);
    ",
    },
    Migration {
        version: 12,
        statements: "
        -- The order of the sort by the time an answer took. The index holds `(elapsed_us, at, id)`,
        -- which is the key of the sort, so a page walks it in order with no sort, and checks its
        -- range of `at` in the index before it reads a row. It is a cost on every insert, and the
        -- one index that a sort adds: `elapsed_us` never changes after the write, so a row keeps
        -- its place across pages. The prepare of this step checks the room that the index needs
        -- (`room.rs`).
        CREATE INDEX queries_by_duration ON queries (elapsed_us, at);
    ",
    },
    Migration {
        version: 13,
        statements: "
        -- The path of an answer: each exchange that forwarding or recursion had with a server for
        -- the query, as JSON in the manner of `chain`. Read whole and never filtered, so no index.
        -- Nullable, because a query that no resolution answered has no path, `store_names = false`
        -- leaves it out, and a row written before this migration has none to give. `ADD COLUMN`
        -- writes no row, so the prepare of this step checks no room.
        ALTER TABLE queries ADD COLUMN path TEXT;
    ",
    },
    Migration {
        version: 14,
        statements: "
        -- The transport that the query came over, and whether the response that the client got has
        -- the AA bit. The counts of an hour by transport and of authoritative answers read them.
        -- Both name a protocol fact, and neither a machine nor a name, so neither privacy switch
        -- covers them. Nullable, because a row written before this migration has neither.
        -- `ADD COLUMN` writes no row, so the prepare of this step checks no room.
        ALTER TABLE queries ADD COLUMN transport TEXT;
        ALTER TABLE queries ADD COLUMN authoritative INTEGER;
    ",
    },
    Migration {
        version: 15,
        statements: "
        -- The counts of an hour that the console draws. Each counts the questions of the hour
        -- (`kind = 'query'`), and an update in none. Nullable: a bucket that a build before this
        -- migration folded keeps NULL until a new row lands in its hour and the fold rebuilds it.
        -- The step rewrites no row, and its table starts empty, so the prepare of this step checks
        -- no room.
        --
        -- The distinct devices that asked: a name of `clients.toml` once, and an address with no
        -- name once. NULL where no row of the hour carries either, and for an hour first folded
        -- with `store_clients` off. A fold with the switch off keeps the count it finds, and a
        -- redaction of `client` keeps it in `stats_kept`.
        ALTER TABLE stats_hourly ADD COLUMN devices INTEGER;
        -- Answered by this server from a zone it holds: `source = 'local'` with the AA bit. An
        -- alias of a zone that an upstream finished counts in `forwarded` or `recursed` alone, so
        -- the parts of \"How answered\" never count one question twice.
        ALTER TABLE stats_hourly ADD COLUMN authoritative INTEGER;
        -- One count for each source of the rows past `cache` and `blocked`, which `cached` and
        -- `blocked` hold. `local` is any answer that the server wrote, a REFUSED included.
        ALTER TABLE stats_hourly ADD COLUMN forwarded INTEGER;
        ALTER TABLE stats_hourly ADD COLUMN recursed INTEGER;
        ALTER TABLE stats_hourly ADD COLUMN local INTEGER;
        ALTER TABLE stats_hourly ADD COLUMN stale INTEGER;
        ALTER TABLE stats_hourly ADD COLUMN synthesized INTEGER;
        -- Not blocked, with a code other than NOERROR and NXDOMAIN: the rows of `failure=true`.
        -- `failed` keeps SERVFAIL alone.
        ALTER TABLE stats_hourly ADD COLUMN failures INTEGER;
        -- The questions by the transport of their row. The transport of a row follows
        -- `store_clients`, so a question asked with the switch off counts in none, and their sum
        -- can be less than `queries` in any hour, and in the hour of the upgrade too. A redaction
        -- of `client` keeps them in `stats_kept`.
        ALTER TABLE stats_hourly ADD COLUMN udp INTEGER;
        ALTER TABLE stats_hourly ADD COLUMN tcp INTEGER;
        ALTER TABLE stats_hourly ADD COLUMN tls INTEGER;
        ALTER TABLE stats_hourly ADD COLUMN https INTEGER;
        ALTER TABLE stats_hourly ADD COLUMN quic INTEGER;

        -- The device and transport counts of an hour as they stood when a redaction of `client`
        -- cleared its rows. A later fold of the hour adds them to the counts of its rows, so a
        -- rebuild after the redaction does not lower them: the rows no longer carry what the
        -- redaction cleared, and the counts name no machine.
        CREATE TABLE stats_kept (
            hour    INTEGER PRIMARY KEY,
            devices INTEGER,
            udp     INTEGER NOT NULL,
            tcp     INTEGER NOT NULL,
            tls     INTEGER NOT NULL,
            https   INTEGER NOT NULL,
            quic    INTEGER NOT NULL
        ) STRICT;
    ",
    },
    Migration {
        version: 16,
        statements: "
        -- Three lists of each hour: the record types, the response codes and the blocked names of
        -- the questions of the hour. The fold rebuilds them with the bucket, in its transaction,
        -- and they go with it. The step writes no row: an hour that a build before it folded has no
        -- list, and keeps none until a new row lands in its hour. So the prepare of this step
        -- checks no room. Each read is by hour or by a range of hours, the first column of each
        -- key, so no other index.
        --
        -- The 32 most frequent types of the hour, and one row with -1 for the rest, so the rows
        -- sum to `queries` of the hour. A type is never negative, so -1 is no type.
        CREATE TABLE stats_qtypes (
            hour    INTEGER NOT NULL,
            qtype   INTEGER NOT NULL,
            queries INTEGER NOT NULL,
            PRIMARY KEY (hour, qtype)
        ) STRICT;
        -- The 16 most frequent codes, and one row with -1 for the rest.
        CREATE TABLE stats_rcodes (
            hour    INTEGER NOT NULL,
            rcode   INTEGER NOT NULL,
            queries INTEGER NOT NULL,
            PRIMARY KEY (hour, rcode)
        ) STRICT;
        -- The 1000 names with the most blocked questions, and one `other` row for the rest, so
        -- the rows sum to `blocked` of the hour. It follows `store_names`, as `stats_domains`
        -- does, and a purge of `name` drops it with that table.
        CREATE TABLE stats_blocked (
            hour    INTEGER NOT NULL,
            name    TEXT    NOT NULL,
            blocked INTEGER NOT NULL,
            PRIMARY KEY (hour, name)
        ) STRICT;
    ",
    },
    Migration {
        version: 17,
        statements: "
        -- The count of the pages of the three lists of the hours, which each write of them keeps in
        -- its own transaction, so the share of the lists is known without reading their pages
        -- (`telemetry/pages.rs`). Not known until a measure sets it: `pages` sums the changes
        -- meanwhile, and the measure adds what it lacked. `epoch` moves at each forget, so a
        -- measure from before it is not added after it. A later migration that writes a list table
        -- forgets the count in the same migration.
        CREATE TABLE stats_lists_pages (
            id    INTEGER PRIMARY KEY CHECK (id = 1),
            pages INTEGER NOT NULL,
            known INTEGER NOT NULL CHECK (known IN (0, 1)),
            epoch INTEGER NOT NULL
        ) STRICT;
        INSERT INTO stats_lists_pages (id, pages, known, epoch) VALUES (1, 0, 0, 0);
    ",
    },
    Migration {
        version: 18,
        statements: "
        -- The questions of the hour in each of 42 bands of time, so a range of hours has its
        -- percentiles within a band (`telemetry/bands.rs`). Band 0 is under 100 us, bands 1 to 40
        -- are eight a decade up to 10 s, band 41 is 10 s and more, and a band holds its lower edge.
        -- One blob, version 1: the byte 1, then one unsigned LEB128 count for each band, band 0
        -- first, with the zeros at the end left out. NULL for a bucket that a build before this
        -- migration folded, until a new row lands in its hour, for an hour of 2^31 questions or
        -- more, and for an hour with a negative time. The fold writes it with the bucket, so a
        -- redaction, a purge, a prune and the clear of an hour of updates need nothing of their
        -- own.
        ALTER TABLE stats_hourly ADD COLUMN bands BLOB;

        -- The types and the codes of each hour move to tables without a rowid, so the counts of an
        -- hour stay within their budget, a 24th of `Retention::COUNTS_PER_DAY`, with their bands. A
        -- rowid table keeps an index of its key beside it, and each rewrite of the current hour
        -- that drops a key and adds another leaves a hole and takes a larger rowid. Keyed by
        -- `(hour, qtype)`, the rows of an hour sit together, and a key that comes back takes the
        -- room of the one that went. The copy reads every row of the two tables, so the prepare of
        -- this step checks the room of twice their pages (`room.rs`).
        CREATE TABLE stats_qtypes_new (
            hour    INTEGER NOT NULL,
            qtype   INTEGER NOT NULL,
            queries INTEGER NOT NULL,
            PRIMARY KEY (hour, qtype)
        ) STRICT, WITHOUT ROWID;
        INSERT INTO stats_qtypes_new (hour, qtype, queries)
            SELECT hour, qtype, queries FROM stats_qtypes;
        DROP TABLE stats_qtypes;
        ALTER TABLE stats_qtypes_new RENAME TO stats_qtypes;
        CREATE TABLE stats_rcodes_new (
            hour    INTEGER NOT NULL,
            rcode   INTEGER NOT NULL,
            queries INTEGER NOT NULL,
            PRIMARY KEY (hour, rcode)
        ) STRICT, WITHOUT ROWID;
        INSERT INTO stats_rcodes_new (hour, rcode, queries)
            SELECT hour, rcode, queries FROM stats_rcodes;
        DROP TABLE stats_rcodes;
        ALTER TABLE stats_rcodes_new RENAME TO stats_rcodes;
    ",
    },
    Migration {
        version: 19,
        statements: "
        -- The questions of an hour over DNS over HTTPS on HTTP/3, which a row names `h3` apart from
        -- `https` from this migration on. A row that a build before it wrote keeps `https`, and so
        -- does the count of an hour that it folded: nothing tells such a row from one over HTTP/2.
        -- So the bucket keeps NULL until a new row lands in its hour and the fold rebuilds it, and
        -- the read gives 0 for NULL. `stats_kept` takes 0 for the hours it holds. `ADD COLUMN`
        -- writes no row, so the prepare of this step checks no room.
        ALTER TABLE stats_hourly ADD COLUMN h3 INTEGER;
        ALTER TABLE stats_kept ADD COLUMN h3 INTEGER NOT NULL DEFAULT 0;
    ",
    },
    Migration {
        version: 20,
        statements: "
        -- A smaller row, and two indexes fewer, so the writer keeps up with more queries on a disk.
        --
        -- `client` and `via` hold the bytes of the address, 4 for IPv4 and 16 for IPv6, in place
        -- of its text. A `STRICT` column cannot change its type in place, so the table is copied
        -- whole, in the one transaction of this step: the file is at version 19 with the old table,
        -- or at 20 with the new one, and never between. `packed_address` turns a text into its
        -- bytes, and a text that does not read as an address into NULL, which a read of it gave
        -- before too. The open registers it before the step (`open.rs`), and the prepare of this
        -- step checks the room of the copy (`room.rs`).
        --
        -- `queries_by_client` and `queries_by_name` go. Each took every new row on a leaf of its
        -- own, and the prune took the oldest row off another, so the two cost about as many pages
        -- as every other tree together. A filter by client or by name reads along the time now, as
        -- the other filters do. `queries_by_time` and `queries_by_duration` stay: the folds and the
        -- prunes read the first, and the sort by the time an answer took has no other plan.
        --
        -- The sequence first, before the old table and its row of `sqlite_sequence` go: the larger
        -- of the sequence, the largest identifier and the watermark, as version 10 keeps it. A temp
        -- table holds it, which goes with the connection and with a rollback.
        CREATE TEMP TABLE sequence_of_the_copy AS
            SELECT MAX(COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'queries'), 0),
                       COALESCE((SELECT MAX(id) FROM queries), 0),
                       COALESCE((SELECT folded_rowid FROM stats_watermark WHERE id = 1), 0))
                AS seq;

        CREATE TABLE queries_new (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            at              INTEGER NOT NULL,
            client          BLOB,
            name            TEXT,
            qtype           INTEGER NOT NULL,
            rcode           INTEGER NOT NULL,
            answers         INTEGER NOT NULL,
            elapsed_us      INTEGER NOT NULL,
            source          TEXT    NOT NULL,
            upstream        TEXT,
            dnssec          TEXT,
            block_group     TEXT,
            block_list      TEXT,
            block_rule      TEXT,
            block_name      TEXT,
            chain           TEXT,
            policy          TEXT    NOT NULL DEFAULT 'applied',
            client_name     TEXT,
            block_origin    TEXT,
            extended_errors TEXT,
            via             BLOB,
            kind            TEXT    NOT NULL DEFAULT 'query',
            client_group    TEXT,
            path            TEXT,
            transport       TEXT,
            authoritative   INTEGER
        ) STRICT;

        -- Each row keeps its identifier, so the watermark of the folds, the marks of the live read
        -- and every cursor of a page still name the same rows. Both lists name every column.
        INSERT INTO queries_new
            (id, at, client, name, qtype, rcode, answers, elapsed_us, source, upstream, dnssec,
             block_group, block_list, block_rule, block_name, chain, policy, client_name,
             block_origin, extended_errors, via, kind, client_group, path, transport,
             authoritative)
        SELECT id, at, packed_address(client), name, qtype, rcode, answers, elapsed_us, source,
               upstream, dnssec, block_group, block_list, block_rule, block_name, chain, policy,
               client_name, block_origin, extended_errors, packed_address(via), kind,
               client_group, path, transport, authoritative
          FROM queries ORDER BY id;
        SELECT copy_reached('copied');

        DROP TABLE queries;
        SELECT copy_reached('dropped');
        ALTER TABLE queries_new RENAME TO queries;
        SELECT copy_reached('renamed');

        -- After the copy, so SQLite sorts each once.
        CREATE INDEX queries_by_time ON queries (at);
        CREATE INDEX queries_by_duration ON queries (elapsed_us, at);
        SELECT copy_reached('indexed');

        DELETE FROM sqlite_sequence WHERE name IN ('queries', 'queries_new');
        INSERT INTO sqlite_sequence (name, seq) SELECT 'queries', seq FROM sequence_of_the_copy;
        DROP TABLE temp.sequence_of_the_copy;
        SELECT copy_reached('sequenced');
    ",
    },
    Migration {
        version: 21,
        statements: "
        -- A log that keeps one question in N as a row, and counts every other one (`counted.rs`).
        -- Only new tables: a column added to `queries` would read every row of it, because the
        -- table is `STRICT`, and a full log on a slow disk would wait minutes for it. So the step
        -- costs the same on any file, and its prepare checks no room.
        --
        -- The counts of the questions that no row holds: one row for each hour, facet and value.
        -- A flush deletes a row it adds to and writes it again, so a new id puts the hour past the
        -- watermark below. `AUTOINCREMENT`, so a prune of the newest counted rows never gives an
        -- id at or below the watermark again.
        CREATE TABLE queries_counted (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            hour           INTEGER NOT NULL,
            facet          INTEGER NOT NULL,
            value          INTEGER NOT NULL,
            count          INTEGER NOT NULL CHECK (count >= 1),
            elapsed_us_sum INTEGER NOT NULL DEFAULT 0
        ) STRICT;
        CREATE UNIQUE INDEX queries_counted_by_value ON queries_counted (hour, facet, value);
        -- How far the folding has read `queries_counted`, as `stats_watermark` says it of `queries`.
        -- A table of its own, so no existing table changes.
        CREATE TABLE counted_watermark (
            id         INTEGER PRIMARY KEY CHECK (id = 1),
            counted_id INTEGER NOT NULL
        ) STRICT;
        INSERT INTO counted_watermark (id, counted_id) VALUES (1, 0);
        -- The runs of rows kept under one N: each starts at the id of its first row, and a row
        -- weighs the N of its run in the lists of its hour. A row before any run weighs 1.
        CREATE TABLE sample_runs (
            first_id INTEGER PRIMARY KEY,
            one_in   INTEGER NOT NULL CHECK (one_in >= 1)
        ) STRICT;
        -- The hours that a question was skipped in, or kept under N above 1: their lists are not
        -- the whole truth. Kept as long as the hourly counts.
        CREATE TABLE stats_sampled (
            hour INTEGER PRIMARY KEY
        ) STRICT;
    ",
    },
    Migration {
        version: 22,
        statements: "
        -- What the rows that the lists, the devices and the percentiles of an hour rest on were
        -- kept as, written by the fold (`kept.rs`): 1 every question a row, 2 to 1000 the N of every
        -- row, 0 counts alone, -1 more than one N, -2 no row that holds an N and no count. The fold
        -- reads it from `sample_runs` while the rows are there, as the buckets outlive the rows and
        -- their runs. NULL for a bucket folded before this step: it reads as every question a row
        -- where `stats_sampled` does not hold its hour, else as mixed. Nothing is written here.
        --
        -- `stats_hourly` is `STRICT`, so the step reads each bucket once, at most five years of
        -- hours, and never the rows of `queries`. It writes only the schema.
        ALTER TABLE stats_hourly ADD COLUMN one_in INTEGER CHECK (one_in >= -2);
    ",
    },
];

/// The query log's database.
///
/// Opening it gives the writer thread and the handle the query path holds. The
/// store itself is the reader.
#[derive(Clone, Debug)]
pub struct TelemetryStore {
    /// The file of the store, set once by the writer when its place settles, before `Ready`
    /// (`telemetry::mount`).
    file: Arc<std::sync::OnceLock<mount::StoreFile>>,
    /// What the writer prunes to. Shared, so a configuration change moves it
    /// without a restart.
    limits: Arc<Limits>,
    /// What the writer may write, shared for the same reason.
    privacy: Arc<Switches>,
    /// Whether the database is open yet. A read before it is answers `Starting`.
    stage: Arc<Stage>,
    /// What the live read shares: its bound, and the newest row that the writer wrote per hour.
    live: Arc<Live>,
}

/// The lifecycle of a store and each of its reports, read in one step ([`TelemetryStore::reports`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reports {
    pub lifecycle: Lifecycle,
    /// [`TelemetryStore::effective`].
    pub effective: Option<Effective>,
    /// [`TelemetryStore::off`].
    pub off: Option<Off>,
    /// [`TelemetryStore::full`].
    pub full: Option<Full>,
    /// [`TelemetryStore::unmeasured`].
    pub unmeasured: Option<Unmeasured>,
    /// [`TelemetryStore::emptied`].
    pub emptied: Option<Emptied>,
    /// [`TelemetryStore::old_copy`].
    pub old_copy: Option<OldCopy>,
}

/// Where the query log's database is.
///
/// Only the writer thread moves it, and only forward: from `Opening` to `Ready` or to `Failed`, and
/// from `Ready` to `Failed` where the counts of a store in memory no longer fit its room.
/// [`TelemetryStore::start`] begins at `Opening`, so a long migration runs beside the start of the
/// server rather than in front of it. [`TelemetryStore::open`] begins at `Ready`, because it opens
/// before it returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifecycle {
    /// The writer is opening the database and running its migrations. Rows wait in the queue.
    Opening,
    /// The database is open, and the writer writes.
    Ready,
    /// The database did not open, or a store in memory turned off at a pass. The writer counts
    /// each row as lost until the stop.
    Failed,
}

/// The one [`Lifecycle`] behind an `Arc`, shared by the store, the log, the writer and its
/// thread.
///
/// It also holds whether a stop gave up on the open. The give-up and the move to `Ready` take
/// the same lock, so one of them comes first: a stop that gave up finds no writer that writes,
/// and a writer that reached `Ready` is joined.
#[derive(Debug)]
struct Stage {
    now: std::sync::Mutex<Lifecycle>,
    moved: std::sync::Condvar,
    /// Set, under the lock, by a stop that gave up while the database opened. The open reads it
    /// under the lock too, with the `COMMIT` of each step of a migration
    /// ([`Stage::commit_unless_given_up`]).
    cancelled: std::sync::atomic::AtomicBool,
    /// Why the log is `Failed`, set once before it gets there. Empty for a stop.
    off: std::sync::OnceLock<Off>,
    /// Why a copy of the store may be at another place: as the file says at the start, then as the
    /// start recorded it once the store opened, then as each look found it.
    old_copy: std::sync::Mutex<Option<OldCopy>>,
    /// The pending record of an old copy that is still there, or whose end is owed, which the
    /// writer looks at again once a minute while it runs, the log on or off.
    watching: std::sync::Mutex<Option<Watching>>,
    /// Why the writer of a store in memory writes no row now.
    stall: std::sync::Mutex<Option<admit::Stall>>,
    /// When the lines of a stall that begins and of one that ends came last.
    told: std::sync::Mutex<(Option<Instant>, Option<Instant>)>,
    /// The lines of a stall that came, for the tests.
    #[cfg(test)]
    lines: AtomicU64,
    /// Why a store in memory started empty at this start.
    emptied: std::sync::OnceLock<Emptied>,
    /// Where the store runs, set in the same step as `Ready` and kept after it.
    effective: std::sync::OnceLock<Effective>,
    /// The lifecycle and every report as one value, published again under the lock of `now` at each
    /// change, which [`TelemetryStore::reports`] reads with no wait for that lock. Its own lock is
    /// held only to swap or clone the value.
    published: std::sync::Mutex<Arc<Reports>>,
}

impl Stage {
    fn new(now: Lifecycle) -> Self {
        Self {
            now: std::sync::Mutex::new(now),
            moved: std::sync::Condvar::new(),
            cancelled: std::sync::atomic::AtomicBool::new(false),
            off: std::sync::OnceLock::new(),
            old_copy: std::sync::Mutex::new(None),
            watching: std::sync::Mutex::new(None),
            stall: std::sync::Mutex::new(None),
            told: std::sync::Mutex::new((None, None)),
            #[cfg(test)]
            lines: AtomicU64::new(0),
            emptied: std::sync::OnceLock::new(),
            effective: std::sync::OnceLock::new(),
            published: std::sync::Mutex::new(Arc::new(Reports {
                lifecycle: now,
                effective: None,
                off: None,
                full: None,
                unmeasured: None,
                emptied: None,
                old_copy: None,
            })),
        }
    }

    /// Publish the lifecycle `now` and every report as one value. The caller holds the lock of
    /// `now`, so a change of the lifecycle, of its reason or of the stall that it clears is
    /// published in the step that makes it.
    fn publish_at(&self, now: Lifecycle) {
        let stall = self
            .stall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let (full, unmeasured) = match stall {
            Some(admit::Stall::Full(full)) => (Some(full), None),
            Some(admit::Stall::Unmeasured(unmeasured)) => (None, Some(unmeasured)),
            None => (None, None),
        };
        let reports = Reports {
            lifecycle: now,
            effective: self.effective.get().cloned(),
            off: self.off.get().cloned(),
            full,
            unmeasured,
            emptied: self.emptied.get().copied(),
            old_copy: self
                .old_copy
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        };
        *self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(reports);
    }

    /// [`Self::publish_at`] for a stage made `Ready` at once, which no other thread sees yet.
    fn publish(&self) {
        let now = self.locked();
        self.publish_at(*now);
    }

    /// A stage that is `Ready` at once, for a store that opened before its writer: `effective`
    /// is where.
    fn ready_at(effective: Effective) -> Self {
        let stage = Self::new(Lifecycle::Ready);
        let _ = stage.effective.set(effective);
        stage.publish();
        stage
    }

    /// [`Self::reach`] of `Ready`, which keeps `effective` under the same lock, so the health
    /// never reads a store as ready with no place, nor a place of a store that is not ready.
    fn reach_ready(&self, effective: Effective) -> bool {
        let mut now = self.locked();
        if *now != Lifecycle::Opening {
            return false;
        }
        *now = match self.cancelled.load(Ordering::Relaxed) {
            true => Lifecycle::Failed,
            false => {
                let _ = self.effective.set(effective);
                Lifecycle::Ready
            }
        };
        self.publish_at(*now);
        self.moved.notify_all();
        *now == Lifecycle::Ready
    }

    /// Keep why a store that is `Ready` turns off, and move it to `Failed`, the one move out of
    /// `Ready`. The reason is set before the move, under the lock, so
    /// whoever reads `Failed` reads its reason too. The report of a stall goes: a log that is off
    /// is not full. Answers whether the move happened.
    /// `path` names the store for the gate `move-off` of the tests.
    fn turn_off_running(&self, off: Off, path: &Path) -> bool {
        let mut now = self.locked();
        if *now != Lifecycle::Ready {
            return false;
        }
        let _ = self.off.set(off);
        *now = Lifecycle::Failed;
        gate::reach(gate::Point::MoveOff, path);
        // Under the same lock, and before the publication, so the reports never give a log that
        // is off and full.
        *self
            .stall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.publish_at(*now);
        self.moved.notify_all();
        true
    }

    /// Keep why the log is off, and move it to `Failed`.
    fn turn_off(&self, off: Off) {
        let _ = self.off.set(off);
        self.reach(Lifecycle::Failed);
    }

    /// Keep why the writer of a store in memory writes no row, or that it writes again, with a
    /// line where that changes.
    ///
    /// Each of the two lines comes once a minute at most, so a store at the edge of its room does
    /// not log at each pass.
    fn stall(&self, next: Option<admit::Stall>) {
        // The lock of `now` first, held through the publication, so the change and its value are
        // one step.
        let now = self.locked();
        let mut stall = self
            .stall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut told = self
            .told
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let due = |at: &mut Option<Instant>| {
            let due = at.is_none_or(|at| at.elapsed() >= STALL_LINE_EVERY);
            if due {
                *at = Some(Instant::now());
                #[cfg(test)]
                self.lines.fetch_add(1, Ordering::Relaxed);
            }
            due
        };
        match (&*stall, &next) {
            (None, Some(next)) if due(&mut told.0) => tracing::warn!(target: TARGET,
                reason = %next,
                "the query log in memory writes no row now, and counts each row that it drops. DNS \
                 answers"
            ),
            (Some(_), None) if due(&mut told.1) => {
                tracing::info!(target: TARGET, "the query log in memory writes rows again");
            }
            _ => {}
        }
        *stall = next;
        drop(told);
        drop(stall);
        self.publish_at(*now);
    }

    /// Whether the writer of a store in memory writes no row now.
    fn stalled(&self) -> bool {
        self.stall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    fn keep_old_copy(&self, old_copy: Option<OldCopy>) {
        let now = self.locked();
        *self
            .old_copy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = old_copy;
        self.publish_at(*now);
    }

    /// Keep why a store in memory started empty, and publish it in the same step.
    fn keep_emptied(&self, emptied: Emptied) {
        let now = self.locked();
        let _ = self.emptied.set(emptied);
        self.publish_at(*now);
    }

    /// Look at the old copy of `watch` after a change of the place, say what changed, and keep the
    /// report for the health. Where the copy is gone, a look after the open ends the pending
    /// record. An end that does not write stays owed, and the next look tries it again. A look
    /// writes nothing at the old place.
    fn look_at_old_copy(&self, watch: old_copy::Watch) {
        let mut watching = self
            .watching
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let told = watching.take().and_then(|watching| watching.told);
        let looked = watch.look();
        old_copy::tell(told.as_ref(), &looked);
        let kept = old_copy::kept(&looked);
        self.keep_old_copy(kept.clone());
        let keep_watching = match looked {
            old_copy::Looked::Left(_) | old_copy::Looked::Unread { .. } => true,
            old_copy::Looked::Gone(_) | old_copy::Looked::Overlaps => {
                watch.running.is_some() && !watch.end()
            }
        };
        if keep_watching {
            *watching = Some(Watching {
                watch,
                told: kept,
                last: Instant::now(),
            });
        }
    }

    /// Look again at an old copy that is still there, or at a record whose end is owed, once
    /// [`OLD_COPY_EVERY`] passed since the last look, on the writer thread, which is the one writer
    /// of `telemetry.place`. It runs while the log is off too.
    fn look_again_at_old_copy(&self) {
        let due = {
            let watching = self
                .watching
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*watching {
                None => return,
                #[cfg(test)]
                Some(watching) if old_copy::look_now::take(&watching.watch.state_root) => {
                    Some((watching.watch.clone(), true))
                }
                Some(watching) if watching.last.elapsed() >= OLD_COPY_EVERY => {
                    Some((watching.watch.clone(), false))
                }
                Some(_) => None,
            }
        };
        if let Some((watch, asked)) = due {
            #[cfg(test)]
            let state_root = watch.state_root.clone();
            self.look_at_old_copy(watch);
            #[cfg(test)]
            if asked {
                old_copy::look_now::looked(&state_root);
            }
            #[cfg(not(test))]
            let _ = asked;
        }
    }

    /// Whether an old copy, or a record whose end is owed, is watched.
    fn watches(&self) -> bool {
        self.watching
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// No old copy: a start whose record holds no cleanup.
    fn no_old_copy(&self) {
        *self
            .watching
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.keep_old_copy(None);
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, Lifecycle> {
        self.now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn now(&self) -> Lifecycle {
        *self.locked()
    }

    /// Where the database is, without waiting for the lock. A commit of a migration holds the
    /// lock, so a busy lock answers `Opening`, which is where the log is then.
    fn glimpse(&self) -> Lifecycle {
        match self.now.try_lock() {
            Ok(now) => *now,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => *poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => Lifecycle::Opening,
        }
    }

    /// Move from `Opening` to `next`, and say whether the log is `next` now. Any other move is
    /// ignored, so the order holds whoever calls this. After a stop gave up, `Ready` is refused
    /// and the log is `Failed` instead.
    fn reach(&self, next: Lifecycle) -> bool {
        let mut now = self.locked();
        if *now == Lifecycle::Opening {
            *now = match next {
                Lifecycle::Ready if self.cancelled.load(Ordering::Relaxed) => Lifecycle::Failed,
                next => next,
            };
            self.publish_at(*now);
            self.moved.notify_all();
        }
        *now == next
    }

    /// Wait while the database opens, up to `limit`, and say where it is then. For the tests.
    #[cfg(test)]
    fn wait_while_opening(&self, limit: Duration) -> Lifecycle {
        *self.waited(limit)
    }

    /// Wait while the database opens, up to `limit`. Still `Opening` then, the stop gives up on
    /// the open, under the same lock as [`Stage::reach`] and [`Stage::commit_unless_given_up`].
    /// A commit in flight holds that lock, so the wait can pass `limit` by the length of one
    /// commit.
    fn give_up_after(&self, limit: Duration) -> Lifecycle {
        let now = self.waited(limit);
        if *now == Lifecycle::Opening {
            self.cancelled.store(true, Ordering::Relaxed);
        }
        *now
    }

    fn waited(&self, limit: Duration) -> std::sync::MutexGuard<'_, Lifecycle> {
        let now = self.locked();
        let (now, _) = self
            .moved
            .wait_timeout_while(now, limit, |now| *now == Lifecycle::Opening)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        now
    }

    /// Commit a step of a migration, unless a stop gave up on the open: then the step rolls back.
    ///
    /// The check and the `COMMIT` hold the lock that the stop takes to give up, so a step commits
    /// before the give-up or not at all. A check alone left a moment between it and the `COMMIT` in
    /// which the stop gave up and the step still committed. Nothing else is locked while this holds
    /// the lock: `record` takes no lock of the stage, and a reader takes this one alone, so the
    /// wait is one commit.
    fn commit_unless_given_up(
        &self,
        path: &Path,
        commit: &dyn Fn() -> rusqlite::Result<()>,
    ) -> rusqlite::Result<()> {
        let _held = self.locked();
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT),
                Some(String::from(
                    "the stop gave up on the open, so the step does not commit",
                )),
            ));
        }
        gate::reach(gate::Point::Commit, path);
        commit()
    }

    /// Run a step of a reset of a store in memory, unless a stop gave up on the open: then nothing
    /// more is removed or made. The check and the step hold the lock that the stop takes to give
    /// up, as [`Stage::commit_unless_given_up`] does.
    fn remove_unless_given_up(&self, step: reset::Step<'_>) -> Result<(), reset::Stopped> {
        let _held = self.locked();
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(reset::Stopped::GivenUp);
        }
        step()
    }

    /// Whether a read or a piece of work may go to the database now.
    fn usable(&self) -> Result<(), StoreError> {
        match self.now() {
            Lifecycle::Ready => Ok(()),
            Lifecycle::Opening => Err(StoreError::Starting),
            Lifecycle::Failed => Err(StoreError::Off),
        }
    }
}

/// Sets `Failed` when the writer thread ends while the database still opens: a panic in the
/// open, or a stop before it. Without it the log answers `Starting` until a restart.
struct OpeningGuard(Arc<Stage>);

impl Drop for OpeningGuard {
    fn drop(&mut self) {
        // A panic gives a reason, so the health says why the log is off. A stop gives none.
        if std::thread::panicking() && self.0.now() == Lifecycle::Opening {
            let _ = self.0.off.set(Off::Panicked);
        }
        self.0.reach(Lifecycle::Failed);
    }
}

/// How often each line of a stall of a store in memory comes at most.
const STALL_LINE_EVERY: Duration = Duration::from_secs(60);

/// How long a stop waits for a database that still opens. Past it, the stop gives up: the step
/// of the migration that runs then does not commit, a give-back of free pages after it ends at its
/// next chunk, no row of this start is written, and the rows on the queue are counted as
/// `log_off`. The next start runs the upgrade again.
const OPENING_STOP_WAIT: Duration = Duration::from_secs(5);

/// Whether the writer thread gets an open connection, or waits for its place and opens one
/// itself.
enum Opened {
    Now(Box<Connection>, mount::StoreFile),
    InThread(std::sync::mpsc::Receiver<keep_out::Placing>),
}

/// What a caller needs to write rows, and what it needs to read them.
pub struct Telemetry {
    /// Given to the query path. Cheap to clone, and never blocks.
    pub log: QueryLog,
    /// The reader, for a range query on a blocking thread.
    pub store: TelemetryStore,
    /// The writer thread. Dropping it stops the writer after it flushes what it
    /// has.
    pub writer: Writer,
}

/// The most one text field of a row holds.
///
/// The short columns: a client name, a group name, a source id, an upstream address. Each of
/// those is bounded well under this by the file it comes from, so this is the net under a bug
/// rather than a limit an operator meets.
pub const MAX_ROW_TEXT: usize = 512;

/// The most a column holding one name holds.
///
/// A DNS name is 255 bytes on the wire (RFC 1035 section 2.3.4), and its presentation form is
/// longer: a byte that is not printable writes as four characters, so one name reaches about a
/// thousand. The first version cut every column at [`MAX_ROW_TEXT`], which cut such a name in
/// half and could cut it inside an escape. Review found it, after the chain column was given a
/// bound of its own.
pub const MAX_NAME_TEXT: usize = 1024;

/// The most the alias chain holds, which is longer because it is several names.
pub const MAX_CHAIN_TEXT: usize = 4096;

/// The most the path of an answer holds, which is longer still because it is up to 64 steps, each
/// with a server, a zone and a name.
///
/// The writer of the path drops steps from its end until the text fits, and counts them in its
/// `left_out`. So a path past this
/// comes only from a bug, and [`QueryRow::new`] leaves it out whole.
pub const MAX_PATH_TEXT: usize = 8192;

/// The most the rule column holds, which is longer because a rule is not always a name.
///
/// A pattern rule is an expression of up to 1024 bytes (`blocklist::pattern::MAX_PATTERN_BYTES`),
/// and the manual promises the rule as it was written. Cutting it at the row limit made two
/// patterns with the same first 512 bytes one row that names neither. Review found that, and
/// `pipeline` holds the two numbers together in a test, because `state` knows nothing of
/// patterns.
pub const MAX_RULE_TEXT: usize = 1024;

/// The most Extended DNS Error codes a row holds.
///
/// The writer sends each code once, and there are 36 of them, but code 33 can come once per
/// negative trust anchor an alias chain passed. So this is the net under a bug rather than a
/// limit a real answer meets.
pub const MAX_ROW_CODES: usize = 64;

/// Cut one field to a length, on a character boundary.
///
/// Rebuilt rather than truncated. `String::truncate` changes the length and keeps
/// the allocation, so a hundred megabytes handed in would sit in the queue as a
/// short string with a huge buffer behind it. Found by review.
fn cut(field: &mut Option<String>, limit: usize) {
    if let Some(text) = field
        && text.len() > limit
    {
        let mut end = limit;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        *text = text[..end].to_string();
    }
}

impl TelemetryStore {
    /// Open the database, start the writer, and hand back both ends.
    ///
    /// The open runs here, before this returns, and its error is the error of the file. The
    /// command line and the tests use it. The server uses [`TelemetryStore::start`], so a long
    /// upgrade does not hold DNS: losing the log is not worth losing DNS.
    pub fn open(state_root: &Path, retention: Retention) -> Result<Telemetry, StoreError> {
        let path = state_root.join(FILE);
        gate::reach(gate::Point::BeforeOpen, &path);
        let check = damage::Check::new(true);
        let connection = open_committing_with(
            &path,
            Durability::Relaxed,
            Freed::ZeroedInPlace,
            MIGRATIONS,
            &Steps {
                prepare: &|connection, version| {
                    check.before_step(connection, &path, version, &|| false)?;
                    room::prepare(connection, &path, version, &|| false)
                },
                commit: &|commit| {
                    // A test can hold the query log here, inside the step, to show what a stop
                    // while it opens leaves behind. Nothing outside a test holds it (`gate`).
                    gate::reach(gate::Point::InStep, &path);
                    commit()
                },
            },
        )?;
        room::give_back(&connection, &path, &|| false);
        let file = mount::StoreFile::at(path.clone());
        let (telemetry, spawned) = Self::spawn(retention, Opened::Now(Box::new(connection), file));
        spawned.map_err(|error| StoreError::unopenable(&path, &error))?;
        Ok(telemetry)
    }

    /// Start the writer, which opens the database and runs its migrations, and hand back both
    /// ends at once.
    ///
    /// The log is [`Lifecycle::Opening`] until the open ends. Rows wait in the queue meanwhile,
    /// and a read answers [`StoreError::Starting`]. A database that does not open leaves the log
    /// [`Lifecycle::Failed`]: the writer logs why and counts each row as lost, and a read answers
    /// [`StoreError::Off`]. The server answers DNS in every state.
    pub fn start(state_root: &Path, retention: Retention) -> Telemetry {
        let mut telemetry = Self::start_unplaced(retention);
        telemetry.writer.place(Asked::disk(state_root, retention));
        telemetry
    }

    /// [`Self::start`] for a store whose place is not known yet: the writer waits for
    /// [`Writer::place`], and the log is [`Lifecycle::Opening`] until its place settles and its
    /// database opens. Rows wait in the queue meanwhile.
    pub fn start_unplaced(retention: Retention) -> Telemetry {
        let (places, waiting) = std::sync::mpsc::sync_channel(1);
        let (mut telemetry, spawned) = Self::spawn(retention, Opened::InThread(waiting));
        match spawned {
            Ok(()) => telemetry.writer.places = Some(places),
            Err(error) => {
                tracing::error!(target: TARGET, %error, "the query log could not be opened, so nothing is recorded");
            }
        }
        telemetry
    }

    /// The queue, the shared state and the writer thread, whichever way the database opens.
    ///
    /// A thread that does not spawn leaves the log `Failed`, with a queue that nothing reads.
    fn spawn(retention: Retention, opened: Opened) -> (Telemetry, Result<(), std::io::Error>) {
        let (rows, waiting) = std::sync::mpsc::sync_channel(QUEUE_DEPTH);
        let dropped = Arc::new(Dropped::default());
        let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let limits = Arc::new(Limits::new(retention));
        let privacy = Arc::new(Switches::default());
        let live = Arc::new(Live::default());
        let stage = Arc::new(match &opened {
            Opened::Now(_, at) => Stage::ready_at(at.effective()),
            Opened::InThread(_) => Stage::new(Lifecycle::Opening),
        });
        let file = Arc::new(std::sync::OnceLock::new());
        if let Opened::Now(_, at) = &opened {
            let _ = file.set(at.clone());
        }

        let thread = {
            let dropped = Arc::clone(&dropped);
            let stopping = Arc::clone(&stopping);
            let limits = Arc::clone(&limits);
            let privacy = Arc::clone(&privacy);
            let live = Arc::clone(&live);
            let stage = Arc::clone(&stage);
            let file = Arc::clone(&file);
            std::thread::Builder::new()
                .name("query-log".into())
                .spawn(move || {
                    let _guard = OpeningGuard(Arc::clone(&stage));
                    let began = Instant::now();
                    let (connection, at) = match opened {
                        Opened::Now(connection, at) => (*connection, at),
                        Opened::InThread(places) => {
                            match place_in_thread(&places, &stage, &stopping, &limits, &file) {
                                Some(opened) => {
                                    said_ready(began, &dropped, opened.1.path());
                                    opened
                                }
                                None => {
                                    count_while_off(&waiting, &dropped, &stopping, &stage);
                                    return;
                                }
                            }
                        }
                    };
                    let ended = write_rows(
                        connection, &waiting, &dropped, &limits, &privacy, &live, &at, &stopping,
                        &stage,
                    );
                    if ended == Ended::Off {
                        count_while_off(&waiting, &dropped, &stopping, &stage);
                    }
                })
        };
        let (thread, spawned) = match thread {
            Ok(thread) => (Some(thread), Ok(())),
            Err(error) => {
                stage.turn_off(Off::NoThread {
                    problem: error.to_string(),
                });
                (None, Err(error))
            }
        };

        let telemetry = Telemetry {
            log: QueryLog {
                rows,
                dropped,
                stage: Arc::clone(&stage),
                live: Arc::clone(&live),
                seen: Arc::default(),
                feed: None,
            },
            store: Self {
                file,
                limits,
                privacy,
                stage: Arc::clone(&stage),
                live,
            },
            writer: Writer {
                thread,
                stopping,
                stage,
                places: None,
            },
        };
        (telemetry, spawned)
    }

    /// Where the database is: opening, open, or not open.
    pub fn lifecycle(&self) -> Lifecycle {
        self.stage.now()
    }

    /// [`Self::lifecycle`] for a report: it never waits for the commit of a migration, and says
    /// `Opening` while that holds the state.
    pub fn lifecycle_without_waiting(&self) -> Lifecycle {
        self.stage.glimpse()
    }

    /// The file of the store, once its place settled.
    pub fn path(&self) -> Option<&Path> {
        self.file.get().map(mount::StoreFile::path)
    }

    /// The lifecycle and every report of the store as one value, which the stage publishes again
    /// under its lock at each change, so the health never gives a log that is ready beside a
    /// reason why it is off, nor a log that is off and full, nor one full and unmeasured at once.
    /// It never waits for the lock of the
    /// stage, which the commit of a migration holds, and gives the lifecycle as it is.
    pub fn reports(&self) -> Reports {
        // The `Arc` under the lock, and the copy of the value after it, so a reader never holds
        // the lock while it copies.
        let value = Arc::clone(
            &self
                .stage
                .published
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        Reports::clone(&value)
    }

    /// Why the log is off, where it is `Failed` for a reason other than a stop: a place that did
    /// not settle, a directory that moved, an open that failed, a writer that did not start, or
    /// counts that no longer fit the room of a store in memory at a pass.
    pub fn off(&self) -> Option<Off> {
        self.stage.off.get().cloned()
    }

    /// Why the writer of a store in memory writes no row now, for want of room: the health of task
    /// 19 gives it as `full`. It ends at the end of a pass whose writes all went, once a measure
    /// finds the room again.
    pub fn full(&self) -> Option<Full> {
        match &*self
            .stage
            .stall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Some(admit::Stall::Full(full)) => Some(full.clone()),
            _ => None,
        }
    }

    /// Why the writer of a store in memory could not measure its room, and so writes no row: the
    /// field `telemetry` of the health gives it as `unmeasured`.
    pub fn unmeasured(&self) -> Option<Unmeasured> {
        match &*self
            .stage
            .stall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Some(admit::Stall::Unmeasured(unmeasured)) => Some(unmeasured.clone()),
            _ => None,
        }
    }

    /// Why a store in memory started empty at this start: a migration that did not fit its room, or
    /// a reset that a stop left, which this start finished. The field `telemetry` of the health
    /// gives it as `emptied`, beside `ready`.
    pub fn emptied(&self) -> Option<Emptied> {
        self.stage.emptied.get().copied()
    }

    /// Where the store runs: set with `Ready`, and kept after the store turns off at a prune.
    /// `None` for a store that never got to `Ready`.
    pub fn effective(&self) -> Option<Effective> {
        self.stage.effective.get().cloned()
    }

    /// Why a copy of the store may be at another place than the one that runs: a
    /// `telemetry.place` that does not read, or a change whose old copy is still at its old place,
    /// which the server never deletes. The store can run, or be off, beside it.
    pub fn old_copy(&self) -> Option<OldCopy> {
        self.stage
            .old_copy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Keep rows to these bounds from the next pass on, and write these columns
    /// from the next row on.
    ///
    /// The switches are here as well as in the pipeline on purpose. The pipeline
    /// leaves out what is turned off as it makes the row, and this is the last point
    /// before the disk, which is where a query that read the old settings and
    /// finished after the change is caught.
    pub fn reload(&self, retention: Retention, privacy: Privacy) {
        self.limits.set(retention);
        self.privacy.set(privacy);
    }

    /// What the writer is pruning to now.
    pub fn retention(&self) -> Retention {
        self.limits.get()
    }

    /// How many rows still carry a column's value.
    ///
    /// What the API says when a privacy setting is turned off: the change stops new
    /// rows carrying it, and this is how many old ones still do.
    /// A count over an index, on the reader's connection.
    /// Every column the redaction clears counts, not the question name alone. A row can
    /// carry a rule and no name: an older build wrote one, or a redaction was interrupted.
    /// Counting `name` by itself reported zero for a database that still holds names, which
    /// is the wrong direction for a privacy answer to be wrong in. Found by review.
    pub fn carrying(&self, column: Column) -> Result<u64, StoreError> {
        // A counted transport carries the client too, as the column of a row does.
        let counted = match column {
            Column::Client => format!(
                " + (SELECT COUNT(*) FROM queries_counted WHERE facet = {})",
                counted::Facet::Transport.number()
            ),
            Column::Name => String::new(),
        };
        let statement = format!(
            "SELECT (SELECT COUNT(*) FROM queries WHERE {}){counted}",
            column.carried()
        );
        let reader = self.reader()?;
        reader
            .connection
            .query_row(&statement, [], |row| row.get::<_, i64>(0))
            .map(|count| u64::try_from(count).unwrap_or(0))
            .map_err(|error| StoreError::failed("counting what is stored", &error))
    }

    /// Fold the rows into buckets now, rather than waiting for the timer.
    ///
    /// For a test, and for a caller that wants the answer to be current. It goes
    /// through the writer's queue like a redaction, so the writer thread stays the
    /// only thing writing this database.
    pub fn fold_now(&self, log: &QueryLog) -> Result<Folded, StoreError> {
        log.fold()
    }

    /// Whether the count of the live hours in memory lists `key`, a name or a client, in a list
    /// that it counted from the rows. For the tests of `api`, which show that a purge reaches that
    /// count, and that a test filled it before the purge.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn counted_lists(&self, key: &str) -> bool {
        self.live.counted_lists(key)
    }

    /// A read-only connection, for a query that takes a while.
    ///
    /// Its own connection, and read-only so that a reader cannot write however
    /// the statement is spelled. A month of history is a slow query and it must
    /// not stall ingestion.
    pub fn reader(&self) -> Result<Reader, StoreError> {
        // Before the file is touched. While it opens, the file can be missing or half way
        // through a migration, and a read of it is a 500 from a route with nothing wrong.
        self.stage.usable()?;
        // `Ready` comes after the file is set, so this is there.
        let file = self.file.get().ok_or(StoreError::Starting)?;
        gate::reach(gate::Point::Reader, file.path());
        // Checked against the held directory before and after the open, with the wait every
        // other connection takes (`open.rs`). A reader of a WAL database blocks for the moment a
        // writer truncates the log, and without the wait it answers `database is locked`
        // instead: a 500 from a route that had nothing wrong with it. Found by review.
        let connection = file.read_only()?;
        Ok(Reader {
            connection,
            privacy: Arc::clone(&self.privacy),
            live: Arc::clone(&self.live),
        })
    }
}

/// Remove the rows and the gap records past the limits, oldest first.
///
/// [`prune::pass`] calls [`prune_beside`] with the bounds that it read once for the whole pass. This
/// is the prune of the tests, with no fold beside it.
#[cfg(test)]
fn prune(connection: &Connection, retention: Retention, path: &Path) -> prune::Swept {
    prune_beside(connection, retention, path, None)
}

/// Fold the write-ahead log back into the database.
///
/// A reader holding a snapshot stops this, and the log then stays until that
/// reader finishes. The result says so, and it is logged rather than dropped: a
/// size limit that a long reader can defeat is worth a line in the log. Found by
/// review.
#[cfg(test)]
fn checkpoint(connection: &Connection) {
    let outcome: rusqlite::Result<i64> =
        connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0));
    match outcome {
        Ok(0) => {}
        Ok(_) => tracing::debug!(
            "the query log's write-ahead log is held by a reader, so its space \
             stays until that reader finishes"
        ),
        Err(error) => tracing::warn!(%error, "could not fold in the query log's write-ahead log"),
    }
}

/// Fold the write-ahead log back into the database without waiting for a reader, on the path of
/// the prune.
///
/// The only writer of the query log runs the prune, so a checkpoint that waited for a reader that
/// pins the log held every row in the queue for the busy wait. A log that a reader holds stays, and
/// it counts against the size as before.
fn checkpoint_without_waiting(connection: &Connection, path: &Path) {
    match room::checkpoint_now(connection, path) {
        room::Checkpointed::Truncated => {}
        room::Checkpointed::Held { wal_bytes } => tracing::debug!(target: TARGET,
            wal_bytes,
            "a reader holds the query log's write-ahead log, so its space stays until that \
             reader finishes"
        ),
        room::Checkpointed::Failed { wal_bytes } => tracing::debug!(target: TARGET,
            wal_bytes,
            "could not fold in the query log's write-ahead log"
        ),
    }
}

/// How much disk this database takes, including its write-ahead log.
///
/// The main file alone is not the answer. A long reader pins the log, which can
/// grow past the main file and fill a disk that the size limit says is fine.
/// Found by review.
fn file_bytes(path: &Path) -> u64 {
    let mut total = std::fs::metadata(path).map_or(0, |metadata| metadata.len());
    for suffix in ["-wal", "-shm"] {
        let mut beside = path.as_os_str().to_os_string();
        beside.push(suffix);
        total +=
            std::fs::metadata(std::path::Path::new(&beside)).map_or(0, |metadata| metadata.len());
    }
    total
}

/// How much of the file is data, and how much is free space it will reuse.
///
/// Pruning is measured against the data rather than against the file. A deletion
/// puts pages on a free list, and SQLite reuses them before it grows the file
/// again, so a file that stopped growing is doing what the limit asks even though
/// its size has not moved. Measuring the file instead deleted every row and still
/// read as over the limit, which is the loop review predicted.
fn live_bytes(connection: &Connection, path: &Path) -> u64 {
    let page_size = pragma_number(connection, "page_size").max(1);
    let used = pragma_number(connection, "page_count")
        .saturating_sub(pragma_number(connection, "freelist_count"));
    used.saturating_mul(page_size)
        .saturating_add(wal_bytes(path))
}

/// The data of the file: the pages in use, in the writer's own view, which holds the pages whose
/// newest copy is only in the write-ahead log. The log itself does not count, nor the free pages
/// that SQLite reuses. The prune by size on the disk measures this.
fn data_bytes(connection: &Connection) -> u64 {
    let page_size = pragma_number(connection, "page_size").max(1);
    pragma_number(connection, "page_count")
        .saturating_sub(pragma_number(connection, "freelist_count"))
        .saturating_mul(page_size)
}

/// What the write-ahead log takes right now.
fn wal_bytes(path: &Path) -> u64 {
    let mut beside = path.as_os_str().to_os_string();
    beside.push("-wal");
    std::fs::metadata(std::path::Path::new(&beside)).map_or(0, |metadata| metadata.len())
}

/// Folds the write-ahead log of the query log in a staged state root into its file, and requires
/// that none of it is left.
///
/// A restore installs the main file alone and deletes the `-wal` and `-shm` beside the target, so
/// frames left in the staged log would be lost and the file would mix versions. The probe that
/// opens the staged log can leave frames: a checkpoint that failed on a full disk, a step that
/// committed before a later one failed, a reader. Where frames remain after the checkpoint, this
/// refuses and the restore installs nothing. A `-shm` that stays is harmless, because the install
/// drops it. A log with no `-wal`, or an empty one, has nothing to fold: the file is not opened,
/// so one that cannot be opened keeps the note of the probe. A `-wal` whose size cannot be read is
/// an error, not an empty one.
pub fn settle(state_root: &Path) -> Result<(), StoreError> {
    let path = state_root.join(FILE);
    if wal_len(&path)? == 0 {
        return Ok(());
    }
    {
        let connection =
            Connection::open_with_flags(crate::open::resolved(&path)?, crate::open::flags())
                .map_err(|error| StoreError::unopenable(&path, &error))?;
        room::checkpoint_now(&connection, &path);
    }
    match wal_len(&path)? {
        0 => Ok(()),
        left => Err(StoreError::Failed {
            operation: "settling the staged query log",
            problem: format!(
                "{left} bytes of its write-ahead log could not be folded into the file"
            ),
        }),
    }
}

/// The size of the `-wal` beside `path`: 0 where there is none, an error where it cannot be read.
fn wal_len(path: &Path) -> Result<u64, StoreError> {
    let mut beside = path.as_os_str().to_os_string();
    beside.push("-wal");
    match std::fs::metadata(Path::new(&beside)) {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(StoreError::failed(
            "reading the staged query log's -wal",
            &error,
        )),
    }
}

/// Runs `sql` on the older log under `state_root`, such as a trigger or a column that its next
/// step finds in its way. For the tests of what a restore says of an upgrade that fails.
#[cfg(all(debug_assertions, feature = "test-support"))]
#[allow(
    clippy::expect_used,
    reason = "a fixture of the tests, which fail loudly"
)]
pub fn alter_log(state_root: &Path, sql: &str) {
    Connection::open(state_root.join(FILE))
        .and_then(|connection| connection.execute_batch(sql))
        .expect("the statement runs");
}

/// Holds a read of the older log under `state_root`, so the checkpoint of a later open cannot cut
/// its write-ahead log. For the tests of a restore that finds frames left in the staged log. Also
/// for a test that reads a table that no `Reader` shows, such as `sample_runs`.
#[cfg(all(debug_assertions, feature = "test-support"))]
#[allow(
    clippy::expect_used,
    reason = "a fixture of the tests, which fail loudly"
)]
pub fn hold_read(state_root: &Path) -> Connection {
    let connection = Connection::open(state_root.join(FILE)).expect("the log opens");
    connection
        .execute_batch("BEGIN; SELECT count(*) FROM queries;")
        .expect("the read begins");
    connection
}

/// Whether the file is mostly free pages, so a rewrite would give real space
/// back.
fn mostly_free(connection: &Connection) -> bool {
    let total = pragma_number(connection, "page_count");
    // A small database is never worth rewriting, whatever its shape: a thousand
    // pages is a few megabytes.
    if total < 1_000 {
        return false;
    }
    pragma_number(connection, "freelist_count") * 4 > total
}

/// One number from a pragma, or zero when it cannot be read.
fn pragma_number(connection: &Connection, name: &str) -> u64 {
    connection
        .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
        .map_or(0, |value| u64::try_from(value).unwrap_or(0))
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        })
}

/// Every transport, in the order of [`transport_index`].
const TRANSPORTS: [Transport; 6] = [
    Transport::Udp,
    Transport::Tcp,
    Transport::Tls,
    Transport::Https,
    Transport::Quic,
    Transport::Http3,
];

/// Where `transport` stands in [`TRANSPORTS`]. A `match` with no catch-all, so a transport that
/// a later build adds fails to compile here until the list holds it too.
const fn transport_index(transport: Transport) -> usize {
    match transport {
        Transport::Udp => 0,
        Transport::Tcp => 1,
        Transport::Tls => 2,
        Transport::Https => 3,
        Transport::Quic => 4,
        Transport::Http3 => 5,
    }
}

// Each transport stands at its own place in the list, checked when the crate compiles. With the
// `match` above, a transport that a later build adds stops the build until the list holds it.
const _: () = {
    let mut place = 0;
    while place < TRANSPORTS.len() {
        assert!(transport_index(TRANSPORTS[place]) == place);
        place += 1;
    }
};

/// The transport that `label` names, as [`Transport::label`] writes it.
fn transport_of(label: &str) -> Option<Transport> {
    TRANSPORTS
        .into_iter()
        .find(|transport| transport.label() == label)
}

/// The codes as the column holds them: numbers separated by commas, and empty for none.
fn codes_text(codes: &[InfoCode]) -> String {
    codes
        .iter()
        .map(|code| code.value().to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// The codes back from the column, or `None` where a piece is not a number.
fn codes_of(text: &str) -> Option<Vec<u16>> {
    match text {
        "" => Some(Vec::new()),
        text => text.split(',').map(|code| code.parse().ok()).collect(),
    }
}

/// The metric names of the query log. Those of the serial witness live beside its store, in
/// `state::witness::names`.
///
/// Here rather than in `pipeline::telemetry`, because the query log does not depend on
/// `pipeline` and must not. They follow the same rule that module states, and the
/// test `every_metric_name_follows_the_convention` in `tests.rs` holds them to it.
pub mod telemetry;

#[cfg(test)]
mod tests;

/// One hour, in milliseconds.
const HOUR_MS: i64 = 60 * 60 * 1000;

/// The hour of a row at `at`, as [`pending`](fold::pending) groups the rows:
/// `at / HOUR_MS * HOUR_MS` in SQLite, whose division of integers truncates toward zero, as Rust's
/// does. So a row at -1 is in hour 0.
pub(crate) const fn hour_of(at: i64) -> i64 {
    at / HOUR_MS * HOUR_MS
}

/// The end of the rows that the fold of `hour` reads, which the room of a redaction reads too. It
/// saturates, so the last hour of `i64` ends at `i64::MAX` rather than past it: a row at that time,
/// which only a clock past the range of `i64` writes, is in no bucket.
pub(crate) const fn hour_end(hour: i64) -> i64 {
    hour.saturating_add(HOUR_MS)
}
