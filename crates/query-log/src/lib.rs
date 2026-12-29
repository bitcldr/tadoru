//! The query log and its statistics: the log of segments in the tree `telemetry/`, its rollups and
//! its reads, and `telemetry.place`, which says where the store runs.
//!
//! The highest-volume writer in the server, holding the data that matters least. That pair decides
//! everything here. The queue in front of the log drops rather than waits, because a query log that
//! applies back pressure to the query path has turned a full disk into a DNS outage. One writer, on
//! a thread of its own, appends the frames of the rows to the open segment, and a sync covers them
//! in turns. The reads run on threads of their own, on the sealed segments and on a snapshot of the
//! rows that wait.
//!
//! Where each part lives:
//!
//! - `store`: the store that the server runs, its start at its place and its stop. `handle`: the
//!   handle of the query path. `row`: the row of one answered query.
//! - `flow`: the way of an item from the query path to the disk: the queue, the intake, the writer
//!   and the snapshot of the rows that wait.
//! - `segment`, `frame` and `index`: the files of frames under `log/`, their format and their index.
//! - `rollup` and `stats`: the counts and the top lists of each hour, and the stats of the console
//!   from them. `reads` and `filter`: the pages of `GET /api/queries`.
//! - `retention` and `durable`: the room of the files and the prune, and the layer of files that
//!   every write goes through.
//! - `mount`, `placing`, `place_file` and `old_copy`: the place of the store, its checks, its record
//!   and the copy that a change of place leaves.
//! - `part`: the part `query_log` of the state file. `backup`: the backup of the tree.
//! - This file: the types that the parts share, the lifecycle and the reports of the store.

// A public item that names a type of a private module, or a type that no path outside the crate
// names, is a way past the surface of the reads.
#![deny(private_interfaces, unnameable_types)]

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use sqlite_base::error;
use tadoru_core::Transport;

pub use crate::error::StoreError;
// The open of `sqlite-base`, at the path that the tree and the part read it by.
pub use crate::row::{QueryFacts, QueryRow};
pub(crate) use sqlite_base::open;

mod answers;
mod column;
mod count;
mod cursor;
mod kept;
#[cfg(test)]
mod kept_tests;
/// The bands of time that the files of the log count in. They are in `tadoru-core`, so a crate that
/// the log does not know can count in the same bands.
pub use tadoru_core::bands;

pub use answers::{
    BlockedRanked, BlockedTop, Breakdown, Hourly, Latency, OTHER, REMAINDER, Ranked, RankedTop,
    TOP_CODES_PER_HOUR, TOP_TYPES_PER_HOUR, Tallied, Top, Transports,
};
pub use column::Column;
pub use count::{OneIn, QueryCount};
pub use kept::Kept;
pub mod backup;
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
mod handle;
mod keep_out;
pub(crate) mod mount;
#[cfg(all(test, target_os = "linux"))]
mod mount_tests;

#[cfg(feature = "bench-internals")]
pub mod index;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod index;
mod old_copy;
#[cfg(all(test, target_os = "linux"))]
mod old_copy_tests;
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
#[cfg(all(test, target_os = "linux"))]
mod replaced_root_tests;
#[cfg(feature = "bench-internals")]
pub mod retention;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod retention;
#[cfg(feature = "bench-internals")]
pub mod rollup;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod rollup;
#[cfg(all(test, target_os = "linux"))]
mod root_identity_tests;
#[cfg(feature = "bench-internals")]
pub mod segment;
#[cfg(not(feature = "bench-internals"))]
pub(crate) mod segment;
pub mod store;
pub use store::{LogStore, Placer, Running, STOP_WAIT, Unready};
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
mod shares;
#[cfg(test)]
mod target_tests;

/// Outside the tests, and outside the feature `test-support` in a build with debug assertions, a
/// gate does nothing.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
#[path = "gate_off.rs"]
pub(crate) mod gate;

pub use cursor::{Cursor, Direction, Logged, MAX_EXAMINED, MAX_PAGE, Order, Page, Position, Sort};
pub use filter::{Filter, MAX_VALUES, NameFilter, NamePart, Values};
pub use handle::QueryLog;
pub use keep_out::{Hold, KeepBackupsOut};
pub use mount::{Asked, IdFrom, Off};
pub use old_copy::RESET_MARKER;
pub use old_copy::{Left, LeftFile, OldCopy};
pub use place::{BadStoreId, Effective, Place, Room, Root, Storage, StoreId, Unfit};
pub use reasons::{Emptied, Full, Unmeasured};
// How long a row is kept and how much room the log takes: a value of the settings, in
// `tadoru-core` so that `config` reads it with no edge to this crate. Its path here stays.
pub use tadoru_core::query_log_settings::Retention;

/// The name of the query log of an older build in the state root, `telemetry.sqlite`. No build of
/// the log of segments opens it: a start, a backup, a restore and a rewrite leave it and the names
/// of its copies as they are. It stays the key of a gate of the tests too: a gate names its state
/// root by the path `state_root/FILE`.
pub const FILE: &str = "telemetry.sqlite";

/// How many rows wait in memory before the query path starts dropping them.
///
/// An ordinary row is about 200 bytes, so a full queue of them is under a
/// megabyte. The bounds below cap one row near 18 kilobytes, which puts the
/// worst case near 75 megabytes: every row of the queue would have to carry a
/// name of escaped bytes, a full alias chain and a full path. Review corrected the
/// first version of this note, which called the worst case a few hundred
/// kilobytes. The path of an answer added 8 kilobytes to the bound of a row. The depth absorbs a
/// burst, and it stops a stalled writer from growing into the server's memory.
pub const QUEUE_DEPTH: usize = 4096;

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
    ///
    /// Above the three bits, the count of the changes of `store_clients` from on to off since the
    /// flow began, in 30 bits, and above it the count of the changes of `store_names` from on to
    /// off, in 30 bits more. A count or a row that waited through an off of `store_clients` loses
    /// its transport and its client, and a row that waited through an off of `store_names` loses
    /// its names, also where the switch is on again by the next step. One word, so one read gives
    /// both switches and both counts, and one set changes them together.
    switches: AtomicU64,
}

#[cfg(test)]
thread_local! {
    /// What a set on this thread runs inside its update, once, for the tests of a set beside
    /// another.
    pub(crate) static IN_SET: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the step of [`IN_SET`] of this thread, where a test gave one.
#[cfg(test)]
fn in_set() {
    if let Some(step) = IN_SET.with(|step| step.borrow_mut().take()) {
        step();
    }
}

/// The switches and the counts of the offs of `store_clients` and of `store_names`, from one
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Switched {
    pub(crate) privacy: Privacy,
    /// The count of the offs of `store_clients`.
    pub(crate) offs: u64,
    /// The count of the offs of `store_names`.
    pub(crate) names_offs: u64,
}

impl Switched {
    /// Whether a count or a client checked at `offs` may still hold its transport: the switch is
    /// on, no off came since, and the count of the offs is not at its limit.
    pub(crate) const fn keeps_transport_of(self, offs: u64) -> bool {
        self.privacy.store_clients && self.offs == offs && self.offs < OFFS_LIMIT
    }

    /// Whether the names of a row checked at `names_offs` may still be kept: the switch of the
    /// names is on, no off of it came since, and its count of the offs is not at its limit.
    pub(crate) const fn keeps_names_of(self, names_offs: u64) -> bool {
        self.privacy.store_names && self.names_offs == names_offs && self.names_offs < OFFS_LIMIT
    }
}

/// Each count of the offs stops here, and a flow there keeps no value of that switch: no row and
/// no count can then meet a stale stamp by a wrap. 30 bits, so both counts fit in the word with
/// the three bits, and each fits a `u32` of a stamp.
pub(crate) const OFFS_LIMIT: u64 = (1 << OFFS_BITS) - 1;

/// The place of the count of the offs of `store_clients` above the bits.
const OFFS_SHIFT: u32 = 3;

/// The bits of each count of the offs.
const OFFS_BITS: u32 = 30;

/// The place of the count of the offs of `store_names`, above the count of `store_clients`.
const NAMES_OFFS_SHIFT: u32 = OFFS_SHIFT + OFFS_BITS;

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
const NAMES: u64 = 0b001;

/// The bit that says a client address may be written.
const CLIENTS: u64 = 0b010;

/// The bit that says a generation has spoken.
///
/// The store opens before the configuration is read, so there is a moment when this
/// does not know what may be written. Nothing sensitive is written in it, and no
/// aggregate is built from what is already there: a top list built in that moment
/// would carry names the running configuration had turned off. Found by review.
const KNOWN: u64 = 0b100;

impl Default for Switches {
    /// Nothing, until a generation says otherwise.
    ///
    /// Fail closed. The store starts before the configuration is read, and its first
    /// close of an hour can run before the first commit, so defaulting to "write
    /// everything" meant a top list built from names the running configuration had
    /// turned off. Found by review.
    fn default() -> Self {
        Self {
            switches: AtomicU64::new(0),
        }
    }
}

impl Switches {
    /// Write these from the next row on. A change of `store_clients` from on to off adds one to
    /// its count of the offs, and a change of `store_names` from on to off to its own, each up to
    /// its limit. One update of the word, for an on as for an off, so a set never writes an old
    /// count back over an off that came meanwhile.
    pub(crate) fn set(&self, privacy: Privacy) {
        let mut bits = KNOWN;
        if privacy.store_names {
            bits |= NAMES;
        }
        if privacy.store_clients {
            bits |= CLIENTS;
        }
        let _ = self
            .switches
            .try_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                #[cfg(test)]
                in_set();
                let read = Self::reading_of(word);
                let after = |offs: u64, went_off: bool| match went_off {
                    true => offs.saturating_add(1).min(OFFS_LIMIT),
                    false => offs,
                };
                let offs = after(read.offs, word & CLIENTS != 0 && !privacy.store_clients);
                let names_offs = after(read.names_offs, word & NAMES != 0 && !privacy.store_names);
                Some(names_offs << NAMES_OFFS_SHIFT | offs << OFFS_SHIFT | bits)
            });
    }

    /// The switches and the counts of the offs of both switches, from one load.
    pub(crate) fn read(&self) -> Switched {
        Self::reading_of(self.switches.load(Ordering::Acquire))
    }

    /// [`Self::read`] by a no-op update, so the read takes its place in the order of the sets: an
    /// off that a set made before it is never missed. The checks that accept a counts frame and a
    /// frame of rows read so, and so does the check that a page stands.
    pub(crate) fn read_in_order(&self) -> Switched {
        Self::reading_of(self.switches.fetch_or(0, Ordering::Relaxed))
    }

    fn reading_of(word: u64) -> Switched {
        Switched {
            privacy: Privacy {
                store_names: word & NAMES != 0,
                store_clients: word & CLIENTS != 0,
            },
            offs: (word >> OFFS_SHIFT) & OFFS_LIMIT,
            names_offs: (word >> NAMES_OFFS_SHIFT) & OFFS_LIMIT,
        }
    }

    /// Put the count of the offs of `store_clients` at `offs`, for the tests of its limit.
    #[cfg(test)]
    pub(crate) fn set_offs(&self, offs: u64) {
        let word = self.switches.load(Ordering::Acquire) & !(OFFS_LIMIT << OFFS_SHIFT);
        self.switches.store(
            word | ((offs & OFFS_LIMIT) << OFFS_SHIFT),
            Ordering::Release,
        );
    }

    /// Put the count of the offs of `store_names` at `offs`, for the tests of its limit.
    #[cfg(test)]
    pub(crate) fn set_names_offs(&self, offs: u64) {
        let word = self.switches.load(Ordering::Acquire) & !(OFFS_LIMIT << NAMES_OFFS_SHIFT);
        self.switches.store(
            word | ((offs & OFFS_LIMIT) << NAMES_OFFS_SHIFT),
            Ordering::Release,
        );
    }

    /// Both switches from one read.
    ///
    /// One row asks once. Two reads can straddle a change, and a switch covers several
    /// columns, so two reads wrote a row that held the address of a client and dropped
    /// its name. Found by review. The flow reads [`Self::read`], which holds the counts of the offs
    /// too; this stays for the tests of the switches.
    #[cfg(test)]
    pub(crate) fn reading(&self) -> Privacy {
        Self::reading_of(self.switches.load(Ordering::Relaxed)).privacy
    }

    /// Whether a generation has said what may be written.
    fn known(&self) -> bool {
        self.switches.load(Ordering::Relaxed) & KNOWN != 0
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
    /// `None` for a row written with the switch off.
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
    /// that carried none, and `None` for a row that holds no list of codes.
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
    /// where no resolution sent anything.
    ///
    /// `store_names` covers it, because the steps name the zones that a walk crossed and the
    /// servers of a `[[forward]]` name a suffix. Past [`MAX_PATH_TEXT`], [`QueryRow::new`]
    /// leaves it out whole, because a cut JSON object is a column that no reader can parse.
    pub path: Option<String>,
    /// The transport that the query came over. A query on `doh.sock` came over HTTPS. `None` for
    /// a row written with `store_clients` off.
    ///
    /// `store_clients` covers it, as it covers `via`: on a network with one client of DNS over
    /// HTTPS, the transport names that machine.
    pub transport: Option<Transport>,
    /// Whether the response that the client got has the AA bit (RFC 1035 section 4.1.1). A zone of
    /// this server sets it, an answer that a zone began and an upstream finished included, such
    /// as an alias in the zone to a name outside it. `Some(false)` for an update. Under neither
    /// privacy switch: it names neither a machine nor a name.
    pub authoritative: Option<bool>,
}

/// What kind of request a row records: a question, or a dynamic update (opcode 5).
///
/// One field, so a later kind, such as a transfer or a NOTIFY, is one more word rather than one
/// more field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    /// A question.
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

/// The lifecycle of a store and each of its reports, read in one step ([`LogStore::reports`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reports {
    pub lifecycle: Lifecycle,
    /// Where the store runs. The start sets it once the place is recorded and the flow is
    /// published, and it stays. The flow can still be `Opening` then, until its run has its ids,
    /// and a run that ends before its ids leaves it set beside `Failed` ([`LogStore::reports`]).
    pub effective: Option<Effective>,
    /// Why the log is `Failed`. `None` for a stop.
    pub off: Option<Off>,
    /// A reason that only a store of an older build gave, which the log of segments never sets.
    /// The health keeps the field.
    pub full: Option<Full>,
    /// The same, for a store of an older build that could not measure its room.
    pub unmeasured: Option<Unmeasured>,
    /// The same, for a store of an older build that started empty.
    pub emptied: Option<Emptied>,
    /// Why a copy of the store may be at another place than the one that runs
    /// ([`LogStore::old_copy`]).
    pub old_copy: Option<OldCopy>,
}

/// Where the query log is.
///
/// It moves only forward: from `Opening` to `Ready` or to `Failed`, and from `Ready` to `Failed`.
/// [`LogStore::start_unplaced`] begins at `Opening`, so the start of the log runs beside the start
/// of the server rather than in front of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifecycle {
    /// The store waits for its place, or its run has no ids yet. Rows wait in the queue.
    Opening,
    /// The store runs, and the log takes rows.
    Ready,
    /// The store did not start, its run ended before its ids, or the store stops. Each row counts
    /// as lost until the stop.
    Failed,
}

/// The one [`Lifecycle`] behind an `Arc`, shared by the store and the thread of its start, with
/// the reports of the health.
#[derive(Debug)]
struct Stage {
    now: std::sync::Mutex<Lifecycle>,
    /// Why the log is `Failed`, set once before it gets there. Empty for a stop.
    off: std::sync::OnceLock<Off>,
    /// Why a copy of the store may be at another place: as the file says at the start, then as the
    /// start recorded it once the store opened, then as each look found it.
    old_copy: std::sync::Mutex<Option<OldCopy>>,
    /// The pending record of an old copy that is still there, or whose end is owed, which the
    /// writer looks at again once a minute while it runs, the log on or off.
    watching: std::sync::Mutex<Option<Watching>>,
    /// Where the store runs, set in the same step as `Ready` and kept after it.
    effective: std::sync::OnceLock<Effective>,
    /// The lifecycle and every report as one value, published again under the lock of `now` at each
    /// change, which [`LogStore::reports`] reads with no wait for that lock. Its own lock is
    /// held only to swap or clone the value.
    published: std::sync::Mutex<Arc<Reports>>,
}

impl Stage {
    fn new(now: Lifecycle) -> Self {
        Self {
            now: std::sync::Mutex::new(now),
            off: std::sync::OnceLock::new(),
            old_copy: std::sync::Mutex::new(None),
            watching: std::sync::Mutex::new(None),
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
    /// `now`, so a change of the lifecycle or of its reason is published in the step that makes it.
    fn publish_at(&self, now: Lifecycle) {
        let reports = Reports {
            lifecycle: now,
            effective: self.effective.get().cloned(),
            off: self.off.get().cloned(),
            full: None,
            unmeasured: None,
            emptied: None,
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

    /// [`Self::reach`] of `Ready`, which keeps `effective` under the same lock, so the stage is
    /// never `Ready` with no place. The place is that of the published flow: the reports read the
    /// flow too, and say `Opening` until its run has its ids, or `Failed` where the run ended
    /// before them, with the place kept.
    fn reach_ready(&self, effective: Effective) -> bool {
        let mut now = self.locked();
        if *now != Lifecycle::Opening {
            return false;
        }
        let _ = self.effective.set(effective);
        *now = Lifecycle::Ready;
        self.publish_at(*now);
        *now == Lifecycle::Ready
    }

    /// Keep why the log is off, and move it to `Failed`.
    fn turn_off(&self, off: Off) {
        let _ = self.off.set(off);
        self.reach(Lifecycle::Failed);
    }

    fn keep_old_copy(&self, old_copy: Option<OldCopy>) {
        let now = self.locked();
        *self
            .old_copy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = old_copy;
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

    /// Where the log is, without waiting for the lock. Only a move of the stage and a new report
    /// of an old copy hold the lock, each for a short step. A busy lock answers `Opening`, which a
    /// caller reads as a start that is not done yet.
    fn glimpse(&self) -> Lifecycle {
        match self.now.try_lock() {
            Ok(now) => *now,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => *poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => Lifecycle::Opening,
        }
    }

    /// Move from `Opening` to `next`, and say whether the log is `next` now. Any other move is
    /// ignored, so the order holds whoever calls this. A stop that comes before the flow of the
    /// start is published moves the log to `Failed`, so a later `Ready` is refused.
    fn reach(&self, next: Lifecycle) -> bool {
        let mut now = self.locked();
        if *now == Lifecycle::Opening {
            *now = next;
            self.publish_at(*now);
        }
        *now == next
    }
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

/// The metric names of the query log. Those of the serial witness live beside its store, in
/// `state::witness::names`.
///
/// Here rather than in `pipeline::telemetry`, because the query log does not depend on
/// `pipeline` and must not. They follow the same rule that module states, and the
/// test `every_metric_name_follows_the_convention` in `tests.rs` holds them to it.
pub mod telemetry;

/// One hour, in milliseconds.
const HOUR_MS: i64 = 60 * 60 * 1000;
