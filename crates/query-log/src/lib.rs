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

use std::net::IpAddr;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dns_proto::{InfoCode, RecordType};
use rusqlite::{Connection, OptionalExtension, params};
use sqlite_base::error;
use tadoru_core::{ClientName, GroupName, Transport, UnixMillis, Validation};

use crate::checks::Checks;
use crate::row::NameFacts;

pub use crate::error::StoreError;
#[cfg(test)]
use crate::open::open;
use crate::open::{Durability, Freed, Migration, Steps, open_committing_with};
pub use crate::row::{QueryFacts, QueryRow};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry";

mod address;
mod counted;
#[cfg(test)]
mod counted_review_tests;
#[cfg(test)]
mod counted_tests;
#[cfg(test)]
mod counted_upkeep_tests;
mod hour;
mod kept;
#[cfg(test)]
mod kept_tests;
mod runs;
pub use counted::{OneIn, QueryCount};
pub use hour::{BlockedRanked, BlockedTop, RankedTop, Tallied};
pub(crate) use hour::{Bucket, Tally, blocked_of, bucket_of, tally_of, top_of};
#[cfg(test)]
use hour::{IN_BAND, band_reads, holding, in_band};
pub use kept::Kept;
pub mod bands;
#[cfg(test)]
mod bands_fold_tests;
#[cfg(test)]
mod bands_tests;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub mod gate;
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
mod filter;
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

/// A hook of the tests between the read of the buckets and the read of their lists in
/// [`Reader::hourly`], so a test can commit a fold there and show that the read does not see it.
#[cfg(test)]
pub(crate) mod between_reads {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn Fn()>>> = RefCell::new(None);
    }

    /// Run `hook` at the point, on this thread, until [`clear`].
    pub(crate) fn set(hook: impl Fn() + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    pub(super) fn run() {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook();
            }
        });
    }
}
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
mod room;
#[cfg(all(test, target_os = "linux"))]
mod root_identity_tests;
mod scrub;
#[cfg(test)]
pub(crate) mod scrub_tests;
mod share;
#[cfg(test)]
mod stall_tests;
#[cfg(test)]
mod start_tests;
#[cfg(all(test, target_os = "linux"))]
mod state_root_binding_tests;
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

pub use admit::{Full, Unmeasured};
pub use damage::{DAMAGED_BEFORE_COPY, found_damaged};
pub use filter::{Filter, MAX_VALUES, NameFilter, NamePart, Values};
pub use keep_out::{Hold, KeepBackupsOut};
pub use latency::Latency;
use live::Live;
pub use live::{LIVE_EVERY, LIVE_ROWS, LIVE_WAIT};
pub use mount::{Asked, IdFrom, Off};
pub use old_copy::{Left, LeftFile, OldCopy};
pub use page::{Cursor, Direction, Logged, MAX_EXAMINED, MAX_PAGE, Order, Page, Position, Sort};
pub use place::{BadStoreId, Effective, Place, Room, Root, Storage, StoreId, Unfit};
pub use reset::Emptied;
pub use reset::MARKER as RESET_MARKER;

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

/// How long a row is kept, and how much room the query log may take.
///
/// Age alone is not a bound, because a busy network fills a disk in a week. Size
/// alone loses "what happened last month" on a quiet one. The size limit is the
/// one that protects the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    pub max_age: Duration,
    /// The room of the data of the file: the rows, the gap records, the hourly counts and their
    /// lists. Free pages that SQLite reuses do not count. On the disk the write-ahead log does not
    /// count either, and in memory it does.
    pub max_bytes: u64,
    /// How long the hourly counts and their lists are kept. Their own age, because a bucket
    /// outlives the rows it came from, which is what makes a question about last year
    /// answerable. The lists can go before it, to their share of the size.
    pub stats_max_age: Duration,
}

/// The part of [`Retention::max_bytes`] that the lists take at most, and the counts: one in four.
const SHARE_OF: u64 = 4;

impl Retention {
    /// About the most that the hourly counts of one day take: 24 buckets with their types and
    /// codes, at about 2.5 KiB an hour.
    pub const COUNTS_PER_DAY: u64 = 60 * 1024;

    /// A quarter of [`Self::max_bytes`]: the most that the three lists of the hours take
    /// together, and the most that the hourly counts may take. So the rows keep at least half,
    /// which is what an operator reads to find out why a name failed.
    pub const fn share(&self) -> u64 {
        self.max_bytes / SHARE_OF
    }

    /// The days of [`Self::stats_max_age`], each part of a day counted as a day, to the
    /// nanosecond: a day and one nanosecond is two days.
    pub const fn stats_days(&self) -> u64 {
        const DAY: u64 = 24 * 60 * 60;
        let seconds = self.stats_max_age.as_secs();
        let part = !seconds.is_multiple_of(DAY) || self.stats_max_age.subsec_nanos() != 0;
        seconds / DAY + part as u64
    }

    /// What the counts of [`Self::stats_max_age`] take at most, at [`Self::COUNTS_PER_DAY`] for
    /// each day or part of one ([`Self::stats_days`]).
    pub const fn counts_bytes(&self) -> u64 {
        self.stats_days().saturating_mul(Self::COUNTS_PER_DAY)
    }

    /// Whether the counts fit their share. The configuration refuses bounds where they do not,
    /// because the counts are pruned by age alone.
    pub const fn counts_fit(&self) -> bool {
        self.counts_bytes() <= self.share()
    }

    /// The least [`Self::max_bytes`] whose share holds the counts of [`Self::stats_max_age`].
    pub const fn least_bytes_for_counts(&self) -> u64 {
        self.counts_bytes().saturating_mul(SHARE_OF)
    }

    /// The most whole days of counts that the share of [`Self::max_bytes`] holds.
    pub const fn most_days_of_counts(&self) -> u64 {
        self.share() / Self::COUNTS_PER_DAY
    }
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
    fn reading(&self) -> Privacy {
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

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(30 * 24 * 60 * 60),
            max_bytes: 512 * 1024 * 1024,
            // Five years. A bucket is about 2.5 KiB at most, so five years of them fit a quarter
            // of the default size.
            stats_max_age: Duration::from_secs(1826 * 24 * 60 * 60),
        }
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

/// The bounded handle the query path holds.
///
/// `record` takes `&self` and never waits, so it can be called from the answer
/// path without changing how that path is written.
#[derive(Debug, Clone)]
pub struct QueryLog {
    rows: std::sync::mpsc::SyncSender<Work>,
    dropped: Arc<Dropped>,
    stage: Arc<Stage>,
    /// The live state of the store, whose count a redaction voids.
    live: Arc<Live>,
    /// The questions that [`QueryLog::keeps`] was asked about, shared by every clone.
    seen: Arc<AtomicU64>,
}

/// What a column holds, for a redaction that clears it.
///
/// An enum and not a column name, so a caller cannot ask this store to write a
/// statement of their own choosing.
///
/// One variant covers every database column that holds the same fact. `Client` is who
/// asked, which is the address, the name `clients.toml` gives it and the group that name
/// is in. An operator who turns off one of them and keeps the other keeps the answer to
/// "which machine".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    /// The name that was asked for, and every column that names part of it: the rule, the name
    /// and the chain of a block, the upstream that answered, and the path of the answer.
    Name,
    /// Who asked: the address, the client the operator named, and that client's group.
    Client,
}

impl Column {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Client => "client",
        }
    }

    /// The rows that carry a value that a redaction of this column clears, as the `WHERE` of its
    /// `UPDATE`.
    pub(crate) const fn carried(self) -> &'static str {
        match self {
            Self::Name => {
                "name IS NOT NULL
                 OR block_rule IS NOT NULL
                 OR block_name IS NOT NULL
                 OR chain IS NOT NULL
                 OR upstream IS NOT NULL
                 OR path IS NOT NULL"
            }
            Self::Client => {
                "client IS NOT NULL
                 OR client_name IS NOT NULL
                 OR via IS NOT NULL
                 OR block_group IS NOT NULL
                 OR client_group IS NOT NULL
                 OR transport IS NOT NULL"
            }
        }
    }

    /// The column a label names, or `None` for one this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "name" => Some(Self::Name),
            "client" => Some(Self::Client),
            _ => None,
        }
    }
}

/// One piece of work for the writer thread.
///
/// A redaction goes through the same queue as a row, because the writer thread is
/// the only thing that writes this database. A second
/// connection writing rows would be a second writer, whatever SQLite allows.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a row is nearly every message, so a box would add an allocation per query and save nothing"
)]
enum Work {
    Row(QueryRow),
    /// A question that the log keeps no row of.
    Count(QueryCount),
    /// Fold the rows into buckets, and say what the pass did.
    Fold {
        done: std::sync::mpsc::Sender<Result<Folded, StoreError>>,
    },
    /// Clear a column in every row that has it, and say how many changed.
    Redact {
        column: Column,
        /// Also drop the aggregates built from that column. Clearing the rows and
        /// leaving the top list would leave the value readable in the list, which
        /// is not what somebody asking for it to go means.
        purge: bool,
        who: String,
        at: i64,
        /// The live state of the store, whose count the redaction voids before it answers.
        live: Arc<Live>,
        /// Where the answer goes. The caller waits on this, on a blocking thread.
        done: std::sync::mpsc::Sender<Result<usize, StoreError>>,
    },
}

impl QueryLog {
    /// Record one answered query, or count it as dropped.
    ///
    /// Never waits. This is the most important sentence in this file: the log
    /// exists to explain the server, not to stop it.
    pub fn record(&self, row: QueryRow) {
        // The queue bounds rows, and the bounds of the texts that `QueryRow::new` cuts make it
        // bound memory as well.
        let at = row.at();
        self.send_or_lose(Work::Row(row), at);
    }

    /// How many rows have been dropped and not yet written down.
    pub fn dropped(&self) -> u64 {
        self.dropped.total()
    }

    /// Every row dropped since the start, written down or not.
    #[cfg(test)]
    pub(crate) fn dropped_ever(&self) -> u64 {
        self.dropped.ever()
    }

    /// Fold the rows into buckets, and say what the pass did.
    ///
    /// Through the writer's queue, so the writer thread stays the only writer. It
    /// waits, and it is called from a blocking thread.
    pub fn fold(&self) -> Result<Folded, StoreError> {
        // Nothing goes to the queue while the database opens, or after it did not: the pass
        // would wait behind a migration, or meet a writer that only counts.
        self.stage.usable()?;
        let (done, answer) = std::sync::mpsc::channel();
        self.rows
            .send(Work::Fold { done })
            .map_err(|_| StoreError::failed("asking for a folding pass", &Gone))?;
        answer
            .recv()
            .map_err(|_| StoreError::failed("waiting for a folding pass", &Gone))?
    }

    /// Clear a column in every row that carries it, and say how many changed.
    ///
    /// This **waits**, unlike `record`, and it is called from a blocking thread. It
    /// goes through the writer's own queue, so there is still one thing writing
    /// this database. Turning a privacy setting off stops new rows carrying a
    /// value; this is what an operator asks for when they want the old ones gone
    /// too.
    ///
    /// `who` goes into the record of the redaction, because clearing a column is a
    /// thing somebody did.
    ///
    /// A redaction of `client` before the first [`TelemetryStore::reload`] answers
    /// [`StoreError::PrivacyNotRead`], and clears and records nothing.
    ///
    /// `at` is the time of the redaction. A bare number is not one:
    ///
    /// ```compile_fail,E0308
    /// fn f(log: &query_log::QueryLog, column: query_log::Column) {
    ///     let _ = log.redact(column, false, "a", 1_i64);
    /// }
    /// ```
    ///
    /// The same call with `UnixMillis` builds:
    ///
    /// ```
    /// fn f(log: &query_log::QueryLog, column: query_log::Column) {
    ///     let _ = log.redact(column, false, "a", tadoru_core::UnixMillis::new(1));
    /// }
    /// ```
    pub fn redact(
        &self,
        column: Column,
        purge: bool,
        who: &str,
        at: UnixMillis,
    ) -> Result<usize, StoreError> {
        // The same check as `fold`, so a redaction never waits behind a migration and never
        // runs later behind the caller's back.
        self.stage.usable()?;
        let (done, answer) = std::sync::mpsc::channel();
        let sent = self.rows.send(Work::Redact {
            column,
            purge,
            who: who.to_string(),
            at: at.value(),
            live: Arc::clone(&self.live),
            done,
        });
        let answered = match sent {
            Ok(()) => answer
                .recv()
                .map_err(|_| StoreError::failed("waiting for a redaction", &Gone))
                .and_then(|answered| answered),
            Err(_) => Err(StoreError::failed("asking for a redaction", &Gone)),
        };
        // The writer voids the count before it answers. A writer that ended without an answer may
        // have committed first, so the count is voided here too, whatever the answer was.
        self.live.void();
        answered
    }
}

/// Why a row was lost, the label `reason` of [`telemetry::DROPPED`].
///
/// The cause decides what an operator does: a full queue is load, a failed write is the disk, and
/// a writer that has ended is a log that records nothing more.
///
/// The counter is looked up at each drop rather than held. The server installs its recorder at
/// the first commit, which can come before or after the query log opens, and a later revision can
/// install it then, so a handle taken at the open would count into nothing for the life of the
/// process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Loss {
    /// The queue was full.
    QueueFull,
    /// The query log is not running: its database did not open, or its writer has ended.
    LogOff,
    /// A batch did not commit.
    WriteFailed,
    /// A store in memory had no room for the batch.
    StoreFull,
    /// A store in memory could not measure its room.
    StoreUnmeasured,
}

impl Loss {
    const fn label(self) -> &'static str {
        match self {
            Self::QueueFull => telemetry::QUEUE_FULL,
            Self::LogOff => telemetry::LOG_OFF,
            Self::WriteFailed => telemetry::WRITE_FAILED,
            Self::StoreFull => telemetry::STORE_FULL,
            Self::StoreUnmeasured => telemetry::STORE_UNMEASURED,
        }
    }

    fn count(self, rows: u64) {
        metrics::counter!(telemetry::DROPPED, telemetry::REASON => self.label()).increment(rows);
    }
}

/// What the query path lost, and when.
///
/// The when matters as much as the how many: a gap has to be recorded against the
/// interval it fell in, or a range query over that interval says it is complete.
///
/// One lock rather than three atomics. The count and the two ends of the interval
/// are one fact, and three atomics let a reader take the count before a writer had
/// set the timestamps, or move the interval backwards. This is the exceptional
/// path, taken only when the queue is full, so a lock costs nothing that matters.
/// Found by review.
#[derive(Debug, Default)]
struct Dropped {
    /// How many rows were lost. The count is what says the answer is incomplete.
    lost: AtomicU64,
    /// The smallest and the largest moment among them, as milliseconds. Kept as
    /// separate atomics because the three are only ever read together by the
    /// writer, which then clears them: a reader that sees a count without its
    /// interval yet writes an interval one millisecond wide, and the next pass
    /// widens it.
    first_at: AtomicI64,
    last_at: AtomicI64,
    /// Every row lost since the start, which only goes up, so a test sees a loss that the writer
    /// already wrote down.
    #[cfg(test)]
    ever: AtomicU64,
    /// Every row that a full queue lost since the start, which only goes up: the line of a slow
    /// turn and of the open say how many rows waited past the queue. A batch that did not commit is
    /// not one of them.
    queue_full: AtomicU64,
}

/// How many rows were lost, and the interval they were about.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Window {
    lost: u64,
    first_at: i64,
    last_at: i64,
}

impl Dropped {
    /// Count a lost row, without taking a lock.
    ///
    /// This runs on the query path, when the queue is full, which is exactly when
    /// the server is under the most pressure. The first version took a mutex here.
    /// Review was right that a lock on the hottest path in the server is a lock
    /// every worker can end up waiting behind, however short it is held.
    fn record(&self, at: i64) {
        // The count first, so a reader never sees an interval with no count. The
        // other way round would report an interval that lost nothing.
        self.lost.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        self.ever.fetch_add(1, Ordering::Relaxed);
        smallest(&self.first_at, at);
        largest(&self.last_at, at);
    }

    /// What has been lost since this was last asked, or `None` when nothing has.
    fn take(&self) -> Option<Window> {
        // The count last, so a row counted between these reads is counted again
        // next time rather than lost from the record of what was lost.
        let first_at = self.first_at.swap(0, Ordering::Relaxed);
        let last_at = self.last_at.swap(0, Ordering::Relaxed);
        let lost = self.lost.swap(0, Ordering::Relaxed);
        if lost == 0 {
            return None;
        }
        Some(Window {
            lost,
            // A count with no interval is a row counted while this was reading. One
            // millisecond wide is honest: the next pass widens it.
            first_at: if first_at == 0 { last_at } else { first_at },
            last_at: if last_at == 0 { first_at } else { last_at },
        })
    }

    /// Put back what could not be written down, so the next pass tries again.
    fn put_back(&self, unwritten: Window) {
        self.lost.fetch_add(unwritten.lost, Ordering::Relaxed);
        smallest(&self.first_at, unwritten.first_at);
        largest(&self.last_at, unwritten.last_at);
    }

    fn total(&self) -> u64 {
        self.lost.load(Ordering::Relaxed)
    }

    /// Every row lost since the start.
    #[cfg(test)]
    fn ever(&self) -> u64 {
        self.ever.load(Ordering::Relaxed)
    }

    /// A row that a full queue lost, which [`Self::record`] counts too.
    fn queue_was_full(&self) {
        self.queue_full.fetch_add(1, Ordering::Relaxed);
    }

    /// Every row that a full queue lost since the start.
    fn lost_to_a_full_queue(&self) -> u64 {
        self.queue_full.load(Ordering::Relaxed)
    }
}

/// Keep the smaller of what is there and this, treating zero as nothing yet.
fn smallest(at: &AtomicI64, value: i64) {
    let mut current = at.load(Ordering::Relaxed);
    while current == 0 || value < current {
        match at.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(found) => current = found,
        }
    }
}

/// Keep the larger of what is there and this.
fn largest(at: &AtomicI64, value: i64) {
    let mut current = at.load(Ordering::Relaxed);
    while value > current {
        match at.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(found) => current = found,
        }
    }
}

/// The writer thread's handle.
///
/// Dropping it closes the queue, which is what tells the thread to write what it
/// holds and stop.
#[derive(Debug)]
pub struct Writer {
    thread: Option<std::thread::JoinHandle<()>>,
    /// Set when this is dropped, so the thread stops even while somebody still
    /// holds a [`QueryLog`]. Waiting for the queue to close instead meant one
    /// surviving handle held the join for ever. Found by review.
    stopping: Arc<std::sync::atomic::AtomicBool>,
    stage: Arc<Stage>,
    /// Where the place of the store goes, once. Dropped at the stop, so a writer that waits for
    /// its place ends at once.
    places: Option<std::sync::mpsc::SyncSender<keep_out::Placing>>,
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.stop_within(OPENING_STOP_WAIT);
    }
}

impl Writer {
    /// Stop the writer once it has written what it holds.
    ///
    /// A database that still opens gets `limit`. Past it, the stop gives up and does not join: the
    /// step of the migration that runs then rolls back, or the give-back of free pages after it
    /// ends at its next chunk, the writer writes no row, and it counts what is on the queue as
    /// `log_off` and ends. A join would hold the stop for as long as the migration takes.
    fn stop_within(&mut self, limit: Duration) {
        self.stopping.store(true, Ordering::Relaxed);
        // First, so a writer that still waits for its place ends now, and not after `limit`.
        self.places = None;
        if let Some(thread) = self.thread.take() {
            if self.stage.give_up_after(limit) == Lifecycle::Opening {
                #[cfg(test)]
                gave_up::record();
                tracing::warn!(target: TARGET,
                    "the query log was still opening at the stop. A step of its upgrade that had \
                     not committed runs again at the next start, a give-back of free space that \
                     had not ended goes on at the next start, and the rows of this start are \
                     counted as lost"
                );
                return;
            }
            let _ = thread.join();
        }
    }
}

impl Writer {
    /// Settle the place of the store on the writer thread, and open it there: `asked` is read
    /// from the running revision. The start never waits for it, and a place that does not settle
    /// turns telemetry off with its reason, while DNS runs. Only the first call counts.
    pub fn place(&mut self, asked: Asked) {
        self.placing(asked, None);
    }

    /// [`Writer::place`], with the hold that keeps a backup out while a start moves a damaged file
    /// aside. The server gives it. A start with none leaves a damaged file where it is.
    pub fn place_keeping(&mut self, asked: Asked, keep_out: Arc<dyn KeepBackupsOut>) {
        self.placing(asked, Some(keep_out));
    }

    fn placing(&mut self, asked: Asked, keep_out: Option<Arc<dyn KeepBackupsOut>>) {
        if let Some(places) = self.places.take() {
            let _ = places.send(keep_out::Placing { asked, keep_out });
        }
    }
}

/// Whether a stop took the path that gives up on an open, for the tests of a stop.
#[cfg(test)]
pub(crate) mod gave_up {
    use std::cell::Cell;

    thread_local! {
        static GAVE_UP: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn record() {
        GAVE_UP.with(|gave_up| gave_up.set(true));
    }

    /// Whether a stop on this thread gave up since the last call.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "its test runs on Linux")
    )]
    pub(crate) fn take() -> bool {
        GAVE_UP.with(|gave_up| gave_up.replace(false))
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

/// A read-only view of the query log.
pub struct Reader {
    connection: mount::ReadOnly,
    /// The switches of the writer, so a live read of an hour follows them as the folding does.
    privacy: Arc<Switches>,
    /// What the live read shares with the writer and the other readers of the store.
    live: Arc<Live>,
}

impl Reader {
    /// How long this connection waits for a writer, in milliseconds.
    ///
    /// For the test that holds it to the one every other connection takes. A reader with no
    /// wait answers `database is locked` for the moment a writer truncates the write-ahead
    /// log, which is a 500 from a route that had nothing wrong with it. Found by review.
    #[cfg(test)]
    fn wait_ms(&self) -> i64 {
        self.connection
            .pragma_query_value(None, "busy_timeout", |row| row.get(0))
            .unwrap_or(0)
    }
}

/// What a range query answered, and whether it is the whole answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answered {
    pub rows: Vec<StoredRow>,
    /// How many rows were dropped inside the interval asked for.
    ///
    /// Not zero means the answer is incomplete, and by how much. A log with gaps
    /// and no way to know is worse than one that says how many rows it lost.
    pub dropped_in_range: u64,
}

impl Reader {
    /// Every row for one client between two moments, newest first.
    ///
    /// `client` of `None` asks about every client. The limit is the caller's, and
    /// it is what keeps one question from reading a month into memory.
    ///
    /// No index holds the client, so a read of one client checks the newest [`MAX_EXAMINED`]
    /// rows of the range at most, along the time, and gives the rows of the client among them.
    /// An older row of that client is not in the answer. [`Reader::filtered`] walks the whole
    /// range, a page at a time.
    ///
    /// The order is by time and then by the row's own identifier, so two rows
    /// written in one millisecond come back in a fixed order rather than in
    /// whichever order the database chose. A caller walking backwards through a
    /// long range moves `to` to one millisecond **before** the oldest row it has,
    /// or it sees the rows sharing that millisecond twice. Found by review.
    pub fn between(
        &self,
        from: i64,
        to: i64,
        client: Option<IpAddr>,
        limit: usize,
    ) -> Result<Answered, StoreError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut rows = Vec::new();

        // One snapshot for both halves of the answer. Read separately, pruning in
        // between could return rows and then a drop count taken after those rows
        // were removed, which is an answer from two different databases. A read
        // transaction on a write-ahead log does not block the writer.
        //
        // A guard rather than a bare `BEGIN`. Every `?` below leaves this
        // function, and a snapshot left open pins the log until the reader is
        // dropped, which is exactly what the size limit cannot survive. The guard
        // rolls back when it goes out of scope, whichever way that happens. Found
        // by review.
        let snapshot = self
            .connection
            .unchecked_transaction()
            .map_err(|error| StoreError::failed("reading the query log", &error))?;

        // Two statements rather than one with a null test, so the read of every client stops at
        // its limit, and the read of one client at the bound of the rows it checks.
        match client {
            Some(address) => {
                let mut statement = self
                    .connection
                    .prepare(
                        "SELECT at, client, name, qtype, rcode, answers, elapsed_us, source,
                                upstream, dnssec, block_group, block_list, block_rule,
                                block_name, chain, policy, client_name, block_origin,
                                extended_errors, via, kind, client_group, path, transport,
                                authoritative
                         FROM queries
                         WHERE id IN (SELECT id FROM queries WHERE at >= ?2 AND at <= ?3
                                       ORDER BY at DESC, id DESC LIMIT ?5)
                           AND client = ?1
                         ORDER BY at DESC, id DESC LIMIT ?4",
                    )
                    .map_err(|error| StoreError::failed("reading the query log", &error))?;
                let found = statement
                    .query_map(
                        params![
                            address::Packed::of(address),
                            from,
                            to,
                            limit,
                            i64::try_from(MAX_EXAMINED).unwrap_or(i64::MAX)
                        ],
                        read_query_row,
                    )
                    .map_err(|error| StoreError::failed("reading the query log", &error))?;
                for row in found {
                    rows.push(
                        row.map_err(|error| StoreError::failed("reading the query log", &error))??,
                    );
                }
            }
            None => {
                let mut statement = self
                    .connection
                    .prepare(
                        "SELECT at, client, name, qtype, rcode, answers, elapsed_us, source,
                                upstream, dnssec, block_group, block_list, block_rule,
                                block_name, chain, policy, client_name, block_origin,
                                extended_errors, via, kind, client_group, path, transport,
                                authoritative
                         FROM queries
                         WHERE at >= ?1 AND at <= ?2
                         ORDER BY at DESC, id DESC LIMIT ?3",
                    )
                    .map_err(|error| StoreError::failed("reading the query log", &error))?;
                let found = statement
                    .query_map(params![from, to, limit], read_query_row)
                    .map_err(|error| StoreError::failed("reading the query log", &error))?;
                for row in found {
                    rows.push(
                        row.map_err(|error| StoreError::failed("reading the query log", &error))??,
                    );
                }
            }
        }

        let dropped_in_range = dropped_in(&self.connection, from, to)?;

        // A read changed nothing, so ending it either way is the same thing.
        drop(snapshot);

        Ok(Answered {
            rows,
            dropped_in_range,
        })
    }

    /// How many rows there are, for a test and for a report.
    pub fn count(&self) -> Result<u64, StoreError> {
        let count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
            .map_err(|error| StoreError::failed("counting the query log", &error))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }
}

/// How many rows were dropped inside `from..=to`: every gap that overlaps it, because a gap spans
/// time and a row is a moment.
fn dropped_in(connection: &Connection, from: i64, to: i64) -> Result<u64, StoreError> {
    let lost: i64 = connection
        .query_row(
            "SELECT COALESCE(SUM(lost), 0) FROM drops WHERE last_at >= ?1 AND first_at <= ?2",
            params![from, to],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading the dropped rows", &error))?;
    Ok(u64::try_from(lost).unwrap_or(0))
}

/// What a pass of the writer keeps from one pass to the next, for [`close_pass`].
struct PassState<'a> {
    pruning: &'a mut prune::Pruning,
    folding: &'a mut folding::Folding,
    scrub: &'a mut scrub::Scrub,
    slow: &'a mut upkeep::SlowTurns,
}

/// Whether the end of a pass turns the fold. The test helper `Turns` of `admit_tests.rs` leaves it
/// out: the pass of the fold on a snapshot is out of scope there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FoldTurnIn {
    Runs,
    #[cfg(test)]
    LeftOut,
}

/// How the end of a pass left the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
enum Pass {
    /// The writer goes on.
    On,
    /// The counts of a store in memory do not fit its room any more: the store turned off, and
    /// the pass did nothing after the read of its bounds.
    Off,
}

/// The end of a pass of the writer, after its batch is written: the record of drops, the read of
/// its bounds, the bound of the fold, the prune where it is due, the turn of the fold, the scrub, the
/// checkpoint of a stall, the look at an old copy and the line of a slow turn. `write_rows` and the
/// test helper `Turns` of `admit_tests.rs` both call it, so that helper cannot drift from the order
/// of the writer. `wrote` is the rows of the batch, for a test that asks for a prune.
///
/// The bounds are read once, after the record of drops, and the prune of the pass takes the same
/// read. Where the counts of a store in memory no longer fit its room, the store
/// turns off there, and nothing else of the pass runs: a reload after the read
/// does not undo it, and one before the read is judged.
fn close_pass(
    sink: &Sink<'_>,
    retention: &Arc<Limits>,
    path: &Path,
    state: &mut PassState<'_>,
    timing: &mut upkeep::Timing,
    #[cfg(test)] wrote: usize,
    fold_turn: FoldTurnIn,
) -> Pass {
    let PassState {
        pruning,
        folding,
        scrub,
        slow,
    } = state;
    let connection = &*sink.connection;
    let dropped = sink.dropped;
    // Whatever the query path dropped since the last pass, written down once
    // rather than per row: the row that was dropped is gone, and what a reader
    // needs is that this interval has a hole in it and how big. In memory it waits while the
    // store has no room for a write that grows.
    if let Some(window) = dropped.take() {
        match sink.admits(admit::batch_bound()) {
            Err(_) => dropped.put_back(window),
            Ok(()) => {
                if let Err(error) = record_drops(connection, window) {
                    // Put it back, so the next pass tries again rather than losing the
                    // fact that rows were lost.
                    tracing::warn!(target: TARGET, %error, lost = window.lost, "could not record dropped rows");
                    dropped.put_back(window);
                }
            }
        }
    }

    timing.lap(upkeep::Part::Drops);

    // The bounds of the pass, read once, after the record of the drops of the pass, so a store
    // that turns off here keeps the record of the rows that it lost.
    let bounds = retention.judged_for_a_pass();
    if sink.memory.is_some() {
        gate::reach(gate::Point::AfterBounds, path);
    }
    let bounds = match bounds {
        Some(Err(unfit)) => {
            if sink.stage.turn_off_running(Off::Unfit(unfit), path) {
                tracing::error!(target: TARGET,
                    reason = %unfit,
                    "telemetry is off from this pass until a restart, so no query and no statistic \
                     is recorded. The rows of the store stay. DNS answers"
                );
            }
            return Pass::Off;
        }
        Some(Ok(bounds)) => Some(bounds),
        None => None,
    };

    // A pass that holds its snapshot past its allowance is cancelled before the prune, so the prune
    // counts none of its log.
    folding.bound(connection);

    // Every pass while there is still too much, rather than once a minute.
    // One pass removes a bounded number of rows, so a busy server that is over
    // the limit needs several, and waiting a minute between them means never
    // catching up. Found by review.
    #[cfg(test)]
    let asked = folding_tests::prune_now::take(path, wrote);
    #[cfg(test)]
    let due = pruning.due() || asked.is_some();
    #[cfg(not(test))]
    let due = pruning.due();
    // In memory the prune is due at each pass where the data passes its bound, not once a
    // minute: a minute of rows can fill a small room.
    let max_bytes = bounds.map_or_else(|| retention.get().max_bytes, |bounds| bounds.max_bytes);
    let due = due
        || (sink.memory.is_some()
            && live_bytes(connection, path)
                > admit::writer::data_aim().map_or(max_bytes, |aim| aim.min(max_bytes)));
    let pruned = due && sink.may_give_room_back(path);
    timing.lap(upkeep::Part::Other);
    if pruned {
        // On the disk, a fold that reads makes the prune by size wait within a margin, so the
        // deletes do not cancel it with their own log. In memory the room comes first.
        let fold_reads = folding.reads_on_its_snapshot() && sink.memory.is_none();
        pruning.run_with(connection, bounds, path, folding.held_log(), fold_reads);
    }
    timing.lap(upkeep::Part::Prune);
    // A test that asked for a prune hears of the pass that ran it. In memory a pass that had
    // no room for it leaves the ask to the next.
    #[cfg(test)]
    if let Some(done) = asked {
        if pruned || sink.memory.is_none() {
            let _ = done.send(());
        } else {
            folding_tests::prune_now::put_back(path, done);
        }
    }

    // The folding: every five minutes, so a dashboard is at most that far behind. A thread
    // of its own reads the pass on a snapshot, and the writer writes what it read.
    if fold_turn == FoldTurnIn::Runs
        && folding.turn_if(
            connection,
            sink.privacy,
            !scrub.holds_the_fold() && !sink.stage.stalled(),
        )
    {
        pruning.lists_changed();
    }
    timing.lap(upkeep::Part::FoldTurn);

    // After the answer of a redaction, never before it: the answer says that the values are
    // cleared, and the scrub of the file follows.
    if sink.may_give_room_back(path) {
        scrub.run(connection, path);
    }
    timing.lap(upkeep::Part::Scrub);
    after_a_stall(sink, folding, path);
    // An old copy that a change left, once a minute while it is there.
    sink.stage.look_again_at_old_copy();
    timing.lap(upkeep::Part::Other);
    slow.end(
        timing,
        dropped.lost_to_a_full_queue(),
        if pruned {
            pruning.removed()
        } else {
            upkeep::Removed::default()
        },
        path,
    );
    Pass::On
}

/// How the writer of an open store ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// A stop, or a queue that closed: everything owed is written.
    Stopped,
    /// The store turned off at a pass, and its connection is let go: the queue is counted from
    /// here until the stop.
    Off,
}

/// The writer thread: batch, write, prune, repeat.
///
/// It owns the connection for its whole life, which is what makes "one writer"
/// true by construction rather than by agreement. Where a pass turns the store off, the writer
/// ends the pass there, stops the fold and drops what it read, leaves a scrub that is owed to the
/// next start, lets go of its room, its held directory, the guard of its memory and its connection, and answers
/// [`Ended::Off`], so its thread counts the queue. A reader that was given a connection before the move
/// finishes on its snapshot. Each read after it answers `Off`.
// One more than the lint allows: the live read needs the rows that the writer writes, and each
// argument is a part of the store of its own.
#[allow(clippy::too_many_arguments)]
fn write_rows(
    mut connection: Connection,
    waiting: &std::sync::mpsc::Receiver<Work>,
    dropped: &Arc<Dropped>,
    retention: &Arc<Limits>,
    privacy: &Arc<Switches>,
    live: &Live,
    file: &mount::StoreFile,
    stopping: &Arc<std::sync::atomic::AtomicBool>,
    stage: &Stage,
) -> Ended {
    let path = file.path();
    admit::steps::hold(file.held_shared());
    let mut sink = Sink {
        connection: &mut connection,
        dropped,
        privacy,
        live,
        memory: file.held(),
        stage,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
    };
    let mut batch = Vec::with_capacity(BATCH);
    // A give-back that the budget of the open paused goes on at the first pass.
    let mut pruning = prune::Pruning::new()
        .holding(file.clone())
        .giving_back(room::take_paused_at_open());
    // Due at once, so a restart catches up whatever the last run left, and a dashboard opened a
    // minute after a start has something to draw. A pass that stops at its bound is followed at
    // once, so a server catching up on a month of rows does not take days to do it.
    let mut folding = folding::Folding::of(file.clone(), Arc::clone(retention));
    // Owed at the start, so a crash between a redaction and the end of its scrub, or a stop
    // while a reader held the log, is scrubbed now.
    let mut scrub = scrub::Scrub::owed_at_start();
    // A turn that takes more than a second past its wait for rows says what took the time.
    let mut slow = upkeep::SlowTurns::default();

    loop {
        let deadline = Instant::now() + BATCH_WAIT;
        let mut open = true;
        let mut timing = upkeep::Timing::begin(path, dropped.lost_to_a_full_queue());
        // The guard of the memory of the writer's statements counts from here, in memory.
        guard::writer::rebase();

        // Fill the batch until it holds `BATCH` rows or the wait is spent. `recv_timeout`
        // rather than `recv`, so a quiet server still writes what it has. Then, on the disk, take
        // the rows that already wait, with no wait, up to `BATCH_MOST`: a turn that took long,
        // such as one whose prune waited for the disk, writes the rows behind it in one
        // transaction, not 256 a turn.
        let most = if sink.memory.is_none() {
            BATCH_MOST
        } else {
            BATCH
        };
        while batch.len() < most {
            let received = if batch.len() < BATCH {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                timing.lap(upkeep::Part::Other);
                let received = waiting.recv_timeout(left);
                timing.lap(upkeep::Part::Waited);
                received
            } else {
                match waiting.try_recv() {
                    Ok(work) => Ok(work),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
                    }
                }
            };
            match received {
                Ok(Work::Row(row)) => batch.push(row),
                Ok(Work::Count(count)) => {
                    sink.count(&count);
                    // A map past its bound flushes at once, not at the end of the turn.
                    sink.flush_counts(counted::When::Due);
                }
                // The batch first, so a redaction never runs before rows that were
                // recorded ahead of it and would then keep the value. The counts too, so the
                // fold reads them and the redaction of `client` keeps their transports.
                Ok(work @ (Work::Redact { .. } | Work::Fold { .. })) => {
                    sink.write(&mut batch);
                    sink.flush_counts(counted::When::Now);
                    timing.lap(upkeep::Part::Flush);
                    let part = match work {
                        Work::Redact { .. } => upkeep::Part::Redact,
                        _ => upkeep::Part::Fold,
                    };
                    do_work_within(&mut sink, work, &mut scrub, &mut folding, path);
                    if off_unguarded(sink.stage, path) {
                        // The log writes no more, so the counts that wait are lost, and counted.
                        sink.lose_counts(Loss::LogOff);
                        folding.stop();
                        scrub.leave_at_off(path);
                        let_go_of_the_room();
                        drop(connection);
                        return Ended::Off;
                    }
                    timing.lap(part);
                    pruning.lists_changed();
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    open = false;
                    break;
                }
            }
        }

        #[cfg(test)]
        let wrote = batch.len();
        #[cfg(test)]
        written_batches::took(path, wrote);
        timing.lap(upkeep::Part::Other);
        sink.write(&mut batch);
        sink.flush_counts(counted::When::Due);
        timing.lap(upkeep::Part::Write);

        let passed = close_pass(
            &sink,
            retention,
            path,
            &mut PassState {
                pruning: &mut pruning,
                folding: &mut folding,
                scrub: &mut scrub,
                slow: &mut slow,
            },
            &mut timing,
            #[cfg(test)]
            wrote,
            FoldTurnIn::Runs,
        );
        if passed == Pass::Off {
            sink.lose_counts(Loss::LogOff);
            folding.stop();
            // A scrub that is owed waits for the next start, and its gauge goes to 0.
            scrub.leave_at_off(path);
            let_go_of_the_room();
            drop(connection);
            return Ended::Off;
        }

        if stopping.load(Ordering::Relaxed) {
            // Told to stop. Whatever is already on the queue is written first, in
            // batches, until the queue is empty. The first version wrote one batch
            // and left the rest: a queue holding a thousand rows lost seven hundred
            // of them at every shutdown. Found by review.
            //
            // Only what is there now. A sender that keeps sending is not waited
            // for, because a shutdown that waits for the query path is a shutdown
            // that never finishes.
            //
            // The pass that reads ends first, so no thread of this writer outlives it.
            folding.stop();
            drain(&mut sink, waiting, &mut scrub, &mut folding, path);
            return Ended::Stopped;
        }

        if !open {
            // The queue is closed and drained, and the rows of this turn are written. The counts
            // that wait are flushed now: the handle can close before the stop is set, and the
            // flush of the turn waits for its 5 s.
            sink.flush_counts(counted::When::Now);
            sink.lose_held_back();
            #[cfg(test)]
            counted::ended_at_close::record(path);
            return Ended::Stopped;
        }
    }
}

/// Whether the log turned off because the guard of the memory of a store in memory could not be
/// put back on the writer after a piece of work. Then the writer runs no more statement on its
/// connection: only telemetry pays, and DNS answers. Since the guard went, the piece of work ran
/// only the `ROLLBACK` of its redaction and the setting back of `secure_delete` and `synchronous`,
/// which sort nothing.
fn off_unguarded(stage: &Stage, path: &Path) -> bool {
    let Some(problem) = guard::writer::take_lost() else {
        return false;
    };
    let off = Off::StoreFile {
        path: path.to_path_buf(),
        problem,
    };
    tracing::error!(target: TARGET,
        reason = %off,
        "telemetry is off from this pass until a restart, so no query and no statistic is \
         recorded. The rows of the store stay. DNS answers"
    );
    stage.turn_off_running(off, path);
    true
}

/// Empty what the writer's thread keeps of a store in memory: its room, its held directory and the
/// watch of the guard of its memory, once the store turned off.
fn let_go_of_the_room() {
    admit::steps::hold(None);
    admit::writer::let_go();
    guard::writer::let_go();
}

/// Once the query log is open, say how many rows were lost while it opened, because its queue
/// filled before the writer took any, and how long that took since the writer began. The
/// line `the query log is open` says the rest.
fn said_ready(began: Instant, dropped: &Dropped, path: &Path) {
    let took_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
    let dropped = dropped.lost_to_a_full_queue();
    if dropped > 0 {
        tracing::warn!(target: TARGET,
            took_ms,
            dropped,
            "the query log lost {dropped} rows while it opened, because its queue was full"
        );
    }
    #[cfg(test)]
    upkeep::said::ready(path, dropped);
    #[cfg(not(test))]
    let _ = path;
}

/// Wait for the place of the store, settle it, and open the store there, on the writer thread.
///
/// `None` is a place that did not settle, a database that did not open, or a stop that came
/// first: the stop drops the sender, so a writer that waits for its place ends at once. The
/// reason of each but the stop is kept for the health (`Stage::turn_off`).
fn place_in_thread(
    places: &std::sync::mpsc::Receiver<keep_out::Placing>,
    stage: &Stage,
    stopping: &std::sync::atomic::AtomicBool,
    limits: &Limits,
    file: &std::sync::OnceLock<mount::StoreFile>,
) -> Option<(Connection, mount::StoreFile)> {
    let Ok(keep_out::Placing { asked, keep_out }) = places.recv() else {
        stage.reach(Lifecycle::Failed);
        tracing::debug!(target: TARGET, "the stop came before the query log had its place, so it is not opened");
        return None;
    };
    gate::reach(gate::Point::Settle, &asked.state_root.join(FILE));
    if stopping.load(Ordering::Relaxed) {
        stage.reach(Lifecycle::Failed);
        return None;
    }
    // The id and the effective place from `telemetry.place`, where the server keeps one.
    let prepared = match placing::prepare(&asked) {
        Ok(prepared) => prepared,
        Err(off) => {
            // In memory a file that does not read leaves the place of an older copy not known,
            // as on the disk, where the store still runs.
            if let Off::PlaceUnread { problem } = &off {
                stage.keep_old_copy(Some(OldCopy::Unknown {
                    problem: problem.clone(),
                }));
            }
            turned_off(stage, off);
            return None;
        }
    };
    stage.keep_old_copy(prepared.old_copy.clone());
    // The old copy that the file records is reported before the open too, so a start whose store
    // does not open still says where it is.
    if let Some(watch) = prepared.watch.clone() {
        stage.look_at_old_copy(watch);
    }
    let placed = match mount::settle(&prepared.asked) {
        Ok(placed) => placed,
        Err(off) => {
            turned_off(stage, off);
            return None;
        }
    };
    // The bound of the data in memory, before the first pass, and kept through every reload.
    if let Some(room) = placed.room {
        limits.bound(room);
    }
    let _ = file.set(placed.file.clone());
    // The place is recorded after the last check of the directory, and before the log is ready
    // (step 5 of the steps that `placing.rs` lists). Then the start looks at the old copy that a
    // change left, and reports it, or ends its record where it is gone (steps 6 to 8). Nothing at
    // the old place is deleted. A record of the place, the identity or the boot that is not durable
    // keeps the log off, so `telemetry.place` always names the store that takes rows.
    let record = || {
        if let Some(keeping) = &prepared.keeping {
            let recorded = placing::record(keeping, &placed);
            match (recorded.watch, recorded.off) {
                (Some(watch), off) => {
                    gate::reach(gate::Point::AfterRecord, &asked.state_root.join(FILE));
                    stage.look_at_old_copy(watch);
                    if let Some(off) = off {
                        return Err(off);
                    }
                }
                (None, None) => stage.no_old_copy(),
                // A record that failed and brings no watch of its own: the file is as it was
                // found, so the report and the watch of its pending record, which the look before
                // the open took, stay.
                (None, Some(off)) => return Err(off),
            }
        }
        Ok(())
    };
    open_in_thread(&placed.file, stage, stopping, &record, keep_out.as_deref())
        .map(|connection| (connection, placed.file))
}

/// Open the database of `file` on the writer thread, and say where it is then. `before_ready` runs
/// once the database opened and its directory passed its last check, before the log is ready: the
/// write of `telemetry.place`. Where it gives a reason, the log is off, and is never ready.
///
/// `None` is a database that did not open, a directory that moved, or a stop that came first.
/// The guard of the thread sets `Failed` for the last. Where a directory is held, nothing is
/// written before SQLite is shown to hold the file of that directory, and the log is `Ready`, and
/// says so, only after the directory is checked once more (`telemetry::mount`). `keep_out` is the
/// hold of the server that keeps a backup out while a damaged file moves aside.
fn open_in_thread(
    file: &mount::StoreFile,
    stage: &Stage,
    stopping: &std::sync::atomic::AtomicBool,
    before_ready: &dyn Fn() -> Result<(), Off>,
    keep_out: Option<&dyn KeepBackupsOut>,
) -> Option<Connection> {
    let path = file.path();
    let moved = || Off::Moved {
        path: path.parent().unwrap_or(path).to_path_buf(),
    };
    // In memory, a reset that a stop or a crash left is finished first, where its removals began,
    // and the empty file is made through the held directory, so SQLite opens it with no create.
    let mut emptied = None;
    if let Some(held) = file.held() {
        if held.check().is_err() {
            return turned_off(stage, moved());
        }
        let found = match reset::found(held) {
            Ok(found) => found,
            Err(problem) => {
                return turned_off(
                    stage,
                    Off::StoreFile {
                        path: held.path().join(FILE),
                        problem: format!(
                            "{problem}, so the start cannot tell whether a reset removed it, and \
                             keeps the marker and every file"
                        ),
                    },
                );
            }
        };
        if let Some(found) = found {
            match found.removal {
                // The store of before is whole: the open measures its migration again, and keeps
                // the rows where it fits now.
                reset::Removal::NotBegun => {
                    if let Err(problem) = reset::end(held) {
                        return turned_off(stage, reset::marker_stays(held, &problem));
                    }
                    tracing::info!(target: TARGET,
                        reason = %found.emptied,
                        "a reset of the query log in memory that a stop left had removed nothing, \
                         so the start measures the upgrade again"
                    );
                }
                reset::Removal::Begun | reset::Removal::NotKnown => {
                    if found.removal == reset::Removal::NotKnown {
                        tracing::warn!(target: TARGET,
                            reason = %found.emptied,
                            "the marker of a reset of the query log in memory cannot tell whether \
                             its removal began, so the start finishes the reset"
                        );
                    }
                    if let Err(stopped) = reset::removed_and_marked(stage, held, found.emptied) {
                        return reset_stopped(stage, held, stopped);
                    }
                    emptied = Some(found.emptied);
                }
            }
        }
        if let Err(stopped) = make_unless_given_up(stage, held) {
            return reset_stopped(stage, held, stopped);
        }
    }
    gate::reach(gate::Point::BeforeOpen, path);
    if stopping.load(Ordering::Relaxed) {
        // A stop before the open. On the disk no file is made for a log that stops anyway.
        stage.reach(Lifecycle::Failed);
        tracing::debug!(target: TARGET, "the stop came before the query log opened, so it is not opened");
        return None;
    }
    let began = Instant::now();
    // A test can hold the query log inside a step, before its commit, to show what a stop while it
    // opens leaves behind. Nothing outside a test holds it (`gate`).
    let commit_step = |commit: &dyn Fn() -> rusqlite::Result<()>| {
        gate::reach(gate::Point::InStep, path);
        stage.commit_unless_given_up(path, commit)
    };
    // In memory the writer's connection has its guard, from the open on: the migrations sort too.
    // It counts each step of a migration from the start of that step, not from the open, while
    // the rest of the server comes up.
    let watch = file.guard().map(guard::Guard::watch);
    let check = damage::Check::new(file.held().is_none());
    let prepare_step = |connection: &Connection, version: u32| {
        if let Some(watch) = &watch {
            watch.rebase();
        }
        let cancelled = || stage.cancelled.load(Ordering::Relaxed);
        check.before_step(connection, path, version, &cancelled)?;
        room::prepare(connection, path, version, &cancelled)
    };
    let steps = Steps {
        prepare: &prepare_step,
        commit: &commit_step,
    };
    // Whether the check right after the open of SQLite refused the file that it found.
    let elsewhere = std::cell::Cell::new(false);
    let within = |held: &mount::Held, connection: &mut Connection| {
        held.holds_file().map_err(|problem| {
            elsewhere.set(true);
            StoreError::Unopenable {
                path: path.to_path_buf(),
                problem,
            }
        })?;
        in_memory(connection, path, held.room(), watch.as_ref())
    };
    let open = || match file.held() {
        None => open_committing_with(
            path,
            Durability::Relaxed,
            Freed::ZeroedInPlace,
            MIGRATIONS,
            &steps,
        ),
        Some(held) => crate::open::open_committing_within(
            path,
            Durability::Relaxed,
            Freed::ZeroedInPlace,
            MIGRATIONS,
            &steps,
            &|connection| within(held, connection),
        ),
    };
    if file.held().is_none()
        && let Err(off) = damage::sweep(path)
    {
        return turned_off(stage, off);
    }
    let mut opened = open();
    // In memory, a migration that does not fit the room drops the store, which starts empty at the
    // new version. The connection that the step refused is closed already.
    if let (Some(held), Err(StoreError::NoRoom { needed, free, .. })) = (file.held(), &opened)
        && !stage.cancelled.load(Ordering::Relaxed)
    {
        let reason = Emptied::Room {
            migration: admit::writer::take_refused_step().unwrap_or(0),
            needed: *needed,
            free: *free,
        };
        // The marker, each removal and the new file each run under the lock that a stop takes to
        // give up, so none comes after a stop gave up.
        gate::reach(gate::Point::BeforeMarker, path);
        let begun = stage.remove_unless_given_up(&|| {
            reset::begin(held, reason).map_err(|problem| reset::Stopped::Refused {
                name: reset::MARKER,
                problem,
            })
        });
        if let Err(stopped) = begun {
            return reset_stopped(stage, held, stopped);
        }
        if let Err(stopped) = reset::removed_and_marked(stage, held, reason) {
            return reset_stopped(stage, held, stopped);
        }
        if let Err(stopped) = make_unless_given_up(stage, held) {
            return reset_stopped(stage, held, stopped);
        }
        emptied = Some(reason);
        opened = open();
    }
    // On the disk, a file that the check found damaged moves aside, and a new log opens in its
    // place, under the hold that keeps a backup out (`damage.rs`).
    if let Some(damage) = check
        .take_damaged()
        .filter(|_| !stage.cancelled.load(Ordering::Relaxed))
    {
        match damage::set_aside(stage, path, &damage, keep_out) {
            // The hold lasts until the new log has opened, past its first commit.
            damage::SetAside::Moved(hold) => {
                opened = open();
                drop(hold);
            }
            damage::SetAside::Off(off) => return turned_off(stage, off),
            damage::SetAside::GivenUp => return damage::given_up(stage),
        }
    }
    // The give-back runs before the log is ready, so the routes answer `query-log-starting` for
    // its time too. It has the budget of a
    // pass, because rows wait in the queue meanwhile, and the passes of the writer go on with the
    // rest.
    let opened = opened.inspect(|connection| {
        // No busy wait either, as for the upkeep of a pass.
        let _no_wait = upkeep::NoWait::on(connection);
        let pages = pragma_number(connection, "page_count");
        let gave = room::give_back_within(
            connection,
            path,
            &|| stage.cancelled.load(Ordering::Relaxed) || stopping.load(Ordering::Relaxed),
            &upkeep::Deadline::after(upkeep::UPKEEP_BUDGET, path),
            room::Begin::Start,
        );
        if matches!(gave, room::GaveBack::Paused { .. }) {
            room::paused_at_open(pages.saturating_sub(pragma_number(connection, "page_count")));
        }
    });
    // The last check of the directory, before `Ready` and before the line that says so.
    gate::reach(gate::Point::BeforeReady, path);
    if opened.is_ok() && file.check().is_err() {
        drop(opened);
        return turned_off(stage, moved());
    }
    if opened.is_ok() {
        if let (Some(held), Some(reason)) = (file.held(), emptied) {
            tracing::warn!(target: TARGET,
                reason = %reason,
                directory = %held.path().display(),
                "the query log in memory starts empty at the new version, and its rows and \
                 statistics are gone"
            );
            stage.keep_emptied(reason);
            // A store that reaches `Ready` never has a marker: the next start would drop the rows
            // that it took. So a marker that does not go turns telemetry off for this start.
            if let Err(problem) = reset::end(held) {
                drop(opened);
                return turned_off(stage, reset::marker_stays(held, &problem));
            }
        }
        if let Err(off) = before_ready() {
            drop(opened);
            return turned_off(stage, off);
        }
    }
    match opened {
        Ok(connection) if stage.reach_ready(file.effective()) => {
            tracing::info!(target: TARGET,
                took_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
                directory = %path.parent().unwrap_or(path).display(),
                "the query log is open"
            );
            Some(connection)
        }
        Ok(_) => {
            tracing::debug!(target: TARGET, "the stop gave up on the open of the query log, so nothing is written");
            None
        }
        Err(error) => {
            if stage.cancelled.load(Ordering::Relaxed) {
                tracing::debug!(target: TARGET, %error, "the stop gave up on the open of the query log");
                stage.reach(Lifecycle::Failed);
            } else if elsewhere.get() || file.check().is_err() {
                // SQLite found a file that is not the one of the held directory, or the open met
                // another directory.
                turned_off(stage, moved());
            } else if watch.as_ref().is_some_and(guard::Watch::fired) {
                // The guard of the memory stopped a step of the upgrade.
                turned_off(
                    stage,
                    Off::Unopenable {
                        problem: format!(
                            "the guard of the memory of the query log stopped a step of its \
                             upgrade: {error}"
                        ),
                    },
                );
            } else if let Some(unmeasured) = admit::writer::take_unmeasured() {
                // In memory a measure that fails refuses the step, and deletes nothing.
                turned_off(
                    stage,
                    Off::Unmeasured {
                        problem: unmeasured.to_string(),
                    },
                );
            } else {
                tracing::error!(target: TARGET, %error, "the query log could not be opened, so nothing is recorded");
                stage.turn_off(Off::Unopenable {
                    problem: error.to_string(),
                });
            }
            None
        }
    }
}

/// Make the empty file of the store under the lock that a stop takes to give up, so no file is
/// made after a stop gave up on the open.
fn make_unless_given_up(stage: &Stage, held: &mount::Held) -> Result<(), reset::Stopped> {
    gate::reach(gate::Point::AfterRemovals, &held.path().join(FILE));
    stage.remove_unless_given_up(&|| {
        held.make_file().map_err(|problem| reset::Stopped::Refused {
            name: FILE,
            problem,
        })
    })
}

/// A reset that did not run to its end: a stop gave up, and nothing more is removed, or a file of
/// the store refused it, and the log is off with its reason. The marker stays, so the next start
/// finishes it.
fn reset_stopped(stage: &Stage, held: &mount::Held, stopped: reset::Stopped) -> Option<Connection> {
    match stopped {
        reset::Stopped::GivenUp => {
            tracing::debug!(target: TARGET, "the stop gave up on the open during a reset of the query log");
            stage.reach(Lifecycle::Failed);
            None
        }
        reset::Stopped::Refused { name, problem } => turned_off(
            stage,
            Off::StoreFile {
                path: held.path().join(name),
                problem,
            },
        ),
    }
}

/// The settings of the writer's connection of a store in memory, right after the check that SQLite
/// opened the held file, and before the migrations:
///
/// - `temp_store = MEMORY`, so a sort writes no temporary file on a disk;
/// - `journal_size_limit`, an eighth of the room, which cuts the write-ahead log to that after a
///   checkpoint;
/// - `wal_autocheckpoint`, the same eighth in pages, so the log is folded in at that size rather than
///   at 4 MiB, which is a quarter of the least room;
/// - the guard of the memory of its statements, which the writer keeps on its thread.
fn in_memory(
    connection: &mut Connection,
    path: &Path,
    room: Room,
    watch: Option<&guard::Watch>,
) -> Result<(), StoreError> {
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    mount::in_memory(connection, path)?;
    let limit = room.bytes() / 8;
    let page_size = connection
        .query_row("PRAGMA page_size", [], |row| row.get::<_, i64>(0))
        .map_err(failed)?
        .max(512);
    let pages = i64::try_from(limit).unwrap_or(i64::MAX) / page_size;
    connection
        .query_row(&format!("PRAGMA journal_size_limit = {limit}"), [], |_| {
            Ok(())
        })
        .map_err(failed)?;
    connection
        .query_row(&format!("PRAGMA wal_autocheckpoint = {pages}"), [], |_| {
            Ok(())
        })
        .map_err(failed)?;
    if let Some(watch) = watch {
        watch.install(connection).map_err(failed)?;
        guard::writer::set(watch.clone());
    }
    admit::writer::set(room);
    #[cfg(test)]
    memory_settings::record(path, connection);
    Ok(())
}

/// The settings that the writer's connection of a store in memory read back, by the path of the
/// store, for the tests of the settings of a store in memory.
#[cfg(test)]
pub(crate) mod memory_settings {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    /// `temp_store`, `journal_size_limit` and `wal_autocheckpoint`.
    pub(crate) type Settings = (i64, i64, i64);

    static SEEN: Mutex<Vec<(PathBuf, Settings)>> = Mutex::new(Vec::new());

    pub(super) fn record(path: &Path, connection: &rusqlite::Connection) {
        let read = |name: &str| {
            connection
                .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
                .unwrap_or(-2)
        };
        let settings = (
            read("temp_store"),
            read("journal_size_limit"),
            read("wal_autocheckpoint"),
        );
        SEEN.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((path.to_path_buf(), settings));
    }

    /// What the last writer of the store at `path` set.
    pub(crate) fn of(path: &Path) -> Option<Settings> {
        SEEN.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .rev()
            .find(|(seen, _)| seen == path)
            .map(|(_, settings)| *settings)
    }
}

/// Turn the log off for `off`, with its line, and answer `None`.
fn turned_off(stage: &Stage, off: Off) -> Option<Connection> {
    tracing::error!(target: TARGET,
        reason = %off,
        "telemetry is off at this start, so no query and no statistic is recorded. DNS answers"
    );
    stage.turn_off(off);
    None
}

/// The writer of a log whose database did not open, or of a store in memory that turned off at a
/// pass: count each row as lost, until the stop.
///
/// The thread stays, and the queue with it. Closing the queue let a row go in between the last read
/// and the close, and the close then freed it with no count: every row has to be written or
/// counted. A fold or a redaction that raced the move to `Failed` is answered `Off`.
fn count_while_off(
    waiting: &std::sync::mpsc::Receiver<Work>,
    dropped: &Dropped,
    stopping: &std::sync::atomic::AtomicBool,
    stage: &Stage,
) {
    let lose = |work: Work| match work {
        Work::Row(row) => {
            dropped.record(row.at());
            Loss::LogOff.count(1);
        }
        Work::Count(count) => {
            dropped.record(count.at());
            Loss::LogOff.count(1);
        }
        Work::Fold { done } => {
            let _ = done.send(Err(StoreError::Off));
        }
        Work::Redact { done, .. } => {
            let _ = done.send(Err(StoreError::Off));
        }
    };
    loop {
        match waiting.recv_timeout(BATCH_WAIT) {
            Ok(work) => lose(work),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        }
        // An old copy that the start reported before its open failed.
        stage.look_again_at_old_copy();
        if stopping.load(Ordering::Relaxed) {
            // What is on the queue now, and no more, as `drain` does: a sender that keeps
            // sending must not hold the stop open.
            for _ in 0..DRAIN_PASSES * BATCH {
                match waiting.try_recv() {
                    Ok(work) => lose(work),
                    Err(_) => return,
                }
            }
            return;
        }
    }
}

/// Write a batch and empty it, whatever the outcome.
///
/// The rows are gone either way, and the log says how many. A failure to write must
/// not stop the writer: the next batch can succeed, and the alternative is a thread
/// that dies quietly and a log that stops without saying so.
fn write_and_clear(
    connection: &Connection,
    batch: &mut Vec<QueryRow>,
    dropped: &Arc<Dropped>,
    privacy: &Switches,
    live: &Live,
) {
    write_and_clear_as(connection, batch, dropped, privacy, live, false);
}

/// [`write_and_clear`], and whether SQLite found the mount full. In memory such rows count as
/// `store_full`, and on the disk as `write_failed`, as before.
fn write_and_clear_as(
    connection: &Connection,
    batch: &mut Vec<QueryRow>,
    dropped: &Arc<Dropped>,
    privacy: &Switches,
    live: &Live,
    in_memory: bool,
) -> bool {
    if batch.is_empty() {
        return false;
    }
    let count = batch.len();
    let mut full = false;
    match write_batch(connection, batch, privacy, live) {
        Ok(()) => {
            #[cfg(test)]
            written_batches::record(connection, count);
            metrics::counter!(telemetry::ROWS).increment(count as u64);
        }
        Err(error) => {
            full = in_memory && batch_was_full(&error);
            match full {
                true => Loss::StoreFull.count(count as u64),
                false => {
                    tracing::error!(target: TARGET, %error, rows = count, "could not write query log rows");
                    Loss::WriteFailed.count(count as u64);
                }
            }
            // Recorded against the interval the rows were about, which is what a
            // reader asking about that interval needs to know.
            for row in batch.iter() {
                dropped.record(row.at());
            }
        }
    }
    batch.clear();
    full
}

/// The rows of each batch that a writer wrote, and of each turn that it took, by the file of its
/// store, for the tests: the size of a transaction is not in the file.
#[cfg(test)]
pub(crate) mod written_batches {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    use rusqlite::Connection;

    static BATCHES: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());
    static TURNS: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());

    fn file_of(path: &Path) -> PathBuf {
        path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
    }

    pub(super) fn record(connection: &Connection, rows: usize) {
        if let Some(path) = connection.path() {
            let file = file_of(Path::new(path));
            BATCHES
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((file, rows));
        }
    }

    /// A turn of the writer of the store at `file` took `rows` rows off the queue, with none, for
    /// the tests of a store in memory, which writes a turn in pieces.
    pub(super) fn took(file: &Path, rows: usize) {
        if rows > 0 {
            TURNS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((file_of(file), rows));
        }
    }

    /// The rows that each turn of the writer of the store at `file` took, in order.
    pub(crate) fn turns_of(file: &Path) -> Vec<usize> {
        let file = file_of(file);
        TURNS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(of, _)| *of == file)
            .map(|(_, rows)| *rows)
            .collect()
    }

    /// The rows of each batch written to the store at `file`, in order.
    pub(crate) fn of(file: &Path) -> Vec<usize> {
        let file = file_of(file);
        BATCHES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(of, _)| *of == file)
            .map(|(_, rows)| *rows)
            .collect()
    }
}

/// Where the writer writes its rows: its connection, what it counts, and in memory the held
/// directory and the stage that keeps why it writes no row (`telemetry::admit`). The connection is
/// borrowed mutably, as the measure of a redaction puts a handler on it.
struct Sink<'a> {
    connection: &'a mut Connection,
    dropped: &'a Arc<Dropped>,
    privacy: &'a Switches,
    live: &'a Live,
    memory: Option<&'a mount::Held>,
    stage: &'a Stage,
    /// Whether a write of this pass was refused, so the stall stays to the end of the pass.
    refused: std::cell::Cell<bool>,
    /// The questions that wait for a flush of their counts.
    counts: std::cell::RefCell<counted::Counts>,
}

impl Sink<'_> {
    /// At the end of a pass of the writer: a stall ends only where no write of the pass was refused
    /// and a measure finds the room, so `full` does not flip within a pass.
    fn end_pass(&self) {
        let refused = self.refused.replace(false);
        if let Some(held) = self.memory
            && !refused
            && self.stage.stalled()
            && admit::check(
                held,
                self.connection,
                admit::batch_bound(),
                admit::Kind::Grows,
            ) == admit::Admission::Admitted
        {
            self.stage.stall(None);
        }
    }

    /// Write the batch, and empty it. In memory it goes in pieces whose bound fits the reserve,
    /// each one admitted before it is written, and each refused one lost and counted.
    fn write(&self, batch: &mut Vec<QueryRow>) {
        let Some(held) = self.memory else {
            write_and_clear(
                self.connection,
                batch,
                self.dropped,
                self.privacy,
                self.live,
            );
            return;
        };
        let reserve = admit::reserve(held.room());
        let mut piece = Vec::with_capacity(batch.len());
        let mut bound = admit::batch_bound();
        for row in batch.drain(..) {
            let row_bound = admit::row_bound(&row);
            if !piece.is_empty() && bound.saturating_add(row_bound) > reserve {
                self.write_piece(held, &mut piece, bound);
                bound = admit::batch_bound();
            }
            bound = bound.saturating_add(row_bound);
            piece.push(row);
        }
        self.write_piece(held, &mut piece, bound);
    }

    fn write_piece(&self, held: &mount::Held, piece: &mut Vec<QueryRow>, bound: u64) {
        if piece.is_empty() {
            return;
        }
        if let Err(loss) = self.admits(bound) {
            let loss = loss.map_or(Loss::StoreFull, |_| Loss::StoreUnmeasured);
            loss.count(piece.len() as u64);
            for row in piece.iter() {
                self.dropped.record(row.at());
            }
            piece.clear();
            return;
        }
        let full = write_and_clear_as(
            self.connection,
            piece,
            self.dropped,
            self.privacy,
            self.live,
            true,
        );
        if full {
            self.refused.set(true);
            self.stage.stall(Some(admit::Stall::Full(Full::Sqlite)));
            checkpoint_without_waiting(self.connection, &held.path().join(FILE));
        }
    }

    /// Whether a write that grows the store by `bound` may go now ([`Checks::admits`]).
    fn admits(&self, bound: u64) -> Result<(), Option<StoreError>> {
        self.checks().admits(self.connection, bound)
    }

    /// What the checks of the room read, apart from the connection.
    fn checks(&self) -> Checks<'_> {
        Checks {
            memory: self.memory,
            stage: self.stage,
            refused: &self.refused,
        }
    }

    /// Whether a write that gives room back may go now: the prune, the give-back of free pages and
    /// the scrub. In memory only where no reader holds the log, so its frames go back at its
    /// checkpoint, and where the measure leaves it one reserve. On the disk always.
    fn may_give_room_back(&self, path: &Path) -> bool {
        let Some(held) = self.memory else {
            return true;
        };
        !room::held_now(self.connection, path)
            && admit::check(
                held,
                self.connection,
                admit::reserve(held.room()),
                admit::Kind::Frees,
            ) == admit::Admission::Admitted
    }
}

/// While the writer of a store in memory writes no row: a checkpoint with no wait each pass, so
/// the log goes back once no reader holds it, and no pass of the fold, whose snapshot would pin it.
fn after_a_stall(sink: &Sink<'_>, folding: &mut folding::Folding, path: &Path) {
    sink.end_pass();
    if sink.memory.is_some() && sink.stage.stalled() {
        // A checkpoint that fails, as on a full mount, leaves the log that the measure counts.
        // The stall then says so, and the next pass tries again.
        if let room::Checkpointed::Failed { wal_bytes } =
            room::checkpoint_now(sink.connection, path)
        {
            tracing::debug!(target: TARGET,
                wal_bytes,
                "could not fold in the query log's write-ahead log"
            );
            sink.stage
                .stall(Some(admit::Stall::Full(admit::Full::Checkpoint {
                    wal_bytes,
                })));
        }
        folding.cancel_for_room();
    }
}

/// Ask the writer behind `rows` for a fold, and wait for its answer until `deadline` has passed:
/// `None` where the queue took no work or the writer gave no answer by then.
#[cfg(test)]
fn fold_by(
    rows: &std::sync::mpsc::SyncSender<Work>,
    deadline: Duration,
) -> Option<Result<Folded, StoreError>> {
    let began = Instant::now();
    let (done, answer) = std::sync::mpsc::channel();
    let mut work = Work::Fold { done };
    loop {
        match rows.try_send(work) {
            Ok(()) => break,
            Err(std::sync::mpsc::TrySendError::Full(back)) if began.elapsed() < deadline => {
                work = back;
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return None,
        }
    }
    answer
        .recv_timeout(deadline.saturating_sub(began.elapsed()))
        .ok()
}

/// A write of a fold that fails, for the tests, once, on the thread that arms it.
#[cfg(test)]
pub(crate) mod fail_a_fold {
    use std::cell::Cell;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn arm() {
        ARMED.with(|armed| armed.set(true));
    }

    pub(super) fn take() -> bool {
        ARMED.with(Cell::take)
    }
}

/// The operation of a batch that SQLite refused for a full mount.
const FULL_BATCH: &str = "writing a query log batch to a full mount";

/// Whether a batch failed because SQLite found the mount full.
fn batch_was_full(error: &StoreError) -> bool {
    matches!(error, StoreError::Failed { operation, .. } if *operation == FULL_BATCH)
}

/// Do one piece of work that is not a row.
///
/// A redaction runs under [`scrub::Redacting`], and owes a scrub whether it committed or not.
/// Both move the generation of the fold, so no pass that a thread read before them writes.
#[cfg(test)]
fn do_work(
    connection: &mut Connection,
    work: Work,
    privacy: &Switches,
    scrub: &mut scrub::Scrub,
    folding: &mut folding::Folding,
    path: &Path,
) {
    do_work_checked(connection, work, privacy, scrub, folding, path, &|_, _| {
        Ok(())
    });
}

/// [`do_work`] with the checks of `sink`: in memory, a fold of the writer is published only where
/// the store has room for it.
fn do_work_within(
    sink: &mut Sink<'_>,
    work: Work,
    scrub: &mut scrub::Scrub,
    folding: &mut folding::Folding,
    path: &Path,
) {
    let checks = Checks {
        memory: sink.memory,
        stage: sink.stage,
        refused: &sink.refused,
    };
    do_work_checked(
        sink.connection,
        work,
        sink.privacy,
        scrub,
        folding,
        path,
        &|connection, folds| checks.fold_room(connection, folds),
    );
}

/// What decides whether a fold of the writer may publish what it read.
type FoldRoom<'a> = &'a dyn Fn(&Connection, &[HourFold]) -> Result<(), StoreError>;

#[allow(clippy::too_many_arguments)]
fn do_work_checked(
    connection: &mut Connection,
    work: Work,
    privacy: &Switches,
    scrub: &mut scrub::Scrub,
    folding: &mut folding::Folding,
    path: &Path,
    fold_room: FoldRoom<'_>,
) {
    folding.moved(match work {
        Work::Fold { .. } => folding::Cancel::Fold,
        _ => folding::Cancel::Redaction,
    });
    let (column, purge, who, at, live, done) = match work {
        Work::Fold { done } => {
            let folded = aggregate_within(connection, privacy, fold_room);
            if let Ok(folded) = &folded {
                folding.folded_now(folded.more);
            }
            // As after a pass on a snapshot, so the log of the fold does not wait for the prune.
            checkpoint_without_waiting(connection, path);
            let _ = done.send(folded);
            return;
        }
        Work::Redact {
            column,
            purge,
            who,
            at,
            live,
            done,
        } => (column, purge, who, at, live, done),
        Work::Row(_) | Work::Count(_) => return,
    };
    // A redaction of `client` folds the rows that wait before it clears them, and the fold needs
    // the switches. Before the first reload it refuses, ahead of every write and of the measure
    // of its room, so it owes no scrub. The switches never go back to not known, so a redaction
    // that passes here folds. A redaction of `name` folds nothing.
    if column == Column::Client && !privacy.known() {
        tracing::warn!(target: TARGET,
            column = column.label(),
            %who,
            "refused to clear a column before the privacy settings are read"
        );
        let _ = done.send(Err(StoreError::PrivacyNotRead));
        return;
    }
    let answer = scrub::Redacting::begin(connection).and_then(|mut redacting| {
        redact_column(
            redacting.connection(),
            path,
            column,
            purge,
            &who,
            at,
            privacy,
        )
    });
    scrub.owe();
    // Before the answer, whether the redaction committed or not, so no read that starts after the
    // caller hears back reuses a count of the rows as they were.
    live.void();
    match &answer {
        Ok(rows) => tracing::warn!(target: TARGET,
            column = column.label(),
            rows,
            %who,
            "cleared a column in the query log"
        ),
        Err(error) => {
            tracing::error!(target: TARGET, %error, column = column.label(), "could not clear a column")
        }
    }
    gate::reach(gate::Point::Redacted, path);
    // A caller that gave up is not an error: the work is done either way, and the
    // record of it is in the database.
    #[cfg(test)]
    before_answer::run(&live);
    let _ = done.send(answer);
}

/// A hook of the tests just before a redaction answers its caller, so a test can read the epoch
/// at that point.
#[cfg(test)]
pub(crate) mod before_answer {
    use std::cell::RefCell;

    use super::Live;

    /// What the hook does with the live state of the store.
    type Hook = Box<dyn Fn(&Live)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(crate) fn set(hook: impl Fn(&Live) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn run(live: &Live) {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook(live);
            }
        });
    }
}

/// The steps of a redaction that a test watches or holds: the start of its `UPDATE`, and the
/// moment between the measure of its room and the decision.
#[cfg(test)]
pub(crate) mod redaction_steps {
    use std::cell::RefCell;

    /// A step of a redaction.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Step {
        /// The measure of the room is done, and the free space is read once more for the decision.
        Decision,
        /// The room is checked, and the fold of a redaction of `client` comes next.
        Fold,
        /// The `UPDATE` that clears the column starts.
        Update,
    }

    type Hook = Box<dyn Fn(Step)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(crate) fn set(hook: impl Fn(Step) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    pub(crate) fn run(step: Step) {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook(step);
            }
        });
    }
}

/// Clear one column in every row that has it, and write down that it happened.
fn redact_column(
    connection: &mut Connection,
    path: &Path,
    column: Column,
    purge: bool,
    who: &str,
    at: i64,
    privacy: &Switches,
) -> Result<usize, StoreError> {
    // One transaction, so the rows and the record of the redaction cannot disagree about whether it
    // happened. Clearing the name clears every column that holds one. The rule a block matched, the
    // name a chain matched and the chain itself are all names, and leaving them behind left the
    // value an operator asked to be gone readable in another column. Found by review. The upstream
    // and the path go too, because the servers of a `[[forward]]` name the suffix that the name is
    // under, and the steps of a walk name its zones.
    //
    // Clearing the client clears the name of the client for the same reason. An address gone
    // and `kids-tablet` left behind still says which machine asked. The relay in `via` goes too,
    // because its address can name one machine as well. The group goes with them,
    // because a group of one machine is that machine's name.
    // Found by review: the write path
    // held the group to `store_clients` and these two did not. The transport goes too, because
    // on a network with one client of DNS over HTTPS it names that machine.
    let cleared_columns = match column {
        Column::Name => {
            "name = NULL, block_rule = NULL, block_name = NULL, chain = NULL, upstream = NULL,
             path = NULL"
        }
        Column::Client => {
            "client = NULL, client_name = NULL, via = NULL, block_group = NULL,
             client_group = NULL, transport = NULL"
        }
    };
    let statement = format!(
        "UPDATE queries SET {cleared_columns} WHERE {}",
        column.carried()
    );
    // The write-ahead log is folded in before the transaction, so the room that the check reads
    // does not count the log of earlier writes that a checkpoint can give back.
    room::checkpoint_now(connection, path);
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting a redaction", &error))?;
    // The room of the whole redaction, before its first write: the fold of `client` below writes
    // too. A refusal writes nothing.
    let refused = room::redaction::room_of(connection, path, column, purge)
        .map(|room| room.refusal(path, column));
    match refused {
        Ok(None) => {}
        Ok(Some(error)) | Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(error);
        }
    }
    #[cfg(test)]
    redaction_steps::run(redaction_steps::Step::Fold);
    if column == Column::Client
        && let Err(error) = keep_counts(connection, privacy)
    {
        let _ = connection.execute_batch("ROLLBACK");
        return Err(error);
    }
    #[cfg(test)]
    redaction_steps::run(redaction_steps::Step::Update);
    let cleared = match connection.execute(&statement, []) {
        Ok(cleared) => cleared,
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(StoreError::failed("clearing a column", &error));
        }
    };
    // The transports of the counts go with those of the rows: `keep_counts` kept them, and on a
    // network with one client of DNS over HTTPS a transport names that machine.
    if column == Column::Client
        && let Err(error) = counted::clear_transports(connection)
    {
        let _ = connection.execute_batch("ROLLBACK");
        return Err(error);
    }
    // The aggregates built from that column, when asked for. Clearing the rows and
    // leaving the top list would leave the value readable in the list. Found by
    // review: the flag was accepted and did nothing.
    //
    // A purge of `name` drops the blocked names too. The types and the codes name nothing, so no
    // purge drops them.
    if purge && let Err(error) = purge_lists(connection, column) {
        let _ = connection.execute_batch("ROLLBACK");
        return Err(error);
    }

    if let Err(error) = connection.execute(
        "INSERT INTO redactions (at, column_name, rows, who) VALUES (?1, ?2, ?3, ?4)",
        params![at, column.label(), cleared as i64, who],
    ) {
        let _ = connection.execute_batch("ROLLBACK");
        return Err(StoreError::failed("recording a redaction", &error));
    }
    if let Err(error) = connection.execute_batch("COMMIT") {
        // A commit that failed can leave the transaction open, and every `BEGIN`
        // after it then fails as well: one failure would stop the writer for good.
        // Found by review.
        let _ = connection.execute_batch("ROLLBACK");
        return Err(StoreError::failed("finishing a redaction", &error));
    }
    Ok(cleared)
}

/// The lists that a purge of `column` drops, in the transaction of the redaction. They count the
/// pages they give back.
fn purge_lists(connection: &Connection, column: Column) -> Result<(), StoreError> {
    let tables: &[&str] = match column {
        Column::Name => &["stats_domains", "stats_blocked"],
        Column::Client => &["stats_clients"],
    };
    let mut pages = pages::ListPages::begin(connection)?;
    for table in tables {
        pages.measure(connection, || {
            connection
                .execute(&format!("DELETE FROM {table}"), [])
                .map(drop)
                .map_err(|error| StoreError::failed("dropping the aggregates", &error))
        })?;
    }
    pages.record(connection)
}

/// Keep the device and transport counts of each hour whose rows a redaction of `client` is about
/// to clear, inside its transaction. The rows that wait are folded first, so the counts hold every
/// row that the redaction clears. A fold after it adds them to what the rows carry then, and so
/// never lowers them. The maintainer chose to keep them,
/// because they name no machine.
fn keep_counts(connection: &Connection, privacy: &Switches) -> Result<(), StoreError> {
    fold_pending(connection, privacy)?;
    connection
        .execute(
            "INSERT INTO stats_kept (hour, devices, udp, tcp, tls, https, quic, h3)
             SELECT hour, devices, udp, tcp, tls, https, quic, COALESCE(h3, 0) FROM stats_hourly
              WHERE udp IS NOT NULL
                AND hour IN (SELECT at / ?1 * ?1 FROM queries
                              WHERE kind = 'query'
                                AND (client IS NOT NULL OR client_name IS NOT NULL
                                     OR transport IS NOT NULL)
                             UNION SELECT hour FROM queries_counted WHERE facet = ?2)
             ON CONFLICT (hour) DO UPDATE SET
                 devices = excluded.devices,
                 udp = excluded.udp,
                 tcp = excluded.tcp,
                 tls = excluded.tls,
                 https = excluded.https,
                 quic = excluded.quic,
                 h3 = excluded.h3",
            params![HOUR_MS, counted::Facet::Transport.number()],
        )
        .map_err(|error| StoreError::failed("keeping the counts of a redaction", &error))?;
    Ok(())
}

/// Write what is on the queue now, and stop when it is empty.
///
/// For the shutdown path. A bounded number of passes, because a sender that keeps
/// sending must not be able to hold the process open: past that, what is left is
/// counted as dropped, which is what the counter is for.
#[allow(clippy::too_many_arguments)]
fn drain(
    sink: &mut Sink<'_>,
    waiting: &std::sync::mpsc::Receiver<Work>,
    scrub: &mut scrub::Scrub,
    folding: &mut folding::Folding,
    path: &Path,
) {
    let (dropped, privacy, live) = (sink.dropped, sink.privacy, sink.live);
    for _ in 0..DRAIN_PASSES {
        let mut batch = Vec::with_capacity(BATCH);
        // Counted by what this took off the queue, not by what went into the batch.
        // A redaction adds nothing to the batch, so counting the batch let a stream
        // of them hold this loop open and the shutdown with it. Found by review.
        let mut handled = 0;
        let mut empty = true;
        while handled < BATCH {
            handled += 1;
            match waiting.try_recv() {
                Ok(Work::Row(row)) => {
                    batch.push(row);
                    empty = false;
                }
                Ok(Work::Count(count)) => {
                    sink.count(&count);
                    empty = false;
                }
                // A redaction asked for as the server stops is still done, because
                // somebody asking for a value to go does not mean "unless you are
                // busy".
                // The rows before it go through the checks of the sink, as in a pass, and a fold
                // through the check of its room.
                Ok(work @ (Work::Redact { .. } | Work::Fold { .. })) => {
                    sink.write(&mut batch);
                    sink.flush_counts(counted::When::Now);
                    do_work_within(sink, work, scrub, folding, path);
                    if off_unguarded(sink.stage, path) {
                        sink.lose_counts(Loss::LogOff);
                        return;
                    }
                    empty = false;
                }
                Err(_) => break,
            }
        }
        // Whether the **queue** was empty, not whether the batch was. A pass that
        // handled a fold and nothing else left the batch empty, and stopping there
        // left the rows behind it unwritten. Found by review.
        if empty {
            sink.flush_counts(counted::When::Now);
            sink.lose_held_back();
            return;
        }

        // In memory, each piece admitted as in a pass. A piece with no room is lost: the stop
        // does not wait for room.
        if sink.memory.is_some() {
            sink.write(&mut batch);
            continue;
        }
        let count = batch.len();
        let connection = &*sink.connection;
        match write_batch(connection, &batch, privacy, live) {
            Ok(()) => {
                #[cfg(test)]
                written_batches::record(connection, count);
                metrics::counter!(telemetry::ROWS).increment(count as u64);
            }
            Err(error) => {
                tracing::error!(target: TARGET, %error, rows = count, "could not write query log rows at shutdown");
                Loss::WriteFailed.count(count as u64);
                for row in &batch {
                    dropped.record(row.at());
                }
            }
        }
    }
    sink.flush_counts(counted::When::Now);
    sink.lose_held_back();
}

/// How many batches a shutdown writes at most.
///
/// The queue holds `QUEUE_DEPTH` rows, so this is room for all of them and a few
/// that arrive while it is being emptied.
const DRAIN_PASSES: usize = QUEUE_DEPTH / BATCH + 4;

/// One batch, in one transaction.
///
/// Each row is written down in `live` before the commit, so a reader whose snapshot holds the row
/// finds it there, and the work of a live read stays bounded. A batch that does not commit puts
/// back what was written down before it, as the next batch takes its ids again.
fn write_batch(
    connection: &Connection,
    rows: &[QueryRow],
    privacy: &Switches,
    live: &Live,
) -> Result<(), StoreError> {
    let write = |connection: &Connection| -> rusqlite::Result<()> {
        let mut statement = connection.prepare_cached(
            "INSERT INTO queries
                 (at, client, name, qtype, rcode, answers, elapsed_us, source,
                  upstream, dnssec, block_group, block_list, block_rule, block_name, chain,
                  policy, client_name, block_origin, extended_errors, via, kind, client_group,
                  path, transport, authoritative)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)",
        )?;
        // The text of the name of each row in turn, so a batch grows one buffer.
        let mut text = String::new();
        // The runs of N, and the hours that this batch marks as sampled.
        let mut runs = runs::Writing::default();
        for row in rows {
            // One read of the switches for each row, just before its insert, rather than one a
            // batch or one a column. A switch covers several columns, and a change that lands
            // between two reads of it wrote a row that held the address and not the name of the
            // same client. One row answers from one reading, and the next row sees the change.
            // Found by review.
            //
            // The last point before the disk. A query that read the old settings and finished
            // after the change reaches here with a group the operator has turned off, and this is
            // where it goes. Found by review. Which switch covers which column is the shape of
            // the row (`row.rs`), so this names no field.
            let (names, clients) = row.covered(privacy.reading());
            let named = |field: fn(&NameFacts) -> Option<&str>| names.and_then(field);
            let name = names
                .and_then(|names| names.name.as_ref())
                .map(|name| row::name_text(name, &mut text));
            statement.execute(params![
                row.at(),
                // The bytes of the address, which the row holds from version 20.
                clients
                    .and_then(|clients| clients.address)
                    .map(address::Packed::of),
                // In lower case, as migration 10 wrote the older rows, so a name compares with
                // `=`. Formatted here from its wire bytes, rather than on the query path.
                name,
                // 0 for a query with no question, as before the type was an `Option`.
                row.qtype.map_or(0, RecordType::value),
                row.rcode.value(),
                row.answers,
                // A microsecond count past what SQLite holds is not a real
                // measurement, and saturating keeps the row rather than losing it.
                i64::try_from(row.elapsed.as_micros()).unwrap_or(i64::MAX),
                row.source.label(),
                // Formatted here, on the writer thread, rather than on the query path.
                names
                    .and_then(|names| names.upstream.as_ref())
                    .map(ToString::to_string),
                row.dnssec.map(Validation::word),
                clients
                    .and_then(|clients| clients.block_group.as_ref())
                    .map(GroupName::as_str),
                row.block_list,
                named(|names| names.block_rule.as_deref()),
                named(|names| names.block_name.as_deref()),
                named(|names| names.chain.as_deref()),
                row.policy.label(),
                // Who asked, by name. A name is a client fact and not a question fact, which is
                // why it is `Column::Client` rather than `Column::Name`.
                clients
                    .and_then(|clients| clients.name.as_ref())
                    .map(ClientName::as_str),
                // Under neither switch: a kind of rule, neither the machine that asked nor the
                // name it asked for. With `store_names` off, `block_rule` is empty and this still
                // says what matched.
                row.block_origin.map(BlockOrigin::label),
                // Under neither switch, like the origin: a code is a number.
                row.extended_errors.as_deref().map(codes_text),
                clients
                    .and_then(|clients| clients.via)
                    .map(address::Packed::of),
                // Under neither switch: a kind of request, and neither a machine nor a name.
                row.kind.label(),
                clients
                    .and_then(|clients| clients.group.as_ref())
                    .map(GroupName::as_str),
                named(|names| names.path.as_deref()),
                // The transport follows the address: on a network with one client of DNS over
                // HTTPS, `https` names that machine. The maintainer chose this on 2026-11-02. The
                // AA bit is under neither switch: it says where the answer came from, and neither
                // the machine nor the name.
                clients
                    .and_then(|clients| clients.transport)
                    .map(Transport::label),
                row.authoritative,
            ])?;
            #[cfg(test)]
            row_tests::hook::after_a_row(connection);
            live.wrote(
                row.at().div_euclid(HOUR_MS).saturating_mul(HOUR_MS),
                connection.last_insert_rowid(),
            );
            runs.after(connection, row)?;
        }
        Ok(())
    };

    let noted = live.noted();
    connection
        .execute_batch("BEGIN")
        .map_err(|error| StoreError::failed("starting a query log batch", &error))?;
    #[cfg(test)]
    admit::hook::before_a_batch(connection);
    let failed = |error: rusqlite::Error| {
        let operation = match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DiskFull) => FULL_BATCH,
            _ => "writing a query log batch",
        };
        StoreError::failed(operation, &error)
    };
    let written = match write(connection) {
        Ok(()) => connection.execute_batch("COMMIT").map_err(|error| {
            let _ = connection.execute_batch("ROLLBACK");
            failed(error)
        }),
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            Err(failed(error))
        }
    };
    if written.is_err() {
        live.put_back(noted);
    }
    written
}

/// Write down that rows were lost, how many, and the interval they fell in.
fn record_drops(connection: &Connection, window: Window) -> Result<(), StoreError> {
    connection
        .execute(
            "INSERT INTO drops (first_at, last_at, lost) VALUES (?1, ?2, ?3)",
            params![
                window.first_at,
                window.last_at.max(window.first_at),
                i64::try_from(window.lost).unwrap_or(i64::MAX)
            ],
        )
        .map_err(|error| StoreError::failed("recording dropped rows", &error))?;
    Ok(())
}

/// Remove the rows and the gap records past the limits, oldest first.
///
/// [`prune::pass`] calls [`prune_beside`] with the bounds that it read once for the whole pass. This
/// is the prune of the tests, with no fold beside it.
#[cfg(test)]
fn prune(connection: &Connection, retention: Retention, path: &Path) -> prune::Swept {
    prune_beside(connection, retention, path, None)
}

/// [`prune`] beside the log that the snapshot of a fold holds, with no budget of time.
///
/// On the disk the size is the pages in use alone, and the write-ahead log does not count.
/// A delete never makes a log that a reader holds smaller: it writes a frame for each page
/// that it touches. So a prune that counted the log removed rows for a size that removing rows could
/// not fix, ran its whole loop pass after pass while the console read, and held every row in the
/// queue meanwhile.
///
/// In memory the log takes room in the mount, so it counts there. The growth of the log in the pass
/// of a fold, up to its allowance, does not count against the size. The deletes grow that log too,
/// so the growth past the allowance counts only as far as this prune found it at its start, and
/// never the log of its own deletes.
#[cfg(test)]
fn prune_beside(
    connection: &Connection,
    retention: Retention,
    path: &Path,
    held: Option<prune::HeldLog>,
) -> prune::Swept {
    prune_within(
        connection,
        retention,
        path,
        held,
        &mut prune::Upkeep {
            deadline: &upkeep::Deadline::none(path),
            catch_up: None,
            ease_to: None,
            give_backs: &mut prune::GiveBacks::default(),
        },
    )
}

/// [`prune_beside`] within the budget of the upkeep of a pass of the writer.
///
/// The budget is read between the delete chunks, and the first chunk of the pass runs whatever it
/// is, so a spent budget never stops the prune for good. The give-back of free pages reads it too,
/// and goes on at the next pass. `catch_up` is the data that the last
/// prune pass ended with, where it ended over the size: the prune by size then runs past the budget
/// until the data is back to that, or to the size, so the data never grows from one pass to the
/// next while it is over. Where the deletes are slower than the inserts, the pass then takes the
/// time that this needs, and rows can wait in the queue: the disk comes first.
fn prune_within(
    connection: &Connection,
    retention: Retention,
    path: &Path,
    held: Option<prune::HeldLog>,
    upkeep: &mut prune::Upkeep<'_>,
) -> prune::Swept {
    let deadline = upkeep.deadline;
    let grown = |held: prune::HeldLog| wal_bytes(path).saturating_sub(held.wal_low);
    let excess = held.map_or(0, |held| grown(held).saturating_sub(held.allowance));
    let in_memory = admit::steps::in_memory();
    let counted = |connection: &Connection| -> u64 {
        if !in_memory {
            return data_bytes(connection);
        }
        let live = live_bytes(connection, path);
        held.map_or(live, |held| {
            live.saturating_sub(grown(held).saturating_sub(excess))
        })
    };
    let cutoff = now_millis()
        .saturating_sub(i64::try_from(retention.max_age.as_millis()).unwrap_or(i64::MAX));

    // Bounded per pass, both of them. The writer takes nothing off the queue
    // while it is deleting, so an unbounded delete on a database with a month of
    // rows in it is a stall the queue pays for. What is left goes on the next
    // pass, one minute later. Found by review.
    // In memory each delete takes the rows whose bound fits the reserve (`telemetry::admit`), and
    // runs as a step of its own, admitted with a measure before it, up to `PRUNE_ROWS` a pass.
    // On the disk too each delete takes `PRUNE_CHUNK`
    // rows at most, so the budget of the upkeep is read between them: one delete of
    // `PRUNE_ROWS` held the writer for seconds on a slow disk.
    let budget = admit::writer::budget();
    let chunk = budget.rows.min(PRUNE_CHUNK);
    // Whether old rows or old gap records are left where the budget or the cap ended the prune by
    // age, so the next pass follows at once rather than a minute later.
    let mut age_left = false;
    // The gap records by age first, one chunk a pass, outside the budget: a small table, and a
    // backlog of old rows by age must not take its turn pass after pass.
    if admit::steps::may_run(connection, path) {
        match connection.execute(
            "DELETE FROM drops WHERE rowid IN
                 (SELECT rowid FROM drops WHERE last_at < ?1 LIMIT ?2)",
            params![cutoff, chunk],
        ) {
            Ok(removed) => {
                if removed > 0 {
                    deadline.outside(upkeep::Step::DropsByAge);
                }
                age_left |= i64::try_from(removed).unwrap_or(0) >= chunk;
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "could not prune the dropped rows")
            }
        }
        step_back(connection, path);
    }
    let mut aged = 0;
    let mut full = false;
    while aged < PRUNE_ROWS && deadline.may_go() && admit::steps::may_run(connection, path) {
        match connection.execute(
            "DELETE FROM queries WHERE id IN
                 (SELECT id FROM queries WHERE at < ?1 LIMIT ?2)",
            params![cutoff, chunk],
        ) {
            Ok(removed) => {
                let removed = i64::try_from(removed).unwrap_or(0);
                aged += removed;
                if removed > 0 {
                    deadline.stepped(upkeep::Step::AgeChunk);
                }
                full = removed >= chunk;
                if !full {
                    break;
                }
                step_back(connection, path);
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "could not prune the query log by age");
                full = false;
                break;
            }
        }
    }
    // A last chunk that was full and no chunk after it: the budget, the cap or the room stopped
    // the prune by age with old rows likely left.
    age_left |= full;
    // The counts of the hours that the cutoff passed whole go with their rows, whole hours a step,
    // each step within its room and the budget, as the rows go.
    let mut counted_aged = 0;
    // Whether the loop ended by itself: no hour left, a failed delete, or the room. Only a loop
    // that the deadline or the cap stopped after a step leaves hours for the next pass at once,
    // so a lasting failure or a held store waits the interval of the prune.
    let mut ended = false;
    let mut stepped = false;
    while counted_aged < PRUNE_ROWS && deadline.may_go() {
        if !admit::steps::may_run(connection, path) {
            ended = true;
            break;
        }
        match counted::prune_by_age(connection, cutoff, chunk) {
            Ok(0) => {
                ended = true;
                break;
            }
            Ok(removed) => {
                stepped = true;
                counted_aged += i64::try_from(removed).unwrap_or(0);
                deadline.stepped(upkeep::Step::AgeChunk);
                step_back(connection, path);
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "could not prune the counts of the query log by age");
                ended = true;
                break;
            }
        }
    }
    if stepped && !ended {
        age_left |= counted::left_by_age(connection, cutoff);
    }

    // By size, oldest first, and bounded the same way.
    //
    // Queries first, and the gap records only when there are no queries left to
    // remove. They are two tables with two clocks, and deleting from both at once
    // threw away recent gaps while old queries stayed, which leaves an interval
    // that has a hole in it looking complete. Found by review.
    let mut removed_total = 0;
    // Whether the size loop found nothing left to remove while still over, and whether a delete
    // failed. Only a delete that ran and removed nothing, from both tables, is nothing left: an
    // error read as zero rows said "spent" of a store full of rows.
    let mut spent = false;
    let mut failed = false;
    let catch_up_to = upkeep.catch_up.map(|data| data.max(retention.max_bytes));
    let ease_to = upkeep.ease_to.map(|data| data.max(retention.max_bytes));
    loop {
        let now = counted(connection);
        // The catch-up passes the budget and the cap of `PRUNE_ROWS`: the data must not end the
        // pass over what the last pass over its size ended with.
        // A delete that fails, no row left, and in memory a reader that holds the log end it
        // first (`may_run`).
        let catching_up = catch_up_to.is_some_and(|to| now > to);
        // After a wait for a fold, the data comes back to where it was: past the budget, but
        // within the cap of `PRUNE_ROWS`, so by one cap of rows a turn at most.
        let easing = ease_to.is_some_and(|to| now > to);
        if now <= retention.max_bytes
            || (removed_total >= PRUNE_ROWS && !catching_up)
            || !(deadline.may_go() || catching_up || easing)
            || !admit::steps::may_run(connection, path)
        {
            break;
        }
        // The counts of the hours older than every row first, as the oldest data, then the
        // rows, oldest first.
        let removed = match counted::prune_older_than_rows(connection, chunk) {
            Ok(0) => connection.execute(
                "DELETE FROM queries WHERE id IN
                     (SELECT id FROM queries ORDER BY at LIMIT ?1)",
                [chunk],
            ),
            other => other,
        };
        let removed = match removed {
            Ok(0) => connection.execute(
                "DELETE FROM drops WHERE rowid IN
                     (SELECT rowid FROM drops ORDER BY last_at LIMIT ?1)",
                [chunk],
            ),
            other => other,
        };
        let removed = match removed {
            Ok(0) => {
                spent = true;
                break;
            }
            Ok(removed) => removed,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "could not prune the query log by size");
                failed = true;
                break;
            }
        };
        removed_total += i64::try_from(removed).unwrap_or(0);
        #[cfg(test)]
        stall_tests::in_a_chunk::run(path);

        // The log holds every deletion until it is folded back in, so a big prune without this
        // trades table space for log space. A reader holding a snapshot stops it, and then the log
        // stays until that reader finishes. Without a wait: one that waited spent the busy wait of
        // five seconds after each thousand rows while a reader pinned the log, and the writer took
        // no row meanwhile. The log that the reader holds still counts.
        //
        // Pages a deletion freed, back to the filesystem, only where no reader held the log at that
        // checkpoint: a page that moves while a reader holds it is a frame the reader keeps, which
        // counts against the size and takes more rows. This is what `auto_vacuum = INCREMENTAL` at
        // creation is for (`open.rs`), and it is bounded, unlike the rewrite below. Stepped to its
        // end: `pragma_update` stepped it once, which freed one page.
        if admit::steps::may_move_pages(connection, path) {
            if let Err(error) = room::incremental_vacuum(connection, budget.pages) {
                tracing::debug!(target: TARGET, %error, "could not give back the pages a prune freed");
            }
            checkpoint_without_waiting(connection, path);
        }
        deadline.stepped(upkeep::Step::SizeChunk);
    }

    // The runs of N that end before the oldest row that stays.
    if admit::steps::may_run(connection, path)
        && let Err(error) = runs::prune(connection)
    {
        tracing::warn!(target: TARGET, %error, "could not prune the runs of the query log");
    }

    // Space back to the filesystem, but only when there is a lot of it. A file that stopped growing
    // is doing what the limit asks, and reusing free pages costs nothing. What is worth giving back
    // is a file that is mostly holes, which is what lowering the limit leaves behind, or a
    // give-back after the copy of migration 10 that a reader cut short. A file with incremental
    // vacuum gives its pages back in chunks, as the open does. A full `VACUUM` there rewrote the
    // file on a disk the copy had just filled. `VACUUM` rewrites the database and needs room for a
    // second copy while it runs, so only a file without incremental vacuum takes it.
    //
    // A give-back that began goes on at the next pass within its budget, while a page is free, and
    // after a reader held the log or a checkpoint failed it waits a minute of its own, not every
    // pass that the rows make due.
    let mut vacuumed = false;
    let freed = upkeep.give_backs.freed();
    let may_give_back = upkeep.give_backs.may_try(upkeep::now(path));
    if room::incremental(connection) {
        if may_give_back && (freed.is_some() || mostly_free(connection)) {
            let begin = match freed {
                Some(freed) => room::Begin::Continue { freed },
                None => room::Begin::Start,
            };
            let pages = pragma_number(connection, "page_count");
            let gave = room::give_back_within(connection, path, &|| false, deadline, begin);
            let freed = freed
                .unwrap_or(0)
                .saturating_add(pages.saturating_sub(pragma_number(connection, "page_count")));
            upkeep.give_backs.after(gave, freed, upkeep::now(path));
        }
    } else if mostly_free(connection) {
        if room::held_now(connection, path) {
            // A `VACUUM` writes every page in use to the log, and a reader that holds the log keeps
            // those frames, which the size prune counts and takes rows for. So no rewrite while a
            // reader holds it, and the count stays known.
        } else {
            // A `VACUUM` repacks the trees of the lists into fewer pages, past what their count
            // says. So the count is forgotten first, and committed, and a crash in the `VACUUM`
            // leaves it to be measured again. Where it cannot be forgotten, no `VACUUM` runs. It is
            // forgotten again when the `VACUUM` returns, whether it worked or not, so a measure
            // taken between the two, of the pages before the `VACUUM`, is of an epoch that has
            // passed.
            match pages::forget(connection) {
                Err(error) => {
                    tracing::warn!(target: TARGET, %error, "could not give the query log's free space back");
                }
                // A read that began on a cut log does not stop the checkpoint above, which had
                // nothing to fold. The forget is a commit, so the read stops this one, and the
                // count stays forgotten until it is measured again.
                Ok(()) if room::held_now(connection, path) => {}
                Ok(()) => {
                    #[cfg(test)]
                    recount_tests::before_a_vacuum::run();
                    vacuumed = true;
                    if let Err(error) = connection.execute_batch("VACUUM") {
                        tracing::warn!(target: TARGET, %error, "could not give the query log's free space back");
                    }
                    if let Err(error) = pages::forget(connection) {
                        tracing::warn!(target: TARGET,
                            %error,
                            "could not forget the count of the hourly lists after a VACUUM"
                        );
                    }
                }
            }
            // Without waiting for a reader that pins the log, as after a prune of the rows: a
            // reader can hold its snapshot for minutes.
            checkpoint_without_waiting(connection, path);
        }
    }

    #[allow(clippy::cast_precision_loss)]
    metrics::gauge!(telemetry::BYTES).set(file_bytes(path) as f64);
    #[allow(clippy::cast_precision_loss)]
    metrics::gauge!(telemetry::WAL_BYTES).set(wal_bytes(path) as f64);

    let data = counted(connection);
    let pruned = if data <= retention.max_bytes {
        prune::Pruned::Under
    } else if spent {
        prune::Pruned::Spent
    } else if failed {
        prune::Pruned::Failed
    } else {
        prune::Pruned::Over
    };
    prune::Swept {
        pruned,
        vacuumed,
        data,
        age_left,
        removed: upkeep::Removed {
            by_age: aged,
            by_size: removed_total,
        },
    }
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

/// How many rows one pruning pass removes at most.
///
/// The writer is not taking rows off the queue while it prunes, so this is what
/// bounds that stall. What is left goes on the next pass.
const PRUNE_ROWS: i64 = 20_000;

/// How many rows one delete of the prune removes at most, by age or by size. The budget of the
/// upkeep is read between two of them.
const PRUNE_CHUNK: i64 = 1000;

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

/// One row back, or a refusal when it says something this build does not know.
fn read_query_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<StoredRow, StoreError>> {
    let at: i64 = row.get(0)?;
    let client = address::read(row.get_ref(1)?);
    let via = address::read(row.get_ref(19)?);
    let label: String = row.get(7)?;
    let Some(source) = Source::from_label(&label) else {
        return Ok(Err(StoreError::unreadable(
            "queries",
            at.to_string(),
            format!("a source this build does not know: {label}"),
        )));
    };
    // A word this build does not know is refused as an unknown source is, because a row that
    // reads it as a question says a question where a newer build wrote another kind.
    let kind_label: String = row.get(20)?;
    let Some(kind) = Kind::from_label(&kind_label) else {
        return Ok(Err(StoreError::unreadable(
            "queries",
            at.to_string(),
            format!("a kind of request this build does not know: {kind_label}"),
        )));
    };
    let policy_label: String = row.get(15)?;
    let Some(policy) = PolicyState::from_label(&policy_label) else {
        return Ok(Err(StoreError::unreadable(
            "queries",
            at.to_string(),
            format!("a policy this build does not know: {policy_label}"),
        )));
    };
    // Absent is a state here, unlike `policy`: a query nobody blocked has no origin. A word
    // this build does not know is refused the same way a policy is, because a row that drops it
    // says an unblocked query where a newer build wrote a kind of rule.
    let origin_label: Option<String> = row.get(17)?;
    let block_origin = match origin_label {
        Some(label) => match BlockOrigin::from_label(&label) {
            Some(origin) => Some(origin),
            None => {
                return Ok(Err(StoreError::unreadable(
                    "queries",
                    at.to_string(),
                    format!("a block origin this build does not know: {label}"),
                )));
            }
        },
        None => None,
    };
    // A word this build does not know is refused as an unknown source is. A newer build that adds
    // a transport raises the schema version with it, so only a file that a build wrote without
    // that migration holds one.
    let transport = match row.get::<_, Option<String>>(23)? {
        Some(label) => match transport_of(&label) {
            Some(transport) => Some(transport),
            None => {
                return Ok(Err(StoreError::unreadable(
                    "queries",
                    at.to_string(),
                    format!("a transport this build does not know: {label}"),
                )));
            }
        },
        None => None,
    };
    // A piece that is not a number is refused like an unknown origin. Nothing this build writes
    // produces one, so the column holds something a newer build wrote in another shape.
    let codes: Option<String> = row.get(18)?;
    let extended_errors = match codes {
        Some(text) => match codes_of(&text) {
            Some(codes) => Some(codes),
            None => {
                return Ok(Err(StoreError::unreadable(
                    "queries",
                    at.to_string(),
                    format!("Extended DNS Error codes this build cannot read: {text}"),
                )));
            }
        },
        None => None,
    };
    Ok(Ok(StoredRow {
        at,
        // An address a newer build wrote in a shape this one cannot read is left
        // out rather than refused: the row is a log line, and losing one field of
        // it beats losing the interval.
        client,
        client_name: row.get(16)?,
        client_group: row.get(21)?,
        // Left out where it does not read, for the reason `client` gives.
        via,
        name: row.get(2)?,
        qtype: row.get(3)?,
        rcode: row.get(4)?,
        answers: row.get(5)?,
        elapsed_us: u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
        source,
        upstream: row.get(8)?,
        dnssec: row.get(9)?,
        policy,
        block_group: row.get(10)?,
        block_origin,
        block_list: row.get(11)?,
        block_rule: row.get(12)?,
        block_name: row.get(13)?,
        chain: row.get(14)?,
        extended_errors,
        kind,
        path: row.get(22)?,
        transport,
        authoritative: row.get(24)?,
    }))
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

/// One hour, as the aggregates hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hourly {
    /// The start of the hour, in milliseconds since the Unix epoch.
    pub hour: i64,
    pub queries: u64,
    pub blocked: u64,
    pub cached: u64,
    pub failed: u64,
    /// The distribution of how long an answer took, in microseconds.
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    /// The distinct devices that asked: a name of `clients.toml` once, and an address with no name
    /// once. `None` where no question of the hour names a client, for an hour first folded with
    /// `store_clients` off, and for a bucket from before migration 15. A fold with the switch off
    /// keeps the count, and so does a redaction of `client`.
    pub devices: Option<u64>,
    /// How the questions of the hour were answered and how they came. `None` for a bucket from
    /// before migration 15 that no new row has reached.
    pub breakdown: Option<Breakdown>,
    /// The record types of the questions of the hour, the most frequent first, with the rest
    /// under [`REMAINDER`]. The rows sum to `queries`. `None` for an hour that a build before
    /// migration 16 folded and that no new row has reached: a folded hour with a question always
    /// has a row.
    pub qtypes: Option<Vec<Tallied>>,
    /// The response codes the same way.
    pub rcodes: Option<Vec<Tallied>>,
    /// Whether the hour is still being counted: it is the hour that holds now, or one of the two
    /// clock hours of [`LIVE_HOURS`] with rows past the watermark. Such an hour comes from its
    /// rows, or from its bucket where the read did not count them: past [`LIVE_ROWS`], or after a
    /// wait of [`LIVE_WAIT`]. An hour that reads `false` can still change, where a later fold or a
    /// row written late into it moves its counts.
    pub counting: bool,
    /// Whether the hour answers its bucket though rows of it wait that the read did not count:
    /// past [`LIVE_ROWS`], or after a wait of [`LIVE_WAIT`]. Such an hour is `counting` too, and
    /// can be minutes behind its rows, where an hour counted from its rows is [`LIVE_EVERY`]
    /// behind them at most. `false` for every other hour, the hour that holds now included where
    /// the folding has reached all of its rows. One exception: after a restart, until the fold
    /// passes the first row that this process wrote, `Live` does not know which rows wait, so a
    /// clock hour past [`LIVE_ROWS`] can read `true` though the folding has reached all of it.
    pub behind: bool,
    /// What the rows that `devices` and the percentiles rest on were kept as. The counts of the
    /// hour count every question, so this says nothing of them.
    pub kept: Kept,
}

/// How the questions of one hour were answered, and the transports they came over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Breakdown {
    /// Answered from a zone of this server: `local`, with the AA bit.
    pub authoritative: u64,
    pub forwarded: u64,
    pub recursed: u64,
    /// Any answer that the server wrote, a REFUSED included.
    pub local: u64,
    pub stale: u64,
    pub synthesized: u64,
    /// Not blocked, with a code other than NOERROR and NXDOMAIN, as `failure=true` finds them.
    pub failures: u64,
    pub transports: Transports,
}

/// The questions of an hour by transport. A row written with `store_clients` off has none, so
/// the sum can be less than the questions of the hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Transports {
    pub udp: u64,
    pub tcp: u64,
    pub tls: u64,
    pub https: u64,
    pub quic: u64,
    /// DNS over HTTPS on HTTP/3. An hour that a build before migration 19 counted holds 0 here,
    /// and its questions over HTTP/3 in `https`.
    pub h3: u64,
}

/// One name or one client in a top list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ranked {
    /// The name or the address, or `other` for the remainder of the bucket.
    pub key: String,
    pub queries: u64,
    pub blocked: u64,
}

/// What a folding pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Folded {
    /// How many hours the pass rebuilt from their rows. An hour that holds dynamic updates alone
    /// counts too, though it gets no bucket.
    pub hours: usize,
    /// The row the folding reached, by insertion order.
    pub folded_to: i64,
    /// Whether the pass stopped at its bound with hours still to fold.
    pub more: bool,
}

/// What a top list is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Top {
    Domains,
    Clients,
}

impl Top {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Domains => "domains",
            Self::Clients => "clients",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "domains" => Some(Self::Domains),
            "clients" => Some(Self::Clients),
            _ => None,
        }
    }

    /// The table that holds the list of each hour, and the column of its key.
    const fn table(self) -> (&'static str, &'static str) {
        match self {
            Self::Domains => ("stats_domains", "name"),
            Self::Clients => ("stats_clients", "client"),
        }
    }
}

/// The key the remainder of a bucket is written under.
///
/// Not an address and not a name, so it cannot collide with a real one. It is what
/// keeps a top list's total equal to the bucket's total, and without it every
/// percentage a dashboard draws is wrong.
pub const OTHER: &str = "other";

/// How many keys a top list keeps per hour, before the rest becomes `other`.
pub const TOP_PER_HOUR: usize = 1000;

/// How many record types an hour keeps, before the rest goes into one row under [`REMAINDER`].
/// A client chooses the type, out of 65 536 numbers, so the list has a bound.
pub const TOP_TYPES_PER_HOUR: usize = 32;

/// How many response codes an hour keeps, before the rest goes into one row under [`REMAINDER`].
pub const TOP_CODES_PER_HOUR: usize = 16;

/// The key of the row that holds the rest of the types or the codes of an hour. No type and no
/// code is negative, so it cannot collide with one.
pub const REMAINDER: i64 = -1;

/// The largest record type, and the largest response code with the extended bits of EDNS
/// (RFC 6891 section 6.1.3). A value past them, or below 0, names nothing.
const LARGEST_TYPE: i64 = 65_535;
const LARGEST_CODE: i64 = 4_095;

/// How often the rows are folded into buckets.
pub const AGGREGATE_EVERY: Duration = Duration::from_secs(5 * 60);

/// One hour, in milliseconds.
const HOUR_MS: i64 = 60 * 60 * 1000;

/// The hour of a row at `at`, as [`pending`] groups the rows: `at / HOUR_MS * HOUR_MS` in SQLite,
/// whose division of integers truncates toward zero, as Rust's does. So a row at -1 is in hour 0.
pub(crate) const fn hour_of(at: i64) -> i64 {
    at / HOUR_MS * HOUR_MS
}

/// The end of the rows that the fold of `hour` reads, which the room of a redaction reads too. It
/// saturates, so the last hour of `i64` ends at `i64::MAX` rather than past it: a row at that time,
/// which only a clock past the range of `i64` writes, is in no bucket.
pub(crate) const fn hour_end(hour: i64) -> i64 {
    hour.saturating_add(HOUR_MS)
}

/// How many hours one folding pass rebuilds.
///
/// A day at a time. The writer takes nothing off its queue while it folds, so a
/// pass over a month of hours is a stall the query path pays for in dropped rows. A
/// pass that reaches this bound is followed by another at once. Found by review.
const HOURS_PER_PASS: usize = 24;

/// How many hours a read counts from the rows that the folding has not reached: the hour that
/// holds now, and the hour before it in the minutes after it ended. An older hour past the
/// watermark comes from its bucket, or is absent, until the folding reaches it.
pub const LIVE_HOURS: usize = 2;

impl Reader {
    /// The hours in a range, oldest first.
    ///
    /// From the buckets, which is what lets a question about a year be answered after the rows
    /// for it were pruned. The two clock hours of [`LIVE_HOURS`] that hold rows past the watermark
    /// are counted from those rows, with the code of the folding, in place of their buckets. One
    /// count answers the reads of [`LIVE_EVERY`], so an hour can be that far behind the rows. An
    /// hour past [`LIVE_ROWS`], or read while another read counts for longer than [`LIVE_WAIT`],
    /// answers its bucket. An older hour past the watermark is its bucket, or absent, until the
    /// folding reaches it.
    ///
    /// One snapshot holds the buckets, their lists of types and codes, the watermark and the rows,
    /// so a fold that commits during the read cannot give an old bucket beside a watermark that
    /// hides its rows. One reading of the switches holds for the whole answer.
    pub fn hourly(&self, from: i64, to: i64) -> Result<Vec<Hourly>, StoreError> {
        self.hourly_at(from, to, now_millis())
    }

    /// [`Reader::hourly`] at a moment that the caller gives, so a test can choose the clock hours.
    fn hourly_at(&self, from: i64, to: i64, now: i64) -> Result<Vec<Hourly>, StoreError> {
        self.with_live(from, to, now, |seen| {
            let mut hours = self.buckets(from, to)?;
            #[cfg(test)]
            between_reads::run();
            let mut qtypes = self.tallies(Tally::Types, from, to)?;
            let mut rcodes = self.tallies(Tally::Codes, from, to)?;
            for hour in &mut hours {
                hour.qtypes = qtypes.remove(&hour.hour);
                hour.rcodes = rcodes.remove(&hour.hour);
            }

            // Each hour as the next fold leaves it.
            for live in seen
                .hours
                .iter()
                .filter(|live| (from..=to).contains(&live.hour))
            {
                let at = hours.partition_point(|held| held.hour < live.hour);
                let held = hours.get(at).filter(|held| held.hour == live.hour);
                let count = match &live.state {
                    live::HourState::Folded => continue,
                    // Rows of the hour wait, and the read did not count them: the bucket
                    // answers, and is behind them. An hour with no bucket stays absent.
                    live::HourState::Uncounted => {
                        if held.is_some() {
                            hours[at].counting = true;
                            hours[at].behind = true;
                        }
                        continue;
                    }
                    live::HourState::Counted(count) => count,
                };
                let bucket = count.bucket;
                // An hour of updates alone has no bucket, and the fold deletes one that is there.
                if bucket.queries == 0 {
                    if held.is_some() {
                        hours.remove(at);
                    }
                    continue;
                }
                // With `store_clients` off, the fold keeps the count of devices that the bucket
                // holds.
                let devices = match seen.reading.store_clients {
                    true => bucket.devices.map(i64::unsigned_abs),
                    false => held.and_then(|held| held.devices),
                };
                let counted = Hourly {
                    hour: live.hour,
                    queries: bucket.queries.unsigned_abs(),
                    blocked: bucket.blocked.unsigned_abs(),
                    cached: bucket.cached.unsigned_abs(),
                    failed: bucket.failed.unsigned_abs(),
                    p50_us: bucket.p50_us.unsigned_abs(),
                    p95_us: bucket.p95_us.unsigned_abs(),
                    p99_us: bucket.p99_us.unsigned_abs(),
                    devices,
                    breakdown: Some(bucket.breakdown),
                    qtypes: Some(count.types.clone()),
                    rcodes: Some(count.codes.clone()),
                    counting: true,
                    behind: false,
                    kept: bucket.kept.alone(),
                };
                match held.is_some() {
                    true => hours[at] = counted,
                    false => hours.insert(at, counted),
                }
            }
            let current = now.div_euclid(HOUR_MS).saturating_mul(HOUR_MS);
            for hour in &mut hours {
                hour.counting |= hour.hour == current;
            }
            Ok(hours)
        })
    }

    /// The lists of types or codes of the hours in a range, by hour, each most frequent first.
    fn tallies(
        &self,
        which: Tally,
        from: i64,
        to: i64,
    ) -> Result<std::collections::HashMap<i64, Vec<Tallied>>, StoreError> {
        let (table, column) = match which {
            Tally::Types => ("stats_qtypes", "qtype"),
            Tally::Codes => ("stats_rcodes", "rcode"),
        };
        let mut statement = self
            .connection
            .prepare(&format!(
                "SELECT hour, {column}, queries FROM {table}
                 WHERE hour >= ?1 AND hour <= ?2 ORDER BY hour, queries DESC, {column}"
            ))
            .map_err(|error| StoreError::failed("reading the types or codes of hours", &error))?;
        let found = statement
            .query_map(params![from, to], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    Tallied {
                        key: row.get(1)?,
                        queries: row.get::<_, i64>(2)?.unsigned_abs(),
                    },
                ))
            })
            .map_err(|error| StoreError::failed("reading the types or codes of hours", &error))?;
        let mut lists: std::collections::HashMap<i64, Vec<Tallied>> =
            std::collections::HashMap::new();
        for row in found {
            let (hour, tallied) = row.map_err(|error| {
                StoreError::failed("reading the types or codes of hours", &error)
            })?;
            lists.entry(hour).or_default().push(tallied);
        }
        Ok(lists)
    }

    /// The rows of `stats_hourly` in a range, oldest first, with no list.
    fn buckets(&self, from: i64, to: i64) -> Result<Vec<Hourly>, StoreError> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT h.hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us, devices,
                        authoritative, forwarded, recursed, local, stale, synthesized, failures,
                        udp, tcp, tls, https, quic, h3, one_in, s.hour IS NOT NULL
                 FROM stats_hourly AS h LEFT JOIN stats_sampled AS s USING (hour)
                 WHERE h.hour >= ?1 AND h.hour <= ?2 ORDER BY h.hour",
            )
            .map_err(|error| StoreError::failed("reading the hourly buckets", &error))?;
        let found = statement
            .query_map(params![from, to], |row| {
                let count = |at: usize| -> rusqlite::Result<Option<u64>> {
                    Ok(row.get::<_, Option<i64>>(at)?.map(i64::unsigned_abs))
                };
                // Every column of migration 15 or none: a bucket that an older build folded
                // holds none, and the fold writes all of them together.
                let mut parts = [Some(0u64); 12];
                for (place, part) in parts.iter_mut().enumerate() {
                    *part = count(9 + place)?;
                }
                // Not one of the parts: a bucket that a build before migration 19 folded holds NULL,
                // and it counted its questions over HTTP/3 in `https`, so it read 0 of them.
                let h3 = count(21)?.unwrap_or(0);
                let breakdown = match parts {
                    [
                        Some(authoritative),
                        Some(forwarded),
                        Some(recursed),
                        Some(local),
                        Some(stale),
                        Some(synthesized),
                        Some(failures),
                        Some(udp),
                        Some(tcp),
                        Some(tls),
                        Some(https),
                        Some(quic),
                    ] => Some(Breakdown {
                        authoritative,
                        forwarded,
                        recursed,
                        local,
                        stale,
                        synthesized,
                        failures,
                        transports: Transports {
                            udp,
                            tcp,
                            tls,
                            https,
                            quic,
                            h3,
                        },
                    }),
                    _ => None,
                };
                Ok(Hourly {
                    hour: row.get(0)?,
                    queries: row.get::<_, i64>(1)?.unsigned_abs(),
                    blocked: row.get::<_, i64>(2)?.unsigned_abs(),
                    cached: row.get::<_, i64>(3)?.unsigned_abs(),
                    failed: row.get::<_, i64>(4)?.unsigned_abs(),
                    p50_us: row.get::<_, i64>(5)?.unsigned_abs(),
                    p95_us: row.get::<_, i64>(6)?.unsigned_abs(),
                    p99_us: row.get::<_, i64>(7)?.unsigned_abs(),
                    devices: count(8)?,
                    breakdown,
                    qtypes: None,
                    rcodes: None,
                    counting: false,
                    behind: false,
                    kept: kept::HourKept::of_bucket(row.get(22)?, row.get(23)?).alone(),
                })
            })
            .map_err(|error| StoreError::failed("reading the hourly buckets", &error))?;

        let mut hours = Vec::new();
        for row in found {
            hours.push(row.map_err(|error| StoreError::failed("reading a bucket", &error))?);
        }
        Ok(hours)
    }

    /// The top names or clients across a range, busiest first.
    ///
    /// Summed over the buckets in the range, so a key that was in the top list of
    /// several hours counts once with the total of them. `other` comes back as a key
    /// like any other, because a caller drawing percentages needs it.
    ///
    /// The clock hours of [`LIVE_HOURS`] that hold rows past the watermark answer their lists
    /// from the rows, with the code of the folding, in place of their folded lists, from the count
    /// that [`Reader::hourly`] shares. With the switch of the list off, a live hour keeps its
    /// folded list, as the next fold does. The limit holds after the merge, so a key that a live
    /// hour lifts is ranked. One snapshot holds the lists, the buckets and the rows.
    ///
    /// `names_since` is the start of the oldest hour of the range whose list holds a key other than
    /// [`OTHER`], of the lists that the answer merged: a clock hour counted from the rows gives its
    /// list from the rows where that list replaces the folded one. It is `None` where no hour of
    /// the range holds one: an empty range, a store that kept no list, or a range whose lists the
    /// share cut, a purge dropped, or a fold with the switch off never wrote. An hour after it can
    /// hold no list for the same reasons, and an hour before it holds none, so its questions are in
    /// [`OTHER`] alone.
    ///
    /// `names_missing` says whether an hour after `names_since` had questions and its list names
    /// no key: no list, because `store_names` or `store_clients` was off then or a purge dropped
    /// it, or `other` alone, because its rows named nothing. It is false where `names_since` is
    /// `None`. With the buckets of [`Reader::hourly`] beside them, a reader can tell a loss of
    /// names from a quiet hour.
    ///
    /// `kept` says what the rows that the list rests on were kept as, over the range: every
    /// question a row, one in N, more than one N, or counts alone ([`Kept`]). Each hour holds its
    /// state in its bucket, written by the fold, as a bucket outlives the rows and their runs of N.
    /// The hours combine as the rows of one hour do: two N, or a mixed hour, are mixed, and so is
    /// an N of 1 beside an hour of counts alone. One N above 1 is that N, and no N with counts is
    /// counts alone. A clock hour counted from the rows gives its own state. The state comes from
    /// the walk of the buckets that sums the totals, so it costs no read of its own.
    pub fn top(
        &self,
        which: Top,
        from: i64,
        to: i64,
        limit: usize,
    ) -> Result<RankedTop, StoreError> {
        self.top_at(which, from, to, limit, now_millis())
    }

    /// [`Reader::top`] at a moment that the caller gives, so a test can choose the clock hours.
    fn top_at(
        &self,
        which: Top,
        from: i64,
        to: i64,
        limit: usize,
        now: i64,
    ) -> Result<RankedTop, StoreError> {
        const FAILED: &str = "reading a top list";
        self.with_live(from, to, now, |seen| {
            // The hours whose folded list the live list replaces, and the rows of the live lists.
            let mut replaced = Vec::new();
            let mut live = Vec::new();
            let mut live_since = None;
            // Each counted hour, its questions, and whether its list from the rows names a key:
            // `None` where its switch is off, so its folded list stays.
            let mut counted = Vec::new();
            for (hour, count) in seen.counted(from, to) {
                let list = match which {
                    Top::Domains => count.domains.as_ref(),
                    Top::Clients => count.clients.as_ref(),
                };
                counted.push((
                    hour,
                    count.bucket.queries,
                    list.map(|list| list.iter().any(|ranked| ranked.key != OTHER)),
                ));
                if let Some(list) = list {
                    if list.iter().any(|ranked| ranked.key != OTHER) {
                        live_since = Some(live_since.map_or(hour, |since: i64| since.min(hour)));
                    }
                    live.extend(
                        list.iter()
                            .map(|ranked| (ranked.key.as_str(), ranked.queries, ranked.blocked)),
                    );
                }
                // The fold deletes the lists of an hour of updates alone, whatever the switch.
                if list.is_some() || count.bucket.queries == 0 {
                    replaced.push(hour);
                }
            }
            let statement = match which {
                // By `lower(name)`, because an hour that an older build folded holds a name in
                // each case a client sent, and the rows hold it in lower case now. So the range
                // lists one name once. `other` is in lower case already.
                Top::Domains => {
                    "SELECT key, SUM(queries), SUM(blocked) FROM (
                         SELECT lower(name) AS key, queries, blocked FROM stats_domains
                          WHERE hour >= ?1 AND hour <= ?2
                            AND hour NOT IN (SELECT value FROM json_each(?4))
                         UNION ALL
                         SELECT lower(json_extract(value, '$[0]')), json_extract(value, '$[1]'),
                                json_extract(value, '$[2]') FROM json_each(?5))
                     GROUP BY key ORDER BY SUM(queries) DESC, key LIMIT ?3"
                }
                Top::Clients => {
                    "SELECT key, SUM(queries), SUM(blocked) FROM (
                         SELECT client AS key, queries, blocked FROM stats_clients
                          WHERE hour >= ?1 AND hour <= ?2
                            AND hour NOT IN (SELECT value FROM json_each(?4))
                         UNION ALL
                         SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'),
                                json_extract(value, '$[2]') FROM json_each(?5))
                     GROUP BY key ORDER BY SUM(queries) DESC, key LIMIT ?3"
                }
            };
            let mut prepared = self
                .connection
                .prepare(statement)
                .map_err(|error| StoreError::failed(FAILED, &error))?;
            let found = prepared
                .query_map(
                    params![
                        from,
                        to,
                        i64::try_from(limit).unwrap_or(i64::MAX),
                        as_json(&replaced)?,
                        as_json(&live)?,
                    ],
                    |row| {
                        Ok(Ranked {
                            key: row.get(0)?,
                            queries: row.get::<_, i64>(1)?.unsigned_abs(),
                            blocked: row.get::<_, i64>(2)?.unsigned_abs(),
                        })
                    },
                )
                .map_err(|error| StoreError::failed(FAILED, &error))?;
            let mut ranked = Vec::new();
            for row in found {
                ranked.push(row.map_err(|error| StoreError::failed(FAILED, &error))?);
            }

            // What this answer left out, in one row of its own. A caller asking for the
            // top ten otherwise gets ten rows that sum to less than the total, and every
            // percentage drawn from them is wrong. Found by review.
            let listed: u64 = ranked
                .iter()
                .filter(|entry| entry.key != OTHER)
                .map(|entry| entry.queries)
                .sum();
            let blocked_listed: u64 = ranked
                .iter()
                .filter(|entry| entry.key != OTHER)
                .map(|entry| entry.blocked)
                .sum();
            let totals = self.totals(seen, from, to)?;
            let (total, blocked_total) = (totals.queries, totals.blocked);
            let rest = total.saturating_sub(listed);
            let blocked_rest = blocked_total.saturating_sub(blocked_listed);
            if rest > 0 {
                match ranked.iter_mut().find(|entry| entry.key == OTHER) {
                    Some(other) => {
                        other.queries = rest;
                        other.blocked = blocked_rest;
                    }
                    None => ranked.push(Ranked {
                        key: String::from(OTHER),
                        queries: rest,
                        blocked: blocked_rest,
                    }),
                }
            }
            let names_since = self.names_since(which.table(), from, to, &replaced, live_since)?;
            let names_missing = match names_since {
                Some(since) => self.names_missing(which.table(), "queries", since, to, &counted)?,
                None => false,
            };
            Ok(RankedTop {
                ranked,
                names_since,
                names_missing,
                kept: totals.kept,
            })
        })
    }

    /// The most blocked names across a range, the most first, and whether the answer is exact.
    ///
    /// The lists of `stats_blocked` summed over the buckets of the range, with the live clock
    /// hours from the rows, as [`Reader::top`] merges them. Ranked by the blocked questions, so a
    /// name blocked 50 times in an hour of busier names is here, and in the `other` of
    /// [`Reader::top`]. At most `limit` names, and one row under [`OTHER`] for the blocked
    /// questions of the range that the answer leaves out, as [`Reader::top`] builds its own
    /// remainder.
    ///
    /// `exact` is true where every hour of the range holds its whole list. A folded hour holds it
    /// where its rows sum to `blocked` of its bucket, and none of them is `other`. The sum is part
    /// of the rule because an hour that an older build folded, an hour first folded with
    /// `store_names` off and an hour after a purge of `name` hold no list, and no `other` row
    /// either. A live hour counted from
    /// the rows holds it where its list has no `other` row, or, with `store_names` off, where its
    /// folded list sums to the blocked questions of the rows, with no `other` row. A live hour that
    /// the read did not count, past [`LIVE_ROWS`] or after a wait of [`LIVE_WAIT`], does not: its
    /// bucket is short of its newest rows. A range with no hour is exact, with no names. An hour of
    /// a sampled log, in `stats_sampled`, is never exact, folded or live: its list stands for
    /// questions that no row holds.
    ///
    /// `names_since` is the oldest hour of the range whose list of blocked names holds a name, as
    /// [`Reader::top`] says.
    ///
    /// `names_missing` says whether an hour after `names_since` had blocked questions and its list
    /// of blocked names names none: no list, because `store_names` was off then, a purge dropped it
    /// or a build before `stats_blocked` folded it, or `other` alone, because its rows named
    /// nothing. It is false where `names_since` is `None`. It is narrower than `exact`, which is
    /// false for any hour of the range that holds less than its whole list: a list cut at
    /// [`TOP_PER_HOUR`] names, an hour before `names_since` that had blocked questions, or a clock
    /// hour that the read did not count. `names_missing` is about the names that are gone after
    /// `names_since`, so it is never true where `exact` is.
    ///
    /// One snapshot, so a fold that commits during the read cannot give a list beside the
    /// buckets of another fold.
    pub fn top_blocked(&self, from: i64, to: i64, limit: usize) -> Result<BlockedTop, StoreError> {
        self.top_blocked_at(from, to, limit, now_millis())
    }

    /// [`Reader::top_blocked`] at a moment that the caller gives, so a test can choose the clock
    /// hours.
    fn top_blocked_at(
        &self,
        from: i64,
        to: i64,
        limit: usize,
        now: i64,
    ) -> Result<BlockedTop, StoreError> {
        const FAILED: &str = "reading the blocked names";
        self.with_live(from, to, now, |seen| {
            let mut replaced = Vec::new();
            let mut live = Vec::new();
            let mut live_since = None;
            let mut whole = !seen.uncounted(from, to);
            // Each counted hour, its blocked questions, and whether its list from the rows names a
            // name: `None` where `store_names` is off, so its folded list stays.
            let mut counted = Vec::new();
            for (hour, count) in seen.counted(from, to) {
                counted.push((
                    hour,
                    count.bucket.blocked,
                    count
                        .blocked
                        .as_ref()
                        .map(|list| list.iter().any(|ranked| ranked.key != OTHER)),
                ));
                match &count.blocked {
                    Some(list) => {
                        replaced.push(hour);
                        whole &= list.iter().all(|ranked| ranked.key != OTHER);
                        if list.iter().any(|ranked| ranked.key != OTHER) {
                            live_since =
                                Some(live_since.map_or(hour, |since: i64| since.min(hour)));
                        }
                        live.extend(
                            list.iter()
                                .filter(|ranked| ranked.key != OTHER)
                                .map(|ranked| (ranked.key.as_str(), ranked.blocked)),
                        );
                    }
                    // The fold deletes the lists of an hour of updates alone.
                    None if count.bucket.queries == 0 => replaced.push(hour),
                    None => whole &= self.holds_its_list(hour, count.bucket.blocked)?,
                }
            }
            // By `lower(name)`, as `top` does, so an hour that an older build folded counts a
            // name once. The remainder rows are left out and built again below.
            let mut statement = self
                .connection
                .prepare(
                    "SELECT key, SUM(blocked) FROM (
                         SELECT lower(name) AS key, blocked FROM stats_blocked
                          WHERE hour >= ?1 AND hour <= ?2 AND name <> ?3
                            AND hour NOT IN (SELECT value FROM json_each(?5))
                         UNION ALL
                         SELECT lower(json_extract(value, '$[0]')), json_extract(value, '$[1]')
                           FROM json_each(?6))
                     GROUP BY key ORDER BY SUM(blocked) DESC, key LIMIT ?4",
                )
                .map_err(|error| StoreError::failed(FAILED, &error))?;
            let found = statement
                .query_map(
                    params![
                        from,
                        to,
                        OTHER,
                        i64::try_from(limit).unwrap_or(i64::MAX),
                        as_json(&replaced)?,
                        as_json(&live)?,
                    ],
                    |row| {
                        Ok(BlockedRanked {
                            key: row.get(0)?,
                            blocked: row.get::<_, i64>(1)?.unsigned_abs(),
                        })
                    },
                )
                .map_err(|error| StoreError::failed(FAILED, &error))?;
            let mut names = Vec::new();
            for row in found {
                names.push(row.map_err(|error| StoreError::failed(FAILED, &error))?);
            }
            drop(statement);
            #[cfg(test)]
            between_reads::run();

            let totals = self.totals(seen, from, to)?;
            let blocked_total = totals.blocked;
            let listed: u64 = names.iter().map(|ranked| ranked.blocked).sum();
            let rest = blocked_total.saturating_sub(listed);
            if rest > 0 {
                names.push(BlockedRanked {
                    key: String::from(OTHER),
                    blocked: rest,
                });
            }

            // A folded hour whose rows do not sum to its bucket, or that holds an `other` row, is
            // not whole. The counted hours were judged above.
            let hours: Vec<i64> = counted.iter().map(|&(hour, ..)| hour).collect();
            let partial: bool = self
                .connection
                .query_row(
                    "SELECT EXISTS (
                         SELECT 1 FROM stats_hourly AS h
                         WHERE h.hour >= ?1 AND h.hour <= ?2
                           AND h.hour NOT IN (SELECT value FROM json_each(?4))
                           AND (COALESCE((SELECT SUM(b.blocked) FROM stats_blocked AS b
                                          WHERE b.hour = h.hour), 0) <> h.blocked
                                OR EXISTS (SELECT 1 FROM stats_blocked AS b
                                           WHERE b.hour = h.hour AND b.name = ?3)))",
                    params![from, to, OTHER, as_json(&hours)?],
                    |row| row.get(0),
                )
                .map_err(|error| StoreError::failed(FAILED, &error))?;
            // An hour that a sampled log kept one question in N of, folded or live: its list stands
            // for questions that no row holds, so it is not the whole truth even where it sums.
            let sampled: bool = self
                .connection
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM stats_sampled WHERE hour >= ?1 AND hour <= ?2)",
                    params![from, to],
                    |row| row.get(0),
                )
                .map_err(|error| StoreError::failed(FAILED, &error))?;
            let table = ("stats_blocked", "name");
            let names_since = self.names_since(table, from, to, &replaced, live_since)?;
            let names_missing = match names_since {
                Some(since) => self.names_missing(table, "blocked", since, to, &counted)?,
                None => false,
            };
            Ok(BlockedTop {
                names,
                exact: whole && !partial && !sampled,
                names_since,
                names_missing,
                kept: totals.kept,
            })
        })
    }

    /// The start of the oldest hour of a range whose list in `table` holds a key other than
    /// [`OTHER`]: `live` where the oldest is a clock hour whose list from the rows holds one, or
    /// the oldest folded list that holds one, of an hour not in `replaced`, whose list from the
    /// rows takes its place. `table` is the table of the list and the column of its key.
    ///
    /// A walk of the key of the table from `from` that stops at the first named row. An hour holds
    /// one `other` row at most, so the walk reads two entries at most of each hour that it passes,
    /// besides the rows of the replaced clock hours.
    fn names_since(
        &self,
        (table, column): (&str, &str),
        from: i64,
        to: i64,
        replaced: &[i64],
        live: Option<i64>,
    ) -> Result<Option<i64>, StoreError> {
        let folded: Option<i64> = self
            .connection
            .query_row(
                &walk_of_names(table, column),
                params![from, to, OTHER, as_json(&replaced)?],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading how far back the names reach", &error))?;
        Ok(match (folded, live) {
            (Some(folded), Some(live)) => Some(folded.min(live)),
            (folded, live) => folded.or(live),
        })
    }

    /// Whether an hour after `since`, up to `to`, had questions and its list in `table` names no key
    /// other than [`OTHER`]: no list at all, because a switch was off, a purge dropped it or a
    /// build before the table folded the hour, or `other` alone, because its rows named nothing. The
    /// questions of a list are the column `counted_column` of its bucket: `queries` for the
    /// busiest names and clients, and `blocked` for the blocked names. A clock hour of `counted` answers with its questions from the rows, and
    /// with its list from the rows where it has one, else its folded list; every other hour with
    /// its bucket and its folded list. An hour with no question loses nothing.
    ///
    /// One probe of the key of the table for each bucket after `since`.
    fn names_missing(
        &self,
        (table, column): (&str, &str),
        counted_column: &str,
        since: i64,
        to: i64,
        counted: &[(i64, i64, Option<bool>)],
    ) -> Result<bool, StoreError> {
        const FAILED: &str = "reading which hours name no key";
        let folded_names = |hour: i64| -> Result<bool, StoreError> {
            self.connection
                .query_row(
                    &format!(
                        "SELECT EXISTS (SELECT 1 FROM {table} WHERE hour = ?1 AND {column} <> ?2)"
                    ),
                    params![hour, OTHER],
                    |row| row.get(0),
                )
                .map_err(|error| StoreError::failed(FAILED, &error))
        };
        for &(hour, questions, named) in counted {
            if hour <= since || questions == 0 {
                continue;
            }
            let named = match named {
                Some(named) => named,
                None => folded_names(hour)?,
            };
            if !named {
                return Ok(true);
            }
        }
        let hours: Vec<i64> = counted.iter().map(|&(hour, ..)| hour).collect();
        self.connection
            .query_row(
                &format!(
                    "SELECT EXISTS (
                         SELECT 1 FROM stats_hourly AS h
                          WHERE h.hour > ?1 AND h.hour <= ?2 AND h.{counted_column} > 0
                            AND h.hour NOT IN (SELECT value FROM json_each(?4))
                            AND NOT EXISTS (SELECT 1 FROM {table} AS l
                                             WHERE l.hour = h.hour AND l.{column} <> ?3))"
                ),
                params![since, to, OTHER, as_json(&hours)?],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed(FAILED, &error))
    }

    /// Whether the folded list of blocked names of `hour` is whole for `blocked` questions: its
    /// rows sum to it, and none of them is `other`. For a live hour with `store_names` off, whose
    /// folded list stays.
    fn holds_its_list(&self, hour: i64, blocked: i64) -> Result<bool, StoreError> {
        self.connection
            .query_row(
                "SELECT COALESCE(SUM(blocked), 0) = ?2
                        AND NOT EXISTS (SELECT 1 FROM stats_blocked WHERE hour = ?1 AND name = ?3)
                 FROM stats_blocked WHERE hour = ?1",
                params![hour, blocked, OTHER],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading the blocked names of an hour", &error))
    }

    /// The totals of the hourly buckets in a range, for the remainder above, with each clock hour
    /// that the read counted from the rows in place of its bucket, and what the rows of the range
    /// were kept as ([`kept::RangeKept`]).
    ///
    /// The state of the folded hours comes from the same walk of the buckets as their sums: the
    /// smallest and the largest N of the hours whose rows hold one, whether any hour is mixed or
    /// holds a value past the bounds of the mark, and whether any holds counts alone. A bucket that
    /// a build before the mark folded reads 1 where `stats_sampled` does not hold its hour, else
    /// mixed. An hour of transfers alone, -2, adds nothing.
    fn totals(&self, seen: &live::Seen<'_>, from: i64, to: i64) -> Result<Totals, StoreError> {
        let counted: Vec<i64> = seen.counted(from, to).map(|(hour, _)| hour).collect();
        let (queries, blocked, low, high, mixed, counts) = self
            .connection
            .query_row(
                &kept::range_statement(),
                params![from, to, as_json(&counted)?],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?.unsigned_abs(),
                        row.get::<_, i64>(1)?.unsigned_abs(),
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, bool>(4)?,
                        row.get::<_, bool>(5)?,
                    ))
                },
            )
            .map_err(|error| StoreError::failed("reading the bucket totals", &error))?;
        let mut kept = kept::RangeKept::default();
        for n in [low, high].into_iter().flatten() {
            kept.add(kept::HourKept::of_stored(n));
        }
        if mixed {
            kept.add(kept::HourKept::Kept(Kept::Mixed));
        }
        if counts {
            kept.add(kept::HourKept::Kept(Kept::CountsAlone));
        }
        let mut totals = Totals {
            queries,
            blocked,
            kept: Kept::All,
        };
        for (_, count) in seen.counted(from, to) {
            totals.queries = totals
                .queries
                .saturating_add(count.bucket.queries.unsigned_abs());
            totals.blocked = totals
                .blocked
                .saturating_add(count.bucket.blocked.unsigned_abs());
            kept.add(count.bucket.kept);
        }
        totals.kept = kept.kept();
        Ok(totals)
    }
}

/// The sums of the buckets of a range, and what the rows of the range were kept as.
struct Totals {
    queries: u64,
    blocked: u64,
    kept: Kept,
}

/// The statement of [`Reader::names_since`] for the list in `table`, keyed by `column`: the hours
/// of a range in the order of the key, past the hours of `?4`, to the first row not keyed `?3`.
fn walk_of_names(table: &str, column: &str) -> String {
    format!(
        "SELECT hour FROM {table}
          WHERE hour >= ?1 AND hour <= ?2 AND {column} <> ?3
            AND hour NOT IN (SELECT value FROM json_each(?4))
          ORDER BY hour LIMIT 1"
    )
}

/// A value as JSON text, for `json_each` in a statement of SQLite.
fn as_json(value: &impl serde::Serialize) -> Result<String, StoreError> {
    serde_json::to_string(value)
        .map_err(|error| StoreError::failed("writing a list as JSON", &error))
}

/// Fold the rows written since the last pass into hourly buckets.
///
/// Every hour that has a row or a counted row newer than its watermark is rebuilt from the rows
/// and the counts of that hour, and both watermarks move to the newest ones folded. Rebuilding rather
/// than adding is what makes this idempotent: running it twice over one range
/// writes the same buckets, so a crash in the middle costs nothing but the work.
///
/// The cost is reading the current hour again on every pass, which for the networks this server is
/// for is thousands of rows. A histogram per bucket would make it incremental, and it would also
/// make the percentiles approximate. Exactness first: a histogram is the way to go if this cost
/// ever hurts.
///
/// This runs on the writer, for [`TelemetryStore::fold_now`]. The passes of the writer loop read on
/// a snapshot of their own thread, and the writer writes what they read (`folding.rs`).
#[cfg(test)]
fn aggregate(connection: &Connection, privacy: &Switches) -> Result<Folded, StoreError> {
    aggregate_within(connection, privacy, &|_, _| Ok(()))
}

/// [`aggregate`], publishing only where `room` lets the folds that it read go.
fn aggregate_within(
    connection: &Connection,
    privacy: &Switches,
    room: FoldRoom<'_>,
) -> Result<Folded, StoreError> {
    // Not before a generation has said what may be written. The store opens before
    // the configuration is read, and a pass in that moment would build a top list of
    // names the operator had turned off. Found by review.
    if !privacy.known() {
        return Ok(Folded {
            hours: 0,
            folded_to: 0,
            more: true,
        });
    }

    let (hours, newest, more) = pending(connection, HOURS_PER_PASS)?;
    if hours.is_empty() {
        return Ok(Folded {
            hours: 0,
            folded_to: newest.rows,
            more: false,
        });
    }

    // One transaction for the whole pass, so a reader never sees half a bucket and
    // the watermark can never be ahead of the buckets it stands for.
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting a folding pass", &error))?;
    let folded = fold_hours_within(connection, &hours, newest, privacy, room);
    match folded {
        Ok(()) => {
            connection.execute_batch("COMMIT").map_err(|error| {
                let _ = connection.execute_batch("ROLLBACK");
                StoreError::failed("finishing a folding pass", &error)
            })?;
            // A publication went, so a store in memory holds its data to its bound again.
            admit::writer::clear_data_aim();
            Ok(Folded {
                hours: hours.len(),
                folded_to: newest.rows,
                more,
            })
        }
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

/// The hours of the next pass, the last row and the last counted row that it folds, and whether
/// rows or counted rows wait past them. No hour where nothing is past either watermark, and then
/// the marks are the watermarks.
///
/// Two runs, the rows past their watermark and then the counted rows past theirs, share the
/// [`HOURS_PER_PASS`] of one pass. Each run is cut the same way: before its first row of an hour
/// that does not fit. An hour that the rows brought in takes no more room for its counted rows.
fn pending(connection: &Connection, most: usize) -> Result<(Vec<i64>, Marks, bool), StoreError> {
    let marks = marks_of(connection)?;
    let watermark = marks.rows;

    // The hours with something new in them, and how far this pass reaches. By
    // **insertion** order, because a row's own time is when its query arrived and a
    // slow query is written after rows with a later time: a watermark on the time
    // skipped it for ever. Found by review.
    //
    // Bounded, because one transaction over every hour of a month is a transaction
    // the queue waits behind: the writer takes nothing off the queue while it folds.
    // What is left goes to the next pass, which follows at once.
    //
    // The pass reads a run of rows past the watermark in insertion order, and the hours of
    // those rows, so the watermark never passes a row whose hour it did not rebuild. Each
    // hour comes in by its first new row. The 25th hour to come in ends the run just before
    // its first row, because every row before that one is in one of the first 24 hours. The
    // first version took the first 24 hours by time and moved the watermark to their
    // largest row: a row written late into an early hour, such as an update, carried it past
    // the questions of a later hour, which no pass read again. Review found it.
    let mut hours = Vec::new();
    let mut stop = None;
    {
        let mut statement = connection
            .prepare(
                "SELECT at / ?1 * ?1 AS hour, MIN(id) AS first FROM queries
                 WHERE id > ?2 GROUP BY hour ORDER BY first LIMIT ?3",
            )
            .map_err(|error| StoreError::failed("looking for hours to fold", &error))?;
        let found = statement
            .query_map(
                params![HOUR_MS, watermark, i64::try_from(most + 1).unwrap_or(25)],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .map_err(|error| StoreError::failed("looking for hours to fold", &error))?;
        for row in found {
            let (hour, first) =
                row.map_err(|error| StoreError::failed("reading an hour", &error))?;
            match hours.len() < most {
                true => hours.push(hour),
                false => stop = Some(first),
            }
        }
    }
    let (counted, counted_stop) = counted_run(connection, marks.counted, most, &mut hours)?;
    if hours.is_empty() {
        return Ok((hours, marks, false));
    }
    // The last row of the run: every row past the watermark, or every row before the first
    // row of the hour that ended it.
    let newest: i64 = connection
        .query_row(
            "SELECT MAX(id) FROM queries WHERE id > ?1 AND id < ?2",
            params![watermark, stop.unwrap_or(i64::MAX)],
            |row| row.get::<_, Option<i64>>(0),
        )
        .map_err(|error| StoreError::failed("looking for the end of a pass", &error))?
        .unwrap_or(watermark);
    // A pass that a 25th hour ended has rows behind it.
    let newest = Marks {
        rows: newest,
        counted,
    };
    Ok((hours, newest, stop.is_some() || counted_stop))
}

/// The run of the counted rows past `watermark`: the hours it adds to `hours` while they fit
/// `most`, the last counted row it reaches, and whether counted rows wait past it.
fn counted_run(
    connection: &Connection,
    watermark: i64,
    most: usize,
    hours: &mut Vec<i64>,
) -> Result<(i64, bool), StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("looking for counts to fold", &error);
    let mut stop = None;
    {
        let mut statement = connection
            .prepare_cached(
                "SELECT hour, MIN(id) AS first FROM queries_counted
                 WHERE id > ?1 GROUP BY hour ORDER BY first LIMIT ?2",
            )
            .map_err(failed)?;
        let found = statement
            .query_map(
                params![watermark, i64::try_from(2 * most + 1).unwrap_or(i64::MAX)],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .map_err(failed)?;
        for row in found {
            let (hour, first) = row.map_err(failed)?;
            if hours.contains(&hour) {
                continue;
            }
            if hours.len() < most {
                hours.push(hour);
            } else {
                stop = Some(first);
                break;
            }
        }
    }
    let newest: Option<i64> = connection
        .query_row(
            "SELECT MAX(id) FROM queries_counted WHERE id > ?1 AND id < ?2",
            params![watermark, stop.unwrap_or(i64::MAX)],
            |row| row.get(0),
        )
        .map_err(failed)?;
    Ok((newest.unwrap_or(watermark), stop.is_some()))
}

/// How far the folding has read: the rows of `queries` and the counted rows of `queries_counted`,
/// each by its insertion order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Marks {
    pub(crate) rows: i64,
    pub(crate) counted: i64,
}

/// The two watermarks of the folding, 0 before the first pass.
pub(crate) fn marks_of(connection: &Connection) -> Result<Marks, StoreError> {
    let counted = connection
        .query_row(
            "SELECT counted_id FROM counted_watermark WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::failed("reading the watermark of the counts", &error))?
        .unwrap_or(0);
    Ok(Marks {
        rows: watermark_of(connection)?,
        counted,
    })
}

/// The last row that the folding reached, 0 before the first pass.
fn watermark_of(connection: &Connection) -> Result<i64, StoreError> {
    // `folded_rowid` keeps the name it had before migration 10, and it names an `id` of
    // `queries`: the identifier that no row gets twice.
    connection
        .query_row(
            "SELECT folded_rowid FROM stats_watermark WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map(|watermark| watermark.unwrap_or(0))
        .map_err(|error| StoreError::failed("reading the stats watermark", &error))
}

/// Fold every hour past the watermark, pass after pass, inside the transaction of the caller.
///
/// For a redaction of `client`, which folds what waits before it clears the rows, so the counts
/// that it keeps hold every row that it clears. Before the first reload of the switches it
/// refuses rather than fold nothing, which kept no count of the rows that wait. The writer refuses
/// such a redaction before it begins, so this guards a call that does not pass through it.
fn fold_pending(connection: &Connection, privacy: &Switches) -> Result<(), StoreError> {
    if !privacy.known() {
        return Err(StoreError::PrivacyNotRead);
    }
    loop {
        let (hours, newest, more) = pending(connection, HOURS_PER_PASS)?;
        if hours.is_empty() {
            return Ok(());
        }
        fold_hours(connection, &hours, newest, privacy)?;
        if !more {
            return Ok(());
        }
    }
}

/// Rebuild each hour's buckets, and move the watermark. Inside a transaction.
///
/// One `Privacy` for the whole pass, so every hour of it follows the same switches.
fn fold_hours(
    connection: &Connection,
    hours: &[i64],
    newest: Marks,
    privacy: &Switches,
) -> Result<(), StoreError> {
    fold_hours_within(connection, hours, newest, privacy, &|_, _| Ok(()))
}

/// [`fold_hours`], where `room` decides whether what it read may be written.
fn fold_hours_within(
    connection: &Connection,
    hours: &[i64],
    newest: Marks,
    privacy: &Switches,
    room: FoldRoom<'_>,
) -> Result<(), StoreError> {
    let reading = privacy.reading();
    let folds = hours
        .iter()
        .map(|&hour| read_hour(connection, hour, reading))
        .collect::<Result<Vec<_>, _>>()?;
    room(connection, &folds)?;
    write_folds(connection, &folds, newest)
}

/// What the fold read of one hour: all that its write needs, from the rows and the counts of the
/// hour alone.
///
/// A pass holds one for each of its hours, at most [`HOURS_PER_PASS`], until it writes them. An
/// hour holds at most 3,053 rows: 1001 names, 1001 clients and 1001 blocked names with their
/// `other` rows, 33 record types and 17 response codes with theirs. So a pass holds at most
/// 24 x 3,053 rows, about 20 to 30 MB where every name is of the longest length.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HourFold {
    /// An hour with no question, only dynamic updates. It has no bucket: a bucket of no queries
    /// would draw an hour of 0 µs on the latency chart. One that is there goes, and so do the
    /// lists of the hour, so a bucket always stands for the questions of its hour.
    Empty {
        hour: i64,
    },
    Counted(Box<Counted>),
}

impl HourFold {
    fn hour(&self) -> i64 {
        match self {
            Self::Empty { hour } => *hour,
            Self::Counted(counted) => counted.hour,
        }
    }

    /// The cells that the new rows of this hour take in their trees (`telemetry::admit`): a row of
    /// the counts for its bucket, its kept counts, each type and each code, and each key of a list
    /// in its table and in the index of its key.
    fn cells(&self, cells: &mut admit::Cells) {
        let Self::Counted(counted) = self else {
            return;
        };
        let mut listed = |keys: &mut dyn Iterator<Item = &str>| {
            keys.for_each(|key| cells.list_row(key.len() as u64));
        };
        if let Some(names) = &counted.names {
            listed(&mut names.domains.iter().map(|ranked| ranked.key.as_str()));
            listed(&mut names.blocked.iter().map(|ranked| ranked.key.as_str()));
        }
        if let Some(clients) = &counted.clients {
            listed(&mut clients.iter().map(|ranked| ranked.key.as_str()));
        }
        for _ in 0..2 + counted.types.len() + counted.codes.len() {
            cells.count_row();
        }
    }
}

/// The bound of the publication of `folds` in a store in memory: their new rows, and the rows of
/// their hours that the publication deletes, as they are in the store now.
fn fold_bound(connection: &Connection, folds: &[HourFold]) -> Result<u64, StoreError> {
    let mut new = admit::Cells::default();
    for fold in folds {
        fold.cells(&mut new);
    }
    let mut old = admit::Cells::default();
    for fold in folds {
        cells_of_hour(connection, fold.hour(), &mut old)?;
    }
    Ok(admit::publication_bound(new, old))
}

/// The cells that the rows of the fold of `hour` take in the store now: each key of its three
/// lists, and each row of its counts.
fn cells_of_hour(
    connection: &Connection,
    hour: i64,
    cells: &mut admit::Cells,
) -> Result<(), StoreError> {
    list_cells_of_hour(connection, hour, cells)?;
    for table in ["stats_hourly", "stats_kept", "stats_qtypes", "stats_rcodes"] {
        let count: i64 = connection
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE hour = ?1"),
                [hour],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("measuring the rows of a fold", &error))?;
        for _ in 0..count {
            cells.count_row();
        }
    }
    Ok(())
}

/// The cells that the three lists of `hour` take in the store now, a key at a time.
fn list_cells_of_hour(
    connection: &Connection,
    hour: i64,
    cells: &mut admit::Cells,
) -> Result<(), StoreError> {
    let failed =
        |error: rusqlite::Error| StoreError::failed("measuring the lists of an hour", &error);
    for (table, key) in [
        ("stats_domains", "name"),
        ("stats_clients", "client"),
        ("stats_blocked", "name"),
    ] {
        let mut statement = connection
            .prepare_cached(&format!(
                "SELECT length(CAST({key} AS BLOB)) FROM {table} WHERE hour = ?1"
            ))
            .map_err(failed)?;
        let mut rows = statement.query([hour]).map_err(failed)?;
        while let Some(row) = rows.next().map_err(failed)? {
            cells.list_row(row.get::<_, i64>(0).map_err(failed)?.unsigned_abs());
        }
    }
    Ok(())
}

/// The counts and the lists of an hour with questions.
///
/// The switches that the hour was read with are the lists that it holds: `None` where a switch was
/// off, and the write then leaves those lists as they are, and the `devices` of the bucket with the
/// clients.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Counted {
    hour: i64,
    bucket: Bucket,
    /// The busiest names and the most blocked names, which follow `store_names`.
    names: Option<Names>,
    /// The busiest clients, which follow `store_clients`.
    clients: Option<Vec<Ranked>>,
    /// The types and the codes follow no switch, so every fold rebuilds them.
    types: Vec<Tallied>,
    codes: Vec<Tallied>,
}

/// The two lists of an hour that name what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Names {
    domains: Vec<Ranked>,
    blocked: Vec<BlockedRanked>,
}

/// Read one hour for the fold. It writes nothing. It runs inside one read transaction with the
/// [`pending`] of its pass, and with the reads of the other hours of the pass, so the hours and the
/// watermark that the write moves to are of one state of the rows.
///
/// The top lists, and only for what is stored. A list built from older rows after the setting was
/// turned off would put back what the setting removed, so a switch that
/// is off reads no list, and the write leaves the list as it is.
fn read_hour(connection: &Connection, hour: i64, reading: Privacy) -> Result<HourFold, StoreError> {
    let bucket = bucket_of(connection, hour, reading)?;
    if bucket.queries == 0 {
        return Ok(HourFold::Empty { hour });
    }
    #[cfg(test)]
    folding_tests::held::stop(folding_tests::held::Stop::InHour);
    let names = match reading.store_names {
        true => Some(Names {
            domains: top_of(connection, hour, Top::Domains, reading)?,
            blocked: blocked_of(connection, hour, reading)?,
        }),
        false => None,
    };
    let clients = match reading.store_clients {
        true => Some(top_of(connection, hour, Top::Clients, reading)?),
        false => None,
    };
    Ok(HourFold::Counted(Box::new(Counted {
        hour,
        bucket,
        names,
        clients,
        types: tally_of(connection, hour, Tally::Types)?,
        codes: tally_of(connection, hour, Tally::Codes)?,
    })))
}

/// Write what the fold read of its hours, and move the watermark to `newest`, inside the
/// transaction of the caller. Each write of a list counts the pages that it takes and gives back.
fn write_folds(
    connection: &Connection,
    folds: &[HourFold],
    newest: Marks,
) -> Result<(), StoreError> {
    #[cfg(test)]
    if fail_a_fold::take() {
        return Err(StoreError::Failed {
            operation: "writing a fold",
            problem: String::from("the test failed it"),
        });
    }
    let mut pages = pages::ListPages::begin(connection)?;
    for fold in folds {
        match fold {
            // The hour is still in the pass, so the watermark below moves past its updates.
            HourFold::Empty { hour } => clear_hour(connection, *hour, &mut pages)?,
            HourFold::Counted(counted) => write_hour(connection, counted, &mut pages)?,
        }
    }
    pages.record(connection)?;
    connection
        .execute(
            "INSERT INTO stats_watermark (id, folded_rowid) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET folded_rowid = excluded.folded_rowid",
            params![newest.rows],
        )
        .map_err(|error| StoreError::failed("moving the stats watermark", &error))?;
    connection
        .execute(
            "INSERT INTO counted_watermark (id, counted_id) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET counted_id = excluded.counted_id",
            params![newest.counted],
        )
        .map_err(|error| StoreError::failed("moving the watermark of the counts", &error))?;
    Ok(())
}

/// Drop the bucket of an hour with no question, and its lists.
fn clear_hour(
    connection: &Connection,
    hour: i64,
    pages: &mut pages::ListPages,
) -> Result<(), StoreError> {
    let clear = |table: &str| {
        connection
            .execute(
                &format!("DELETE FROM {table} WHERE hour = ?1"),
                params![hour],
            )
            .map(drop)
            .map_err(|error| StoreError::failed("clearing an empty hour", &error))
    };
    for table in ["stats_hourly", "stats_kept", "stats_qtypes", "stats_rcodes"] {
        clear(table)?;
    }
    for table in share::LISTS {
        pages.measure(connection, || clear(table))?;
    }
    Ok(())
}

/// Write the bucket of an hour, its lists and its tallies.
fn write_hour(
    connection: &Connection,
    counted: &Counted,
    pages: &mut pages::ListPages,
) -> Result<(), StoreError> {
    let Counted { hour, bucket, .. } = counted;
    // `devices` with `store_clients` off keeps what the bucket holds, as a list of clients
    // does: the rows of the hour may name clients that the switch has turned off since.
    let parts = bucket.breakdown;
    connection
        .execute(
            "INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us, devices,
                  authoritative, forwarded, recursed, local, stale, synthesized, failures,
                  udp, tcp, tls, https, quic, bands, h3, one_in)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?23, ?24, ?25)
             ON CONFLICT (hour) DO UPDATE SET
                 queries = excluded.queries,
                 blocked = excluded.blocked,
                 cached = excluded.cached,
                 failed = excluded.failed,
                 p50_us = excluded.p50_us,
                 p95_us = excluded.p95_us,
                 p99_us = excluded.p99_us,
                 devices = CASE WHEN ?22 THEN excluded.devices ELSE devices END,
                 authoritative = excluded.authoritative,
                 forwarded = excluded.forwarded,
                 recursed = excluded.recursed,
                 local = excluded.local,
                 stale = excluded.stale,
                 synthesized = excluded.synthesized,
                 failures = excluded.failures,
                 udp = excluded.udp,
                 tcp = excluded.tcp,
                 tls = excluded.tls,
                 https = excluded.https,
                 quic = excluded.quic,
                 bands = excluded.bands,
                 h3 = excluded.h3,
                 one_in = excluded.one_in",
            params![
                hour,
                bucket.queries,
                bucket.blocked,
                bucket.cached,
                bucket.failed,
                bucket.p50_us,
                bucket.p95_us,
                bucket.p99_us,
                bucket.devices,
                parts.authoritative,
                parts.forwarded,
                parts.recursed,
                parts.local,
                parts.stale,
                parts.synthesized,
                parts.failures,
                parts.transports.udp,
                parts.transports.tcp,
                parts.transports.tls,
                parts.transports.https,
                parts.transports.quic,
                counted.clients.is_some(),
                bucket.bands.map(|bands| bands.encode()),
                parts.transports.h3,
                bucket.kept.stored(),
            ],
        )
        .map_err(|error| StoreError::failed("writing an hourly bucket", &error))?;
    #[cfg(test)]
    folding_tests::between_writes::run();

    // Each list counts the pages that it takes and gives back.
    if let Some(names) = &counted.names {
        pages.measure(connection, || {
            write_top(connection, *hour, Top::Domains, &names.domains)
        })?;
        pages.measure(connection, || {
            write_blocked(connection, *hour, &names.blocked)
        })?;
    }
    if let Some(list) = &counted.clients {
        pages.measure(connection, || {
            write_top(connection, *hour, Top::Clients, list)
        })?;
    }
    write_tally(connection, *hour, Tally::Types, &counted.types)?;
    write_tally(connection, *hour, Tally::Codes, &counted.codes)
}

/// Rebuild one hour's top list from the rows that `top_of` read.
fn write_top(
    connection: &Connection,
    hour: i64,
    which: Top,
    list: &[Ranked],
) -> Result<(), StoreError> {
    let (table, column) = which.table();

    // Rebuilt, not added to, so folding an hour twice writes the same rows. A key
    // that has left the top list has to go, or it stays for ever at its old count.
    connection
        .execute(
            &format!("DELETE FROM {table} WHERE hour = ?1"),
            params![hour],
        )
        .map_err(|error| StoreError::failed("clearing a top list", &error))?;
    let mut statement = connection
        .prepare(&format!(
            "INSERT INTO {table} (hour, {column}, queries, blocked) VALUES (?1, ?2, ?3, ?4)"
        ))
        .map_err(|error| StoreError::failed("writing a top list", &error))?;
    for ranked in list {
        statement
            .execute(params![hour, ranked.key, ranked.queries, ranked.blocked])
            .map_err(|error| StoreError::failed("writing a top list", &error))?;
    }
    Ok(())
}

/// Rebuild one hour's list of types or of codes from the rows that `tally_of` read. Rebuilt, not
/// added to, as a top list is, so folding an hour twice writes the same rows.
///
/// In place: a key that stays is updated where it is, a key that left is deleted, and a new key is
/// inserted. The current hour is written again at each pass of five minutes, and a delete and an
/// insert of the whole list left a hole of the old rows in each pass of these rowid tables. The
/// holes took about 330 bytes an hour more in the worst case, past the budget of the counts, a 24th
/// of `Retention::COUNTS_PER_DAY` (`budget_tests.rs`).
fn write_tally(
    connection: &Connection,
    hour: i64,
    which: Tally,
    list: &[Tallied],
) -> Result<(), StoreError> {
    const FAILED: &str = "writing the types or codes of an hour";
    let (table, column) = match which {
        Tally::Types => ("stats_qtypes", "qtype"),
        Tally::Codes => ("stats_rcodes", "rcode"),
    };
    let held: Vec<i64> = connection
        .prepare_cached(&format!("SELECT {column} FROM {table} WHERE hour = ?1"))
        .and_then(|mut statement| {
            statement
                .query_map(params![hour], |row| row.get(0))?
                .collect::<Result<_, _>>()
        })
        .map_err(|error| StoreError::failed(FAILED, &error))?;
    let mut gone = connection
        .prepare_cached(&format!(
            "DELETE FROM {table} WHERE hour = ?1 AND {column} = ?2"
        ))
        .map_err(|error| StoreError::failed(FAILED, &error))?;
    for key in held
        .iter()
        .filter(|key| !list.iter().any(|tallied| tallied.key == **key))
    {
        gone.execute(params![hour, key])
            .map_err(|error| StoreError::failed(FAILED, &error))?;
    }
    let mut statement = connection
        .prepare_cached(&format!(
            "INSERT INTO {table} (hour, {column}, queries) VALUES (?1, ?2, ?3)
             ON CONFLICT (hour, {column}) DO UPDATE SET queries = excluded.queries
             WHERE queries <> excluded.queries"
        ))
        .map_err(|error| StoreError::failed(FAILED, &error))?;
    for tallied in list {
        statement
            .execute(params![hour, tallied.key, tallied.queries])
            .map_err(|error| StoreError::failed(FAILED, &error))?;
    }
    Ok(())
}

/// Rebuild one hour's list of blocked names from the rows that `blocked_of` read, the same way.
fn write_blocked(
    connection: &Connection,
    hour: i64,
    list: &[BlockedRanked],
) -> Result<(), StoreError> {
    connection
        .execute("DELETE FROM stats_blocked WHERE hour = ?1", params![hour])
        .map_err(|error| StoreError::failed("clearing the blocked names of an hour", &error))?;
    let mut statement = connection
        .prepare("INSERT INTO stats_blocked (hour, name, blocked) VALUES (?1, ?2, ?3)")
        .map_err(|error| StoreError::failed("writing the blocked names of an hour", &error))?;
    for ranked in list {
        statement
            .execute(params![hour, ranked.key, ranked.blocked])
            .map_err(|error| StoreError::failed("writing the blocked names of an hour", &error))?;
    }
    Ok(())
}

/// Remove buckets past their own retention, [`Retention::stats_max_age`].
///
/// One transaction for every table, so a crash or an error never leaves the lists of an hour whose
/// bucket went, or a bucket whose lists went. A read of the blocked names would otherwise answer
/// the names of an hour that no longer counts.
fn prune_buckets(
    connection: &Connection,
    retention: Retention,
    path: &Path,
) -> Result<usize, StoreError> {
    let age = i64::try_from(retention.stats_max_age.as_millis()).unwrap_or(i64::MAX);
    let cutoff = now_millis().saturating_sub(age);
    if !admit::steps::in_memory() {
        return prune_buckets_before(connection, cutoff);
    }
    // In memory, one hour a step, oldest first, each admitted with the bound of the rows of that
    // hour that it deletes, with a measure before it, and folded in after it: a lower
    // `stats_retention_days` can let many hours go at once.
    let mut removed = 0;
    loop {
        let oldest: Option<i64> = connection
            .query_row(
                "SELECT MIN(hour) FROM (
                     SELECT MIN(hour) AS hour FROM stats_hourly UNION ALL
                     SELECT MIN(hour) FROM stats_kept UNION ALL
                     SELECT MIN(hour) FROM stats_qtypes UNION ALL
                     SELECT MIN(hour) FROM stats_rcodes UNION ALL
                     SELECT MIN(hour) FROM stats_domains UNION ALL
                     SELECT MIN(hour) FROM stats_clients UNION ALL
                     SELECT MIN(hour) FROM stats_blocked)",
                [],
                |row| row.get(0),
            )
            .map_err(|error| {
                StoreError::failed("finding the oldest hour of the buckets", &error)
            })?;
        let Some(hour) = oldest.filter(|&hour| hour < cutoff) else {
            break;
        };
        let bound = fold_bound(connection, &[HourFold::Empty { hour }])?;
        if !admit::steps::may_run_with(connection, path, Some(bound)) {
            break;
        }
        removed += prune_buckets_before(connection, hour.saturating_add(1).min(cutoff))?;
        step_back(connection, path);
    }
    Ok(removed)
}

/// Fold the log of a step into the file and give back its pages, so the next step is measured with
/// the room that this one left. In memory the pages move only after a checkpoint that cut the log,
/// and with a fresh measure that admits the chunk.
fn step_back(connection: &Connection, path: &Path) {
    if admit::steps::in_memory() && admit::steps::may_move_pages(connection, path) {
        let _ = room::incremental_vacuum(connection, admit::writer::budget().pages);
        checkpoint_without_waiting(connection, path);
    }
}

/// [`prune_buckets`] at a cutoff that the caller gives, so a test can choose it. Answers how many
/// rows of every table went.
fn prune_buckets_before(connection: &Connection, cutoff: i64) -> Result<usize, StoreError> {
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting the prune of the buckets", &error))?;
    let removed = prune_tables_before(connection, cutoff).inspect_err(|_| {
        let _ = connection.execute_batch("ROLLBACK");
    })?;
    connection.execute_batch("COMMIT").map_err(|error| {
        let _ = connection.execute_batch("ROLLBACK");
        StoreError::failed("finishing the prune of the buckets", &error)
    })?;
    Ok(removed)
}

/// The deletes of [`prune_buckets_before`], in its transaction. The lists count the pages they
/// give back.
fn prune_tables_before(connection: &Connection, cutoff: i64) -> Result<usize, StoreError> {
    let delete = |table: &str| {
        connection
            .execute(
                &format!("DELETE FROM {table} WHERE hour < ?1"),
                params![cutoff],
            )
            .map_err(|error| StoreError::failed("pruning the buckets", &error))
    };
    let mut removed = 0;
    for table in [
        "stats_hourly",
        "stats_kept",
        "stats_qtypes",
        "stats_rcodes",
        "stats_sampled",
    ] {
        removed += delete(table)?;
    }
    let mut pages = pages::ListPages::begin(connection)?;
    for table in share::LISTS {
        removed += pages.measure(connection, || delete(table))?;
    }
    pages.record(connection)?;
    Ok(removed)
}
