//! `telemetry.sqlite`: a row per query answered, and what it costs.
//!
//! The highest-volume writer in the server, holding the data that matters least.
//! That pair decides everything here. It has its own database so a long dashboard
//! read cannot stall a DHCP lease write (ADR-012). It uses `synchronous=NORMAL`,
//! because half a second of a query log is not worth what a flush per batch
//! costs. And the queue in front of it drops rather than waits, because a query
//! log that applies back pressure to the query path has turned a full disk into a
//! DNS outage.
//!
//! One writer, on a thread of its own, with a connection that never leaves it. A
//! `spawn_blocking` per row would spend more on scheduling than on writing.
//! Readers get a second connection, opened read-only.
//!
//! See `docs/03-config-store-and-api/08-state-stores.md` and
//! `docs/03-config-store-and-api/11-query-log.md`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rusqlite::{Connection, params};

use crate::error::StoreError;
use crate::open::{Durability, Migration, open};

/// The file name inside the state root.
pub const FILE: &str = "telemetry.sqlite";

/// How many rows wait in memory before the query path starts dropping them.
///
/// One row is about 200 bytes, so this is a few hundred kilobytes at worst. It is
/// deep enough to absorb a burst and shallow enough that a stalled writer cannot
/// grow into the server's memory.
pub const QUEUE_DEPTH: usize = 4096;

/// How many rows one transaction writes.
pub const BATCH: usize = 256;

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

/// How long a row is kept, and how much disk the rows may take.
///
/// Age alone is not a bound, because a busy network fills a disk in a week. Size
/// alone loses "what happened last month" on a quiet one. The size limit is the
/// one that protects the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    pub max_age: Duration,
    pub max_bytes: u64,
}

/// What the writer may write, which a change can move.
///
/// The pipeline already leaves out what is turned off, and this is the last point
/// before the disk. Both, because a query in flight read the old settings and
/// finishes after the change: without this, a row written a moment after
/// `store_names` was turned off still carries a name, and a redaction that ran in
/// between has been undone. Found by review.
#[derive(Debug)]
pub struct Privacy {
    names: std::sync::atomic::AtomicBool,
    clients: std::sync::atomic::AtomicBool,
}

impl Default for Privacy {
    fn default() -> Self {
        Self {
            names: std::sync::atomic::AtomicBool::new(true),
            clients: std::sync::atomic::AtomicBool::new(true),
        }
    }
}

impl Privacy {
    /// Write these from the next row on.
    pub fn set(&self, names: bool, clients: bool) {
        self.names.store(names, Ordering::Relaxed);
        self.clients.store(clients, Ordering::Relaxed);
    }

    /// Whether a column may be written.
    fn allows(&self, column: Column) -> bool {
        match column {
            Column::Name => self.names.load(Ordering::Relaxed),
            Column::Client => self.clients.load(Ordering::Relaxed),
        }
    }
}

/// The retention the writer is using, which a change can move.
///
/// Two atomics rather than a lock, for the same reason the cache's bounds are:
/// the writer reads them once a pass and a change writes them from another
/// thread, so there is nothing to serialize (`07-hot-reload.md`).
#[derive(Debug)]
pub struct Limits {
    /// Both bounds behind one lock, so a pruning pass gets a pair that was
    /// written together. Two atomics gave one pass an old age and a new size,
    /// which is a configuration that never existed. Found by review.
    ///
    /// A lock is free here: it is read once a pass and written once a change, and
    /// neither is the query path.
    current: std::sync::Mutex<Retention>,
}

impl Limits {
    fn new(retention: Retention) -> Self {
        Self {
            current: std::sync::Mutex::new(retention),
        }
    }

    /// Use these from the next pass on.
    pub fn set(&self, retention: Retention) {
        *self.locked() = retention;
    }

    fn get(&self) -> Retention {
        *self.locked()
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, Retention> {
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
    /// Asked upstream.
    Forwarded,
    /// Answered from this server's own data.
    Local,
    /// Refused by policy, which phase 04 fills in.
    Blocked,
}

impl Source {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Forwarded => "forwarded",
            Self::Local => "local",
            Self::Blocked => "blocked",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            "cache" => Some(Self::Cache),
            "forwarded" => Some(Self::Forwarded),
            "local" => Some(Self::Local),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// One answered query, as it is recorded.
///
/// Owned, because it outlives the query that made it: the query path hands it to
/// a queue and goes back to answering.
///
/// `client` and `name` are `Option` because `12-privacy-levels.md` can leave them
/// out. What is not written cannot leak, so the redaction happens before a row
/// reaches here rather than when it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryRow {
    /// When the query arrived, in milliseconds since the Unix epoch.
    pub at: i64,
    pub client: Option<IpAddr>,
    pub name: Option<String>,
    pub qtype: u16,
    pub rcode: u16,
    pub answers: u32,
    /// How long the client waited, in microseconds.
    pub elapsed_us: u64,
    pub source: Source,
    /// Which upstream answered, when one did.
    pub upstream: Option<String>,
    /// The validation state, from phase 07.
    pub dnssec: Option<String>,
    /// Which client group's policy applied, from phase 04.
    pub block_group: Option<String>,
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
}

impl QueryRow {
    /// A row with everything optional left out, for a caller that fills what it
    /// knows.
    pub fn new(at: i64, qtype: u16, rcode: u16, source: Source) -> Self {
        Self {
            at,
            client: None,
            name: None,
            qtype,
            rcode,
            answers: 0,
            elapsed_us: 0,
            source,
            upstream: None,
            dnssec: None,
            block_group: None,
            block_list: None,
            block_rule: None,
            block_name: None,
            chain: None,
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
        -- What was cleared, when, and by whom. Turning a privacy setting off stops
        -- new rows carrying a value, and an operator can ask for the old ones to be
        -- cleared as well. That is a thing somebody did, so it is written down
        -- (`12-privacy-levels.md`).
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
            -- Who asked. A name from `users.toml`, or the command line.
            who         TEXT    NOT NULL
        ) STRICT;
    ",
    },
];

/// The query log's database.
///
/// Opening it gives the writer thread and the handle the query path holds. The
/// store itself is the reader.
#[derive(Clone, Debug)]
pub struct TelemetryStore {
    path: PathBuf,
    /// What the writer prunes to. Shared, so a configuration change moves it
    /// without a restart (`07-hot-reload.md`).
    limits: Arc<Limits>,
    /// What the writer may write, shared for the same reason.
    privacy: Arc<Privacy>,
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
/// A DNS name is at most 255 bytes (RFC 1035 section 2.3.4), so this is room to
/// spare for the presentation form of one.
pub const MAX_ROW_TEXT: usize = 512;

/// The most the alias chain holds, which is longer because it is several names.
pub const MAX_CHAIN_TEXT: usize = 4096;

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
}

/// What a column holds, for a redaction that clears it.
///
/// An enum and not a column name, so a caller cannot ask this store to write a
/// statement of their own choosing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    /// The name that was asked for.
    Name,
    /// The address that asked.
    Client,
}

impl Column {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Client => "client",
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
/// the only thing that writes this database (`08-state-stores.md`). A second
/// connection writing rows would be a second writer, whatever SQLite allows.
#[derive(Debug)]
enum Work {
    Row(QueryRow),
    /// Clear a column in every row that has it, and say how many changed.
    Redact {
        column: Column,
        who: String,
        at: i64,
        /// Where the answer goes. The caller waits on this, on a blocking thread.
        done: std::sync::mpsc::Sender<Result<usize, StoreError>>,
    },
}

impl QueryLog {
    /// Record one answered query, or count it as dropped.
    ///
    /// Never waits. This is the most important sentence in this file: the log
    /// exists to explain the server, not to stop it.
    pub fn record(&self, mut row: QueryRow) {
        // The queue bounds rows, and this is what makes it bound memory as well.
        // A name is at most 255 bytes on the wire, so an honest row is far inside
        // these; what they stop is a caller handing over something arbitrary and
        // four thousand of those sitting in the queue. Found by review.
        cut(&mut row.name, MAX_ROW_TEXT);
        cut(&mut row.upstream, MAX_ROW_TEXT);
        cut(&mut row.dnssec, MAX_ROW_TEXT);
        cut(&mut row.block_group, MAX_ROW_TEXT);
        cut(&mut row.block_list, MAX_ROW_TEXT);
        cut(&mut row.block_rule, MAX_ROW_TEXT);
        cut(&mut row.block_name, MAX_ROW_TEXT);
        cut(&mut row.chain, MAX_CHAIN_TEXT);

        let at = row.at;
        if self.rows.try_send(Work::Row(row)).is_err() {
            // The row's own moment, so the gap is recorded against the interval
            // it fell in rather than the moment the writer noticed.
            self.dropped.record(at);
            metrics::counter!(names::DROPPED).increment(1);
        }
    }

    /// How many rows have been dropped and not yet written down.
    pub fn dropped(&self) -> u64 {
        self.dropped.total()
    }

    /// Clear a column in every row that carries it, and say how many changed.
    ///
    /// This **waits**, unlike `record`, and it is called from a blocking thread. It
    /// goes through the writer's own queue, so there is still one thing writing
    /// this database. Turning a privacy setting off stops new rows carrying a
    /// value; this is what an operator asks for when they want the old ones gone
    /// too (`12-privacy-levels.md`).
    ///
    /// `who` goes into the record of the redaction, because clearing a column is a
    /// thing somebody did.
    pub fn redact(&self, column: Column, who: &str, at: i64) -> Result<usize, StoreError> {
        let (done, answer) = std::sync::mpsc::channel();
        self.rows
            .send(Work::Redact {
                column,
                who: who.to_string(),
                at,
                done,
            })
            .map_err(|_| StoreError::failed("asking for a redaction", &Gone))?;
        answer
            .recv()
            .map_err(|_| StoreError::failed("waiting for a redaction", &Gone))?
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
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl TelemetryStore {
    /// Open the database, start the writer, and hand back both ends.
    ///
    /// A caller that cannot open this runs without a query log
    /// (`08-state-stores.md`): losing the log is not worth losing DNS.
    pub fn open(state_root: &Path, retention: Retention) -> Result<Telemetry, StoreError> {
        let path = state_root.join(FILE);
        let connection = open(&path, Durability::Relaxed, MIGRATIONS)?;

        let (rows, waiting) = std::sync::mpsc::sync_channel(QUEUE_DEPTH);
        let dropped = Arc::new(Dropped::default());
        let counted = Arc::clone(&dropped);
        let written_to = path.clone();
        let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let told_to_stop = Arc::clone(&stopping);
        let limits = Arc::new(Limits::new(retention));
        let held_by_the_writer = Arc::clone(&limits);
        let privacy = Arc::new(Privacy::default());
        let switches = Arc::clone(&privacy);

        let thread = std::thread::Builder::new()
            .name("query-log".into())
            .spawn(move || {
                write_rows(
                    connection,
                    &waiting,
                    &counted,
                    &held_by_the_writer,
                    &switches,
                    &written_to,
                    &told_to_stop,
                );
            })
            .map_err(|error| StoreError::unopenable(&path, &error))?;

        Ok(Telemetry {
            log: QueryLog { rows, dropped },
            store: Self {
                path,
                limits: Arc::clone(&limits),
                privacy: Arc::clone(&privacy),
            },
            writer: Writer {
                thread: Some(thread),
                stopping,
            },
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Keep rows to these bounds from the next pass on, and write these columns
    /// from the next row on.
    ///
    /// The switches are here as well as in the pipeline on purpose. The pipeline
    /// leaves out what is turned off as it makes the row, and this is the last point
    /// before the disk, which is where a query that read the old settings and
    /// finished after the change is caught (`12-privacy-levels.md`).
    pub fn reload(&self, retention: Retention, store_names: bool, store_clients: bool) {
        self.limits.set(retention);
        self.privacy.set(store_names, store_clients);
    }

    /// What the writer is pruning to now.
    pub fn retention(&self) -> Retention {
        self.limits.get()
    }

    /// How many rows still carry a column's value.
    ///
    /// What the API says when a privacy setting is turned off: the change stops new
    /// rows carrying it, and this is how many old ones still do
    /// (`12-privacy-levels.md`). A count over an index, on the reader's connection.
    pub fn carrying(&self, column: Column) -> Result<u64, StoreError> {
        let statement = match column {
            Column::Name => "SELECT COUNT(*) FROM queries WHERE name IS NOT NULL",
            Column::Client => "SELECT COUNT(*) FROM queries WHERE client IS NOT NULL",
        };
        let reader = self.reader()?;
        reader
            .connection
            .query_row(statement, [], |row| row.get::<_, i64>(0))
            .map(|count| u64::try_from(count).unwrap_or(0))
            .map_err(|error| StoreError::failed("counting what is stored", &error))
    }

    /// A read-only connection, for a query that takes a while.
    ///
    /// Its own connection, and read-only so that a reader cannot write however
    /// the statement is spelled. A month of history is a slow query and it must
    /// not stall ingestion.
    pub fn reader(&self) -> Result<Reader, StoreError> {
        let connection = Connection::open_with_flags(
            &self.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|error| StoreError::unopenable(&self.path, &error))?;
        Ok(Reader { connection })
    }
}

/// A read-only view of the query log.
pub struct Reader {
    connection: Connection,
}

/// What a range query answered, and whether it is the whole answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answered {
    pub rows: Vec<QueryRow>,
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

        // Two statements rather than one with a null test, so the client index is
        // used when there is a client and the time index when there is not.
        match client {
            Some(address) => {
                let mut statement = self
                    .connection
                    .prepare(
                        "SELECT at, client, name, qtype, rcode, answers, elapsed_us, source,
                                upstream, dnssec, block_group, block_list, block_rule,
                                block_name, chain
                         FROM queries
                         WHERE client = ?1 AND at >= ?2 AND at <= ?3
                         ORDER BY at DESC, rowid DESC LIMIT ?4",
                    )
                    .map_err(|error| StoreError::failed("reading the query log", &error))?;
                let found = statement
                    .query_map(
                        params![address.to_string(), from, to, limit],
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
                                block_name, chain
                         FROM queries
                         WHERE at >= ?1 AND at <= ?2
                         ORDER BY at DESC, rowid DESC LIMIT ?3",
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

        let dropped_in_range: i64 = self
            .connection
            .query_row(
                // Any gap that overlaps the interval asked about, because a gap
                // spans time and a row is a moment.
                "SELECT COALESCE(SUM(lost), 0) FROM drops
                 WHERE last_at >= ?1 AND first_at <= ?2",
                params![from, to],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading the dropped rows", &error))?;

        // A read changed nothing, so ending it either way is the same thing.
        drop(snapshot);

        Ok(Answered {
            rows,
            dropped_in_range: u64::try_from(dropped_in_range).unwrap_or(0),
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

/// The writer thread: batch, write, prune, repeat.
///
/// It owns the connection for its whole life, which is what makes "one writer"
/// true by construction rather than by agreement.
fn write_rows(
    connection: Connection,
    waiting: &std::sync::mpsc::Receiver<Work>,
    dropped: &Arc<Dropped>,
    retention: &Arc<Limits>,
    privacy: &Arc<Privacy>,
    path: &Path,
    stopping: &Arc<std::sync::atomic::AtomicBool>,
) {
    let mut batch = Vec::with_capacity(BATCH);
    let mut last_prune = Instant::now();
    let mut over_the_limit = false;

    loop {
        let deadline = Instant::now() + BATCH_WAIT;
        let mut open = true;

        // Fill the batch until it is full or the wait is spent. `recv_timeout`
        // rather than `recv`, so a quiet server still writes what it has.
        while batch.len() < BATCH {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match waiting.recv_timeout(left) {
                Ok(Work::Row(row)) => batch.push(row),
                // The batch first, so a redaction never runs before rows that were
                // recorded ahead of it and would then keep the value.
                Ok(work @ Work::Redact { .. }) => {
                    write_and_clear(&connection, &mut batch, dropped, privacy);
                    do_work(&connection, work);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    open = false;
                    break;
                }
            }
        }

        write_and_clear(&connection, &mut batch, dropped, privacy);

        // Whatever the query path dropped since the last pass, written down once
        // rather than per row: the row that was dropped is gone, and what a reader
        // needs is that this interval has a hole in it and how big.
        if let Some(window) = dropped.take()
            && let Err(error) = record_drops(&connection, window)
        {
            // Put it back, so the next pass tries again rather than losing the
            // fact that rows were lost.
            tracing::warn!(%error, lost = window.lost, "could not record dropped rows");
            dropped.put_back(window);
        }

        // Every pass while there is still too much, rather than once a minute.
        // One pass removes a bounded number of rows, so a busy server that is over
        // the limit needs several, and waiting a minute between them means never
        // catching up. Found by review.
        if last_prune.elapsed() >= PRUNE_EVERY || over_the_limit {
            over_the_limit = prune(&connection, retention.get(), path);
            last_prune = Instant::now();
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
            drain(&connection, waiting, dropped, privacy);
            return;
        }

        if !open {
            // The queue is closed and drained. Everything above ran one last
            // time, so what was in flight is on disk.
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
    privacy: &Privacy,
) {
    if batch.is_empty() {
        return;
    }
    let count = batch.len();
    match write_batch(connection, batch, privacy) {
        Ok(()) => metrics::counter!(names::ROWS).increment(count as u64),
        Err(error) => {
            tracing::error!(%error, rows = count, "could not write query log rows");
            metrics::counter!(names::DROPPED).increment(count as u64);
            // Recorded against the interval the rows were about, which is what a
            // reader asking about that interval needs to know.
            for row in batch.iter() {
                dropped.record(row.at);
            }
        }
    }
    batch.clear();
}

/// Do one piece of work that is not a row.
fn do_work(connection: &Connection, work: Work) {
    let Work::Redact {
        column,
        who,
        at,
        done,
    } = work
    else {
        return;
    };
    let answer = redact_column(connection, column, &who, at);
    match &answer {
        Ok(rows) => tracing::warn!(
            column = column.label(),
            rows,
            %who,
            "cleared a column in the query log"
        ),
        Err(error) => tracing::error!(%error, column = column.label(), "could not clear a column"),
    }
    // A caller that gave up is not an error: the work is done either way, and the
    // record of it is in the database.
    let _ = done.send(answer);
}

/// Clear one column in every row that has it, and write down that it happened.
fn redact_column(
    connection: &Connection,
    column: Column,
    who: &str,
    at: i64,
) -> Result<usize, StoreError> {
    // One transaction, so the rows and the record of the redaction cannot disagree
    // about whether it happened.
    let statement = match column {
        Column::Name => "UPDATE queries SET name = NULL WHERE name IS NOT NULL",
        Column::Client => "UPDATE queries SET client = NULL WHERE client IS NOT NULL",
    };
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting a redaction", &error))?;
    let cleared = match connection.execute(statement, []) {
        Ok(cleared) => cleared,
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(StoreError::failed("clearing a column", &error));
        }
    };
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

/// Write what is on the queue now, and stop when it is empty.
///
/// For the shutdown path. A bounded number of passes, because a sender that keeps
/// sending must not be able to hold the process open: past that, what is left is
/// counted as dropped, which is what the counter is for.
fn drain(
    connection: &Connection,
    waiting: &std::sync::mpsc::Receiver<Work>,
    dropped: &Arc<Dropped>,
    privacy: &Privacy,
) {
    for _ in 0..DRAIN_PASSES {
        let mut batch = Vec::with_capacity(BATCH);
        // Counted by what this took off the queue, not by what went into the batch.
        // A redaction adds nothing to the batch, so counting the batch let a stream
        // of them hold this loop open and the shutdown with it. Found by review.
        let mut handled = 0;
        while handled < BATCH {
            handled += 1;
            match waiting.try_recv() {
                Ok(Work::Row(row)) => batch.push(row),
                // A redaction asked for as the server stops is still done, because
                // somebody asking for a value to go does not mean "unless you are
                // busy".
                Ok(work @ Work::Redact { .. }) => {
                    write_and_clear(connection, &mut batch, dropped, privacy);
                    do_work(connection, work);
                }
                Err(_) => break,
            }
        }
        if batch.is_empty() {
            return;
        }

        let count = batch.len();
        match write_batch(connection, &batch, privacy) {
            Ok(()) => metrics::counter!(names::ROWS).increment(count as u64),
            Err(error) => {
                tracing::error!(%error, rows = count, "could not write query log rows at shutdown");
                metrics::counter!(names::DROPPED).increment(count as u64);
                for row in &batch {
                    dropped.record(row.at);
                }
            }
        }
    }
}

/// How many batches a shutdown writes at most.
///
/// The queue holds `QUEUE_DEPTH` rows, so this is room for all of them and a few
/// that arrive while it is being emptied.
const DRAIN_PASSES: usize = QUEUE_DEPTH / BATCH + 4;

/// One batch, in one transaction.
fn write_batch(
    connection: &Connection,
    rows: &[QueryRow],
    privacy: &Privacy,
) -> Result<(), StoreError> {
    let write = |connection: &Connection| -> rusqlite::Result<()> {
        let mut statement = connection.prepare_cached(
            "INSERT INTO queries
                 (at, client, name, qtype, rcode, answers, elapsed_us, source,
                  upstream, dnssec, block_group, block_list, block_rule, block_name, chain)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        for row in rows {
            // The last point before the disk. A query that read the old settings
            // and finished after the change reaches here with a value the operator
            // has turned off, and this is where it goes. Found by review.
            statement.execute(params![
                row.at,
                row.client
                    .filter(|_| privacy.allows(Column::Client))
                    .map(|address| address.to_string()),
                row.name.as_deref().filter(|_| privacy.allows(Column::Name)),
                row.qtype,
                row.rcode,
                row.answers,
                // A microsecond count past what SQLite holds is not a real
                // measurement, and saturating keeps the row rather than losing it.
                i64::try_from(row.elapsed_us).unwrap_or(i64::MAX),
                row.source.label(),
                row.upstream,
                row.dnssec,
                row.block_group,
                row.block_list,
                row.block_rule,
                row.block_name,
                row.chain,
            ])?;
        }
        Ok(())
    };

    connection
        .execute_batch("BEGIN")
        .map_err(|error| StoreError::failed("starting a query log batch", &error))?;
    match write(connection) {
        Ok(()) => connection
            .execute_batch("COMMIT")
            .map_err(|error| StoreError::failed("writing a query log batch", &error)),
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            Err(StoreError::failed("writing a query log batch", &error))
        }
    }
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

/// Remove what is past the limits, oldest first.
fn prune(connection: &Connection, retention: Retention, path: &Path) -> bool {
    let cutoff = now_millis()
        .saturating_sub(i64::try_from(retention.max_age.as_millis()).unwrap_or(i64::MAX));

    // Bounded per pass, both of them. The writer takes nothing off the queue
    // while it is deleting, so an unbounded delete on a database with a month of
    // rows in it is a stall the queue pays for. What is left goes on the next
    // pass, one minute later. Found by review.
    if let Err(error) = connection.execute(
        "DELETE FROM queries WHERE rowid IN
             (SELECT rowid FROM queries WHERE at < ?1 LIMIT ?2)",
        params![cutoff, PRUNE_ROWS],
    ) {
        tracing::warn!(%error, "could not prune the query log by age");
    }
    if let Err(error) = connection.execute(
        "DELETE FROM drops WHERE rowid IN
             (SELECT rowid FROM drops WHERE last_at < ?1 LIMIT ?2)",
        params![cutoff, PRUNE_ROWS],
    ) {
        tracing::warn!(%error, "could not prune the dropped rows");
    }

    // By size, oldest first, and bounded the same way.
    //
    // Queries first, and the gap records only when there are no queries left to
    // remove. They are two tables with two clocks, and deleting from both at once
    // threw away recent gaps while old queries stayed, which leaves an interval
    // that has a hole in it looking complete. Found by review.
    let mut removed_total = 0;
    while live_bytes(connection, path) > retention.max_bytes && removed_total < PRUNE_ROWS {
        let mut removed = connection
            .execute(
                "DELETE FROM queries WHERE rowid IN
                     (SELECT rowid FROM queries ORDER BY at LIMIT 1000)",
                [],
            )
            .unwrap_or(0);
        if removed == 0 {
            removed = connection
                .execute(
                    "DELETE FROM drops WHERE rowid IN
                         (SELECT rowid FROM drops ORDER BY last_at LIMIT 1000)",
                    [],
                )
                .unwrap_or(0);
        }
        if removed == 0 {
            break;
        }
        removed_total += i64::try_from(removed).unwrap_or(0);

        // Pages a deletion freed, back to the filesystem. This is what
        // `auto_vacuum = INCREMENTAL` at creation is for (`open.rs`), and it is
        // bounded, unlike the rewrite below.
        let _ = connection.pragma_update(None, "incremental_vacuum", 1024);
        // The log holds every deletion until it is folded back in, so a big prune
        // without this trades table space for log space. A reader holding a
        // snapshot stops it, and then the log stays until that reader finishes.
        checkpoint(connection);
    }

    // Space back to the filesystem, but only when there is a lot of it. A file
    // that stopped growing is doing what the limit asks, and reusing free pages
    // costs nothing. What is worth a rewrite is a file that is mostly holes,
    // which is what lowering the limit leaves behind. `VACUUM` rewrites the
    // database and needs room for a second copy while it runs, so it is not
    // something to do every minute.
    if mostly_free(connection) {
        if let Err(error) = connection.execute_batch("VACUUM") {
            tracing::warn!(%error, "could not give the query log's free space back");
        }
        checkpoint(connection);
    }

    #[allow(clippy::cast_precision_loss)]
    metrics::gauge!(names::BYTES).set(file_bytes(path) as f64);

    live_bytes(connection, path) > retention.max_bytes
}

/// Fold the write-ahead log back into the database.
///
/// A reader holding a snapshot stops this, and the log then stays until that
/// reader finishes. The result says so, and it is logged rather than dropped: a
/// size limit that a long reader can defeat is worth a line in the log. Found by
/// review.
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

/// How many rows one pruning pass removes at most.
///
/// The writer is not taking rows off the queue while it prunes, so this is what
/// bounds that stall. What is left goes on the next pass.
const PRUNE_ROWS: i64 = 20_000;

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

/// What the write-ahead log takes right now.
fn wal_bytes(path: &Path) -> u64 {
    let mut beside = path.as_os_str().to_os_string();
    beside.push("-wal");
    std::fs::metadata(std::path::Path::new(&beside)).map_or(0, |metadata| metadata.len())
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
fn read_query_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<QueryRow, StoreError>> {
    let at: i64 = row.get(0)?;
    let client: Option<String> = row.get(1)?;
    let label: String = row.get(7)?;
    let Some(source) = Source::from_label(&label) else {
        return Ok(Err(StoreError::unreadable(
            "queries",
            at.to_string(),
            format!("a source this build does not know: {label}"),
        )));
    };
    Ok(Ok(QueryRow {
        at,
        // An address a newer build wrote in a shape this one cannot parse is left
        // out rather than refused: the row is a log line, and losing one field of
        // it beats losing the interval.
        client: client.and_then(|text| text.parse().ok()),
        name: row.get(2)?,
        qtype: row.get(3)?,
        rcode: row.get(4)?,
        answers: row.get(5)?,
        elapsed_us: u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
        source,
        upstream: row.get(8)?,
        dnssec: row.get(9)?,
        block_group: row.get(10)?,
        block_list: row.get(11)?,
        block_rule: row.get(12)?,
        block_name: row.get(13)?,
        chain: row.get(14)?,
    }))
}

/// The metric names this store publishes.
///
/// Here rather than in `pipeline::telemetry`, because `state` does not depend on
/// `pipeline` and must not. They follow the same rule that module states, and the
/// test below holds them to it.
pub mod names {
    /// Rows written to the query log.
    pub const ROWS: &str = "dns_querylog_rows_total";
    /// Rows the query path could not queue, or the writer could not write.
    pub const DROPPED: &str = "dns_querylog_dropped_total";
    /// How much disk the query log takes.
    pub const BYTES: &str = "dns_querylog_bytes";
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn row(at: i64, client: &str, name: &str) -> QueryRow {
        QueryRow {
            client: Some(client.parse().unwrap()),
            name: Some(name.to_string()),
            answers: 1,
            elapsed_us: 1234,
            ..QueryRow::new(at, 1, 0, Source::Forwarded)
        }
    }

    /// Wait for the writer to have written this many rows, or give up.
    ///
    /// The writer is a thread on its own clock, so a test either waits for it or
    /// races it. Bounded, so a failure is a failed test rather than a hang.
    fn wait_for_rows(reader: &Reader, count: u64) {
        let stop = Instant::now() + Duration::from_secs(10);
        while Instant::now() < stop {
            if reader.count().unwrap_or(0) >= count {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("waited ten seconds for {count} rows");
    }

    #[test]
    fn a_recorded_query_is_written_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();

        telemetry
            .log
            .record(row(1_000, "192.0.2.10", "example.com"));
        let reader = telemetry.store.reader().unwrap();
        wait_for_rows(&reader, 1);

        let answered = reader.between(0, 2_000, None, 10).unwrap();
        assert_eq!(answered.rows.len(), 1);
        assert_eq!(answered.rows[0].name.as_deref(), Some("example.com"));
        assert_eq!(answered.rows[0].source, Source::Forwarded);
        assert_eq!(answered.dropped_in_range, 0);
    }

    /// The question this log exists for: everything one client asked between two
    /// moments.
    #[test]
    fn one_clients_queries_come_back_in_a_range() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();

        telemetry
            .log
            .record(row(1_000, "192.0.2.10", "one.example"));
        telemetry
            .log
            .record(row(2_000, "192.0.2.11", "two.example"));
        telemetry
            .log
            .record(row(3_000, "192.0.2.10", "three.example"));
        let reader = telemetry.store.reader().unwrap();
        wait_for_rows(&reader, 3);

        let mine = reader
            .between(0, 4_000, Some("192.0.2.10".parse().unwrap()), 10)
            .unwrap();
        let names: Vec<String> = mine
            .rows
            .iter()
            .filter_map(|row| row.name.clone())
            .collect();
        assert_eq!(names, ["three.example", "one.example"], "newest first");

        let narrow = reader
            .between(2_500, 4_000, Some("192.0.2.10".parse().unwrap()), 10)
            .unwrap();
        assert_eq!(narrow.rows.len(), 1);
    }

    /// A full queue drops rather than waits, and says how many.
    ///
    /// The writer is held off by a reader that never returns, which is the only
    /// way to fill the queue on purpose. What matters is that `record` returned
    /// every time.
    #[test]
    fn a_full_queue_drops_rather_than_waiting() {
        let (rows, waiting) = std::sync::mpsc::sync_channel(2);
        let log = QueryLog {
            rows,
            dropped: Arc::new(Dropped::default()),
        };

        for at in 0..100 {
            log.record(row(at, "192.0.2.10", "flood.example"));
        }

        assert!(log.dropped() >= 90, "it dropped {}", log.dropped());
        // And the two that fit are still there to be written.
        assert!(waiting.try_recv().is_ok());
    }

    /// A range that overlaps dropped rows says so, because an answer that looks
    /// complete and is not is worse than one that admits the gap.
    #[test]
    fn a_range_with_drops_reports_them() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();

        // What a full queue leaves behind: the counter moved, and the writer
        // writes that down on its next pass.
        for _ in 0..17 {
            telemetry.log.dropped.record(1_000);
        }
        telemetry
            .log
            .record(row(now_millis(), "192.0.2.10", "after.example"));

        let reader = telemetry.store.reader().unwrap();
        wait_for_rows(&reader, 1);
        let stop = Instant::now() + Duration::from_secs(10);
        let mut answered = reader.between(0, i64::MAX, None, 10).unwrap();
        while answered.dropped_in_range == 0 && Instant::now() < stop {
            std::thread::sleep(Duration::from_millis(20));
            answered = reader.between(0, i64::MAX, None, 10).unwrap();
        }
        assert_eq!(answered.dropped_in_range, 17);
    }

    /// Rows past the age limit go, oldest first.
    #[test]
    fn retention_by_age_removes_the_oldest() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(
            dir.path(),
            Retention {
                max_age: Duration::from_secs(60),
                ..Retention::default()
            },
        )
        .unwrap();

        let now = now_millis();
        telemetry
            .log
            .record(row(now - 120_000, "192.0.2.10", "old.example"));
        telemetry.log.record(row(now, "192.0.2.10", "new.example"));
        let reader = telemetry.store.reader().unwrap();
        wait_for_rows(&reader, 2);

        // Pruning is on a timer, so this asks for it directly rather than waiting
        // a minute. What it proves is the rule, not the timer.
        {
            let connection = open(&telemetry.store.path, Durability::Relaxed, MIGRATIONS).unwrap();
            prune(
                &connection,
                Retention {
                    max_age: Duration::from_secs(60),
                    ..Retention::default()
                },
                &telemetry.store.path,
            );
        }

        let left = reader.between(0, i64::MAX, None, 10).unwrap();
        let names: Vec<String> = left
            .rows
            .iter()
            .filter_map(|row| row.name.clone())
            .collect();
        assert_eq!(names, ["new.example"], "the old row was kept or both went");
    }

    /// A gap is recorded against the interval it fell in, not the moment the
    /// writer noticed it.
    ///
    /// A range over the drop's own time must say it is incomplete, and a range
    /// after it must not. Found by review: the first version timestamped the
    /// bookkeeping.
    #[test]
    fn a_gap_belongs_to_the_interval_it_fell_in() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();

        // Dropped at a moment long past, which is nothing like now.
        telemetry.log.dropped.record(1_000);
        telemetry.log.dropped.record(1_500);
        telemetry
            .log
            .record(row(now_millis(), "192.0.2.10", "after.example"));

        let reader = telemetry.store.reader().unwrap();
        wait_for_rows(&reader, 1);
        let stop = Instant::now() + Duration::from_secs(10);
        let mut inside = reader.between(900, 1_600, None, 10).unwrap();
        while inside.dropped_in_range == 0 && Instant::now() < stop {
            std::thread::sleep(Duration::from_millis(20));
            inside = reader.between(900, 1_600, None, 10).unwrap();
        }
        assert_eq!(
            inside.dropped_in_range, 2,
            "the gap is not where it happened"
        );

        let elsewhere = reader.between(5_000, 9_000, None, 10).unwrap();
        assert_eq!(
            elsewhere.dropped_in_range, 0,
            "an interval with no drops in it was reported as incomplete"
        );
    }

    /// Rows in the queue when the last sender goes are written, not lost.
    ///
    /// Dropping the handles is what a shutdown is, and a shutdown that threw away
    /// what was queued would lose the last half second of every run.
    #[test]
    fn what_is_queued_at_shutdown_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = {
            let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
            for at in 0..50 {
                telemetry
                    .log
                    .record(row(1_000 + at, "192.0.2.10", "closing.example"));
            }
            let path = telemetry.store.path().to_path_buf();
            // The log goes first, which closes the queue, and then the writer is
            // joined by its own `Drop`.
            drop(telemetry.log);
            drop(telemetry.writer);
            path
        };

        let store = TelemetryStore {
            path,
            limits: Arc::new(Limits::new(Retention::default())),
            privacy: Arc::new(Privacy::default()),
        };
        let reader = store.reader().unwrap();
        assert_eq!(reader.count().unwrap(), 50, "rows in flight were lost");
    }

    /// Rows past the size limit go, oldest first, and the file comes back inside
    /// it. This is the limit that protects the machine.
    #[test]
    fn retention_by_size_brings_the_file_back_inside_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        // Small enough that a few thousand rows pass it, and above what an empty
        // database with its indexes already costs.
        let limit = Retention {
            max_bytes: 200 * 1024,
            ..Retention::default()
        };
        let telemetry = TelemetryStore::open(dir.path(), limit).unwrap();

        // Fewer rows than the queue is deep, so none is dropped, and a long name
        // in each so the file passes the limit anyway.
        let name = format!("{}.filling.example", "a".repeat(200));
        let now = now_millis();
        for n in 0..3_000 {
            telemetry
                .log
                .record(row(now - i64::from(n), "192.0.2.10", &name));
        }
        let reader = telemetry.store.reader().unwrap();
        wait_for_rows(&reader, 3_000);
        let before = reader.count().unwrap();

        // The writer goes first, so what follows is the only connection open.
        // Pruning is the writer's job in production and it runs on a timer; this
        // asks for it directly, because a test that waited a minute would be
        // testing the timer.
        let path = telemetry.store.path().to_path_buf();
        drop(reader);
        drop(telemetry.log);
        drop(telemetry.writer);

        let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
        assert!(
            live_bytes(&connection, &path) > limit.max_bytes,
            "the test did not fill the database: {} bytes",
            live_bytes(&connection, &path)
        );
        prune(&connection, limit, &path);

        assert!(
            live_bytes(&connection, &path) <= limit.max_bytes,
            "{} bytes of data, over a limit of {}",
            live_bytes(&connection, &path),
            limit.max_bytes
        );

        let left: i64 = connection
            .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
            .unwrap();
        assert!(
            u64::try_from(left).unwrap_or(0) < before,
            "nothing was pruned"
        );

        // Oldest first: what is left is the newest, so the oldest timestamp that
        // remains is above the oldest that was written.
        if left > 0 {
            let oldest: i64 = connection
                .query_row("SELECT MIN(at) FROM queries", [], |row| row.get(0))
                .unwrap();
            assert!(oldest > now - 3_000, "it pruned the newest rows");
        }
    }

    /// A reader cannot write, however the statement is spelled.
    #[test]
    fn the_reading_connection_is_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
        let reader = telemetry.store.reader().unwrap();

        let refused = reader
            .connection
            .execute("DELETE FROM queries", [])
            .expect_err("a read-only connection cannot write");
        assert!(refused.to_string().contains("read"), "{refused}");
    }

    /// A source this build does not know is a refusal rather than a guess.
    #[test]
    fn a_source_this_build_does_not_know_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
        {
            let connection = open(&telemetry.store.path, Durability::Relaxed, MIGRATIONS).unwrap();
            connection
                .execute(
                    "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
                     VALUES (1000, 1, 0, 0, 0, 'from-the-future')",
                    [],
                )
                .unwrap();
        }

        let reader = telemetry.store.reader().unwrap();
        let error = reader
            .between(0, 2_000, None, 10)
            .expect_err("the source is unknown");
        assert!(error.to_string().contains("from-the-future"), "{error}");
    }

    /// The names follow the rule `pipeline::telemetry` sets, which this crate
    /// cannot depend on and must not contradict.
    #[test]
    fn every_metric_name_follows_the_convention() {
        for name in [names::ROWS, names::DROPPED, names::BYTES] {
            assert!(name.starts_with("dns_"), "{name} lacks the prefix");
            assert!(
                name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{name} is not lowercase with underscores"
            );
        }
        assert!(names::ROWS.ends_with("_total"), "a counter says so");
        assert!(names::DROPPED.ends_with("_total"), "a counter says so");
        assert!(!names::BYTES.ends_with("_total"), "a gauge does not");
    }

    /// A shutdown writes everything on the queue, not one batch of it. A queue
    /// holding more than a batch used to lose the rest.
    #[test]
    fn stopping_writes_the_whole_queue() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();

        // More than one batch, and fewer than the queue holds.
        let rows = BATCH * 3;
        for n in 0..rows {
            telemetry.log.record(QueryRow::new(
                1000 + i64::try_from(n).unwrap_or(0),
                1,
                0,
                Source::Cache,
            ));
        }
        drop(telemetry.writer);

        let written = telemetry
            .store
            .reader()
            .unwrap()
            .between(0, i64::MAX, None, rows * 2)
            .unwrap();
        assert_eq!(written.rows.len(), rows, "the shutdown lost rows");
        assert_eq!(written.dropped_in_range, 0);
    }

    /// Two rows written in one millisecond come back in a fixed order, so a caller
    /// paging through a range sees each of them once.
    #[test]
    fn rows_in_one_millisecond_have_an_order() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
        for name in ["first", "second", "third"] {
            telemetry.log.record(QueryRow {
                name: Some(name.to_string()),
                ..QueryRow::new(1000, 1, 0, Source::Cache)
            });
        }
        drop(telemetry.writer);

        let reader = telemetry.store.reader().unwrap();
        let all = reader.between(0, i64::MAX, None, 10).unwrap().rows;
        assert_eq!(all.len(), 3);

        // The same question twice gives the same order, and a page of one is the
        // first of that order.
        let again = reader.between(0, i64::MAX, None, 10).unwrap().rows;
        assert_eq!(
            all.iter().map(|row| row.name.clone()).collect::<Vec<_>>(),
            again.iter().map(|row| row.name.clone()).collect::<Vec<_>>()
        );
        let page = reader.between(0, i64::MAX, None, 1).unwrap().rows;
        assert_eq!(page.first().and_then(|row| row.name.clone()), all[0].name);
    }

    /// A change to the retention takes effect without a restart, and a pass reads
    /// both bounds as they were written together.
    #[test]
    fn the_retention_can_be_changed_while_running() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
        assert_eq!(telemetry.store.retention(), Retention::default());

        let tighter = Retention {
            max_age: Duration::from_secs(60),
            max_bytes: 1024,
        };
        telemetry.store.reload(tighter, true, true);
        assert_eq!(telemetry.store.retention(), tighter);
    }

    /// A redaction clears the column in the rows already written, leaves the rows,
    /// and writes down that it happened.
    #[test]
    fn a_redaction_clears_a_column_and_keeps_the_rows() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
        for at in [1000, 2000] {
            telemetry.log.record(QueryRow {
                name: Some(String::from("example.test.")),
                client: Some(std::net::IpAddr::from([192, 0, 2, 9])),
                answers: 1,
                ..QueryRow::new(at, 1, 0, Source::Cache)
            });
        }

        assert_eq!(
            telemetry.log.redact(Column::Name, "alice", 3000).unwrap(),
            2
        );
        assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 0);
        // The client is a separate decision, so it is untouched.
        assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 2);

        let rows = telemetry
            .store
            .reader()
            .unwrap()
            .between(0, i64::MAX, None, 10)
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 2, "a redaction removed rows");
        assert!(rows.iter().all(|row| row.name.is_none()));
        assert!(rows.iter().all(|row| row.answers == 1));

        // And a second redaction has nothing left to clear.
        assert_eq!(
            telemetry.log.redact(Column::Name, "alice", 4000).unwrap(),
            0
        );
    }

    /// A redaction runs after the rows recorded before it, so a row on the queue
    /// does not survive with its value.
    #[test]
    fn a_row_on_the_queue_is_redacted_too() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
        telemetry.log.record(QueryRow {
            name: Some(String::from("example.test.")),
            ..QueryRow::new(1000, 1, 0, Source::Cache)
        });
        // No wait between the two: the row is still on the queue.
        assert_eq!(
            telemetry.log.redact(Column::Name, "alice", 2000).unwrap(),
            1
        );
        assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 0);
    }

    /// A column label this build does not know is refused rather than guessed at.
    #[test]
    fn a_column_this_build_does_not_know_is_refused() {
        assert_eq!(Column::from_label("name"), Some(Column::Name));
        assert_eq!(Column::from_label("client"), Some(Column::Client));
        assert_eq!(Column::from_label("qtype"), None);
        assert_eq!(Column::from_label(""), None);
    }

    /// A row written after a setting is turned off carries nothing, even when the
    /// row itself was made with the value. That is the query in flight when the
    /// change applied.
    #[test]
    fn a_row_made_before_the_change_is_written_without_it() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();

        // Names off, then a row that still carries one.
        telemetry.store.reload(Retention::default(), false, true);
        telemetry.log.record(QueryRow {
            name: Some(String::from("example.test.")),
            client: Some(std::net::IpAddr::from([192, 0, 2, 9])),
            ..QueryRow::new(1000, 1, 0, Source::Cache)
        });
        drop(telemetry.writer);

        let rows = telemetry
            .store
            .reader()
            .unwrap()
            .between(0, i64::MAX, None, 10)
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1, "the row went as well as the name");
        assert_eq!(
            rows[0].name, None,
            "a name was written after names went off"
        );
        // The client is a separate switch, and it was left on.
        assert!(rows[0].client.is_some());
    }

    /// The redaction is written down: when, which column, how many rows, and who
    /// asked. In the same transaction as the clearing, so the two cannot disagree.
    #[test]
    fn a_redaction_is_written_down() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
        telemetry.log.record(QueryRow {
            client: Some(std::net::IpAddr::from([192, 0, 2, 9])),
            ..QueryRow::new(1000, 1, 0, Source::Cache)
        });
        telemetry.log.redact(Column::Client, "alice", 5000).unwrap();
        drop(telemetry.writer);

        let reader = telemetry.store.reader().unwrap();
        let (at, column, rows, who): (i64, String, i64, String) = reader
            .connection
            .query_row(
                "SELECT at, column_name, rows, who FROM redactions",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            (at, column.as_str(), rows, who.as_str()),
            (5000, "client", 1, "alice")
        );
    }
}
