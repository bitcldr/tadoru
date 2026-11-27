//! The reads of the query log: its rows, and the counts and the lists of its hours.

use std::net::IpAddr;
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::StoreError;
use crate::hour::{BlockedRanked, BlockedTop, RankedTop, Tallied, Tally};
use crate::kept::Kept;
use crate::live::Live;
use crate::page::MAX_EXAMINED;
use crate::{
    BlockOrigin, HOUR_MS, Kind, OTHER, PolicyState, Source, StoredRow, Switches, address, codes_of,
    kept, live, mount, now_millis, transport_of,
};
#[cfg(doc)]
use crate::{LIVE_EVERY, LIVE_ROWS, LIVE_WAIT, REMAINDER, TOP_PER_HOUR};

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

/// A read-only view of the query log.
pub struct Reader {
    pub(crate) connection: mount::ReadOnly,
    /// The switches of the writer, so a live read of an hour follows them as the folding does.
    pub(crate) privacy: Arc<Switches>,
    /// What the live read shares with the writer and the other readers of the store.
    pub(crate) live: Arc<Live>,
}

impl Reader {
    /// How long this connection waits for a writer, in milliseconds.
    ///
    /// For the test that holds it to the one every other connection takes. A reader with no
    /// wait answers `database is locked` for the moment a writer truncates the write-ahead
    /// log, which is a 500 from a route that had nothing wrong with it. Found by review.
    #[cfg(test)]
    pub(crate) fn wait_ms(&self) -> i64 {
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
pub(crate) fn dropped_in(connection: &Connection, from: i64, to: i64) -> Result<u64, StoreError> {
    let lost: i64 = connection
        .query_row(
            "SELECT COALESCE(SUM(lost), 0) FROM drops WHERE last_at >= ?1 AND first_at <= ?2",
            params![from, to],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading the dropped rows", &error))?;
    Ok(u64::try_from(lost).unwrap_or(0))
}

/// One row back, or a refusal when it says something this build does not know.
pub(crate) fn read_query_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<StoredRow, StoreError>> {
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
    pub(crate) const fn table(self) -> (&'static str, &'static str) {
        match self {
            Self::Domains => ("stats_domains", "name"),
            Self::Clients => ("stats_clients", "client"),
        }
    }
}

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
    pub(crate) fn hourly_at(
        &self,
        from: i64,
        to: i64,
        now: i64,
    ) -> Result<Vec<Hourly>, StoreError> {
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
    pub(crate) fn top_at(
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
    pub(crate) fn top_blocked_at(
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
    pub(crate) fn totals(
        &self,
        seen: &live::Seen<'_>,
        from: i64,
        to: i64,
    ) -> Result<Totals, StoreError> {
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
pub(crate) struct Totals {
    pub(crate) queries: u64,
    blocked: u64,
    kept: Kept,
}

/// The statement of [`Reader::names_since`] for the list in `table`, keyed by `column`: the hours
/// of a range in the order of the key, past the hours of `?4`, to the first row not keyed `?3`.
pub(crate) fn walk_of_names(table: &str, column: &str) -> String {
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
