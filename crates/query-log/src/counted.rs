//! The questions that a sampled log keeps no row of: counted in memory by the writer, and written
//! as counted rows of their hour.
//!
//! The query path keeps one question in N as a row ([`QueryLog::keeps`]) and hands every other one
//! over as a [`QueryCount`], which holds no name and no client and allocates nothing. The writer
//! adds each count to a map of the hour it fell in, one count for each facet of it: how it was
//! answered, its code, its type, its transport and its band of time. Each figure of a bucket needs
//! one facet alone, so an hour holds a few hundred counted rows at most, whatever the rate and
//! whatever a client sends.
//!
//! A flush writes the map into `queries_counted` in a transaction of its own, one row for each
//! hour, facet and value: a value that has a row already is deleted and written again with the
//! sum and a new id, so the watermark of the counted rows sees the hour again. A row counts
//! from itself, whatever the N it was kept under, so a batch of rows and a flush of counts never
//! need to commit together.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use dns_proto::{Rcode, RecordType};
use rusqlite::{Connection, OptionalExtension, params};
use tadoru_core::{Transport, UnixMillis};

use super::{HOUR_MS, Privacy, QueryFacts, QueryLog, Source, StoreError, bands, transport_index};

/// The target of the events here, under `state::telemetry` as every target of the query log, so a
/// filter of `TADORU_LOG` that names `state` covers it. Fixed, so a move of the module keeps it.
const TARGET: &str = "state::telemetry::counted";

/// Keep one question in this many as a row. 1 keeps every row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OneIn(NonZeroU32);

impl OneIn {
    /// Every question is a row.
    pub const EVERY: Self = Self(NonZeroU32::MIN);

    /// One in `n`, where 0 is taken as 1.
    pub fn of(n: u32) -> Self {
        NonZeroU32::new(n).map_or(Self::EVERY, Self)
    }

    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl Default for OneIn {
    fn default() -> Self {
        Self::EVERY
    }
}

/// A question that the log keeps no row of: what its counts need, and nothing that names a machine
/// or a name. `Copy`, so handing it over allocates nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryCount {
    pub(crate) at: UnixMillis,
    pub(crate) qtype: Option<RecordType>,
    pub(crate) rcode: Rcode,
    pub(crate) source: Source,
    pub(crate) authoritative: bool,
    pub(crate) elapsed: Duration,
    /// `None` where `store_clients` was off: on a network with one client of DNS over HTTPS, the
    /// transport names that machine.
    pub(crate) transport: Option<Transport>,
}

impl QueryCount {
    /// When the question arrived, in milliseconds since the Unix epoch.
    pub(crate) const fn at(&self) -> i64 {
        self.at.value()
    }

    /// The count of the question that `facts` describe, holding only what `privacy` lets the store
    /// hold. Only the time, the type, the code, the source, the AA bit, the time it took and the
    /// transport are read, so the facts need no name and no client.
    pub fn new(facts: &QueryFacts<'_>, privacy: Privacy) -> Self {
        Self {
            at: facts.at,
            qtype: facts.qtype,
            rcode: facts.rcode,
            source: facts.source,
            authoritative: facts.authoritative == Some(true),
            elapsed: facts.elapsed,
            transport: facts.transport.filter(|_| privacy.store_clients),
        }
    }
}

impl QueryLog {
    /// Whether the next question is kept as a row, one in `one_in`. The first question is kept. At
    /// one in 1 every question is, and no counter is read.
    ///
    /// The counter is shared by every clone of the handle, so two query paths together keep
    /// exactly one in N.
    pub fn keeps(&self, one_in: OneIn) -> bool {
        match one_in.get() {
            1 => true,
            n => self
                .seen
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(u64::from(n)),
        }
    }

    /// Count one question that is not kept as a row, or count it as dropped. Never waits, as
    /// [`QueryLog::record`] does not.
    pub fn count(&self, count: QueryCount) {
        self.send_or_lose(crate::writer::Work::Count(count), count.at());
    }
}

/// The facets of a counted row: what its value says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Facet {
    /// How it was answered: [`how_of`]. Each question counts once here, so the sum of this facet
    /// is the questions of the hour.
    How = 0,
    /// The response code.
    Code = 1,
    /// The record type, 0 for a question with no type.
    Type = 2,
    /// The place of the transport in the list of transports.
    Transport = 3,
    /// The band of time, with the sum of the microseconds.
    Band = 4,
}

impl Facet {
    const ALL: [Self; 5] = [
        Self::How,
        Self::Code,
        Self::Type,
        Self::Transport,
        Self::Band,
    ];

    pub(crate) const fn number(self) -> i64 {
        self as i64
    }

    /// The most distinct values of this facet in one hour of the file, past which a new value is
    /// counted under [`OVER_THE_CAP`]. A client chooses the type, so the types need a bound. The
    /// codes come from the answers, and get one too. The others hold few values by their nature.
    const fn cap(self) -> Option<i64> {
        match self {
            Self::Code => Some(64),
            Self::Type => Some(256),
            Self::How | Self::Transport | Self::Band => None,
        }
    }
}

/// The value under which a type or a code past the cap of its hour is counted. No type and no code
/// is negative, so the tally of the hour counts it in its remainder.
pub(crate) const OVER_THE_CAP: i64 = -1;

/// How a question was answered, as one value of [`Facet::How`]: the source, the AA bit, whether
/// it is a failure as `failure=true` finds one (not blocked, and a code other than NOERROR and
/// NXDOMAIN), and whether it is SERVFAIL. SERVFAIL is here rather than read from the codes, so
/// the cap on the codes never makes `failed` short.
pub(crate) fn how_of(source: Source, rcode: Rcode, authoritative: bool) -> i64 {
    let failure = source != Source::Blocked && !matches!(rcode.value(), 0 | 3);
    let servfail = rcode.value() == 2;
    source_number(source) * 8
        + i64::from(authoritative) * 4
        + i64::from(failure) * 2
        + i64::from(servfail)
}

/// What one value of [`Facet::How`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct How {
    pub(crate) source: Option<Source>,
    pub(crate) authoritative: bool,
    pub(crate) failure: bool,
    pub(crate) servfail: bool,
}

impl How {
    pub(crate) fn of(value: i64) -> Self {
        Self {
            source: source_of_number(value / 8),
            authoritative: value & 4 != 0,
            failure: value & 2 != 0,
            servfail: value & 1 != 0,
        }
    }
}

/// A number for each source, which the file keeps. A `match` with no catch-all, so a source that a
/// later build adds fails to compile here until it has a number.
const fn source_number(source: Source) -> i64 {
    match source {
        Source::Cache => 0,
        Source::Stale => 1,
        Source::Synthesized => 2,
        Source::Forwarded => 3,
        Source::Recursed => 4,
        Source::Local => 5,
        Source::Blocked => 6,
    }
}

fn source_of_number(number: i64) -> Option<Source> {
    [
        Source::Cache,
        Source::Stale,
        Source::Synthesized,
        Source::Forwarded,
        Source::Recursed,
        Source::Local,
        Source::Blocked,
    ]
    .into_iter()
    .find(|source| source_number(*source) == number)
}

/// How often a flush is due at most, where the map holds counts.
pub(crate) const FLUSH_EVERY: Duration = Duration::from_secs(5);

/// The most values the map holds before a flush is due whatever the time.
pub(crate) const MOST_VALUES: usize = 4096;

/// What one value of one facet of one hour counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Tally {
    pub(crate) count: u64,
    /// The microseconds of the facet [`Facet::Band`], summed. 0 for the others.
    pub(crate) elapsed_us: i64,
}

/// The questions of one hour in the map, and the span of their times, for a flush that is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) questions: u64,
    pub(crate) first_at: i64,
    pub(crate) last_at: i64,
}

/// The counts of the writer, by hour, facet and value, until a flush writes them.
#[derive(Debug)]
pub(crate) struct Counts {
    values: BTreeMap<(i64, Facet, i64), Tally>,
    /// The types and the codes of each recent hour, in the file and in the map, past whose cap a
    /// new one goes under [`OVER_THE_CAP`] here already, so a flood keeps the map and the bound of
    /// its flush small in every window of a flush, not the first alone. Kept across flushes, and
    /// seeded from the file at the first count of an hour ([`Counts::needs_seed`]).
    seen: BTreeMap<(i64, Facet), std::collections::BTreeSet<i64>>,
    spans: BTreeMap<i64, Span>,
    last_flush: Instant,
    /// Why the last piece of a flush went back to the map, for the counts that are still there at
    /// the stop.
    held_back: Option<crate::writer::Loss>,
}

impl Default for Counts {
    fn default() -> Self {
        Self {
            values: BTreeMap::new(),
            seen: BTreeMap::new(),
            spans: BTreeMap::new(),
            last_flush: Instant::now(),
            held_back: None,
        }
    }
}

impl Counts {
    /// Add `count`, with the switches of the moment: a transport counted while `store_clients` is
    /// off is left out, as the writer leaves it out of a row.
    pub(crate) fn add(&mut self, count: &QueryCount, privacy: Privacy) {
        let hour = count.at().div_euclid(HOUR_MS).saturating_mul(HOUR_MS);
        let elapsed_us = i64::try_from(count.elapsed.as_micros()).unwrap_or(i64::MAX);
        let mut put = |facet: Facet, value: i64, elapsed: i64| {
            let value = match facet.cap() {
                Some(cap) if value != OVER_THE_CAP => {
                    let seen = self.seen.entry((hour, facet)).or_default();
                    let cap = usize::try_from(cap).unwrap_or(usize::MAX);
                    match seen.contains(&value) || seen.len() < cap {
                        true => {
                            seen.insert(value);
                            value
                        }
                        false => OVER_THE_CAP,
                    }
                }
                _ => value,
            };
            let tally = self.values.entry((hour, facet, value)).or_default();
            tally.count = tally.count.saturating_add(1);
            tally.elapsed_us = tally.elapsed_us.saturating_add(elapsed);
        };
        put(
            Facet::How,
            how_of(count.source, count.rcode, count.authoritative),
            0,
        );
        put(Facet::Code, i64::from(count.rcode.value()), 0);
        put(
            Facet::Type,
            count.qtype.map_or(0, |t| i64::from(t.value())),
            0,
        );
        if let Some(transport) = count.transport.filter(|_| privacy.store_clients) {
            put(Facet::Transport, transport_index(transport) as i64, 0);
        }
        put(
            Facet::Band,
            bands::band_of(elapsed_us) as i64,
            elapsed_us.max(0),
        );
        let span = self.spans.entry(hour).or_insert(Span {
            questions: 0,
            first_at: count.at(),
            last_at: count.at(),
        });
        span.questions = span.questions.saturating_add(1);
        span.first_at = span.first_at.min(count.at());
        span.last_at = span.last_at.max(count.at());
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Whether a flush is due: counts that wait [`FLUSH_EVERY`] since the last flush, or a map past
    /// `most` values. While counts are held back from a flush that was refused or failed, only the
    /// time makes a flush due, so a held map past its bound does not try a flush at each count.
    pub(crate) fn due(&self, most: usize) -> bool {
        let waited = self.last_flush.elapsed() >= FLUSH_EVERY;
        !self.is_empty()
            && match self.held_back {
                Some(_) => waited,
                None => waited || self.values.len() > most,
            }
    }

    /// Whether the counts of `hour` have no types and codes known yet, so the caller seeds them
    /// from the file first.
    pub(crate) fn needs_seed(&self, hour: i64) -> bool {
        !self.seen.contains_key(&(hour, Facet::Type))
    }

    /// The types and the codes that the file holds for `hour`, before its first count of this
    /// process.
    pub(crate) fn seed(&mut self, hour: i64, stored: Vec<(Facet, i64)>) {
        self.seen.entry((hour, Facet::Type)).or_default();
        self.seen.entry((hour, Facet::Code)).or_default();
        for (facet, value) in stored {
            if let Some(seen) = self.seen.get_mut(&(hour, facet))
                && value != OVER_THE_CAP
            {
                seen.insert(value);
            }
        }
    }

    /// How many values a flush of the map writes at most.
    #[cfg(test)]
    pub(crate) fn values(&self) -> usize {
        self.values.len()
    }

    /// Whether the map holds counts of `hour`.
    #[cfg(test)]
    pub(crate) fn holds(&self, hour: i64) -> bool {
        self.spans.contains_key(&hour)
    }

    /// Put back a piece of a flush that was refused or did not commit, with why, so the next flush
    /// tries it again. Where the store never takes it, its questions count as lost at the stop, or
    /// with its hour once the map passes twice its bound.
    pub(crate) fn put_back(&mut self, piece: Taken, why: crate::writer::Loss) {
        for (key, tally) in piece.values {
            let held = self.values.entry(key).or_default();
            held.count = held.count.saturating_add(tally.count);
            held.elapsed_us = held.elapsed_us.saturating_add(tally.elapsed_us);
        }
        for (hour, span) in piece.spans {
            let held = self.spans.entry(hour).or_insert(Span {
                questions: 0,
                ..span
            });
            held.questions = held.questions.saturating_add(span.questions);
            held.first_at = held.first_at.min(span.first_at);
            held.last_at = held.last_at.max(span.last_at);
        }
        self.held_back = Some(why);
    }

    /// Why counts were held back last, where some were.
    pub(crate) const fn held_back(&self) -> Option<crate::writer::Loss> {
        self.held_back
    }

    /// Take the map for a flush, and start the time of the next one.
    pub(crate) fn take(&mut self) -> Taken {
        self.last_flush = Instant::now();
        self.held_back = None;
        // The types and codes of the hours before the last two of the map go: no count reaches
        // them again but a late one, which the file caps at its flush.
        if let Some(&newest) = self.spans.keys().next_back() {
            self.seen
                .retain(|(hour, _), _| *hour >= newest - 2 * HOUR_MS);
        }
        Taken {
            values: std::mem::take(&mut self.values),
            spans: std::mem::take(&mut self.spans),
        }
    }
}

/// The map that a flush writes.
#[derive(Debug, Default)]
pub(crate) struct Taken {
    values: BTreeMap<(i64, Facet, i64), Tally>,
    spans: BTreeMap<i64, Span>,
}

impl Taken {
    /// How many values the flush writes.
    pub(crate) fn values(&self) -> usize {
        self.values.len()
    }

    /// The map cut in pieces of `most` values at most, in the order of the keys, for a store in
    /// memory whose reserve does not hold the flush of the whole. Each piece holds the questions
    /// of its hours that its values of [`Facet::How`] count, with the times of the hour.
    pub(crate) fn pieces(self, most: usize) -> Vec<Taken> {
        let most = most.max(1);
        let mut pieces: Vec<Taken> = Vec::new();
        for (key, tally) in self.values {
            if pieces.last().is_none_or(|piece| piece.values.len() >= most) {
                pieces.push(Taken::default());
            }
            let Some(piece) = pieces.last_mut() else {
                continue;
            };
            piece.values.insert(key, tally);
            let (hour, facet, _) = key;
            if let Some(span) = self.spans.get(&hour) {
                let held = piece.spans.entry(hour).or_insert(Span {
                    questions: 0,
                    ..*span
                });
                if facet == Facet::How {
                    held.questions = held.questions.saturating_add(tally.count);
                }
            }
        }
        pieces
    }

    /// The questions that this map holds of `hour`: the largest sum of its counts over one facet.
    /// Each of how, code, type and band counts every question once, so a piece cut from a flush,
    /// which can hold some facets of an hour and not others, still counts the questions it stands
    /// for.
    pub(crate) fn questions_of(&self, hour: i64) -> u64 {
        let mut sums: BTreeMap<Facet, u64> = BTreeMap::new();
        for ((_, facet, _), tally) in self
            .values
            .range((hour, Facet::How, i64::MIN)..=(hour, Facet::Band, i64::MAX))
        {
            let sum = sums.entry(*facet).or_default();
            *sum = sum.saturating_add(tally.count);
        }
        sums.into_values().max().unwrap_or(0)
    }

    pub(crate) fn questions(&self) -> u64 {
        self.spans.keys().map(|&hour| self.questions_of(hour)).sum()
    }

    /// The oldest whole hours of the map, with their spans, past `most` values: they go, and the
    /// rest stays. Every flush asks it, so a map that passes its bound, as one held back for long
    /// does, keeps its newest hours.
    pub(crate) fn oldest_past(&mut self, most: usize) -> Taken {
        let mut lost = Taken::default();
        while self.values.len() > most {
            let Some((&hour, _)) = self.spans.iter().next() else {
                break;
            };
            let keys: Vec<_> = self
                .values
                .range((hour, Facet::How, i64::MIN)..=(hour, Facet::Band, i64::MAX))
                .map(|(key, _)| *key)
                .collect();
            for key in keys {
                if let Some(tally) = self.values.remove(&key) {
                    lost.values.insert(key, tally);
                }
            }
            if let Some(span) = self.spans.remove(&hour) {
                lost.spans.insert(hour, span);
            }
        }
        lost
    }
}

/// Write `taken` into `queries_counted`, in one transaction of its own, and mark its hours in
/// `stats_sampled`. A value of an hour that has a row already is read, deleted and written again
/// with the sum, so its new id is past the watermark of the counted rows. A type or a code new to
/// an hour that holds its cap of them goes under [`OVER_THE_CAP`].
/// A transport counted while `store_clients` was on is left out where `privacy` has it off now, as
/// the writer leaves it out of a row at the moment of its insert.
pub(crate) fn flush(
    connection: &Connection,
    taken: &Taken,
    privacy: Privacy,
) -> Result<(), StoreError> {
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting a flush of the counts", &error))?;
    let written = write(connection, taken, privacy);
    let ended = match written {
        Ok(()) => connection.execute_batch("COMMIT"),
        Err(_) => connection.execute_batch("ROLLBACK"),
    };
    if let Err(error) = ended {
        let _ = connection.execute_batch("ROLLBACK");
        return Err(StoreError::failed(
            "finishing a flush of the counts",
            &error,
        ));
    }
    written
}

fn write(connection: &Connection, taken: &Taken, privacy: Privacy) -> Result<(), StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("writing the counts", &error);
    let mut find = connection
        .prepare_cached(
            "SELECT id, count, elapsed_us_sum FROM queries_counted
             WHERE hour = ?1 AND facet = ?2 AND value = ?3",
        )
        .map_err(failed)?;
    let mut distinct = connection
        .prepare_cached(
            "SELECT COUNT(*) FROM queries_counted WHERE hour = ?1 AND facet = ?2 AND value <> ?3",
        )
        .map_err(failed)?;
    let mut delete = connection
        .prepare_cached("DELETE FROM queries_counted WHERE id = ?1")
        .map_err(failed)?;
    let mut insert = connection
        .prepare_cached(
            "INSERT INTO queries_counted (hour, facet, value, count, elapsed_us_sum)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .map_err(failed)?;
    let mut sampled = connection
        .prepare_cached("INSERT OR IGNORE INTO stats_sampled (hour) VALUES (?1)")
        .map_err(failed)?;
    for &hour in taken.spans.keys() {
        sampled.execute([hour]).map_err(failed)?;
        for facet in Facet::ALL {
            if facet == Facet::Transport && !privacy.store_clients {
                continue;
            }
            // The values of this facet of this hour, with those past the cap moved under one key.
            let mut values: BTreeMap<i64, Tally> = BTreeMap::new();
            let mut stored = match facet.cap() {
                Some(_) => distinct
                    .query_row(params![hour, facet.number(), OVER_THE_CAP], |row| {
                        row.get::<_, i64>(0)
                    })
                    .map_err(failed)?,
                None => 0,
            };
            for (&(_, _, value), tally) in taken
                .values
                .range((hour, facet, i64::MIN)..=(hour, facet, i64::MAX))
            {
                let known = find
                    .query_row(params![hour, facet.number(), value], |_| Ok(()))
                    .optional()
                    .map_err(failed)?
                    .is_some();
                let value = match facet.cap() {
                    Some(cap) if !known && value != OVER_THE_CAP && stored >= cap => OVER_THE_CAP,
                    Some(_) if !known && value != OVER_THE_CAP => {
                        stored += 1;
                        value
                    }
                    _ => value,
                };
                let sum = values.entry(value).or_default();
                sum.count = sum.count.saturating_add(tally.count);
                sum.elapsed_us = sum.elapsed_us.saturating_add(tally.elapsed_us);
            }
            for (value, tally) in values {
                let before = find
                    .query_row(params![hour, facet.number(), value], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    })
                    .optional()
                    .map_err(failed)?;
                let (count, elapsed) = match before {
                    Some((id, count, elapsed)) => {
                        delete.execute([id]).map_err(failed)?;
                        (count, elapsed)
                    }
                    None => (0, 0),
                };
                insert
                    .execute(params![
                        hour,
                        facet.number(),
                        value,
                        count.saturating_add(i64::try_from(tally.count).unwrap_or(i64::MAX)),
                        elapsed.saturating_add(tally.elapsed_us),
                    ])
                    .map_err(failed)?;
            }
        }
    }
    Ok(())
}

/// What the counted rows of one hour hold, read for its bucket and its tallies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CountedHour {
    /// Each value of each facet, with its count and its summed microseconds.
    pub(crate) values: Vec<(Facet, i64, Tally)>,
}

impl CountedHour {
    /// Every counted row of `hour`, inside the snapshot of the caller.
    pub(crate) fn of(connection: &Connection, hour: i64) -> Result<Self, StoreError> {
        let failed =
            |error: rusqlite::Error| StoreError::failed("reading the counts of an hour", &error);
        let mut statement = connection
            .prepare_cached(
                "SELECT facet, value, count, elapsed_us_sum FROM queries_counted WHERE hour = ?1",
            )
            .map_err(failed)?;
        let rows = statement
            .query_map([hour], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(failed)?;
        let mut values = Vec::new();
        for row in rows {
            let (facet, value, count, elapsed_us) = row.map_err(failed)?;
            // A facet that this build does not know, which only a later build writes, counts in
            // no figure.
            if let Some(facet) = Facet::ALL.into_iter().find(|f| f.number() == facet) {
                values.push((
                    facet,
                    value,
                    Tally {
                        count: count.unsigned_abs(),
                        elapsed_us,
                    },
                ));
            }
        }
        Ok(Self { values })
    }

    /// The values of `facet`.
    pub(crate) fn of_facet(&self, facet: Facet) -> impl Iterator<Item = (i64, Tally)> + '_ {
        self.values
            .iter()
            .filter(move |(f, ..)| *f == facet)
            .map(|(_, value, tally)| (*value, *tally))
    }

    /// The questions that the counts of the hour hold.
    pub(crate) fn questions(&self) -> u64 {
        self.of_facet(Facet::How)
            .map(|(_, tally)| tally.count)
            .sum()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

impl QueryLog {
    /// Send `work` about a question of `at`, or count that question as dropped. Never waits.
    pub(crate) fn send_or_lose(&self, work: crate::writer::Work, at: i64) {
        let lost = match self.rows.try_send(work) {
            Ok(()) => return,
            Err(std::sync::mpsc::TrySendError::Full(_)) => crate::writer::Loss::QueueFull,
            // The writer thread has ended, so nothing will write it.
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => crate::writer::Loss::LogOff,
        };
        // The question's own moment, so the gap is recorded against the interval it fell in
        // rather than the moment the writer noticed.
        self.dropped.record(at);
        if lost == crate::writer::Loss::QueueFull {
            self.dropped.queue_was_full();
        }
        lost.count(1);
    }
}

impl super::Dropped {
    /// Count `span.questions` lost questions over the times of `span`, as [`Self::record`] counts
    /// one.
    pub(crate) fn record_many(&self, span: &Span) {
        if span.questions == 0 {
            return;
        }
        self.lost.fetch_add(span.questions, Ordering::Relaxed);
        #[cfg(test)]
        self.ever.fetch_add(span.questions, Ordering::Relaxed);
        crate::writer::smallest(&self.first_at, span.first_at);
        crate::writer::largest(&self.last_at, span.last_at);
    }
}

/// When the writer flushes its counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum When {
    /// Where [`Counts::due`] says so: at the end of each turn of the writer.
    Due,
    /// Now, where any count waits: before a fold or a redaction, and at the stop.
    Now,
}

impl crate::writer::Sink<'_> {
    /// Add one count to the map of the writer.
    pub(crate) fn count(&self, count: &QueryCount) {
        let hour = count.at().div_euclid(HOUR_MS).saturating_mul(HOUR_MS);
        let mut counts = self.counts.borrow_mut();
        if counts.needs_seed(hour) {
            counts.seed(hour, stored_values(self.connection, hour));
        }
        counts.add(count, self.privacy.reading());
    }

    /// The most values of one piece of a flush: on the disk the whole map, and in memory the most
    /// whose bound fits the reserve of the room, at least one.
    pub(crate) fn piece_values(&self) -> usize {
        let Some(held) = self.memory else {
            return usize::MAX;
        };
        let reserve = super::admit::reserve(held.room());
        let mut most = 1;
        while most < MOST_VALUES && super::admit::flush_bound(most as u64 + 1) <= reserve {
            most += 1;
        }
        most
    }

    /// Flush the counts `when` says. A piece of a flush that does not commit, or that a store in
    /// memory has no room for, goes back to the map for the next flush, which the time alone makes
    /// due while counts are held back.
    pub(crate) fn flush_counts(&self, when: When) {
        let mut counts = self.counts.borrow_mut();
        // The same cadence in memory as on the disk: the pieces keep each write within the
        // reserve, so a small room does not flush more often.
        let go = match when {
            When::Due => counts.due(MOST_VALUES),
            When::Now => !counts.is_empty(),
        };
        if !go {
            return;
        }
        let why = counts.held_back();
        let mut taken = counts.take();
        drop(counts);
        // A map held back past twice its bound loses its oldest whole hours first, with every
        // question of each, and the rest is cut in pieces.
        let lost = taken.oldest_past(2 * MOST_VALUES);
        if !lost.spans.is_empty() {
            self.lose(&lost, why.unwrap_or(crate::writer::Loss::StoreFull));
        }
        // In memory each piece fits the reserve, and is admitted on its own, as a batch of rows is
        // cut in pieces. A piece with no room, or that does not commit, goes back to the map for the
        // next flush, so the facets of an hour reach the file together.
        let pieces = match self.memory {
            Some(_) => taken.pieces(self.piece_values()),
            None => vec![taken],
        };
        for piece in pieces {
            let refused = match self.memory {
                Some(_) => self
                    .admits(super::admit::flush_bound(piece.values() as u64))
                    .err()
                    .map(|loss| {
                        loss.map_or(crate::writer::Loss::StoreFull, |_| {
                            crate::writer::Loss::StoreUnmeasured
                        })
                    }),
                None => None,
            };
            let failed = refused.or_else(|| {
                flush(self.connection, &piece, self.privacy.reading())
                    .err()
                    .map(|error| {
                        tracing::error!(target: TARGET, %error, questions = piece.questions(), "could not write the counts of the query log");
                        crate::writer::Loss::WriteFailed
                    })
            });
            let Some(loss) = failed else {
                continue;
            };
            self.counts.borrow_mut().put_back(piece, loss);
        }
    }

    /// Count the counts that are still held back at the stop as lost, for the reason that held
    /// them back.
    pub(crate) fn lose_held_back(&self) {
        let held = self.counts.borrow().held_back();
        if let Some(loss) = held {
            self.lose_counts(loss);
        }
    }

    /// Count every count that waits as lost to `loss`, for a writer that turns off and writes no
    /// more.
    pub(crate) fn lose_counts(&self, loss: crate::writer::Loss) {
        let taken = self.counts.borrow_mut().take();
        self.lose(&taken, loss);
    }

    fn lose(&self, taken: &Taken, loss: crate::writer::Loss) {
        loss.count(taken.questions());
        for (&hour, span) in &taken.spans {
            self.dropped.record_many(&Span {
                questions: taken.questions_of(hour),
                ..*span
            });
        }
    }
}

/// Delete the counted rows of the oldest whole hours that end at or before `cutoff`, the cutoff of
/// the rows by age, and at or before the oldest row that stays: a prune by age that stopped early
/// leaves rows of an hour, and the counts of that hour stay with them. At most the hours of one
/// `chunk` of rows, a few hundred counted rows an hour, and at least one hour, so the caller
/// deletes in steps, each within its room.
pub(crate) fn prune_by_age(
    connection: &Connection,
    cutoff: i64,
    chunk: i64,
) -> Result<usize, StoreError> {
    connection
        .execute(
            "DELETE FROM queries_counted WHERE hour IN
                 (SELECT DISTINCT hour FROM queries_counted
                   WHERE hour <= MIN(?1, COALESCE((SELECT MIN(at) FROM queries), ?1)) - ?2
                   ORDER BY hour LIMIT MAX(1, ?3 / 512))",
            params![cutoff, HOUR_MS, chunk],
        )
        .map_err(|error| StoreError::failed("pruning the counts by age", &error))
}

/// Whether counted rows of an hour that the prune by age takes are left.
pub(crate) fn left_by_age(connection: &Connection, cutoff: i64) -> bool {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM queries_counted
                 WHERE hour <= MIN(?1, COALESCE((SELECT MIN(at) FROM queries), ?1)) - ?2)",
            params![cutoff, HOUR_MS],
            |row| row.get(0),
        )
        .unwrap_or(false)
}

/// Delete at most `chunk` counted rows of the hours older than every row, oldest hour first, for
/// the prune by size. Where no row is left, every counted row is older than the rows, and they
/// go oldest first. The counts of an hour that still holds a row stay.
pub(crate) fn prune_older_than_rows(
    connection: &Connection,
    chunk: i64,
) -> rusqlite::Result<usize> {
    // Whole hours, so the facets of one hour never part: a chunk of rows a few hundred counted
    // rows of one hour each, and at least one hour.
    connection.execute(
        "DELETE FROM queries_counted WHERE hour IN
             (SELECT DISTINCT hour FROM queries_counted
               WHERE hour <= COALESCE((SELECT MIN(at) FROM queries), ?2) - ?1
               ORDER BY hour LIMIT MAX(1, ?3 / 512))",
        params![HOUR_MS, i64::MAX, chunk],
    )
}

/// Delete every counted transport, for a redaction of `client`, inside its transaction, after
/// `keep_counts` kept the transports of each hour.
pub(crate) fn clear_transports(connection: &Connection) -> Result<usize, StoreError> {
    connection
        .execute(
            "DELETE FROM queries_counted WHERE facet = ?1",
            [Facet::Transport.number()],
        )
        .map_err(|error| StoreError::failed("clearing the transports of the counts", &error))
}

/// The types and the codes that the file holds for `hour`, to seed the map. A read that fails seeds
/// none, and the flush caps the hour in the file all the same.
fn stored_values(connection: &Connection, hour: i64) -> Vec<(Facet, i64)> {
    let read = || -> rusqlite::Result<Vec<(Facet, i64)>> {
        let mut statement = connection.prepare_cached(
            "SELECT facet, value FROM queries_counted WHERE hour = ?1 AND facet IN (?2, ?3)",
        )?;
        let rows = statement.query_map(
            params![hour, Facet::Type.number(), Facet::Code.number()],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )?;
        rows.map(|row| {
            row.map(|(facet, value)| {
                let facet = match facet == Facet::Type.number() {
                    true => Facet::Type,
                    false => Facet::Code,
                };
                (facet, value)
            })
        })
        .collect()
    };
    read().unwrap_or_default()
}

/// The files whose writer ended at a queue that closed, for the test that the counts that wait are
/// flushed there: it waits for that end, not for a time.
#[cfg(test)]
pub(crate) mod ended_at_close {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    static ENDED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    fn file_of(path: &Path) -> PathBuf {
        path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
    }

    pub(crate) fn record(path: &Path) {
        ENDED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(file_of(path));
    }

    /// Whether the writer of the store at `path` ended at a queue that closed.
    pub(crate) fn has(path: &Path) -> bool {
        let file = file_of(path);
        ENDED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&file)
    }
}
