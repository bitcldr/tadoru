//! The page of `GET /api/logs`: the decode of its query, and its JSON, cut at 1 MiB.
//!
//! The JSON is counted whole before it is written: the envelope, its cursors, the commas and each
//! line after its escapes. The page stops at the first line that takes it to [`PAGE_BYTES`] or
//! past it, and that line is the last one written. Then it is written once, into a buffer of
//! exactly its size, from views that borrow the lines of the snapshot. A line that is not UTF-8 is
//! read lossily while it is written, one line at a time.

use std::io;

use serde::{Serialize, Serializer};
use tadoru_core::UnixMillis;

use super::{Anchor, Cursor, Entry, Level, Limit, Query, Seq, Snapshot, Source, Text};
use crate::unsigned::unsigned_millis;

/// The JSON of a page: it stops at the first line that takes it to this or past it.
pub const PAGE_BYTES: usize = 1024 * 1024;

/// The lines of a page when the query names no limit.
const DEFAULT_LIMIT: u16 = 200;

/// What `GET /api/logs` is asked for. Each parameter is text, read by [`decode`], so that each
/// refusal names its parameter.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LogsQuery {
    /// The quietest level to give: `error`, `warn`, `info`, `debug` or `trace`. `warn` gives the
    /// warnings and the errors. `info` by default.
    #[param(value_type = Option<LogLevel>, example = "warn")]
    pub level: Option<String>,
    /// The oldest time to give, in seconds since 1970.
    #[param(value_type = Option<u64>, example = 1762790000)]
    pub since: Option<String>,
    /// The newest time to give, in seconds since 1970, and not that second itself.
    #[param(value_type = Option<u64>)]
    pub until: Option<String>,
    /// A cursor of a page: the lines older than it, newest first. A page of the past.
    pub before: Option<String>,
    /// A cursor of a page: the lines newer than it, oldest first. A poll.
    pub after: Option<String>,
    /// The most lines of the page, 1 to 1000. 200 by default.
    #[param(value_type = Option<u16>, minimum = 1, maximum = 1000, example = 200)]
    pub limit: Option<String>,
    /// Keeps the lines of one part of the server: those whose target is this, or a target under it
    /// at `::`, such as `tadoru` for `tadoru::listeners`. Case counts. An empty source keeps every
    /// line.
    #[param(example = "tadoru::listeners")]
    pub source: Option<String>,
    /// Keeps the lines that hold this text. The text of a line is the whole line as the log wrote
    /// it and as `line` shows it, with its time, its level and its target, and in the JSON form of
    /// `log_format` with its escapes. The letters A to Z match in either case, and every other
    /// character only itself. An empty text keeps every line.
    #[param(example = "refused")]
    pub text: Option<String>,
}

/// The query of the ring that `asked` names, or why it does not read, whose words are the detail of
/// its `400` and name the parameter.
///
/// # Errors
///
/// A level that is not one, a number that is not decimal digits, `since` past `until`, a cursor
/// that does not read, `before` with `after`, a limit out of range: one [`LogsQueryError`] each.
pub fn decode(asked: &LogsQuery) -> Result<Query, LogsQueryError> {
    let level = match asked.level.as_deref() {
        None => Level::Info,
        Some("error") => Level::Error,
        Some("warn") => Level::Warn,
        Some("info") => Level::Info,
        Some("debug") => Level::Debug,
        Some("trace") => Level::Trace,
        Some(_) => return Err(LogsQueryError::Level),
    };
    let since = asked
        .since
        .as_deref()
        .map(|text| seconds(TimeParameter::Since, text))
        .transpose()?;
    let until = asked
        .until
        .as_deref()
        .map(|text| seconds(TimeParameter::Until, text))
        .transpose()?;
    if let (Some(since), Some(until)) = (since, until)
        && since > until
    {
        return Err(LogsQueryError::Order);
    }
    let cursor =
        |side: CursorParameter, text: &str| Cursor::read(text).ok_or(LogsQueryError::Cursor(side));
    let anchor = match (asked.before.as_deref(), asked.after.as_deref()) {
        (Some(_), Some(_)) => return Err(LogsQueryError::BothSides),
        (Some(text), None) => Anchor::Before(cursor(CursorParameter::Before, text)?),
        (None, Some(text)) => Anchor::After(cursor(CursorParameter::After, text)?),
        (None, None) => Anchor::Newest,
    };
    let limit = match asked.limit.as_deref() {
        None => Limit::new(DEFAULT_LIMIT),
        Some(text) => digits(text)
            .and_then(|value| u16::try_from(value).ok())
            .and_then(Limit::new),
    }
    .ok_or(LogsQueryError::Limit)?;
    Ok(Query {
        level,
        since_ms: since.map(|seconds| unsigned_millis(seconds.saturating_mul(1000))),
        until_ms: until.map(|seconds| unsigned_millis(seconds.saturating_mul(1000))),
        anchor,
        limit,
        source: asked.source.as_deref().and_then(Source::new),
        text: asked.text.as_deref().and_then(Text::new),
    })
}

/// Why the query of `GET /api/logs` does not read. Each text starts with the parameter that it
/// names, and is the detail of the `400`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LogsQueryError {
    /// `level` is not one of the five levels.
    #[error("level: write error, warn, info, debug or trace")]
    Level,
    /// `since` or `until` is not decimal digits that fit.
    #[error("{0}: write the seconds since 1970, in decimal digits")]
    Seconds(TimeParameter),
    /// `since` is past `until`.
    #[error("since: the time is past until")]
    Order,
    /// `before` or `after` is not a cursor of the log.
    #[error("{0}: this is not a cursor of the log")]
    Cursor(CursorParameter),
    /// `before` and `after` are both given.
    #[error("before: give before or after, not both")]
    BothSides,
    /// `limit` is not a number of lines in range.
    #[error("limit: write a number of lines from 1 to {max}", max = Limit::MAX)]
    Limit,
}

impl LogsQueryError {
    /// The parameter that the refusal names first.
    pub fn parameter(&self) -> &'static str {
        match self {
            Self::Level => "level",
            Self::Seconds(time) => time.name(),
            Self::Order => "since",
            Self::Cursor(side) => side.name(),
            Self::BothSides => "before",
            Self::Limit => "limit",
        }
    }
}

/// A parameter of a time of `GET /api/logs`. `Display` is its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeParameter {
    Since,
    Until,
}

impl TimeParameter {
    /// The name of the parameter in the query.
    pub fn name(self) -> &'static str {
        match self {
            Self::Since => "since",
            Self::Until => "until",
        }
    }
}

impl std::fmt::Display for TimeParameter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A parameter of a cursor of `GET /api/logs`. `Display` is its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorParameter {
    Before,
    After,
}

impl CursorParameter {
    /// The name of the parameter in the query.
    pub fn name(self) -> &'static str {
        match self {
            Self::Before => "before",
            Self::After => "after",
        }
    }
}

impl std::fmt::Display for CursorParameter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The seconds of `text`, decimal digits alone.
fn seconds(time: TimeParameter, text: &str) -> Result<u64, LogsQueryError> {
    digits(text).ok_or(LogsQueryError::Seconds(time))
}

/// The value of 1 to 20 decimal digits, with no sign and no space, where it fits a `u64`.
fn digits(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|octet| octet.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// The level of a line, as the JSON names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl From<Level> for LogLevel {
    fn from(level: Level) -> Self {
        match level {
            Level::Error => Self::Error,
            Level::Warn => Self::Warn,
            Level::Info => Self::Info,
            Level::Debug => Self::Debug,
            Level::Trace => Self::Trace,
        }
    }
}

/// One line of a page, as a view of a line of the ring.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LogLine<'a> {
    /// The place of the line in the order of the ring.
    pub seq: u64,
    /// The time of the event, in milliseconds since 1970.
    #[schema(value_type = u64)]
    pub at_ms: UnixMillis,
    pub level: LogLevel,
    /// The target of the event, such as `tadoru::listeners`.
    pub target: &'a str,
    /// The line as the log wrote it, in the form of `log_format`, with no line end. A line longer
    /// than 64 KiB is its first 64 KiB, with the mark `[cut at 64 KiB]` at its end.
    #[serde(serialize_with = "lossy")]
    #[schema(value_type = String)]
    pub line: &'a [u8],
}

impl<'a> LogLine<'a> {
    fn of(entry: &'a Entry) -> Self {
        let line = entry.line();
        Self {
            seq: entry.seq().value(),
            at_ms: unsigned_millis(entry.at_ms()),
            level: entry.level().into(),
            target: entry.target(),
            line: line.strip_suffix(b"\n").unwrap_or(line),
        }
    }
}

/// The octets of a line as text: borrowed where they are UTF-8, as the log writes them, and a lossy
/// copy of this one line where not, which drops once it is written.
fn lossy<S: Serializer>(line: &&[u8], out: S) -> Result<S::Ok, S::Error> {
    out.serialize_str(&String::from_utf8_lossy(line))
}

/// The answer of `GET /api/logs`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LogPage<'a> {
    /// Newest first for no cursor and for `before`, oldest first for `after`.
    pub lines: &'a [LogLine<'a>],
    /// For no cursor and for `before`: the cursor of the oldest line of the page, where older
    /// lines match. Absent where none does, and for `after`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub older: Option<String>,
    /// The cursor to send in `after` at the next poll. With no cursor: the newest line of the
    /// ring, absent where the ring is empty. After a cursor: the newest line of the page where
    /// more lines match, else the newest line of the ring, and never below the cursor, so it is
    /// the cursor itself where the ring holds nothing newer, an empty ring too. Before a cursor:
    /// the newest line of the page, absent where the page is empty, whatever the ring holds. A
    /// read with no cursor gives the newest page, so a console with no `newer` starts from it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub newer: Option<String>,
    /// For `after`: more newer lines match than the page holds, so `newer` names its newest line.
    /// For `before`: the ring holds a line newer than the page.
    pub more_newer: bool,
    /// The cursor was of another run of the server, so the page is the newest lines. Drop the
    /// loaded lines and start again from `newer`.
    pub reset: bool,
    /// For `after`: the lines that left the ring between the cursor and its oldest line.
    pub gap: u64,
    /// The time of the oldest line that the ring holds, in milliseconds since 1970. Absent where
    /// the ring is empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub oldest_at_ms: Option<UnixMillis>,
    /// The lines that never reached the ring since the start of the server.
    pub lost: u64,
    /// The thread of the log ended in a panic, so no new line comes until a restart.
    pub stopped: bool,
}

/// The JSON of a page, and how many lines it holds.
#[derive(Debug)]
pub struct Paged {
    /// Exactly the octets of the page: the capacity is the length.
    pub json: Vec<u8>,
    pub lines: usize,
}

/// A page whose JSON was not the size that it was counted at: a defect of this module.
#[derive(Debug, thiserror::Error)]
#[error("the page was counted at {counted} octets, and {written} were written into {capacity}")]
pub struct Miscounted {
    pub counted: usize,
    pub written: usize,
    pub capacity: usize,
}

/// The JSON of the page of `snapshot`, cut at [`PAGE_BYTES`].
///
/// # Errors
///
/// [`Miscounted`] where the written JSON is not the size that it was counted at.
pub fn page(snapshot: &Snapshot) -> Result<Paged, Miscounted> {
    page_within(snapshot, PAGE_BYTES)
}

/// [`page`] with a bound of its own, for a test.
pub(crate) fn page_within(snapshot: &Snapshot, bound: usize) -> Result<Paged, Miscounted> {
    let views: Vec<LogLine<'_>> = snapshot
        .lines()
        .iter()
        .map(|entry| LogLine::of(entry))
        .collect();
    let mut lines = 0_usize;
    let mut octets = 0_usize;
    // The envelope of a page that holds no line yet: its cursors are those of that cut.
    let mut size = counted(&envelope(snapshot, &[], &[]));
    for (taken, view) in views.iter().enumerate() {
        if size >= bound {
            break;
        }
        octets += counted(view) + usize::from(taken > 0);
        lines = taken + 1;
        size = counted(&envelope(snapshot, &[], &views[..lines])) + octets;
    }
    let page = envelope(snapshot, &views[..lines], &views[..lines]);
    let mut json = Vec::with_capacity(size);
    // A `Vec` writes infallibly.
    let _ = serde_json::to_writer(&mut json, &page);
    if json.len() != size || json.capacity() != size {
        return Err(Miscounted {
            counted: size,
            written: json.len(),
            capacity: json.capacity(),
        });
    }
    Ok(Paged { json, lines })
}

/// The page of `snapshot` with `lines`, whose cursors are those of a page that holds `taken`, the
/// lines kept from the snapshot. A count passes no lines and the lines kept, so its envelope is
/// that of the page.
fn envelope<'a>(
    snapshot: &Snapshot,
    lines: &'a [LogLine<'a>],
    taken: &[LogLine<'_>],
) -> LogPage<'a> {
    let epoch = snapshot.epoch();
    let cursor = |view: &LogLine<'_>| Cursor::new(epoch, Seq::new(view.seq)).text();
    let cut = taken.len() < snapshot.lines().len();
    let (older, newer, more_newer) = match snapshot.anchor() {
        Anchor::Newest => (
            (snapshot.more() || cut)
                .then(|| taken.last().map(cursor))
                .flatten(),
            snapshot.newest().map(|seq| Cursor::new(epoch, seq).text()),
            false,
        ),
        Anchor::Before(_) => (
            (snapshot.more() || cut)
                .then(|| taken.last().map(cursor))
                .flatten(),
            taken.first().map(cursor),
            taken
                .first()
                .zip(snapshot.newest())
                .is_some_and(|(first, newest)| first.seq < newest.value()),
        ),
        // A poll that the bound cut before its first line keeps its own cursor, so the next poll
        // never moves back.
        Anchor::After(asked) if snapshot.more() || cut => (
            None,
            Some(taken.last().map_or_else(|| asked.text(), cursor)),
            true,
        ),
        Anchor::After(_) => (
            None,
            snapshot.newer().map(|seq| Cursor::new(epoch, seq).text()),
            false,
        ),
    };
    LogPage {
        lines,
        older,
        newer,
        more_newer,
        reset: snapshot.reset(),
        gap: snapshot.gap(),
        oldest_at_ms: snapshot.oldest().map(|(_, at_ms)| unsigned_millis(at_ms)),
        lost: snapshot.lost(),
        stopped: snapshot.stopped(),
    }
}

/// The octets of the JSON of `value`, counted and not kept.
pub(crate) fn counted<T: Serialize + ?Sized>(value: &T) -> usize {
    let mut count = Count(0);
    // A count writes infallibly.
    let _ = serde_json::to_writer(&mut count, value);
    count.0
}

/// A writer that counts its octets and keeps none.
struct Count(usize);

impl io::Write for Count {
    fn write(&mut self, octets: &[u8]) -> io::Result<usize> {
        self.0 += octets.len();
        Ok(octets.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
