//! The time zone of the log lines, with `log_local_time` of `node.toml` on
//! (`11-console-parity/04-logs-and-stats.md`, "Local time", task 12, ADR-339).
//!
//! A cell holds the offset that a line writes, so a line does no lookup of a zone. The timer of
//! both forms reads the cell, and so does the thread `log-file`, for the day of its file. A
//! thread finds the offset again every 10 seconds, so a change of the clock for summer shows
//! within that time. In the 10 seconds, a line can carry the old offset. Its time and its offset
//! still name the right moment, because the line writes the time in the offset that it writes.

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;

/// The time between two finds of the offset.
const REFRESH: Duration = Duration::from_secs(10);

/// The value of the cell where the log writes UTC with a `Z`, as it did before the setting. No
/// real offset is this far from UTC.
const UTC: i32 = i32::MIN;

/// The offset of the log lines, in seconds east of UTC, or UTC with a `Z` where the setting is off.
/// A clone is the same cell.
#[derive(Clone)]
pub(crate) struct Zone(Arc<Shared>);

struct Shared {
    cell: AtomicI32,
    /// The thread that finds the offset again has started.
    started: AtomicBool,
}

impl Default for Zone {
    fn default() -> Self {
        Self(Arc::new(Shared {
            cell: AtomicI32::new(UTC),
            started: AtomicBool::new(false),
        }))
    }
}

impl Zone {
    /// The offset that a line writes, or `None` where the lines carry UTC with a `Z`.
    pub(super) fn offset(&self) -> Option<i32> {
        match self.0.cell.load(Ordering::Relaxed) {
            UTC => None,
            seconds => Some(seconds),
        }
    }

    /// Write `offset` into the cell, or `Z` for `None`.
    pub(super) fn set(&self, offset: Option<i32>) {
        self.0.cell.store(offset.unwrap_or(UTC), Ordering::Relaxed);
    }

    /// The setting turned off: lines carry UTC with a `Z` again.
    pub(super) fn turn_off(&self) {
        self.set(None);
    }

    /// The setting turned on: find the offset now, and keep finding it. A machine with no zone
    /// gives UTC as the offset 0, with one warning.
    pub(super) fn turn_on(&self) {
        // The offset that the library gives is always written. Where the machine has no zone the
        // library gives 0, and the warning says so.
        self.set(Some(offset_at(SystemTime::now()).unwrap_or(0)));
        if !has_zone_now() {
            tracing::warn!(
                "log_local_time is on, but this machine has no time zone that the server can \
                 read, so the log writes UTC"
            );
        }
        if !self.0.started.swap(true, Ordering::SeqCst) {
            self.start(REFRESH);
        }
    }

    /// Start the thread `log-zone`, which finds the offset each `period` while the setting is on.
    /// It ends at the first look after the last clone of the cell is gone. A thread that cannot
    /// start leaves the offset of the last revision, which the next revision that turns the setting
    /// on finds again.
    fn start(&self, period: Duration) {
        let cell: Weak<Shared> = Arc::downgrade(&self.0);
        let run = move || {
            loop {
                std::thread::sleep(period);
                let Some(shared) = cell.upgrade() else {
                    return;
                };
                Self(shared).refresh(SystemTime::now());
            }
        };
        if std::thread::Builder::new()
            .name(String::from("log-zone"))
            .spawn(run)
            .is_err()
        {
            self.0.started.store(false, Ordering::SeqCst);
            tracing::warn!(
                "the thread log-zone could not start, so the offset of the log lines changes only \
                 with a revision"
            );
        }
    }

    /// Find the offset at `at` and put it in the cell, but only where the setting is still on, so a
    /// find that a revision overtook cannot turn the local time on again. It writes what the
    /// library gives and asks nothing about the zone files again: the library reads the zone once,
    /// so a file that goes away later changes nothing until a restart, and the warning belongs to
    /// the revision that turns the setting on.
    fn refresh(&self, at: SystemTime) {
        let seconds = offset_at(at).unwrap_or(0);
        let _ = self
            .0
            .cell
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |held| {
                (held != UTC).then_some(seconds)
            });
    }
}

/// The timer of both forms of the log: the time as RFC 3339 with six digits of fraction, in UTC
/// with a `Z` or in the offset of the cell.
#[derive(Clone)]
pub(crate) struct Stamp(pub(super) Zone);

impl FormatTime for Stamp {
    fn format_time(&self, out: &mut Writer<'_>) -> fmt::Result {
        write_stamp(out, SystemTime::now(), self.0.offset())
    }
}

/// Write `at` as `2026-11-06T17:02:03.123456+01:00`, or with a `Z` where `offset` is `None`. A
/// moment before 1970 is the first of January 1970. An offset with seconds, which only a very old
/// rule of a zone gives, writes them, so the time still names the right moment.
pub(super) fn write_stamp(
    out: &mut impl fmt::Write,
    at: SystemTime,
    offset: Option<i32>,
) -> fmt::Result {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = i64::try_from(since.as_secs())
        .unwrap_or(i64::MAX)
        .saturating_add(i64::from(offset.unwrap_or(0)));
    let (year, month, day) = tadoru_core::retry::civil_from_days(seconds.div_euclid(86_400));
    let of_day = seconds.rem_euclid(86_400);
    write!(
        out,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}",
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60,
        since.subsec_micros(),
    )?;
    let Some(offset) = offset else {
        return out.write_char('Z');
    };
    let sign = if offset < 0 { '-' } else { '+' };
    let east = offset.unsigned_abs();
    write!(out, "{sign}{:02}:{:02}", east / 3600, east % 3600 / 60)?;
    match east % 60 {
        0 => Ok(()),
        seconds => write!(out, ":{seconds:02}"),
    }
}

/// The offset of the time zone of the machine at `at`, in seconds east of UTC, as the library
/// gives it, or `None` where the library cannot say. `localtime_r` gives 0 with no error where the
/// machine has no zone, which looks the same as a real UTC zone (review LG-A-014), so
/// [`has_zone_now`] tells the two apart, for the warning alone.
pub(super) fn offset_at(at: SystemTime) -> Option<i32> {
    let seconds = at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let moment = time::OffsetDateTime::from_unix_timestamp(i64::try_from(seconds).ok()?).ok()?;
    time::UtcOffset::local_offset_at(moment)
        .map(time::UtcOffset::whole_seconds)
        .ok()
}

/// Whether the machine has a zone now, by `TZ`, `TZDIR` and `/etc/localtime`.
pub(super) fn has_zone_now() -> bool {
    has_zone(
        std::env::var_os("TZ").as_deref(),
        Path::new("/etc/localtime"),
        &zoneinfo_dirs(std::env::var_os("TZDIR")),
    )
}

/// The places where a zone file is looked up by name. A `TZDIR` that is set and not empty is the
/// only place, as in the C library, and else the places of the common systems.
fn zoneinfo_dirs(tzdir: Option<std::ffi::OsString>) -> Vec<PathBuf> {
    match tzdir.filter(|dir| !dir.is_empty()) {
        Some(dir) => vec![PathBuf::from(dir)],
        None => [
            "/usr/share/zoneinfo",
            "/usr/lib/zoneinfo",
            "/usr/share/lib/zoneinfo",
            "/var/db/timezone/zoneinfo",
        ]
        .map(PathBuf::from)
        .into(),
    }
}

/// Whether the C library finds a zone, by the rules that it follows for `TZ`.
///
/// - With `TZ` unset, the zone is the file `localtime`.
/// - `TZ` empty is UTC, said on purpose, and counts as a zone.
/// - Otherwise `TZ` names a file, with a `:` before the name or without, an absolute path or a
///   name under one of `dirs`. Where no such file exists, the value can still be a rule of POSIX,
///   such as `CET-1CEST,M3.5.0,M10.5.0/3` or `UTC0`, which needs no file. The library drops a
///   leading `:` and then reads the rest the same way, so `:UTC0` is that rule too.
///
/// A value that is neither gives UTC in the library, and no zone here.
fn has_zone(tz: Option<&OsStr>, localtime: &Path, dirs: &[PathBuf]) -> bool {
    let is_file = |path: &Path| std::fs::metadata(path).is_ok_and(|found| found.is_file());
    let Some(tz) = tz else {
        return is_file(localtime);
    };
    let text = tz.to_string_lossy();
    let name = text.strip_prefix(':').unwrap_or(&text);
    if name.is_empty() {
        return true;
    }
    let path = Path::new(name);
    let named = match path.is_absolute() {
        true => is_file(path),
        false => dirs.iter().any(|dir| is_file(&dir.join(path))),
    };
    named || is_rule(name)
}

/// Whether `name` starts as a rule of POSIX: a name of three letters or more, or a name in angle
/// brackets, then an offset that starts with a digit and may have a sign.
fn is_rule(name: &str) -> bool {
    let rest = match name.strip_prefix('<') {
        Some(quoted) => quoted.split_once('>').map(|(_, rest)| rest),
        None => {
            let letters = name.bytes().take_while(u8::is_ascii_alphabetic).count();
            (letters >= 3).then(|| &name[letters..])
        }
    };
    rest.map(|rest| rest.strip_prefix(['+', '-']).unwrap_or(rest))
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests;
