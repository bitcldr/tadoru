//! The long-running tasks that keep the zones, the resolver and the cache current. The binary
//! starts each task, gives it what it reads, and stops it. This crate names neither the listeners,
//! ACME nor the API, and only the binary and `front` name this crate.

pub mod aname;
pub mod anchors;
pub mod audit_clean;
pub mod auth_log;
// Its caller is the task of the waits, which comes later.
#[allow(dead_code)]
mod evidence;
pub mod expiry_sweep;
pub mod learned;
pub mod negative;
pub mod notify;
pub mod record_prune;
pub mod resign;
pub mod secondary;
mod signing;
pub mod snapshots;
pub mod updates;
pub mod zone_clock;
// Its caller is the task of the waits, which comes later.
#[allow(dead_code)]
mod zone_seen;

/// Seconds since the Unix epoch, for the rows the command log stamps.
///
/// Before 1970 is not a time this server runs at, so a clock that says so gets zero rather than a
/// panic: a wrong timestamp in an audit row is better than a server that will not start.
pub fn unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// A task of the binary that ended without its result, by its id and how it ended. A log line or an
/// error names it so, and never by the message of a panic, which the panic hook writes to standard
/// error.
pub fn ended(error: &tokio::task::JoinError) -> tadoru_core::TaskEnded {
    let id = error.id().to_string().parse().unwrap_or_default();
    match error.is_panic() {
        true => tadoru_core::TaskEnded::panicked(id),
        false => tadoru_core::TaskEnded::cancelled(id),
    }
}
