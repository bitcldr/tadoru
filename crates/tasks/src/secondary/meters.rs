//! The metrics of the refresh task of the secondary zones: the tries that ended, the transfers in
//! by their outcome, and the secondary zones of the revision in force by their state.
//!
//! The octets of the transfers are counted where the messages are read, in the client of the
//! resolver, so a stream that the reader refused counts too.

use metrics::{counter, gauge};
use pipeline::telemetry::{SECONDARY_TRANSFERS, SECONDARY_TRIES, SECONDARY_ZONES};
use resolver::telemetry::{LOCAL_ROOT_IN_USE, LOCAL_ROOT_SERIAL};
use zone::copy::{CopyOutcome, CopyState, CopyTries};

/// The word of an outcome of a try, as the label of [`SECONDARY_TRIES`] reads it.
const fn outcome_word(outcome: CopyOutcome) -> &'static str {
    match outcome {
        CopyOutcome::Loaded => "loaded",
        CopyOutcome::Current => "current",
        CopyOutcome::Failed => "failed",
    }
}

/// Count a try that ended with `outcome`.
pub(super) fn tried(outcome: CopyOutcome) {
    counter!(SECONDARY_TRIES, "outcome" => outcome_word(outcome)).increment(1);
}

/// How one transfer in ended, as the label `outcome` of [`SECONDARY_TRANSFERS`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ended {
    /// The copy loaded, or the transfer found the copy current and the applier took it.
    Ok,
    /// The primary answered with an error code.
    Refused,
    /// A wait ran out: of a message, of the transfer, of a connect, of the build, or of the try at
    /// the lock.
    Timeout,
    /// A fault of the stream or of the connection with the primary.
    Stream,
    /// A link over TLS or QUIC failed for a reason that starts with `tls-`: the connect, the
    /// handshake, the certificate, a pin, the ALPN or the client identity. A fault of QUIC itself
    /// counts `stream`.
    Tls,
    /// The copy did not build, its differences did not apply, or its ZONEMD refused it.
    Build,
    /// The serial witness refused the copy, or the primary serves a serial behind it.
    Witness,
    /// A fault of this server: a refusal of the applier for a reason of this server, a write that
    /// failed, or a socket of this side.
    Local,
}

impl Ended {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::Stream => "stream",
            Self::Tls => "tls",
            Self::Build => "build",
            Self::Witness => "witness",
            Self::Local => "local",
        }
    }
}

/// Count a transfer in of `kind`, `ixfr` or `axfr`, over `transport`, `tcp`, `tls` or `quic`, that
/// ended as `ended`.
pub(super) fn transferred(kind: &'static str, transport: &'static str, ended: Ended) {
    counter!(
        SECONDARY_TRANSFERS,
        "kind" => kind,
        "transport" => transport,
        "outcome" => ended.as_str()
    )
    .increment(1);
}

/// The labels of [`SECONDARY_ZONES`]: the states of the report, and `off` for a zone that its
/// `zone.toml` turns off.
const STATES: [&str; 7] = [
    "unloaded", "fresh", "due", "retrying", "expired", "pending", "off",
];

/// The place of `state` in [`STATES`].
const fn place(state: CopyState) -> usize {
    match state {
        CopyState::Unloaded => 0,
        CopyState::Fresh => 1,
        CopyState::Due => 2,
        CopyState::Retrying => 3,
        CopyState::Expired => 4,
        CopyState::Pending => 5,
    }
}

/// The place of `off` in [`STATES`].
const OFF: usize = 6;

/// Set [`SECONDARY_ZONES`] for the secondaries of `snapshot`: each zone that is turned off counts
/// `off`, and each other one the state that `report` gives it, `pending` where the report does not
/// hold it. Every label is set, so a state that empties reads 0.
pub(super) fn states(snapshot: &settings::Snapshot, report: &CopyTries) {
    let mut counts = [0usize; STATES.len()];
    for id in snapshot.secondaries.iter() {
        let off = super::zone_of(snapshot, id).is_some_and(|zone| !zone.enabled());
        let at = match off {
            true => OFF,
            false => place(report.state_of(id)),
        };
        counts[at] += 1;
    }
    for (state, count) in STATES.into_iter().zip(counts) {
        gauge!(SECONDARY_ZONES, "state" => state).set(count as f64);
    }
}

/// Sets every label of [`SECONDARY_ZONES`] to 0 when it drops: at the end of the task, however it
/// ends, a stop, the end of the revisions or a panic of its loop.
pub(super) struct Zeroed;

impl Drop for Zeroed {
    fn drop(&mut self) {
        for state in STATES {
            gauge!(SECONDARY_ZONES, "state" => state).set(0.0);
        }
    }
}

/// Sets [`LOCAL_ROOT_IN_USE`] and [`LOCAL_ROOT_SERIAL`] to 0 when it drops, as [`Zeroed`] does for
/// the states: the task that sets them ended, so no look follows the slot any more. Only a task
/// that follows a local root holds one.
pub(super) struct RootZeroed;

impl Drop for RootZeroed {
    fn drop(&mut self) {
        gauge!(LOCAL_ROOT_IN_USE).set(0.0);
        gauge!(LOCAL_ROOT_SERIAL).set(0.0);
    }
}
