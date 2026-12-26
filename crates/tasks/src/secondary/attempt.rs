//! One try of a secondary zone over its primaries, in the order of `zone.toml`. With each primary:
//!
//! 1. The SOA check. An equal serial is a check that worked: the applier writes it, and the try
//!    ends `current`. A serial ahead, or a zone with no copy, goes on to the transfer from the
//!    same primary. A serial behind, or 2^31 away, fails this primary with the reason `behind`.
//!    A full try, after a revision that changed `zonemd`, asks for AXFR at the serial of the copy
//!    or ahead of it, so the copy meets the new value. A whole try, which an ask of the API with
//!    `full` starts, skips the check and asks for AXFR.
//! 2. The transfer: IXFR from the SOA of the copy, or AXFR where the zone holds none, in a place
//!    of the primary. An answer of the SOA alone is a check that worked only at the serial of the
//!    copy, and one behind fails this primary. The differences of an IXFR apply to the copy in
//!    memory. A fault of the apply, and an answer of FORMERR, NOTIMP or REFUSED to IXFR, ask for
//!    AXFR once from the same primary. An AXFR at a serial behind the copy, or 2^31 from it,
//!    fails this primary with the reason `behind` before the build. The serial witness under the
//!    lock judges each copy that goes on.
//! 3. The build of the copy and its ZONEMD verification, where `zonemd` is not `off`, together on
//!    one blocking thread, outside the lock and within the time of the try ([`super::zonemd`]). A
//!    copy that its verification refuses writes nothing: after IXFR the try asks for AXFR once
//!    from the same primary, and after AXFR this primary fails with the reason `zonemd`. Between
//!    the two, a copy that needs the word of its parent asks for the DS set of the zone, and the
//!    keys that it names prove the ZONEMD before the digest counts. A parent that proves nothing
//!    ends the try, since no other primary changes that. A check then extends such a copy only
//!    where this run proved it and it did not run out, and else the try asks for AXFR.
//! 4. The load: the temporary file of the copy with its mark outside the lock, then the load under
//!    the lock of the applier, which the try waits for to its end, past [`TRY_LIMIT`] too. A check
//!    that works waits for the lock the same way. Under the lock, the applier asks the try whether
//!    it still holds: within its time, and for the incarnation and the generation of its zone. It
//!    also refuses a zone that is turned off in the revision in force, a copy whose `zonemd` a
//!    revision changed since its verification, and a check of a try whose `zonemd` a revision
//!    changed. A try that no longer holds, or whose zone is off, changes nothing.
//!
//! A failure of the check, the transfer, the build or the load goes to the next primary. A load
//! that the applier refuses as late, for a zone that left or that a revision took away, for a zone
//! that is turned off, for a value of `zonemd` that a revision changed, or for a server that
//! stops ends the try, as does a temporary file that does not write: the next primary would meet
//! the same.
//!
//! A zone whose primaries are encrypted asks each entry over TLS or QUIC on one link of its own,
//! never over plain DNS ([`linked`]).

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use tadoru_core::UnixSeconds;

use config::{
    AskHolds, CheckAsk, CheckRefused, CopyAsk, CopyLoad, CopyLoaded, CopyTransfer, HeldCopy,
    LoadRefused, ParentWord,
};
use dns_proto::transfer::{Limits, TransferError, Transferred};
use dns_proto::{Name, RData, Rcode, Record, Serial};
use pipeline::{DnsService, ParentDs};
use resolver::zonemd::{ApexSets, ZonemdDistrust};
use resolver::{CheckFailed, TransferAsk, TransferFailed, UpstreamError};
use settings::zones::ZonemdPolicy;
use tadoru_core::TsigKey;
use tadoru_core::tsig::ReplyFault;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use zone::ZoneId;
use zone::copy::{
    Copy, CopyMark, CopyOutcome, CopyTimers, CopyTransferKind, CopyVerification, Signer,
    VerificationOutcome,
};
use zone::signed_file::Denial;
use zone::zonemd::{REASON_PARENT_UNKNOWN, ZonemdOutcome};
use zone_store::secondary_copies::PlaceError;

use super::meters::{self, Ended};
use super::zonemd::{self, Judged, Refusal, Verdict, Verification};
use super::{BOOK_WAIT, Definition, PER_PRIMARY, Seen, Shared, TRY_LIMIT, on_manager, seconds};
use crate::signing::Signing;

pub(super) mod linked;

use linked::Over;
#[cfg(test)]
pub(super) use linked::Prepared;
pub(super) use linked::{Linked, Sessions};

/// The target of the log events of this module: the path that it would have in the crate
/// `tadoru`, as the other tasks name theirs.
const TARGET: &str = "tadoru::secondary::attempt";

/// How often a try that waits for a place asks its gate again.
pub(super) const GATE_POLL: std::time::Duration = std::time::Duration::from_secs(1);

/// The places of the transfers from each primary address: at most [`PER_PRIMARY`] at once.
#[derive(Debug, Default)]
pub(super) struct Places {
    pub(super) primaries: Mutex<HashMap<SocketAddr, Arc<Semaphore>>>,
}

impl Places {
    /// A place of a transfer from `primary`, waited for until `until`, or `None` where none came
    /// free. A primary whose places are all free, and that no try waits for, leaves the map.
    pub(super) async fn take(
        &self,
        primary: SocketAddr,
        until: Instant,
    ) -> Option<OwnedSemaphorePermit> {
        let places = {
            let mut primaries = self
                .primaries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            primaries.retain(|_, places| {
                Arc::strong_count(places) > 1 || places.available_permits() < PER_PRIMARY
            });
            Arc::clone(
                primaries
                    .entry(primary)
                    .or_insert_with(|| Arc::new(Semaphore::new(PER_PRIMARY))),
            )
        };
        tokio::time::timeout_at(until, places.acquire_owned())
            .await
            .ok()?
            .ok()
    }

    /// [`Places::take`] while `gate` holds. The gate is asked before the wait, again at each
    /// [`GATE_POLL`] of it, and once more when the wait ends, so a try that a revision stopped
    /// waits at most that long more, a try that waits keeps its turn, and a place that came free
    /// after the gate failed goes back at once. `Err` where the gate failed.
    pub(super) async fn take_while(
        &self,
        primary: SocketAddr,
        until: Instant,
        gate: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<Option<OwnedSemaphorePermit>, resolver::gate::Withdrawn> {
        let taken = self.take(primary, until);
        tokio::pin!(taken);
        while gate() {
            tokio::select! {
                taken = &mut taken => {
                    if gate() {
                        return Ok(taken);
                    }
                    // The gate failed since its last ask: the place goes back now.
                    drop(taken);
                    break;
                }
                () = tokio::time::sleep(GATE_POLL) => {}
            }
        }
        Err(resolver::gate::Withdrawn)
    }
}

/// How a try asks each primary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Way {
    /// The SOA check, then IXFR where the serial moved ahead, or AXFR where the zone holds no copy.
    Checked,
    /// The SOA check, then AXFR at the serial of the copy or ahead of it: the copy took its ZONEMD
    /// mark under another value of `zonemd` than the one in force.
    Marked,
    /// AXFR with no SOA check first: an ask of the API with `full`.
    Whole,
}

/// Why one primary, or the try, gave no copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Why {
    /// The primary serves a serial behind the one of the copy or of the serial witness, or 2^31
    /// from it.
    Behind { serial: Serial, copy: Serial },
    /// The primary changed its zone and kept its serial: the serial witness holds other records
    /// at it.
    KeptSerial { serial: Serial },
    /// The ZONEMD verification refused the whole copy of the primary.
    Zonemd(Refusal),
    /// The check or the transfer took no answer whose TSIG record checked: the first fault.
    Tsig(ReplyFault),
    /// The key of the primaries of the zone, from its `primary_key` or from a table of its
    /// catalog zone, is not in the key set, so the try sent nothing.
    NoKey(Name<'static>),
    /// The primaries of the zone are encrypted, and the refresh task has no client of TLS or QUIC,
    /// so the try sent nothing.
    Encrypted,
    /// The link to an encrypted primary failed: the reason of the try, such as `tls-pin`, and the
    /// words without the primary.
    Tls { reason: &'static str, words: String },
    /// A refusal that the try passed by, in its words without the primary: a refused SOA query or
    /// an IXFR refused in one whole first frame over TLS or QUIC, after which the try asked again
    /// on the same link, or a copy of an IXFR that this side refused, after which it asked the AXFR
    /// on one new link. A primary that loads after it still shows it in the detail.
    Passed(String),
    /// Any other failure, in the words that a viewer of the zone reads.
    Other(String),
}

impl fmt::Display for Why {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Behind { serial, copy } => write!(out, "behind {serial} < {copy}"),
            Self::KeptSerial { serial } => write!(
                out,
                "kept serial {serial} with other records than this server served"
            ),
            Self::Zonemd(refusal) => refusal.fmt(out),
            Self::Tsig(fault) => write!(out, "{}: {fault}", fault.reason()),
            Self::NoKey(key) => write!(
                out,
                "tsig-no-key: the zone takes the TSIG key {} for its primaries. It comes from its \
                 own zone.toml, or from [member] or a [[group]] of its catalog zone. This server \
                 does not hold it, so the try sent nothing",
                settings::transfer::shown_key(key)
            ),
            Self::Encrypted => out.write_str(
                "tls-unserved: the primaries of the zone are encrypted, and the refresh task has no \
                 client of TLS or QUIC, so the try sent nothing",
            ),
            Self::Tls { reason, words } => write!(out, "{reason}, {words}"),
            Self::Passed(words) | Self::Other(words) => out.write_str(words),
        }
    }
}

/// A primary that failed, or the try where no primary was asked, and why.
#[derive(Debug, Clone)]
pub(super) struct Failure {
    pub(super) primary: Option<SocketAddr>,
    pub(super) why: Why,
}

impl fmt::Display for Failure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.primary {
            Some(primary) => write!(out, "{primary}: {}", self.why),
            None => write!(out, "{}", self.why),
        }
    }
}

/// What one try gave.
#[derive(Debug, Clone)]
pub(super) struct Tried {
    pub(super) outcome: CopyOutcome,
    /// The last transfer that the try asked for.
    pub(super) transfer: CopyTransferKind,
    /// The primary that loaded the copy or found it current.
    pub(super) primary: Option<SocketAddr>,
    /// The transport of that primary: `tcp`, `tls` or `quic`.
    pub(super) transport: Option<&'static str>,
    /// The serial that loaded or was found current.
    pub(super) serial: Option<Serial>,
    /// The form of the chain of that copy, where its primary signs the zone.
    pub(super) denial: Option<Denial>,
    /// The warnings of the copy that loaded.
    pub(super) warnings: usize,
    pub(super) failures: Vec<Failure>,
    /// The copy that the applier held at the end of the try, where the try could read it. A try
    /// that committed a load or a check reads no book: [`Tried::committed`] holds the copy.
    pub(super) book: Option<Option<Seen>>,
    /// The copy that the book held after the load or the check of the try, as the commit gave it
    /// under the lock of the applier.
    pub(super) committed: Option<Seen>,
    /// The last ZONEMD verification of a copy in the try.
    pub(super) verification: Option<CopyVerification>,
    /// The mark of the copy that loaded, or that a transfer found current.
    pub(super) mark: Option<CopyMark>,
    /// The value of `zonemd` of the try, where it wrote [`Tried::mark`].
    pub(super) marked_under: Option<ZonemdPolicy>,
    /// Each copy of the try that its verification refused, with the primary that gave it.
    pub(super) refusals: Vec<(SocketAddr, Refusal)>,
    /// The pairs of the ZONEMD records of the copy that loaded or that a transfer found current,
    /// where this build supports none of them.
    pub(super) unsupported: Vec<(u8, u8)>,
    /// The name of the TSIG key that the try signed with, or would have where the set lacks it.
    /// The log names it, since a revision can name another key while the try runs.
    pub(super) key: Option<Name<'static>>,
    /// Whether the try ran on an unproven copy, under a `primary_key` that did not sign it, and
    /// committed a copy that the key signed, as `Loaded` or `Current`.
    pub(super) proved: bool,
}

impl Tried {
    /// A try that failed with `failures` and has asked nothing yet.
    pub(super) fn failed(failures: Vec<Failure>) -> Self {
        Self {
            outcome: CopyOutcome::Failed,
            transfer: CopyTransferKind::None,
            primary: None,
            transport: None,
            serial: None,
            denial: None,
            warnings: 0,
            failures,
            book: None,
            committed: None,
            verification: None,
            mark: None,
            marked_under: None,
            refusals: Vec::new(),
            unsupported: Vec::new(),
            key: None,
            proved: false,
        }
    }

    /// A try that failed with `words` and asked nothing.
    pub(super) fn stopped(words: &str) -> Self {
        Self::failed(vec![Failure {
            primary: None,
            why: Why::Other(String::from(words)),
        }])
    }

    /// The words of the try, which the report holds: the primary and the serial, then the reason
    /// of each primary that failed.
    pub(super) fn detail(&self) -> String {
        let failures: Vec<String> = self.failures.iter().map(ToString::to_string).collect();
        let done = match (self.outcome, self.primary, self.serial) {
            (CopyOutcome::Loaded, Some(primary), Some(serial)) => {
                let by = match self.transfer {
                    CopyTransferKind::Ixfr => "IXFR",
                    CopyTransferKind::Axfr | CopyTransferKind::None => "AXFR",
                };
                let warnings = match self.warnings {
                    0 => String::new(),
                    1 => String::from(", with 1 warning"),
                    count => format!(", with {count} warnings"),
                };
                Some(format!("{primary} gave serial {serial} by {by}{warnings}"))
            }
            (CopyOutcome::Current, Some(primary), Some(serial)) => Some(format!(
                "{primary} holds serial {serial}, so the copy is current"
            )),
            _ => None,
        };
        match (done, failures.is_empty()) {
            (Some(done), true) => done,
            (Some(done), false) => format!("{done}; before it {}", failures.join("; ")),
            (None, true) => String::from("no primary answered"),
            (None, false) => failures.join("; "),
        }
    }
}

/// How the try with one primary ended where it worked.
/// Each holds the copy that the book holds after the commit.
pub(in crate::secondary) enum Done {
    Loaded {
        serial: Serial,
        warnings: usize,
        mark: CopyMark,
        held: HeldCopy,
    },
    /// The copy is current: a check, or a transfer of the copy that serves, which wrote `mark`.
    Current {
        serial: Serial,
        mark: Option<CopyMark>,
        held: HeldCopy,
    },
}

/// How the try with one primary ended where it failed: the try asks the next primary, or ends.
pub(super) enum Stop {
    Next(Why),
    End(Why),
}

/// The bounds of the reader of a transfer in: both SOA records count among its records.
pub(super) fn limits() -> Limits {
    Limits {
        records: zone::MAX_RECORDS + 1,
        messages: resolver::transfer::TRANSFER_IN_MESSAGES,
        octets: resolver::transfer::TRANSFER_IN_OCTETS,
    }
}

/// The serial of an SOA record.
pub(super) fn serial_of(record: &Record<'_>) -> Option<Serial> {
    match &record.rdata {
        RData::Soa(soa) => Some(soa.serial),
        _ => None,
    }
}

/// The words of a refusal of the applier that a viewer of the zone reads. A refusal that names a
/// file says only that it is in the log, where the warning with the file goes.
pub(super) fn spoken(id: &ZoneId, refused: &dyn fmt::Display, names_a_file: bool) -> String {
    if !names_a_file {
        return refused.to_string();
    }
    tracing::warn!(target: TARGET, zone = %id, error = %refused, "a copy of a secondary zone was not kept");
    String::from("the copy was not kept on the disk. The log says why")
}

/// Whether `error` holds every write of the copy of a secondary back until a person acts: a mount
/// at the directory of the zone, or a system with no `openat2` where a file of the copy must go.
pub(super) fn held_back(error: &PlaceError) -> bool {
    matches!(error, PlaceError::MountPoint(_) | PlaceError::NoBeneath(_))
}

/// The words of a refused write of the copy or of its check, `refused`, which `place` caused. A
/// write that a mount or no `openat2` holds back logs at error, and its words name the cause and
/// what follows: no later copy or check is kept, so the copy runs out at its deadline. Any other
/// refusal speaks as [`spoken`].
pub(super) fn spoken_place(id: &ZoneId, refused: &dyn fmt::Display, place: &PlaceError) -> String {
    if !held_back(place) {
        return spoken(id, refused, true);
    }
    tracing::error!(target: TARGET, zone = %id, error = %refused, "a copy of a secondary zone was not kept, and no copy or check of the zone is kept until a person acts");
    format!(
        "the copy was not kept on the disk: {refused}. No later copy or check of the zone is kept \
         until that changes, so the copy runs out at its deadline"
    )
}

/// Run `count`, which counts in the metrics. A test can give the blocking threads of the tries a
/// recorder, as they hold no recorder of the test.
pub(super) fn metered<T>(shared: &Shared, count: impl FnOnce() -> T) -> T {
    #[cfg(test)]
    if let Some(recorder) = shared.hooks.recorder.get() {
        return metrics::with_local_recorder(recorder, count);
    }
    #[cfg(not(test))]
    let _ = shared;
    count()
}

/// The verification of `copy` judged under `policy`, on the blocking thread of its build.
fn verdict(shared: &Shared, policy: ZonemdPolicy, copy: &Copy) -> Judged {
    #[cfg(test)]
    shared.hooks.before_verification();
    let verification = Verification::of(copy);
    let serial = copy.zone().soa().serial;
    metered(shared, || {
        zonemd::judged(policy, verification, serial, shared.wall.now())
    })
}

/// The stop of a try for a refusal of a load.
pub(super) fn load_stop(id: &ZoneId, refused: &LoadRefused) -> Stop {
    match refused {
        LoadRefused::Stopping
        | LoadRefused::NotSettled { .. }
        | LoadRefused::Late
        | LoadRefused::Left
        | LoadRefused::Off
        | LoadRefused::Gone(_)
        | LoadRefused::Changed { .. }
        | LoadRefused::KeyChanged { .. }
        | LoadRefused::ChannelChanged
        | LoadRefused::Role
        | LoadRefused::SignedCatalog
        | LoadRefused::Unproven
        | LoadRefused::ParentMoved
        | LoadRefused::ParentUnasked
        | LoadRefused::Unencrypted => Stop::End(Why::Other(refused.to_string())),
        LoadRefused::SameSerial { serial } => Stop::Next(Why::KeptSerial { serial: *serial }),
        LoadRefused::Behind { serial, witness } => Stop::Next(Why::Behind {
            serial: *serial,
            copy: *witness,
        }),
        LoadRefused::Source(place) | LoadRefused::Check(place) => {
            Stop::Next(Why::Other(spoken_place(id, refused, place)))
        }
        LoadRefused::Row(_)
        | LoadRefused::Files(_)
        | LoadRefused::Revision(_)
        | LoadRefused::Held(_) => Stop::Next(Why::Other(spoken(id, refused, true))),
        LoadRefused::Witness { .. } | LoadRefused::Set(_) => {
            Stop::Next(Why::Other(refused.to_string()))
        }
    }
}

/// How a transfer ended whose load or check the applier refused as `refused`. A refusal for a
/// reason of this server is `local`, one of the serial witness is `witness`, and one of a try past
/// its time at the lock is `timeout`.
pub(super) fn load_class(refused: &LoadRefused) -> Ended {
    match refused {
        LoadRefused::Late => Ended::Timeout,
        LoadRefused::SameSerial { .. }
        | LoadRefused::Behind { .. }
        | LoadRefused::Witness { .. } => Ended::Witness,
        LoadRefused::Set(_) => Ended::Build,
        LoadRefused::Stopping
        | LoadRefused::NotSettled { .. }
        | LoadRefused::Left
        | LoadRefused::Off
        | LoadRefused::Gone(_)
        | LoadRefused::Changed { .. }
        | LoadRefused::KeyChanged { .. }
        | LoadRefused::ChannelChanged
        | LoadRefused::Role
        | LoadRefused::SignedCatalog
        | LoadRefused::Unproven
        | LoadRefused::ParentMoved
        | LoadRefused::ParentUnasked
        | LoadRefused::Unencrypted
        | LoadRefused::Source(_)
        | LoadRefused::Check(_)
        | LoadRefused::Row(_)
        | LoadRefused::Files(_)
        | LoadRefused::Revision(_)
        | LoadRefused::Held(_) => Ended::Local,
    }
}

/// How a transfer ended that gave no answer, as `failed`. An error code of the primary is
/// `refused`. A socket of this side, the budget of the sockets, a source of no address of the
/// family of the primary, a bind of the source that failed and a query that did not write are
/// `local`. A connect that the primary refused or reset, and every other fault of the connection
/// or of the stream, are `stream`.
pub(super) fn failure_class(failed: &TransferFailed) -> Ended {
    match failed {
        TransferFailed::Stream {
            source: TransferError::Rcode(_),
            ..
        } => Ended::Refused,
        // A TSIG fault is a fault of the stream, also a TSIG error of the primary: that error is a
        // claim of the peer that no signature covers, and `refused` is a refusal that one does.
        TransferFailed::Stream { .. } | TransferFailed::Tsig { .. } => Ended::Stream,
        TransferFailed::Withdrawn { .. } => Ended::Local,
        TransferFailed::Paused { .. } | TransferFailed::Overran { .. } => Ended::Timeout,
        TransferFailed::Socket(error) => socket_class(error),
    }
}

/// How a transfer ended whose socket failed as `error`, as [`failure_class`] reads it.
fn socket_class(error: &UpstreamError) -> Ended {
    match error {
        UpstreamError::TimedOut { .. } => Ended::Timeout,
        UpstreamError::NoSource { .. }
        | UpstreamError::NoSocketsLeft { .. }
        | UpstreamError::Unparsable { .. } => Ended::Local,
        UpstreamError::Socket { source, .. }
            if matches!(
                source.kind(),
                std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::AddrInUse
            ) =>
        {
            Ended::Local
        }
        _ => Ended::Stream,
    }
}

/// How a transfer ended whose link failed as `failed`, at the new link after a copy that this side
/// refused or on the link itself. A revision is `local`, and a socket of this side counts as the
/// socket of a plain transfer does ([`failure_class`]), so a full budget is `local`. A failure whose
/// reason starts with `tls-` is `tls`. Every other failure of the link is `stream`, so a fault of
/// QUIC itself counts `stream`.
pub(super) fn link_class(failed: &resolver::xot::LinkFailed) -> Ended {
    match failed {
        resolver::xot::LinkFailed::Withdrawn { .. } => Ended::Local,
        resolver::xot::LinkFailed::Socket(error) => socket_class(error),
        other
            if other
                .reason()
                .is_some_and(|reason| reason.starts_with("tls-")) =>
        {
            Ended::Tls
        }
        _ => Ended::Stream,
    }
}

/// What a transfer leaves the try with: its end with this primary, or AXFR from the same primary,
/// with why the answer gave no copy. A try over TLS or QUIC keeps that reason in its detail.
pub(in crate::secondary) enum Turn {
    Done(Result<Done, Stop>),
    Whole(Why),
}

impl Turn {
    /// The turn of a transfer whose copy went to the load, which gave `loaded`.
    fn loaded(loaded: Result<Done, (Stop, Ended)>) -> (Self, Ended) {
        match loaded {
            Ok(done) => (Self::Done(Ok(done)), Ended::Ok),
            Err((stop, ended)) => (Self::Done(Err(stop)), ended),
        }
    }
}

/// The channel turn of a zone that a try read when it started, and its cell, which each later
/// revision moves. It has no default: a zone whose channel the task did not read takes
/// [`Channel::unread`], whose gate never passes.
#[derive(Debug, Clone)]
pub(super) struct Channel {
    pub(super) turn: u64,
    pub(super) cell: config::ChannelTurn,
}

impl Channel {
    /// The channel of a zone for which the read of the task gave none: a cell of its own, which
    /// no revision moves, and a turn that no cell holds, since the book counts each turn up from
    /// 1 and never reaches it. So a try with it sends nothing, plain or encrypted: its gate fails
    /// before any dial.
    pub(super) fn unread() -> Self {
        Self {
            turn: u64::MAX,
            cell: config::ChannelTurn::default(),
        }
    }
}

/// One try of the zone `id` of `definition`, with `client`, which asks each primary in the `way`
/// of the try. Encrypted primaries are asked over TLS or QUIC with the clients of `linked`, which
/// keeps the TLS of the zone for its next try.
#[allow(clippy::too_many_arguments)] // The parts of one try, each of its own kind.
pub(super) async fn attempt_linked(
    shared: Arc<Shared>,
    client: resolver::UpstreamClient,
    id: ZoneId,
    (incarnation, generation, key_turn, channel): (u64, u64, u64, Channel),
    definition: Definition,
    way: Way,
    signing: Signing,
    linked: &mut Linked,
) -> Tried {
    let until = Instant::now() + TRY_LIMIT;
    #[cfg(test)]
    #[allow(clippy::panic)]
    if shared
        .hooks
        .panic_next
        .swap(false, std::sync::atomic::Ordering::SeqCst)
    {
        panic!("a test panics this try");
    }
    // Encrypted primaries with no client of TLS or QUIC end the try before anything goes out, and
    // before the key and the book: a plain exchange in place of one over TLS or QUIC is a
    // downgrade.
    if definition.channel.encrypted().is_some() && linked.clients.is_none() {
        let mut tried = Tried::failed(vec![Failure {
            primary: None,
            why: Why::Encrypted,
        }]);
        tried.key = definition.key.clone();
        return tried;
    }
    // A key that the set does not hold ends the try before anything goes out: an exchange with
    // no signature in place of a signed one would be a quiet downgrade.
    let key = match signing {
        Ok(key) => key,
        Err(name) => {
            let mut tried = Tried::failed(vec![Failure {
                primary: None,
                why: Why::NoKey(name.clone()),
            }]);
            tried.key = Some(name);
            return tried;
        }
    };
    // The read of the book waits for the lock of the applier, within the time of the try.
    let looked = id.clone();
    #[cfg(test)]
    shared
        .hooks
        .proof_reads
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let read = on_manager(&shared, move |manager, _| {
        manager.zones().held_copy_proof(&looked)
    });
    let (held, proof) = match tokio::time::timeout_at(until, read).await {
        Ok(Ok(held)) => held,
        Ok(Err(why)) => return Tried::failed(vec![Failure { primary: None, why }]),
        Err(_) => {
            let why = Why::Other(String::from(
                "the copy of the applier did not read within the time of the try",
            ));
            return Tried::failed(vec![Failure { primary: None, why }]);
        }
    };
    // A copy that the key in force did not sign, which came unsigned or under another key, or the
    // copy of a catalog over TLS or QUIC that no whole transfer under its channel proved in this
    // run. Only a whole transfer replaces it.
    let way = match proof.whole {
        true => Way::Whole,
        false => way,
    };
    // The entries of encrypted primaries in the order of the try, and the TLS of the zone.
    let mut prepared = match linked::Prepared::of(&definition, linked) {
        Ok(prepared) => prepared,
        Err(why) => {
            let mut tried = Tried::failed(vec![Failure { primary: None, why }]);
            tried.key = definition.key.clone();
            return tried;
        }
    };
    let linked_gate = linked::gate(&shared, &channel);
    // The gate of each send of the try, one read of its cell: no revision since its start changed
    // how the zone asks its primaries, or took the zone away. The applier moves the turn before
    // the query path takes such a revision, and over a change and a change back. A try whose
    // channel is not the one noted for the zone, or whose zone a publish left unsettled, holds a
    // turn that no cell holds.
    let channel_turn = channel.turn;
    let gate = move || channel.cell.now() == channel.turn;
    let mut tried = Tried::failed(Vec::new());
    tried.key = definition.key.clone();
    let targets = match &prepared {
        Some(prepared) => prepared.targets(),
        None => definition
            .primaries
            .iter()
            .map(|&primary| (primary, None))
            .collect(),
    };
    for (primary, entry) in targets {
        if Instant::now() >= until {
            tried.failures.push(Failure {
                primary: None,
                why: Why::Other(String::from("the try ran out of its time")),
            });
            break;
        }
        // The gate before each primary: a try whose gate failed binds no socket, and its words name
        // the primary once. The client asks the gate again right before each TCP connect. It comes
        // after the steps that end an encrypted try with no clients, so such a try still says why.
        // A link asks the gate of its own.
        if entry.is_none() && !gate() {
            tried.failures.push(Failure {
                primary: Some(primary),
                why: Why::Other(resolver::gate::Withdrawn.to_string()),
            });
            break;
        }
        // An encrypted try asks each entry on its link alone, never over plain DNS.
        let over = match (prepared.as_mut(), entry) {
            (None, None) => Over::Plain,
            (Some(prepared), Some(entry)) => {
                match prepared
                    .link(&shared, &client, entry, until, &linked_gate)
                    .await
                {
                    Ok(over) => over,
                    Err(Stop::Next(why)) => {
                        let primary = Some(primary);
                        tried.failures.push(Failure { primary, why });
                        continue;
                    }
                    Err(Stop::End(why)) => {
                        let primary = Some(primary);
                        tried.failures.push(Failure { primary, why });
                        break;
                    }
                }
            }
            (None, Some(_)) | (Some(_), None) => break,
        };
        let mut with = With {
            incarnation,
            generation,
            key_turn,
            channel_turn,
            shared: &shared,
            client: &client,
            id: &id,
            definition: &definition,
            gate: &gate,
            key: key.as_ref(),
            rekey: proof.rekey,
            primary,
            until,
            transfer: tried.transfer,
            verification: None,
            refusals: Vec::new(),
            unsupported: Vec::new(),
            passed: Vec::new(),
            over,
            parent: None,
        };
        let asked = with.ask(held.as_ref(), way).await;
        with.release().await;
        let passed = with.passed.drain(..).map(|words| Failure {
            primary: Some(primary),
            why: Why::Passed(words),
        });
        tried.failures.extend(passed);
        tried.transfer = with.transfer;
        if let Some(verification) = with.verification.take() {
            tried.verification = Some(verification);
        }
        tried
            .refusals
            .extend(with.refusals.drain(..).map(|refusal| (primary, refusal)));
        match asked {
            Ok(done) => {
                let (outcome, serial, warnings, mark, held) = match done {
                    Done::Loaded {
                        serial,
                        warnings,
                        mark,
                        held,
                    } => (CopyOutcome::Loaded, serial, warnings, Some(mark), held),
                    Done::Current { serial, mark, held } => {
                        (CopyOutcome::Current, serial, 0, mark, held)
                    }
                };
                tried.committed = Some(Seen::of(&held));
                tried.denial = held.copy().zone().copy_denial();
                if mark.is_some() {
                    tried.mark = mark;
                    tried.marked_under = Some(definition.zonemd);
                    tried.unsupported = std::mem::take(&mut with.unsupported);
                }
                tried.outcome = outcome;
                tried.proved = proof.whole;
                tried.primary = Some(primary);
                tried.transport = Some(with.over.transport());
                tried.serial = Some(serial);
                tried.warnings = warnings;
                break;
            }
            Err(Stop::Next(why)) => tried.failures.push(Failure {
                primary: Some(primary),
                why,
            }),
            Err(Stop::End(why)) => {
                tried.failures.push(Failure {
                    primary: Some(primary),
                    why,
                });
                break;
            }
        }
    }
    if let Some(prepared) = prepared {
        prepared.keep(linked);
    }
    // A try that committed knows the copy of the book from its commit. Any other reads the book
    // at its end, no longer than a turn of the task, and the task keeps the copy that it saw
    // where the read does not end. The expiry reads neither: it follows the published zones.
    if tried.committed.is_none() {
        let looked = id.clone();
        let read = on_manager(&shared, move |manager, shared| {
            #[cfg(test)]
            let _held = shared
                .hooks
                .hold_end_read
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            #[cfg(not(test))]
            let _ = shared;
            manager.zones().held_copy(&looked).as_ref().map(Seen::of)
        });
        tried.book = tokio::time::timeout(BOOK_WAIT, read)
            .await
            .ok()
            .and_then(Result::ok);
    }
    #[cfg(test)]
    drop(shared.hooks.hold_try_end.lock().await);
    tried
}

/// The try of one zone with one primary.
struct With<'a> {
    /// The incarnation of the zone that the try started for.
    incarnation: u64,
    /// The generation of the zone in the applier that the try started for.
    generation: u64,
    /// The key turn of the zone in the applier that the try started for.
    key_turn: u64,
    /// The channel turn of the zone in the applier that the try started for.
    channel_turn: u64,
    shared: &'a Arc<Shared>,
    client: &'a resolver::UpstreamClient,
    id: &'a ZoneId,
    definition: &'a Definition,
    /// The gate of each send of the try, which the client asks at each poll of a socket.
    gate: &'a (dyn Fn() -> bool + Send + Sync),
    /// The TSIG key that signs each query of the try, fixed at its start.
    key: Option<&'a Arc<TsigKey>>,
    /// The copy is unproven under the key in force, so a whole copy behind it may load: the
    /// applier moves the serial witness to it once.
    rekey: bool,
    primary: SocketAddr,
    until: Instant,
    /// The last transfer that the try asked for.
    transfer: CopyTransferKind,
    /// The last ZONEMD verification of a copy of this primary.
    verification: Option<CopyVerification>,
    /// Each copy of this primary that its verification refused.
    refusals: Vec<Refusal>,
    /// The pairs of the last copy that its verification let load with no supported pair.
    unsupported: Vec<(u8, u8)>,
    /// The words of each refusal of this primary that the try passed by.
    passed: Vec<String>,
    /// Over plain DNS, or on the link of an encrypted entry.
    over: Over<'a>,
    /// What the parent of the zone proved for the last copy, with the service that says whether it
    /// still stands. `None` where that copy asked no parent.
    parent: Option<(DnsService, Arc<ParentDs>)>,
}

impl With<'_> {
    /// What the try asks of the lock of a load or a check: the EDNS EXPIRE of the answer, and
    /// whether the try holds, on the clock of the try and by the incarnation of its zone.
    fn copy_ask(&self, expire: Option<u32>) -> CopyAsk {
        let (shared, id, incarnation) =
            (Arc::clone(self.shared), self.id.clone(), self.incarnation);
        let until = self.until;
        CopyAsk {
            expire,
            generation: self.generation,
            holds: Box::new(move || {
                #[cfg(test)]
                shared
                    .hooks
                    .asked
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if Instant::now() >= until {
                    return AskHolds::Late;
                }
                match shared.incarnation_of(&id) == Some(incarnation) {
                    true => AskHolds::Holds,
                    false => AskHolds::Left,
                }
            }),
            key: self.definition.key.clone(),
            key_turn: self.key_turn,
            channel_turn: self.channel_turn,
            catalog: self.definition.catalog,
            parent: self.parent.clone().map(|(service, parent)| {
                let apex = self.definition.apex.clone();
                let verified = |of: &CopyVerification| {
                    of.dnssec && of.outcome == VerificationOutcome::Verified
                };
                ParentWord {
                    stands: Box::new(move || service.parent_stands(&apex, &parent)),
                    authenticated: self.verification.as_ref().is_some_and(verified),
                }
            }),
        }
    }

    /// The check, then the transfer where the serial moved ahead or the zone holds no copy. A
    /// `Marked` try asks for AXFR at the serial of the copy too, and a `Whole` try asks for AXFR
    /// with no check.
    async fn ask(&mut self, held: Option<&HeldCopy>, way: Way) -> Result<Done, Stop> {
        if way == Way::Whole {
            return self.transfer(None, held, true).await;
        }
        // A catalog zone can hold a signed copy from the time before it was one, and only a whole
        // transfer with no signature replaces it.
        let signed = held.is_some_and(|held| held.copy().zone().is_signed_copy());
        let full = way == Way::Marked || (self.definition.catalog && signed);
        let checked = match self.over {
            // A refused SOA query over a link: the transfer goes next on it, and an answer of the
            // SOA alone to its IXFR is the check.
            Over::Linked { .. } => match self.linked_check().await? {
                Some(checked) => checked,
                None => return self.transfer(held.filter(|_| !full), held, true).await,
            },
            Over::Plain => self
                .client
                .check_soa_while(
                    self.primary,
                    &self.definition.apex,
                    self.key,
                    self.until,
                    self.gate,
                )
                .await
                .map_err(|failed| match failed {
                    CheckFailed::Tsig { fault, .. } => Stop::Next(Why::Tsig(fault)),
                    // A revision changed how the zone asks its primaries: the try ends, and the
                    // next one asks as the revision in force says.
                    failed @ CheckFailed::Withdrawn { .. } => {
                        Stop::End(Why::Other(failed.to_string()))
                    }
                    failed => Stop::Next(Why::Other(failed.to_string())),
                })?,
        };
        let Some(held) = held else {
            return self.transfer(None, None, checked.edns()).await;
        };
        let copy = held.copy().zone().soa().serial;
        if checked.serial() == copy && !full {
            let (turn, _) = self.checked(held, checked.expire()).await;
            return match turn {
                Turn::Done(done) => done,
                Turn::Whole(why) => {
                    self.pass(&why);
                    self.transfer(None, Some(held), checked.edns()).await
                }
            };
        }
        if checked.serial() != copy && !checked.serial().is_ahead_of(copy) {
            return Err(Stop::Next(Why::Behind {
                serial: checked.serial(),
                copy,
            }));
        }
        let incremental = if full { None } else { Some(held) };
        self.transfer(incremental, Some(held), checked.edns()).await
    }

    /// IXFR from `start`, or AXFR where it is `None`, and AXFR once more where the answer to IXFR
    /// cannot apply to the copy. `held` is the copy that the applier holds: a whole answer behind
    /// it fails this primary before its build. Each transfer counts once in the metrics, with how
    /// it ended.
    async fn transfer(
        &mut self,
        start: Option<&HeldCopy>,
        held: Option<&HeldCopy>,
        edns: bool,
    ) -> Result<Done, Stop> {
        let copy = held.map(|held| held.copy().zone().soa().serial);
        let mut incremental = start;
        loop {
            let kind = match incremental {
                Some(_) => {
                    self.transfer = CopyTransferKind::Ixfr;
                    "ixfr"
                }
                None => {
                    self.transfer = CopyTransferKind::Axfr;
                    "axfr"
                }
            };
            let limits = match self.definition.catalog {
                true => super::catalog::catalog_limits(),
                false => limits(),
            };
            let (turn, ended) = match self.over {
                // The link holds its place of the primary from before its dial. A new link that
                // got no place, or that a revision stopped before its place, sent nothing, so it
                // counts no transfer, as a plain transfer with no place counts none.
                Over::Linked { .. } => {
                    #[cfg(test)]
                    self.held_before_transfer().await;
                    self.fetch(limits, incremental, start, copy).await?
                }
                Over::Plain => {
                    let ask = match incremental {
                        Some(from) => TransferAsk::ixfr(from.copy().zone().soa()),
                        None => TransferAsk::axfr(),
                    }
                    .with_edns(edns);
                    let transferred = {
                        // A try with no place sends nothing, so it counts no transfer. A try that
                        // a revision stopped waits for no place.
                        let places = &self.shared.places;
                        let taken = places.take_while(self.primary, self.until, self.gate).await;
                        let _place = match taken {
                            Ok(Some(place)) => place,
                            Ok(None) => {
                                return Err(Stop::Next(Why::Other(String::from(
                                    "no place of a transfer from the primary came free in the time of the try",
                                ))));
                            }
                            Err(_) => {
                                let primary = self.primary;
                                let withdrawn = TransferFailed::Withdrawn { primary };
                                return Err(Stop::End(Why::Other(withdrawn.to_string())));
                            }
                        };
                        #[cfg(test)]
                        self.held_before_transfer().await;
                        // The try asks the gate before the client, so a try that a revision
                        // stopped ends as revoked, also where the client would fail first for want
                        // of a socket. The client asks it again before each connect.
                        match (self.gate)() {
                            true => {
                                self.client
                                    .transfer_while(
                                        self.primary,
                                        &self.definition.apex,
                                        ask,
                                        self.key,
                                        limits,
                                        self.until,
                                        self.gate,
                                    )
                                    .await
                            }
                            false => Err(TransferFailed::Withdrawn {
                                primary: self.primary,
                            }),
                        }
                    };
                    self.turn(transferred, incremental, start, copy).await
                }
            };
            meters::transferred(kind, self.over.transport(), ended);
            match turn {
                Turn::Done(done) => return done,
                // A try over TLS or QUIC keeps why in its detail, also where the AXFR loads.
                Turn::Whole(why) => {
                    self.pass(&why);
                    incremental = None;
                }
            }
        }
    }

    /// Keep `why` in the detail of a try over TLS or QUIC, which goes on with the same primary.
    fn pass(&mut self, why: &Why) {
        if self.over.linked() {
            self.passed.push(why.to_string());
        }
    }

    /// Count a transfer that reached its call of the client, and wait for the test to let it go.
    #[cfg(test)]
    async fn held_before_transfer(&self) {
        self.shared
            .hooks
            .transfer_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        drop(self.shared.hooks.before_transfer.lock().await);
    }

    /// What one transfer gave, `transferred`, asked as IXFR from `incremental` or as AXFR, and how
    /// it ended. `start` is the copy that the try asked IXFR from first, and `copy` the serial of
    /// the copy that the applier holds.
    async fn turn(
        &mut self,
        transferred: Result<resolver::Received, TransferFailed>,
        incremental: Option<&HeldCopy>,
        start: Option<&HeldCopy>,
        copy: Option<Serial>,
    ) -> (Turn, Ended) {
        let failed = |failed: &dyn fmt::Display| Stop::Next(Why::Other(failed.to_string()));
        let received = match transferred {
            Ok(received) => received,
            // A primary that answers IXFR with a code of refusal can still give the whole
            // zone, so the try asks it for AXFR once.
            Err(TransferFailed::Stream {
                source:
                    TransferError::Rcode(rcode @ (Rcode::FORMERR | Rcode::NOTIMP | Rcode::REFUSED)),
                ..
            }) if incremental.is_some() => {
                tracing::debug!(target: TARGET, zone = %self.id, primary = %self.primary, %rcode, "the primary refused IXFR, so the try asks for AXFR");
                let why = Why::Other(format!("answered the IXFR with {rcode}"));
                return (Turn::Whole(why), Ended::Refused);
            }
            // The differences of a catalog zone can pass a bound of its transfer where its whole
            // zone does not, so the try asks for AXFR once, and the copy holds to the bound.
            Err(
                error @ TransferFailed::Stream {
                    source: TransferError::TooLarge(_),
                    ..
                },
            ) if incremental.is_some() && self.definition.catalog => {
                tracing::debug!(target: TARGET, zone = %self.id, primary = %self.primary, %error, "the IXFR of a catalog zone passed a bound, so the try asks for AXFR");
                let ended = failure_class(&error);
                return (Turn::Whole(Why::Other(error.to_string())), ended);
            }
            Err(TransferFailed::Tsig { fault, .. }) => {
                return (Turn::Done(Err(Stop::Next(Why::Tsig(fault)))), Ended::Stream);
            }
            // A revision changed how the zone asks its primaries: the try ends, with nothing more
            // sent, and the next one asks as the revision in force says.
            Err(error @ TransferFailed::Withdrawn { .. }) => {
                let stop = Stop::End(Why::Other(error.to_string()));
                return (Turn::Done(Err(stop)), Ended::Local);
            }
            Err(error) => return (Turn::Done(Err(failed(&error))), failure_class(&error)),
        };
        self.received(received, incremental, start, copy).await
    }

    /// What a whole answer `received` gave, asked as [`Self::turn`] says, and how it ended. The
    /// link of a try over TLS or QUIC went back before this.
    async fn received(
        &mut self,
        received: resolver::Received,
        incremental: Option<&HeldCopy>,
        start: Option<&HeldCopy>,
        copy: Option<Serial>,
    ) -> (Turn, Ended) {
        let failed = |failed: &dyn fmt::Display| Stop::Next(Why::Other(failed.to_string()));
        // A refusal that no other copy and no other primary changes.
        let ended = |refusal| {
            let stop = Stop::End(Why::Zonemd(refusal));
            (Turn::Done(Err(stop)), Ended::Local)
        };
        let expire = received.expire();
        let started = start.map(|start| start.copy().zone().soa().serial);
        match received.into_transferred() {
            // The reader gives the SOA alone at the serial of the copy or behind it. Ahead of
            // the copy, it reads on, and a stream that ends there fails as unfinished.
            Transferred::Current { soa } => match (start, started, serial_of(&soa)) {
                (Some(held), Some(copy), Some(serial)) if serial == copy => {
                    self.checked(held, expire).await
                }
                (Some(_), Some(copy), Some(serial)) => (
                    Turn::Done(Err(Stop::Next(Why::Behind { serial, copy }))),
                    Ended::Witness,
                ),
                _ => (
                    Turn::Done(Err(failed(&"the primary answered AXFR with its SOA alone"))),
                    Ended::Stream,
                ),
            },
            Transferred::Whole { soa, mut records } => {
                // A whole zone behind the copy fails this primary before its build. The
                // witness under the lock would refuse it too, with the same words. A copy that
                // the key in force has not proved yet is the exception: it came unsigned or under
                // another key.
                if let (Some(copy), Some(serial)) = (copy, serial_of(&soa))
                    && !self.rekey
                    && serial != copy
                    && !serial.is_ahead_of(copy)
                {
                    return (
                        Turn::Done(Err(Stop::Next(Why::Behind { serial, copy }))),
                        Ended::Witness,
                    );
                }
                records.push(soa);
                let (id, apex) = (self.id.clone(), self.definition.apex.clone());
                let build = match settings::zones::signer_of(self.definition.catalog) {
                    Signer::Taken => Copy::whole_signed,
                    Signer::Refused => Copy::whole,
                };
                let (copy, judged) = match self.built(move || build(id, apex, records)).await {
                    Ok(Ok(built)) => built,
                    Ok(Err(refused)) => {
                        let stop = failed(&format_args!("the copy is refused: {refused}"));
                        return (Turn::Done(Err(stop)), Ended::Build);
                    }
                    Err((stop, ended)) => return (Turn::Done(Err(stop)), ended),
                };
                // A whole copy of a catalog zone needs no check of its records: the reader of its
                // stream stops at the bound, which counts both SOA records.
                let mark = match self.judged(judged) {
                    Ok(mark) => mark,
                    Err(refusal) if refusal.ends() => return ended(refusal),
                    Err(refusal) => {
                        let stop = Stop::Next(Why::Zonemd(refusal));
                        return (Turn::Done(Err(stop)), Ended::Build);
                    }
                };
                Turn::loaded(self.load(copy, CopyTransfer::Whole, expire, mark).await)
            }
            Transferred::Incremental { differences, .. } => {
                let Some(from) = incremental else {
                    let stop = failed(&"the primary answered AXFR with differences");
                    return (Turn::Done(Err(stop)), Ended::Stream);
                };
                let transfer = CopyTransfer::incremental(&differences);
                let base = Arc::clone(from.copy());
                let signer = settings::zones::signer_of(self.definition.catalog);
                let build = move || match signer {
                    Signer::Taken => base.apply_signed(&differences),
                    Signer::Refused => base.apply(&differences),
                };
                match self.built(build).await {
                    // AXFR gives the same zone, so a copy past the bound asks the next primary.
                    Ok(Ok((copy, _))) if let Some(stop) = self.oversized(&copy) => {
                        (Turn::Done(Err(stop)), Ended::Build)
                    }
                    Ok(Ok((copy, judged))) => match self.judged(judged) {
                        Ok(mark) => Turn::loaded(self.load(copy, transfer, expire, mark).await),
                        Err(refusal) if refusal.ends() => ended(refusal),
                        // A primary whose differences were wrong can still hold the true
                        // zone, so the try asks it for AXFR once.
                        Err(refusal) => {
                            tracing::debug!(target: TARGET, zone = %self.id, primary = %self.primary, %refusal, "the copy of an IXFR fails its ZONEMD verification, so the try asks for AXFR, on a new link over TLS or QUIC");
                            (Turn::Whole(Why::Zonemd(refusal)), Ended::Build)
                        }
                    },
                    Ok(Err(fault)) => {
                        tracing::debug!(target: TARGET, zone = %self.id, primary = %self.primary, %fault, "the differences of an IXFR do not apply to the copy, so the try asks for AXFR, on a new link over TLS or QUIC");
                        let why = Why::Other(format!(
                            "the differences of an IXFR do not apply to the copy: {fault}"
                        ));
                        (Turn::Whole(why), Ended::Build)
                    }
                    Err((stop, ended)) => (Turn::Done(Err(stop)), ended),
                }
            }
            Transferred::OverTcp { .. } => (
                Turn::Done(Err(failed(&"the primary sent an answer of UDP over TCP"))),
                Ended::Stream,
            ),
        }
    }

    /// The refusal of `copy`, a copy of a catalog zone past the bound of its records, with the words
    /// of the bound, or `None` where the zone is no catalog zone or the copy holds to the bound.
    fn oversized(&self, copy: &Copy) -> Option<Stop> {
        let words =
            super::catalog::oversized(copy.zone().records()).filter(|_| self.definition.catalog)?;
        Some(Stop::Next(Why::Other(words)))
    }

    /// A check that worked at the serial of `held`, whose answer carried the EDNS EXPIRE
    /// `expire`: the applier writes it and moves the deadline, unless a revision changed `zonemd`
    /// since the start of the try. A copy that only the word of its parent proves asks for AXFR.
    async fn checked(&mut self, held: &HeldCopy, expire: Option<u32>) -> (Turn, Ended) {
        // The link waits on no lock of the applier.
        self.release().await;
        let (id, primary, zonemd) = (self.id.clone(), self.primary, self.definition.zonemd);
        let serial = held.copy().zone().soa().serial;
        let ask = self.copy_ask(expire);
        let done = on_manager(self.shared, move |manager, shared| {
            #[cfg(test)]
            let _held = shared.hooks.before_check();
            let at = shared.wall.now();
            // The lock decides the deadline, from the bounds in force then.
            let checked = CheckAsk {
                serial,
                from: primary,
                at,
                ask,
                zonemd,
            };
            let done = manager.zones().checked_asked(&id, &checked, || {
                UnixSeconds::new(seconds(shared.wall.now()))
            });
            #[cfg(test)]
            if let Some(place) = shared.hooks.place_refused(&id) {
                return Err(CheckRefused::Write(place));
            }
            #[cfg(test)]
            shared.hooks.after_commit(done.is_ok());
            done
        })
        .await;
        let done = match done {
            Ok(done) => done,
            Err(why) => return (Turn::Done(Err(Stop::End(why))), Ended::Local),
        };
        let ended = match &done {
            Ok(_) => Ended::Ok,
            Err(CheckRefused::Refused(refused)) => load_class(refused),
            Err(
                CheckRefused::Stopping
                | CheckRefused::NotHeld { .. }
                | CheckRefused::Write(_)
                | CheckRefused::Row(_),
            ) => Ended::Local,
        };
        let stop = match done {
            Ok(committed) => {
                let done = Done::Current {
                    serial,
                    mark: None,
                    held: committed.into_parts().1,
                };
                return (Turn::Done(Ok(done)), ended);
            }
            Err(CheckRefused::Refused(refused @ LoadRefused::ParentUnasked)) => {
                return (Turn::Whole(Why::Other(refused.to_string())), ended);
            }
            // The words of a check, not of a load, where the try no longer holds.
            Err(CheckRefused::Refused(LoadRefused::Late)) => Stop::End(Why::Other(String::from(
                "the check waited for the lock past the deadline of its try, so it is not taken",
            ))),
            Err(CheckRefused::Refused(LoadRefused::Left)) => Stop::End(Why::Other(String::from(
                "the zone left and came back while the check came, so it is not taken",
            ))),
            Err(CheckRefused::Refused(LoadRefused::Off)) => Stop::End(Why::Other(String::from(
                "the zone is turned off, so the check is not taken",
            ))),
            Err(CheckRefused::Refused(LoadRefused::Changed { verified, in_force })) => {
                Stop::End(Why::Other(format!(
                    "a revision changed zonemd from {} to {} while the check came, so the check \
                     is not taken",
                    verified.as_str(),
                    in_force.as_str()
                )))
            }
            Err(CheckRefused::Refused(refused)) => load_stop(self.id, &refused),
            Err(refused @ CheckRefused::Stopping) => Stop::End(Why::Other(refused.to_string())),
            Err(refused @ CheckRefused::NotHeld { .. }) => {
                Stop::Next(Why::Other(refused.to_string()))
            }
            Err(ref refused @ CheckRefused::Write(ref place)) => {
                Stop::Next(Why::Other(spoken_place(self.id, refused, place)))
            }
            Err(refused @ CheckRefused::Row(_)) => {
                Stop::Next(Why::Other(spoken(self.id, &refused, true)))
            }
        };
        (Turn::Done(Err(stop)), ended)
    }

    /// The build of a copy by `build`, and its ZONEMD verification where the value of the try is
    /// not `off`, together on one blocking thread, outside the lock of the applier and within the
    /// time of the try. The judge of the verification and its count in the metrics run on that
    /// thread too. A build that runs past the time ends the try: its work runs on, its
    /// verification still counts, and what it gives is dropped. Nothing is written.
    ///
    /// A copy that needs the word of its parent takes its verification after it ([`Self::proved`]).
    async fn built<E: Send + 'static>(
        &mut self,
        build: impl FnOnce() -> Result<Copy, E> + Send + 'static,
    ) -> Result<Result<(Copy, Option<Verdict>), E>, (Stop, Ended)> {
        #[cfg(test)]
        self.shared
            .hooks
            .builds
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.parent = None;
        let policy = self.definition.zonemd;
        let asks = move |copy: &Copy| policy.asks_parent(copy.zone().signed().is_some());
        let shared = Arc::clone(self.shared);
        let built = self
            .on_thread(move || {
                let copy = build()?;
                let verified = policy != ZonemdPolicy::Off && !asks(&copy);
                let judged = verified.then(|| Ok(verdict(&shared, policy, &copy)));
                Ok((copy, judged))
            })
            .await?;
        match built {
            Ok((copy, _)) if asks(&copy) => self.proved(copy).await.map(Ok),
            built => Ok(built),
        }
    }

    /// `work`, a part of the build of a copy, on a blocking thread within the time of the try.
    async fn on_thread<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, (Stop, Ended)> {
        match tokio::time::timeout_at(self.until, tokio::task::spawn_blocking(work)).await {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(_)) => Err((
                Stop::Next(Why::Other(String::from(
                    "the build of the copy stopped without an answer",
                ))),
                Ended::Build,
            )),
            Err(_) => Err((
                Stop::End(Why::Other(String::from(
                    "the build and the ZONEMD verification of the copy ran past the time of the try",
                ))),
                Ended::Timeout,
            )),
        }
    }

    /// `copy` with its verification against what its parent proves: the DS set of the parent names
    /// the keys, the keys prove the ZONEMD of the apex or that it has none, and the digest decides
    /// last. Where the parent proves that the zone is unsigned, the digest alone decides. A parent
    /// that proves nothing refuses the copy.
    async fn proved(&mut self, copy: Copy) -> Result<(Copy, Option<Verdict>), (Stop, Ended)> {
        let shared = Arc::clone(self.shared);
        let policy = self.definition.zonemd;
        let serial = copy.zone().soa().serial;
        let asked = match &shared.parents {
            // The question holds a whole resolution, so it lives on the heap and not in the future
            // of each try.
            Some(service) => Box::pin(service.parent_ds(&self.definition.apex, self.until))
                .await
                .map(|parent| (service.clone(), Arc::new(parent)))
                .map_err(|why| why.to_string()),
            None => Err(String::from("this task has no resolver to ask it")),
        };
        let (service, parent) = match asked {
            Ok(asked) => asked,
            Err(why) => {
                // `verify` asks for a signed copy too, so for such a copy `off` is the one way out.
                let off = match copy.zone().signed().is_some() {
                    true => {
                        ". Where no parent can prove it, zonemd = \"off\" in the zone.toml of this \
                         zone alone takes its signed copy, with no check of its digest or its \
                         signatures"
                    }
                    false => "",
                };
                let detail =
                    format!("the DS set of the parent of the zone is not known: {why}{off}");
                let refused = metered(&shared, || {
                    let (reason, at) = (REASON_PARENT_UNKNOWN, shared.wall.now());
                    zonemd::refused(reason, detail, false, serial, at)
                });
                return Ok((copy, Some(Err(refused))));
            }
        };
        self.parent = Some((service, Arc::clone(&parent)));
        self.on_thread(move || {
            let wall = shared.wall.now();
            let proof = match ApexSets::of(copy.zone().apex(), copy.received()) {
                Some(sets) => parent.authenticate(&sets, wall),
                None => Some(Err(ZonemdDistrust::Unproved)),
            };
            let judged = match proof {
                Some(Err(distrust)) => {
                    let (reason, detail) = (zonemd::apex_word(&distrust), distrust.to_string());
                    Err(metered(&shared, || {
                        zonemd::refused(reason, detail, false, serial, wall)
                    }))
                }
                proof => {
                    let mut judged = verdict(&shared, policy, &copy);
                    judged.reported.dnssec = proof.is_some();
                    Ok(judged)
                }
            };
            (copy, Some(judged))
        })
        .await
    }

    /// The mark of a copy whose verification was judged as `judged`, or `off` where none ran,
    /// with the report and the words of the verification. A copy that does not pass gives its
    /// refusal.
    fn judged(&mut self, judged: Option<Verdict>) -> Result<CopyMark, Refusal> {
        let judged = match judged {
            None => return Ok(CopyMark::Off),
            Some(Ok(judged)) => judged,
            Some(Err(reported)) => return Err(self.refused(reported)),
        };
        let Ok(mark) = judged.judged else {
            return Err(self.refused(judged.reported));
        };
        let verification = judged.verification;
        match verification.outcome {
            ZonemdOutcome::Verified { scheme, algorithm } => {
                tracing::debug!(target: TARGET, zone = %self.id, apex = %self.definition.apex, serial = judged.reported.serial.value(), %scheme, %algorithm, records = verification.records, seconds = verification.took.as_secs_f64(), "verified the ZONEMD of a copy");
            }
            ZonemdOutcome::Unsupported { pairs } => self.unsupported = pairs,
            _ => {}
        }
        self.verification = Some(judged.reported);
        Ok(mark)
    }

    /// The refusal of the copy that `reported` refused, which the report of the try keeps.
    fn refused(&mut self, reported: CopyVerification) -> Refusal {
        let refusal = Refusal {
            serial: reported.serial,
            transfer: self.transfer,
            reason: reported.outcome.reason().unwrap_or_default(),
            detail: reported.detail.clone(),
        };
        self.verification = Some(reported);
        self.refusals.push(refusal.clone());
        refusal
    }

    /// The load of `copy`, which came by `transfer` with the EDNS EXPIRE `expire`, and whose
    /// verification gave `mark`: its temporary file with the mark, then the load under the lock of
    /// the applier, to its end.
    async fn load(
        &mut self,
        copy: Copy,
        transfer: CopyTransfer,
        expire: Option<u32>,
        mark: CopyMark,
    ) -> Result<Done, (Stop, Ended)> {
        self.release().await;
        let (id, primary, bounds) = (self.id.clone(), self.primary, self.definition.bounds);
        let zonemd = self.definition.zonemd;
        // After the release, which keeps the protocol of the entry.
        let over = self.over.copy_over();

        let deadline = self.until.into_std();
        let ask = self.copy_ask(expire);
        let loaded = on_manager(self.shared, move |manager, shared| {
            let now = shared.wall.now();
            // The deadline of the bounds of the start of the try, which the load puts right in
            // the header under the lock, from the bounds in force then.
            let expires = CopyTimers::of(copy.zone().soa(), bounds).after_load(now, expire);
            #[cfg(test)]
            let refused = shared.hooks.place_refused(&id);
            #[cfg(not(test))]
            let refused: Option<PlaceError> = None;
            let staged = match refused {
                Some(place) => Err(place),
                // The header names the key of the try, so a start reads which key proved the copy,
                // and the transport of the entry that the try chose.
                None => zone_store::secondary_copies::stage_keyed(
                    &shared.state_root,
                    &id,
                    &copy,
                    primary,
                    now,
                    expires,
                    mark,
                    ask.key.as_ref(),
                    over,
                ),
            }
            .map_err(|error| {
                let why = Why::Other(spoken_place(&id, &error, &error));
                (Stop::End(why), Ended::Local)
            })?;
            #[cfg(test)]
            let _held = shared.hooks.before_load();
            let load = CopyLoad {
                id: id.clone(),
                copy,
                staged,
                from: primary,
                transferred: now,
                expires,
                transfer,
                deadline,
                zonemd,
            };
            let loaded =
                manager
                    .zones()
                    .load_copy_asked(load, &ask, UnixSeconds::new(seconds(now)));
            #[cfg(test)]
            shared.hooks.after_commit(loaded.is_ok());
            #[cfg(test)]
            let _answered = shared.hooks.after_load();
            loaded.map_err(|refused| (load_stop(&id, &refused), load_class(&refused)))
        })
        .await
        .map_err(|why| (Stop::End(why), Ended::Local))??;
        let (loaded, held) = loaded.into_parts();
        Ok(match loaded {
            CopyLoaded::Served { serial, warnings } => Done::Loaded {
                serial,
                warnings: warnings.len(),
                mark,
                held,
            },
            CopyLoaded::Current { serial } => Done::Current {
                serial,
                mark: Some(mark),
                held,
            },
        })
    }
}
