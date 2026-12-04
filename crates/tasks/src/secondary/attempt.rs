//! One try of a secondary zone over its primaries, in the order of `zone.toml`. With each primary:
//!
//! 1. The SOA check. An equal serial is a check that worked: the applier writes it, and the try
//!    ends `current`. A serial ahead, or a zone with no copy, goes on to the transfer from the
//!    same primary. A serial behind, or 2^31 away, fails this primary with the reason `behind`.
//! 2. The transfer: IXFR from the SOA of the copy, or AXFR where the zone holds none, in a place
//!    of the primary. An answer of the SOA alone is a check that worked only at the serial of the
//!    copy, and one behind fails this primary. The differences of an IXFR apply to the copy in
//!    memory. A fault of the apply, and an answer of FORMERR, NOTIMP or REFUSED to IXFR, ask for
//!    AXFR once from the same primary.
//! 3. The load: the temporary file of the copy outside the lock, then the load under the lock of
//!    the applier, which the try waits for to its end, past [`TRY_LIMIT`] too. A check that works
//!    waits for the lock the same way. Under the lock, the applier asks the try whether it still
//!    holds: within its time, and for the incarnation and the generation of its zone. It also
//!    refuses a zone that is turned off in the revision in force. A try that no longer holds, or
//!    whose zone is off, changes nothing.
//!
//! A failure of the check, the transfer, the build or the load goes to the next primary. A load
//! that the applier refuses as late, for a zone that left or that a revision took away, for a zone
//! that is turned off, or for a server that stops ends the try, as does a temporary file that does not write: the next primary would meet
//! the same.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use config::{
    AskHolds, CheckAsk, CheckRefused, CopyAsk, CopyLoad, CopyLoaded, CopyTransfer, HeldCopy,
    LoadRefused,
};
use dns_proto::transfer::{Limits, TransferError, Transferred};
use dns_proto::{RData, Rcode, Record, Serial};
use resolver::{TransferAsk, TransferFailed};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use zone::ZoneId;
use zone::copy::{Copy, CopyMark, CopyOutcome, CopyTimers, CopyTransferKind};

use super::{BOOK_WAIT, Definition, PER_PRIMARY, Seen, Shared, TRY_LIMIT, on_manager, seconds};

/// The target of the log events of this module: the path that it would have in the crate
/// `tadoru`, as the other tasks name theirs.
const TARGET: &str = "tadoru::secondary::attempt";

/// The places of the transfers from each primary address: at most [`PER_PRIMARY`] at once.
#[derive(Debug, Default)]
pub(super) struct Places {
    primaries: Mutex<HashMap<SocketAddr, Arc<Semaphore>>>,
}

impl Places {
    /// A place of a transfer from `primary`, waited for until `until`, or `None` where none came
    /// free. A primary whose places are all free, and that no try waits for, leaves the map.
    async fn take(&self, primary: SocketAddr, until: Instant) -> Option<OwnedSemaphorePermit> {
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
            Self::Other(words) => out.write_str(words),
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
    /// The serial that loaded or was found current.
    pub(super) serial: Option<Serial>,
    /// The warnings of the copy that loaded.
    pub(super) warnings: usize,
    pub(super) failures: Vec<Failure>,
    /// The copy that the applier held at the end of the try, where the try could read it.
    pub(super) book: Option<Option<Seen>>,
}

impl Tried {
    /// A try that failed with `failures` and has asked nothing yet.
    fn failed(failures: Vec<Failure>) -> Self {
        Self {
            outcome: CopyOutcome::Failed,
            transfer: CopyTransferKind::None,
            primary: None,
            serial: None,
            warnings: 0,
            failures,
            book: None,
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
enum Done {
    Loaded { serial: Serial, warnings: usize },
    Current { serial: Serial },
}

/// How the try with one primary ended where it failed: the try asks the next primary, or ends.
enum Stop {
    Next(Why),
    End(Why),
}

/// The bounds of the reader of a transfer in: both SOA records count among its records.
fn limits() -> Limits {
    Limits {
        records: zone::MAX_RECORDS + 1,
        messages: resolver::transfer::TRANSFER_IN_MESSAGES,
        octets: resolver::transfer::TRANSFER_IN_OCTETS,
    }
}

/// The serial of an SOA record.
fn serial_of(record: &Record<'_>) -> Option<Serial> {
    match &record.rdata {
        RData::Soa(soa) => Some(soa.serial),
        _ => None,
    }
}

/// The words of a refusal of the applier that a viewer of the zone reads. A refusal that names a
/// file says only that it is in the log, where the warning with the file goes.
fn spoken(id: &ZoneId, refused: &dyn fmt::Display, names_a_file: bool) -> String {
    if !names_a_file {
        return refused.to_string();
    }
    tracing::warn!(target: TARGET, zone = %id, error = %refused, "a copy of a secondary zone was not kept");
    String::from("the copy was not kept on the disk. The log says why")
}

/// The stop of a try for a refusal of a load.
fn load_stop(id: &ZoneId, refused: &LoadRefused) -> Stop {
    match refused {
        LoadRefused::Stopping
        | LoadRefused::Late
        | LoadRefused::Left
        | LoadRefused::Off
        | LoadRefused::Gone(_)
        | LoadRefused::Changed { .. } => Stop::End(Why::Other(refused.to_string())),
        LoadRefused::SameSerial { serial } => Stop::Next(Why::KeptSerial { serial: *serial }),
        LoadRefused::Behind { serial, witness } => Stop::Next(Why::Behind {
            serial: *serial,
            copy: *witness,
        }),
        LoadRefused::Source(_)
        | LoadRefused::Check(_)
        | LoadRefused::Row(_)
        | LoadRefused::Files(_)
        | LoadRefused::Revision(_)
        | LoadRefused::Held(_) => Stop::Next(Why::Other(spoken(id, refused, true))),
        LoadRefused::Witness { .. } | LoadRefused::Set(_) => {
            Stop::Next(Why::Other(refused.to_string()))
        }
    }
}

/// One try of the zone `id` of `definition`, with `client`.
pub(super) async fn attempt(
    shared: Arc<Shared>,
    client: resolver::UpstreamClient,
    id: ZoneId,
    (incarnation, generation): (u64, u64),
    definition: Definition,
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
    // The read of the book waits for the lock of the applier, within the time of the try.
    let looked = id.clone();
    let read = on_manager(&shared, move |manager, _| {
        manager.zones().held_copy(&looked)
    });
    let held = match tokio::time::timeout_at(until, read).await {
        Ok(Ok(held)) => held,
        Ok(Err(why)) => return Tried::failed(vec![Failure { primary: None, why }]),
        Err(_) => {
            let why = Why::Other(String::from(
                "the copy of the applier did not read within the time of the try",
            ));
            return Tried::failed(vec![Failure { primary: None, why }]);
        }
    };
    let mut tried = Tried::failed(Vec::new());
    for &primary in &definition.primaries {
        if Instant::now() >= until {
            tried.failures.push(Failure {
                primary: None,
                why: Why::Other(String::from("the try ran out of its time")),
            });
            break;
        }
        let mut with = With {
            incarnation,
            generation,
            shared: &shared,
            client: &client,
            id: &id,
            definition: &definition,
            primary,
            until,
            transfer: tried.transfer,
        };
        let asked = with.ask(held.as_ref()).await;
        tried.transfer = with.transfer;
        match asked {
            Ok(done) => {
                let (outcome, serial, warnings) = match done {
                    Done::Loaded { serial, warnings } => (CopyOutcome::Loaded, serial, warnings),
                    Done::Current { serial } => (CopyOutcome::Current, serial, 0),
                };
                tried.outcome = outcome;
                tried.primary = Some(primary);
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
    // The read of the book at the end waits no longer than a turn of the task, and the task
    // keeps the copy that it saw where it does not end.
    let looked = id.clone();
    let read = on_manager(&shared, move |manager, _| {
        manager.zones().held_copy(&looked).as_ref().map(Seen::of)
    });
    tried.book = tokio::time::timeout(BOOK_WAIT, read)
        .await
        .ok()
        .and_then(Result::ok);
    tried
}

/// The try of one zone with one primary.
struct With<'a> {
    /// The incarnation of the zone that the try started for.
    incarnation: u64,
    /// The generation of the zone in the applier that the try started for.
    generation: u64,
    shared: &'a Arc<Shared>,
    client: &'a resolver::UpstreamClient,
    id: &'a ZoneId,
    definition: &'a Definition,
    primary: SocketAddr,
    until: Instant,
    /// The last transfer that the try asked for.
    transfer: CopyTransferKind,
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
        }
    }

    /// The check, then the transfer where the serial moved ahead or the zone holds no copy.
    async fn ask(&mut self, held: Option<&HeldCopy>) -> Result<Done, Stop> {
        let checked = self
            .client
            .check_soa(self.primary, &self.definition.apex, self.until)
            .await
            .map_err(|failed| Stop::Next(Why::Other(failed.to_string())))?;
        let Some(held) = held else {
            return self.transfer(None, checked.edns()).await;
        };
        let copy = held.copy().zone().soa().serial;
        if checked.serial() == copy {
            return self.checked(held, checked.expire()).await;
        }
        if !checked.serial().is_ahead_of(copy) {
            return Err(Stop::Next(Why::Behind {
                serial: checked.serial(),
                copy,
            }));
        }
        self.transfer(Some(held), checked.edns()).await
    }

    /// IXFR from `held`, or AXFR where it is `None`, and AXFR once more where the answer to IXFR
    /// cannot apply to the copy.
    async fn transfer(&mut self, held: Option<&HeldCopy>, edns: bool) -> Result<Done, Stop> {
        let failed = |failed: &dyn fmt::Display| Stop::Next(Why::Other(failed.to_string()));
        let mut incremental = held;
        loop {
            let ask = match incremental {
                Some(from) => TransferAsk::ixfr(from.copy().zone().soa()),
                None => TransferAsk::axfr(),
            }
            .with_edns(edns);
            self.transfer = match incremental {
                Some(_) => CopyTransferKind::Ixfr,
                None => CopyTransferKind::Axfr,
            };
            let transferred = {
                let _place = self
                    .shared
                    .places
                    .take(self.primary, self.until)
                    .await
                    .ok_or_else(|| {
                        Stop::Next(Why::Other(String::from(
                            "no place of a transfer from the primary came free in the time of the try",
                        )))
                    })?;
                self.client
                    .transfer(
                        self.primary,
                        &self.definition.apex,
                        ask,
                        limits(),
                        self.until,
                    )
                    .await
            };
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
                    incremental = None;
                    continue;
                }
                Err(error) => return Err(failed(&error)),
            };
            let expire = received.expire();
            let copy = held.map(|held| held.copy().zone().soa().serial);
            match received.into_transferred() {
                // The reader gives the SOA alone at the serial of the copy or behind it. Ahead of
                // the copy, it reads on, and a stream that ends there fails as unfinished.
                Transferred::Current { soa } => {
                    return match (held, copy, serial_of(&soa)) {
                        (Some(held), Some(copy), Some(serial)) if serial == copy => {
                            self.checked(held, expire).await
                        }
                        (Some(_), Some(copy), Some(serial)) => {
                            Err(Stop::Next(Why::Behind { serial, copy }))
                        }
                        _ => Err(failed(&"the primary answered AXFR with its SOA alone")),
                    };
                }
                Transferred::Whole { soa, mut records } => {
                    records.push(soa);
                    let copy = Copy::whole(self.id.clone(), self.definition.apex.clone(), records)
                        .map_err(|refused| {
                            failed(&format_args!("the copy is refused: {refused}"))
                        })?;
                    return self.load(copy, CopyTransfer::Whole, expire).await;
                }
                Transferred::Incremental { differences, .. } => {
                    let Some(from) = incremental else {
                        return Err(failed(&"the primary answered AXFR with differences"));
                    };
                    match from.copy().apply(&differences) {
                        Ok(copy) => {
                            let transfer = CopyTransfer::incremental(&differences);
                            return self.load(copy, transfer, expire).await;
                        }
                        Err(fault) => {
                            tracing::debug!(target: TARGET, zone = %self.id, primary = %self.primary, %fault, "the differences of an IXFR do not apply to the copy, so the try asks for AXFR");
                            incremental = None;
                        }
                    }
                }
                Transferred::OverTcp { .. } => {
                    return Err(failed(&"the primary sent an answer of UDP over TCP"));
                }
            }
        }
    }

    /// A check that worked at the serial of `held`, whose answer carried the EDNS EXPIRE
    /// `expire`: the applier writes it and moves the deadline.
    async fn checked(&self, held: &HeldCopy, expire: Option<u32>) -> Result<Done, Stop> {
        let (id, primary) = (self.id.clone(), self.primary);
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
            };
            manager.zones().checked_asked(&id, &checked, seconds(at))
        })
        .await
        .map_err(Stop::End)?;
        match done {
            Ok(_) => Ok(Done::Current { serial }),
            // The words of a check, not of a load, where the try no longer holds.
            Err(CheckRefused::Refused(LoadRefused::Late)) => {
                Err(Stop::End(Why::Other(String::from(
                    "the check waited for the lock past the deadline of its try, so it is not taken",
                ))))
            }
            Err(CheckRefused::Refused(LoadRefused::Left)) => {
                Err(Stop::End(Why::Other(String::from(
                    "the zone left and came back while the check came, so it is not taken",
                ))))
            }
            Err(CheckRefused::Refused(LoadRefused::Off)) => Err(Stop::End(Why::Other(
                String::from("the zone is turned off, so the check is not taken"),
            ))),
            Err(CheckRefused::Refused(refused)) => Err(load_stop(self.id, &refused)),
            Err(refused @ CheckRefused::Stopping) => {
                Err(Stop::End(Why::Other(refused.to_string())))
            }
            Err(refused @ CheckRefused::NotHeld { .. }) => {
                Err(Stop::Next(Why::Other(refused.to_string())))
            }
            Err(refused @ (CheckRefused::Write(_) | CheckRefused::Row(_))) => {
                Err(Stop::Next(Why::Other(spoken(self.id, &refused, true))))
            }
        }
    }

    /// The load of `copy`, which came by `transfer` with the EDNS EXPIRE `expire`: its temporary
    /// file, then the load under the lock of the applier, to its end.
    async fn load(
        &self,
        copy: Copy,
        transfer: CopyTransfer,
        expire: Option<u32>,
    ) -> Result<Done, Stop> {
        let (id, primary, bounds) = (self.id.clone(), self.primary, self.definition.bounds);
        let zonemd = self.definition.zonemd;
        let deadline = self.until.into_std();
        let ask = self.copy_ask(expire);
        let loaded = on_manager(self.shared, move |manager, shared| {
            let now = shared.wall.now();
            // The deadline of the bounds of the start of the try, which the load puts right in
            // the header under the lock, from the bounds in force then.
            let expires = CopyTimers::of(copy.zone().soa(), bounds).after_load(now, expire);
            // The mark of ZONEMD is off until the copy is verified before its load.
            let staged = zone_store::secondary_copies::stage(
                &shared.state_root,
                &id,
                &copy,
                primary,
                now,
                expires,
                CopyMark::Off,
            )
            .map_err(|error| Stop::End(Why::Other(spoken(&id, &error, true))))?;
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
            manager
                .zones()
                .load_copy_asked(load, &ask, seconds(now))
                .map_err(|refused| load_stop(&id, &refused))
        })
        .await
        .map_err(Stop::End)??;
        Ok(match loaded {
            CopyLoaded::Served { serial, warnings } => Done::Loaded {
                serial,
                warnings: warnings.len(),
            },
            CopyLoaded::Current { serial } => Done::Current { serial },
        })
    }
}
