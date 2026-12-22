//! One try of a local root (RFC 8806): the copy of the root zone that the walk reads in place of
//! the root servers. A try asks the sources in their order, as a try of a secondary asks its
//! primaries ([`super::attempt`]), and runs these steps with each source:
//!
//! 1. The SOA check of `.`, then IXFR from the copy of the book, or AXFR where the book holds
//!    none. An equal serial is a check that worked, which the applier takes, and the try ends
//!    `current`. A serial behind fails this source. An ask with `full` skips the check and asks for
//!    AXFR.
//! 2. On one blocking thread, within [`TRY_LIMIT`] and before any file is written: the records of
//!    the copy (`RootRecords::whole`, or `apply` for IXFR), the shape of a root
//!    (`RootIndex::build`), the proof of the apex by the trust anchors at the time of the clock
//!    gate (`authenticate_apex`), the ZONEMD digest under `require`, and then the witness digest.
//! 3. The temporary file of the copy with its mark, then the load under the lock of the applier
//!    (`load_root`), where the serial witness judges the copy.
//!
//! A refusal of step 2 writes no file. After IXFR, the try asks the same source for AXFR once.
//! After AXFR, this source fails and the try asks the next. A clock that the gate does not trust
//! is the exception: each source would meet the same clock, so the try ends there and waits for
//! the retry. The words of a refusal in `last_try` start with `shape:`, `root_nsec3:`, `apex:`,
//! `zonemd:` or `witness:`.
//!
//! The order of the sources: the built-in list takes a new random order at each try, so the
//! servers of the world do not all ask one source first. A listed one keeps the order of
//! `zone.toml`. A source of a family that no address of `outbound_addresses` holds is skipped.
//!
//! The try gives what the loop of the task needs to put the copy in the slot of the walk: the
//! index of the copy, the copy of the book and what the load did. A try writes no slot.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use config::{AskHolds, CheckRefused, CopyTransfer, LoadRefused, RootCheck, RootLoad, RootLoaded};
use dns_proto::transfer::{Difference, TransferError, Transferred};
use dns_proto::{Name, Rcode, Serial};
use resolver::zonemd::{ZonemdDistrust, ZonemdTrust, authenticate_apex};
use resolver::{Anchors, CryptoBudget, CryptoLimits, RootIndex, Support, TransferAsk};
use settings::local_root_state::HeldRoot;
use settings::zones::{LocalRootZone, RootSources, ZonemdPolicy};
use tadoru_core::ClockGate;
use tokio::time::Instant;
use zone::copy::{
    CopyBounds, CopyMark, CopyOutcome, CopyTimers, CopyTransferKind, CopyVerification, RootRecords,
    VerificationOutcome,
};
use zone::{ContentDigest, ZoneId};

use super::attempt::{
    Failure, Stop, Tried, Way, Why, failure_class, limits, load_class, load_stop, metered,
    serial_of, spoken, spoken_place,
};
use super::meters::{self, Ended};
use super::zonemd::{Refusal, Verification, judged};
use super::{Seen, Shared, TRY_LIMIT, on_manager, seconds};

/// The target of the log events of this module, as [`super::attempt`] names its own.
const TARGET: &str = "tadoru::secondary::root";

/// The words of a try that no source of a reachable family is left for.
const NO_FAMILY: &str = "no source of the local root is of a family that an address of \
                         outbound_addresses holds, so no source was asked";

/// The sources of one try, in the order that it asks them, and the bounds of the timers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RootDefinition {
    pub(super) sources: Vec<SocketAddr>,
    pub(super) bounds: CopyBounds,
}

impl RootDefinition {
    /// The sources of `zone` for one try: the built-in list shuffled with the numbers of the `next`
    /// that the caller gives, or the listed one in its order, with each source of a family that
    /// `outbound` holds no address of skipped. An empty `outbound` skips none. The loop of the
    /// task gives [`random`].
    pub(super) fn of(
        zone: &LocalRootZone,
        outbound: &[IpAddr],
        next: &mut impl FnMut() -> Option<u32>,
    ) -> Self {
        let mut sources: Vec<SocketAddr> = zone.sources().iter().copied().collect();
        if matches!(zone.sources(), RootSources::BuiltIn) {
            order(&mut sources, next);
        }
        Self {
            sources: reachable(sources, outbound),
            bounds: zone.bounds(),
        }
    }
}

/// Shuffle `sources` by Fisher and Yates with the numbers that `next` gives, one for each place
/// from the last down to the second. Where `next` gives no number, the list keeps the order that
/// it came in for this try, and one debug event says so.
pub(super) fn order(sources: &mut [SocketAddr], next: &mut impl FnMut() -> Option<u32>) {
    let before = sources.to_vec();
    for at in (1..sources.len()).rev() {
        let Some(number) = next() else {
            sources.copy_from_slice(&before);
            tracing::debug!(
                target: TARGET,
                "the system gave no random number, so the built-in list of the local root keeps its order for this try"
            );
            return;
        };
        let bound = u32::try_from(at + 1).unwrap_or(u32::MAX);
        let other = usize::try_from(number % bound).unwrap_or(at);
        sources.swap(at, other);
    }
}

/// A random number from the system, for the order of the built-in list, or `None` where the
/// system gives none.
pub(super) fn random() -> Option<u32> {
    let mut octets = [0u8; 4];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut octets)
        .ok()
        .map(|()| u32::from_be_bytes(octets))
}

/// The sources of a family that `outbound` holds an address of, in their order, or all of them
/// where `outbound` is empty.
pub(super) fn reachable(sources: Vec<SocketAddr>, outbound: &[IpAddr]) -> Vec<SocketAddr> {
    if outbound.is_empty() {
        return sources;
    }
    sources
        .into_iter()
        .filter(|source| {
            outbound
                .iter()
                .any(|address| address.is_ipv4() == source.is_ipv4())
        })
        .collect()
}

/// What a try reads to prove the apex of a copy: the trust anchors, the clock gate and the
/// algorithms that the validator supports.
#[derive(Debug, Clone)]
pub(super) struct Trust {
    pub(super) anchors: Arc<Anchors>,
    pub(super) clock: Arc<ClockGate>,
    pub(super) support: Support,
}

/// One try of the local root `id`.
#[derive(Debug)]
pub(super) struct RootAsk {
    pub(super) id: ZoneId,
    /// The incarnation of the local root in the task, which the lock asks.
    pub(super) incarnation: u64,
    /// The token of the local root in the revision in force ([`settings::local_root_state::LocalRootState::since`]).
    pub(super) since: u64,
    pub(super) definition: RootDefinition,
    pub(super) way: Way,
    /// The copy of the book at the start of the try.
    pub(super) held: Option<HeldRoot>,
    pub(super) trust: Trust,
}

/// What a try of a local root gave: the try as a secondary reports it, and for a load that the
/// applier took, what the slot of the walk needs.
#[derive(Debug)]
pub(super) struct RootTried {
    pub(super) tried: Tried,
    pub(super) loaded: Option<Loaded>,
}

/// A load that the applier took: the index of step 2, the copy of the book after the load, and
/// whether the load gave a new copy or found the one of the book.
#[derive(Debug)]
pub(super) struct Loaded {
    pub(super) index: RootIndex,
    pub(super) held: HeldRoot,
    pub(super) loaded: RootLoaded,
    /// The mark of the verification of the copy.
    pub(super) mark: CopyMark,
}

/// The word of `distrust` in the reasons of a refusal, after `apex:`.
pub(super) fn apex_word(distrust: &ZonemdDistrust) -> &'static str {
    match distrust {
        ZonemdDistrust::Keys(_) => "keys",
        ZonemdDistrust::Signature { .. } => "signature",
        ZonemdDistrust::Missing => "missing",
        ZonemdDistrust::Unproved => "unproved",
        ZonemdDistrust::Clock => "clock",
        ZonemdDistrust::Budget(_) => "budget",
    }
}

/// What the cell of the copy of the book holds, as a try of a secondary sees it.
fn seen_of(held: &HeldRoot) -> Seen {
    Seen {
        soa: held.records().soa().clone(),
        deadline: held.deadline().clone(),
        start: held.start().cloned(),
    }
}

/// One try of the local root of `ask`, with `client`.
pub(super) async fn attempt(
    shared: Arc<Shared>,
    client: resolver::UpstreamClient,
    ask: RootAsk,
) -> RootTried {
    let until = Instant::now() + TRY_LIMIT;
    let mut tried = Tried::failed(Vec::new());
    if ask.definition.sources.is_empty() {
        tried.failures.push(Failure {
            primary: None,
            why: Why::Other(String::from(NO_FAMILY)),
        });
    }
    let mut loaded = None;
    for &source in &ask.definition.sources {
        if Instant::now() >= until {
            tried.failures.push(Failure {
                primary: None,
                why: Why::Other(String::from("the try ran out of its time")),
            });
            break;
        }
        let mut with = With {
            shared: &shared,
            client: &client,
            ask: &ask,
            source,
            until,
            transfer: tried.transfer,
            verification: None,
            refusals: Vec::new(),
        };
        let asked = with.ask().await;
        tried.transfer = with.transfer;
        tried.verification = with.verification.or(tried.verification);
        tried
            .refusals
            .extend(with.refusals.into_iter().map(|refusal| (source, refusal)));
        let held = match asked {
            Ok(Done::Checked(held)) => *held,
            Ok(Done::Loaded(load)) => {
                if let RootLoaded::Served { .. } = load.loaded {
                    tried.outcome = CopyOutcome::Loaded;
                }
                tried.mark = Some(load.mark);
                tried.marked_under = Some(ZonemdPolicy::Require);
                let held = load.held.clone();
                loaded = Some(*load);
                held
            }
            Err(stop) => {
                let (Stop::Next(why) | Stop::End(why)) = &stop;
                tried.failures.push(Failure {
                    primary: Some(source),
                    why: why.clone(),
                });
                match stop {
                    Stop::Next(_) => continue,
                    Stop::End(_) => break,
                }
            }
        };
        if tried.outcome == CopyOutcome::Failed {
            tried.outcome = CopyOutcome::Current;
        }
        tried.serial = Some(held.serial());
        tried.committed = Some(seen_of(&held));
        tried.primary = Some(source);
        break;
    }
    RootTried { tried, loaded }
}

/// How the try with one source ended where it worked.
enum Done {
    /// A check at the serial of the copy of the book, which the applier took.
    Checked(Box<HeldRoot>),
    Loaded(Box<Loaded>),
}

/// What a transfer leaves the try with: its end with this source, or AXFR from the same source.
enum Turn {
    Done(Result<Done, Stop>),
    Whole,
}

/// A copy that passed step 2, with what the load needs.
struct Ready {
    records: RootRecords,
    index: RootIndex,
    digest: ContentDigest,
    mark: CopyMark,
}

/// What step 2 gave: the copy to load or the stop of its refusal, with the report of the
/// verification and the refusal where they ran. A stop that ends the try is a clock that the gate
/// does not trust, or a build past the time of the try.
struct Built {
    ready: Result<Ready, Stop>,
    verification: Option<CopyVerification>,
    refusal: Option<Refusal>,
    /// The serial of the records, where they built.
    serial: Option<Serial>,
}

impl Built {
    fn stop(why: Why) -> Self {
        Self {
            ready: Err(Stop::Next(why)),
            verification: None,
            refusal: None,
            serial: None,
        }
    }
}

/// The try of the local root with one source.
struct With<'a> {
    shared: &'a Arc<Shared>,
    client: &'a resolver::UpstreamClient,
    ask: &'a RootAsk,
    source: SocketAddr,
    until: Instant,
    transfer: CopyTransferKind,
    verification: Option<CopyVerification>,
    refusals: Vec<Refusal>,
}

impl<'a> With<'a> {
    /// Whether the try holds, which the lock of a load or a check asks: within its time, and for
    /// the incarnation of the local root in the task.
    fn holds(&self) -> Box<dyn Fn() -> AskHolds + Send + Sync> {
        let (shared, id) = (Arc::clone(self.shared), self.ask.id.clone());
        let (incarnation, until) = (self.ask.incarnation, self.until);
        Box::new(move || {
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
        })
    }

    /// The check, then the transfer where the serial moved ahead or the book holds no copy.
    async fn ask(&mut self) -> Result<Done, Stop> {
        let ask: &'a RootAsk = self.ask;
        if ask.way == Way::Whole {
            return self.transfer(None, true).await;
        }
        let checked = self
            .client
            .check_soa(self.source, &Name::root(), None, self.until)
            .await
            .map_err(|failed| Stop::Next(Why::Other(failed.to_string())))?;
        let Some(held) = ask.held.as_ref() else {
            return self.transfer(None, checked.edns()).await;
        };
        let (serial, copy) = (checked.serial(), held.serial());
        if serial == copy && ask.way != Way::Marked {
            return self
                .checked(copy, checked.expire())
                .await
                .map_err(|(stop, _)| stop);
        }
        if serial != copy && !serial.is_ahead_of(copy) {
            return Err(Stop::Next(Why::Behind { serial, copy }));
        }
        let incremental = (ask.way != Way::Marked).then_some(held);
        self.transfer(incremental, checked.edns()).await
    }

    /// IXFR from `start`, or AXFR where it is `None`, and AXFR once more where the answer to IXFR
    /// gives a copy that step 2 refuses. Each transfer counts once in the metrics.
    async fn transfer(&mut self, start: Option<&'a HeldRoot>, edns: bool) -> Result<Done, Stop> {
        let mut incremental = start;
        loop {
            let (ask, kind, word) = match incremental {
                Some(from) => (
                    TransferAsk::ixfr(from.records().soa()),
                    CopyTransferKind::Ixfr,
                    "ixfr",
                ),
                None => (TransferAsk::axfr(), CopyTransferKind::Axfr, "axfr"),
            };
            self.transfer = kind;
            let transferred = {
                // A try with no place sends nothing, so it counts no transfer.
                let _place = self.shared.places.take(self.source, self.until).await.ok_or_else(|| {
                    Stop::Next(Why::Other(String::from(
                        "no place of a transfer from the source came free in the time of the try",
                    )))
                })?;
                let ask = ask.with_edns(edns);
                self.client
                    .transfer(self.source, &Name::root(), ask, None, limits(), self.until)
                    .await
            };
            let (turn, ended) = self.turn(transferred, incremental).await;
            meters::transferred(word, "tcp", ended);
            match turn {
                Turn::Done(done) => return done,
                Turn::Whole => incremental = None,
            }
        }
    }

    /// What one transfer gave, asked as IXFR from `incremental` or as AXFR, and how it ended.
    async fn turn(
        &mut self,
        transferred: Result<resolver::Received, resolver::TransferFailed>,
        incremental: Option<&HeldRoot>,
    ) -> (Turn, Ended) {
        let failed = |failed: &dyn std::fmt::Display| Stop::Next(Why::Other(failed.to_string()));
        let received = match transferred {
            Ok(received) => received,
            Err(resolver::TransferFailed::Stream {
                source: TransferError::Rcode(Rcode::FORMERR | Rcode::NOTIMP | Rcode::REFUSED),
                ..
            }) if incremental.is_some() => return (Turn::Whole, Ended::Refused),
            Err(error) => return (Turn::Done(Err(failed(&error))), failure_class(&error)),
        };
        let expire = received.expire();
        let copy = self.ask.held.as_ref().map(HeldRoot::serial);
        let (built, transfer) = match received.into_transferred() {
            Transferred::Current { soa } => {
                return match (incremental, serial_of(&soa)) {
                    (Some(held), Some(serial)) if serial == held.serial() => {
                        match self.checked(serial, expire).await {
                            Ok(done) => (Turn::Done(Ok(done)), Ended::Ok),
                            Err((stop, ended)) => (Turn::Done(Err(stop)), ended),
                        }
                    }
                    (Some(held), Some(serial)) => {
                        let why = Why::Behind {
                            serial,
                            copy: held.serial(),
                        };
                        (Turn::Done(Err(Stop::Next(why))), Ended::Witness)
                    }
                    _ => {
                        let stop = failed(&"the source answered AXFR with its SOA alone");
                        (Turn::Done(Err(stop)), Ended::Stream)
                    }
                };
            }
            Transferred::Whole { soa, mut records } => {
                if let (Some(copy), Some(serial)) = (copy, serial_of(&soa))
                    && serial != copy
                    && !serial.is_ahead_of(copy)
                {
                    let why = Why::Behind { serial, copy };
                    refused_copy(self.source, Some(serial), &why);
                    return (Turn::Done(Err(Stop::Next(why))), Ended::Witness);
                }
                let serial = serial_of(&soa);
                records.push(soa);
                let id = self.ask.id.clone();
                let built = self.built(serial, move || {
                    RootRecords::whole(id, records).map_err(whole_refused)
                });
                (built.await, CopyTransfer::Whole)
            }
            Transferred::Incremental { differences, .. } => {
                let Some(from) = incremental else {
                    let stop = failed(&"the source answered AXFR with differences");
                    return (Turn::Done(Err(stop)), Ended::Stream);
                };
                let transfer = CopyTransfer::incremental(&differences);
                let base = Arc::clone(from.records());
                (
                    self.built(None, move || applied(&base, &differences)).await,
                    transfer,
                )
            }
            Transferred::OverTcp { .. } => {
                let stop = failed(&"the source sent an answer of UDP over TCP");
                return (Turn::Done(Err(stop)), Ended::Stream);
            }
        };
        match built {
            Ok(ready) => match self.load(ready, transfer, expire).await {
                Ok(done) => (Turn::Done(Ok(done)), Ended::Ok),
                Err((stop, ended)) => (Turn::Done(Err(stop)), ended),
            },
            // A source whose differences were wrong can still hold the true zone, so the try asks
            // it for AXFR once. A clock would be the same for the whole zone. A whole zone that
            // came for IXFR is a whole transfer, which fails this source.
            Err((Stop::Next(why), ended))
                if matches!(transfer, CopyTransfer::Incremental { .. }) =>
            {
                tracing::debug!(target: TARGET, source = %self.source, %why, "the copy of an IXFR of the root is refused, so the try asks for AXFR");
                (Turn::Whole, ended)
            }
            Err((stop, ended)) => (Turn::Done(Err(stop)), ended),
        }
    }

    /// Step 2 of the module documentation over the records that `records` gives, on one blocking
    /// thread, within the time of the try. The counts of a verification run on that thread. A
    /// refusal of a check logs, with the serial of the records, or `serial` where they did not
    /// build.
    async fn built(
        &mut self,
        serial: Option<Serial>,
        records: impl FnOnce() -> Result<RootRecords, Why> + Send + 'static,
    ) -> Result<Ready, (Stop, Ended)> {
        #[cfg(test)]
        self.shared
            .hooks
            .builds
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (shared, trust, transfer) = (
            Arc::clone(self.shared),
            self.ask.trust.clone(),
            self.transfer,
        );
        let work = tokio::task::spawn_blocking(move || match records() {
            Ok(records) => proved(&shared, &trust, records, transfer),
            Err(why) => Built::stop(why),
        });
        let built = match tokio::time::timeout_at(self.until, work).await {
            Ok(Ok(built)) => built,
            Ok(Err(_)) => Built::stop(Why::Other(String::from(
                "the build of the copy stopped without an answer",
            ))),
            Err(_) => {
                let why = Why::Other(String::from(
                    "the build and the verification of the copy ran past the time of the try",
                ));
                return Err((Stop::End(why), Ended::Timeout));
            }
        };
        self.verification = built.verification.or(self.verification.take());
        self.refusals.extend(built.refusal);
        if let Err(Stop::Next(why) | Stop::End(why)) = &built.ready {
            refused_copy(self.source, built.serial.or(serial), why);
        }
        built.ready.map_err(|stop| (stop, Ended::Build))
    }

    /// The check at `serial`, the serial of the copy of the book, whose answer carried the EDNS
    /// EXPIRE `expire`: the applier writes it and moves the deadline.
    async fn checked(&self, serial: Serial, expire: Option<u32>) -> Result<Done, (Stop, Ended)> {
        let (id, from, since, holds) = (
            self.ask.id.clone(),
            self.source,
            self.ask.since,
            self.holds(),
        );
        let done = on_manager(self.shared, move |manager, shared| {
            let at = shared.wall.now();
            let check = RootCheck {
                since: Revision::new(since),
                serial,
                from,
                at,
                expire,
                holds,
            };
            manager
                .zones()
                .checked_root(&id, &check, UnixSeconds::new(seconds(at)))
        })
        .await
        .map_err(|why| (Stop::End(why), Ended::Local))?;
        if let Err(CheckRefused::Refused(refused)) = &done {
            let (Stop::Next(why) | Stop::End(why)) = root_stop(&self.ask.id, refused);
            refused_copy(self.source, Some(serial), &why);
        }
        let id = &self.ask.id;
        Err(match done {
            Ok(held) => return Ok(Done::Checked(Box::new(held))),
            Err(CheckRefused::Refused(refused)) => (root_stop(id, &refused), load_class(&refused)),
            Err(refused @ (CheckRefused::Stopping | CheckRefused::NotHeld { .. })) => {
                (Stop::End(Why::Other(refused.to_string())), Ended::Local)
            }
            Err(ref refused @ CheckRefused::Write(ref place)) => (
                Stop::Next(Why::Other(spoken_place(id, refused, place))),
                Ended::Local,
            ),
            Err(refused @ CheckRefused::Row(_)) => (
                Stop::Next(Why::Other(spoken(id, &refused, true))),
                Ended::Local,
            ),
        })
    }

    /// The load of `ready`, which came by `transfer` with the EDNS EXPIRE `expire`: its temporary
    /// file with its mark, then the load under the lock of the applier, to its end.
    async fn load(
        &self,
        ready: Ready,
        transfer: CopyTransfer,
        expire: Option<u32>,
    ) -> Result<Done, (Stop, Ended)> {
        let (id, from, since, holds) = (
            self.ask.id.clone(),
            self.source,
            self.ask.since,
            self.holds(),
        );
        let (bounds, deadline) = (self.ask.definition.bounds, self.until.into_std());
        let serial = ready.records.serial();
        let loaded = on_manager(self.shared, move |manager, shared| {
            let Ready {
                records,
                index,
                digest,
                mark,
            } = ready;
            let now = shared.wall.now();
            // The lock puts the deadline right in the header, from the bounds in force then.
            let expires = CopyTimers::of(records.soa(), bounds).after_load(now, expire);
            let state = &shared.state_root;
            let staged =
                zone_store::secondary_copies::stage(state, &id, &records, from, now, expires, mark)
                    .map_err(|error| {
                        (
                            Stop::End(Why::Other(spoken_place(&id, &error, &error))),
                            Ended::Local,
                        )
                    })?;
            #[cfg(test)]
            let _held = shared.hooks.before_load();
            let load = RootLoad {
                id: id.clone(),
                since: Revision::new(since),
                records,
                digest,
                staged,
                from,
                transferred: now,
                transfer,
                deadline,
                expire,
                holds,
            };
            let loaded = manager
                .zones()
                .load_root(load, UnixSeconds::new(seconds(now)));
            #[cfg(test)]
            shared.hooks.after_commit(loaded.is_ok());
            #[cfg(test)]
            let _answered = shared.hooks.after_load();
            let (loaded, held) = loaded
                .map_err(|refused| (root_stop(&id, &refused), load_class(&refused)))?
                .into_parts();
            Ok(Loaded {
                index,
                held,
                loaded,
                mark,
            })
        })
        .await
        .map_err(|why| (Stop::End(why), Ended::Local))?
        .inspect_err(|(Stop::Next(why) | Stop::End(why), _)| {
            refused_copy(self.source, Some(serial), why);
        })?;
        Ok(Done::Loaded(Box::new(loaded)))
    }
}

/// The stop of a try for a refusal of a load of the root: that of a secondary, but for a refusal
/// of the serial witness, whose words start with `witness:`.
fn root_stop(id: &ZoneId, refused: &LoadRefused) -> Stop {
    match refused {
        LoadRefused::Witness { reason } => Stop::Next(Why::Other(format!("witness: {reason}"))),
        refused => load_stop(id, refused),
    }
}

/// The steps of the checks of a copy, as the words of a refusal start.
const STEPS: [&str; 5] = ["shape", "root_nsec3", "apex", "zonemd", "witness"];

/// Log the copy of the root from `source` at `serial` that a check refused, where `why` names
/// one of [`STEPS`]. A copy behind the serial witness, or one at its serial with other records,
/// is a refusal of the witness too, in the words of `why`. A refusal for any other reason, such
/// as a stream or a write, logs nothing here.
fn refused_copy(source: SocketAddr, serial: Option<Serial>, why: &Why) {
    let words = why.to_string();
    let replay = matches!(why, Why::Behind { .. } | Why::KeptSerial { .. });
    let stepped = STEPS.into_iter().find_map(|step| {
        let reason = words.strip_prefix(step)?.strip_prefix(": ")?;
        Some((step, reason))
    });
    let Some((step, reason)) = stepped.or(replay.then_some(("witness", words.as_str()))) else {
        return;
    };
    tracing::warn!(
        target: TARGET,
        %source,
        serial = serial.map(Serial::value),
        step,
        reason,
        "a copy of the root did not pass its checks"
    );
}

/// The words of a whole copy that `RootRecords::whole` refused.
fn whole_refused(error: zone::copy::CopyError) -> Why {
    match error {
        zone::copy::CopyError::RootNsec3 { .. } => Why::Other(format!("root_nsec3: {error}")),
        error => Why::Other(format!("the copy is refused: {error}")),
    }
}

/// The copy after `differences` applied to `base`. A fault of the apply asks for AXFR.
fn applied(base: &RootRecords, differences: &[Difference]) -> Result<RootRecords, Why> {
    base.apply(differences).map_err(|fault| {
        Why::Other(format!(
            "the differences of an IXFR do not apply to the copy: {fault}"
        ))
    })
}

/// The shape, the apex and the digest of `records`, which came by `transfer`, and then their
/// witness digest: the rest of step 2, on the blocking thread of the build.
fn proved(
    shared: &Shared,
    trust: &Trust,
    records: RootRecords,
    transfer: CopyTransferKind,
) -> Built {
    let index = match RootIndex::build(records.received()) {
        Ok(index) => index,
        Err(error) => {
            return Built {
                serial: Some(records.serial()),
                ..Built::stop(Why::Other(format!("shape: {error}")))
            };
        }
    };
    let (serial, wall) = (records.serial(), shared.wall.now());
    let clock = trust.clock.clock(wall, std::time::Instant::now());
    let mut budget = CryptoBudget::uncounted(CryptoLimits::default());
    let apex = authenticate_apex(
        &index.apex_sets(),
        &trust.anchors.load(),
        resolver::Wall::of(clock, wall, false),
        trust.support,
        &mut budget,
    );
    // A refusal of the apex, or a copy that the apex proved to hold no ZONEMD, for `reason`. No
    // digest ran, so no seconds count.
    let refused = |part: &str, reason: &'static str, detail: String, dnssec: bool, ends: bool| {
        metered(shared, || {
            metrics::counter!(settings::telemetry::ZONEMD_VERIFICATIONS, "outcome" => "refused")
                .increment(1);
            let refusals = settings::telemetry::ZONEMD_REFUSALS;
            metrics::counter!(refusals, settings::telemetry::REASON => reason).increment(1);
        });
        let why = Why::Other(format!("{part}: {reason}, {detail}"));
        let outcome = VerificationOutcome::Refused { reason };
        Built {
            ready: Err(if ends {
                Stop::End(why)
            } else {
                Stop::Next(why)
            }),
            verification: Some(CopyVerification {
                at: wall,
                serial,
                outcome,
                pair: None,
                dnssec,
                detail: detail.clone(),
            }),
            refusal: Some(Refusal {
                serial,
                transfer,
                reason,
                detail,
            }),
            serial: Some(serial),
        }
    };
    match apex {
        Ok(ZonemdTrust::Secure) => {}
        Err(distrust) => {
            let ends = matches!(distrust, ZonemdDistrust::Clock);
            return refused(
                "apex",
                apex_word(&distrust),
                distrust.to_string(),
                false,
                ends,
            );
        }
        Ok(ZonemdTrust::ProvedAbsent) => {
            let detail =
                "the apex holds no ZONEMD record, and the signed NSEC record of the apex proves it";
            return refused(
                "zonemd",
                zone::zonemd::REASON_ABSENT,
                String::from(detail),
                true,
                false,
            );
        }
    }
    let verification = Verification::of_root(&records);
    let mut verdict = metered(shared, || {
        judged(ZonemdPolicy::Require, verification, serial, wall)
    });
    verdict.reported.dnssec = true;
    let mark = match verdict.judged {
        Ok(mark) => mark,
        Err(reason) => {
            let detail = verdict.reported.detail.clone();
            let refusal = Refusal {
                serial,
                transfer,
                reason,
                detail,
            };
            return Built {
                ready: Err(Stop::Next(Why::Zonemd(refusal.clone()))),
                verification: Some(verdict.reported),
                refusal: Some(refusal),
                serial: Some(serial),
            };
        }
    };
    let digest = records.digest();
    Built {
        ready: Ok(Ready {
            records,
            index,
            digest,
            mark,
        }),
        verification: Some(verdict.reported),
        refusal: None,
        serial: Some(serial),
    }
}

pub(super) mod follow;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
