//! The runs of the signer that are too long for the lock of the applier.
//!
//! A caller works in turns. Each turn holds the applier and judges the whole change from its start.
//! What a turn cannot do in a short time it asks for: the size of a large source, or a version. The
//! work is done with no lock, and the next turn finds the result by all that it was made from. The
//! turn that finds everything writes the change. So nothing is written on a judgment that a run
//! made old, and an update of another zone never waits for a run.
//!
//! While a caller waits for room, it holds a ticket and nothing else, so its own share never keeps
//! it out.

use std::path::Path;
use std::sync::{Arc, Weak};

use dns_proto::Serial;
use signer::{KeyFile, KeyFileId, SigningAlgorithm};
use state::WitnessRow;
use zone::sign::{self, DraftError, KeyShape, Limit, RunRoom, SignatureTimes, SignedSize};
use zone::signed_file::{Change, Denial, Encoded, Made, VersionId};
use zone::{
    Compared, ContentDigest, DIFFERENCES_BUDGET, SerialScheme, SigningPolicy, Zone, ZoneId,
};
use zone_store::signed_zones::{PrepareError, Staged, stage};
use zone_store::zone_clock::SigningTime;

use super::admission::{Admission, Asker, NoPass, Pass, Room, Ticket, Until};
use super::version::{NotMade, Sources};
use crate::gate::{Gate, GateGuard};

/// How often one change asks for sizes, for runs and for room before it is refused as busy. A run
/// that no longer fits needs another change of the same zone, so three of them are rare.
const TRIES: usize = 3;

const NO_ROOM: RunRoom = RunRoom { keeps: 0, works: 0 };

/// What the runs under the lock of one turn can still take, all of them together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command::signing) struct TurnBudget {
    /// The records that the new versions serve.
    records: usize,
    /// The records and the names that a look at a whole source reads.
    walked: usize,
    /// Shares of the signatures, [`TurnBudget::SHARES`] in all. A slow algorithm takes more of them.
    shares: usize,
    /// The octets that the signatures cover.
    octets: usize,
}

impl TurnBudget {
    const RECORDS: usize = 10_000;
    const SHARES: usize = 3_000;
    const OCTETS: usize = 8 << 20;

    /// For a turn that asks for nothing.
    const WHOLE: Self = Self {
        records: usize::MAX,
        walked: usize::MAX,
        shares: usize::MAX,
        octets: usize::MAX,
    };

    /// For a renewal, whose version never waits on a caller, so none is made under the lock.
    pub(super) const RENEWAL: Self = Self {
        records: 0,
        ..Self::FULL
    };

    /// For a test of a zone that is too large for each look under the lock.
    #[cfg(all(test, debug_assertions))]
    pub(super) const NOTHING: Self = Self {
        walked: 0,
        ..Self::RENEWAL
    };

    /// All that one turn of a command takes.
    pub(super) fn full() -> Self {
        super::turn::hooks::budget().unwrap_or(Self::FULL)
    }

    const FULL: Self = Self {
        records: Self::RECORDS,
        walked: Self::RECORDS,
        shares: Self::SHARES,
        octets: Self::OCTETS,
    };

    /// The shares of one signature: 1,000 signatures with P-256 or Ed25519 are all of them, 100 with
    /// RSA of 2,048 bits, 30 with 3,072 and 10 with 4,096. The octets are those of the longest
    /// signature.
    fn share(algorithm: SigningAlgorithm, octets: usize) -> usize {
        match algorithm {
            SigningAlgorithm::EcdsaP256Sha256 | SigningAlgorithm::Ed25519 => 3,
            _ if octets <= 256 => 30,
            _ if octets <= 384 => 100,
            _ => 300,
        }
    }

    /// Take a look at all of `source`, where it still fits.
    pub(super) fn walks(&mut self, source: &Zone) -> bool {
        take(&mut self.walked, source.records().max(source.names()))
    }

    /// Take the records of a new version, where they still fit.
    pub(super) fn makes(&mut self, size: &SignedSize) -> bool {
        take(&mut self.records, size.records)
    }

    /// The most signatures by `keys` that are left, and the most octets that they cover.
    pub(super) fn left(&self, keys: &KeyFile) -> (usize, usize) {
        let share = Self::share(keys.algorithm(), keys.shape().signature);
        (self.shares / share, self.octets)
    }

    /// Take what a run by `keys` did. One that passed its limit takes all that is left.
    pub(super) fn did(&mut self, keys: &KeyFile, work: sign::Work) {
        let share = Self::share(keys.algorithm(), keys.shape().signature);
        let shares = work.signatures.saturating_mul(share);
        self.shares = self.shares.saturating_sub(shares);
        self.octets = self.octets.saturating_sub(work.octets);
    }
}

fn take(left: &mut usize, count: usize) -> bool {
    match left.checked_sub(count) {
        Some(rest) => {
            *left = rest;
            true
        }
        None => false,
    }
}

/// One value in memory, with no share in it. No other value gets its address while this is there.
#[derive(Debug, Clone)]
pub(super) struct Same<T>(Weak<T>);

impl<T> Same<T> {
    pub(super) fn of(value: &Arc<T>) -> Self {
        Self(Arc::downgrade(value))
    }
}

impl<T> PartialEq for Same<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
    }
}

impl<T> Eq for Same<T> {}

/// What a source was made from. Two equal keys give the same source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SourceKey {
    /// The records that a zone serves now, as for a renewal and a change of keys.
    Served(Same<Zone>),
    /// The files of a zone and its journal, read again in each turn.
    Files {
        zone: ZoneId,
        /// The digest of the files that the zone is made from, with their settings.
        files: [u8; 32],
        journal: Option<JournalPlace>,
    },
    /// The digest of the source itself, where nothing else names its content.
    Content([u8; 32]),
}

/// Where the replay of a journal ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct JournalPlace {
    pub(super) sequence: u64,
    /// The digest of the journal up to there.
    pub(super) history: [u8; 32],
}

/// What a version is made from, with nothing that a look needs to hold. A finished run is good only
/// for an equal one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Basis {
    pub(super) key: SourceKey,
    /// The signed version that is served.
    served: Option<Same<Zone>>,
    /// The zone at this id that is served, signed or not. The difference starts at it.
    before: Option<Same<Zone>>,
    row: Option<WitnessRow>,
    keys: KeyFileId,
    policy: SigningPolicy,
    scheme: SerialScheme,
    is_filed: bool,
    asked: Option<Serial>,
}

/// All that a run needs. It holds the source, so it lives no longer than its run.
pub(super) struct RunInput {
    pub(super) key: SourceKey,
    pub(super) source: Arc<Zone>,
    pub(super) served: Option<Arc<Zone>>,
    pub(super) before: Option<Arc<Zone>>,
    /// A run for this zone that no longer fits. Its signatures that still hold are not made again, and
    /// it keeps its room until this run ends.
    pub(super) old: Option<Box<MadeRun>>,
    pub(super) row: Option<WitnessRow>,
    pub(super) keys: Arc<KeyFile>,
    pub(super) policy: SigningPolicy,
    pub(super) scheme: SerialScheme,
    pub(super) is_filed: bool,
    /// The serial that the SOA of a client asks for, judged against the version that is served.
    pub(super) asked: Option<Serial>,
    /// What brings the version. No run is found by it, and the header takes that of the last turn.
    pub(super) change: Change,
    pub(super) size: SignedSize,
}

impl RunInput {
    pub(super) fn basis(&self) -> Basis {
        Basis {
            key: self.key.clone(),
            served: self.served.as_ref().map(Same::of),
            before: self.before.as_ref().map(Same::of),
            row: self.row.clone(),
            keys: self.keys.identity(),
            policy: self.policy.clone(),
            scheme: self.scheme,
            is_filed: self.is_filed,
            asked: self.asked,
        }
    }

    /// What the header of its version says, by the change of this turn.
    pub(super) fn header(&self) -> Made {
        self.sources().made(self.change.clone())
    }

    fn sources(&self) -> Sources<'_> {
        Sources {
            zone: &self.source,
            served: self.served.as_ref(),
            old: self.old.as_ref().and_then(|old| old.version()),
            row: self.row.as_ref(),
            keys: &self.keys,
            policy: &self.policy,
            scheme: self.scheme,
            is_filed: self.is_filed,
            asked: self.asked,
        }
    }

    /// The memory of the run. The difference stays with the version, and its bound is that of the
    /// lists.
    fn room(&self) -> RunRoom {
        let Some(before) = &self.before else {
            return self.size.room(sign::Holding {
                records: 0,
                parts: 0,
            });
        };
        let room = self.size.room(before.holding());
        RunRoom {
            keeps: (room.keeps).saturating_add(room.works.min(DIFFERENCES_BUDGET)),
            ..room
        }
    }
}

/// A finished run.
#[derive(Debug)]
pub(super) struct MadeRun {
    pub(super) zone: ZoneId,
    pub(super) basis: Basis,
    pub(super) outcome: Outcome,
    /// The time that the clock allowed at its start.
    pub(super) at: SigningTime,
    /// Its share of the memory, which goes back with it. A run under the lock is small and has none.
    room: Option<Room>,
    wants: RunRoom,
}

#[derive(Debug)]
pub(super) enum Outcome {
    /// Nothing that is served would change.
    Same,
    New(Box<Finished>),
    /// These parts give no version. The turn that finds this ends with it, so a command says it in
    /// its row, and no turn asks for the same run again.
    Failed(Box<NotRun>),
}

/// A version with its octets, and with no name that a start reads.
#[derive(Debug)]
pub(super) struct Finished {
    pub(super) zone: Arc<Zone>,
    pub(super) version: VersionId,
    pub(super) times: SignatureTimes,
    pub(super) file: RunFile,
    /// The difference to the zone before, or `None` where none was served.
    pub(super) compared: Option<Compared>,
    /// The zone before with the octets that it holds, where the run was large. They count until nobody
    /// reads it.
    pub(super) before: Option<(Arc<Zone>, usize)>,
}

/// The octets of a finished version.
#[derive(Debug)]
pub(super) enum RunFile {
    /// The body is on the disk, and the header comes under the lock.
    Staged(Staged),
    /// A small one, which is written whole once its turn has every version. So a turn that ends with a
    /// question leaves no file.
    Memory(Encoded),
}

impl RunFile {
    /// Whether the file takes the header of `made`.
    ///
    /// # Errors
    ///
    /// A `made` that no header can hold.
    pub(super) fn fits(&self, made: &Made) -> std::io::Result<bool> {
        match self {
            Self::Staged(staged) => staged.fits(made),
            Self::Memory(_) => Ok(true),
        }
    }
}

/// What a turn has for a version that it needs.
pub(super) enum Making {
    Made(Box<MadeRun>),
    /// It is too long for the lock, so the turn asks for it.
    Outside(Box<RunInput>),
}

impl MadeRun {
    fn version(&self) -> Option<&Arc<Zone>> {
        match &self.outcome {
            Outcome::Same | Outcome::Failed(_) => None,
            Outcome::New(new) => Some(&new.zone),
        }
    }

    /// Whether the clock at `now` still allows each signature of the run.
    pub(super) fn holds_at(&self, now: &SigningTime) -> bool {
        let is_in_time = match &self.outcome {
            Outcome::Same | Outcome::Failed(_) => true,
            Outcome::New(new) => new.times.hold_at(now.wall()),
        };
        is_in_time && now.moved_since(&self.at).is_none()
    }

    pub(super) fn into_parts(self) -> (Outcome, SigningTime, Option<Room>) {
        (self.outcome, self.at, self.room)
    }
}

/// The question for the size of a source that is too large to be read under the lock.
pub(super) struct SizeInput {
    pub(super) key: SizeKey,
    pub(super) source: Arc<Zone>,
}

/// What a size depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SizeKey {
    pub(super) source: SourceKey,
    pub(super) shape: KeyShape,
    pub(super) denial: Denial,
}

/// What a turn asks of a whole source.
#[derive(Debug, Clone)]
pub(super) struct Sizes {
    pub(super) size: SignedSize,
    /// Whether the source can be signed at all.
    pub(super) takes: Result<(), DraftError>,
    pub(super) digest: ContentDigest,
}

impl Sizes {
    pub(super) fn of(source: &Zone, shape: &KeyShape, denial: Denial) -> Self {
        Self {
            size: source.signed_size(shape, denial),
            takes: sign::takes_signature(source, denial),
            digest: source.source_digest(),
        }
    }
}

/// Work with no lock.
pub(super) enum Work {
    Version(Box<RunInput>),
    /// A version of an earlier turn whose header got another length. Only its file is made again,
    /// with a header as long as this one.
    File(Box<MadeRun>, Made),
}

/// How a turn ended.
pub(super) enum Turned<T> {
    Done(T),
    /// It wrote nothing of the change, and it needs this first.
    Needs(Vec<Work>),
    Sizes(Vec<SizeInput>),
}

/// What a turn has from the work before it.
#[derive(Debug)]
pub(crate) struct Hands {
    pub(super) budget: TurnBudget,
    made: Vec<MadeRun>,
    sizes: Vec<(SizeKey, Sizes)>,
    /// The zones whose directory was proven to take a signed version.
    places: Vec<ZoneId>,
}

impl Hands {
    /// For a turn that makes each version under the lock, such as the change of a start.
    pub(in crate::command) fn whole() -> Self {
        Self::with(TurnBudget::WHOLE)
    }

    fn with(budget: TurnBudget) -> Self {
        Self {
            budget,
            made: Vec::new(),
            sizes: Vec::new(),
            places: Vec::new(),
        }
    }

    pub(super) fn has_place(&self, id: &ZoneId) -> bool {
        self.places.contains(id)
    }

    pub(super) fn found_place(&mut self, id: &ZoneId) {
        self.places.push(id.clone());
    }

    /// The finished run that was made from exactly `basis`, for the turn that writes it. A turn that
    /// asks for more work gives it back with [`Self::keep`].
    pub(super) fn take(&mut self, basis: &Basis) -> Option<MadeRun> {
        let at = self.made.iter().position(|run| run.basis == *basis)?;
        Some(self.made.swap_remove(at))
    }

    pub(super) fn keep(&mut self, run: MadeRun) {
        self.made.push(run);
    }

    /// The version of `input`: a finished run that was made from the same and that holds at `at`, or
    /// one that is made now, or neither where that takes more than what is left of this turn. What a
    /// run made up to that point is gone. `at` is the time that the clock allows now.
    ///
    /// # Errors
    ///
    /// The stop.
    pub(super) fn version(
        &mut self,
        mut input: Box<RunInput>,
        at: &SigningTime,
        stop: &dyn Fn() -> bool,
    ) -> Result<Making, NoPass> {
        let basis = input.basis();
        if let Some(run) = self.take(&basis) {
            if run.holds_at(at) {
                return Ok(Making::Made(Box::new(run)));
            }
            // Its signatures that still hold go into the next one.
            self.keep(run);
        }
        let zone = input.source.id().clone();
        let left = self.made.iter().position(|run| run.zone == zone);
        input.old = left.map(|left| Box::new(self.made.swap_remove(left)));
        if !self.budget.makes(&input.size) {
            return Ok(Making::Outside(input));
        }
        let (signatures, octets) = self.budget.left(&input.keys);
        let limit = Limit {
            signatures,
            octets,
            stop,
        };
        let made = (input.sources()).make_within(input.change.clone(), at, &limit);
        let made = made.and_then(|(unfiled, work)| {
            let encoded = unfiled.as_ref().map(|new| Encoded::of(&new.zone));
            Ok((unfiled.zip(encoded.transpose()?), work))
        });
        let (unfiled, work) = match made {
            Ok(made) => made,
            Err(NotMade::Draft(DraftError::AboveLimit(work))) => {
                self.budget.did(&input.keys, work);
                return Ok(Making::Outside(input));
            }
            Err(error) => {
                let failed = match NotRun::of(zone.clone(), error) {
                    NotRun::NoPass(why) => return Err(why),
                    error => Outcome::Failed(Box::new(error)),
                };
                return Ok(Making::Made(Box::new(MadeRun {
                    zone,
                    basis,
                    outcome: failed,
                    at: *at,
                    room: None,
                    wants: NO_ROOM,
                })));
            }
        };
        self.budget.did(&input.keys, work);
        let wants = input.room();
        let outcome = match unfiled {
            None => Outcome::Same,
            Some((unfiled, encoded)) => Outcome::New(Box::new(Finished {
                compared: compared(&input, &unfiled.zone),
                version: encoded.version(),
                before: None,
                file: RunFile::Memory(encoded),
                times: unfiled.times,
                zone: unfiled.zone,
            })),
        };
        Ok(Making::Made(Box::new(MadeRun {
            zone,
            basis,
            outcome,
            at: *at,
            room: None,
            wants,
        })))
    }

    /// What is known of `source` for `key`: the answer of an earlier turn, or a look now where the
    /// source is small enough for what is left of this turn.
    pub(super) fn sizes(&mut self, key: &SizeKey, source: &Zone) -> Option<Sizes> {
        if let Some((_, sizes)) = self.sizes.iter().find(|(own, _)| own == key) {
            return Some(sizes.clone());
        }
        // It stays for the judgment that follows the look of the same turn.
        self.budget.walks(source).then(|| {
            let sizes = Sizes::of(source, &key.shape, key.denial);
            self.sizes.push((key.clone(), sizes.clone()));
            sizes
        })
    }
}

/// Why a caller got no version.
#[derive(Debug, thiserror::Error)]
pub(in crate::command) enum NotRun {
    #[error(transparent)]
    NoPass(#[from] NoPass),
    #[error("the zone {zone} got no signed version: {error}")]
    NotMade { zone: ZoneId, error: NotMade },
    #[error("the clock allows no signature for the zone {zone}: {why}")]
    NoTime { zone: ZoneId, why: String },
    #[error("the file of the signed zone {zone} was not written: {error}")]
    NoFile { zone: ZoneId, error: PrepareError },
}

impl NotRun {
    fn of(zone: ZoneId, error: NotMade) -> Self {
        match error {
            NotMade::Draft(DraftError::Stopped(_)) => Self::NoPass(NoPass::Stopping),
            error => Self::NotMade { zone, error },
        }
    }
}

/// The difference from the zone that is served to `version`.
fn compared(input: &RunInput, version: &Arc<Zone>) -> Option<Compared> {
    let before = input.before.as_ref()?;
    Some(Compared::of(Arc::clone(before), Arc::clone(version)))
}

/// One change that can need runs outside the lock.
pub(super) trait Attempt {
    type Done;
    type Error: From<NotRun>;

    /// The whole change once, from its start, with the applier held for this call alone. It writes
    /// nothing of the change before it has every version. Between two turns it keeps no zone, no
    /// version and no file: those are in `hands`.
    fn turn(&mut self, hands: &mut Hands) -> Result<Turned<Self::Done>, Self::Error>;

    /// The time for the signatures of `input`, right before its run.
    fn time(&mut self, input: &RunInput) -> Result<SigningTime, Self::Error>;

    /// A run has the place and begins now. An error ends the attempt before it.
    fn placed(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn until(&self) -> Until {
        Until::default()
    }
}

/// What a caller holds between two turns.
enum Held {
    Ticket(Option<Ticket>),
    Pass(Pass),
}

/// What the runs of a process share.
pub(super) struct Runner<'a> {
    pub(super) admission: &'a Admission,
    pub(super) state_root: &'a Path,
    /// What each turn can take under the lock.
    pub(super) budget: TurnBudget,
}

impl Runner<'_> {
    /// Take turns of `attempt` until one ends it, with the work that they ask for between them.
    ///
    /// # Errors
    ///
    /// Those of the attempt, and [`NotRun`]. Nothing of the change is written then, and each file of
    /// a run is gone.
    pub(super) fn with_runs<A: Attempt>(
        &self,
        asker: Asker,
        attempt: &mut A,
    ) -> Result<A::Done, A::Error> {
        let mut hands = Hands::with(self.budget);
        let mut held = Held::Ticket(None);
        let (mut sizes, mut size_waits, mut runs, mut waits) = (0, 0, 0, 0);
        loop {
            hands.budget = self.budget;
            let works = match attempt.turn(&mut hands)? {
                Turned::Done(done) => return Ok(done),
                Turned::Sizes(asked) => {
                    let wants = room_of_sizes(&asked);
                    let pass = match self.pass_now(asker, held, wants) {
                        Ok(pass) => pass,
                        Err(ticket) => {
                            again(&mut size_waits)?;
                            // The next turn builds its sources again.
                            drop(asked);
                            held =
                                Held::Pass(self.waits(asker, ticket, wants, attempt, &mut hands)?);
                            continue;
                        }
                    };
                    again(&mut sizes)?;
                    for SizeInput { key, source } in asked {
                        self.goes_on()?;
                        hooks::part("size");
                        let answer = Sizes::of(&source, &key.shape, key.denial);
                        hands.sizes.push((key, answer));
                    }
                    held = Held::Ticket(Some(pass.into_ticket()));
                    continue;
                }
                Turned::Needs(works) => works,
            };
            let wants = together(works.iter().map(Work::wants));
            let pass = match self.pass_now(asker, held, wants) {
                Ok(pass) => pass,
                Err(ticket) => {
                    again(&mut waits)?;
                    // The next turn needs all of its versions again, with those that the works have.
                    let made = hands.made.iter().map(|run| run.wants);
                    let wants = together(made.chain(works.iter().map(Work::wants_anew)));
                    drop(works);
                    held = Held::Pass(self.waits(asker, ticket, wants, attempt, &mut hands)?);
                    continue;
                }
            };
            again(&mut runs)?;
            let ticket = self.run_all(attempt, &mut hands, pass, works)?;
            held = Held::Ticket(Some(ticket));
        }
    }

    /// Wait for a pass with the room of `wants`. Each version of `hands` goes first, so the caller
    /// waits with nothing.
    fn waits<A: Attempt>(
        &self,
        asker: Asker,
        ticket: Option<Ticket>,
        wants: RunRoom,
        attempt: &A,
        hands: &mut Hands,
    ) -> Result<Pass, NotRun> {
        hands.made.clear();
        let pass = self.admission.pass(asker, ticket, wants, attempt.until());
        pass.map_err(NotRun::from)
    }

    /// The pass of the caller where it covers `wants`, or one with no wait. Else the ticket alone.
    fn pass_now(&self, asker: Asker, held: Held, wants: RunRoom) -> Result<Pass, Option<Ticket>> {
        let ticket = match held {
            Held::Pass(pass) if pass.covers(wants) => return Ok(pass),
            Held::Pass(pass) => Some(pass.into_ticket()),
            Held::Ticket(ticket) => ticket,
        };
        self.admission.try_pass(asker, ticket, wants)
    }

    /// Do `works` one after the other, each with the place for itself alone. The ticket is what stays
    /// of the pass.
    fn run_all<A: Attempt>(
        &self,
        attempt: &mut A,
        hands: &mut Hands,
        mut pass: Pass,
        works: Vec<Work>,
    ) -> Result<Ticket, A::Error> {
        for work in works {
            let place = pass.place(attempt.until()).map_err(NotRun::from)?;
            self.goes_on()?;
            attempt.placed()?;
            match work {
                Work::Version(input) => {
                    let (at, wants) = (attempt.time(&input)?, input.room());
                    let zone = input.source.id().clone();
                    let basis = input.basis();
                    let outcome = match self.run(*input, &at) {
                        Ok(outcome) => outcome,
                        Err(NotRun::NoPass(why)) => return Err(NotRun::from(why).into()),
                        Err(error) => Outcome::Failed(Box::new(error)),
                    };
                    drop(place);
                    let keeps = match outcome {
                        Outcome::Same | Outcome::Failed(_) => 0,
                        Outcome::New(_) => wants.keeps,
                    };
                    hands.keep(MadeRun {
                        zone,
                        basis,
                        outcome,
                        at,
                        room: Some(pass.keeps.split(keeps)),
                        wants,
                    });
                }
                Work::File(mut run, made) => {
                    if let Outcome::New(new) = &mut run.outcome {
                        match self.file(&new.zone, &made) {
                            Ok((_, file)) => new.file = file,
                            Err(NotRun::NoPass(why)) => return Err(NotRun::from(why).into()),
                            Err(error) => run.outcome = Outcome::Failed(Box::new(error)),
                        }
                    }
                    hands.keep(*run);
                }
            }
        }
        Ok(pass.into_ticket())
    }

    fn run(&self, input: RunInput, at: &SigningTime) -> Result<Outcome, NotRun> {
        let stops = || self.admission.is_stopping();
        let zone = input.source.id();
        let limit = Sources::whole(&input.size, &stops);
        hooks::part("signatures");
        let run = (input.sources()).make_within(input.change.clone(), at, &limit);
        let unfiled = match run {
            Ok((Some(unfiled), _)) => unfiled,
            Ok((None, _)) => return Ok(Outcome::Same),
            Err(error) => return Err(NotRun::of(zone.clone(), error)),
        };
        self.goes_on()?;
        hooks::part("difference");
        // The difference first: its memory and that of the octets never stand beside each other.
        let compared = compared(&input, &unfiled.zone);
        // A signed zone keeps its form, so the zone before has the size that these keys give it.
        let before = input.before.as_ref().map(|before| {
            let size = before.signed_size(&input.keys.shape(), input.policy.denial());
            let nothing = sign::Holding {
                records: 0,
                parts: 0,
            };
            (Arc::clone(before), size.room(nothing).keeps)
        });
        drop(input);
        self.goes_on()?;
        let (version, file) = self.file(&unfiled.zone, &unfiled.made)?;
        Ok(Outcome::New(Box::new(Finished {
            zone: unfiled.zone,
            version,
            times: unfiled.times,
            file,
            compared,
            before,
        })))
    }

    /// The file of `version`, with room for a header of the length of that of `made`.
    fn file(&self, version: &Zone, made: &Made) -> Result<(VersionId, RunFile), NotRun> {
        let zone = version.id();
        hooks::part("octets");
        let encoded = Encoded::of(version);
        let encoded = encoded.map_err(|error| NotRun::of(zone.clone(), error.into()))?;
        let stops = || self.admission.is_stopping();
        self.goes_on()?;
        hooks::part("file");
        match stage(self.state_root, zone, &encoded, made, &stops) {
            Ok(staged) => Ok((encoded.version(), RunFile::Staged(staged))),
            Err(PrepareError::Stopped) => Err(NoPass::Stopping.into()),
            Err(error) => Err(NotRun::NoFile {
                zone: zone.clone(),
                error,
            }),
        }
    }

    /// The gate of the applier in its order, or why the wait for it ended: the stop, whose caller wakes
    /// the gate, or the deadline of `until`.
    pub(super) fn hold_until<'g, W>(
        &self,
        until: Until,
        gate: &'g Gate<W>,
    ) -> Result<GateGuard<'g, W>, NoPass> {
        let stops = || self.admission.is_stopping();
        gate.lock_until(until.deadline, stops)
            .ok_or_else(|| match stops() {
                true => NoPass::Stopping,
                false => NoPass::Late,
            })
    }

    /// The stop of the server ends an attempt between two parts of a run too.
    fn goes_on(&self) -> Result<(), NotRun> {
        match self.admission.is_stopping() {
            true => Err(NoPass::Stopping.into()),
            false => Ok(()),
        }
    }
}

impl Work {
    fn wants(&self) -> RunRoom {
        match self {
            Self::Version(input) => input.room(),
            // The version has its room.
            Self::File(run, _) => RunRoom {
                keeps: 0,
                works: run.wants.works,
            },
        }
    }

    /// The same where a version that the work has goes and is made again.
    fn wants_anew(&self) -> RunRoom {
        match self {
            Self::Version(input) => input.room(),
            Self::File(run, _) => run.wants,
        }
    }
}

/// What a record of a source takes while its size is asked: the record itself, which no set of the
/// clients has yet, and its forms for the digest. The size is not known, so this counts too much.
const SIZED: usize = 2_048;

/// The memory of the sources of `asked` and of the work over them.
fn room_of_sizes(asked: &[SizeInput]) -> RunRoom {
    let of = |input: &SizeInput| {
        let held = input.source.holding();
        let records = held.records.max(input.source.names());
        let parts = held.parts.saturating_mul(2);
        records.saturating_mul(SIZED).saturating_add(parts)
    };
    RunRoom {
        keeps: 0,
        works: asked.iter().map(of).fold(0, usize::saturating_add),
    }
}

/// The room of several runs. They come one after the other, so only one of them works at a time.
fn together(rooms: impl Iterator<Item = RunRoom>) -> RunRoom {
    rooms.fold(NO_ROOM, |sum, room| RunRoom {
        keeps: sum.keeps.saturating_add(room.keeps),
        works: sum.works.max(room.works),
    })
}

/// Count one more try of `count`, and refuse the one after [`TRIES`].
fn again(count: &mut usize) -> Result<(), NotRun> {
    if *count == TRIES {
        return Err(NoPass::Busy.into());
    }
    *count += 1;
    Ok(())
}

/// The parts of the runs of this thread, for a test that stops in each one.
#[cfg(test)]
pub(super) mod hooks {
    use std::cell::RefCell;

    #[cfg(debug_assertions)]
    use super::{Hands, TurnBudget};

    type Part = Box<dyn FnMut(&'static str)>;

    thread_local! {
        static PART: RefCell<Option<Part>> = const { RefCell::new(None) };
        static READ: RefCell<Option<Part>> = const { RefCell::new(None) };
    }

    /// Call `f` with the name of each part of a run as it begins.
    #[cfg(debug_assertions)]
    pub(in crate::command::signing) fn at_each_part(f: impl FnMut(&'static str) + 'static) {
        PART.set(Some(Box::new(f)));
    }

    pub(in crate::command::signing) fn part(name: &'static str) {
        PART.with_borrow_mut(|f| {
            if let Some(f) = f {
                f(name);
            }
        });
    }

    /// Call `f` with the name of each part of the last turn of a change as it begins: the judgment of
    /// its set, and what the walk reads again.
    #[cfg(debug_assertions)]
    pub(in crate::command::signing) fn at_each_read(f: impl FnMut(&'static str) + 'static) {
        READ.set(Some(Box::new(f)));
    }

    pub(in crate::command::signing) fn read(name: &'static str) {
        READ.with_borrow_mut(|f| {
            if let Some(f) = f {
                f(name);
            }
        });
    }

    #[cfg(debug_assertions)]
    impl TurnBudget {
        /// For a turn whose looks at a source and whose versions have `records` records at most.
        pub(in crate::command::signing) const fn of_records(records: usize) -> Self {
            Self {
                records,
                walked: records,
                ..Self::FULL
            }
        }
    }

    #[cfg(debug_assertions)]
    impl Hands {
        /// For a turn that has nothing, can make nothing under the lock, and takes the digest of a source
        /// with at most `walked` records there.
        pub(in crate::command::signing) fn nothing_left(walked: usize) -> Self {
            Self::with(TurnBudget {
                records: 0,
                walked,
                ..TurnBudget::FULL
            })
        }
    }
}
/// The bodies of the hooks in a build that is no test.
#[cfg(not(test))]
pub(super) mod hooks {
    #[inline(always)]
    pub(in crate::command::signing) fn part(_name: &'static str) {}

    #[inline(always)]
    pub(in crate::command::signing) fn read(_name: &'static str) {}
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
mod tests;
