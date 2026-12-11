//! The copy of the root zone that a local root holds, under the lock of the applier: the book of
//! the copy, its generation and its token, the state that `Live` publishes, and the load and the
//! check of the copy.
//!
//! The copy is in no set of zones: it feeds the walk of the resolver and never answers a client as
//! the authority. So its load builds no set and publishes no zones. It follows the steps of the
//! load of a secondary otherwise ([`super`]): the try still holds, the serial witness judges the
//! copy, the copy fits the budget of the set beside the held zones, then the rename, the check and
//! the row, in that order, and the book takes the copy last.
//!
//! The generation of the local root ([`RootGeneration`]) moves by one, under the lock, at a start,
//! at each load that writes a copy or finds it current, and at each revision that changes what the
//! revision says of the local root ([`Noted`]). No other event moves it, and nothing sets it to a
//! fixed value. The slot of the resolver keeps the highest generation that it saw, so an install
//! of an older one is refused.
//!
//! The token of a try is `since`, the revision since which the local root is at its id. A revision
//! that deletes the local root, holds it at another id or adds it, sets `since` to its own
//! revision. So a delete and a re-create at the same id and source give a new token, and a try
//! that read the old one is refused with [`LoadRefused::Left`].

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use dns_proto::Serial;
use zone::copy::{CopyDeadline, CopyStamp, RootRecords};
use zone::{ContentDigest, ZoneId};

use super::{AskHolds, CopyGone, LoadRefused, StartCheck};
use crate::command::Locked;
use crate::error::ConfigError;
use crate::live::Snapshot;
use crate::zone_defaults::ZoneDefaults;
use crate::zones::{LocalRootZone, Parts, RootSources};

mod load;
mod start;

pub use load::{RootCheck, RootLoad, RootLoaded};
pub use start::RootAside;

/// The count of the local root, the generation of the module documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RootGeneration(u64);

impl RootGeneration {
    /// The count, which the slot of the resolver keeps as its generation.
    pub fn value(self) -> u64 {
        self.0
    }

    fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// Whether the walk can use the local root of a revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootUse {
    /// The revision holds no local root, or turns it off.
    Off,
    /// The server forwards, so no question walks from the root.
    Forwarding,
    /// The server does not validate, so the walk does not read the copy, whose proofs it needs.
    NotValidating,
    /// The walk can use the copy.
    Usable,
}

impl RootUse {
    /// The use of `zone` under `server`, the `server.toml` of the same revision.
    pub fn of(zone: &LocalRootZone, server: &crate::server::Server) -> Self {
        if !zone.enabled() {
            return Self::Off;
        }
        if matches!(server.resolving(), crate::server::Resolving::Forward(_)) {
            return Self::Forwarding;
        }
        if !server.dnssec_validation() {
            return Self::NotValidating;
        }
        Self::Usable
    }
}

impl std::fmt::Display for RootUse {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::Off => "it is turned off",
            Self::Forwarding => "the server forwards, so no question walks from the root",
            Self::NotValidating => "the server does not validate, so the walk reads no copy",
            Self::Usable => "the walk can use it",
        })
    }
}

/// The copy of the root that the applier holds, with the cell of its deadline, which the slot of
/// the resolver reads, its stamp, what the start found of it, and the generation of the load or
/// the start that put it in the book.
#[derive(Debug, Clone)]
pub struct HeldRoot {
    records: Arc<RootRecords>,
    /// The witness digest of the records, which the load computed.
    digest: ContentDigest,
    deadline: CopyDeadline,
    stamp: CopyStamp,
    start: Option<StartCheck>,
    generation: RootGeneration,
}

impl HeldRoot {
    pub fn records(&self) -> &Arc<RootRecords> {
        &self.records
    }

    /// The witness digest of the records.
    pub fn digest(&self) -> ContentDigest {
        self.digest
    }

    /// The cell of the deadline of the copy. A check moves it, and the slot reads it.
    pub fn deadline(&self) -> &CopyDeadline {
        &self.deadline
    }

    /// The source, the transfer and the last check of the copy.
    pub fn stamp(&self) -> &CopyStamp {
        &self.stamp
    }

    /// What the start found of the copy, and `None` for a copy that a load put in the book.
    pub fn start(&self) -> Option<&StartCheck> {
        self.start.as_ref()
    }

    /// The generation of the load or the start that put the copy in the book.
    pub fn generation(&self) -> RootGeneration {
        self.generation
    }

    pub fn serial(&self) -> Serial {
        self.records.serial()
    }
}

/// What [`crate::live::Live::local_root`] gives: the local root of one revision, its use, its
/// token, the generation and the copy of the book, as one value, so a reader never sees the copy of
/// one generation with the use of another.
#[derive(Debug, Clone)]
pub struct LocalRootState {
    revision: u64,
    zone: Option<LocalRootZone>,
    since: u64,
    usage: RootUse,
    generation: RootGeneration,
    copy: Option<HeldRoot>,
}

impl LocalRootState {
    /// The state before any revision: no local root, and generation 0.
    pub(crate) fn starting() -> Self {
        Self {
            revision: crate::live::Live::NOTHING_PUBLISHED,
            zone: None,
            since: 0,
            usage: RootUse::Off,
            generation: RootGeneration::default(),
            copy: None,
        }
    }

    /// The revision whose local root this is. It can be behind the snapshot of `Live` for a moment,
    /// never ahead of it.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The local root of the revision, or `None` where it holds none.
    pub fn zone(&self) -> Option<&LocalRootZone> {
        self.zone.as_ref()
    }

    /// The token that a try of the local root carries: the revision since which it is at its id.
    pub fn since(&self) -> u64 {
        self.since
    }

    pub fn usage(&self) -> RootUse {
        self.usage
    }

    pub fn generation(&self) -> RootGeneration {
        self.generation
    }

    /// The copy of the book, which a zone that is off or idle keeps too.
    pub fn copy(&self) -> Option<&HeldRoot> {
        self.copy.as_ref()
    }
}

/// What a revision says of its local root: the id, the token, whether it is on, its sources and
/// its use. A revision whose note differs from the one before moves the generation. The clamps of
/// `[zones]` are not in it, so a change of them moves nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct Noted {
    id: ZoneId,
    since: u64,
    enabled: bool,
    sources: RootSources,
    usage: RootUse,
}

impl Noted {
    /// The note of the local root of `snapshot`, with the token of `before` where `before` names
    /// the same id, and else the revision of `snapshot`.
    fn of(snapshot: &Snapshot, before: Option<&Noted>) -> Option<Self> {
        let zone = snapshot.local_root.as_ref()?;
        let since = before
            .filter(|before| &before.id == zone.id())
            .map_or(snapshot.revision, |before| before.since);
        Some(Self {
            id: zone.id().clone(),
            since,
            enabled: zone.enabled(),
            sources: zone.sources().clone(),
            usage: RootUse::of(zone, &snapshot.server),
        })
    }
}

/// What the book of the applier holds of the local root: the generation, the revision that it
/// noted last with its note, and the copy.
#[derive(Debug, Default)]
pub(in crate::command) struct RootBook {
    generation: RootGeneration,
    /// The revision of the last note, and `None` before the first.
    revision: Option<u64>,
    noted: Option<Noted>,
    copy: Option<HeldRoot>,
}

impl RootBook {
    /// The octets that the copy holds, or 0.
    pub(in crate::command) fn footprint(&self) -> usize {
        self.copy
            .as_ref()
            .map_or(0, |held| held.records.footprint())
    }

    /// Note the local root of `snapshot`, a revision just published: the generation moves where
    /// the note changes, and the copy goes where the revision holds no local root at its id.
    /// Whether the copy went.
    fn note(&mut self, snapshot: &Snapshot) -> bool {
        let noted = Noted::of(snapshot, self.noted.as_ref());
        if noted != self.noted {
            self.generation = self.generation.next();
        }
        let kept = self.copy.as_ref().is_some_and(|held| {
            noted
                .as_ref()
                .is_some_and(|noted| &noted.id == held.records.id())
        });
        let dropped = self.copy.is_some() && !kept;
        if dropped {
            self.copy = None;
        }
        self.noted = noted;
        self.revision = Some(snapshot.revision);
        dropped
    }

    /// The state of the book for `snapshot`, the revision that it noted last.
    fn state(&self, snapshot: &Snapshot) -> LocalRootState {
        LocalRootState {
            revision: snapshot.revision,
            zone: snapshot.local_root.clone(),
            since: self.noted.as_ref().map_or(0, |noted| noted.since),
            usage: self
                .noted
                .as_ref()
                .map_or(RootUse::Off, |noted| noted.usage),
            generation: self.generation,
            copy: self.copy.clone(),
        }
    }
}

impl Locked<'_> {
    /// Note the local root of `snapshot`, a revision just published, publish the state of the
    /// book, and set the cell of the records that the set leaves free where the copy went. Every
    /// revision reaches it after its publish, so the state follows the snapshot, also where the
    /// note and the generation stay.
    pub(in crate::command) fn note_local_root(&self, snapshot: &Snapshot) {
        let state = {
            let mut book = self.zone_book().root();
            if book.note(snapshot) {
                self.reserve_root(None);
            }
            book.state(snapshot)
        };
        self.publish_root_state(state);
    }

    /// The local root of `published`, the revision in force under the lock, noted where the book
    /// noted an older one: a revision that some path published with no note.
    fn noted_root(&self, published: &Snapshot) {
        let behind = self.zone_book().root().revision != Some(published.revision);
        if behind {
            self.note_local_root(published);
        }
    }

    /// Set the cell of the records that each set leaves free to the records of `copy`, or to 0.
    fn reserve_root(&self, copy: Option<&RootRecords>) {
        if let Some(live) = &self.live {
            live.record_reserve()
                .set(copy.map_or(0, RootRecords::received_len));
        }
    }

    /// Publish `state` in `Live`, with a move of its watch.
    fn publish_root_state(&self, state: LocalRootState) {
        if let Some(live) = &self.live {
            live.publish_local_root(state);
        }
    }

    /// The local root of `published` where a load or a check of the copy at `id` from `from` with
    /// the token `since` still holds: the revision holds the local root at the id, with that
    /// token, turned on, usable, and with `from` among its sources.
    ///
    /// # Errors
    ///
    /// [`LoadRefused::Gone`], [`LoadRefused::Left`] or [`LoadRefused::Off`] where it does not.
    fn root_asks(
        &self,
        published: &Snapshot,
        id: &ZoneId,
        since: u64,
        from: SocketAddr,
    ) -> Result<LocalRootZone, LoadRefused> {
        self.noted_root(published);
        let Some(zone) = published.local_root.as_ref().filter(|zone| zone.id() == id) else {
            return Err(LoadRefused::Gone(CopyGone::LocalRoot(id.clone())));
        };
        let token = self
            .zone_book()
            .root()
            .noted
            .as_ref()
            .map(|noted| noted.since);
        if token != Some(since) {
            return Err(LoadRefused::Left);
        }
        if !zone.enabled() {
            return Err(LoadRefused::Off);
        }
        let usage = RootUse::of(zone, &published.server);
        if usage != RootUse::Usable {
            return Err(LoadRefused::Gone(CopyGone::Idle {
                id: id.clone(),
                usage,
            }));
        }
        if !zone.sources().iter().any(|source| *source == from) {
            return Err(LoadRefused::Gone(CopyGone::Primary {
                id: id.clone(),
                from,
            }));
        }
        Ok(zone.clone())
    }

    /// Whether the book holds a copy of the root at `id`.
    pub(in crate::command) fn holds_root_at(&self, id: &ZoneId) -> bool {
        self.zone_book()
            .root()
            .copy
            .as_ref()
            .is_some_and(|held| held.records.id() == id)
    }
}

/// The ask of a load or a check of the copy of the root, read once under the lock.
/// The part of the local root among `parts`, the zones of a revision, as a set of its own, taken
/// before the assembly of the zones moves them.
pub(crate) fn root_part<'a>(
    parts: &BTreeMap<ZoneId, Parts<'a>>,
) -> Option<BTreeMap<ZoneId, Parts<'a>>> {
    let id = crate::zones::local_root_ids(parts).into_iter().next()?;
    let part = parts.get(&id)?.clone();
    Some(BTreeMap::from([(id, part)]))
}

/// The local root that `part` ([`root_part`]) holds, with the clamps of `defaults`, read once the
/// assembly of the zones refused what it refuses.
///
/// # Errors
///
/// The refusal of the `zone.toml` of the local root.
pub(crate) fn root_of(
    root: &Path,
    part: Option<&BTreeMap<ZoneId, Parts<'_>>>,
    defaults: &ZoneDefaults,
) -> Result<Option<LocalRootZone>, ConfigError> {
    match part {
        Some(part) => crate::zones::local_root_in(root, part, defaults),
        None => Ok(None),
    }
}

fn refusal(holds: &(dyn Fn() -> AskHolds + Send + Sync)) -> Result<(), LoadRefused> {
    match holds() {
        AskHolds::Holds => Ok(()),
        AskHolds::Late => Err(LoadRefused::Late),
        AskHolds::Left => Err(LoadRefused::Left),
    }
}

/// The parts of a load that the book keeps, apart from the copy.
struct Took {
    from: SocketAddr,
    transferred: SystemTime,
    expires: SystemTime,
}

/// A deadline of the try that passed.
fn late(deadline: Instant) -> bool {
    Instant::now() >= deadline
}
