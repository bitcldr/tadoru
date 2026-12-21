//! The state of the local root that `Live` publishes: its generation, its use, the copy that the
//! book holds and the check of a start. The command applier builds each value under its lock, and
//! `Live` hands it to a reader. Nothing here reads or writes a file.

use std::sync::Arc;

use dns_proto::Serial;
use tadoru_core::Revision;
use zone::ContentDigest;
use zone::copy::{CopyDeadline, CopyStamp, RootRecords};

use crate::zones::{LocalRootZone, ZonemdPolicy};

/// The count of the local root, the generation of the module documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RootGeneration(u64);

impl RootGeneration {
    /// The count, which the slot of the resolver keeps as its generation.
    pub fn value(self) -> u64 {
        self.0
    }

    pub fn next(self) -> Self {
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
    /// A copy that the book takes, with the generation that the book gives it later.
    pub fn new(
        records: Arc<RootRecords>,
        digest: ContentDigest,
        deadline: CopyDeadline,
        stamp: CopyStamp,
        start: Option<StartCheck>,
    ) -> Self {
        Self {
            records,
            digest,
            deadline,
            stamp,
            start,
            generation: RootGeneration::default(),
        }
    }

    /// The same copy at `generation`.
    pub fn with_generation(self, generation: RootGeneration) -> Self {
        Self { generation, ..self }
    }

    /// The same copy with no check of a start, as a load leaves it.
    pub fn without_start(self) -> Self {
        Self {
            start: None,
            ..self
        }
    }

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
    revision: Revision,
    zone: Option<LocalRootZone>,
    since: Revision,
    usage: RootUse,
    generation: RootGeneration,
    copy: Option<HeldRoot>,
}

impl LocalRootState {
    /// The state of `revision`: its local root, its token `since`, its use, the generation and the
    /// copy of the book.
    pub fn new(
        revision: Revision,
        zone: Option<LocalRootZone>,
        since: Revision,
        usage: RootUse,
        generation: RootGeneration,
        copy: Option<HeldRoot>,
    ) -> Self {
        Self {
            revision,
            zone,
            since,
            usage,
            generation,
            copy,
        }
    }

    /// The state before any revision: no local root, and generation 0.
    pub(crate) fn starting() -> Self {
        Self {
            revision: Revision::new(crate::live::Live::NOTHING_PUBLISHED),
            zone: None,
            since: Revision::new(0),
            usage: RootUse::Off,
            generation: RootGeneration::default(),
            copy: None,
        }
    }

    /// The revision whose local root this is. It can be behind the snapshot of `Live` for a moment,
    /// never ahead of it.
    pub fn revision(&self) -> Revision {
        self.revision
    }

    /// The local root of the revision, or `None` where it holds none.
    pub fn zone(&self) -> Option<&LocalRootZone> {
        self.zone.as_ref()
    }

    /// The token that a try of the local root carries: the revision since which it is at its id.
    pub fn since(&self) -> Revision {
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

/// What a start found of the copy of a secondary that it read from the disk and took: the value of
/// `zonemd` under which it judged the copy, its ZONEMD verification where that value is not `off`,
/// whether the verification doubts a copy that no build verified, and whether the mark on the disk
/// is the one that the verification gives. The refresh task of the secondaries reads it at its first
/// revision alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartCheck {
    policy: ZonemdPolicy,
    reported: Option<zone::copy::CopyVerification>,
    doubted: bool,
    marked: bool,
}

impl StartCheck {
    /// The check of a start that judged a copy under `policy`, with the report of its verification
    /// where one ran, whether it `doubted` the copy, and whether the copy is `marked` as that
    /// verification marks it.
    pub fn new(
        policy: ZonemdPolicy,
        reported: Option<zone::copy::CopyVerification>,
        doubted: bool,
        marked: bool,
    ) -> Self {
        Self {
            policy,
            reported,
            doubted,
            marked,
        }
    }

    /// The value of `zonemd` in force at the start, under which it judged the copy.
    pub fn policy(&self) -> ZonemdPolicy {
        self.policy
    }

    /// The ZONEMD verification of the copy at the start, and `None` under `off`.
    pub fn reported(&self) -> Option<&zone::copy::CopyVerification> {
        self.reported.as_ref()
    }

    /// Whether the start doubts the copy: it has no mark of a verification that passed, and its
    /// verification fails under the value of the start. The copy serves, and a try starts at once.
    pub fn doubted(&self) -> bool {
        self.doubted
    }

    /// The value of `zonemd` under which the copy holds its mark, where the mark on the disk is the
    /// one that the verification of the start gives under [`Self::policy`]: a copy marked
    /// `verified` that verified with the same pair, or marked `absent` or `unsupported` that the
    /// start found so under `verify`, or marked `off` under `off`. `None` for any other copy, such
    /// as one with no mark or with a mark of another value, which a full try marks again.
    pub fn marked(&self) -> Option<ZonemdPolicy> {
        (self.marked && !self.doubted).then_some(self.policy)
    }
}
