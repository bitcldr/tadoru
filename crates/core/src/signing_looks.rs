//! What the task that looks at the servers of each signed zone saw at its last look, for the
//! signing route.
//!
//! In `core` because the task writes it and the API reads it, and the API does not depend on the
//! task. It is in memory alone: no store holds which server did not confirm. A plain value with no
//! free text, so each reason and each origin is a word.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{Ds, Name};

use crate::{SigningTask, UnixSeconds};

/// The most servers of one zone that a report names.
pub const MOST_UNCONFIRMED: usize = 16;

/// The most servers of one step of a rollover that a report names.
pub const MOST_MISSING: usize = 16;

/// What the task last knew.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigningLooks {
    /// Where the task is.
    pub task: SigningTask,
    /// Each signed zone that had a look in this run, by its id.
    pub zones: BTreeMap<String, ZoneLook>,
    /// The task stopped while a write of a look had not ended: the stop waited as long as it may.
    pub writing: bool,
}

/// The last look at one signed zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneLook {
    /// The apex of the zone as text, with its final dot. A zone can go and its id come back at
    /// another apex, so a reader compares it.
    pub apex: String,
    /// The identity of the key file that the zone was served with.
    pub key_file: [u8; 32],
    /// When the look ended, by the clock of the host.
    pub at: UnixSeconds,
    /// Whether the look asked all servers of the zone. Where it did not, nothing is confirmed.
    pub whole: bool,
    /// Each server that did not confirm, once, with at most [`MOST_UNCONFIRMED`] of them.
    pub unconfirmed: Vec<UnconfirmedServer>,
    /// Whether `unconfirmed` leaves a server out.
    pub cut: bool,
    /// Why the change of the ZSK of the zone does not go on, where the task knows a reason that a
    /// person can look at.
    pub rollover: Option<RolloverWait>,
    /// What the servers of the parent showed of the keys of the key file.
    pub parent: ParentShowed,
    /// What the servers that the look asked came from.
    pub sources: LookSources,
    /// Which parent the look asked. A reader compares it with the one that a look asks now.
    pub asked_parent: AskedParent,
    /// The step of the rollover that runs, `None` where none runs.
    pub step: Option<StepLook>,
}

/// Which parent of a zone a look asks, by the name of the zone and the routes of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskedParent {
    /// The one in the public tree, also where nobody of it answered.
    Public,
    /// None, because the name is one of local use.
    LocalUse,
    /// None, because a forward or a stub covers the name or its parent.
    Routed,
}

/// What the list of the servers of a look came from. It stays in this process: no answer and no line of
/// the log has it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LookSources {
    /// The names that the look asked the addresses of, also those that the parent alone gives.
    pub named: Vec<Name<'static>>,
    /// The mark of those names, their addresses in the zone, and the NOTIFY targets. The servers of now
    /// are other ones where the mark of now is another one.
    pub mark: [u8; 32],
}

/// The step of a rollover at one look. The role, the stage and the goal are in the key file and the store.
/// A reader of the zone takes them from there, and this only where its mark is the one of now. The health
/// reads no store, so what it needs of them is here too, as the look found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepLook {
    /// The mark of the step, which a person sends back with what they say.
    pub seen: String,
    /// The parent names the key that changes: it is a KSK or a CSK, and no ZSK.
    pub is_of_parent: bool,
    /// When a person chose the goal, `None` where nobody did.
    pub chosen_at: Option<UnixSeconds>,
    /// The step is due, and its last tries failed, at least two in a row.
    pub failing: bool,
    pub waits: Vec<StepWait>,
    /// Who does not confirm, once each. What is of no single server comes first.
    pub missing: Vec<StepMissing>,
    /// How many more there are than `missing` has.
    pub more_missing: usize,
    /// The list of the servers of the parent is not known.
    pub lacks_parent_servers: bool,
    /// The list of the servers of the zone is not whole, for a reason of the parent alone, and a wait of the
    /// step needs that list.
    pub lacks_servers_by_parent: bool,
    /// The statement that the parent names the key that stays, and it alone, can fill what this look lacks, and
    /// no server of the parent showed something against it. It is of each server, also of those that `missing`
    /// leaves out.
    pub parent_can_be_stated: bool,
    /// Each server that a fact of a person can be about: this look has it, it said nothing in a look of this
    /// step, and it gave no wrong answer after its last right one. It has servers of a NOTIFY list, and no
    /// page bounds it, so it stays in this process.
    pub can_be_stated: Vec<ZoneServer>,
    /// What the person changes at the parent now, `None` where nothing is to do or it is too early.
    pub edits: Option<ParentEdits>,
}

/// A wait of a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepWait {
    pub kind: StepWaitKind,
    pub proved: Duration,
    pub needed: Duration,
    /// The time of this wait counts now. It stands still where it is over, where a server did not confirm at
    /// the last look, and where that look had no time. In a freeze the wait for the old key alone counts. A
    /// clock that is in doubt stops no wait, but it lets none end.
    pub is_running: bool,
    pub is_over: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepWaitKind {
    /// No cache has the DNSKEY set of before.
    Dnskey,
    /// No cache has a record with the signatures of before.
    Signature,
    /// No cache has a DS record of the key that goes.
    Ds,
    /// In a cancel, each server had the old key long enough, so its DS record can go to the parent. The
    /// step does not wait for it, but the person does.
    OldKey,
}

/// Something that keeps a step from its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepMissing {
    pub doubt: StepDoubt,
    /// `None` where the doubt is about a list or a whole look.
    pub server: Option<StepServer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StepServer {
    OfZone(ZoneServer),
    /// A server of the parent, or one of the zone above it that says who serves the parent.
    OfParent {
        server: SocketAddr,
        /// The address is a root hint of the settings, so only a person who can see them sees it.
        from_settings: bool,
    },
}

/// A server of the zone at a look, with what says who can see its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ZoneServer {
    pub server: SocketAddr,
    pub origin: ServerOrigin,
    /// The address is a root hint of the settings too, and that server has the zone. Only a person who can
    /// see the settings sees it, whatever its origin says.
    pub from_settings: bool,
}

/// Why something does not confirm a step. A later one of the same server says more than an earlier one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StepDoubt {
    /// The list of the servers of the zone is empty or not whole.
    Servers,
    /// The look at the servers of the zone did not end.
    NotEnded,
    /// The list of the servers of the parent is empty or not whole.
    ParentServers,
    /// The look at the servers of the parent did not end.
    ParentNotEnded,
    /// The server said nothing.
    Silent,
    /// It said something, and an answer that the look needs is not there or was not judged.
    Unjudged,
    /// It had two serials in one look.
    Changing,
    /// Its serial is before the version that the step waits for.
    Behind,
    /// Other keys signed than those that have to sign.
    OtherSigner,
    /// Its DNSKEY set is not that of the key file.
    OtherKeys,
    /// The server of the parent said nothing.
    ParentSilent,
    /// It gave an answer that was not judged to its end.
    ParentUnjudged,
    /// No DS record that a validator can take is one of the key that stays.
    ParentNamesNeither,
    /// It has a DS record of a digest type that this server cannot compute.
    ParentUnreadDigest,
    /// It has more DS records than any zone has.
    ParentTooMany,
    /// It has a DS record of the key that goes.
    ParentNamesLeaving,
}

/// What a person changes at the parent, in this order. Nobody sorts, joins or splits it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentEdits {
    /// `false` where no server of the parent answered: the parent can be right already.
    pub parent_seen: bool,
    /// The list of the servers of the parent is whole, and the look judged the DS records of each one. Where
    /// `false`, one of them can have a record of neither key that no edit names, and it can be the one that a
    /// resolver takes once the others go.
    pub parent_judged: bool,
    pub edits: Vec<ParentEdit>,
    /// The record that each server of the parent has to show before one goes.
    pub only_after: Option<Ds<'static>>,
    /// A record of a digest type that this server cannot compute has to go, and a server of the parent can
    /// have more of that type than the look saw. No edit names it: the person looks at the records first.
    pub look_at_types: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentEdit {
    Add(Ds<'static>),
    /// These records go in one change.
    Withdraw(Vec<Ds<'static>>),
}

/// Why the server does not change the ZSK of a zone. The zone keeps its keys, and its answers stay
/// valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloverWait {
    /// The ZSK is due, and the server makes no RSA key.
    NoRsaKey,
    /// The ZSK is due, and the wait for the first DS of the zone is not over.
    FirstDs,
    /// The last tries failed, at least two in a row.
    Failing,
    /// A change runs, and no step of it came for a long time.
    Long,
}

/// What the servers of the parent showed at one look, of the DS records of the keys of a key file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ParentShowed {
    /// Each server of the parent showed a record of a key of the file. The tags are those of the
    /// keys whose whole record each server showed. A tag that two keys share is there only where
    /// the records of both are.
    ThisKey(Vec<u16>),
    /// A server showed a DS set with no record of a key of the file.
    Other,
    /// Each server of the parent said that there is no DS record.
    None,
    /// The look does not tell.
    #[default]
    Unknown,
}

/// A server that did not confirm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnconfirmedServer {
    pub of: ZoneServer,
    pub doubt: ServerDoubt,
}

/// Why a server did not confirm. A later one says more than an earlier one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServerDoubt {
    /// An answer that the look needs did not come, or did not validate.
    Silent,
    /// It had two serials in one look.
    Changing,
    /// Its serial is before the version that the look waits for.
    Behind,
    /// Other keys signed than those that have to sign.
    OtherSigner,
    /// Its DNSKEY set is not that of the key file, or it says that there is none.
    OtherKeys,
}

impl ServerDoubt {
    /// The word of the doubt.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Silent => "silent",
            Self::Changing => "changing",
            Self::Behind => "behind",
            Self::OtherSigner => "other-signer",
            Self::OtherKeys => "other-keys",
        }
    }
}

/// Where the address of a server came from. Where more than one source names it, the first of these
/// stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServerOrigin {
    /// The parent names it for the zone.
    Delegation,
    /// The NS set of the zone names it.
    NsSet,
    /// A NOTIFY target of the zone.
    NotifyTarget,
    /// Only the servers that a parent named in the last days.
    History,
}

impl ServerOrigin {
    /// The word of the origin.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delegation => "delegation",
            Self::NsSet => "ns",
            Self::NotifyTarget => "notify",
            Self::History => "history",
        }
    }
}

impl StepLook {
    /// Whether a person can state now that the parent names the key that stays, and it alone. The one rule for the
    /// page that offers it and for the route that takes it. Before the servers of the zone have the key set of the
    /// step, or before the old key is ready again, the parent must not have the record that the person speaks of.
    /// That is so also where such a wait stands because nobody knows the servers that the parent names.
    pub fn takes_parent_statement(&self) -> bool {
        let is_early = self.waits.iter().any(|wait| {
            matches!(wait.kind, StepWaitKind::Dnskey | StepWaitKind::OldKey) && !wait.is_over
        });
        self.parent_can_be_stated && !is_early
    }
}
