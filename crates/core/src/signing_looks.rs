//! What the task that looks at the servers of each signed zone saw at its last look, for the
//! signing route.
//!
//! In `core` because the task writes it and the API reads it, and the API does not depend on the
//! task. It is in memory alone: no store holds which server did not confirm. A plain value with no
//! free text, so each reason and each origin is a word.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use crate::{SigningTask, UnixSeconds};

/// The most servers of one zone that a report names.
pub const MOST_UNCONFIRMED: usize = 16;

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
    pub server: SocketAddr,
    pub doubt: ServerDoubt,
    pub origin: ServerOrigin,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
