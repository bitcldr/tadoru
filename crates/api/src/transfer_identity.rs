//! The client identity of zone transfers, as the routes of the API see it: plain types, and the
//! trait of the door that the binary gives them. The store and its key are in a crate above this
//! one in the crate map, so the API names its calls as this trait, and that crate implements it.
//!
//! No type here has a field that can hold a key: the facts are the pin, the fingerprint, the leaf
//! in PEM and its dates.

use std::time::Instant;

/// What an identity that reads shows: all of it is public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferIdentityFacts {
    /// SHA-256 of the leaf, and of its `SubjectPublicKeyInfo`: the pin.
    pub fingerprints: tadoru_core::Fingerprints,
    /// The leaf alone, one block of PEM.
    pub certificate: String,
    /// `notBefore` and `notAfter` of the leaf, in seconds since 1970.
    pub not_before: i64,
    pub not_after: i64,
}

/// What the node knows of its client identity, in one read of the state and of the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferIdentityLook {
    /// The store is open, and the node has made no identity yet.
    Absent,
    /// The store is open, and the identity in force reads.
    Ready(TransferIdentityFacts),
    /// The store is open, and the identity in force does not read: the words say why, with paths
    /// and fixed words alone. Only a replace makes a new one.
    Unreadable(String),
    /// The store did not open, or no call opened it yet.
    Unopened(String),
}

impl TransferIdentityLook {
    /// The word of the state, as the health names it.
    pub fn word(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Ready(_) => "ready",
            Self::Unreadable(_) => "unreadable",
            Self::Unopened(_) => "unopened",
        }
    }

    /// Why the identity cannot serve, where it cannot.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Absent | Self::Ready(_) => None,
            Self::Unreadable(reason) | Self::Unopened(reason) => Some(reason),
        }
    }
}

/// What a make took the place of, as the store decided it under its lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferIdentityReplaced {
    Nothing,
    /// An identity that read.
    Readable,
    /// An identity that did not read.
    Unreadable,
}

/// A new identity, and what it replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferIdentityMade {
    pub facts: TransferIdentityFacts,
    pub replaced: TransferIdentityReplaced,
}

/// Why a door made nothing. Each reason is paths and fixed words alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferIdentityRefusal {
    /// A make without a replace, where an identity is in force.
    Exists,
    /// A make without a replace, where the identity in force does not read.
    Unreadable(String),
    /// A backup or another change held the store until the deadline, so no change started.
    Busy(String),
    /// The store did not open.
    Unopened(String),
    /// The change did not take, and the store owes nothing: the identity of before stands.
    Unwritten(String),
    /// The outcome is not known: the store owes a put-back of the old `current`, which failed.
    Uncertain(String),
}

/// The door of the client identity, over the one handle of the process.
pub trait IdentityDoor: Send + Sync {
    /// The state of the handle and of its store, in one read: no file, no wait.
    fn known(&self) -> TransferIdentityLook;

    /// Open the store where it is not open, then the state, waiting until `deadline` at most. The
    /// refusal is `Busy`, `Unopened`, or `Uncertain` where the wait passed its deadline while the
    /// store owed a put-back of `current`.
    fn opened(&self, deadline: Instant) -> Result<TransferIdentityLook, TransferIdentityRefusal>;

    /// A make, or with `replace` a replace, waiting for the store until `deadline` at most. The
    /// deadline admits work: work that the store started goes on past it.
    fn make(
        &self,
        replace: bool,
        deadline: Instant,
    ) -> Result<TransferIdentityMade, TransferIdentityRefusal>;
}
