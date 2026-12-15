//! The local root in the zone routes: the look of the slot that the walk reads the copy of
//! the root from, which the binary hands in. `resolver` holds the slot, and this crate does
//! not name it, so the look is a trait at the seam.

use std::time::{Duration, SystemTime};

use dns_proto::Serial;
use serde::Serialize;

/// The look of the slot that the walk reads the copy of the root from, which the binary
/// implements over the slot, the trust anchors and the clock gate of the walk.
///
/// Each call is a look at the time of the clock: `at` is the wall clock of the read, and the look
/// also counts how long the copy has been out of use.
pub trait LocalRootLook: Send + Sync {
    /// What the slot says at `at`. `usable` is the token of the use, the generation of the local
    /// root, where the revision in force makes it usable, and `None` where it is off or idle: a
    /// reason of a revision before that the slot still holds then counts as time out of use, and
    /// another token starts the count again.
    fn look(&self, at: SystemTime, usable: Option<u64>) -> LocalRootSeen;
}

impl<F> LocalRootLook for F
where
    F: Fn(SystemTime, Option<u64>) -> LocalRootSeen + Send + Sync,
{
    fn look(&self, at: SystemTime, usable: Option<u64>) -> LocalRootSeen {
        self(at, usable)
    }
}

/// What the slot says of the copy at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalRootSeen {
    /// Why the walk does not read the copy, or `None` where it does. Never
    /// [`LocalRootReason::Pending`], which is a reason of the read.
    pub unused: Option<LocalRootReason>,
    /// The serial of the copy in force, or of the copy that the walk withdrew.
    pub serial: Option<Serial>,
    /// When and why the walk withdrew the copy, where no copy was installed since.
    pub withdrawn: Option<SlotWithdrawn>,
    /// Since when the copy is out of use for a fault, and for how long by the monotonic clock.
    pub out_of_use: Option<OutOfUse>,
}

/// When and why the walk withdrew the copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotWithdrawn {
    pub at: SystemTime,
    pub detail: String,
}

/// Since when the copy is out of use for a fault: the wall clock of the first look that found it
/// so, and how long since then by the monotonic clock, which a jump of the wall clock does not move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfUse {
    pub since: SystemTime,
    pub lasted: Duration,
}

/// Why the walk does not read the copy of the root now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum LocalRootReason {
    /// `zone.toml` turns the zone off.
    Off,
    /// The resolver forwards, so the zone is idle.
    Forwarding,
    /// The resolver does not check its answers by DNSSEC, so the zone is idle.
    NotValidating,
    /// No copy is in force yet.
    Unloaded,
    /// The deadline of the copy passed, or the signatures over its apex ended.
    Expired,
    /// A set that the root signed failed from the copy, and no copy loaded since.
    Withdrawn,
    /// The trust anchors hold no key, so nothing can check a reply of the copy.
    NoAnchor,
    /// The clock gate does not trust the wall clock, so an old copy could look current.
    Clock,
    /// The refresh task does not follow this local root yet, as for a moment after a change. The
    /// copy of the revision before stays as it was.
    Pending,
}
