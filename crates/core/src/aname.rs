//! Where the set of each ANAME owner stands, for `GET /api/zones/{id}`.
//!
//! In `core` because the binary writes it and the API reads it, and the API does not depend on the
//! pipeline that holds the sets. A plain value: the flattening task publishes a new one at each
//! revision that it follows and at each sample of `dns_aname_sets`, with one pointer swap. See
//! "What the operator sees" in `docs/09-authoritative-zones/03-aname.md`.

use std::collections::HashMap;
use std::time::SystemTime;

use dns_proto::Name;

/// The owners of the revision that the flattening task follows, as its last sample found them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnameReport {
    /// The revision whose owners the task followed. A reader of another revision reads none of
    /// these as its owners: an owner whose targets changed keeps its name.
    pub revision: u64,
    /// When the task took the sample, which never moves back, also where the clock does. `None`
    /// before the first.
    pub sampled: Option<SystemTime>,
    /// Each owner, by the id of the zone that holds it, as text, and the name of the owner. The
    /// owner of a name that a wildcard covers is the wildcard owner.
    pub owners: HashMap<(String, Name<'static>), AnameOwnerReport>,
}

/// Where the set of one owner stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnameOwnerReport {
    /// The state of the set when the sample was taken.
    pub state: AnameSetState,
    /// When a lookup of the owner last wrote its set, since the task took the owner up, never
    /// later than `sampled`. A start, a revision that changes the ANAME records of the owner, or
    /// revisions that the task did not see one by one take it up again.
    pub succeeded: Option<SystemTime>,
}

/// The state of the set of an owner, as `dns_aname_sets` counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnameSetState {
    /// Within its lifetime, or past it and waiting for a lookup that has not failed.
    Fresh,
    /// Past its lifetime, after a failed lookup or a wait that ran out, and before its stale limit.
    /// It answers with a lifetime of 30 seconds.
    Stale,
    /// No set: none was read yet, a rule dropped it, or it passed its stale limit. The owner
    /// answers SERVFAIL.
    Missing,
}
