//! What each upstream did in the last hour, as plain data.
//!
//! Here because two crates that do not depend on each other both need it. The query path counts,
//! and the API answers with the counts. No tokio and no serde.

use std::time::Duration;

use crate::bands::Sums;
use crate::{Transport, UnixMillis};

/// What the server knows of its upstreams at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamReport {
    /// The span that the counts are for. They are kept in steps of 5 minutes, so they can reach up to
    /// 5 minutes further back. [`AttemptCounts::since`] says how far.
    pub window: Duration,
    /// One for each upstream of each route, in the order of the settings. Empty where nothing
    /// forwards.
    pub upstreams: Vec<UpstreamFigures>,
    /// Every server that the walk from the root asked, together. `None` where the server does not
    /// recurse.
    pub walk: Option<AttemptCounts>,
}

/// One upstream of one route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamFigures {
    /// `ordinary`, or the suffix of a `[[forward]]`: the label `route` of the metrics of the rests
    /// and the suspects. The other metrics have no route.
    pub route: String,
    /// The label `upstream` of the metrics: the address and the port, or the name and the port for a
    /// forwarder with no addresses that a SOCKS5 proxy reaches by its name.
    pub upstream: String,
    pub protocol: Transport,
    pub state: UpstreamState,
    pub counts: AttemptCounts,
}

/// Whether the server asks an upstream in its turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamState {
    /// It takes its turn.
    InUse,
    /// It was silent several times in a row, and still takes its turn.
    Suspect,
    /// The server asks it after the others.
    Resting,
}

/// How the attempts of the last hour ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptCounts {
    /// The start of what the counts cover: the start of the oldest step of 5 minutes in them,
    /// or the start of the count where that is later.
    pub since: UnixMillis,
    /// The attempts with a usable reply.
    pub answered: u64,
    /// The attempts with none: a timeout, a failure code, a reply that the rules refuse, such as a
    /// referral, a broken connection or certificate, or a route that the transport does not take.
    pub failed: u64,
    /// The attempts that a race dropped before a reply.
    pub dropped: u64,
    /// The times of the usable replies alone, by band.
    pub times: Sums,
}

impl AttemptCounts {
    /// The attempts that count: the answered, the failed and the dropped ones.
    pub fn asked(&self) -> u64 {
        self.answered
            .saturating_add(self.failed)
            .saturating_add(self.dropped)
    }
}
