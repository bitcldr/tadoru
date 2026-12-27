//! What the servers of a parent showed at one look, as the judgment of a wait takes it.

use std::net::SocketAddr;

use dns_proto::Ds;
use resolver::look::{DsAnswer, ParentReply};
use signer::{DsSet, ParentServerSeen, SeenServers};

const DNS_PORT: u16 = 53;

/// The answers of the servers of a parent about the DS set of one zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParentShown {
    /// An address is here twice where its referral says another thing than its answer to the DS
    /// question, so that each of the two counts and neither stands for the other.
    pub(crate) servers: SeenServers<ParentServerSeen>,
    /// The servers that showed a DS set with more records than any zone has. Each shows the old
    /// thing for each wait for the DS, and confirms nothing.
    pub(crate) too_many: Vec<SocketAddr>,
    /// The largest TTL that signs a DS set of this look.
    pub(crate) largest_ttl: Option<u32>,
    /// A DS set was seen whose TTL is not known, so no wait for an old DS can end by this look.
    pub(crate) ttl_unknown: bool,
}

/// The judgment of `replies`. `whole` says that they are the replies of all servers of the parent. They
/// are not, where the look did not ask an address in full or could not judge what it said.
pub(crate) fn parent_shown(replies: &[ParentReply], whole: bool) -> ParentShown {
    let is_judged = |reply: &ParentReply| {
        let unjudged = DsAnswer::Unjudged;
        reply.all_asked && reply.ds != unjudged && reply.referred.as_ref() != Some(&unjudged)
    };
    let mut shown = ParentShown {
        servers: SeenServers {
            whole: whole && replies.iter().all(is_judged),
            servers: Vec::with_capacity(replies.len()),
        },
        too_many: Vec::new(),
        largest_ttl: None,
        ttl_unknown: false,
    };
    for reply in replies {
        let address = SocketAddr::new(reply.address, DNS_PORT);
        let direct = seen(&reply.ds);
        let referred = reply.referred.as_ref().map(seen);
        if let Some(referred) = referred.filter(|referred| *referred != direct) {
            shown.servers.servers.push((address, referred));
        }
        shown.servers.servers.push((address, direct));
        let too_many = |answer: &DsAnswer| *answer == DsAnswer::TooMany;
        if too_many(&reply.ds) || reply.referred.as_ref().is_some_and(too_many) {
            shown.too_many.push(address);
        }
        let largest = reply.ttl.largest.map(|ttl| ttl.seconds());
        shown.largest_ttl = shown.largest_ttl.max(largest);
        shown.ttl_unknown |= reply.ttl.not_known;
    }
    shown
}

/// What one answer about the DS set says.
fn seen(answer: &DsAnswer) -> ParentServerSeen {
    match answer {
        DsAnswer::Names(set) => names(set.clone()),
        DsAnswer::Absent => ParentServerSeen::Absent,
        DsAnswer::AbsentUnsigned => ParentServerSeen::AbsentUnsigned,
        DsAnswer::TooMany | DsAnswer::Unjudged | DsAnswer::Silent => ParentServerSeen::Silent,
    }
}

fn names(set: Vec<Ds<'static>>) -> ParentServerSeen {
    DsSet::new(set).map_or(ParentServerSeen::Silent, ParentServerSeen::Names)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
