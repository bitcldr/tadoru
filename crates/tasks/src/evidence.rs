//! What the servers of a parent showed at one look, as the judgment of a wait takes it.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use dns_proto::Ds;
use resolver::look::{DsAnswer, ParentReply, ParentServers, Unasked};
use signer::{DsError, DsSet, KeyFile, ParentServerSeen, SeenServers, StoredKey};
use state::DsTtlSeen;
use tadoru_core::ParentShowed;

const DNS_PORT: u16 = 53;

/// The answers of the servers of a parent about the DS set of one zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParentShown {
    /// An address is here twice where its referral says another thing than its answer to the DS
    /// question, so that each of the two counts and neither stands for the other.
    pub(crate) servers: SeenServers<ParentServerSeen>,
    /// The largest TTL that signs a DS set of this look.
    pub(crate) largest_ttl: Option<u32>,
    /// A DS set was seen whose TTL is not known, so no wait for an old DS can end by this look.
    pub(crate) ttl_unknown: bool,
}

impl ParentShown {
    /// Put each address of `parent` that this host cannot ask in the list as one that says nothing, so a
    /// reader can name it.
    pub(crate) fn with_unasked(mut self, parent: &ParentServers) -> Self {
        let unasked = (parent.missing.iter())
            .filter(|one| !one.is_above && one.why.is_of_this_host())
            .filter_map(|one| one.address)
            .map(|address| SocketAddr::new(address, DNS_PORT));
        for address in unasked {
            let servers = &mut self.servers.servers;
            if !servers.iter().any(|(at, _)| *at == address) {
                servers.push((address, ParentServerSeen::Silent));
            }
        }
        self
    }

    /// The TTL of the DS sets of this look, for the store.
    pub(crate) fn ds_ttl(&self) -> DsTtlSeen {
        DsTtlSeen {
            largest: self.largest_ttl,
            is_unknown: self.ttl_unknown,
        }
    }
}

/// Each address of the servers of `parent` and of the zone above it that is a root hint of the settings and
/// not one of those that the server has built in. Only the root gets the hints as servers, under its own name.
pub(crate) fn from_settings(parent: &ParentServers) -> BTreeSet<SocketAddr> {
    let listed = (parent.servers.iter())
        .filter(|server| server.name.is_root())
        .flat_map(|server| server.addresses.iter().copied());
    let missing = (parent.missing.iter())
        .filter(|one| one.server.is_root())
        .filter_map(|one| one.address);
    listed
        .chain(missing)
        .filter(|address| !resolver::ROOT_HINTS.contains(address))
        .map(|address| SocketAddr::new(address, DNS_PORT))
        .collect()
}

/// Each address that keeps the servers of `parent` from being known: it said nothing, or this host cannot ask
/// it and no other address of the same server said who the servers are. It can be of the zone above, which says
/// who serves the parent. The rule is the one of [`crate::zone_seen::naming`].
pub(crate) fn unreached(parent: &ParentServers, replies: &[ParentReply]) -> Vec<SocketAddr> {
    let gaps = (parent.missing.iter()).filter(|one| match one.why {
        Unasked::NoReply => true,
        why if why.is_of_this_host() => !crate::zone_seen::is_said_beside(parent, one, replies),
        _ => false,
    });
    gaps.filter_map(|one| one.address)
        .map(|address| SocketAddr::new(address, DNS_PORT))
        .collect()
}

/// What `shown` says of the DS records of the keys of `file`. A set with no record of a key of the
/// file counts from one server, also in a look that did not ask each one, because a resolver that
/// asks that server refuses the zone. Each other word needs each server of the parent.
///
/// # Errors
///
/// [`DsError`] where a key gives no DS record.
pub(crate) fn showed(shown: &ParentShown, file: &KeyFile) -> Result<ParentShowed, DsError> {
    let keys: Vec<&StoredKey> = file
        .keys()
        .iter()
        .filter(|key| key.can_have_a_ds())
        .collect();
    let seen = &shown.servers;
    // For each set that a server showed, which keys of the file it holds the record of.
    let mut held = Vec::new();
    for (_, one) in &seen.servers {
        if let ParentServerSeen::Names(set) = one {
            let holds = keys.iter().map(|key| set.holds(key, file.apex()));
            held.push(holds.collect::<Result<Vec<bool>, _>>()?);
        }
    }
    if held.iter().any(|holds| !holds.contains(&true)) {
        return Ok(ParentShowed::Other);
    }
    if !seen.is_listed || !seen.is_ended || seen.servers.is_empty() {
        return Ok(ParentShowed::Unknown);
    }
    let is_absent = |(_, one): &(SocketAddr, ParentServerSeen)| {
        matches!(
            one,
            ParentServerSeen::Absent | ParentServerSeen::AbsentUnsigned
        )
    };
    if seen.servers.iter().all(is_absent) {
        return Ok(ParentShowed::None);
    }
    if held.len() != seen.servers.len() {
        return Ok(ParentShowed::Unknown);
    }
    let tag = |at: usize| keys[at].key().dnskey().key_tag();
    let everywhere = |at: usize| held.iter().all(|holds| holds[at]);
    let mut tags: Vec<u16> = Vec::new();
    for at in 0..keys.len() {
        let mut alike = (0..keys.len()).filter(|&other| tag(other) == tag(at));
        if !tags.contains(&tag(at)) && alike.all(everywhere) {
            tags.push(tag(at));
        }
    }
    Ok(ParentShowed::ThisKey(tags))
}

/// The judgment of `replies`. `is_listed` says that the servers of the parent are all known, and
/// `is_ended` that the look at them came to its end. It did not where a reply is of an address that
/// the look did not ask in full.
pub(crate) fn parent_shown(
    replies: &[ParentReply],
    is_listed: bool,
    is_ended: bool,
) -> ParentShown {
    let mut shown = ParentShown {
        servers: SeenServers {
            is_listed,
            is_ended: is_ended && replies.iter().all(|reply| reply.all_asked),
            servers: Vec::with_capacity(replies.len()),
        },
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
        DsAnswer::TooMany => ParentServerSeen::TooMany,
        DsAnswer::Unjudged => ParentServerSeen::Unjudged,
        DsAnswer::Silent => ParentServerSeen::Silent,
    }
}

fn names(set: Vec<Ds<'static>>) -> ParentServerSeen {
    DsSet::new(set).map_or(ParentServerSeen::Silent, ParentServerSeen::Names)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
