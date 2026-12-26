//! The addresses of the name servers of a zone, for a look that asks each of them.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use dns_proto::Name;

use super::{
    Descent, LookBudget, MOST_ADDRESSES, MOST_NAMES, MOST_OF_ONE_NAME, Missing, Unasked, Wire,
    askable,
};
use crate::iterate::Iteration;
use crate::selection::Family;

/// One name server of a zone, with what is known of its addresses before any question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedServer {
    pub name: Name<'static>,
    /// The addresses that the parent gave with the name.
    pub glue: Vec<IpAddr>,
    /// The addresses in the records of this server, for a name inside the zone. `None` is a name
    /// outside the zone, whose addresses are looked up.
    pub own: Option<Vec<IpAddr>>,
}

/// The addresses of each name, and what the list of them lacks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneAddresses {
    /// The addresses to ask, for each name in the order of the names.
    pub servers: Vec<BTreeSet<IpAddr>>,
    /// Whether a bound left an address or a name out, or can have.
    pub cut: bool,
    /// What is not asked, with one entry for all that a bound left out of a name or of the names. The
    /// list is whole only where this is empty.
    pub missing: Vec<Missing>,
}

impl ZoneAddresses {
    fn lacks(&mut self, name: &Name<'static>, address: Option<IpAddr>, why: Unasked) {
        self.cut |= why == Unasked::OverBound;
        self.missing.push(Missing {
            server: name.clone(),
            address,
            why,
        });
    }
}

impl Iteration {
    /// Each address of each of `names`. A name outside the zone is looked up on the wire from the
    /// root hints, for both families, and its glue joins what was found. An address that the walk
    /// does not send to is left out where the parent or a lookup gave it. An address in the records
    /// of this server can be any. Every send counts in `budget`.
    pub async fn zone_addresses(
        &self,
        names: &[NamedServer],
        budget: &LookBudget,
        deadline: std::time::Instant,
    ) -> ZoneAddresses {
        let mut descent = Descent {
            wire: Wire {
                walk: self.clone(),
                budget: budget.clone(),
                deadline: deadline.into(),
            },
            cuts: HashMap::new(),
            found: HashMap::new(),
            silent: HashSet::new(),
        };
        let mut all = ZoneAddresses::default();
        let mut known: BTreeSet<IpAddr> = BTreeSet::new();
        for (at, server) in names.iter().enumerate() {
            let mut kept = BTreeSet::new();
            if at >= MOST_NAMES {
                // Said once, so a long list of names gives no long list here.
                if at == MOST_NAMES {
                    all.lacks(&server.name, None, Unasked::OverBound);
                }
                all.servers.push(kept);
                continue;
            }
            let mut given: BTreeSet<IpAddr> = server.glue.iter().copied().collect();
            // The reader of a reply stops at one address above the bound, so there can be more. The
            // rules below can leave some out, and then the count of the rest does not show it.
            let mut over = given.len() > MOST_OF_ONE_NAME;
            let own = server.own.as_deref().unwrap_or_default();
            if server.own.is_none() {
                let found = descent.lookup(&server.name, 0).await;
                let of_four = found.addresses.iter().filter(|at| at.is_ipv4()).count();
                let of_six = found.addresses.len() - of_four;
                over |= of_four.max(of_six) > MOST_OF_ONE_NAME;
                given.extend(found.addresses);
                if let Some(why) = found.lacking {
                    all.lacks(&server.name, None, why);
                }
            }
            given.extend(own);
            if given.is_empty() {
                all.lacks(&server.name, None, Unasked::NoAddress);
            }
            for address in given {
                let ask = match own.contains(&address) {
                    // The rule of the walk is for an address that another server can choose.
                    true if self.family == Family::Disabled && address.is_ipv6() => {
                        Err(Unasked::Family)
                    }
                    true => Ok(()),
                    false => askable(address, self.family),
                };
                if let Err(why) = ask {
                    all.lacks(&server.name, Some(address), why);
                } else if kept.len() >= MOST_OF_ONE_NAME
                    || !known.contains(&address) && known.len() >= MOST_ADDRESSES
                {
                    over = true;
                    break;
                } else {
                    known.insert(address);
                    kept.insert(address);
                }
            }
            if over {
                all.lacks(&server.name, None, Unasked::OverBound);
            }
            all.servers.push(kept);
        }
        all
    }
}
