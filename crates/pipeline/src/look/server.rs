//! The looks at the servers of the signed zones, as this server runs them for its tasks.
//!
//! The zone can be private, because its servers are asked at their addresses. The addresses of a
//! server name outside the zone come from the public tree, with the rules of a look at a parent.

use std::time::Instant;

use resolver::look::{
    Delivery, LookBudget, Missing, NamedServer, ServerQuestion, ServersToAsk, Unasked,
    ZoneAddresses,
};

use super::{NameRule, NoLook, base_walk, name_rule};
use crate::DnsService;

impl DnsService {
    /// The addresses of `names`, the name servers of one zone. A name outside the zone that a
    /// forward or a stub covers, or that is a name of local use, is not looked up. It keeps its
    /// glue, and it is missing in the result, so the list is not whole.
    ///
    /// A name in another zone of this server is looked up like each other name, because a resolver
    /// finds its address in the public tree. The rule is for the names of the zone. A lookup can
    /// still ask the public tree for a name server that a public delegation names.
    ///
    /// # Errors
    ///
    /// [`NoLook`], where this server cannot look at all.
    pub async fn addresses_of_servers(
        &self,
        names: &[NamedServer],
        budget: &LookBudget,
        deadline: Instant,
    ) -> Result<ZoneAddresses, NoLook> {
        let policy = self.inner.policy.load_full();
        let walk = base_walk(&policy)?;
        let mut names = names.to_vec();
        let mut covered = Vec::new();
        for server in &mut names {
            if server.own.is_none() && name_rule(&policy, &server.name) != NameRule::Walk {
                // A name with records of its own is not looked up.
                server.own = Some(Vec::new());
                covered.push(server.name.clone());
            }
        }
        let mut found = walk.zone_addresses(&names, budget, deadline).await;
        // That such a name has no address is known only after a lookup.
        let is_guess =
            |one: &Missing| one.why == Unasked::NoAddress && covered.contains(&one.server);
        found.missing.retain(|one| !is_guess(one));
        found
            .missing
            .extend(covered.into_iter().map(|server| Missing {
                server,
                address: None,
                why: Unasked::Elsewhere,
            }));
        Ok(found)
    }

    /// Ask each server of `asked` which keys signed the zone of `question`. The reader that came
    /// with `asked` gets each reply. The sends count in `budget`, and the look ends at `deadline`.
    ///
    /// # Errors
    ///
    /// [`NoLook`], where this server cannot look at all.
    pub async fn look_at_servers(
        &self,
        asked: ServersToAsk,
        question: &ServerQuestion,
        budget: &LookBudget,
        deadline: Instant,
    ) -> Result<Delivery, NoLook> {
        let walk = base_walk(&self.inner.policy.load_full())?;
        let delivery = walk.server_answers(asked, question, budget, deadline).await;
        delivery.map_err(|_| NoLook::NoValidator)
    }
}
