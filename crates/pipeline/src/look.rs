//! The looks at the parents of the signed zones, as this server runs them for its tasks.
//!
//! A look goes to the public tree itself, from the root, also where the server forwards: a
//! forwarder can hold an older answer than the servers of a parent give. It sends nothing for a
//! name that a `[[forward]]` or a stub covers, because the operator says that another route knows
//! that name, and nothing for a name of local use.

use std::sync::Arc;

use arc_swap::ArcSwap;
use dns_proto::Name;
use resolver::Family;
use resolver::Iteration;
use resolver::look::{Delivery, LookBudget, NoParent, ParentReply, ParentServers};
use tokio::sync::mpsc;

use crate::policy::Policy;
use crate::route::Route;
use crate::{DnsService, Inner};

mod server;

/// The names of local use: no parent of the public tree delegates one with a DS set. They are the
/// names for private use and tests, and the reverse zones of private and link-local addresses.
const LOCAL_USE: [&str; 28] = [
    "internal.",
    "home.arpa.",
    "test.",
    "local.",
    "10.in-addr.arpa.",
    "16.172.in-addr.arpa.",
    "17.172.in-addr.arpa.",
    "18.172.in-addr.arpa.",
    "19.172.in-addr.arpa.",
    "20.172.in-addr.arpa.",
    "21.172.in-addr.arpa.",
    "22.172.in-addr.arpa.",
    "23.172.in-addr.arpa.",
    "24.172.in-addr.arpa.",
    "25.172.in-addr.arpa.",
    "26.172.in-addr.arpa.",
    "27.172.in-addr.arpa.",
    "28.172.in-addr.arpa.",
    "29.172.in-addr.arpa.",
    "30.172.in-addr.arpa.",
    "31.172.in-addr.arpa.",
    "168.192.in-addr.arpa.",
    "254.169.in-addr.arpa.",
    "d.f.ip6.arpa.",
    "8.e.f.ip6.arpa.",
    "9.e.f.ip6.arpa.",
    "a.e.f.ip6.arpa.",
    "b.e.f.ip6.arpa.",
];

/// Where a look can ask about a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameRule {
    /// On the public tree.
    Walk,
    /// Nowhere: a `[[forward]]` or a stub covers the name or its parent.
    Routed,
    /// Nowhere: a name of local use, with no `[[forward]]` and no stub over its parent.
    LocalUse,
}

/// The rule of `name`. A route over the parent of `name` comes before the names of local use,
/// because the operator then says who holds the zone above.
pub(crate) fn name_rule(policy: &Policy, name: &Name<'_>) -> NameRule {
    let routed =
        |name: &Name<'_>| matches!(policy.elsewhere(name), Route::Forwarded(_) | Route::Stub(_));
    if name.parent().is_some_and(|parent| routed(&parent)) {
        return NameRule::Routed;
    }
    let local = |apex: &&str| Name::from_text(apex).is_some_and(|apex| name.is_subdomain_of(&apex));
    match (LOCAL_USE.iter().any(local), routed(name)) {
        (true, _) => NameRule::LocalUse,
        (false, true) => NameRule::Routed,
        (false, false) => NameRule::Walk,
    }
}

/// Why a look at the parent of a zone got no reply of it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoLook {
    #[error("the zone is a name of local use, which no public parent signs")]
    LocalUse,
    #[error("a forward or a stub covers the zone, so this server does not ask the public tree")]
    Routed,
    #[error("this server validates nothing, so it can judge no answer of a parent")]
    NoValidator,
    #[error("this server has no walk to ask with")]
    NoWalk,
    #[error(transparent)]
    Parent(#[from] NoParent),
}

/// The servers of the parent that a look asked, and whether the reader got each reply.
#[derive(Debug)]
pub struct ParentAsked {
    pub servers: ParentServers,
    pub delivery: Delivery,
}

impl DnsService {
    /// This service with the configuration in force now, which no later reload changes. One look at
    /// the servers of a zone asks all that it asks through one of these.
    #[must_use]
    pub fn pinned_for_look(&self) -> Self {
        let mut inner = Inner::clone(&self.inner);
        inner.policy = Arc::new(ArcSwap::new(self.inner.policy.load_full()));
        Self {
            inner: Arc::new(inner),
        }
    }

    /// The families that a look sends to, as the walk in force has them. Each family where no look
    /// can go out.
    pub fn look_family(&self) -> Family {
        base_walk(&self.inner.policy.load_full()).map_or(Family::default(), |walk| walk.family())
    }

    /// Look at the parent of the zone at `apex`: list its servers on the wire from the root, and
    /// ask each address of them for the DS and NS sets of the apex. Each judged reply goes to
    /// `replies` as soon as it is judged. The sends of the look count in `budget`, and the look
    /// ends at `deadline`.
    ///
    /// # Errors
    ///
    /// [`NoLook`], which says why no reply was asked for.
    pub async fn look_at_parent(
        &self,
        apex: &Name<'static>,
        budget: &LookBudget,
        deadline: std::time::Instant,
        replies: mpsc::Sender<ParentReply>,
    ) -> Result<ParentAsked, NoLook> {
        let walk = look_walk(&self.inner.policy.load_full(), apex)?;
        let servers = walk.parent_servers(apex, budget, deadline).await?;
        let delivery = walk
            .parent_answers(&servers, apex, budget, deadline, replies)
            .await
            .map_err(|_| NoLook::NoValidator)?;
        Ok(ParentAsked { servers, delivery })
    }
}

/// The walk of a look at the parent of `apex`, where the rule of its name lets one go out.
fn look_walk(policy: &Policy, apex: &Name<'_>) -> Result<Iteration, NoLook> {
    match name_rule(policy, apex) {
        NameRule::Walk => {}
        NameRule::Routed => return Err(NoLook::Routed),
        NameRule::LocalUse => return Err(NoLook::LocalUse),
    }
    base_walk(policy)
}

/// The walk of each look: the walk that the stubs are made from, with the ordinary validator and no
/// cache. Where the server forwards, that walk has no root hints, and the look gives it those of the
/// settings.
fn base_walk(policy: &Policy) -> Result<Iteration, NoLook> {
    let settings = &policy.settings;
    let validator = settings.dnssec.clone().ok_or(NoLook::NoValidator)?;
    let walk = settings.stub_base().ok_or(NoLook::NoWalk)?.clone();
    let walk = match settings.recurse() {
        Some(_) => walk,
        None => walk.with_hints(settings.root_hints.clone()),
    };
    Ok(walk.with_validator(validator))
}
