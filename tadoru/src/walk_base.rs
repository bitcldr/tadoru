//! The walk of each revision: the builders of its `Iteration` and of its client, and what the walk
//! keeps from one revision to the next ([`Walking`]).

use std::sync::Arc;
use std::time::Duration;

use resolver::UpstreamClient;

/// The walk of a generation: from the root where it recurses, and for its stub zones alone where
/// it forwards.
///
/// One store of zone cuts for the whole run, passed in rather than built here, so a reload keeps
/// what the walk learned. The rest is per generation: the hints, the per-server timeout and the
/// failure time each come from `server.toml`, and a new `Iteration` starts with a priming state of
/// its own. It keeps what the walk before it measured of the servers, in either mode, because that
/// is about the machines. Review found the walk for the stubs forgetting it at each reload.
///
/// The walk from the root reads the local copy of the root of the run where the revision makes it
/// usable ([`crate::local_root::handed`]). `Iteration::keeping` carries no copy, so each revision
/// hands it again.
///
/// The walk for the stub zones alone has no root hints, and it never primes, because every walk
/// made from it starts at the servers of a stub and never goes above the apex. It is built for
/// every revision in forward mode, with a stub zone or without one, and the walk costs nothing
/// until a stub is bound to it: its store is the store of the run, which a walk bound to a stub
/// replaces with one of its own.
pub(crate) fn build_walk_base(
    snapshot: &settings::Snapshot,
    walking: &Walking,
) -> pipeline::WalkBase {
    let (settings, node) = (&snapshot.server, &snapshot.node);
    let walk = walk_of(settings, node, walking);
    let recurses = *settings.resolving() == settings::Resolving::Recurse;
    let walk = match recurses {
        true => walk.with_hints(hints_of(settings)),
        false => walk.with_hints(Vec::new()),
    };
    let walk = match &walking.previous {
        Some(previous) => walk.keeping(previous.iteration()),
        None => walk,
    };
    match recurses {
        true => pipeline::WalkBase::Root(crate::local_root::handed(
            walk,
            snapshot,
            &walking.local_root,
        )),
        false => pipeline::WalkBase::Stubs(walk),
    }
}

/// A walk with the client, the bounds and the family of `server.toml` and `node.toml`, and the
/// default hints, which [`build_walk_base`] sets.
pub(crate) fn walk_of(
    settings: &settings::Server,
    node: &settings::Node,
    walking: &Walking,
) -> resolver::Iteration {
    let client = outbound_client(settings, node, &walking.sockets, &walking.case_marks);
    resolver::Iteration::new(
        client,
        Arc::clone(&walking.delegations),
        resolver::Limits::default(),
    )
    .with_failure(Duration::from_secs(u64::from(settings.failure_ttl())))
    .with_lame_interval(settings.lame_interval())
    .with_hedge(settings.hedge())
    .with_parallel(match settings.recursion_parallel() {
        settings::server::RecursionParallel::One => resolver::Parallel::One,
        settings::server::RecursionParallel::Two => resolver::Parallel::Two,
        settings::server::RecursionParallel::Three => resolver::Parallel::Three,
    })
    .with_subnet_exclusions(settings.ecs_exclude().to_vec())
    .with_family(match settings.ipv6() {
        settings::Ipv6::Enabled => resolver::Family::Enabled,
        settings::Ipv6::Disabled => resolver::Family::Disabled,
        settings::Ipv6::Preferred => resolver::Family::Preferred,
    })
    .with_minimiser(resolver::Minimiser::new(match settings.minimization() {
        settings::Minimization::Relaxed => resolver::Mode::Relaxed,
        settings::Minimization::Strict => resolver::Mode::Strict,
        settings::Minimization::Off => resolver::Mode::Off,
    }))
}

/// The client of the walk, and of the refresh of a stub that learns its servers: the timeout and
/// the size that each query offers (`edns_upstream_payload`) of `server.toml`, the excluded ports
/// and the source addresses of `node.toml`, the socket budget of the run, and the random case
/// where `server.toml` asks for it, with the marks both modes share.
pub(crate) fn outbound_client(
    settings: &settings::Server,
    node: &settings::Node,
    sockets: &resolver::SocketBudget,
    marks: &Arc<resolver::CaseMarks>,
) -> UpstreamClient {
    randomising(
        UpstreamClient::new()
            .with_timeout(settings.upstream_timeout())
            .with_payload_size(settings.edns_upstream_payload())
            .with_excluded_ports(node.exclude_ports())
            .with_sources(node.outbound_addresses())
            .with_budget(sockets.clone()),
        settings,
        marks,
    )
}

/// The client of each revision for the task of the binary: the one of the walk, with the source
/// addresses and the excluded ports of the `node.toml` of the revision, and the socket budget of
/// the run, `sockets`, which every revision shares.
pub(crate) fn clients(
    sockets: resolver::SocketBudget,
    marks: Arc<resolver::CaseMarks>,
) -> impl Fn(&settings::Snapshot) -> UpstreamClient + Send + 'static {
    move |snapshot| outbound_client(&snapshot.server, &snapshot.node, &sockets, &marks)
}

/// `client`, writing each name in a random case where `server.toml` says so, with the marks both
/// modes share.
pub(crate) fn randomising(
    client: UpstreamClient,
    settings: &settings::Server,
    marks: &Arc<resolver::CaseMarks>,
) -> UpstreamClient {
    match settings.case_randomization() {
        true => client.with_case_marks(Arc::clone(marks)),
        false => client,
    }
}

/// The addresses priming asks: the file's, or the list built into the resolver.
pub(crate) fn hints_of(settings: &settings::Server) -> Vec<std::net::IpAddr> {
    settings.root_hints().map_or_else(
        || resolver::ROOT_HINTS.to_vec(),
        <[std::net::IpAddr]>::to_vec,
    )
}

/// What the recursive mode carries from one generation to the next.
///
/// The store of zone cuts, for the hints and the budget it was built under, and the walk the last
/// generation ran, whose priming state the next one keeps where nothing it depends on moved. Also
/// the servers known to rewrite the case, which the forwarding path reads as well. Each is about
/// the network rather than about the configuration, so a reload keeps it.
pub(crate) struct Walking {
    pub(crate) delegations: Arc<resolver::Delegations>,
    pub(crate) hints: Vec<std::net::IpAddr>,
    pub(crate) previous: Option<pipeline::WalkBase>,
    pub(crate) case_marks: Arc<resolver::CaseMarks>,
    /// The links the chases of the ordinary route proved, and the trust point they hang under.
    /// A generation that moves the cache generation
    /// gets a new store, because a link is an answer like any other.
    pub(crate) chain: Arc<resolver::Chain>,
    pub(crate) anchors: Arc<resolver::Anchors>,
    /// The active negative trust anchors, which the NTA task publishes. One list for the life of
    /// the process.
    pub(crate) negative: Arc<arc_swap::ArcSwap<tadoru_core::NegativeAnchors>>,
    /// How far the wall clock is trusted, which one gate answers for the life of the process.
    pub(crate) clock: Option<Arc<tadoru_core::ClockGate>>,
    /// The connections of the encrypted forwarders, or `None` where the trust store gave no root.
    /// A revision with an encrypted entry is refused then, so no client needs them.
    pub(crate) encrypted: Option<resolver::Encrypted>,
    /// The socket budget of the run, which the clients of every revision share. The connections
    /// of the encrypted forwarders outlive a revision, so a budget per revision would add a new
    /// allowance on top of the connections of the one before.
    pub(crate) sockets: resolver::SocketBudget,
    /// The password of the outbound proxy for the run, which the client of the forwarders of each
    /// revision holds, and which the secret task sets.
    pub(crate) proxy_password: resolver::ProxyPassword,
    /// The local copy of the root for the life of the process: the refresh task installs each copy
    /// in it, and each walk of a revision with a usable local root reads it.
    pub(crate) local_root: Arc<resolver::LocalRoot>,
}

impl Default for Walking {
    /// Nothing learned yet: an empty store of cuts, no walk, an empty chain, the built-in root
    /// anchors, no clock gate, and an empty local root. The start builds the gate and hands it in.
    ///
    /// The anchors are those valid at the later of the wall clock and the build floor. A board
    /// with no clock battery starts in 1970, and the list is built once. The wall clock alone then
    /// dropped every key, and every signed name failed after the clock was set. Found by review.
    fn default() -> Self {
        let now = crate::clock::floored(std::time::SystemTime::now());
        Self {
            delegations: Arc::default(),
            hints: Vec::new(),
            previous: None,
            case_marks: Arc::default(),
            chain: Arc::default(),
            anchors: Arc::new(resolver::Anchors::new(resolver::TrustAnchors::built_in(
                now,
            ))),
            negative: Arc::default(),
            clock: None,
            encrypted: None,
            sockets: resolver::SocketBudget::default(),
            proxy_password: resolver::ProxyPassword::default(),
            local_root: resolver::LocalRoot::new(),
        }
    }
}

/// Whether a generation needs a new store of zone cuts: another budget, other hints, or a walk that
/// starts again after a generation that forwarded.
///
/// The last one is for a flush. The forwarding mode has no
/// walk, so a flush then cannot reach the store kept for a later switch back, and a cut from before
/// the flush would come back with it. A new, empty store costs one priming and a few referrals, on
/// a change an operator makes rarely.
pub(crate) fn needs_new_store(
    walking: &Walking,
    budget: usize,
    hints: &[std::net::IpAddr],
    recurses: bool,
) -> bool {
    walking.delegations.budget() != budget
        || walking.hints != hints
        || (recurses && !matches!(walking.previous, Some(pipeline::WalkBase::Root(_))))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tadoru_core::Revision;

    use super::Walking;

    /// Break: leave the hints of `server.toml` out of the settings of a server that forwards, so
    /// a look at a parent starts at the published roots and not at the root of the operator.
    #[test]
    fn the_settings_carry_the_root_hints_where_the_server_forwards() {
        let text = "forwarders = [\"192.0.2.1\"]\nroot_hints = [\"192.0.2.9\"]\n";
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let snapshot = settings::Snapshot::new(
            Revision::new(1),
            settings::Node::default(),
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        let settings = crate::build_settings(&snapshot, &Walking::default());
        assert!(settings.recurse().is_none());
        let own: std::net::IpAddr = [192, 0, 2, 9].into();
        assert_eq!(settings.root_hints, [own]);
    }
}
