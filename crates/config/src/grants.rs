//! What a change of the configuration gives that only an admin may give.
//!
//! Two things let the fetch of a list reach the network inside the house, and a role below admin
//! may give neither:
//!
//! - `private = true` on a `[[source]]`, which lets the fetch reach an address inside this network
//!   on the host and the port of its `url`;
//! - a `url` whose first host the routes of `node.toml` send through the outbound proxy, where the
//!   URL is not one of the catalog of known lists. Through the proxy this server never sees the
//!   address that the proxy connects to, so it cannot hold the fetch to a public one;
//! - url fetches that go through a proxy endpoint, its kind and its address, that no url fetch of the
//!   running revision went through: another `outbound_proxy`, a proxy where none ran, or a proxy
//!   that sat unused while the lists went direct and that the lists now take again. The proxy is
//!   where the fetch connects first, so a proxy at an address of the house is a way to knock on that
//!   address, and the kind of the failure tells a closed port from an open one.
//!   Catalog URLs count too. The forwarders through the proxy keep that channel; this
//!   rule is about the lists.
//!
//! What runs already stays: a source that the running revision holds with the same id and the same
//! URL, private or through the proxy, gives nothing again. So a role below admin can keep such a
//! source, change its other keys, take `private` off or delete it.
//!
//! The rule reads two configurations and knows no role. The manager judges it under its lock, on
//! the revision that a save or a dry run judges ([`crate::ConfigManager::grants_of`],
//! [`crate::command::CheckedChange::Passed`]), and the API refuses a caller whose role does not
//! give it.

use blocklist::SourceId;
use tadoru_core::{PeerName, RequestKind, Route, Routes, Target};

use crate::blocking::{Blocking, Origin, Source};
use crate::node::Node;

/// What a change gives that only an admin may give: the ids of the sources, by grant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grants {
    private: Vec<SourceId>,
    proxied: Vec<SourceId>,
    proxy: Vec<SourceId>,
}

impl Grants {
    /// Whether the change gives nothing that needs an admin.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.private.is_empty() && self.proxied.is_empty() && self.proxy.is_empty()
    }

    /// The sources that the change marks `private = true`, or adds, renames or points at another
    /// URL while they are marked.
    #[must_use]
    pub fn private(&self) -> &[SourceId] {
        &self.private
    }

    /// Every grant of `other` beside these, each id once per grant.
    pub fn merge(&mut self, other: Self) {
        for id in other.private {
            if !self.private.contains(&id) {
                self.private.push(id);
            }
        }
        for id in other.proxied {
            if !self.proxied.contains(&id) {
                self.proxied.push(id);
            }
        }
        for id in other.proxy {
            if !self.proxy.contains(&id) {
                self.proxy.push(id);
            }
        }
    }

    /// The url sources that go through a proxy endpoint that no url fetch of the running revision
    /// went through.
    #[must_use]
    pub fn proxy(&self) -> &[SourceId] {
        &self.proxy
    }

    /// The sources that the change adds, renames, points at another URL, or routes through the
    /// proxy, where the URL goes through the proxy and is not a URL of the catalog.
    #[must_use]
    pub fn proxied(&self) -> &[SourceId] {
        &self.proxied
    }
}

/// What the change from `running` to `next` gives, each one a pair of the blocking settings and the
/// node settings of a revision. `None` for `running` is no revision that runs, where every grant of
/// `next` is new.
#[must_use]
pub fn needed(running: Option<(&Blocking, &Node)>, next: (&Blocking, &Node)) -> Grants {
    let (blocking, node) = next;
    let mut grants = Grants::default();
    // The endpoint that the url fetches of the running revision went through, where any did. A
    // proxy that sat unused is no endpoint of theirs, so moving it while the lists go direct and
    // then sending them back gives the grant. Taking the proxy away sends the lists
    // direct, where the classifier holds them, so that gives nothing.
    let used = running.and_then(|(blocking, node)| {
        let through = blocking.sources().iter().any(|old| was_proxied(old, node));
        through.then(|| node.routes().proxy().copied()).flatten()
    });
    let endpoint = node.routes().proxy().copied();
    let new_endpoint = endpoint.is_some() && endpoint != used;
    for source in blocking.sources() {
        let Origin::Url(url) = source.origin() else {
            continue;
        };
        let before = running.and_then(|(blocking, node)| {
            blocking
                .sources()
                .iter()
                .find(|old| old.id() == source.id() && old.origin() == source.origin())
                .map(|old| (old, node))
        });
        if source.private() && !before.is_some_and(|(old, _)| old.private()) {
            grants.private.push(source.id().clone());
        }
        let through = proxied(node.routes(), url);
        if through && !in_catalog(url) && !before.is_some_and(|(old, node)| was_proxied(old, node))
        {
            grants.proxied.push(source.id().clone());
        }
        if through && new_endpoint {
            grants.proxy.push(source.id().clone());
        }
    }
    grants
}

/// Whether `source`, a url source, went through the proxy under `node`.
fn was_proxied(source: &Source, node: &Node) -> bool {
    match source.origin() {
        Origin::Url(url) => proxied(node.routes(), url),
        Origin::Path(_) => false,
    }
}

/// Whether `url` is the URL of a list of the catalog, as the catalog writes it.
fn in_catalog(url: &str) -> bool {
    crate::catalog::BLOCKLISTS
        .iter()
        .any(|known| known.url() == url.trim())
}

/// Whether the routes send the first hop of `url` through the proxy: the one selector on the
/// target of its host and port, as the fetch selects it. A host that has no target, and a route
/// that the selector refuses, are refused by the fetch before anything connects, so they give
/// nothing.
fn proxied(routes: &Routes, url: &str) -> bool {
    let Some((host, port)) = host_and_port(url) else {
        return false;
    };
    let Some(peer) = PeerName::parse(host) else {
        return false;
    };
    matches!(
        routes.select(RequestKind::Blocklists, &Target::host(peer, port)),
        Ok(Route::Proxy { .. })
    )
}

/// The host and the port of an `https` URL, as the fetch splits it: an IPv6 literal without its
/// brackets, and 443 where the URL names no port. `None` for a URL that the fetch refuses.
fn host_and_port(url: &str) -> Option<(&str, u16)> {
    let (_, rest) = url.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = match authority.strip_prefix('[') {
        Some(inside) => {
            let (address, after) = inside.split_once(']')?;
            match after {
                "" => (address, None),
                after => (address, Some(after.strip_prefix(':')?)),
            }
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        None => 443,
        Some(port) => port.parse().ok()?,
    };
    (!host.is_empty()).then_some((host, port))
}

#[cfg(test)]
#[path = "grants/tests.rs"]
mod tests;
