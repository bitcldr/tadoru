//! The password of the outbound proxy, and how the connections of one attempt go
//! (`11-console-parity/08-outbound-proxy.md`, "The pools keep each route apart").
//!
//! A connection through a proxy with a user is the user and the password of the moment it opened:
//! the proxy took them at the open of the tunnel. So the key of such a connection holds a
//! [`Stamp`]: the handle of the password and the count of its sets. A set of the password moves
//! the stamp, and the next query opens a new tunnel with the new password. A tunnel that is open
//! keeps serving the queries that hold it, and idles out. The key never holds the password.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use outbound::Credential;
use tadoru_core::Route;

use crate::upstream::UpstreamAddress;

/// The source of the identity of each handle. Two handles made apart never share a number, so two
/// clients with passwords of their own never share a tunnel, even on one `Encrypted` and at the
/// same count of sets (plan review PR-P-001).
static HANDLES: AtomicU64 = AtomicU64::new(0);

/// The password of `outbound_proxy_password`, with the count of its sets, as one handle that its
/// clones share.
///
/// [`ProxyPassword::set`] reaches every client that holds a clone, at its next connection. Each set
/// moves the count, so the next connection through the proxy opens a new tunnel. The binary makes
/// one handle for the run and gives a clone to the client of each revision. The default holds no
/// password. Its `Debug` says whether a password is none, set or unreadable, and never prints it.
#[derive(Clone)]
pub struct ProxyPassword(Arc<Handle>);

struct Handle {
    /// The identity of this handle, which its clones share.
    id: u64,
    held: ArcSwap<Held>,
}

/// One set of the password: its count and the credential. They sit in one value, so a reader never
/// pairs the credential of one set with the count of another.
pub(crate) struct Held {
    /// How many sets came before this one.
    sets: u64,
    credential: Option<Credential>,
}

/// What the key of a connection through a proxy with a user holds of its password: the handle and
/// the count of its sets, never the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Stamp {
    handle: u64,
    sets: u64,
}

impl ProxyPassword {
    /// A handle of its own that holds `credential`: `None` where the store holds no password.
    #[must_use]
    pub fn new(credential: Option<Credential>) -> Self {
        Self(Arc::new(Handle {
            id: HANDLES.fetch_add(1, Ordering::Relaxed),
            held: ArcSwap::from_pointee(Held {
                sets: 0,
                credential,
            }),
        }))
    }

    /// Hold `credential` from the next connection on. A tunnel that is open keeps the password it
    /// opened with. The count moves even where the password is the same, which costs one new
    /// tunnel and never reuses a count.
    pub fn set(&self, credential: Option<Credential>) {
        self.0.held.rcu(|held| Held {
            sets: held.sets.wrapping_add(1),
            credential: credential.clone(),
        });
    }

    /// The set of now, and its stamp.
    pub(crate) fn now(&self) -> (Stamp, Arc<Held>) {
        let held = self.0.held.load_full();
        let stamp = Stamp {
            handle: self.0.id,
            sets: held.sets,
        };
        (stamp, held)
    }
}

impl Default for ProxyPassword {
    fn default() -> Self {
        Self::new(None)
    }
}

/// Which of the three states the password is in, never the password.
impl fmt::Debug for ProxyPassword {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (stamp, held) = self.now();
        let state = match &held.credential {
            None => "none",
            Some(Credential::Password(_)) => "set",
            Some(Credential::Unreadable) => "unreadable",
        };
        out.debug_struct("ProxyPassword")
            .field("stamp", &stamp)
            .field("password", &state)
            .finish()
    }
}

/// How the connections of one attempt go: the route of its address and, where the route sends a
/// user, the password of now with its stamp. The two come from one set, so a tunnel opened under
/// a key of one stamp sends the password of that stamp.
#[derive(Clone)]
pub(crate) struct Way {
    route: Route,
    stamp: Option<Stamp>,
    held: Option<Arc<Held>>,
}

impl Way {
    /// The way of `address`. The one place that reads the route of an address and the password for
    /// a connection. The handle is read only where the route sends a user: with no user the
    /// password is never read, and the key holds no stamp, so a set of the password closes no
    /// tunnel that does not use it.
    pub(crate) fn of(address: &UpstreamAddress, password: &ProxyPassword) -> Self {
        let route = address.route().clone();
        let (stamp, held) = match &route {
            Route::Proxy { user: Some(_), .. } => {
                let (stamp, held) = password.now();
                (Some(stamp), Some(held))
            }
            Route::Proxy { user: None, .. } | Route::Direct => (None, None),
        };
        Self { route, stamp, held }
    }

    /// The way of `address` with no password read: for DoQ and HTTP/3, whose route is always
    /// direct, because `client::direct` refuses any other before they take a key.
    pub(crate) fn unstamped(address: &UpstreamAddress) -> Self {
        Self {
            route: address.route().clone(),
            stamp: None,
            held: None,
        }
    }

    /// A direct way, for a test that asks a transport alone at a direct address.
    #[cfg(test)]
    pub(crate) fn direct() -> &'static Self {
        static DIRECT: Way = Way {
            route: Route::Direct,
            stamp: None,
            held: None,
        };
        &DIRECT
    }

    /// The route of the address.
    pub(crate) fn route(&self) -> &Route {
        &self.route
    }

    /// The stamp of the password, where the route sends a user.
    pub(crate) fn stamp(&self) -> Option<Stamp> {
        self.stamp
    }

    /// The password of the stamp, where the route sends a user and the store holds one. `None`
    /// where it holds none, and for a route with no user, which reads no password.
    pub(crate) fn credential(&self) -> Option<&Credential> {
        self.held.as_ref().and_then(|held| held.credential.as_ref())
    }
}

/// The route, which prints no user, and the stamp.
impl fmt::Debug for Way {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Way")
            .field("route", &self.route)
            .field("stamp", &self.stamp)
            .finish()
    }
}

// The tests of `pipeline` use the same fakes, through `resolver::testing::proxy`.
#[cfg(any(test, feature = "test-signing"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub mod fake;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
