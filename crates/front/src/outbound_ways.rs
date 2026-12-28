//! The routes and the password of the outbound proxy that each request of the server for itself
//! reads.
//!
//! One [`Ways`] for the run holds the handle of each caller. Its clones share them:
//!
//! - the password of the forwarders, whose pools key a tunnel by its stamp, of the lists,
//!   of ACME, of the update check and of the sign-in;
//! - the routes of the revision in force, which ACME, the update check, the sign-in and the secret
//!   task read.
//!   The forwarders take the routes of each revision in their settings, and the lists those of the
//!   revision of each pass, so neither reads them here.
//!
//! The start makes it from the book that `secrets::open` read, before the first revision applies.
//! Each commit of a revision writes the routes ([`Ways::set_routes`]), before any task of the run
//! wakes to it, and the secret task writes the password at each change of it
//! (`Ways::set_password`), before the change answers. So no handle is written at a spawn alone.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::{ArcSwap, ArcSwapOption};
use outbound::Credential;
use tadoru_core::{ProxyKind, RequestKind, Routes};

use crate::secrets::{Held, RunningProxy};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::outbound_ways";

/// The handles of the run, which every caller of the connector reads.
#[derive(Clone)]
pub struct Ways {
    /// The routes of the revision in force.
    routes: Arc<ArcSwap<Routes>>,
    /// The password as the store holds it now, for the warning of a commit and for the sign-in.
    password: Arc<ArcSwapOption<Credential>>,
    /// Whether a commit of a revision wrote the routes. Before the first one they are not those of
    /// the settings, and the sign-in asks nothing.
    committed: Arc<AtomicBool>,
    forwarders: resolver::ProxyPassword,
    lists: blocklist_sources::Password,
    acme: acme::client::Way,
    updates: crate::release_check::Way,
}

impl Ways {
    /// The handles with `held`, the password as the store holds it, and the routes of no proxy,
    /// which the first commit of a revision replaces before any request starts.
    pub fn new(held: &Held) -> Self {
        let password = credential(held);
        Self {
            routes: Arc::new(ArcSwap::from_pointee(Routes::direct())),
            password: Arc::new(ArcSwapOption::new(password.clone().map(Arc::new))),
            committed: Arc::new(AtomicBool::new(false)),
            forwarders: resolver::ProxyPassword::new(password.clone()),
            lists: blocklist_sources::Password::new(password.clone()),
            acme: acme::client::Way::new(Routes::direct(), password.clone()),
            updates: crate::release_check::Way::new(Routes::direct(), password),
        }
    }

    /// The routes of a revision that goes in force, from the next request of ACME, of the update
    /// check and of the sign-in on, and for the next change of the password. Where the proxy of the revision
    /// sends a user and the password of now cannot go with it, a warning says so once for the
    /// commit, with the kind and the reason and never a byte of the value: each request through
    /// the proxy then fails with the same words, and none goes direct.
    pub fn set_routes(&self, routes: &Routes) {
        warn_misfit(routes, self.password.load().as_deref());
        self.routes.store(Arc::new(routes.clone()));
        self.committed.store(true, Ordering::Release);
        self.acme.set_routes(routes.clone());
        self.updates.set_routes(routes.clone());
    }

    /// The password of `outbound_proxy_password` as the store holds it now, for the next tunnel of
    /// every caller. A tunnel that is open keeps the one it opened with.
    pub(crate) fn set_password(&self, held: &Held) {
        let password = credential(held);
        self.password.store(password.clone().map(Arc::new));
        self.forwarders.set(password.clone());
        self.lists.set(password.clone());
        self.acme.set_password(password.clone());
        self.updates.set_password(password);
        // A revision can come between the try of the change and this, so the password is held to
        // the routes of now too, with the same warning.
        warn_misfit(&self.routes.load(), self.password.load().as_deref());
    }

    /// The proxy of the revision in force, as its password meets it.
    pub(crate) fn running_proxy(&self) -> Option<RunningProxy> {
        RunningProxy::of(&self.routes.load())
    }

    /// The handle of the password of the forwarders, which the client of each revision holds.
    pub fn forwarders(&self) -> &resolver::ProxyPassword {
        &self.forwarders
    }

    /// The handle of the password of the lists, which each pass reads before each tunnel.
    pub fn lists(&self) -> &blocklist_sources::Password {
        &self.lists
    }

    /// The way of ACME, which the renewal task holds.
    pub fn acme(&self) -> &acme::client::Way {
        &self.acme
    }

    /// The way of the requests to the sign-in provider, which reads the routes and the password of now.
    pub fn sign_in(&self) -> SignInWay {
        SignInWay {
            routes: Arc::clone(&self.routes),
            password: Arc::clone(&self.password),
            committed: Arc::clone(&self.committed),
        }
    }

    /// The way of the update check, which the start hands to its task.
    pub fn updates(&self) -> &crate::release_check::Way {
        &self.updates
    }
}

/// The way of the requests to the sign-in provider.
#[derive(Clone)]
pub struct SignInWay {
    routes: Arc<ArcSwap<Routes>>,
    password: Arc<ArcSwapOption<Credential>>,
    committed: Arc<AtomicBool>,
}

/// The routes and the password of the proxy of one moment, for one request of the sign-in.
pub struct SignInRoute {
    routes: Arc<Routes>,
    password: Option<Arc<Credential>>,
}

impl SignInRoute {
    /// The way of the request. Its kind is the sign-in, and no caller can name another one.
    pub fn way(&self) -> identity::AskWay<'_> {
        identity::AskWay {
            routes: &self.routes,
            kind: RequestKind::SignIn,
            password: self.password.as_deref(),
        }
    }
}

impl SignInWay {
    /// The routes and the password of the proxy of now, or `None` before the first revision goes
    /// in force, because a request then could go direct where the settings want the proxy.
    pub fn now(&self) -> Option<SignInRoute> {
        self.committed.load(Ordering::Acquire).then(|| SignInRoute {
            routes: self.routes.load_full(),
            password: self.password.load_full(),
        })
    }
}

/// The warning where `password` cannot go with the user of `routes`, with the kind and the reason
/// and never a byte of the value.
fn warn_misfit(routes: &Routes, password: Option<&Credential>) {
    if let Some(reason) = misfit(routes, password) {
        tracing::warn!(
            target: TARGET,
            setting = "outbound_proxy_password",
            kind = routes.proxy().map_or("", |proxy| proxy.kind().scheme()),
            reason,
            "each request through the proxy of this revision fails, and none goes direct, until \
             outbound_proxy_password fits it: write it again with tadoru secret or the API"
        );
    }
}

/// Why the password of now cannot go with the user of `routes`, or `None` where it can or where
/// no user is sent. HTTP sends the empty password where none is stored.
fn misfit(routes: &Routes, password: Option<&Credential>) -> Option<String> {
    let proxy = routes.proxy()?;
    routes.user()?;
    match (proxy.kind(), password) {
        (_, Some(Credential::Unreadable)) => Some(String::from(
            "the password of the proxy is stored and does not read",
        )),
        (ProxyKind::Socks5, None) => Some(String::from(
            "no password of the proxy is set, and SOCKS5 sends one with its user",
        )),
        (ProxyKind::Http, None) => None,
        (kind, Some(Credential::Password(value))) => kind
            .carries_password(value)
            .err()
            .map(|misfit| misfit.to_string()),
    }
}

/// The credential of `held`: the password where it is set, none where it is not, and
/// [`Credential::Unreadable`] where it does not read, so no request tries an empty password in
/// its place, and none goes direct.
pub fn credential(held: &Held) -> Option<Credential> {
    match held {
        Held::Set { value, .. } => Some(Credential::Password(value.clone())),
        Held::Unset => None,
        Held::Unreadable(_) => Some(Credential::Unreadable),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests;

/// The routes of the tests, which the tests of the binary use too. They only add to the crate.
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
