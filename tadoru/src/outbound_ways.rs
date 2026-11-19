//! The routes and the password of the outbound proxy that each request of the server for itself
//! reads (`11-console-parity/08-outbound-proxy.md`, task 15, ADR-346).
//!
//! One [`Ways`] for the run holds the handle of each caller. Its clones share them:
//!
//! - the password of the forwarders, whose pools key a tunnel by its stamp (task 11), of the lists,
//!   of ACME and of the update check;
//! - the routes of the revision in force, which ACME, the update check and the secret task read.
//!   The forwarders take the routes of each revision in their settings, and the lists those of the
//!   revision of each pass, so neither reads them here.
//!
//! The start makes it from the book that `secrets::open` read, before the first revision applies.
//! Each commit of a revision writes the routes ([`Ways::set_routes`]), before any task of the run
//! wakes to it, and the secret task writes the password at each change of it
//! ([`Ways::set_password`]), before the change answers. So no handle is written at a spawn alone.

use std::sync::Arc;

use arc_swap::{ArcSwap, ArcSwapOption};
use outbound::Credential;
use tadoru_core::{ProxyKind, Routes};

use crate::secrets::{Held, RunningProxy};

/// The handles of the run, which every caller of the connector reads.
#[derive(Clone)]
pub(crate) struct Ways {
    /// The routes of the revision in force.
    routes: Arc<ArcSwap<Routes>>,
    /// The password as the store holds it now, for the warning of a commit.
    password: Arc<ArcSwapOption<Credential>>,
    forwarders: resolver::ProxyPassword,
    lists: blocklist_sources::Password,
    acme: acme::client::Way,
    updates: crate::release_check::Way,
}

impl Ways {
    /// The handles with `held`, the password as the store holds it, and the routes of no proxy,
    /// which the first commit of a revision replaces before any request starts.
    pub(crate) fn new(held: &Held) -> Self {
        let password = credential(held);
        Self {
            routes: Arc::new(ArcSwap::from_pointee(Routes::direct())),
            password: Arc::new(ArcSwapOption::new(password.clone().map(Arc::new))),
            forwarders: resolver::ProxyPassword::new(password.clone()),
            lists: blocklist_sources::Password::new(password.clone()),
            acme: acme::client::Way::new(Routes::direct(), password.clone()),
            updates: crate::release_check::Way::new(Routes::direct(), password),
        }
    }

    /// The routes of a revision that goes in force, from the next request of ACME and of the
    /// update check on, and for the next change of the password. Where the proxy of the revision
    /// sends a user and the password of now cannot go with it, a warning says so once for the
    /// commit, with the kind and the reason and never a byte of the value: each request through
    /// the proxy then fails with the same words, and none goes direct.
    pub(crate) fn set_routes(&self, routes: &Routes) {
        warn_misfit(routes, self.password.load().as_deref());
        self.routes.store(Arc::new(routes.clone()));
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
        // the routes of now too, with the same warning (review PW-A-103).
        warn_misfit(&self.routes.load(), self.password.load().as_deref());
    }

    /// The proxy of the revision in force, as its password meets it.
    pub(crate) fn running_proxy(&self) -> Option<RunningProxy> {
        RunningProxy::of(&self.routes.load())
    }

    /// The handle of the password of the forwarders, which the client of each revision holds.
    pub(crate) fn forwarders(&self) -> &resolver::ProxyPassword {
        &self.forwarders
    }

    /// The handle of the password of the lists, which each pass reads before each tunnel.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the refresher takes it with the switch of the proxy"
        )
    )]
    pub(crate) fn lists(&self) -> &blocklist_sources::Password {
        &self.lists
    }

    /// The way of ACME, which the renewal task holds.
    pub(crate) fn acme(&self) -> &acme::client::Way {
        &self.acme
    }

    /// The way of the update check, which task 7 of `09-update-check.md` hands to its task.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "task 7 of 09-update-check.md hands it to ReleaseCheck::new"
        )
    )]
    pub(crate) fn updates(&self) -> &crate::release_check::Way {
        &self.updates
    }
}

/// The warning where `password` cannot go with the user of `routes`, with the kind and the reason
/// and never a byte of the value.
fn warn_misfit(routes: &Routes, password: Option<&Credential>) {
    if let Some(reason) = misfit(routes, password) {
        tracing::warn!(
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
pub(crate) fn credential(held: &Held) -> Option<Credential> {
    match held {
        Held::Set { value, .. } => Some(Credential::Password(value.clone())),
        Held::Unset => None,
        Held::Unreadable(_) => Some(Credential::Unreadable),
    }
}

/// Routes through a proxy of `kind` at a loopback address for every kind of request, with a user
/// where `user` holds, as a revision in force writes them into the handles of the run.
#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) fn proxy_routes(kind: tadoru_core::ProxyKind, user: bool) -> Routes {
    let proxy = tadoru_core::Proxy::new(kind, ([127, 0, 0, 1], 9050).into());
    let kinds = tadoru_core::RequestKind::WORDS
        .iter()
        .filter_map(|word| tadoru_core::RequestKind::parse(word))
        .collect();
    tadoru_core::Routes::new(proxy, kinds, Vec::new(), user.then(|| String::from("dns")))
        .expect("routes")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests;
