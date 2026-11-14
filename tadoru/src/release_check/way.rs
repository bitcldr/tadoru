//! The routes and the password of the proxy that each page of the check reads before it starts.

use std::fmt;
use std::sync::Arc;

use arc_swap::{ArcSwap, ArcSwapOption};
use outbound::Credential;
use tadoru_core::Routes;

/// The routes of the running revision and the password of `outbound_proxy_password`, as two
/// handles that the clones share.
///
/// A revision writes the routes, and the secret store the password. Each page of the check reads
/// both again before it opens its connection, so a change between two pages reaches the next page
/// (decision 357). The check keeps no connection, so it needs no generation of the password: each
/// page opens a new tunnel with the password of now.
#[derive(Clone)]
pub(crate) struct Way {
    routes: Arc<ArcSwap<Routes>>,
    password: Arc<ArcSwapOption<Credential>>,
}

impl Way {
    /// A way of `routes`, with `password` as the store holds it: `None` where it holds none.
    pub(crate) fn new(routes: Routes, password: Option<Credential>) -> Self {
        Self {
            routes: Arc::new(ArcSwap::from_pointee(routes)),
            password: Arc::new(ArcSwapOption::new(password.map(Arc::new))),
        }
    }

    /// The routes of a new revision, from the next page on.
    pub(crate) fn set_routes(&self, routes: Routes) {
        self.routes.store(Arc::new(routes));
    }

    /// The password of now, from the next page on. A tunnel that is open keeps its own.
    pub(crate) fn set_password(&self, password: Option<Credential>) {
        self.password.store(password.map(Arc::new));
    }

    /// The routes of now.
    pub(super) fn routes(&self) -> Arc<Routes> {
        self.routes.load_full()
    }

    /// The password of now. The check reads it only for a route through a proxy with a user.
    pub(super) fn password(&self) -> Option<Arc<Credential>> {
        self.password.load_full()
    }
}

/// The routes, which print no user, and which of the three states the password is in, never the
/// password.
impl fmt::Debug for Way {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let password = match self.password().as_deref() {
            None => "none",
            Some(Credential::Password(_)) => "set",
            Some(Credential::Unreadable) => "unreadable",
        };
        out.debug_struct("Way")
            .field("routes", &self.routes())
            .field("password", &password)
            .finish()
    }
}
