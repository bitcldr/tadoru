//! The secret task of the run, the one writer of `secrets/` while the server runs, and the task of
//! its routes.

use std::sync::Arc;

use front::{outbound_ways, secrets, sign_in};

use super::Reloading;

/// What the start read of the secrets under the owner lock, before the first revision applies,
/// which the secret task takes. The fields are in the reverse order of their making, for the drop
/// order.
pub(super) struct SecretParts {
    /// The keys of TSIG, which the query path reads and the secret task writes: one set and one
    /// replay book for both.
    pub(super) tsig: secrets::tsig::TsigServed,
    /// The key that seals the seeds of the second factors, which the secret task makes at the first enrollment.
    pub(super) seal: secrets::seal_key::Seal,
    /// The handles of the outbound proxy.
    pub(super) proxy_ways: outbound_ways::Ways,
    /// The secrets of the node, which the listeners read too.
    pub(super) book: Arc<secrets::SecretBook>,
    /// The files of the secrets.
    pub(super) files: secrets::Files,
}

/// The secret task, the one writer of `secrets/node/`, `secrets/tsig/` and `secrets/accounts/` while the server runs,
/// and the task of its routes.
pub(super) fn spawn_secrets(
    runtime: &tokio::runtime::Runtime,
    parts: SecretParts,
    reloading: &Reloading,
    manager: &Arc<config::ConfigManager>,
) -> SecretTasks {
    let SecretParts {
        tsig,
        seal,
        proxy_ways,
        book: secret_book,
        files: secret_files,
    } = parts;
    let tsig_health = tsig.health();
    // The API reads the key at each code, so it sees one that the secret task makes later.
    let seal_key = api::SealKeyNow::new({
        let seal = seal.clone();
        move || seal.key()
    });
    // The list of the routes of the keys reads what the file holds now, from the same handle.
    let tsig_listed = tsig.clone();
    let sign_in_way = proxy_ways.sign_in();
    let sign_in_book = Arc::clone(&secret_book);
    // The one writer of `secrets/node/` while the server runs. Spawned after the last way out of
    // the start, so each stop below passes its own. The handle lives to the end of the start.
    let (secrets, secret_task, secret_health) = secrets::spawn_configured(
        runtime.handle(),
        secret_files,
        secret_book,
        (
            Some(secrets::Certificate {
                listeners: Arc::clone(&reloading.listeners),
                live: Arc::clone(&reloading.live),
            }),
            Some(proxy_ways),
        ),
        // The manager that a change of the PKCS #12 file submits to, and that each settle of a
        // staged password reads under its lock.
        (tsig, Some(seal), Some(Arc::clone(manager))),
    );
    // The routes of the secrets reach the secret task through a task of their own, which logs each
    // change with its actor and is stopped before the secret task.
    let (secret_control, secret_asks) = api::node_secrets::SecretControl::channel();
    let (tsig_control, tsig_asks) = api::tsig_keys::TsigControl::channel();
    let (sign_in_control, sign_in) =
        spawn_sign_in(runtime, &reloading.live, sign_in_way, &sign_in_book);
    let secret_routes = RouteTasks {
        tsig: secrets::tsig::routes::spawn(
            runtime.handle(),
            secrets.clone(),
            tsig_listed,
            Arc::clone(&reloading.live),
            tsig_asks,
        ),
        node: secrets::routes::spawn(runtime.handle(), secrets, secret_asks),
        sign_in,
        _sign_in_control: sign_in_control,
    };
    let sign_in_now = api::SignInNow::new({
        let live = Arc::clone(&reloading.live);
        move || sign_in::withheld(sign_in_settings(&live), &sign_in_book)
    });
    SecretTasks {
        secret_routes,
        sign_in_now,
        secret_control,
        tsig_control,
        seal_key,
        secret_health: SecretHealth {
            node: secret_health,
            tsig: tsig_health,
        },
        secret_task,
    }
}

/// What [`spawn_secrets`] made: the secret task, its health, and the task of its routes.
///
/// The fields are in the reverse order of their making, for the drop order: a struct drops its
/// fields in the order of their declaration, and the start dropped these values, as its locals,
/// in the reverse order of their making.
/// The drops of `secret_routes`, `secret_control` and `secret_task` act: they close channels.
pub(super) struct SecretTasks {
    /// The tasks of the routes of the secrets and of the TSIG keys, stopped before the secret task.
    pub(super) secret_routes: RouteTasks,
    /// Why no login over the sign-in provider can start, for the health report.
    pub(super) sign_in_now: api::SignInNow,
    /// The end of the routes of the secrets, which the API takes.
    pub(super) secret_control: api::node_secrets::SecretControl,
    /// The end of the routes of the TSIG keys, which the API takes.
    pub(super) tsig_control: api::tsig_keys::TsigControl,
    /// The key that opens the seeds of the second factors, which the API takes.
    pub(super) seal_key: api::SealKeyNow,
    /// The problems of the secrets, for the health report.
    pub(super) secret_health: SecretHealth,
    /// The stop of the secret task.
    pub(super) secret_task: secrets::Stopper,
}

/// What the secret task publishes for the health report.
pub(super) struct SecretHealth {
    /// Each unreadable secret of the node.
    pub(super) node: Arc<arc_swap::ArcSwap<Vec<tadoru_core::SecretProblem>>>,
    /// Why the key file of TSIG does not read, and `None` where it reads or is absent.
    pub(super) tsig: Arc<arc_swap::ArcSwap<Option<tadoru_core::TsigFileFault>>>,
}

/// The task of the sign-in, which asks the provider and alone uses the client secret, and the
/// API's end of its channel. No route sends it an ask yet.
fn spawn_sign_in(
    runtime: &tokio::runtime::Runtime,
    live: &Arc<settings::Live>,
    way: outbound_ways::SignInWay,
    book: &Arc<secrets::SecretBook>,
) -> (api::sign_in::SignInControl, sign_in::Stopper) {
    let (control, asks) = api::sign_in::SignInControl::channel();
    let live = Arc::clone(live);
    let sources = sign_in::Sources {
        settings: Box::new(move || sign_in_settings(&live)),
        book: Arc::clone(book),
        way,
        roots: Arc::new(sign_in::machine_roots),
        version: super::RELEASE_VERSION,
    };
    (control, sign_in::spawn(runtime.handle(), sources, asks))
}

/// The settings of the sign-in of the revision in force.
fn sign_in_settings(live: &settings::Live) -> sign_in::Current {
    let snapshot = live.load();
    sign_in::Current {
        oidc: snapshot.sign_in.settings().oidc().clone(),
        console_url: snapshot.node.console_url().cloned(),
    }
}

/// The tasks that hand the changes of the routes to the secret task, of the secrets of the node
/// and of the TSIG keys, and the task of the sign-in.
pub(super) struct RouteTasks {
    pub(super) node: secrets::routes::Forwarder,
    pub(super) tsig: secrets::tsig::routes::Forwarder,
    pub(super) sign_in: sign_in::Stopper,
    /// Held so that the task of the sign-in runs.
    pub(super) _sign_in_control: api::sign_in::SignInControl,
}

impl RouteTasks {
    /// Stop both, each of which answers what waits and joins each change that it took, so each
    /// change is logged before the secret task stops.
    pub(super) async fn stop(self) {
        tokio::join!(self.node.stop(), self.tsig.stop(), self.sign_in.stop());
    }
}
