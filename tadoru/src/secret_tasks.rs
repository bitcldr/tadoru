//! The secret task of the run, the one writer of `secrets/` while the server runs, and the task of
//! its routes.

use std::sync::Arc;

use front::{outbound_ways, secrets};

use super::Reloading;

/// The secret task, the one writer of `secrets/node/` and `secrets/tsig/` while the server runs,
/// and the task of its routes.
pub(super) fn spawn_secrets(
    runtime: &tokio::runtime::Runtime,
    secret_files: secrets::Files,
    secret_book: Arc<secrets::SecretBook>,
    proxy_ways: outbound_ways::Ways,
    reloading: &Reloading,
) -> SecretTasks {
    // The keys of TSIG, read under the owner lock, with the temporary file of a stopped write
    // removed. A key file that does not read is a warning and the word of the health, never a
    // stop: the server then holds no key.
    let tsig = secrets::tsig::TsigServed::open(&secret_files);
    let tsig_health = tsig.health();
    // The list of the routes of the keys reads what the file holds now, from the same handle.
    let tsig_listed = tsig.clone();
    // The one writer of `secrets/node/` while the server runs. Spawned after the last way out of
    // the start, so each stop below passes its own. The handle lives to the end of the start.
    let (secrets, secret_task, secret_health) = secrets::spawn(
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
        tsig,
    );
    // The routes of the secrets reach the secret task through a task of their own, which logs each
    // change with its actor and is stopped before the secret task.
    let (secret_control, secret_asks) = api::node_secrets::SecretControl::channel();
    let (tsig_control, tsig_asks) = api::tsig_keys::TsigControl::channel();
    let secret_routes = RouteTasks {
        tsig: secrets::tsig::routes::spawn(
            runtime.handle(),
            secrets.clone(),
            tsig_listed,
            tsig_asks,
        ),
        node: secrets::routes::spawn(runtime.handle(), secrets, secret_asks),
    };
    SecretTasks {
        secret_routes,
        secret_control,
        tsig_control,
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
    /// The end of the routes of the secrets, which the API takes.
    pub(super) secret_control: api::node_secrets::SecretControl,
    /// The end of the routes of the TSIG keys, which the API takes.
    pub(super) tsig_control: api::tsig_keys::TsigControl,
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

/// The two tasks that hand the changes of the routes to the secret task: of the secrets of the
/// node, and of the TSIG keys.
pub(super) struct RouteTasks {
    pub(super) node: secrets::routes::Forwarder,
    pub(super) tsig: secrets::tsig::routes::Forwarder,
}

impl RouteTasks {
    /// Stop both, each of which answers what waits and joins each change that it took, so each
    /// change is logged before the secret task stops.
    pub(super) async fn stop(self) {
        tokio::join!(self.node.stop(), self.tsig.stop());
    }
}
