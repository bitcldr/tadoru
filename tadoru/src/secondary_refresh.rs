//! The refresh task of the secondary zones in the run: its start beside the task of NOTIFY, and
//! its stop before the applier closes.

use std::path::PathBuf;
use std::sync::Arc;

use resolver::UpstreamClient;
use tasks::{learned, secondary};
use tokio::sync::mpsc;

use super::{Reload, WRITERS_STOPPING, clients, wait_for};

/// What the start of the refresh task takes, made before the start can no longer fail: the client
/// of the walk, the end of its asks, and the wake of the slots of NOTIFY that the service fills.
pub(super) struct Refresh {
    /// The client for each revision, which sends from the addresses of `node.toml`.
    client: Box<dyn Fn(&config::Snapshot) -> UpstreamClient + Send>,
    /// The end of the asks that the task reads.
    asking: mpsc::Receiver<zone::RefreshAsk>,
    /// The wake of the slots of NOTIFY.
    wake: pipeline::NotifyWake,
}

impl Refresh {
    /// The start of the task, with its client from the lock of the walk, as for NOTIFY, and the
    /// sender of its asks. No route sends one yet. The caller keeps the sender until the stop, so
    /// the task reads its channel as open for the whole run.
    pub(super) fn of(
        reload: &Arc<Reload>,
        wake: pipeline::NotifyWake,
    ) -> (mpsc::Sender<zone::RefreshAsk>, Self) {
        let (asks, asking) = mpsc::channel(learned::ASKS);
        let client = Box::new(copy_client_of(reload));
        (
            asks,
            Self {
                client,
                asking,
                wake,
            },
        )
    }

    /// The task, for the secondaries of `live`, through the applier of `manager`, with its copies
    /// under `state_root`. The binary starts it beside the task of NOTIFY and for the same reason:
    /// a start that fails asks no primary. Its first turn tries each secondary that the start holds
    /// no fresh copy of, and every NOTIFY that the pipeline took since the listeners started waits
    /// in its slot for that turn.
    pub(super) fn start(
        self,
        live: &Arc<config::Live>,
        manager: &Arc<config::ConfigManager>,
        state_root: PathBuf,
    ) -> secondary::Watching {
        start_refresh(
            live,
            manager,
            state_root,
            self.asking,
            self.wake,
            self.client,
        )
    }
}

/// The refresh task of the secondary zones of `live`, through the applier of `manager`, with its
/// copies under `state_root`. It takes the asks of `asking`, follows `wake`, the wake of the slots
/// of NOTIFY that the service of the queries fills, and asks the primaries through the client that
/// `client_of` builds for each revision.
pub(super) fn start_refresh(
    live: &Arc<config::Live>,
    manager: &Arc<config::ConfigManager>,
    state_root: PathBuf,
    asking: mpsc::Receiver<zone::RefreshAsk>,
    wake: pipeline::NotifyWake,
    client_of: impl Fn(&config::Snapshot) -> UpstreamClient + Send + 'static,
) -> secondary::Watching {
    let asks = secondary::Asks::new(asking, Arc::default()).with_notifies(wake);
    secondary::watch(live, manager, state_root, asks, client_of)
}

/// The client of the refresh task of the secondary zones: the one of the walk, with the source
/// addresses of `node.toml` and the sockets of the run, as for NOTIFY.
fn copy_client_of(
    reload: &Arc<Reload>,
) -> impl Fn(&config::Snapshot) -> UpstreamClient + Send + 'static {
    let walking = reload
        .walking
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    clients(walking.sockets.clone(), Arc::clone(&walking.case_marks))
}

/// The stop of the task before the applier closes: no try starts from here on, and the stop waits
/// for the load or the check that runs under the lock of the applier, and for the write of a copy
/// file, so none of it outlives the applier and the owner lock.
pub(super) fn stop(refreshing: Option<secondary::Watching>, runtime: &tokio::runtime::Runtime) {
    if let Some(refreshing) = refreshing {
        runtime.block_on(wait_for(
            refreshing.stop(),
            "the stop waits for a load of a secondary zone to finish",
            WRITERS_STOPPING,
        ));
    }
}
