//! The refresh task of the secondary zones in the run: its start beside the task of NOTIFY, and
//! its stop before the applier closes.

use std::path::PathBuf;
use std::sync::Arc;

use resolver::UpstreamClient;
use tasks::secondary;

use super::{Reload, WRITERS_STOPPING, clients, wait_for};
use crate::zone_handles::{catalog_handles, copy_handles};

/// What the start of the refresh task takes, made before the start can no longer fail: the client
/// of the walk, the task's end of the asks and of the report, and the wake of the slots of NOTIFY
/// that the service fills.
pub(super) struct Refresh {
    /// The client for each revision, which sends from the addresses of `node.toml`.
    client: Box<dyn Fn(&settings::Snapshot) -> UpstreamClient + Send>,
    /// The end of the asks that the task reads, and the report that it stores.
    asks: secondary::Asks,
    /// The wake of the slots of NOTIFY.
    wake: pipeline::NotifyWake,
}

impl Refresh {
    /// The start of the task, with its client from the lock of the walk, as for NOTIFY, and the
    /// API's end of its asks and of its report, from [`copy_handles`]. The caller keeps a clone of
    /// the API's end until the stop, so the task reads its channel as open for the whole run, also
    /// after the API is gone.
    /// The API's end carries the look of the slot of the local root, with the anchors and the
    /// clock gate that the task gets, so the read of the zone says what the walk does.
    ///
    /// The API's end carries the ends of the sync of the secondary catalog zones too: the report
    /// that the routes read, and the queue of the releases. The task syncs the catalog zones with
    /// the clock gate of the walk, the gate whose trust the validator reads. A `Walking` with no
    /// clock gate, which only a test makes, syncs no catalog zone, and its queue of releases is
    /// closed, so a release answers that no task runs.
    pub(super) fn of(reload: &Arc<Reload>, wake: pipeline::NotifyWake) -> (api::CopyRefresh, Self) {
        let (copies, asks) = copy_handles();
        let copies = match look_of(reload) {
            Some(look) => copies.with_local_root(Arc::new(look)),
            None => copies,
        };
        let (catalogs, (reports, releases)) = catalog_handles();
        let refresh = Self::with_asks(reload, wake, asks);
        let clock = reload
            .walking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clock
            .clone();
        let asks = match clock {
            Some(clock) => refresh
                .asks
                .with_catalog_reports(reports, clock)
                .with_catalog_releases(releases),
            None => refresh.asks,
        };
        (copies.with_catalogs(catalogs), Self { asks, ..refresh })
    }

    /// The same, with the task's end of the asks and of the report from the caller, so a test
    /// keeps the other end. The task gets the local copy of the root of the run, with the anchors
    /// and the clock gate that the validator of each walk reads. So it proves the apex of each copy
    /// with the trust that the walk judges its replies with. A `Walking` with no clock gate, which
    /// only a test makes, gives the walk no validator, and the task then follows no local root.
    ///
    /// The task asks the parent of a zone through the service of the queries, so a copy is proved
    /// with the configuration and the trust that a query meets.
    pub(super) fn with_asks(
        reload: &Arc<Reload>,
        wake: pipeline::NotifyWake,
        asks: secondary::Asks,
    ) -> Self {
        let walking = reload
            .walking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let client = Box::new(clients(
            walking.sockets.clone(),
            Arc::clone(&walking.case_marks),
        ));
        // The clients of TLS and QUIC that ask the encrypted primaries, with the key of the client
        // identity, and the wake that a show of a new key moves.
        let asks = asks
            .with_xot(reload.client_identity.clients())
            .with_identity_wake(reload.client_identity.identity_wake())
            .with_parents(reload.service.clone());
        let asks = match &walking.clock {
            Some(clock) => asks.with_local_root(
                Arc::clone(&walking.local_root),
                Arc::clone(&walking.anchors),
                Arc::clone(clock),
            ),
            None => asks,
        };
        Self { client, asks, wake }
    }

    /// The task, for the secondaries of `live`, through the applier of `manager`, with its copies
    /// under `state_root`. The binary starts it beside the task of NOTIFY and for the same reason:
    /// a start that fails asks no primary. Its first turn tries each secondary that the start holds
    /// no fresh copy of, and every NOTIFY that the pipeline took since the listeners started waits
    /// in its slot for that turn.
    pub(super) fn start(
        self,
        live: &Arc<settings::Live>,
        manager: &Arc<config::ConfigManager>,
        state_root: PathBuf,
    ) -> secondary::Watching {
        start_refresh(live, manager, state_root, self.asks, self.wake, self.client)
    }
}

/// The look of the slot of the local root of `reload`, with the anchors and the clock gate of its
/// walk, or `None` for a `Walking` with no clock gate, which only a test makes: its walk holds no
/// validator, and the task follows no local root.
pub(super) fn look_of(reload: &Reload) -> Option<crate::local_root::SlotLook> {
    let walking = reload
        .walking
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    walking.clock.as_ref().map(|clock| {
        crate::local_root::SlotLook::new(
            Arc::clone(&walking.local_root),
            Arc::clone(&walking.anchors),
            Arc::clone(clock),
        )
    })
}

/// The refresh task of the secondary zones of `live`, through the applier of `manager`, with its
/// copies under `state_root`. It takes the asks of `asks` and stores its report there, follows
/// `wake`, the wake of the slots of NOTIFY that the service of the queries fills, and asks the
/// primaries through the client that `client_of` builds for each revision.
pub(super) fn start_refresh(
    live: &Arc<settings::Live>,
    manager: &Arc<config::ConfigManager>,
    state_root: PathBuf,
    asks: secondary::Asks,
    wake: pipeline::NotifyWake,
    client_of: impl Fn(&settings::Snapshot) -> UpstreamClient + Send + 'static,
) -> secondary::Watching {
    let asks = asks.with_notifies(wake);
    secondary::watch(live, manager, state_root, asks, client_of)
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
