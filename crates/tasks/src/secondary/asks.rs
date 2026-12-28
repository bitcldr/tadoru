//! What the refresh task gets from the binary at its start: the asks of the API, and each handle that
//! a part of the task needs.

use std::sync::Arc;
use std::time::Duration;

use zone::copy::CopyTries;

use super::{catalog, root};

/// The end of the refresh on demand that the task keeps: the asks of the API, and the report of the
/// tries that the API reads.
pub struct Asks {
    pub(super) asks: tokio::sync::mpsc::Receiver<zone::RefreshAsk>,
    pub(super) tries: Arc<arc_swap::ArcSwap<CopyTries>>,
    pub(super) floor: Duration,
    pub(super) notifies: Option<pipeline::NotifyWake>,
    pub(super) root: Option<root::follow::RootFollow>,
    pub(super) catalogs: Option<catalog::Syncs>,
    pub(super) releases: Option<tokio::sync::mpsc::Receiver<config::CatalogRelease>>,
    pub(super) xot: Option<resolver::xot::XotClients>,
    pub(super) identity: Option<tokio::sync::watch::Receiver<u64>>,
    pub(super) parents: Option<pipeline::DnsService>,
}

impl Asks {
    /// The task's end: it takes the asks from `asks`, and stores its report in `tries`. An ask
    /// starts a try at most once in `floor` from the start of the last try. The server passes
    /// [`zone::REFRESH_FLOOR`].
    pub fn new(
        asks: tokio::sync::mpsc::Receiver<zone::RefreshAsk>,
        tries: Arc<arc_swap::ArcSwap<CopyTries>>,
        floor: Duration,
    ) -> Self {
        Self {
            asks,
            tries,
            floor,
            notifies: None,
            root: None,
            catalogs: None,
            releases: None,
            xot: None,
            identity: None,
            parents: None,
        }
    }

    /// The same, with the service of the queries, which asks the parent of a zone for its DS set.
    /// Without it, a copy that needs the word of its parent is refused as `parent-unknown`.
    #[must_use]
    pub fn with_parents(mut self, service: pipeline::DnsService) -> Self {
        self.parents = Some(service);
        self
    }

    /// The same, with the clients of TLS and QUIC, which ask the encrypted primaries. Without
    /// them, each try of a zone with encrypted primaries ends with `tls-unserved`: the task has no
    /// client of TLS or QUIC, so the try sends nothing.
    #[must_use]
    pub fn with_xot(mut self, clients: resolver::xot::XotClients) -> Self {
        self.xot = Some(clients);
        self
    }

    /// The same, with the wake of the client identity, whose value moves at each show of a new
    /// key to the clients. A zone whose try failed with `tls-no-identity` on its channel of now
    /// tries again at once after the next show. Without it, such a zone waits for its retry.
    #[must_use]
    pub fn with_identity_wake(mut self, wake: tokio::sync::watch::Receiver<u64>) -> Self {
        self.identity = Some(wake);
        self
    }

    /// The same, with the end of the slots of NOTIFY of the pipeline, whose wake the task follows.
    /// Without it, the task takes no NOTIFY.
    #[must_use]
    pub fn with_notifies(mut self, wake: pipeline::NotifyWake) -> Self {
        self.notifies = Some(wake);
        self
    }

    /// The same, with the slot of the walk that the task puts the copy of the local root in, and
    /// the trust anchors and the clock gate that prove the apex of each copy. Without it, the task
    /// follows no local root.
    #[must_use]
    pub fn with_local_root(
        mut self,
        slot: Arc<resolver::LocalRoot>,
        anchors: Arc<resolver::Anchors>,
        clock: Arc<tadoru_core::ClockGate>,
    ) -> Self {
        self.root = Some(root::follow::RootFollow::new(slot, anchors, clock));
        self
    }

    /// The same, with the sync of the secondary catalog zones, which stores its report in
    /// `reports`, and whose pace waits at a start until `clock` trusts the wall clock. Without it,
    /// the task syncs no catalog zone.
    #[must_use]
    pub fn with_catalog_reports(
        mut self,
        reports: Arc<arc_swap::ArcSwap<zone::CatalogReports>>,
        clock: Arc<tadoru_core::ClockGate>,
    ) -> Self {
        self.catalogs = Some(catalog::Syncs::new(reports, clock));
        self
    }

    /// The same, with the end of the releases of the API, each of which the task answers once.
    /// A release finds no catalog zone where [`Asks::with_catalog_reports`] gave no sync.
    #[must_use]
    pub fn with_catalog_releases(
        mut self,
        releases: tokio::sync::mpsc::Receiver<config::CatalogRelease>,
    ) -> Self {
        self.releases = Some(releases);
        self
    }
}
