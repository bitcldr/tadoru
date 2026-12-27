//! The tasks of the signed zones: the one that renews their signatures, and the one that looks at
//! their servers. Both use the zone clock, so they stop before it does.

use std::sync::Arc;

use arc_swap::ArcSwap;
use config::ConfigManager;
use pipeline::DnsService;
use tadoru_core::{SigningLooks, SigningReport};
use tasks::{resign, signing_looks};
use zone_store::zone_clock::SharedClock;

/// The two tasks and their stops.
pub(crate) struct SigningTasks {
    resigning: resign::Resigning,
    looking: signing_looks::SigningLooking,
}

/// Start both tasks. Each one publishes what it knows in its report.
pub(crate) fn start(
    manager: &Arc<ConfigManager>,
    live: &settings::Live,
    clock: &Arc<SharedClock>,
    service: DnsService,
    reports: (Arc<ArcSwap<SigningReport>>, Arc<ArcSwap<SigningLooks>>),
) -> SigningTasks {
    let (signing, looks) = reports;
    SigningTasks {
        resigning: resign::start(Arc::clone(manager), live, Arc::clone(clock), signing),
        looking: signing_looks::start(Arc::clone(manager), Arc::clone(clock), service, looks),
    }
}

impl SigningTasks {
    pub(crate) async fn stop(self) {
        self.looking.stop().await;
        self.resigning.stop().await;
    }
}
