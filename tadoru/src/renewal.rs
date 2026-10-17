//! The ACME renewal task of this server: the binary builds it from the listeners, the
//! configuration that runs and the clock gate, and spawns it (`08-encrypted-transports/06-acme.md`).
//!
//! `acme` holds the task and depends on neither `server` nor the listeners. This module gives it
//! what it reads and where it writes.

use std::sync::Arc;

use tokio::sync::Notify;

use crate::listeners::Listeners;

/// The ACME tree of this node, and the signal that wakes the task when a revision is published.
pub(crate) struct Renewal {
    store: acme::store::Store,
    wake: Arc<Notify>,
}

impl Renewal {
    /// The renewal of the node whose state root is `state_root`. Nothing runs until
    /// [`Renewal::spawn`].
    pub(crate) fn new(state_root: &std::path::Path) -> Self {
        Self {
            store: acme::store::Store::new(state_root),
            wake: Arc::default(),
        }
    }

    /// After the commit of a revision: serve what `pki/acme/` holds where every slot waits for it.
    ///
    /// The certificate of `pki/acme/` serves at once, at a start and at a revision back to the same
    /// ACME entries. Without this, every handshake fails until an order finishes.
    pub(crate) fn after_commit(&self, listeners: &Listeners, node: &config::Node) {
        if listeners.serve_stored(node, &self.store) {
            tracing::info!("the stored ACME certificate serves");
        }
    }

    /// Spawn the task on `runtime`. It reads the ACME entries of the revision that runs, and does
    /// nothing while the source of the certificate is files.
    pub(crate) fn spawn(
        &self,
        runtime: &tokio::runtime::Handle,
        listeners: &Arc<Listeners>,
        live: Arc<config::Live>,
        clock: Arc<tadoru_core::ClockGate>,
        roots: rustls::RootCertStore,
    ) {
        let reader = Arc::clone(listeners);
        let reporter = Arc::clone(listeners);
        let live_changes = live.changed();
        let task = acme::task::Task {
            client: acme::client::Client::new(roots, env!("CARGO_PKG_VERSION")),
            store: self.store.clone(),
            sinks: listeners.acme_sinks(),
            source: Arc::new(move || {
                let snapshot = live.snapshot();
                let acme = snapshot.node.acme()?;
                let generation = reader.acme_generation(&snapshot.node)?;
                Some(acme::task::Target {
                    generation,
                    plan: plan(acme),
                })
            }),
            gate: clock,
            wake: Arc::clone(&self.wake),
            wall: Arc::new(std::time::SystemTime::now),
            report: Arc::new(move |event| report(&reporter, event)),
        };
        // The task wakes when a revision is published, rather than at its commit. The commit runs
        // before the publish, and a task woken there reads the old revision against the new slots,
        // finds no ACME source, and sleeps for hours.
        let mut changed = live_changes;
        changed.mark_unchanged();
        let wake = Arc::clone(&self.wake);
        runtime.spawn(async move {
            while changed.changed().await.is_ok() {
                wake.notify_one();
            }
        });
        runtime.spawn(task.run());
    }
}

/// Turn an event of the task into the health report and the two metrics. The publish of an issued
/// certificate already cleared the problem, under the lock of the slots.
fn report(listeners: &Listeners, event: acme::task::Event) {
    use pipeline::telemetry::{ACME_NEXT_ATTEMPT, ACME_ORDERS};
    match event {
        acme::task::Event::Issued => {
            metrics::counter!(ACME_ORDERS, "result" => "issued").increment(1);
        }
        acme::task::Event::Failed {
            generation,
            problem,
            rate_limited,
        } => {
            let result = if rate_limited {
                "rate_limited"
            } else {
                "failed"
            };
            metrics::counter!(ACME_ORDERS, "result" => result).increment(1);
            listeners.set_acme_problem(Some(generation), Some(problem));
        }
        acme::task::Event::PlanChanged => listeners.set_acme_problem(None, None),
        // Zero while nothing is planned, so the gauge never names a plan that no longer holds.
        acme::task::Event::NextAttempt(at) => {
            #[allow(clippy::cast_precision_loss)]
            metrics::gauge!(ACME_NEXT_ATTEMPT).set(at.unwrap_or(0) as f64);
        }
    }
}

/// The order plan of the ACME entries of `node.toml`.
fn plan(acme: &config::Acme) -> acme::order::Plan {
    acme::order::Plan {
        directory: acme.directory().to_owned(),
        names: acme.names().to_vec(),
        contact: acme.contact().to_vec(),
        challenge: match acme.challenge() {
            config::AcmeChallenge::Http01 { .. } => acme::order::ChallengeKind::Http01,
            config::AcmeChallenge::TlsAlpn01 => acme::order::ChallengeKind::TlsAlpn01,
            config::AcmeChallenge::Dns01 { .. } => acme::order::ChallengeKind::Dns01,
        },
        replaces: None,
    }
}
