//! The ACME renewal task of this server: the binary builds it from the listeners, the
//! configuration that runs and the clock gate, and spawns it (`08-encrypted-transports/06-acme.md`).
//!
//! `acme` holds the task and depends on neither `server` nor the listeners. This module gives it
//! what it reads and where it writes. That includes the channel of DNS-01 records, which hands
//! each change to the command applier as a command of its own kind (ADR-082).

use std::sync::Arc;

use acme::run::{Dns01Change, Dns01Request};
use config::ConfigManager;
use config::command::acme::{AcmeOutcome, AcmeRecord};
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
    /// nothing while the source of the certificate is files. Its records of DNS-01 go to
    /// `manager`.
    pub(crate) fn spawn(
        &self,
        runtime: &tokio::runtime::Handle,
        listeners: &Arc<Listeners>,
        manager: &Arc<ConfigManager>,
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
            sinks: listeners.acme_sinks(dns01(Arc::clone(manager), Arc::clone(&live))),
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

/// The channel of DNS-01 records. Each try of a change runs on a blocking thread, because the
/// applier takes its lock, writes the ledger and syncs the journal. The command is made from the
/// configuration that runs when the try comes.
fn dns01(manager: Arc<ConfigManager>, live: Arc<config::Live>) -> acme::run::Dns01Submit {
    Arc::new(move |request| {
        let (manager, live) = (Arc::clone(&manager), Arc::clone(&live));
        Box::pin(async move {
            let submitted = tokio::task::spawn_blocking(move || {
                submit(&manager, &live.snapshot(), request, crate::unix_time())
            })
            .await;
            // A panic of the applier answers nothing, so the try can come again.
            submitted.unwrap_or_else(|error| {
                AcmeOutcome::Unsettled(format!("the command applier stopped: {error}"))
            })
        })
    })
}

/// Make the record of `request` from `snapshot`, and submit it through its one entry point
/// ([`ConfigManager::submit_acme_record`]). A request that the configuration that runs does not
/// make is refused for good, before anything is written.
fn submit(
    manager: &ConfigManager,
    snapshot: &config::Snapshot,
    request: Dns01Request,
    now: i64,
) -> AcmeOutcome {
    let record = match request.change {
        Dns01Change::Add { name, value } => AcmeRecord::add(snapshot, &name, &value),
        Dns01Change::Remove {
            zone,
            owner,
            value,
            add,
        } => removal(&zone, &owner, &value, add),
    };
    match record {
        Ok(record) => manager.submit_acme_record(record, request.id, now),
        Err(reason) => AcmeOutcome::RefusedFinal(reason),
    }
}

/// The removal of the record at `owner` in the zone of id `zone`, which the add of `add` put there.
/// The zone and the owner come from the line of the challenge, as text, and the zone need not be
/// served any more.
fn removal(
    zone: &str,
    owner: &str,
    value: &str,
    add: config::CommandId,
) -> Result<AcmeRecord, String> {
    let zone = zone::ZoneId::new(zone)
        .map_err(|problem| format!("{zone:?} is not the id of a zone: {problem}"))?;
    let owner = dns_proto::Name::from_text(owner)
        .ok_or_else(|| format!("{owner:?} is not a name"))?
        .into_owned();
    AcmeRecord::remove(zone, owner, value, add)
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use config::{ChangeOrigin, Command, CommandId, Decided, Live, Payload, Roots, Source};

    /// A value of a challenge, 43 base64url characters.
    const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";

    /// A manager that serves `example.test` with no update policy, and orders a certificate of
    /// `example.test` with dns-01, with its live pointer, as a started server holds them.
    fn served() -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>) {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live));
        manager.adopt(100).unwrap();
        let file = |path: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(path),
            content: content.into(),
        };
        let records = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\n";
        for (id, payload) in [
            (
                "add-zone",
                Payload::Batch(vec![
                    file(
                        "zones/example-test/zone.toml",
                        "name = \"example.test\"\nkind = \"primary\"\n",
                    ),
                    file("zones/example-test/records.zone", records),
                ]),
            ),
            (
                "acme-node",
                Payload::ReplaceFile {
                    path: std::path::PathBuf::from("node.toml"),
                    content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                              acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n"
                        .into(),
                },
            ),
        ] {
            let command = Command {
                id: CommandId::new(id).unwrap(),
                origin: ChangeOrigin::Filesystem,
                revision: None,
                payload,
            };
            manager.submit(command, 150).unwrap();
        }
        (dir, Arc::new(manager), live)
    }

    /// How many records the TXT set at the owner of the challenge holds, as the zone serves it.
    fn values(live: &Live) -> usize {
        let owner = dns_proto::Name::from_text("_acme-challenge.example.test").unwrap();
        let snapshot = live.snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .unwrap();
        match zone.look_up(&owner, dns_proto::RecordType::TXT) {
            zone::Found::Data(set) => set.len(),
            _ => 0,
        }
    }

    /// The removal of the record that the add of `add` put there.
    fn removal(add: &CommandId) -> Dns01Change {
        Dns01Change::Remove {
            zone: String::from("example-test"),
            owner: String::from("_acme-challenge.example.test."),
            value: VALUE.to_owned(),
            add: add.clone(),
        }
    }

    /// The channel takes an add to the command applier and back, on a blocking thread: the record
    /// goes in, a retry of its id is the same answer, its removal takes it out, and a second
    /// removal finds it gone.
    #[tokio::test]
    async fn the_channel_adds_and_removes_the_record_of_a_challenge() {
        let (_dir, manager, live) = served();
        let submit = dns01(Arc::clone(&manager), Arc::clone(&live));
        let add = config::command::acme::acme_id();
        let adding = Dns01Request {
            id: add.clone(),
            change: Dns01Change::Add {
                name: String::from("example.test"),
                value: VALUE.to_owned(),
            },
        };
        assert_eq!(submit(adding.clone()).await, AcmeOutcome::Applied);
        assert_eq!(values(&live), 1);
        assert_eq!(submit(adding).await, AcmeOutcome::Applied, "a retry");
        assert_eq!(values(&live), 1);

        for outcome in [AcmeOutcome::Applied, AcmeOutcome::Gone] {
            let removing = Dns01Request {
                id: config::command::acme::acme_id(),
                change: removal(&add),
            };
            assert_eq!(submit(removing).await, outcome);
            assert_eq!(values(&live), 0);
        }
    }

    /// A change that the configuration that runs does not make, or that the applier refuses, is
    /// refused, and writes nothing.
    #[tokio::test]
    async fn the_channel_refuses_what_the_configuration_does_not_make() {
        let (_dir, manager, live) = served();
        let submit = dns01(manager, Arc::clone(&live));
        let request = |change| Dns01Request {
            id: config::command::acme::acme_id(),
            change,
        };
        let other = Dns01Change::Add {
            name: String::from("other.example.test"),
            value: VALUE.to_owned(),
        };
        let unproved = removal(&config::command::acme::acme_id());
        let mut damaged = removal(&config::command::acme::acme_id());
        if let Dns01Change::Remove { zone, .. } = &mut damaged {
            *zone = String::from("Not An Id");
        }
        for (change, says) in [
            (other, "is not a name of acme_names"),
            (unproved, "proves the removal"),
            (damaged, "is not the id of a zone"),
        ] {
            match submit(request(change)).await {
                AcmeOutcome::RefusedFinal(reason) => assert!(reason.contains(says), "{reason}"),
                outcome => panic!("{outcome:?} where {says:?} refuses"),
            }
        }
        assert_eq!(values(&live), 0);
    }
}
