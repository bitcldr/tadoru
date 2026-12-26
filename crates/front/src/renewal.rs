//! The ACME renewal task of this server: the binary builds it from the listeners, the
//! configuration that runs and the clock gate, and spawns it.
//!
//! `acme` holds the task and depends on neither `server` nor the listeners. This module gives it
//! what it reads and where it writes. That includes the channel of DNS-01 records, which hands
//! each change to the command applier as a command of its own kind.

use std::future::Future;
use std::sync::Arc;

use acme::run::{Dns01Change, Dns01PlaceError, Dns01Request};
use config::ConfigManager;
use config::command::acme::AcmeRecord;
use tadoru_core::acme::AcmeOutcome;
use tokio::sync::Notify;

use crate::listeners::Listeners;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::renewal";

/// The ACME tree of this node, and the signal that wakes the task when a revision is published.
pub struct Renewal {
    store: acme::store::Store,
    wake: Arc<Notify>,
    /// The version of this build, which the client of ACME names in its user agent.
    version: &'static str,
}

impl Renewal {
    /// The renewal of the node whose state root is `state_root`, for a build of the version
    /// `version`. Nothing runs until [`Renewal::spawn`].
    pub fn new(state_root: &std::path::Path, version: &'static str) -> Self {
        Self {
            store: acme::store::Store::new(state_root),
            wake: Arc::default(),
            version,
        }
    }

    /// After the commit of a revision: serve what `pki/acme/` holds where every slot waits for it.
    ///
    /// The certificate of `pki/acme/` serves at once, at a start and at a revision back to the same
    /// ACME entries. Without this, every handshake fails until an order finishes.
    pub fn after_commit(&self, listeners: &Listeners, node: &settings::Node) {
        if listeners.serve_stored(node, &self.store) {
            tracing::info!(target: TARGET, "the stored ACME certificate serves");
        }
    }

    /// Spawn the task on `runtime`. It reads the ACME entries of the revision that runs, and does
    /// nothing while the source of the certificate is files. Its records of DNS-01 go to
    /// `manager`, the name servers of a zone come through `service`, and the probes of the wait
    /// take `shared` from the other clients of the run.
    pub fn spawn(
        &self,
        runtime: &tokio::runtime::Handle,
        listeners: &Arc<Listeners>,
        (manager, service, shared): (
            &Arc<ConfigManager>,
            &pipeline::DnsService,
            crate::dns01_wait::Shared,
        ),
        live: Arc<settings::Live>,
        clock: Arc<tadoru_core::ClockGate>,
        (roots, way): (rustls::RootCertStore, acme::client::Way),
    ) {
        let live_changes = live.changed();
        let task = acme::task::Task {
            // The way of the run: each commit writes the routes of its revision into it, and the
            // secret task each change of the password, so each request reads both of now.
            client: acme::client::Client::new(roots, self.version, way),
            store: self.store.clone(),
            sinks: listeners.acme_sinks((
                place(Arc::clone(&live)),
                dns01(Arc::clone(manager), Arc::clone(&live)),
                crate::dns01_wait::name_servers(service.clone(), Arc::clone(&live)),
                crate::dns01_wait::probe(Arc::clone(&live), shared, 53),
            )),
            source: Arc::new(RunningPlan {
                live,
                listeners: Arc::clone(listeners),
            }),
            gate: clock,
            wake: Arc::clone(&self.wake),
            wall: Arc::new(std::time::SystemTime::now),
            report: Arc::clone(listeners) as Arc<dyn acme::task::Report>,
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

/// What the task orders: the ACME entries of the revision that runs, with the source generation of
/// the listeners.
struct RunningPlan {
    live: Arc<settings::Live>,
    listeners: Arc<Listeners>,
}

impl acme::task::Source for RunningPlan {
    fn target(&self) -> Option<acme::task::Target> {
        let snapshot = self.live.snapshot();
        let acme = snapshot.node.acme()?;
        let generation = self.listeners.acme_generation(&snapshot.node)?;
        Some(acme::task::Target {
            generation,
            plan: plan(acme),
        })
    }
}

/// Each event of the task goes into the health report and the two metrics. The publish of an
/// issued certificate already cleared the problem, under the lock of the slots.
impl acme::task::Report for Listeners {
    fn report(&self, event: acme::task::Event) {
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
                self.set_acme_problem(Some(generation), Some(problem));
            }
            acme::task::Event::PlanChanged => self.set_acme_problem(None, None),
            // Zero while nothing is planned, so the gauge never names a plan that no longer holds.
            acme::task::Event::NextAttempt(at) => {
                #[allow(clippy::cast_precision_loss)]
                metrics::gauge!(ACME_NEXT_ATTEMPT).set(at.unwrap_or(0) as f64);
            }
        }
    }
}

/// The placement of the records of DNS-01 challenges, from the configuration that runs.
fn place(live: Arc<settings::Live>) -> Arc<Placing> {
    Arc::new(Placing(live))
}

/// Places the record of a DNS-01 challenge from the configuration that runs, as the add places it,
/// with the CNAME that sent it there and the negative lifetime of its zone.
struct Placing(Arc<settings::Live>);

impl acme::run::Dns01Place for Placing {
    fn place(&self, name: &str, value: &str) -> Result<acme::run::Dns01Placement, Dns01PlaceError> {
        let snapshot = self.0.snapshot();
        let record = AcmeRecord::add(&snapshot, name, value).map_err(|error| {
            Dns01PlaceError::Record(acme::run::RecordRefusal::new(error.to_string()))
        })?;
        let Some(held) = snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == record.zone())
        else {
            return Err(Dns01PlaceError::NotHeld {
                zone: record.zone().to_string(),
            });
        };
        Ok(acme::run::Dns01Placement {
            zone: record.zone().as_str().to_owned(),
            owner: record.owner().to_string(),
            alias: alias_of(&snapshot.zones, name, record.owner()),
            negative_ttl: negative_ttl(held)?,
        })
    }
}

/// The CNAME at `_acme-challenge` of `name` that sent its record to `owner`, with the zone that
/// answers it, or `None` where the record stands at `_acme-challenge` itself.
fn alias_of(
    zones: &zone::Zones,
    name: &str,
    owner: &dns_proto::Name<'_>,
) -> Option<acme::run::Dns01Alias> {
    let base = name.strip_prefix("*.").unwrap_or(name);
    let asked = dns_proto::Name::from_text(&format!("_acme-challenge.{base}"))?;
    if asked == *owner {
        return None;
    }
    let zone = zones.covering_query(&asked)?;
    Some(acme::run::Dns01Alias {
        zone: zone.id().as_str().to_owned(),
        owner: asked.to_string(),
        target: owner.to_string(),
    })
}

/// How long a resolver can keep a denial of a name of `zone`: the lower of the TTL of its SOA
/// record and the MINIMUM field (RFC 2308 section 5).
fn negative_ttl(zone: &zone::Zone) -> Result<std::time::Duration, Dns01PlaceError> {
    let no_soa = || Dns01PlaceError::NoSoa {
        zone: zone.id().to_string(),
    };
    let zone::Found::Data(set) = zone.look_up(zone.apex(), dns_proto::RecordType::SOA) else {
        return Err(no_soa());
    };
    set.iter()
        .find_map(|record| match &record.rdata {
            dns_proto::RData::Soa(soa) => Some(std::time::Duration::from_secs(u64::from(
                record.ttl.seconds().min(soa.minimum),
            ))),
            _ => None,
        })
        .ok_or_else(no_soa)
}

/// The channel of DNS-01 records over `manager`, with the configuration of `live`.
fn dns01(manager: Arc<ConfigManager>, live: Arc<settings::Live>) -> Arc<Dns01Channel> {
    Arc::new(Dns01Channel { manager, live })
}

/// The channel of DNS-01 records. Each try of a change runs on a blocking thread, because the
/// applier takes its lock, writes the ledger and syncs the journal. The command is made from the
/// configuration that runs when the try comes.
struct Dns01Channel {
    manager: Arc<ConfigManager>,
    live: Arc<settings::Live>,
}

impl acme::run::Dns01Submit for Dns01Channel {
    fn submit(
        &self,
        request: Dns01Request,
    ) -> std::pin::Pin<Box<dyn Future<Output = AcmeOutcome> + Send>> {
        let (manager, live) = (Arc::clone(&self.manager), Arc::clone(&self.live));
        Box::pin(async move {
            let submitted = tokio::task::spawn_blocking(move || {
                submit(&manager, &live.snapshot(), request, crate::unix_time())
            })
            .await;
            // A panic of the applier answers nothing, so the try can come again.
            submitted.unwrap_or_else(|error| {
                AcmeOutcome::Unsettled(format!(
                    "the command applier stopped: {}",
                    crate::ended(&error)
                ))
            })
        })
    }
}

/// Make the record of `request` from `snapshot`, and submit it through its one entry point
/// ([`config::ZonesHandle::submit_acme_record`]). A request that the configuration that runs does not
/// make is refused for good, before anything is written. So is an add whose name the
/// configuration now places elsewhere than its line says, because its removal reads the line. An
/// add whose id the ledger holds already gets the answer of its row first, so a retry of an add
/// that may have applied is never refused by a name that moved since.
fn submit(
    manager: &ConfigManager,
    snapshot: &settings::Snapshot,
    request: Dns01Request,
    now: i64,
) -> AcmeOutcome {
    if let Dns01Change::Add {
        zone, owner, value, ..
    } = &request.change
        && let Some(repeat) = manager
            .zones()
            .answer_acme_repeat(&request.id, zone, owner, value)
    {
        return repeat;
    }
    let record = match request.change {
        Dns01Change::Add {
            name,
            value,
            zone,
            owner,
        } => AcmeRecord::add(snapshot, &name, &value)
            .map_err(|why| why.to_string())
            .and_then(|record| {
                let placed = record.zone().as_str() == zone
                    && record.owner().to_string().eq_ignore_ascii_case(&owner);
                match placed {
                    true => Ok(record),
                    false => Err(format!(
                        "{name:?} now places its record at {} in zone {}, and its line says \
                         {owner} in zone {zone}",
                        record.owner(),
                        record.zone()
                    )),
                }
            }),
        Dns01Change::Remove {
            zone,
            owner,
            value,
            add,
        } => removal(&zone, &owner, &value, add),
    };
    match record {
        Ok(record) => manager.zones().submit_acme_record(
            record,
            request.id,
            tadoru_core::UnixSeconds::new(now),
        ),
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
    AcmeRecord::remove(zone, owner, value, add).map_err(|why| why.to_string())
}

/// The order plan of the ACME entries of `node.toml`.
fn plan(acme: &settings::Acme) -> acme::order::Plan {
    // The addresses that the wait leaves out are part of the plan, so an address added to
    // `acme_dns01_skip` after a failed wait orders again at once. The setting reads each address
    // in its canonical form, and the set is sorted, so the order of the list does not count.
    let mut dns01_skip = match acme.challenge() {
        settings::AcmeChallenge::Dns01 { skip } => skip.clone(),
        _ => Vec::new(),
    };
    dns01_skip.sort_unstable();
    dns01_skip.dedup();
    acme::order::Plan {
        directory: acme.directory().to_owned(),
        names: acme.names().to_vec(),
        contact: acme.contact().to_vec(),
        challenge: match acme.challenge() {
            settings::AcmeChallenge::Http01 { .. } => acme::order::ChallengeKind::Http01,
            settings::AcmeChallenge::TlsAlpn01 => acme::order::ChallengeKind::TlsAlpn01,
            settings::AcmeChallenge::Dns01 { .. } => acme::order::ChallengeKind::Dns01,
        },
        replaces: None,
        dns01_skip,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use acme::run::{Dns01Place as _, Dns01Submit as _};
    use config::{ChangeOrigin, Command, CommandId, Decided, Payload, Roots, Source};
    use settings::Live;
    use tadoru_core::UnixSeconds;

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
        state::state_file::testing::state_file(&roots.state.path).unwrap();
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live));
        manager.adopt(UnixSeconds::new(100)).unwrap();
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
                        "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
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
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload,
            };
            manager.submit(command, UnixSeconds::new(150)).unwrap();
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

    /// The add of `name` at `owner` in `zone`, with the value of the tests.
    fn adding(name: &str, zone: &str, owner: &str) -> Dns01Change {
        Dns01Change::Add {
            name: name.to_owned(),
            value: VALUE.to_owned(),
            zone: zone.to_owned(),
            owner: owner.to_owned(),
        }
    }

    /// The channel places the record, takes the add to the command applier and back, on a blocking
    /// thread: the record goes in, a retry of its id is the same answer, its removal takes it out,
    /// and a second removal finds it gone.
    #[tokio::test]
    async fn the_channel_adds_and_removes_the_record_of_a_challenge() {
        let (_dir, manager, live) = served();
        let channel = dns01(Arc::clone(&manager), Arc::clone(&live));
        let add = tadoru_core::acme::acme_id();
        let placed = place(Arc::clone(&live))
            .place("example.test", VALUE)
            .unwrap();
        assert_eq!(
            placed,
            acme::run::Dns01Placement {
                zone: String::from("example-test"),
                owner: String::from("_acme-challenge.example.test."),
                alias: None,
                negative_ttl: std::time::Duration::from_secs(300),
            }
        );
        let adding = Dns01Request {
            id: add.clone(),
            change: adding("example.test", &placed.zone, &placed.owner),
        };
        assert_eq!(channel.submit(adding.clone()).await, AcmeOutcome::Applied);
        assert_eq!(values(&live), 1);
        assert_eq!(
            channel.submit(adding).await,
            AcmeOutcome::Applied,
            "a retry"
        );
        assert_eq!(values(&live), 1);

        for outcome in [AcmeOutcome::Applied, AcmeOutcome::Gone] {
            let removing = Dns01Request {
                id: tadoru_core::acme::acme_id(),
                change: removal(&add),
            };
            assert_eq!(channel.submit(removing).await, outcome);
            assert_eq!(values(&live), 0);
        }
    }

    /// A change that the configuration that runs does not make, or that the applier refuses, is
    /// refused, and writes nothing: a name that is not in `acme_names`, an add whose place moved
    /// since its line was written, in its owner or its zone, a removal that no add proves, and a
    /// damaged line.
    #[tokio::test]
    async fn the_channel_refuses_what_the_configuration_does_not_make() {
        let (_dir, manager, live) = served();
        let channel = dns01(manager, Arc::clone(&live));
        let request = |change| Dns01Request {
            id: tadoru_core::acme::acme_id(),
            change,
        };
        let other = adding(
            "other.example.test",
            "example-test",
            "_acme-challenge.example.test.",
        );
        let moved = adding(
            "example.test",
            "example-test",
            "_acme-challenge.other.example.test.",
        );
        let elsewhere = adding(
            "example.test",
            "other-zone",
            "_acme-challenge.example.test.",
        );
        let not_named = place(Arc::clone(&live))
            .place("other.example.test", VALUE)
            .unwrap_err()
            .to_string();
        assert!(
            not_named.contains("is not a name of acme_names"),
            "{not_named}"
        );
        let unproved = removal(&tadoru_core::acme::acme_id());
        let mut damaged = removal(&tadoru_core::acme::acme_id());
        if let Dns01Change::Remove { zone, .. } = &mut damaged {
            *zone = String::from("Not An Id");
        }
        for (change, says) in [
            (other, "is not a name of acme_names"),
            (moved, "and its line says"),
            (elsewhere, "and its line says"),
            (unproved, "proves the removal"),
            (damaged, "is not the id of a zone"),
        ] {
            match channel.submit(request(change)).await {
                AcmeOutcome::RefusedFinal(reason) => assert!(reason.contains(says), "{reason}"),
                outcome => panic!("{outcome:?} where {says:?} refuses"),
            }
        }
        assert_eq!(values(&live), 0);
    }

    /// A record that falls in a frozen zone is placed, and its add is refused for now with words
    /// that name the freeze, which the order then fails with. Nothing goes in.
    #[tokio::test]
    async fn the_add_of_a_frozen_zone_names_the_freeze() {
        let (_dir, manager, live) = served();
        let zone = zone::ZoneId::new("example-test").unwrap();
        let freeze = CommandId::new("freeze").unwrap();
        manager
            .zones()
            .freeze(
                &zone,
                freeze,
                (
                    ChangeOrigin::Filesystem,
                    tadoru_core::rights::Authority::Server,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            )
            .unwrap();
        let placed = place(Arc::clone(&live))
            .place("example.test", VALUE)
            .unwrap();
        let channel = dns01(manager, Arc::clone(&live));
        let request = Dns01Request {
            id: tadoru_core::acme::acme_id(),
            change: adding("example.test", &placed.zone, &placed.owner),
        };
        let AcmeOutcome::RefusedRetry(reason) = channel.submit(request).await else {
            panic!("a frozen zone refuses the add for now");
        };
        assert!(
            reason.contains("frozen since the freeze at serial"),
            "{reason}"
        );
        assert_eq!(values(&live), 0);
    }

    /// A retry of an add whose outcome was lost gets the answer of its row, whatever its name
    /// places now: the add applied while the ledger took its place alone, the name left
    /// `acme_names`, and the retry with the same id is unsettled rather than refused.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_retry_of_an_add_answers_from_its_row() {
        let (dir, manager, live) = served();
        let control = state::state_file::testing::control(&dir.path().join("state")).unwrap();
        control
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER no_journal_places BEFORE INSERT ON journal_places \
                 BEGIN SELECT RAISE(ABORT, 'no journal_places'); END;",
            )
            .unwrap();
        let placed = place(Arc::clone(&live))
            .place("example.test", VALUE)
            .unwrap();
        let request = Dns01Request {
            id: tadoru_core::acme::acme_id(),
            change: adding("example.test", &placed.zone, &placed.owner),
        };
        let channel = dns01(Arc::clone(&manager), Arc::clone(&live));
        let outcome = channel.submit(request.clone()).await;
        assert!(matches!(outcome, AcmeOutcome::Unsettled(_)), "{outcome:?}");
        assert_eq!(values(&live), 1, "the add applied");
        let node = "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                    acme_challenge = \"dns-01\"\nacme_names = [\"ns.example.test\"]\n";
        let command = Command {
            id: CommandId::new("other-names").unwrap(),
            origin: ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::ReplaceFile {
                path: std::path::PathBuf::from("node.toml"),
                content: node.into(),
            },
        };
        manager.submit(command, UnixSeconds::new(300)).unwrap();
        let outcome = channel.submit(request).await;
        assert!(matches!(outcome, AcmeOutcome::Unsettled(_)), "{outcome:?}");
    }

    /// The placement gives the negative lifetime of the zone that takes the record, the lower of
    /// the TTL of its SOA record and its MINIMUM, and the CNAME at `_acme-challenge` that sent the
    /// record to another zone, with the zone that holds that CNAME.
    #[tokio::test]
    async fn the_placement_names_the_alias_and_the_negative_lifetime() {
        let (_dir, manager, live) = served();
        let place = place(Arc::clone(&live));
        let file = |path: &str, content: &str| Payload::ReplaceFile {
            path: std::path::PathBuf::from(path),
            content: content.into(),
        };
        let records = |extra: &str| {
            format!(
                "$TTL 7200\n@ IN SOA ns admin ( 1 3600 600 604800 900 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n{extra}"
            )
        };
        let target = "$TTL 600\n@ IN SOA ns admin ( 1 3600 600 604800 7200 )\n@ IN NS ns\n\
                      ns IN A 192.0.2.3\n";
        let commands = [
            (
                "minimum-lower",
                file("zones/example-test/records.zone", &records("")),
            ),
            (
                "alias",
                Payload::Batch(vec![
                    Payload::CreateFile {
                        path: std::path::PathBuf::from("zones/example-org/zone.toml"),
                        content: "name = \"example.org\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n".into(),
                    },
                    Payload::CreateFile {
                        path: std::path::PathBuf::from("zones/example-org/records.zone"),
                        content: target.into(),
                    },
                    file(
                        "zones/example-test/records.zone",
                        &records("_acme-challenge 300 IN CNAME _acme-challenge.example.org.\n"),
                    ),
                ]),
            ),
        ];
        let mut placed = Vec::new();
        for (id, payload) in commands {
            let command = Command {
                id: CommandId::new(id).unwrap(),
                origin: ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload,
            };
            manager.submit(command, UnixSeconds::new(300)).unwrap();
            placed.push(place.place("example.test", VALUE).unwrap());
        }
        assert_eq!(
            placed,
            [
                acme::run::Dns01Placement {
                    zone: String::from("example-test"),
                    owner: String::from("_acme-challenge.example.test."),
                    alias: None,
                    negative_ttl: std::time::Duration::from_secs(900),
                },
                acme::run::Dns01Placement {
                    zone: String::from("example-org"),
                    owner: String::from("_acme-challenge.example.org."),
                    alias: Some(acme::run::Dns01Alias {
                        zone: String::from("example-test"),
                        owner: String::from("_acme-challenge.example.test."),
                        target: String::from("_acme-challenge.example.org."),
                    }),
                    negative_ttl: std::time::Duration::from_secs(600),
                },
            ]
        );
    }

    /// A place that the configuration that runs refuses names its cause in the words of its
    /// variant: a name that is not in `acme_names`, and a value that is not one of a challenge.
    /// Break: map the error of the record to `Dns01PlaceError::NotHeld`.
    #[tokio::test]
    async fn the_placement_refuses_by_cause() {
        let (_dir, _manager, live) = served();
        let place = place(Arc::clone(&live));
        assert_eq!(
            place.place("other.example.test", VALUE),
            Err(Dns01PlaceError::Record(acme::run::RecordRefusal::new(
                config::command::acme::AcmeRecordError::NotAName {
                    name: String::from("other.example.test"),
                }
                .to_string()
            )))
        );
        assert_eq!(
            place.place("example.test", "short"),
            Err(Dns01PlaceError::Record(acme::run::RecordRefusal::new(
                config::command::acme::AcmeRecordError::Value {
                    value: String::from("short"),
                }
                .to_string()
            )))
        );
    }

    /// The addresses of `acme_dns01_skip` are part of the plan: another address is another plan,
    /// and the same addresses in another order or spelling are the same plan.
    #[test]
    fn the_skip_list_is_part_of_the_plan() {
        let plan_of = |skip: &str| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("node.toml");
            let text = format!(
                "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                 acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n\
                 acme_dns01_skip = [{skip}]\n"
            );
            std::fs::write(&path, text).unwrap();
            plan(settings::Node::read(&path).unwrap().acme().unwrap())
        };
        let one = plan_of("\"192.0.2.1\"");
        assert_ne!(one, plan_of(""));
        assert_ne!(one, plan_of("\"192.0.2.1\", \"192.0.2.2\""));
        assert_eq!(
            plan_of("\"192.0.2.2\", \"::ffff:192.0.2.1\""),
            plan_of("\"192.0.2.1\", \"192.0.2.2\"")
        );
    }

    /// The sinks of the server over `manager` and `live`, with no listener: the place and the
    /// channel of DNS-01 records, and tables and a publisher that do nothing.
    fn sinks_of(manager: &Arc<ConfigManager>, live: &Arc<Live>) -> acme::run::Sinks {
        acme::run::Sinks {
            http01: acme::responder::Http01Tokens::default(),
            insert_tls_alpn01: Arc::new(|_name: &str, _certificate, _key| Ok(())),
            remove_tls_alpn01: Arc::new(|_name: &str| {}),
            place_dns01: place(Arc::clone(live)),
            submit_dns01: dns01(Arc::clone(manager), Arc::clone(live)),
            name_servers_dns01: crate::dns01_wait::name_servers(
                pipeline::DnsService::new(),
                Arc::clone(live),
            ),
            probe_dns01: crate::dns01_wait::probe(Arc::clone(live), Default::default(), 53),
            publish: Arc::new(
                |_generation: u64,
                 _issuance: &acme::run::Issuance,
                 _write: &mut dyn FnMut() -> Result<(), acme::store::StoreError>| {
                    Ok(false)
                },
            ),
        }
    }

    /// Add the record of `example.test` through the channel, with its line written first, as steps
    /// 1 and 2 leave it, and give the store of the lines.
    async fn added(
        dir: &tempfile::TempDir,
        manager: &Arc<ConfigManager>,
        live: &Arc<Live>,
    ) -> acme::store::Store {
        let store = acme::store::Store::new(&dir.path().join("state"));
        let placed = place(Arc::clone(live))
            .place("example.test", VALUE)
            .unwrap();
        let add = tadoru_core::acme::acme_id();
        store
            .push_challenge(acme::store::ChallengeLine {
                name: Some(String::from("example.test")),
                zone: placed.zone.clone(),
                owner: placed.owner.clone(),
                value: VALUE.to_owned(),
                placement: None,
                add: add.as_str().to_owned(),
                removal: None,
            })
            .unwrap();
        let request = Dns01Request {
            id: add,
            change: adding("example.test", &placed.zone, &placed.owner),
        };
        let channel = dns01(Arc::clone(manager), Arc::clone(live));
        assert_eq!(channel.submit(request).await, AcmeOutcome::Applied);
        assert_eq!(values(live), 1);
        store
    }

    /// Sweep the lines of `store` as a task does, and give how many stay.
    async fn sweep(store: &acme::store::Store, sinks: &acme::run::Sinks) -> usize {
        let client = acme::client::Client::new(
            rustls::RootCertStore::empty(),
            "test",
            acme::client::Way::direct(),
        );
        let run = acme::run::Run {
            client: &client,
            store,
            sinks,
        };
        run.sweep_dns01(&mut std::collections::HashSet::new())
            .await
            .unwrap()
    }

    /// The serial of `example.test`, as it serves.
    fn serial(live: &Live) -> u32 {
        let snapshot = live.snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test");
        zone.unwrap().soa().serial.value()
    }

    /// A line that a stopped order left after its add is swept: the sweep removes the record and
    /// its line. The serial moves once for each, and the audit has a row with the origin `acme`
    /// for the add and for the removal.
    #[tokio::test]
    async fn a_line_left_after_its_add_is_swept() {
        let (dir, manager, live) = served();
        let before = serial(&live);
        let store = added(&dir, &manager, &live).await;
        assert_eq!(serial(&live), before + 1);
        // A new process: new sinks over the same state.
        let sinks = sinks_of(&manager, &live);
        assert_eq!(sweep(&store, &sinks).await, 0);
        assert_eq!(values(&live), 0);
        assert!(store.challenges().unwrap().is_empty());
        assert_eq!(serial(&live), before + 2);
        let acme_rows = manager
            .audit(UnixSeconds::new(0), 100)
            .unwrap()
            .into_iter()
            .filter(|row| matches!(row.origin, ChangeOrigin::Acme { .. }))
            .count();
        assert_eq!(acme_rows, 2);
    }

    /// A refused removal is tried again: while the zone is frozen, the sweep keeps the line, and
    /// after the thaw the next sweep takes the record out.
    #[tokio::test]
    async fn a_refused_removal_is_tried_again_after_the_thaw() {
        let (dir, manager, live) = served();
        let store = added(&dir, &manager, &live).await;
        let zone = zone::ZoneId::new("example-test").unwrap();
        let origin = ChangeOrigin::Filesystem;
        manager
            .zones()
            .freeze(
                &zone,
                CommandId::new("freeze").unwrap(),
                (
                    origin.clone(),
                    tadoru_core::rights::Authority::Server,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            )
            .unwrap();
        let sinks = sinks_of(&manager, &live);
        assert_eq!(
            sweep(&store, &sinks).await,
            1,
            "the frozen zone keeps its line"
        );
        assert_eq!(values(&live), 1);
        manager
            .zones()
            .thaw(
                &zone,
                CommandId::new("thaw").unwrap(),
                (
                    origin,
                    tadoru_core::rights::Authority::Server,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(310),
                config::ThawSerial::AsWritten,
            )
            .unwrap();
        assert_eq!(sweep(&store, &sinks).await, 0);
        assert_eq!(values(&live), 0);
        assert!(store.challenges().unwrap().is_empty());
    }

    /// A line for a zone that is gone goes at the next sweep, as a final refusal.
    #[tokio::test]
    async fn a_line_for_a_deleted_zone_goes() {
        let (dir, manager, live) = served();
        let store = added(&dir, &manager, &live).await;
        let delete = |path: &str| Payload::DeleteFile {
            path: std::path::PathBuf::from(path),
        };
        let command = Command {
            id: CommandId::new("delete-zone").unwrap(),
            origin: ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::Batch(vec![
                delete("zones/example-test/zone.toml"),
                delete("zones/example-test/records.zone"),
            ]),
        };
        manager.submit(command, UnixSeconds::new(300)).unwrap();
        let sinks = sinks_of(&manager, &live);
        assert_eq!(sweep(&store, &sinks).await, 0);
        assert!(store.challenges().unwrap().is_empty());
    }
}
