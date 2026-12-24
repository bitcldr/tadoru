//! One ACME order from start to end: the account key, the order machine driven through the client,
//! the challenges put in their tables and taken out after, the certificate written to the store, and
//! the publish under the source generation.
//!
//! The renewal task decides when an order runs. This file runs one.
//!
//! A DNS-01 challenge takes five steps, and the comments of this file name them by number:
//!
//! 1. Write the line of the record, with the id of its add, into `pki/acme/challenges.toml`, and
//!    sync it.
//! 2. Add the record through a command with that id, and wait for its outcome. Where no outcome
//!    comes, send the same id again.
//! 3. Wait until every name server of the zone answers with the record.
//! 4. POST to the challenge, and poll the authorization.
//! 5. Remove the record through a command, whatever the result. Each try writes a new id for the
//!    removal into the line before the command goes, and the line goes only after the outcome
//!    settles as applied, gone or final.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tadoru_core::CommandId;
use tadoru_core::acme::AcmeOutcome;

use crate::client::{Client, ClientError};
use crate::der::{self, CertificateKey, DerError};
use crate::jws::{AccountKey, JwsError};
use crate::order::{ChallengeKind, Issued, Order, Plan, Problem, Step};
use crate::responder::Http01Tokens;
pub use crate::seams::{
    Dns01NameServers, Dns01NameServersError, Dns01Place, Dns01PlaceError, Dns01Probe, Dns01Submit,
    Publish, PublishError, RecordRefusal, TlsAlpnInsert, TlsAlpnInsertError, TlsAlpnRemove,
};
use crate::store::{AccountRecord, ChallengeLine, OrderRecord, Store, StoreError};

/// How long one whole order can take. Past it, the order fails, and the next attempt starts over.
pub const ORDER_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// How many times the task sends a command of a DNS-01 record that did not settle: the same id
/// for an add, and a new id for each try of a removal.
pub const DNS01_TRIES: usize = 3;

/// How often the wait for the name servers asks again (step 3).
pub const DNS01_WAIT_EVERY: Duration = Duration::from_secs(10);

/// How long the wait for the name servers can take, inside [`ORDER_TIMEOUT`]. Past it, the order
/// fails, and its records go.
pub const DNS01_WAIT_LIMIT: Duration = Duration::from_secs(5 * 60);

/// How many probes of one round of the wait run at once.
const DNS01_PROBES_AT_ONCE: usize = 16;

/// The pause between two tries of a command of a DNS-01 record.
const DNS01_PAUSE: Duration = Duration::from_secs(1);

/// How long the removals of the DNS-01 records of an order can take after it. They run after
/// [`ORDER_TIMEOUT`], so an order that timed out removes its records too.
pub const DNS01_REMOVAL_LIMIT: Duration = Duration::from_secs(60);

/// A change of the record of one DNS-01 challenge. The command applier of `config` owns the
/// journal of a zone, so the task hands the change to the binary, which makes the command of it
/// from the live configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dns01Change {
    /// Add the record of `name`, a name of `acme_names`, with `value`, the digest of section 8.4,
    /// at `owner` in the zone of id `zone`, where the line of the challenge placed it. The binary
    /// places the name again, and refuses the add for good where the place moved since.
    Add {
        name: String,
        value: String,
        zone: String,
        owner: String,
    },
    /// Remove the record at `owner` in the zone of id `zone` with `value`, which the add of the
    /// command `add` put there.
    Remove {
        zone: String,
        owner: String,
        value: String,
        add: CommandId,
    },
}

/// One try of a change, with the id of its command. The task chooses the id and writes it into
/// its line of `pki/acme/challenges.toml` before the try.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns01Request {
    pub id: CommandId,
    pub change: Dns01Change,
}

/// Where the record of a DNS-01 challenge goes: the id of the zone, and the owner in text, after
/// the alias where there is one. With an alias, `alias` says where the authority reads it first.
/// `negative_ttl` is how long a resolver can keep a denial of the record: the lower of the TTL of
/// the SOA record of the zone and its MINIMUM field (RFC 2308 section 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns01Placement {
    pub zone: String,
    pub owner: String,
    pub alias: Option<Dns01Alias>,
    pub negative_ttl: Duration,
}

/// The CNAME at `_acme-challenge` of a name: the id of the zone that holds it, its owner, and its
/// target, which is the owner of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns01Alias {
    pub zone: String,
    pub owner: String,
    pub target: String,
}

/// One name server of a zone, with its addresses, as the server resolves it for itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameServer {
    pub name: String,
    pub addresses: Vec<std::net::IpAddr>,
}

/// What the wait expects an address to answer, with AA set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    /// A TXT record at `owner` with `value`.
    Txt { owner: String, value: String },
    /// A CNAME at `owner` to `target`.
    Cname { owner: String, target: String },
}

/// How one address answered a probe of the wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probed {
    /// An answer with AA set that holds what the wait expects.
    Passed,
    /// No answer came, for this reason.
    NoAnswer(String),
    /// An answer came that is not the one the wait expects, for this reason.
    Wrong(String),
}

/// What the binary hands a run: the two challenge tables, the channel of DNS-01 records and the
/// publisher. `acme` does not depend on `server`, and the command applier runs in the binary, so
/// those sides come in as the traits of the seam, which the binary implements.
#[derive(Clone)]
pub struct Sinks {
    pub http01: Http01Tokens,
    pub insert_tls_alpn01: Arc<dyn TlsAlpnInsert>,
    pub remove_tls_alpn01: Arc<dyn TlsAlpnRemove>,
    pub place_dns01: Arc<dyn Dns01Place>,
    pub submit_dns01: Arc<dyn Dns01Submit>,
    pub name_servers_dns01: Arc<dyn Dns01NameServers>,
    pub probe_dns01: Arc<dyn Dns01Probe>,
    pub publish: Arc<dyn Publish>,
}

/// An issued certificate on its way to the listeners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuance {
    /// The chain in PEM, leaf first.
    pub chain: Vec<u8>,
    /// The certificate key, PKCS #8 DER.
    pub key: zeroize::Zeroizing<Vec<u8>>,
}

/// How a run ended without a served certificate.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RunError {
    #[error("the authority could not be reached: {0}")]
    Client(#[from] ClientError),
    /// The step and a category, never the text of the authority.
    #[error("{0}")]
    Problem(Problem),
    #[error("the store failed: {0}")]
    Store(#[from] StoreError),
    #[error("the account key could not be made or read: {0}")]
    AccountKey(#[from] JwsError),
    #[error("the certificate key could not be made: {0}")]
    CertificateKey(#[from] DerError),
    #[error("a challenge could not be served: {0}")]
    Challenge(String),
    #[error("the certificate could not be served: {0}")]
    Publish(String),
    #[error("the order took longer than {} minutes", ORDER_TIMEOUT.as_secs() / 60)]
    TimedOut,
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The certificate of this directory serves now.
    Served { serial: String },
    /// The source changed while the order ran, so its certificate was dropped, and nothing serves
    /// from it.
    Stale,
}

/// One run of an order: what it asks for, and where it reads and writes.
///
/// One run at a time uses a store. The renewal task is its only caller, and it runs its orders one
/// after the other. Two runs at the first order of a directory would each make an account key.
pub struct Run<'a> {
    pub client: &'a Client,
    pub store: &'a Store,
    pub sinks: &'a Sinks,
}

impl Run<'_> {
    /// Run one order of `plan` inside [`ORDER_TIMEOUT`]. `generation` is the source generation
    /// the caller read together with the source it built `plan` from, so a change of source after
    /// that read makes the order stale.
    ///
    /// The DNS-01 records that the order submitted are removed after it, whatever its result and
    /// after a timeout too, within [`DNS01_REMOVAL_LIMIT`].
    pub async fn order(&self, generation: u64, plan: Plan) -> Result<Outcome, RunError> {
        self.order_limited(
            generation,
            plan,
            Limits::default(),
            &mut std::collections::HashSet::new(),
        )
        .await
        .outcome
    }

    /// [`Run::order`] within `limits`, which a test makes short, with `warned` as the adds whose
    /// kept line was warned of already, which the task keeps between its turns.
    pub(crate) async fn order_limited(
        &self,
        generation: u64,
        plan: Plan,
        limits: Limits,
        warned: &mut std::collections::HashSet<String>,
    ) -> Ordered {
        let submitted = std::sync::Mutex::new(Pending::default());
        let outcome = match tokio::time::timeout(
            limits.order,
            self.order_within(generation, plan, &submitted),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => Err(RunError::TimedOut),
        };
        let Pending {
            adds,
            running,
            negative_ttl,
            posted,
        } = submitted
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A try of an add that the end of the order left running can still apply, so the removal
        // waits for it, and never races its own add. A try that runs past the wait goes on as a
        // task of its own: the store knows it runs, so its line stays, and the sweep after it ends
        // removes its record.
        let ending = async {
            for running in running {
                // By its id and how it ended, never the message of a panic.
                if let Err(error) = running.await {
                    let ended = ended(&error);
                    tracing::warn!(error = %ended, "a try of the add of a DNS-01 record stopped");
                }
            }
        };
        if tokio::time::timeout(limits.running, ending).await.is_err() {
            tracing::warn!(
                limit = limits.running.as_secs(),
                "a try of the add of a DNS-01 record still runs after its order, and its line \
                 stays until a sweep after the try ends"
            );
        }
        // A deadline of its own, after the wait for the running tries.
        if !adds.is_empty()
            && tokio::time::timeout(limits.removal, self.remove_dns01(&adds, warned))
                .await
                .is_err()
        {
            tracing::warn!(
                limit = limits.removal.as_secs(),
                "the removals of the DNS-01 records of an order took too long, and the lines left \
                 in pki/acme/challenges.toml name the records that may stand"
            );
        }
        // Only a POST to a challenge lets the authority ask for a record. An order that failed
        // before it left no denial in a cache.
        Ordered {
            outcome,
            negative_ttl: negative_ttl.filter(|_| posted),
        }
    }

    async fn order_within(
        &self,
        generation: u64,
        plan: Plan,
        submitted: &std::sync::Mutex<Pending>,
    ) -> Result<Outcome, RunError> {
        let account_key = self.account_key(&plan.directory)?;
        let (certificate_key, key_der) = CertificateKey::generate()?;

        // The guard takes every challenge out when it drops: after the order, on an error, at
        // the timeout, and when the caller drops the run. So no challenge outlives its order.
        let mut served = Served {
            sinks: self.sinks,
            challenges: Vec::new(),
        };
        let issued = self
            .drive(
                &plan,
                &account_key,
                &certificate_key,
                &mut served,
                submitted,
            )
            .await;
        drop(served);
        let issued = issued?;

        let record = AccountRecord {
            directory: plan.directory.clone(),
            account: issued.account.clone(),
            created: unix_now(),
        };
        let known = self
            .store
            .account(&plan.directory)?
            .and_then(|account| account.record)
            .is_some_and(|known| known.account == record.account);
        if !known {
            self.store.save_account(&record)?;
        }

        let order = OrderRecord {
            names: plan.names.clone(),
            directory: plan.directory.clone(),
            order: issued.order.clone(),
            renewal: None,
        };
        let issuance = Issuance {
            chain: issued.chain,
            key: key_der.into(),
        };
        // The write runs under the lock of the slots, and only where the source is unchanged. Its
        // error comes back whole through the publisher.
        let store = self.store;
        let mut written = None;
        let mut write = || {
            let serial = store
                .write_certificate(&issuance.chain, &issuance.key, &order)
                .and_then(|serial| store.make_current(&serial).map(|()| serial))?;
            written = Some(serial);
            Ok(())
        };
        let published = self
            .sinks
            .publish
            .publish(generation, &issuance, &mut write);
        match (published, written) {
            (Ok(true), Some(serial)) => Ok(Outcome::Served { serial }),
            (Ok(true), None) => Err(RunError::Publish(String::from(
                "the publisher served without a write to the store",
            ))),
            (Ok(false), None) => Ok(Outcome::Stale),
            (Ok(false), Some(_)) => Err(RunError::Publish(String::from(
                "the publisher wrote to the store and then served nothing",
            ))),
            (Err(PublishError::Store(error)), _) => Err(RunError::Store(error)),
            (Err(PublishError::Unservable(why)), _) => Err(RunError::Publish(why)),
        }
    }

    /// The account key of `directory`, made and written at the first order.
    fn account_key(&self, directory: &str) -> Result<AccountKey, RunError> {
        if let Some(account) = self.store.account(directory)? {
            return Ok(AccountKey::from_pkcs8(&account.key)?);
        }
        let (key, pkcs8) = AccountKey::generate()?;
        self.store.save_account_key(directory, &pkcs8)?;
        Ok(key)
    }

    /// Drive the order machine to its end. Each challenge it serves is pushed on `served`, so the
    /// caller takes it out whatever happens. The add of each DNS-01 record that went to the
    /// applier is pushed on `submitted`, so the caller removes it whatever happens.
    async fn drive(
        &self,
        plan: &Plan,
        account_key: &AccountKey,
        certificate_key: &CertificateKey,
        served: &mut Served<'_>,
        submitted: &std::sync::Mutex<Pending>,
    ) -> Result<Issued, RunError> {
        let mut order = Order::new(plan.clone(), account_key, certificate_key);
        let mut step = order.start();
        loop {
            // Whether this request is the POST to the challenge of a DNS-01 order.
            let mut posting = false;
            let request = match step {
                Step::Send(request) => request,
                Step::Wait { until, then } => {
                    tokio::time::sleep(until).await;
                    then
                }
                Step::Respond { challenge, then } => {
                    // Pushed before the insert, so a failed insert is still taken out.
                    served.challenges.push((
                        challenge.kind,
                        challenge.name.clone(),
                        challenge.token.clone(),
                    ));
                    match challenge.kind {
                        ChallengeKind::Http01 => self
                            .sinks
                            .http01
                            .insert(&challenge.token, &challenge.key_authorization),
                        ChallengeKind::TlsAlpn01 => {
                            let (certificate, key) = der::challenge_certificate(
                                &challenge.name,
                                &challenge.key_authorization,
                                unix_now(),
                            )
                            .map_err(|error| RunError::Challenge(error.to_string()))?;
                            self.sinks
                                .insert_tls_alpn01
                                .insert(&challenge.name, certificate, key)
                                .map_err(|error| RunError::Challenge(error.to_string()))?;
                        }
                        // The machine gives a DNS-01 challenge through `Step::Publish`. If one came
                        // here, the order ends before the POST that asks for a record that is not
                        // there.
                        ChallengeKind::Dns01 => {
                            return Err(RunError::Challenge(String::from(
                                "a dns-01 challenge goes out with the publish of its order",
                            )));
                        }
                    }
                    then
                }
                // Steps 1 and 2: every record goes in before the first check. Step 3: every name
                // server holds it. Step 4 is the request that `then` holds, the POST to the
                // challenge.
                Step::Publish { challenges, then } => {
                    let published = self.publish_dns01(&challenges, submitted).await?;
                    self.wait_dns01(&published).await?;
                    posting = true;
                    then
                }
                Step::Issued(issued) => return Ok(issued),
                Step::Failed(problem) => return Err(RunError::Problem(problem)),
            };
            let answer = self.client.send(&request).await;
            // A POST that may have left can have made the authority ask for the record.
            if posting
                && answer
                    .as_ref()
                    .err()
                    .is_none_or(|error| !error.never_sent())
            {
                submitted
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .posted = true;
            }
            let answer = answer?;
            step = order.step(&answer);
        }
    }
}

impl Run<'_> {
    /// Steps 1 and 2 for each of `challenges`: place the record, write and sync its line with the
    /// id of its add, and send the add with that id, again where it does not settle. The add goes
    /// on `submitted` before its first try, and each try runs as a task of its own there, so step
    /// 5 waits for it and removes its record, even where the order ends while the try runs. An add
    /// refused at its first try wrote nothing, so its line goes and step 5 leaves it. An add that
    /// never settled, or that a later try refused after one that did not settle, may have applied,
    /// so its line stays for step 5. Either way, the order fails, and its problem says why.
    async fn publish_dns01(
        &self,
        challenges: &[crate::order::Challenge],
        submitted: &std::sync::Mutex<Pending>,
    ) -> Result<Vec<(Dns01Placement, String)>, RunError> {
        let mut published = Vec::new();
        for challenge in challenges {
            let name = &challenge.name;
            let value = crate::order::dns01_record(name, &challenge.key_authorization).value;
            let placed = self.sinks.place_dns01.place(name, &value).map_err(|why| {
                RunError::Challenge(format!("the record of {name} has no place: {why}"))
            })?;
            published.push((placed.clone(), value.clone()));
            let pending = || {
                submitted
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            };
            {
                let mut pending = pending();
                pending.negative_ttl = pending.negative_ttl.max(Some(placed.negative_ttl));
            }
            let add = tadoru_core::acme::acme_id();
            self.store.push_challenge(ChallengeLine {
                name: Some(name.clone()),
                zone: placed.zone.clone(),
                owner: placed.owner.clone(),
                value: value.clone(),
                placement: Some(crate::store::placement_digest(
                    name,
                    &placed.zone,
                    &placed.owner,
                )),
                add: add.as_str().to_owned(),
                removal: None,
            })?;
            let request = Dns01Request {
                id: add.clone(),
                change: Dns01Change::Add {
                    name: name.clone(),
                    value,
                    zone: placed.zone,
                    owner: placed.owner,
                },
            };
            pending().adds.push(add.as_str().to_owned());
            let mut unsettled: Option<String> = None;
            for tried in 0..DNS01_TRIES {
                if tried > 0 {
                    tokio::time::sleep(DNS01_PAUSE).await;
                }
                let (sent, answer) = tokio::sync::oneshot::channel();
                let attempt = self.sinks.submit_dns01.submit(request.clone());
                let runs = self.store.add_runs(add.as_str());
                pending().running.push(tokio::spawn(async move {
                    // Nobody waits for the answer where the order ended, and that is no error.
                    let _ = sent.send(attempt.await);
                    drop(runs);
                }));
                let outcome = answer.await.unwrap_or_else(|_| {
                    AcmeOutcome::Unsettled(String::from("the try of the add stopped"))
                });
                match outcome {
                    AcmeOutcome::Applied | AcmeOutcome::Gone => {
                        unsettled = None;
                        break;
                    }
                    AcmeOutcome::Unsettled(why) => unsettled = Some(why),
                    AcmeOutcome::RefusedRetry(ref why) | AcmeOutcome::RefusedFinal(ref why) => {
                        if unsettled.is_none() {
                            pending().adds.retain(|known| known != add.as_str());
                            if let Err(error) = self.store.drop_challenge(add.as_str()) {
                                tracing::warn!(
                                    %error,
                                    add = add.as_str(),
                                    "the line of a refused DNS-01 record cannot go"
                                );
                            }
                        }
                        // A refusal for now names the zone, its reason and the way out, as the
                        // applier gives it, such as the thaw of a frozen zone or the room of a
                        // full set. The order fails either way.
                        let problem = match outcome {
                            AcmeOutcome::RefusedRetry(_) => "cannot go in now",
                            _ => "was refused",
                        };
                        return Err(RunError::Challenge(format!(
                            "the record of {name} {problem}: {why}"
                        )));
                    }
                }
            }
            if let Some(why) = unsettled {
                return Err(RunError::Challenge(format!(
                    "the record of {name} did not settle after {DNS01_TRIES} tries: {why}"
                )));
            }
        }
        Ok(published)
    }

    /// Step 3: wait until every address of every name server holds what the authority reads, with
    /// AA set. With an alias, the zone of the alias answers the CNAME first, and then the zone of
    /// the record answers the TXT. Each address is asked again every [`DNS01_WAIT_EVERY`] until it
    /// passes, for at most [`DNS01_WAIT_LIMIT`] in all, which bounds each lookup of the name
    /// servers and each probe too. Past it, the order fails with the servers that never passed,
    /// and step 5 removes the records.
    pub(crate) async fn wait_dns01(
        &self,
        records: &[(Dns01Placement, String)],
    ) -> Result<(), RunError> {
        let deadline = tokio::time::Instant::now() + DNS01_WAIT_LIMIT;
        let mut aliases: Vec<(String, Expect)> = Vec::new();
        let mut values: Vec<(String, Expect)> = Vec::new();
        for (placed, value) in records {
            if let Some(alias) = &placed.alias {
                let expect = Expect::Cname {
                    owner: alias.owner.clone(),
                    target: alias.target.clone(),
                };
                if !aliases.contains(&(alias.zone.clone(), expect.clone())) {
                    aliases.push((alias.zone.clone(), expect));
                }
            }
            let expect = Expect::Txt {
                owner: placed.owner.clone(),
                value: value.clone(),
            };
            values.push((placed.zone.clone(), expect));
        }
        for stage in [aliases, values] {
            self.wait_stage(&stage, deadline).await?;
        }
        Ok(())
    }

    /// One stage of the wait: every address of the name servers of each zone of `checks` passes
    /// what that zone expects, before `deadline`.
    async fn wait_stage(
        &self,
        checks: &[(String, Expect)],
        deadline: tokio::time::Instant,
    ) -> Result<(), RunError> {
        let mut waiting = Vec::new();
        let mut servers_of = std::collections::HashMap::new();
        for (zone, expect) in checks {
            if !servers_of.contains_key(zone) {
                let looked_up = tokio::time::timeout_at(
                    deadline,
                    self.sinks.name_servers_dns01.name_servers(zone),
                )
                .await;
                let not_known = |why: String| {
                    RunError::Challenge(format!(
                        "the name servers of zone {zone} are not known: {why}"
                    ))
                };
                let servers = match looked_up {
                    Ok(Ok(servers)) => servers,
                    Ok(Err(why)) => return Err(not_known(why.to_string())),
                    Err(_) => {
                        return Err(not_known(format!(
                            "no answer within the {} minutes of the wait",
                            DNS01_WAIT_LIMIT.as_secs() / 60
                        )));
                    }
                };
                servers_of.insert(zone.clone(), servers);
            }
            for server in &servers_of[zone] {
                for address in &server.addresses {
                    waiting.push((zone.clone(), server.name.clone(), *address, expect.clone()));
                }
            }
        }
        loop {
            let failing: Vec<_> = self
                .probe_round(waiting, deadline)
                .await
                .into_iter()
                .filter(|(.., probed)| *probed != Probed::Passed)
                .collect();
            if failing.is_empty() {
                return Ok(());
            }
            if tokio::time::Instant::now() + DNS01_WAIT_EVERY > deadline {
                return Err(wait_failed(&failing));
            }
            tokio::time::sleep(DNS01_WAIT_EVERY).await;
            waiting = failing
                .into_iter()
                .map(|(zone, server, address, expect, _)| (zone, server, address, expect))
                .collect();
        }
    }

    /// One round of the wait: probe each of `waiting`, [`DNS01_PROBES_AT_ONCE`] at a time, each
    /// until `deadline` at most, and give each with how it answered, in the order of `waiting`. A
    /// probe that is still out at `deadline` gave no answer, and so did one that stopped.
    async fn probe_round(
        &self,
        waiting: Vec<(String, String, std::net::IpAddr, Expect)>,
        deadline: tokio::time::Instant,
    ) -> Vec<(String, String, std::net::IpAddr, Expect, Probed)> {
        let mut answered: Vec<Option<Probed>> = vec![None; waiting.len()];
        let mut running = tokio::task::JoinSet::new();
        let mut index_of = std::collections::HashMap::new();
        let mut next = waiting.iter().enumerate();
        loop {
            while running.len() < DNS01_PROBES_AT_ONCE {
                let Some((index, (_, _, address, expect))) = next.next() else {
                    break;
                };
                let probe = self.sinks.probe_dns01.probe(*address, expect.clone());
                let handle = running.spawn(async move {
                    tokio::time::timeout_at(deadline, probe)
                        .await
                        .unwrap_or_else(|_| {
                            Probed::NoAnswer(String::from("no answer before the limit of the wait"))
                        })
                });
                index_of.insert(handle.id(), index);
            }
            let (id, probed) = match running.join_next_with_id().await {
                Some(Ok((id, probed))) => (id, probed),
                Some(Err(error)) => (
                    error.id(),
                    Probed::NoAnswer(format!("the probe stopped: {}", ended(&error))),
                ),
                None => break,
            };
            if let Some(index) = index_of.remove(&id) {
                answered[index] = Some(probed);
            }
        }
        waiting
            .into_iter()
            .zip(answered)
            .map(|((zone, server, address, expect), probed)| {
                let probed =
                    probed.unwrap_or_else(|| Probed::NoAnswer(String::from("no probe ran")));
                (zone, server, address, expect, probed)
            })
            .collect()
    }

    /// Step 5 for each add of `adds`: remove its record ([`Run::remove_lines`]). Nothing here
    /// changes the result of the order.
    async fn remove_dns01(&self, adds: &[String], warned: &mut std::collections::HashSet<String>) {
        let lines = match self.store.challenges() {
            Ok(lines) => lines,
            Err(error) => {
                tracing::warn!(%error, "the lines of the DNS-01 records cannot be read");
                return;
            }
        };
        let mine: Vec<ChallengeLine> = lines
            .into_iter()
            .filter(|line| adds.contains(&line.add))
            .collect();
        self.remove_lines(&mine, warned).await;
    }

    /// Remove every line of `challenges.toml`, whatever became of its order: the lines that a stop
    /// or a crash left, and the lines whose removal was refused for now. It gives how many lines
    /// stay. The task runs it at its first turn and again every [`crate::task::SWEEP_EVERY`] while
    /// lines stay, before the order of its turn and never during it. It ends within
    /// [`DNS01_REMOVAL_LIMIT`], as step 5 does: a removal that has not settled by then keeps its
    /// line for the next sweep.
    pub async fn sweep_dns01(
        &self,
        warned: &mut std::collections::HashSet<String>,
    ) -> Result<usize, StoreError> {
        self.sweep_dns01_limited(DNS01_REMOVAL_LIMIT, warned).await
    }

    /// [`Run::sweep_dns01`] within `limit`, which a test makes short.
    pub(crate) async fn sweep_dns01_limited(
        &self,
        limit: Duration,
        warned: &mut std::collections::HashSet<String>,
    ) -> Result<usize, StoreError> {
        let lines = self.store.challenges()?;
        if lines.is_empty() {
            return Ok(0);
        }
        match tokio::time::timeout(limit, self.remove_lines(&lines, warned)).await {
            Ok(kept) => Ok(kept),
            Err(_) => {
                tracing::warn!(
                    limit = limit.as_secs(),
                    "the sweep of the DNS-01 records took too long, and the lines left in \
                     pki/acme/challenges.toml wait for the next sweep"
                );
                Ok(self.store.challenges()?.len())
            }
        }
    }

    /// Remove the record of each of `lines`, in rounds: every line is tried once before the pause
    /// of a retry, and then the lines that did not settle are tried again, [`DNS01_TRIES`] rounds
    /// in all. Each try writes a new removal id into its line first, and a line that is gone gets
    /// no try. An applied, gone or final outcome lets the line go, and says so once. A refusal for
    /// now, and a removal that never settled, keep it for a later try, with a warning the first
    /// time for its add, as `warned` remembers, and a debug line after. It gives how many lines
    /// stay.
    pub async fn remove_lines(
        &self,
        lines: &[ChallengeLine],
        warned: &mut std::collections::HashSet<String>,
    ) -> usize {
        // One try for each add in a round, whatever the file holds twice. The line of an add whose
        // try still runs stays, so no removal races its own add.
        let mut seen = std::collections::HashSet::new();
        let mut waiting: Vec<(&ChallengeLine, String)> = Vec::new();
        let mut kept: Vec<(&ChallengeLine, String)> = Vec::new();
        for line in lines {
            if !seen.insert(line.add.as_str()) {
                continue;
            }
            match self.store.add_is_running(&line.add) {
                true => kept.push((line, String::from("a try of its add still runs"))),
                false => waiting.push((line, String::new())),
            }
        }
        for round in 0..DNS01_TRIES {
            if waiting.is_empty() {
                break;
            }
            if round > 0 {
                tokio::time::sleep(DNS01_PAUSE).await;
            }
            let mut again = Vec::new();
            for (line, _) in waiting {
                match self.remove_once(line).await {
                    Removal::Done => {
                        warned.remove(&line.add);
                    }
                    Removal::Kept(why) => kept.push((line, why)),
                    Removal::Again(why) => again.push((line, why)),
                }
            }
            waiting = again;
        }
        kept.extend(waiting);
        for (line, why) in &kept {
            match warned.insert(line.add.clone()) {
                true => tracing::warn!(
                    owner = %line.owner,
                    zone = %line.zone,
                    %why,
                    "a DNS-01 record cannot be removed now, and its line stays for the next try"
                ),
                false => tracing::debug!(
                    owner = %line.owner,
                    zone = %line.zone,
                    %why,
                    "a DNS-01 record still cannot be removed"
                ),
            }
        }
        kept.len()
    }

    /// One try of the removal of the record of `line`.
    async fn remove_once(&self, line: &ChallengeLine) -> Removal {
        let Some(add) = CommandId::new(line.add.as_str()) else {
            return Removal::Kept(String::from("its add id does not read"));
        };
        let removal = tadoru_core::acme::acme_id();
        match self.store.set_removal(&line.add, removal.as_str()) {
            Ok(true) => {}
            // Its line went already, so nothing names a record to remove.
            Ok(false) => return Removal::Done,
            Err(error) => return Removal::Kept(format!("its removal cannot be written: {error}")),
        }
        let request = Dns01Request {
            id: removal,
            change: Dns01Change::Remove {
                zone: line.zone.clone(),
                owner: line.owner.clone(),
                value: line.value.clone(),
                add,
            },
        };
        match self.sinks.submit_dns01.submit(request).await {
            AcmeOutcome::Applied => tracing::info!(
                owner = %line.owner,
                zone = %line.zone,
                "a DNS-01 record is removed, and its line goes"
            ),
            AcmeOutcome::Gone => tracing::info!(
                owner = %line.owner,
                zone = %line.zone,
                "a DNS-01 record is gone already, and its line goes"
            ),
            AcmeOutcome::RefusedFinal(why) => tracing::warn!(
                owner = %line.owner,
                zone = %line.zone,
                %why,
                "a DNS-01 record cannot be removed, and its line goes"
            ),
            AcmeOutcome::RefusedRetry(why) => return Removal::Kept(why),
            AcmeOutcome::Unsettled(why) => return Removal::Again(why),
        }
        match self.store.drop_challenge(&line.add) {
            Ok(()) => Removal::Done,
            Err(error) => Removal::Kept(format!("its line cannot go: {error}")),
        }
    }
}

/// The limits of one order: of the order itself, of the wait for the tries of its adds that still
/// run after it, and of its removals after that wait.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) order: Duration,
    pub(crate) running: Duration,
    pub(crate) removal: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            order: ORDER_TIMEOUT,
            running: DNS01_REMOVAL_LIMIT,
            removal: DNS01_REMOVAL_LIMIT,
        }
    }
}

/// The problem of a wait whose limit passed, with each address that never passed, and the warning
/// that names them. An address that gave no answer can be this server's own address behind a
/// router without NAT loopback, so the words say so, and name `acme_dns01_skip`.
fn wait_failed(failing: &[(String, String, std::net::IpAddr, Expect, Probed)]) -> RunError {
    let mut silent = false;
    let named: Vec<String> = failing
        .iter()
        .map(|(zone, server, address, expect, probed)| {
            let record = match expect {
                Expect::Txt { owner, .. } => format!("the TXT record at {owner}"),
                Expect::Cname { owner, .. } => format!("the CNAME at {owner}"),
            };
            let why = match probed {
                Probed::NoAnswer(why) => {
                    silent = true;
                    format!("no answer: {why}")
                }
                Probed::Wrong(why) => why.clone(),
                Probed::Passed => String::from("passed"),
            };
            format!("{server} at {address} of zone {zone}, for {record}: {why}")
        })
        .collect();
    let mut problem = format!(
        "the name servers did not all hold the record within {} minutes: {}",
        DNS01_WAIT_LIMIT.as_secs() / 60,
        named.join("; ")
    );
    if silent {
        problem.push_str(
            ". An address that gives no answer can be this server's own address behind a router \
             without NAT loopback, which drops a query from inside to its public address. List \
             such an address in acme_dns01_skip to leave it out of the wait",
        );
    }
    tracing::warn!(%problem, "the wait for the name servers of a DNS-01 record failed");
    RunError::Challenge(problem)
}

/// The DNS-01 adds of one order that went to the applier, the tries of them that run as tasks of
/// their own, which step 5 waits for, the longest negative lifetime of the zones placed, and
/// whether the POST to the challenge went.
#[derive(Default)]
struct Pending {
    adds: Vec<String>,
    running: Vec<tokio::task::JoinHandle<()>>,
    negative_ttl: Option<Duration>,
    posted: bool,
}

/// How an order ended, with the longest negative lifetime of the zones that its DNS-01 records
/// were placed in. It is `None` where the order placed no record, or failed before the POST to
/// its challenge.
pub(crate) struct Ordered {
    pub(crate) outcome: Result<Outcome, RunError>,
    pub(crate) negative_ttl: Option<Duration>,
}

/// How one try of a removal ended.
enum Removal {
    /// The record is removed, gone, or can never be, and its line went.
    Done,
    /// The line stays for a later try of the task, for this reason.
    Kept(String),
    /// The removal did not settle, and the next round tries it again.
    Again(String),
}

/// The challenges an order put in their tables. Each comes out when the guard drops.
struct Served<'a> {
    sinks: &'a Sinks,
    /// The kind, the name and the token of each challenge.
    challenges: Vec<(ChallengeKind, String, String)>,
}

impl Drop for Served<'_> {
    fn drop(&mut self) {
        for (kind, name, token) in self.challenges.drain(..) {
            match kind {
                ChallengeKind::Http01 => self.sinks.http01.remove(&token),
                ChallengeKind::TlsAlpn01 => self.sinks.remove_tls_alpn01.remove(&name),
                // Nothing went in, because the order ended at the response.
                ChallengeKind::Dns01 => {}
            }
        }
    }
}

/// Seconds since 1970 by the wall clock.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// A task that ended without its result, by its id and how it ended, and never by the message of a
/// panic, which the panic hook writes to standard error.
fn ended(error: &tokio::task::JoinError) -> tadoru_core::TaskEnded {
    let id = error.id().to_string().parse().unwrap_or_default();
    match error.is_panic() {
        true => tadoru_core::TaskEnded::panicked(id),
        false => tadoru_core::TaskEnded::cancelled(id),
    }
}

#[cfg(test)]
mod tests;
