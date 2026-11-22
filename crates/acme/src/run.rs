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

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use config::command::acme::AcmeOutcome;
use tadoru_core::CommandId;

use crate::client::{Client, ClientError};
use crate::der::{self, CertificateKey, DerError};
use crate::jws::{AccountKey, JwsError};
use crate::order::{ChallengeKind, Issued, Order, Plan, Problem, Step};
use crate::responder::Http01Tokens;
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

/// Puts the TLS-ALPN-01 challenge configuration of a name in the table of the TLS listeners, from a
/// self-signed certificate and its PKCS #8 key in DER.
pub type TlsAlpnInsert = Arc<dyn Fn(&str, Vec<u8>, Vec<u8>) -> Result<(), String> + Send + Sync>;

/// Takes the TLS-ALPN-01 challenge configuration of a name out of the table. It cannot fail, so
/// a challenge never stays served after its order.
pub type TlsAlpnRemove = Arc<dyn Fn(&str) + Send + Sync>;

/// Serves an issued certificate where the source is still the one of `generation`. It runs the
/// write to the store under the lock of the slots, and answers whether it served. Where the source
/// changed, it calls nothing, so a stale order writes no certificate and no `current` to
/// `pki/acme/`. The account key and the account record are written before, because the account
/// exists at the authority whatever the source.
///
/// An error comes before the write, or is the error of the write. After a write that succeeds,
/// the publish cannot fail, so `current` never names a certificate the listeners do not serve.
pub type Publish = Arc<
    dyn Fn(u64, &Issuance, &mut dyn FnMut() -> Result<(), String>) -> Result<bool, String>
        + Send
        + Sync,
>;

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

/// Submits one try of a change of a record to the command applier, and answers how it ended, as
/// `config` types it. The applier syncs a ledger and a journal, so the binary runs it on
/// a blocking thread, and the future waits for it.
pub type Dns01Submit =
    Arc<dyn Fn(Dns01Request) -> Pin<Box<dyn Future<Output = AcmeOutcome> + Send>> + Send + Sync>;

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

/// Gives the name servers of the zone of this id, from the NS set at its apex, each with the
/// addresses that the wait asks. The binary leaves out the addresses of `acme_dns01_skip`.
pub type Dns01NameServers = Arc<
    dyn Fn(&str) -> Pin<Box<dyn Future<Output = Result<Vec<NameServer>, String>> + Send>>
        + Send
        + Sync,
>;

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

/// Asks one address what the wait expects, with RD clear, and says how it answered.
pub type Dns01Probe = Arc<
    dyn Fn(std::net::IpAddr, Expect) -> Pin<Box<dyn Future<Output = Probed> + Send>> + Send + Sync,
>;

/// Places the record of the name of `acme_names` with the value, from the configuration that
/// runs, as the preflight places it, or says why it cannot go anywhere. The task writes the place
/// into the line of the challenge before the add.
pub type Dns01Place = Arc<dyn Fn(&str, &str) -> Result<Dns01Placement, String> + Send + Sync>;

/// What the binary hands a run: the two challenge tables, the channel of DNS-01 records and the
/// publisher. `acme` does not depend on `server`, and the command applier runs in the binary, so
/// those sides come in as closures.
#[derive(Clone)]
pub struct Sinks {
    pub http01: Http01Tokens,
    pub insert_tls_alpn01: TlsAlpnInsert,
    pub remove_tls_alpn01: TlsAlpnRemove,
    pub place_dns01: Dns01Place,
    pub submit_dns01: Dns01Submit,
    pub name_servers_dns01: Dns01NameServers,
    pub probe_dns01: Dns01Probe,
    pub publish: Publish,
}

/// An issued certificate on its way to the listeners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuance {
    /// The chain in PEM, leaf first.
    pub chain: Vec<u8>,
    /// The certificate key, PKCS #8 DER.
    pub key: Vec<u8>,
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
            key: key_der,
        };
        // The write runs under the lock of the slots, and only where the source is unchanged. The
        // error of the store is kept whole beside the text the publisher takes.
        let store = self.store;
        let mut written = None;
        let mut failed = None;
        let mut write = || {
            let serial = store
                .write_certificate(&issuance.chain, &issuance.key, &order)
                .and_then(|serial| store.make_current(&serial).map(|()| serial));
            match serial {
                Ok(serial) => {
                    written = Some(serial);
                    Ok(())
                }
                Err(error) => {
                    let text = error.to_string();
                    failed = Some(error);
                    Err(text)
                }
            }
        };
        let published = (self.sinks.publish)(generation, &issuance, &mut write);
        match (published, written, failed) {
            (Ok(true), Some(serial), _) => Ok(Outcome::Served { serial }),
            (Ok(true), None, _) => Err(RunError::Publish(String::from(
                "the publisher served without a write to the store",
            ))),
            (Ok(false), None, _) => Ok(Outcome::Stale),
            (Ok(false), Some(_), _) => Err(RunError::Publish(String::from(
                "the publisher wrote to the store and then served nothing",
            ))),
            (Err(_), _, Some(error)) => Err(RunError::Store(error)),
            (Err(error), _, None) => Err(RunError::Publish(error)),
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
                            (self.sinks.insert_tls_alpn01)(&challenge.name, certificate, key)
                                .map_err(RunError::Challenge)?;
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
            let placed = (self.sinks.place_dns01)(name, &value).map_err(|why| {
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
            let add = config::command::acme::acme_id();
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
                let attempt = (self.sinks.submit_dns01)(request.clone());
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
                let looked_up =
                    tokio::time::timeout_at(deadline, (self.sinks.name_servers_dns01)(zone))
                        .await
                        .unwrap_or_else(|_| {
                            Err(format!(
                                "no answer within the {} minutes of the wait",
                                DNS01_WAIT_LIMIT.as_secs() / 60
                            ))
                        });
                let servers = looked_up.map_err(|why| {
                    RunError::Challenge(format!(
                        "the name servers of zone {zone} are not known: {why}"
                    ))
                })?;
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
                let probe = (self.sinks.probe_dns01)(*address, expect.clone());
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
        let removal = config::command::acme::acme_id();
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
        match (self.sinks.submit_dns01)(request).await {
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
                ChallengeKind::TlsAlpn01 => (self.sinks.remove_tls_alpn01)(&name),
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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::testing::{
        Authority, Dns01Fake, Seen, answers, canned, dns01_answers, dns01_fixture, fixture, hook,
        issue, plan, started,
    };
    use serde_json::json;
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;

    /// A whole HTTP-01 order: the token is in the table when the authority is asked to check it,
    /// and gone after. The certificate is written, made current, and published, and the account
    /// record is written.
    #[tokio::test]
    async fn an_http01_order_serves_its_certificate() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = answers(&authority, "http-01");
        let fixture = fixture();
        let tokens = fixture.sinks.http01.clone();
        let present = Arc::new(Mutex::new(None));
        let seen_present = Arc::clone(&present);
        hook(&authority, move |seen| {
            if seen.path == "/chall/1" {
                *seen_present.lock().unwrap() = tokens.get("tok_1");
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let client = authority.client();
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let outcome = run
            .order(started(&fixture), plan(&authority, ChallengeKind::Http01))
            .await
            .unwrap();
        let Outcome::Served { serial } = outcome else {
            panic!("the order did not serve: {outcome:?}");
        };
        assert!(
            present
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|key| key.starts_with("tok_1."))
        );
        assert_eq!(
            fixture.sinks.http01.get("tok_1"),
            None,
            "the token outlived its order"
        );
        assert_eq!(store.current().unwrap().unwrap().serial, serial);
        assert_eq!(fixture.published.lock().unwrap().len(), 1);
        let account = store.account(&authority.url("/dir")).unwrap().unwrap();
        assert_eq!(account.record.unwrap().account, authority.url("/acct/1"));
    }

    /// A whole TLS-ALPN-01 order: the challenge configuration of the name goes in before the check
    /// and comes out after.
    #[tokio::test]
    async fn a_tls_alpn01_order_puts_its_challenge_in_and_out() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = answers(&authority, "tls-alpn-01");
        hook(&authority, |_| {});
        let fixture = fixture();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let client = authority.client();
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let outcome = run
            .order(
                started(&fixture),
                plan(&authority, ChallengeKind::TlsAlpn01),
            )
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Served { .. }), "{outcome:?}");
        assert_eq!(
            *fixture.tls_alpn01.lock().unwrap(),
            [
                ("dns.example.net".to_owned(), true),
                ("dns.example.net".to_owned(), false)
            ]
        );
    }

    /// The plan of the DNS-01 tests: `example.net` and its wildcard.
    fn dns01_plan(authority: &Authority) -> Plan {
        let mut planned = plan(authority, ChallengeKind::Dns01);
        planned.names = vec!["example.net".to_owned(), "*.example.net".to_owned()];
        planned
    }

    /// Run a DNS-01 order against `authority` with the applier of `fake`, and give its result. The
    /// hook issues the chain of both names at finalize, and `at_check` runs at the first check.
    async fn dns01_order(
        authority: &Authority,
        fixture: &crate::testing::Fixture,
        store: &Store,
        at_check: impl Fn() + Send + 'static,
    ) -> Result<Outcome, RunError> {
        let answers = Arc::clone(&authority.answers);
        *authority.on_request.lock().unwrap() = Some(Box::new(move |seen: &Seen| {
            if seen.path == "/chall/1" {
                at_check();
            }
            if seen.path.ends_with("/finalize") {
                let chain = issue(seen, &["example.net", "*.example.net"]);
                if let Some(last) = answers.lock().unwrap().last_mut() {
                    last.body = chain;
                }
            }
        }));
        let client = authority.client();
        let run = Run {
            client: &client,
            store,
            sinks: &fixture.sinks,
        };
        run.order(started(fixture), dns01_plan(authority)).await
    }

    /// The kind and the id of each request of the fake, with whether its line held it.
    fn kinds(fake: &Mutex<Dns01Fake>) -> Vec<(&'static str, bool)> {
        fake.lock()
            .unwrap()
            .requests
            .iter()
            .map(|(request, lined)| match request.change {
                Dns01Change::Add { .. } => ("add", *lined),
                Dns01Change::Remove { .. } => ("remove", *lined),
            })
            .collect()
    }

    /// A whole DNS-01 order of a name and its wildcard: the line of each record is written and
    /// synced before its add, both records stand at the first check, at one owner with a value
    /// each, and after the order each removal went with its id in its line. The certificate
    /// serves, and no record and no line are left.
    #[tokio::test]
    async fn a_dns01_order_adds_every_record_before_the_check_and_removes_it_after() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let at_check = Arc::new(Mutex::new(Vec::new()));
        let probed = Arc::new(Mutex::new(0));
        let (seen, standing, counted) = (
            Arc::clone(&at_check),
            Arc::clone(&fake),
            Arc::clone(&probed),
        );
        let outcome = dns01_order(&authority, &fixture, &store, move || {
            let fake = standing.lock().unwrap();
            *seen.lock().unwrap() = fake.records.clone();
            *counted.lock().unwrap() = fake.probes.len();
        })
        .await
        .unwrap();
        assert!(matches!(outcome, Outcome::Served { .. }), "{outcome:?}");
        let standing = at_check.lock().unwrap().clone();
        assert_eq!(standing.len(), 2, "{standing:?}");
        assert!(
            standing
                .iter()
                .all(|(owner, _)| owner == "_acme-challenge.example.net.")
        );
        assert_ne!(standing[0].1, standing[1].1, "a value each");
        assert_eq!(
            *probed.lock().unwrap(),
            2,
            "the wait asked for both before the check"
        );
        assert_eq!(
            kinds(&fake),
            [
                ("add", true),
                ("add", true),
                ("remove", true),
                ("remove", true)
            ]
        );
        assert!(fake.lock().unwrap().records.is_empty());
        assert!(store.challenges().unwrap().is_empty());
    }

    /// A refused add fails the order with its reason, such as the freeze of its zone, and its line
    /// goes, because it wrote nothing. The add before it went to the applier, so its line and its
    /// record go after the order: step 5 removes the one line that holds a submitted add.
    #[tokio::test]
    async fn a_refused_add_fails_the_order_and_names_why() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let frozen = "zone example-net is frozen since the freeze at serial 7";
        fake.lock().unwrap().script.extend([
            AcmeOutcome::Applied,
            AcmeOutcome::RefusedRetry(frozen.to_owned()),
        ]);
        let error = dns01_order(&authority, &fixture, &store, || {})
            .await
            .expect_err("a refused add fails the order");
        // A refusal for now says that the record cannot go in now, and keeps the reason of the
        // applier, which names the zone and the way out.
        assert!(
            matches!(&error, RunError::Challenge(why)
                if why.contains("the record of *.example.net cannot go in now")
                    && why.contains(frozen)),
            "{error:?}"
        );
        assert_eq!(
            kinds(&fake),
            [("add", true), ("add", true), ("remove", true)]
        );
        assert!(store.challenges().unwrap().is_empty());
        assert!(
            !authority
                .seen()
                .iter()
                .any(|seen| seen.path.starts_with("/chall/")),
            "no check was asked for"
        );
    }

    /// An add that stays unsettled goes again with the same id, and after its last try the order
    /// fails. Its line stays through the order, because the add may have applied, and step 5
    /// removes it like the line of an applied add: two lines, two removals.
    #[tokio::test]
    async fn an_unsettled_add_goes_again_and_is_removed_after() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let unsettled = || AcmeOutcome::Unsettled(String::from("no answer"));
        fake.lock().unwrap().script.extend([
            AcmeOutcome::Applied,
            unsettled(),
            unsettled(),
            unsettled(),
        ]);
        let error = dns01_order(&authority, &fixture, &store, || {})
            .await
            .expect_err("an add that never settled fails the order");
        assert!(
            matches!(&error, RunError::Challenge(why) if why.contains("did not settle")),
            "{error:?}"
        );
        let requests = fake.lock().unwrap().requests.clone();
        let ids: Vec<&str> = requests[1..DNS01_TRIES + 1]
            .iter()
            .map(|(request, _)| request.id.as_str())
            .collect();
        assert!(ids.iter().all(|id| *id == ids[0]), "the same id: {ids:?}");
        assert_eq!(
            kinds(&fake),
            [
                ("add", true),
                ("add", true),
                ("add", true),
                ("add", true),
                ("remove", true),
                ("remove", true)
            ]
        );
        assert!(store.challenges().unwrap().is_empty());
    }

    /// The records go after a check that fails too. Every line is tried once before a retry. A
    /// removal that does not settle goes again in the next round with a new id, written into its
    /// line first. A removal refused for now keeps its line, for the next try of the task.
    #[tokio::test]
    async fn the_records_go_after_a_failed_check_and_a_refused_removal_keeps_its_line() {
        let authority = Authority::start(Vec::new()).await;
        let mut answered = dns01_answers(&authority);
        // The first check is answered with a problem, so the order fails there.
        answered[6] = canned(
            403,
            json!({ "type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT" }),
        );
        *authority.answers.lock().unwrap() = answered;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        fake.lock().unwrap().script.extend([
            AcmeOutcome::Applied,
            AcmeOutcome::Applied,
            // The first round: the removal of the name does not settle, and the one of the
            // wildcard is refused for now. The second round removes the name.
            AcmeOutcome::Unsettled(String::from("no answer")),
            AcmeOutcome::RefusedRetry(String::from("zone example-net is frozen")),
            AcmeOutcome::Applied,
        ]);
        dns01_order(&authority, &fixture, &store, || {})
            .await
            .expect_err("the check failed");
        let requests = fake.lock().unwrap().requests.clone();
        assert_eq!(
            kinds(&fake),
            [
                ("add", true),
                ("add", true),
                ("remove", true),
                ("remove", true),
                ("remove", true)
            ]
        );
        assert_ne!(requests[2].0.id, requests[4].0.id, "a new id for each try");
        let left = store.challenges().unwrap();
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0].removal.as_deref(), Some(requests[3].0.id.as_str()));
        assert_eq!(left[0].name.as_deref(), Some("*.example.net"));
        assert_eq!(
            left[0].placement.as_deref(),
            Some(
                crate::store::placement_digest(
                    "*.example.net",
                    "example-net",
                    "_acme-challenge.example.net."
                )
                .as_str()
            )
        );
    }

    /// An add that a later try refuses after a try that did not settle may have applied, so its
    /// line stays, the order fails with the refusal, and step 5 removes its record: three tries
    /// of adds, two removals.
    #[tokio::test]
    async fn an_add_refused_after_an_unsettled_try_keeps_its_line() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        fake.lock().unwrap().script.extend([
            AcmeOutcome::Applied,
            AcmeOutcome::Unsettled(String::from("no answer")),
            AcmeOutcome::RefusedFinal(String::from("the name now places elsewhere")),
        ]);
        let error = dns01_order(&authority, &fixture, &store, || {})
            .await
            .expect_err("a refused add fails the order");
        assert!(
            matches!(&error, RunError::Challenge(why) if why.contains("places elsewhere")),
            "{error:?}"
        );
        assert_eq!(
            kinds(&fake),
            [
                ("add", true),
                ("add", true),
                ("add", true),
                ("remove", true),
                ("remove", true)
            ]
        );
        assert!(store.challenges().unwrap().is_empty());
    }

    /// A refused add whose line cannot go says so in the log, and the order still fails with the
    /// refusal, not with the failure of the store.
    #[tokio::test]
    async fn a_line_that_cannot_go_still_names_the_refusal() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let frozen = "zone example-net is frozen since the freeze at serial 7";
        {
            let mut fake = fake.lock().unwrap();
            fake.script.extend([
                AcmeOutcome::Applied,
                AcmeOutcome::RefusedRetry(frozen.to_owned()),
            ]);
            fake.break_lines_at = Some(1);
        }
        let error = dns01_order(&authority, &fixture, &store, || {})
            .await
            .expect_err("a refused add fails the order");
        assert!(
            matches!(&error, RunError::Challenge(why) if why.contains(frozen)),
            "{error:?}"
        );
    }

    /// An add whose try runs past the end of the order is removed after it lands, and never before:
    /// the order times out while the second add stalls, step 5 waits for that try, and then removes
    /// both records.
    #[tokio::test]
    async fn a_stalled_add_is_removed_after_it_lands() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        fake.lock()
            .unwrap()
            .delays
            .extend([Duration::ZERO, Duration::from_secs(3)]);
        let client = authority.client();
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let error = run
            .order_limited(
                started(&fixture),
                dns01_plan(&authority),
                Limits {
                    order: Duration::from_secs(2),
                    ..Limits::default()
                },
                &mut std::collections::HashSet::new(),
            )
            .await
            .outcome
            .expect_err("the order timed out");
        assert_eq!(error, RunError::TimedOut);
        // Past the end of the stalled try, so a try that the order left behind has landed.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            kinds(&fake),
            [
                ("add", true),
                ("add", true),
                ("remove", true),
                ("remove", true)
            ]
        );
        assert!(
            fake.lock().unwrap().records.is_empty(),
            "a record outlived its order"
        );
        assert!(store.challenges().unwrap().is_empty());
    }

    /// Wait until no try of the add of a line in `store` runs, for 30 seconds at most, so a loaded
    /// machine does not end the try after the test looked.
    async fn tries_end(store: &Store) {
        let running = || {
            store
                .challenges()
                .unwrap()
                .iter()
                .any(|line| store.add_is_running(&line.add))
        };
        let started = tokio::time::Instant::now();
        while running() {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "a try never ended"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// A try of an add that runs past the wait for it after its order goes on as a task of its own:
    /// its line stays, a sweep while it runs leaves it alone, and the sweep after it ends removes
    /// its record. The other record goes after the order.
    #[tokio::test]
    async fn a_try_past_its_order_is_kept_and_swept_after_it_ends() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        fake.lock()
            .unwrap()
            .delays
            .extend([Duration::ZERO, Duration::from_secs(4)]);
        let client = authority.client();
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let limits = Limits {
            order: Duration::from_secs(2),
            running: Duration::from_secs(1),
            removal: Duration::from_secs(5),
        };
        let mut warned = std::collections::HashSet::new();
        let error = run
            .order_limited(
                started(&fixture),
                dns01_plan(&authority),
                limits,
                &mut warned,
            )
            .await
            .outcome
            .expect_err("the order timed out");
        assert_eq!(error, RunError::TimedOut);
        let left = store.challenges().unwrap();
        assert_eq!(left.len(), 1, "the line of the running try stays: {left:?}");
        let requests = || fake.lock().unwrap().requests.len();
        let before = requests();
        assert_eq!(run.sweep_dns01(&mut warned).await.unwrap(), 1);
        assert_eq!(requests(), before, "a sweep took the line of a running try");
        tries_end(&store).await;
        assert_eq!(run.sweep_dns01(&mut warned).await.unwrap(), 0);
        assert!(
            fake.lock().unwrap().records.is_empty(),
            "a record outlived its order"
        );
        assert!(store.challenges().unwrap().is_empty());
    }

    /// An order that its task drops while a try of an add runs leaves that try running: the sweep
    /// removes the other record at once, leaves the line of the running try, and removes its record
    /// once it ends.
    #[tokio::test]
    async fn a_cancelled_order_leaves_its_running_try_to_the_sweep() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        fake.lock()
            .unwrap()
            .delays
            .extend([Duration::ZERO, Duration::from_secs(3)]);
        let client = authority.client();
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        tokio::select! {
            _ = run.order(started(&fixture), dns01_plan(&authority)) => {
                panic!("the order ended before its cancel");
            }
            () = tokio::time::sleep(Duration::from_millis(1500)) => {}
        }
        let mut warned = std::collections::HashSet::new();
        assert_eq!(run.sweep_dns01(&mut warned).await.unwrap(), 1);
        assert_eq!(store.challenges().unwrap().len(), 1);
        tries_end(&store).await;
        assert_eq!(run.sweep_dns01(&mut warned).await.unwrap(), 0);
        assert!(
            fake.lock().unwrap().records.is_empty(),
            "a record outlived its order"
        );
    }

    /// The removals get their own deadline after the wait for a slow add: both records go, though
    /// the wait took longer than the removals may. The clock stops at the slow add, the last
    /// exchange with the authority, so the order, the wait and the removals run on paused time and
    /// a busy machine does not move their limits.
    #[tokio::test(flavor = "current_thread")]
    async fn the_removals_get_their_own_deadline_after_a_slow_add() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        {
            let mut fake = fake.lock().unwrap();
            fake.delays.extend([
                Duration::ZERO,
                Duration::from_secs(2),
                Duration::from_millis(600),
                Duration::from_millis(600),
            ]);
            fake.pause_at = Some(1);
        }
        let client = authority.client();
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let limits = Limits {
            order: Duration::from_secs(1),
            running: Duration::from_secs(5),
            removal: Duration::from_secs(2),
        };
        run.order_limited(
            started(&fixture),
            dns01_plan(&authority),
            limits,
            &mut std::collections::HashSet::new(),
        )
        .await
        .outcome
        .expect_err("the order timed out");
        assert!(fake.lock().unwrap().records.is_empty());
        assert!(store.challenges().unwrap().is_empty());
    }

    /// One add takes one try in a round, whatever the file holds twice, and is counted once.
    #[tokio::test]
    async fn an_add_named_twice_takes_one_try() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let line = ChallengeLine {
            name: None,
            zone: String::from("example-net"),
            owner: String::from("_acme-challenge.example.net."),
            value: String::from("value"),
            placement: None,
            add: String::from("acme:twice"),
            removal: None,
        };
        store
            .write_challenges(&[line.clone(), line.clone()])
            .unwrap();
        fake.lock()
            .unwrap()
            .script
            .push_back(AcmeOutcome::RefusedRetry(String::from("frozen")));
        let client = Client::new(
            tokio_rustls::rustls::RootCertStore::empty(),
            "test",
            crate::client::Way::direct(),
        );
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let kept = run
            .remove_lines(&[line.clone(), line], &mut std::collections::HashSet::new())
            .await;
        assert_eq!(kept, 1);
        assert_eq!(fake.lock().unwrap().requests.len(), 1);
    }

    /// A removal refused for good drops its line, with a warning.
    #[tokio::test(flavor = "current_thread")]
    async fn a_removal_refused_for_good_warns() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let line = ChallengeLine {
            name: None,
            zone: String::from("gone-zone"),
            owner: String::from("_acme-challenge.example.net."),
            value: String::from("value"),
            placement: None,
            add: String::from("acme:final"),
            removal: None,
        };
        store.write_challenges(std::slice::from_ref(&line)).unwrap();
        fake.lock()
            .unwrap()
            .script
            .push_back(AcmeOutcome::RefusedFinal(String::from(
                "zone gone-zone is gone",
            )));
        let client = Client::new(
            tokio_rustls::rustls::RootCertStore::empty(),
            "test",
            crate::client::Way::direct(),
        );
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let (guard, log) = crate::testing::captured();
        let kept = run
            .remove_lines(&[line], &mut std::collections::HashSet::new())
            .await;
        drop(guard);
        assert_eq!(kept, 0);
        let said = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        assert!(
            said.lines().any(|line| line.contains("WARN")
                && line.contains("cannot be removed, and its line goes")),
            "{said}"
        );
    }

    /// Step 5 tries every line once before the pause of a retry: with 100 lines whose removals each
    /// take half a second and never settle, each line gets a try inside the limit of the removals.
    /// A line that is gone from the file gets none.
    #[tokio::test(start_paused = true)]
    async fn every_line_gets_a_removal_try_before_any_pause() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let lines: Vec<ChallengeLine> = (0..100)
            .map(|at| ChallengeLine {
                name: Some(format!("n{at}.example.net")),
                zone: String::from("example-net"),
                owner: format!("_acme-challenge.n{at}.example.net."),
                value: format!("value-{at}"),
                placement: None,
                add: format!("acme:add-{at}"),
                removal: None,
            })
            .collect();
        store.write_challenges(&lines).unwrap();
        let mut gone = lines[0].clone();
        gone.add = String::from("acme:no-line");
        {
            let mut fake = fake.lock().unwrap();
            for _ in 0..400 {
                fake.script
                    .push_back(AcmeOutcome::Unsettled(String::from("no answer")));
                fake.delays.push_back(Duration::from_millis(500));
            }
        }
        let client = Client::new(
            tokio_rustls::rustls::RootCertStore::empty(),
            "test",
            crate::client::Way::direct(),
        );
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let mut every = lines.clone();
        every.push(gone);
        let mut warned = std::collections::HashSet::new();
        let _ =
            tokio::time::timeout(DNS01_REMOVAL_LIMIT, run.remove_lines(&every, &mut warned)).await;
        let requests = fake.lock().unwrap().requests.clone();
        for line in &lines {
            assert!(
                requests.iter().any(|(request, lined)| *lined
                    && matches!(&request.change, Dns01Change::Remove { add, .. } if add.as_str() == line.add)),
                "{} got no try",
                line.add
            );
        }
        assert!(
            !requests.iter().any(|(request, _)| matches!(
                &request.change,
                Dns01Change::Remove { add, .. } if add.as_str() == "acme:no-line"
            )),
            "a removal went without its line"
        );
    }

    /// A run over the fake applier and its fake name servers, for the tests of the wait.
    fn waiting_run<'a>(
        client: &'a Client,
        store: &'a Store,
        fixture: &'a crate::testing::Fixture,
    ) -> Run<'a> {
        Run {
            client,
            store,
            sinks: &fixture.sinks,
        }
    }

    /// The records of a name and its wildcard at one owner, as the publish leaves them.
    fn published(alias: Option<Dns01Alias>) -> Vec<(Dns01Placement, String)> {
        let owner = alias.as_ref().map_or_else(
            || String::from("_acme-challenge.example.net."),
            |alias| alias.target.clone(),
        );
        ["value-1", "value-2"]
            .iter()
            .map(|value| {
                let placed = Dns01Placement {
                    zone: String::from("example-net"),
                    owner: owner.clone(),
                    alias: alias.clone(),
                    negative_ttl: Duration::from_secs(300),
                };
                (placed, (*value).to_owned())
            })
            .collect()
    }

    /// The alias of the tests: a CNAME at `_acme-challenge.example.net` in `alias-zone`, whose
    /// target holds the record.
    fn alias() -> Dns01Alias {
        Dns01Alias {
            zone: String::from("alias-zone"),
            owner: String::from("_acme-challenge.example.net."),
            target: String::from("_acme-challenge.challenges.example.org."),
        }
    }

    /// The wait of a zone whose only name server answers passes on the first query of each record,
    /// with no pause, and the order then asks for the first check.
    #[tokio::test(start_paused = true)]
    async fn the_wait_passes_on_the_first_query() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let client = Client::new(
            tokio_rustls::rustls::RootCertStore::empty(),
            "test",
            crate::client::Way::direct(),
        );
        let started = tokio::time::Instant::now();
        waiting_run(&client, &store, &fixture)
            .wait_dns01(&published(None))
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO, "no pause");
        let probes = fake.lock().unwrap().probes.clone();
        let values: Vec<&Expect> = probes.iter().map(|(_, expect)| expect).collect();
        assert_eq!(
            values,
            [
                &Expect::Txt {
                    owner: String::from("_acme-challenge.example.net."),
                    value: String::from("value-1")
                },
                &Expect::Txt {
                    owner: String::from("_acme-challenge.example.net."),
                    value: String::from("value-2")
                }
            ]
        );
    }

    /// Slow probes run side by side, and a probe that never ends is cut at the limit of the wait:
    /// the wait fails within its limit, with the words of NAT loopback, rather than at the timeout
    /// of the order. Forty addresses at 20 seconds each would take a round of 800 seconds alone.
    #[tokio::test(start_paused = true)]
    async fn slow_probes_end_the_wait_at_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let addresses: Vec<std::net::IpAddr> = (1..=40)
            .map(|last| std::net::IpAddr::from([192, 0, 2, last]))
            .collect();
        {
            let mut fake = fake.lock().unwrap();
            let server = NameServer {
                name: String::from("ns.example.net."),
                addresses: addresses.clone(),
            };
            fake.servers
                .insert(String::from("example-net"), vec![server]);
            for address in &addresses[1..] {
                fake.probe_delays.insert(*address, Duration::from_secs(20));
            }
            fake.probe_delays
                .insert(addresses[0], Duration::from_secs(86_400));
        }
        let client = Client::new(
            tokio_rustls::rustls::RootCertStore::empty(),
            "test",
            crate::client::Way::direct(),
        );
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let started = tokio::time::Instant::now();
        let error = run
            .wait_dns01(&published(None))
            .await
            .expect_err("a probe that never ends fails the wait");
        assert!(
            started.elapsed() <= DNS01_WAIT_LIMIT,
            "{:?}",
            started.elapsed()
        );
        let RunError::Challenge(why) = error else {
            panic!("{error:?}");
        };
        assert!(why.contains("192.0.2.1 of zone example-net"), "{why}");
        assert!(!why.contains("192.0.2.2 "), "{why}");
        assert!(why.contains("NAT loopback"), "{why}");
    }

    /// A lookup of the name servers that never ends fails the wait at its limit.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_of_the_name_servers_that_never_ends_fails_the_wait_at_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        fake.lock().unwrap().servers_delay = Some(Duration::from_secs(86_400));
        let client = Client::new(
            tokio_rustls::rustls::RootCertStore::empty(),
            "test",
            crate::client::Way::direct(),
        );
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let started = tokio::time::Instant::now();
        let error = run
            .wait_dns01(&published(None))
            .await
            .expect_err("a lookup that never ends fails the wait");
        assert!(
            started.elapsed() <= DNS01_WAIT_LIMIT,
            "{:?}",
            started.elapsed()
        );
        let RunError::Challenge(why) = error else {
            panic!("{error:?}");
        };
        assert!(why.contains("are not known"), "{why}");
    }

    /// With an alias, the name servers of the zone of the alias answer the CNAME first, and only
    /// then do the servers of the zone of the record answer the TXT. A lagging server of the zone
    /// of the alias fails the wait after its limit, though every server of the zone of the record
    /// would answer, and the problem names it.
    #[tokio::test(start_paused = true)]
    async fn the_alias_is_asked_first_and_a_lagging_server_of_it_fails_the_wait() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let first = std::net::IpAddr::from([192, 0, 2, 1]);
        let lagging = std::net::IpAddr::from([192, 0, 2, 2]);
        fake.lock().unwrap().servers.insert(
            String::from("alias-zone"),
            vec![NameServer {
                name: String::from("ns.alias.test."),
                addresses: vec![first, lagging],
            }],
        );
        let client = Client::new(
            tokio_rustls::rustls::RootCertStore::empty(),
            "test",
            crate::client::Way::direct(),
        );
        let run = waiting_run(&client, &store, &fixture);
        run.wait_dns01(&published(Some(alias()))).await.unwrap();
        let kinds: Vec<(std::net::IpAddr, bool)> = fake
            .lock()
            .unwrap()
            .probes
            .iter()
            .map(|(address, expect)| (*address, matches!(expect, Expect::Cname { .. })))
            .collect();
        let default = std::net::IpAddr::from([192, 0, 2, 53]);
        assert_eq!(
            kinds,
            [
                (first, true),
                (lagging, true),
                (default, false),
                (default, false)
            ]
        );

        fake.lock().unwrap().probes.clear();
        let old = Probed::Wrong(String::from("the CNAME points at the old target"));
        fake.lock()
            .unwrap()
            .answers
            .insert(lagging, std::iter::repeat_n(old, 100).collect());
        let started = tokio::time::Instant::now();
        let error = run
            .wait_dns01(&published(Some(alias())))
            .await
            .expect_err("a lagging server of the alias fails the wait");
        assert!(started.elapsed() <= DNS01_WAIT_LIMIT);
        assert!(started.elapsed() + DNS01_WAIT_EVERY > DNS01_WAIT_LIMIT);
        let RunError::Challenge(why) = error else {
            panic!("{error:?}");
        };
        assert!(
            why.contains("ns.alias.test. at 192.0.2.2 of zone alias-zone"),
            "{why}"
        );
        assert!(
            why.contains("the CNAME at _acme-challenge.example.net."),
            "{why}"
        );
        assert!(!why.contains("NAT loopback"), "an answer came: {why}");
        let probes = fake.lock().unwrap().probes.clone();
        assert!(
            probes
                .iter()
                .all(|(_, expect)| matches!(expect, Expect::Cname { .. })),
            "the TXT was asked before the alias passed"
        );
        assert!(
            probes
                .iter()
                .filter(|(address, _)| *address == first)
                .count()
                == 1,
            "a passed address is asked again"
        );
    }

    /// An address that never answers fails the wait after its limit, about 30 probes later, and the
    /// problem names it, says that it can be NAT loopback, and names acme_dns01_skip.
    #[tokio::test(start_paused = true)]
    async fn a_server_that_never_answers_fails_the_wait_and_names_nat_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (fixture, fake) = dns01_fixture(dir.path());
        let silent = std::net::IpAddr::from([192, 0, 2, 53]);
        let none = Probed::NoAnswer(String::from("no answer in 2 seconds"));
        fake.lock()
            .unwrap()
            .answers
            .insert(silent, std::iter::repeat_n(none, 1000).collect());
        let client = Client::new(
            tokio_rustls::rustls::RootCertStore::empty(),
            "test",
            crate::client::Way::direct(),
        );
        let error = waiting_run(&client, &store, &fixture)
            .wait_dns01(&published(None))
            .await
            .expect_err("a silent server fails the wait");
        let RunError::Challenge(why) = error else {
            panic!("{error:?}");
        };
        for words in [
            "ns.example.net. at 192.0.2.53",
            "can be",
            "NAT loopback",
            "acme_dns01_skip",
        ] {
            assert!(why.contains(words), "{words:?} is not in {why}");
        }
        let probes = fake.lock().unwrap().probes.len();
        let rounds = (DNS01_WAIT_LIMIT.as_secs() / DNS01_WAIT_EVERY.as_secs()) as usize;
        // A round at the start and one at the end of each interval of the limit.
        assert_eq!(probes, 2 * (rounds + 1), "two records each round");
    }

    /// An order held at its finalize step while the source changes, then let finish, is stale: it
    /// publishes nothing, and `current` is never written. The end-to-end form with the four
    /// transports comes with the task that spawns the run in the binary.
    #[tokio::test]
    async fn an_order_whose_source_changed_at_finalize_serves_nothing() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = answers(&authority, "http-01");
        let fixture = fixture();
        let generation = Arc::clone(&fixture.generation);
        hook(&authority, move |seen| {
            if seen.path.ends_with("/finalize") {
                // A revision changes the source to files while the order is at finalize.
                generation.fetch_add(1, Ordering::SeqCst);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let client = authority.client();
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let outcome = run
            .order(started(&fixture), plan(&authority, ChallengeKind::Http01))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Stale);
        assert_eq!(store.current(), Ok(None), "a stale order wrote current");
        assert!(
            !dir.path().join("pki/acme/certificates").exists(),
            "a stale order wrote its certificate"
        );
        assert!(fixture.published.lock().unwrap().is_empty());
    }

    /// An order the authority refuses ends with its problem, and still takes its token out.
    #[tokio::test]
    async fn a_refused_order_takes_its_challenge_out() {
        let authority = Authority::start(Vec::new()).await;
        let mut answers = answers(&authority, "http-01");
        answers.truncate(6);
        let mut invalid = canned(
            200,
            json!({
                "status": "invalid",
                "identifier": { "type": "dns", "value": "dns.example.net" },
                "challenges": [{
                    "type": "http-01", "url": authority.url("/chall/1"), "token": "tok_1",
                    "error": { "type": "urn:ietf:params:acme:error:connection", "detail": "port 80" },
                }],
            }),
        );
        invalid.headers.push(("x-test", String::from("invalid")));
        answers.push(invalid);
        *authority.answers.lock().unwrap() = answers;
        let fixture = fixture();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let client = authority.client();
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let refused = run
            .order(started(&fixture), plan(&authority, ChallengeKind::Http01))
            .await;
        let Err(RunError::Problem(problem)) = refused else {
            panic!("the refusal was lost: {refused:?}");
        };
        assert_eq!(
            problem.kind(),
            Some("urn:ietf:params:acme:error:connection")
        );
        assert_eq!(
            fixture.sinks.http01.get("tok_1"),
            None,
            "the token outlived its order"
        );
    }

    /// An order dropped while it waits, as the timeout or a stopping server drops it, still takes
    /// its challenge out.
    #[tokio::test]
    async fn a_dropped_order_takes_its_challenge_out() {
        let authority = Authority::start(Vec::new()).await;
        let mut answers = answers(&authority, "http-01");
        answers.truncate(6);
        answers[5] = canned(200, json!({ "status": "processing" })).with("retry-after", "3600");
        *authority.answers.lock().unwrap() = answers;
        let fixture = fixture();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let client = authority.client();
        let run = Run {
            client: &client,
            store: &store,
            sinks: &fixture.sinks,
        };
        let tokens = fixture.sinks.http01.clone();
        let mut order =
            Box::pin(run.order(started(&fixture), plan(&authority, ChallengeKind::Http01)));
        // Poll until the token is in its table, then drop the order in its wait.
        let present = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                tokio::select! {
                    outcome = &mut order => panic!("the order ended: {outcome:?}"),
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
                if tokens.get("tok_1").is_some() {
                    break;
                }
            }
        })
        .await;
        assert!(present.is_ok(), "the token never went in");
        drop(order);
        assert_eq!(tokens.get("tok_1"), None, "the token outlived its order");
    }
}
