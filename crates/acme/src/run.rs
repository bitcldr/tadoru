//! One ACME order from start to end: the account key, the order machine driven through the client,
//! the challenges put in their tables and taken out after, the certificate written to the store, and
//! the publish under the source generation (`08-encrypted-transports/06-acme.md`).
//!
//! The renewal task decides when an order runs. This file runs one.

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
use crate::store::{AccountRecord, OrderRecord, Store, StoreError};

/// How long one whole order can take. Past it, the order fails, and the next attempt starts over.
pub const ORDER_TIMEOUT: Duration = Duration::from_secs(10 * 60);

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
/// from the live configuration (ADR-082).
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
/// `config` types it (ADR-082). The applier syncs a ledger and a journal, so the binary runs it on
/// a blocking thread, and the future waits for it.
pub type Dns01Submit =
    Arc<dyn Fn(Dns01Request) -> Pin<Box<dyn Future<Output = AcmeOutcome> + Send>> + Send + Sync>;

/// Where the record of a DNS-01 challenge goes: the id of the zone, and the owner in text, after
/// the alias where there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns01Placement {
    pub zone: String,
    pub owner: String,
}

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
    #[error("the {} step failed with {}: {}", .0.step, .0.kind, .0.detail)]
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
    pub async fn order(&self, generation: u64, plan: Plan) -> Result<Outcome, RunError> {
        // The binary refuses dns-01 before an order starts, until the task can write a record into
        // a zone (`09-authoritative-zones/09-acme-dns01.md`). A plan that carries it anyway ends
        // here, before the account key and before any request. An authorization that is already
        // valid skips the response, and a stop at the response then lets the order reach the
        // finalize step. Found by review.
        if plan.challenge == ChallengeKind::Dns01 {
            return Err(RunError::Challenge(String::from(
                "this build does not answer the dns-01 challenge yet",
            )));
        }
        match tokio::time::timeout(ORDER_TIMEOUT, self.order_within(generation, plan)).await {
            Ok(outcome) => outcome,
            Err(_) => Err(RunError::TimedOut),
        }
    }

    async fn order_within(&self, generation: u64, plan: Plan) -> Result<Outcome, RunError> {
        let account_key = self.account_key(&plan.directory)?;
        let (certificate_key, key_der) = CertificateKey::generate()?;

        // The guard takes every challenge out when it drops: after the order, on an error, at
        // the timeout, and when the caller drops the run. So no challenge outlives its order.
        let mut served = Served {
            sinks: self.sinks,
            challenges: Vec::new(),
        };
        let issued = self
            .drive(&plan, &account_key, &certificate_key, &mut served)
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
    /// caller takes it out whatever happens.
    async fn drive(
        &self,
        plan: &Plan,
        account_key: &AccountKey,
        certificate_key: &CertificateKey,
        served: &mut Served<'_>,
    ) -> Result<Issued, RunError> {
        let mut order = Order::new(plan.clone(), account_key, certificate_key);
        let mut step = order.start();
        loop {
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
                        // `Run::order` ends a dns-01 plan before its first request, so no
                        // challenge of the kind reaches this arm. If one did, the order ends
                        // before the POST that asks for a record that is not there.
                        ChallengeKind::Dns01 => {
                            return Err(RunError::Challenge(String::from(
                                "this build does not answer the dns-01 challenge yet",
                            )));
                        }
                    }
                    then
                }
                // `Run::order` ends a dns-01 plan before its first request, so no machine of this
                // run publishes. If one did, the order ends before the first check is asked for.
                Step::Publish { .. } => {
                    return Err(RunError::Challenge(String::from(
                        "this build does not answer the dns-01 challenge yet",
                    )));
                }
                Step::Issued(issued) => return Ok(issued),
                Step::Failed(problem) => return Err(RunError::Problem(problem)),
            };
            let answer = self.client.send(&request).await?;
            step = order.step(&answer);
        }
    }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::testing::{Authority, answers, canned, fixture, hook, plan, started};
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

    /// A dns-01 plan ends before its first request: no account key is made, and the authority
    /// sees nothing. The same holds where the authorization is already valid, which skips the
    /// response, and for a name with its wildcard.
    #[tokio::test]
    async fn a_dns01_order_sends_no_request() {
        for (ready, names) in [
            (false, vec!["dns.example.net"]),
            (true, vec!["dns.example.net"]),
            (false, vec!["example.net", "*.example.net"]),
        ] {
            let authority = Authority::start(Vec::new()).await;
            let mut canned = answers(&authority, "dns-01");
            if ready {
                // The pending authorization and the answer to its challenge go, so the
                // authorization reads valid at once.
                canned.drain(4..6);
            }
            *authority.answers.lock().unwrap() = canned;
            let requests = Arc::new(Mutex::new(0usize));
            let counted = Arc::clone(&requests);
            hook(&authority, move |_| *counted.lock().unwrap() += 1);
            let fixture = fixture();
            let dir = tempfile::tempdir().unwrap();
            let store = Store::new(dir.path());
            let client = authority.client();
            let run = Run {
                client: &client,
                store: &store,
                sinks: &fixture.sinks,
            };
            let mut planned = plan(&authority, ChallengeKind::Dns01);
            planned.names = names.iter().map(|name| (*name).to_owned()).collect();
            let error = run
                .order(started(&fixture), planned)
                .await
                .expect_err("this build answers no dns-01 challenge");
            assert!(
                matches!(&error, RunError::Challenge(why) if why.contains("dns-01")),
                "{error:?}"
            );
            assert_eq!(*requests.lock().unwrap(), 0, "{names:?}, ready {ready}");
            assert!(
                store.account(&authority.url("/dir")).unwrap().is_none(),
                "an account key was made"
            );
            assert!(fixture.published.lock().unwrap().is_empty());
        }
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
        assert_eq!(problem.kind, "urn:ietf:params:acme:error:connection");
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
