//! What the binary hands the renewal task and its runs, because `acme` cannot call the binary: the
//! crate map runs the other way. `acme` depends on neither `server` nor the listeners, and the
//! binary holds the command applier that runs and the configuration it reads. Each call is a trait
//! at this seam, and the binary implements it on a type of its own. Each trait has one method, so
//! it also takes a closure of its signature, for a test.
//!
//! A method that waits gives a future that owns what it needs, because a try of a DNS-01 record
//! runs as a task of its own and can outlive the order that sent it.

use std::future::Future;
use std::pin::Pin;

use tadoru_core::acme::AcmeOutcome;

use crate::run::{Dns01Placement, Dns01Request, Expect, Issuance, NameServer, Probed};
use crate::store::StoreError;
use crate::task::{Event, Target};

/// Reads the target of the running source.
pub trait Source: Send + Sync {
    /// The plan of the running source with its generation, or `None` where the source is not
    /// ACME.
    fn target(&self) -> Option<Target>;
}

impl<F> Source for F
where
    F: Fn() -> Option<Target> + Send + Sync,
{
    fn target(&self) -> Option<Target> {
        self()
    }
}

/// Takes the events of the task, for the health report and the metrics.
pub trait Report: Send + Sync {
    /// Take `event`. It cannot refuse it.
    fn report(&self, event: Event);
}

impl<F> Report for F
where
    F: Fn(Event) + Send + Sync,
{
    fn report(&self, event: Event) {
        self(event);
    }
}

/// Puts the TLS-ALPN-01 challenge configuration of a name in the table of the TLS listeners.
pub trait TlsAlpnInsert: Send + Sync {
    /// Serve the challenge of `name` from `certificate`, a self-signed certificate in DER, and
    /// `key`, its PKCS #8 key in DER.
    fn insert(
        &self,
        name: &str,
        certificate: Vec<u8>,
        key: Vec<u8>,
    ) -> Result<(), TlsAlpnInsertError>;
}

impl<F> TlsAlpnInsert for F
where
    F: Fn(&str, Vec<u8>, Vec<u8>) -> Result<(), TlsAlpnInsertError> + Send + Sync,
{
    fn insert(
        &self,
        name: &str,
        certificate: Vec<u8>,
        key: Vec<u8>,
    ) -> Result<(), TlsAlpnInsertError> {
        self(name, certificate, key)
    }
}

/// Why the challenge configuration of a name did not go in the table. Its words alone show, in
/// the problem of the order.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum TlsAlpnInsertError {
    /// The challenge certificate and its key do not make a TLS configuration, as rustls says.
    #[error("{0}")]
    Config(#[from] tokio_rustls::rustls::Error),
}

/// Takes the TLS-ALPN-01 challenge configuration of a name out of the table.
pub trait TlsAlpnRemove: Send + Sync {
    /// Stop serving the challenge of `name`. It cannot fail, so a challenge never stays served
    /// after its order.
    fn remove(&self, name: &str);
}

impl<F> TlsAlpnRemove for F
where
    F: Fn(&str) + Send + Sync,
{
    fn remove(&self, name: &str) {
        self(name);
    }
}

/// Serves an issued certificate where the source is still the one of a generation.
pub trait Publish: Send + Sync {
    /// Serve `issuance` where the source is still the one of `generation`, and answer whether it
    /// served. It calls `write`, the write to the store, under the lock of the slots. Where the
    /// source changed, it calls nothing, so a stale order writes no certificate and no `current` to
    /// `pki/acme/`. The account key and the account record are written before, because the account
    /// exists at the authority whatever the source.
    ///
    /// An error comes before the write, or is the error of the write. After a write that succeeds,
    /// the publish cannot fail, so `current` never names a certificate the listeners do not serve.
    fn publish(
        &self,
        generation: u64,
        issuance: &Issuance,
        write: &mut dyn FnMut() -> Result<(), StoreError>,
    ) -> Result<bool, PublishError>;
}

impl<F> Publish for F
where
    F: Fn(u64, &Issuance, &mut dyn FnMut() -> Result<(), StoreError>) -> Result<bool, PublishError>
        + Send
        + Sync,
{
    fn publish(
        &self,
        generation: u64,
        issuance: &Issuance,
        write: &mut dyn FnMut() -> Result<(), StoreError>,
    ) -> Result<bool, PublishError> {
        self(generation, issuance, write)
    }
}

/// Why an issued certificate does not serve. Each variant shows its words alone.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PublishError {
    /// The chain and the key do not make a configuration that the listeners can serve, for the
    /// reason in the words. Nothing was written.
    #[error("{0}")]
    Unservable(String),
    /// The write to the store failed, so nothing serves from it.
    #[error("{0}")]
    Store(#[from] StoreError),
}

/// Submits one try of a change of a DNS-01 record to the command applier.
pub trait Dns01Submit: Send + Sync {
    /// Submit `request`, and answer how it ended, as `tadoru_core::acme` types it. The applier
    /// syncs a ledger and a journal, so the binary runs it on a blocking thread, and the future
    /// waits for it.
    fn submit(&self, request: Dns01Request) -> Pin<Box<dyn Future<Output = AcmeOutcome> + Send>>;
}

impl<F, Answer> Dns01Submit for F
where
    F: Fn(Dns01Request) -> Answer + Send + Sync,
    Answer: Future<Output = AcmeOutcome> + Send + 'static,
{
    fn submit(&self, request: Dns01Request) -> Pin<Box<dyn Future<Output = AcmeOutcome> + Send>> {
        Box::pin(self(request))
    }
}

/// Places the record of a DNS-01 challenge from the configuration that runs.
pub trait Dns01Place: Send + Sync {
    /// The place of the record of `name`, a name of `acme_names`, with `value`, as the preflight
    /// places it, or why it cannot go anywhere. The task writes the place into the line of the
    /// challenge before the add.
    fn place(&self, name: &str, value: &str) -> Result<Dns01Placement, Dns01PlaceError>;
}

impl<F> Dns01Place for F
where
    F: Fn(&str, &str) -> Result<Dns01Placement, Dns01PlaceError> + Send + Sync,
{
    fn place(&self, name: &str, value: &str) -> Result<Dns01Placement, Dns01PlaceError> {
        self(name, value)
    }
}

/// Why the record of a DNS-01 challenge has no place. Each variant shows its words alone, in the
/// problem of the order.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Dns01PlaceError {
    /// The configuration that runs makes no record of the name.
    #[error("{0}")]
    Record(RecordRefusal),
    /// The zone of the place is not one that the configuration that runs holds.
    #[error("zone {zone} is not held")]
    NotHeld { zone: String },
    /// The zone of the place has no SOA record, so no negative lifetime.
    #[error("zone {zone} has no SOA record")]
    NoSoa { zone: String },
}

/// The refusal of the record of a DNS-01 challenge by the configuration that runs, in the words of
/// the command applier, which the binary gives. `Display` writes the words as they are, so the
/// problem of the order reads as the refusal does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordRefusal(String);

impl RecordRefusal {
    /// The refusal in these words.
    pub fn new(words: impl Into<String>) -> Self {
        Self(words.into())
    }
}

impl std::fmt::Display for RecordRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Gives the name servers of a zone, for the wait of a DNS-01 record.
pub trait Dns01NameServers: Send + Sync {
    /// The name servers of the zone of id `zone`, from the NS set at its apex, each with the
    /// addresses that the wait asks. The binary leaves out the addresses of `acme_dns01_skip`.
    fn name_servers(
        &self,
        zone: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<NameServer>, Dns01NameServersError>> + Send>>;
}

impl<F, Answer> Dns01NameServers for F
where
    F: Fn(&str) -> Answer + Send + Sync,
    Answer: Future<Output = Result<Vec<NameServer>, Dns01NameServersError>> + Send + 'static,
{
    fn name_servers(
        &self,
        zone: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<NameServer>, Dns01NameServersError>> + Send>> {
        Box::pin(self(zone))
    }
}

/// Why the name servers of a zone are not known. Each variant shows its words alone, in the
/// problem of the order.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Dns01NameServersError {
    /// The zone is not one of the zones of the operator that this server holds.
    #[error("zone {zone} is not one this server holds")]
    NotHeld { zone: String },
    /// The apex of the zone holds no NS record.
    #[error("zone {zone} holds no NS set at its apex")]
    NoNsSet { zone: String },
    /// The lookup of the addresses of the name server `name` found no place for background work.
    #[error("the server has no place for background work, so {name} was not looked up")]
    NoRoom { name: String },
    /// The name server `name` of the zone resolves to no address.
    #[error("the name server {name} of zone {zone} has no address")]
    NoAddress { name: String, zone: String },
}

/// Asks one address what the wait of a DNS-01 record expects.
pub trait Dns01Probe: Send + Sync {
    /// Ask `address` for what `expect` names, with RD clear, and say how it answered.
    fn probe(
        &self,
        address: std::net::IpAddr,
        expect: Expect,
    ) -> Pin<Box<dyn Future<Output = Probed> + Send>>;
}

impl<F, Answer> Dns01Probe for F
where
    F: Fn(std::net::IpAddr, Expect) -> Answer + Send + Sync,
    Answer: Future<Output = Probed> + Send + 'static,
{
    fn probe(
        &self,
        address: std::net::IpAddr,
        expect: Expect,
    ) -> Pin<Box<dyn Future<Output = Probed> + Send>> {
        Box::pin(self(address, expect))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;

    use super::RecordRefusal;
    use super::{Dns01NameServersError, Dns01PlaceError, PublishError, TlsAlpnInsertError};
    use crate::order::{ChallengeKind, Plan};
    use crate::run::{Dns01Placement, Issuance, NameServer, Outcome, Run, RunError};
    use crate::store::{Store, StoreError};
    use crate::testing::{
        Authority, Fixture, answers, dns01_answers, dns01_fixture, fixture, hook, plan, started,
    };
    use tokio_rustls::rustls;

    /// Each error of the seam reads as its words alone, by its literal. Break: give one variant a
    /// prefix, such as `#[error("store: {0}")]`.
    #[test]
    fn a_seam_error_reads_as_its_words_alone() {
        let cases: [(String, &str); 10] = [
            (
                Dns01PlaceError::Record(RecordRefusal::new(
                    "\"other.example.test\" is not a name of acme_names",
                ))
                .to_string(),
                "\"other.example.test\" is not a name of acme_names",
            ),
            (
                Dns01PlaceError::NotHeld {
                    zone: String::from("example-test"),
                }
                .to_string(),
                "zone example-test is not held",
            ),
            (
                Dns01PlaceError::NoSoa {
                    zone: String::from("example-test"),
                }
                .to_string(),
                "zone example-test has no SOA record",
            ),
            (
                TlsAlpnInsertError::Config(rustls::Error::General(String::from(
                    "the key does not read",
                )))
                .to_string(),
                "unexpected error: the key does not read",
            ),
            (
                PublishError::Unservable(String::from("the issued chain holds no certificate"))
                    .to_string(),
                "the issued chain holds no certificate",
            ),
            (
                PublishError::Store(StoreError::NoCertificate).to_string(),
                "the chain holds no certificate",
            ),
            (
                Dns01NameServersError::NotHeld {
                    zone: String::from("example-test"),
                }
                .to_string(),
                "zone example-test is not one this server holds",
            ),
            (
                Dns01NameServersError::NoNsSet {
                    zone: String::from("example-test"),
                }
                .to_string(),
                "zone example-test holds no NS set at its apex",
            ),
            (
                Dns01NameServersError::NoRoom {
                    name: String::from("ns.example.test."),
                }
                .to_string(),
                "the server has no place for background work, so ns.example.test. was not looked up",
            ),
            (
                Dns01NameServersError::NoAddress {
                    name: String::from("ns.example.test."),
                    zone: String::from("example-test"),
                }
                .to_string(),
                "the name server ns.example.test. of zone example-test has no address",
            ),
        ];
        for (shown, words) in cases {
            assert_eq!(shown, words);
        }
    }

    /// Run one order of `planned` with the sinks of `fixture`, against `authority`, which issues
    /// the chain at finalize.
    async fn order(
        authority: &Authority,
        fixture: &Fixture,
        store: &Store,
        planned: Plan,
    ) -> Result<Outcome, RunError> {
        hook(authority, |_| {});
        let client = authority.client();
        let run = Run {
            client: &client,
            store,
            sinks: &fixture.sinks,
        };
        run.order(started(fixture), planned).await
    }

    /// A DNS-01 plan of the two names that the answers of the authority hold.
    fn dns01_plan(authority: &Authority) -> Plan {
        let mut planned = plan(authority, ChallengeKind::Dns01);
        planned.names = vec!["example.net".to_owned(), "*.example.net".to_owned()];
        planned
    }

    /// A write to the store that fails in the publish fails the order as the store, with the error
    /// of the store whole, and serves nothing. Break: map `PublishError::Store` to
    /// `RunError::Publish`.
    #[tokio::test]
    async fn a_failed_write_in_the_publish_fails_the_order_as_the_store() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = answers(&authority, "http-01");
        let fixture = fixture();
        let dir = tempfile::tempdir().unwrap();
        // A file where the directory of the certificates goes, so the write cannot make it.
        std::fs::create_dir_all(dir.path().join("pki/acme")).unwrap();
        std::fs::write(dir.path().join("pki/acme/certificates"), "").unwrap();
        let store = Store::new(dir.path());
        let planned = plan(&authority, ChallengeKind::Http01);
        let error = order(&authority, &fixture, &store, planned)
            .await
            .expect_err("the write fails");
        let RunError::Store(StoreError::Io { path, .. }) = &error else {
            panic!("the error of the store was lost: {error:?}");
        };
        assert!(
            path.starts_with(dir.path().join("pki/acme/certificates")),
            "{path:?}"
        );
        assert!(
            error.to_string().starts_with("the store failed: "),
            "{error}"
        );
        assert!(fixture.published.lock().unwrap().is_empty());
        assert_eq!(store.current(), Ok(None));
    }

    /// A certificate that the publisher cannot serve fails the order with the words of the
    /// publisher. Break: map `PublishError::Unservable` to `RunError::Store`.
    #[tokio::test]
    async fn an_unservable_certificate_fails_the_order_with_its_words() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = answers(&authority, "http-01");
        let mut fixture = fixture();
        fixture.sinks.publish = Arc::new(
            |_generation: u64,
             _issuance: &Issuance,
             _write: &mut dyn FnMut() -> Result<(), StoreError>|
             -> Result<bool, PublishError> {
                Err(PublishError::Unservable(String::from(
                    "the issued key is not a kind the server signs with",
                )))
            },
        );
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let planned = plan(&authority, ChallengeKind::Http01);
        let error = order(&authority, &fixture, &store, planned)
            .await
            .expect_err("the publisher refuses");
        assert_eq!(
            error.to_string(),
            "the certificate could not be served: the issued key is not a kind the server signs \
             with"
        );
        assert!(matches!(error, RunError::Publish(_)), "{error:?}");
    }

    /// A TLS-ALPN-01 challenge that does not go in the table fails the order with the words of
    /// rustls. Break: drop the words of the cause from the problem of the run.
    #[tokio::test]
    async fn a_refused_insert_fails_the_order_with_its_cause() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = answers(&authority, "tls-alpn-01");
        let mut fixture = fixture();
        fixture.sinks.insert_tls_alpn01 = Arc::new(
            |_name: &str, _certificate: Vec<u8>, _key: Vec<u8>| -> Result<(), TlsAlpnInsertError> {
                Err(TlsAlpnInsertError::Config(rustls::Error::General(
                    String::from("no key"),
                )))
            },
        );
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let planned = plan(&authority, ChallengeKind::TlsAlpn01);
        let error = order(&authority, &fixture, &store, planned)
            .await
            .expect_err("the insert refuses");
        assert_eq!(
            error,
            RunError::Challenge(String::from("unexpected error: no key"))
        );
    }

    /// A record that the binary cannot place fails the order with the cause of the place, and
    /// sends no add. Break: drop the cause from the problem of the run.
    #[tokio::test]
    async fn a_refused_place_fails_the_order_with_its_cause() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let (mut fixture, fake) = dns01_fixture(dir.path());
        fixture.sinks.place_dns01 = Arc::new(
            |_name: &str, _value: &str| -> Result<Dns01Placement, Dns01PlaceError> {
                Err(Dns01PlaceError::NoSoa {
                    zone: String::from("example-net"),
                })
            },
        );
        let store = Store::new(dir.path());
        let error = order(&authority, &fixture, &store, dns01_plan(&authority))
            .await
            .expect_err("the place refuses");
        assert_eq!(
            error,
            RunError::Challenge(String::from(
                "the record of example.net has no place: zone example-net has no SOA record"
            ))
        );
        assert!(fake.lock().unwrap().requests.is_empty(), "an add went");
    }

    /// Name servers that the binary cannot give fail the order with their cause, and the records
    /// that went in are removed. Break: drop the cause from the problem of the run.
    #[tokio::test]
    async fn unknown_name_servers_fail_the_order_with_their_cause() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = dns01_answers(&authority);
        let dir = tempfile::tempdir().unwrap();
        let (mut fixture, fake) = dns01_fixture(dir.path());
        fixture.sinks.name_servers_dns01 = Arc::new(|zone: &str| {
            let zone = zone.to_owned();
            async move { Err::<Vec<NameServer>, _>(Dns01NameServersError::NoNsSet { zone }) }
        });
        let store = Store::new(dir.path());
        let error = order(&authority, &fixture, &store, dns01_plan(&authority))
            .await
            .expect_err("the name servers are not known");
        assert_eq!(
            error,
            RunError::Challenge(String::from(
                "the name servers of zone example-net are not known: zone example-net holds no \
                 NS set at its apex"
            ))
        );
        assert!(fake.lock().unwrap().records.is_empty(), "a record stayed");
    }
}
