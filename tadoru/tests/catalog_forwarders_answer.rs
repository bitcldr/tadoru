#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Whether the public forwarders of the catalog answer.
//!
//! The test asks each profile one question over each transport that it lists, and it needs the
//! network and the trust store of the machine. So `cargo test` skips it, and the nightly job
//! `scheduled.yml` runs it with `cargo test -p tadoru --test catalog_forwarders_answer --
//! --ignored`. It shows that an entry answers, and nothing about its policy: a filtering service
//! answers `example.com` like any other, and the test reads no response code.
//!
//! Each address is a result of its own. The test asks an address up to three times, because one
//! lost datagram must not fail the nightly job. Every IPv4 address must answer. Every IPv6 address
//! must answer too where the runner reaches IPv6 at all, which the test takes to hold where any
//! IPv6 address of the run answered. Where none did, the IPv6 addresses are listed as skipped in
//! the output, get no second try, and do not fail the test. The message of a failure lists each
//! address with its reason.

use std::net::SocketAddr;

use dns_proto::{Class, Name, RecordType};
use resolver::dns_client::{
    AfterTruncation, AttemptOutcome, ClientQuery, ClientServer, Gate, Lingering, Transports, ask,
};
use resolver::{Recursion, SocketBudget, TlsClients};
use settings::catalog::FORWARDERS;
use tadoru_core::{AttemptTime, ClientQuestion, ClientTarget};
use tokio::time::{Duration, Instant};

/// How many times the test asks an address before it counts the address as failed.
const ATTEMPTS: usize = 3;

/// The addresses that an entry of the catalog reaches, each as a query that is pinned to it.
fn queries_of(entry: &str) -> Vec<(SocketAddr, ClientQuery)> {
    let target = ClientTarget::parse(entry, None).unwrap();
    let addresses: Vec<std::net::IpAddr> = match &target {
        ClientTarget::Plain(plain) => vec![plain.address().ip()],
        ClientTarget::Encrypted(encrypted) => encrypted.addresses().listed().to_vec(),
        ClientTarget::Named(_) => panic!("{entry} lists no address"),
    };
    addresses
        .into_iter()
        .map(|address| {
            let server = ClientServer::pinned(&target, address).unwrap();
            let query = ClientQuery {
                question: ClientQuestion::new(
                    Name::from_text("example.com").unwrap(),
                    RecordType::A,
                    Class::IN,
                )
                .unwrap(),
                server,
                recursion: Recursion::Desired,
                checking_disabled: false,
                edns: None,
                after_truncation: AfterTruncation::AskOverTcp,
                attempt_time: AttemptTime::new(Duration::from_secs(5)).unwrap(),
            };
            (query.server.address(), query)
        })
        .collect()
}

#[tokio::test]
#[ignore = "asks the public forwarders over the network; scheduled.yml runs it"]
async fn catalog_forwarders_answer() {
    let (certificates, _) = cert_files::trust_store::read().into_parts();
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(certificates);
    assert!(!roots.is_empty(), "the trust store gave no root");
    let clients = TlsClients::new(roots).unwrap();
    let transports = Transports::new(SocketBudget::new(16)).with_tls(&clients);
    let lingering = Lingering::default();

    let ask_once = async |query: &ClientQuery| -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(8);
        match ask(query, Gate::Local, &transports, &lingering, deadline)
            .await
            .outcome()
        {
            AttemptOutcome::Answered(_) => Ok(()),
            other => Err(format!("{other:?}")),
        }
    };

    // One result for each address: the profile, the transport, the address, the query and the
    // outcome.
    let mut results: Vec<(String, SocketAddr, ClientQuery, Result<(), String>)> = Vec::new();
    for profile in FORWARDERS {
        for offered in profile.entries() {
            for entry in offered.entries() {
                for (address, query) in queries_of(entry) {
                    let result = ask_once(&query).await;
                    let label = format!("{} over {}", profile.id(), offered.transport().label());
                    results.push((label, address, query, result));
                }
            }
        }
    }
    let reaches_ipv6 = results
        .iter()
        .any(|(_, address, _, result)| address.is_ipv6() && result.is_ok());
    // A UDP datagram can be lost on the way, so an address that must answer and did not gets more
    // tries. The IPv6 addresses of a runner without an IPv6 route get none.
    for (_, address, query, result) in &mut results {
        for _ in 1..ATTEMPTS {
            if result.is_ok() || !(address.is_ipv4() || reaches_ipv6) {
                break;
            }
            *result = ask_once(query).await;
        }
    }
    let mut failed = Vec::new();
    for (label, address, _, result) in &results {
        match result {
            Err(reason) if address.is_ipv4() || reaches_ipv6 => {
                failed.push(format!("{label}: {address}: {reason}"));
            }
            Err(_) => println!("skipped, no IPv6 route: {label}: {address}"),
            Ok(()) => {}
        }
    }
    lingering.closed().await;
    assert!(failed.is_empty(), "no answer from:\n{}", failed.join("\n"));
}
