//! An order against Pebble, the test authority of Let's Encrypt, with each challenge.
//!
//! Ignored unless `TADORU_PEBBLE` names the directory of a running Pebble. `TADORU_PEBBLE_CA` names
//! the PEM file of the authority that signed the HTTPS certificate of Pebble, which is
//! `test/certs/pebble.minica.pem` in the Pebble source. Pebble must resolve every name to
//! 127.0.0.1, which `pebble-challtestsrv -defaultIPv4 127.0.0.1` does as its DNS server. The test
//! answers HTTP-01 on 127.0.0.1:5002 and TLS-ALPN-01 on 127.0.0.1:5001, the two ports of the test
//! configuration of Pebble.
//!
//! In the Pebble source, then in this repository:
//!
//! ```bash
//! pebble-challtestsrv -defaultIPv4 127.0.0.1 -defaultIPv6 "" -dnsserver 127.0.0.1:8053 \
//!   -http01 "" -https01 "" -tlsalpn01 "" -doh "" &
//! pebble -config test/config/pebble-config.json -dnsserver 127.0.0.1:8053 &
//! TADORU_PEBBLE=https://localhost:14000/dir \
//!   TADORU_PEBBLE_CA=/path/to/pebble/test/certs/pebble.minica.pem \
//!   cargo test -p acme --test pebble -- --ignored
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use acme::order::{ChallengeKind, Plan};
use acme::responder::Http01Tokens;
use acme::run::{Outcome, Run, Sinks};
use acme::store::Store;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// The TLS-ALPN-01 challenge configurations by name, which the listener of the test reads.
type Table = Arc<Mutex<HashMap<String, Arc<rustls::ServerConfig>>>>;

/// The configuration that answers a TLS-ALPN-01 challenge, built as the server builds it: the key
/// is loaded with no check against the certificate, because webpki refuses the critical
/// `acmeIdentifier` extension.
fn challenge_config(
    certificate: Vec<u8>,
    key: Vec<u8>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let signing = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key.into()))?;
    let certified =
        rustls::sign::CertifiedKey::new(vec![CertificateDer::from(certificate)], signing);
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    Ok(config)
}

/// The names whose TLS-ALPN-01 handshake finished, and the HTTP-01 paths the authority asked for.
type Seen = Arc<Mutex<Vec<String>>>;

/// Answer HTTP-01 on 127.0.0.1:5002 from `tokens`, and record the path of each request, so the
/// test knows that the authority reached it. The listener of the server serves the challenge in
/// `server`, which this crate does not depend on, so the test answers the one GET itself.
async fn answer_http(listener: tokio::net::TcpListener, tokens: Http01Tokens, seen: Seen) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let Ok((mut client, _)) = listener.accept().await else {
            continue;
        };
        let seen = Arc::clone(&seen);
        let tokens = tokens.clone();
        tokio::spawn(async move {
            // Read up to the end of the head, which one read need not hold whole.
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            while !head.windows(4).any(|four| four == b"\r\n\r\n") && head.len() < 8192 {
                match client.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => head.extend_from_slice(&chunk[..read]),
                }
            }
            let path = String::from_utf8_lossy(&head)
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            seen.lock().unwrap().push(path.clone());
            let found = path
                .strip_prefix("/.well-known/acme-challenge/")
                .and_then(|token| tokens.get(token));
            let reply = match found {
                Some(body) => format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ),
                None => String::from(
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ),
            };
            let _ = client.write_all(reply.as_bytes()).await;
        });
    }
}

/// Answer TLS-ALPN-01 on 127.0.0.1:5001 from `table`, by the server name of each ClientHello, and
/// record each name whose handshake finished.
async fn serve_tls_alpn(listener: tokio::net::TcpListener, table: Table, seen: Seen) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let table = Arc::clone(&table);
        let seen = Arc::clone(&seen);
        tokio::spawn(async move {
            let acceptor =
                tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
            let Ok(start) = acceptor.await else {
                return;
            };
            let Some(name) = start.client_hello().server_name().map(str::to_owned) else {
                return;
            };
            let config = table.lock().unwrap().get(&name).cloned();
            if let Some(config) = config {
                // The handshake is the whole answer: the authority reads the certificate.
                if start.into_stream(config).await.is_ok() {
                    seen.lock().unwrap().push(name);
                }
            }
        });
    }
}

#[tokio::test]
#[ignore = "needs a running Pebble, named by TADORU_PEBBLE"]
async fn pebble_issues_with_both_challenges() {
    let directory = std::env::var("TADORU_PEBBLE").expect("TADORU_PEBBLE names the directory");
    let ca = std::env::var("TADORU_PEBBLE_CA").expect("TADORU_PEBBLE_CA names the minica PEM");
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(&ca).unwrap() {
        roots.add(certificate.unwrap()).unwrap();
    }
    let client = acme::client::Client::new(roots, "pebble-test", acme::client::Way::direct());

    let tokens = Http01Tokens::default();
    let http_paths: Seen = Arc::default();
    // Both ports are bound here, before any order, so a port another program holds fails the
    // test at once rather than as a failed validation.
    let http = tokio::net::TcpListener::bind("127.0.0.1:5002")
        .await
        .expect("port 5002 is free for HTTP-01");
    let tls = tokio::net::TcpListener::bind("127.0.0.1:5001")
        .await
        .expect("port 5001 is free for TLS-ALPN-01");
    tokio::spawn(answer_http(http, tokens.clone(), Arc::clone(&http_paths)));
    let table: Table = Arc::default();
    let handshakes: Seen = Arc::default();
    tokio::spawn(serve_tls_alpn(
        tls,
        Arc::clone(&table),
        Arc::clone(&handshakes),
    ));

    let (inserts, removes) = (Arc::clone(&table), Arc::clone(&table));
    let sinks = Sinks {
        http01: tokens.clone(),
        insert_tls_alpn01: Arc::new(
            move |name: &str,
                  certificate: Vec<u8>,
                  key: Vec<u8>|
                  -> Result<(), acme::run::TlsAlpnInsertError> {
                let config = challenge_config(certificate, key)?;
                inserts
                    .lock()
                    .unwrap()
                    .insert(name.to_owned(), Arc::new(config));
                Ok(())
            },
        ),
        remove_tls_alpn01: Arc::new(move |name: &str| {
            removes.lock().unwrap().remove(name);
        }),
        place_dns01: Arc::new(|_name: &str, _value: &str| {
            Err(acme::run::Dns01PlaceError::NotHeld {
                zone: String::from("example-test"),
            })
        }),
        name_servers_dns01: Arc::new(|_zone: &str| {
            Box::pin(async {
                Err(acme::run::Dns01NameServersError::NotHeld {
                    zone: String::from("example-test"),
                })
            })
        }),
        probe_dns01: Arc::new(|_address, _expect| {
            Box::pin(async {
                acme::run::Probed::NoAnswer(String::from("this test serves no zone"))
            })
        }),
        submit_dns01: Arc::new(|_request: acme::run::Dns01Request| {
            Box::pin(async {
                config::command::acme::AcmeOutcome::RefusedFinal(String::from(
                    "this test serves no zone",
                ))
            })
        }),
        publish: Arc::new(
            |_generation: u64,
             _issuance: &acme::run::Issuance,
             write: &mut dyn FnMut() -> Result<(), acme::store::StoreError>|
             -> Result<bool, acme::run::PublishError> { Ok(write().map(|()| true)?) },
        ),
    };

    for (challenge, name) in [
        (ChallengeKind::Http01, "http01.tadoru.test"),
        (ChallengeKind::TlsAlpn01, "tls-alpn01.tadoru.test"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let run = Run {
            client: &client,
            store: &store,
            sinks: &sinks,
        };
        let plan = Plan {
            directory: directory.clone(),
            names: vec![name.to_owned()],
            contact: Vec::new(),
            challenge,
            replaces: None,
            dns01_skip: Vec::new(),
        };
        let outcome = run.order(1, plan).await;
        let Ok(Outcome::Served { serial }) = outcome else {
            panic!("{challenge:?} did not issue: {outcome:?}");
        };
        let current = store.current().unwrap().unwrap();
        assert_eq!(current.serial, serial);
        assert_eq!(current.leaf.dns_names, [name]);
        assert!(
            table.lock().unwrap().is_empty(),
            "a challenge outlived its order"
        );
    }

    // A rotation of the account key, then an order with the new key. The second order finds the
    // same account, so the authority took the key change.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let run = Run {
        client: &client,
        store: &store,
        sinks: &sinks,
    };
    let plan = Plan {
        directory: directory.clone(),
        names: vec![String::from("rotate.tadoru.test")],
        contact: Vec::new(),
        challenge: ChallengeKind::Http01,
        replaces: None,
        dns01_skip: Vec::new(),
    };
    let first = run.order(1, plan.clone()).await;
    assert!(matches!(first, Ok(Outcome::Served { .. })), "{first:?}");
    let before = store.account(&directory).unwrap().unwrap();
    let rotated = acme::rotate::rotate(&client, &store, &directory)
        .await
        .unwrap();
    let account = before.record.unwrap().account;
    assert_eq!(
        rotated,
        acme::rotate::Rotated::Rotated {
            account: account.clone()
        }
    );
    let after = store.account(&directory).unwrap().unwrap();
    assert_ne!(after.key, before.key);
    let second = run.order(1, plan).await;
    assert!(matches!(second, Ok(Outcome::Served { .. })), "{second:?}");
    assert_eq!(
        store
            .account(&directory)
            .unwrap()
            .unwrap()
            .record
            .unwrap()
            .account,
        account,
        "the new key found another account"
    );

    // The authority reached both responders, and no HTTP-01 token outlived its order.
    let paths = http_paths.lock().unwrap().clone();
    assert!(
        paths
            .iter()
            .any(|path| path.starts_with("/.well-known/acme-challenge/")),
        "the authority never asked for the HTTP-01 token: {paths:?}"
    );
    for path in &paths {
        let token = path
            .strip_prefix("/.well-known/acme-challenge/")
            .unwrap_or_default();
        assert_eq!(tokens.get(token), None, "{path}");
    }
    assert!(
        handshakes
            .lock()
            .unwrap()
            .contains(&String::from("tls-alpn01.tadoru.test")),
        "the authority never finished a TLS-ALPN-01 handshake"
    );
}
