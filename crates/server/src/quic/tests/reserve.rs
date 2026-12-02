//! The reserve of the budget of the QUIC listeners, and the `/48` of a client, over QUIC.

use super::*;

/// Connect a new client from the address `from`, and answer the connection or why it failed.
async fn connect_from(
    from: &str,
    root: &rustls::pki_types::CertificateDer<'static>,
    address: SocketAddr,
) -> Result<quinn::Connection, quinn::ConnectionError> {
    let client = client_on(&format!("{from}:0"), root.clone(), Protocol::Doq);
    let connecting = client.connect(address, "example.test").unwrap();
    tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .expect("the attempt ends one way or the other")
}

/// Strangers fill three quarters of the budget, and the next stranger is refused, while a client
/// of `encrypted_allow_recursion` still connects in the reserve. A client of `allow_recursion`
/// alone is a stranger here. A stranger that closes gives its places back. Breaks: every attempt
/// takes the whole budget, and a QUIC listener that reads the list of plain DNS.
#[test]
fn a_client_of_the_list_is_served_while_strangers_hold_three_quarters() {
    let tally = testing::Tally::default();
    counted(&tally, async {
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                rates: tadoru_core::RateLimits::off(),
                recursion: testing::allowing(&["127.0.0.2/32"]),
                encrypted_recursion: testing::allowing(&["127.0.0.3/32"]),
                ..pipeline::Settings::default()
            },
        );
        let limits = Limits {
            connections: 4,
            ..Limits::SERVED
        };
        assert_eq!(limits.strangers(), 3);
        let (address, root) = serving(limits, service);
        let mut strangers = Vec::new();
        for _ in 0..3 {
            strangers.push(connect_from("127.0.0.1", &root, address).await.unwrap());
        }
        let fourth = connect_from("127.0.0.1", &root, address).await.unwrap_err();
        assert!(refused(&fourth), "a stranger took the reserve: {fourth:?}");
        let plain = connect_from("127.0.0.2", &root, address).await.unwrap_err();
        assert!(
            refused(&plain),
            "allow_recursion gave the reserve: {plain:?}"
        );
        let listed = connect_from("127.0.0.3", &root, address).await;
        assert!(listed.is_ok(), "the client of the list: {listed:?}");
        let over = connect_from("127.0.0.3", &root, address).await.unwrap_err();
        assert!(refused(&over), "the budget holds the reserve too: {over:?}");

        // The places come back once quinn drops the connection, a few milliseconds on loopback.
        if let Some(gone) = strangers.pop() {
            gone.close(quinn::VarInt::from_u32(0), b"");
        }
        let mut again = connect_from("127.0.0.1", &root, address).await;
        for _ in 0..50 {
            if again.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            again = connect_from("127.0.0.1", &root, address).await;
        }
        assert!(again.is_ok(), "the places of a closed stranger: {again:?}");
    });
    // The fourth stranger and the client of `allow_recursion` alone meet the share of strangers.
    // The second client of the list, and the retries while the closed stranger drains, meet the
    // full budget, which is read first.
    assert_eq!(tally.of(telemetry::QUIC_REFUSED, "reason", "strangers"), 2);
    assert!(tally.of(telemetry::QUIC_REFUSED, "reason", "budget") >= 1);
}

/// What the handler of a QUIC connection does in [`a_stranger_keeps_its_place_until_quinn_drops_it`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handler {
    /// Give the admission back at once, and keep the connection until the client closes it.
    Returns,
    /// Panic with the admission and the connection held.
    Panics,
}

/// The place of a stranger stays while quinn holds its connection, after its handler gave the
/// admission back or panicked, and comes back once quinn dropped it, so the next stranger
/// connects. Breaks: a place that the end of the handler gives back while the connection is still
/// open, and a place that a panic keeps.
#[test]
fn a_stranger_keeps_its_place_until_quinn_drops_it() {
    for handler in [Handler::Returns, Handler::Panics] {
        let tally = testing::Tally::default();
        counted(&tally, async {
            let service = DnsService::new();
            service.reload(
                tadoru_core::Revision::new(1),
                pipeline::Settings {
                    rates: tadoru_core::RateLimits::off(),
                    encrypted_recursion: testing::allowing(&[]),
                    ..pipeline::Settings::default()
                },
            );
            let limits = Limits {
                connections: 4,
                ..Limits::SERVED
            };
            assert_eq!(limits.strangers(), 3);
            let (certified, root) = testing::another_certified();
            let config = server_config(
                crypto(certified, Protocol::Doq).unwrap(),
                TUNING,
                Protocol::Doq,
            );
            let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = bound.address();
            let endpoint = bound.endpoint(Some(config)).unwrap();
            tokio::spawn(accept_loop(
                endpoint,
                Protocol::Doq,
                service,
                Places::new(limits),
                move |connection: quinn::Connection, admission| async move {
                    match handler {
                        Handler::Returns => {
                            drop(admission);
                            connection.closed().await;
                        }
                        Handler::Panics => {
                            let _held = (connection, admission);
                            panic!("the handler of a QUIC connection panicked");
                        }
                    }
                },
            ));
            let mut open = Vec::new();
            for _ in 0..3 {
                open.push(connect_from("127.0.0.1", &root, address).await.unwrap());
            }
            if handler == Handler::Returns {
                // The budget has a place left, so the refusal is the share of strangers.
                let fourth = connect_from("127.0.0.1", &root, address).await.unwrap_err();
                assert!(
                    refused(&fourth),
                    "{handler:?}: a place came back with the admission"
                );
                assert_eq!(tally.of(telemetry::QUIC_REFUSED, "reason", "strangers"), 1);
            }
            for connection in &open {
                connection.close(quinn::VarInt::from_u32(0), b"");
            }
            let mut again = connect_from("127.0.0.1", &root, address).await;
            for _ in 0..100 {
                if again.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                again = connect_from("127.0.0.1", &root, address).await;
            }
            assert!(
                again.is_ok(),
                "{handler:?}: the places never came back: {again:?}"
            );
        });
    }
}

/// A `/48` that holds 250 connections open, here through the permits of the service, refuses a
/// QUIC client inside it once it proves its address, and lets it in once one of them closes.
/// Break: a QUIC listener that takes no seat of the network.
#[test]
fn a_full_network_refuses_a_quic_client() {
    if !testing::ipv6_loopback() {
        return;
    }
    let tally = testing::Tally::default();
    counted(&tally, async {
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                rates: tadoru_core::RateLimits::off().with_connections(1000),
                ..pipeline::Settings::default()
            },
        );
        // `::1` sits in `::/48`, and so does `::2`.
        let mut held: Vec<_> = (0..pipeline::rate::NETWORK_CONNECTIONS)
            .map(|_| service.admit_connection("::2".parse().unwrap()).unwrap())
            .collect();
        let (certified, root) = testing::another_certified();
        let config = server_config(
            crypto(certified, Protocol::Doq).unwrap(),
            TUNING,
            Protocol::Doq,
        );
        let (address, root) = serving_on(
            bind("[::1]:0".parse().unwrap()).unwrap(),
            Limits::SERVED,
            service,
            config,
            root,
        );
        let refusal = connect_from("[::1]", &root, address).await.unwrap_err();
        assert!(refused(&refusal), "{refusal:?}");
        held.pop();
        let connected = connect_from("[::1]", &root, address).await;
        assert!(connected.is_ok(), "{connected:?}");
    });
    assert_eq!(tally.of(telemetry::QUIC_REFUSED, "reason", "client"), 1);
}
