//! The same questions over every transport of the server.

use std::net::Ipv4Addr;

use dns_proto::{RData, Rcode, RecordType};

use crate::authority::Authority;
use crate::server::{Over, Root, given};
use crate::upstream::{Upstream, address, at, name};

/// A forwarded name and a blocked name get the same answers over UDP, TCP, TLS, HTTPS, QUIC and
/// HTTP/3. The upstream gets one question, so every listener reads one cache. A client of the bypass
/// list gets the blocked name from the upstream over TLS and over QUIC, so both hand the address of
/// the client to the rules. A new blocking mode reaches every transport of the running server.
///
/// Breaks: a listener that gets a service of its own, over HTTP/3 or over QUIC; a listener that
/// does not start; a listener over TLS or QUIC that gives another address for its client; a
/// listener over QUIC that keeps the rules of its start; a listener over TLS that chooses no
/// protocol.
#[test]
fn every_transport_reaches_the_same_cache_and_the_same_rules() {
    let upstream = Upstream::start(vec![
        address("www.example.com.", 7),
        address("ads.example.net.", 8),
    ]);
    let mut root = Root::new(
        "",
        &[
            ("server.toml", &upstream.forwarding()),
            (
                "blocking.toml",
                "bypass = [\"127.0.0.2\"]\n\n[[block]]\nname = \"ads.example.net\"\n",
            ),
        ],
    );
    root.encrypt(&Authority::new("The authority of the test"));
    let server = root.start();
    let blocked = (Rcode::NOERROR, vec![RData::A(Ipv4Addr::UNSPECIFIED)]);
    let transports = [
        Over::Udp,
        Over::Tcp,
        Over::Tls,
        Over::Https,
        Over::Quic,
        Over::Http3,
    ];
    for over in transports {
        let ask = |name| given(&server.ask(over, name, RecordType::A));
        assert_eq!(ask("www.example.com."), at(7), "{over:?}");
        assert_eq!(ask("ads.example.net."), blocked, "{over:?}");
    }
    let www = (name("www.example.com."), RecordType::A);
    assert_eq!(upstream.asked(), [www], "one cache for every transport");

    // Every address of 127.0.0.0/8 binds on Linux alone.
    if cfg!(target_os = "linux") {
        let client = Ipv4Addr::new(127, 0, 0, 2);
        for over in [Over::Tls, Over::Quic] {
            let answer = server.ask_from(client, over, "ads.example.net.", RecordType::A);
            assert_eq!(given(&answer), at(8), "{client} over {over:?}");
        }
    }

    server.api("PATCH", "/api/blocking", r#"{"mode": "nxdomain"}"#);
    for over in transports {
        let answer = given(&server.ask(over, "ads.example.net.", RecordType::A));
        assert_eq!(
            answer,
            (Rcode::NXDOMAIN, vec![]),
            "a new mode over {over:?}"
        );
    }
    upstream.check();
    server.stop();
}

/// A door of the console answers a request over HTTP/3 where `console_http3` is on. A build with no
/// console refuses such a door, so this test is in a build with the console alone. Break: a start
/// that does not read `console_http3`.
#[cfg(feature = "console")]
#[test]
fn the_console_door_answers_over_http3() {
    use std::time::{Duration, Instant};

    let authority = Authority::new("The authority of the test");
    let mut root = Root::new("console_http3 = true\n", &[]);
    root.certify(&authority);
    let door = root.door("console_listen", &["console", "console over HTTP/3"]);
    let server = root.start();
    let deadline = Instant::now() + Duration::from_secs(10);
    let answer = crate::encrypted::Client::new(&authority)
        .get(Ipv4Addr::LOCALHOST, door, "/api/health", deadline)
        .expect("an answer of the door");
    assert_eq!(String::from_utf8_lossy(&answer), r#"{"live":true}"#);
    server.stop();
}
