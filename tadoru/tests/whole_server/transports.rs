//! The same questions over every transport of the server.

use std::net::Ipv4Addr;

use dns_proto::{Flags, RData, Rcode, RecordType};

use crate::authority::Authority;
use crate::server::{Over, Root, given};
use crate::signed::Tree;
use crate::upstream::{Upstream, at, name};

/// A signed name, a name with a broken signature and a blocked name get the same answers over UDP,
/// TCP, TLS, HTTPS, QUIC and HTTP/3. The answer to the signed name is authentic. The broken name is
/// SERVFAIL, and a client that checks for itself gets its data, which is not authentic, though the
/// upstream says so. The upstream gets one question for the signed name, so every listener reads
/// one cache. A client of the bypass list gets the blocked name from the upstream over TLS and over
/// QUIC, so both hand the address of the client to the rules. A new blocking mode reaches every
/// transport of the running server.
///
/// Breaks: a listener that gets a service of its own, over HTTP/3 or over QUIC; a listener that
/// does not start; a listener over TLS or QUIC that gives another address for its client; a
/// listener over QUIC that keeps the rules of its start; a listener over TLS that chooses no
/// protocol; a forward mode that validates nothing; AD taken from the upstream; a start that does
/// not read the anchor file.
#[test]
fn every_transport_reaches_the_same_cache_and_the_same_rules() {
    let tree = Tree::new();
    let upstream = Upstream::start(
        [
            tree.chain(),
            tree.signed("www.example.com.", 7),
            tree.signed("ads.example.com.", 8),
            tree.broken("bad.example.com.", 9),
        ]
        .concat(),
    );
    // With no time of grace, the clock judges the signatures from the start.
    let mut root = Root::new(
        "clock_grace_minutes = 0\n",
        &[
            ("server.toml", &upstream.validating()),
            (
                "blocking.toml",
                "bypass = [\"127.0.0.2\"]\n\n[[block]]\nname = \"ads.example.com\"\n",
            ),
        ],
    );
    root.anchor(&tree.anchor());
    root.encrypt(&Authority::new("The authority of the test"));
    let server = root.start();
    let client = Ipv4Addr::LOCALHOST;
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
        // The answer and its AD to a query with AD, and with CD where `checks`.
        let ask = |name, checks| {
            let flags = |flags: Flags| {
                flags
                    .with_authentic_data(true)
                    .with_checking_disabled(checks)
            };
            let answer = server.ask_with(flags, client, over, name, RecordType::A);
            (given(&answer), answer.flags.authentic_data())
        };
        let failed = (Rcode::SERVFAIL, vec![]);
        assert_eq!(ask("www.example.com.", false), (at(7), true), "{over:?}");
        assert_eq!(ask("bad.example.com.", false), (failed, false), "{over:?}");
        assert_eq!(ask("bad.example.com.", true), (at(9), false), "{over:?}");
        assert_eq!(
            ask("ads.example.com.", false),
            (blocked.clone(), false),
            "{over:?}"
        );
    }
    let www = (name("www.example.com."), RecordType::A);
    let asked = upstream
        .asked()
        .iter()
        .filter(|&asked| *asked == www)
        .count();
    assert_eq!(asked, 1, "one cache for every transport");

    // Every address of 127.0.0.0/8 binds on Linux alone.
    if cfg!(target_os = "linux") {
        let client = Ipv4Addr::new(127, 0, 0, 2);
        for over in [Over::Tls, Over::Quic] {
            let answer = server.ask_from(client, over, "ads.example.com.", RecordType::A);
            assert_eq!(given(&answer), at(8), "{client} over {over:?}");
        }
    }

    server.api("PATCH", "/api/blocking", r#"{"mode": "nxdomain"}"#);
    for over in transports {
        let answer = given(&server.ask(over, "ads.example.com.", RecordType::A));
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
