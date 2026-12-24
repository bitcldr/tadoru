//! The forward mode against a plain upstream.

use std::time::Duration;

use dns_proto::{Rcode, Record, RecordType};
use rustls::AlertDescription;

use crate::authority::{Authority, HOST};
use crate::server::{Over, Root, given};
use crate::upstream::{Upstream, address, at, forwarding, name};

/// A forwarded name is answered over UDP and over TCP, the second answer comes from the cache, a
/// question over TCP reaches the upstream too, and SIGTERM stops the server with success. Breaks:
/// an answer that the cache does not keep, so the upstream gets the first question twice; a server
/// that starts no TCP listener; a stop that ends with an error.
#[test]
fn a_forwarded_name_is_answered_over_udp_and_tcp_and_from_the_cache() {
    answered_and_cached(&Upstream::start(table()));
}

/// An upstream that a busy machine holds for longer than the server waits for one by default still
/// gets each question once, and its answer still goes out. Break: a `server.toml` of the fake with
/// the default waits, whose server asks the first question again.
#[test]
fn a_late_upstream_is_asked_once() {
    answered_and_cached(&Upstream::late(Duration::from_millis(2_500), table()));
}

fn table() -> Vec<Record<'static>> {
    vec![
        address("www.example.com.", 7),
        address("mail.example.com.", 8),
    ]
}

/// Ask a server that forwards to `upstream`, which holds [`table`], for each of its names, and stop
/// the server.
fn answered_and_cached(upstream: &Upstream) {
    let root = Root::new("", &[("server.toml", &upstream.forwarding())]);
    let server = root.start();
    let www = (name("www.example.com."), RecordType::A);
    let mail = (name("mail.example.com."), RecordType::A);

    let first = server.ask(Over::Udp, "www.example.com.", RecordType::A);
    assert_eq!(given(&first), at(7), "over UDP");
    assert!(first.flags.recursion_available(), "{first:?}");
    assert_eq!(upstream.asked(), std::slice::from_ref(&www));

    let again = server.ask(Over::Tcp, "www.example.com.", RecordType::A);
    assert_eq!(given(&again), at(7), "over TCP, from the cache");
    assert_eq!(
        upstream.asked(),
        std::slice::from_ref(&www),
        "the cache was not used"
    );

    let other = server.ask(Over::Tcp, "mail.example.com.", RecordType::A);
    assert_eq!(given(&other), at(8), "over TCP, from the upstream");
    assert_eq!(upstream.asked(), [www, mail]);
    upstream.check();
    server.stop();
}

/// A server that forwards over TLS answers from an upstream whose certificate it trusts. Where the
/// certificate is of an unknown authority or names another host, the client gets SERVFAIL, and the
/// upstream gets no question at all, neither over TLS nor over UDP or plain TCP. Breaks: a plain
/// query after a failed handshake; a certificate that nobody checks.
#[test]
fn a_wrong_certificate_of_the_upstream_ends_in_servfail_and_in_no_plain_query() {
    let known = Authority::new("The authority of the test");
    let unknown = Authority::new("An unknown authority");
    // Every fake holds every name, so a plain query gets an address.
    let names = || {
        let ftp = address("ftp.example.com.", 9);
        [table(), vec![ftp]].concat()
    };
    let (good, plain_good) = Upstream::over_tls(known.serves(), names());
    let (bad, plain_bad) = Upstream::over_tls(unknown.serves(), names());
    let root = Root::new(
        "",
        &[("server.toml", &forwarding(&good.as_host(HOST), false))],
    );
    root.trust(&known.pem());
    let server = root.start();
    let www = server.ask(Over::Udp, "www.example.com.", RecordType::A);
    assert_eq!(given(&www), at(7), "a certificate that is right");

    for (upstream, host, name, why) in [
        (&bad, HOST, "mail.example.com.", AlertDescription::UnknownCA),
        (
            &good,
            "other.example.test",
            "ftp.example.com.",
            AlertDescription::BadCertificate,
        ),
    ] {
        let forwarders = serde_json::json!({"forwarders": [upstream.as_host(host)]});
        server.api("PATCH", "/api/server", &forwarders.to_string());
        let answer = server.ask(Over::Udp, name, RecordType::A);
        assert_eq!(given(&answer), (Rcode::SERVFAIL, vec![]), "{why:?}");
        assert_eq!(upstream.alert(), why);
    }
    assert_eq!(good.asked(), [(name("www.example.com."), RecordType::A)]);
    for upstream in [&bad, &plain_bad, &plain_good] {
        assert_eq!(upstream.asked(), [], "a question after a failed handshake");
        upstream.check();
    }
    server.stop();
}
