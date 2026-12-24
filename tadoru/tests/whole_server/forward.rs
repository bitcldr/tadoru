//! The forward mode against a plain upstream.

use std::time::Duration;

use dns_proto::{Record, RecordType};

use crate::server::{Over, Root, given};
use crate::upstream::{Upstream, address, at, name};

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
