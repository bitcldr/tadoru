//! The forward mode against a plain upstream.

use std::net::Ipv4Addr;
use std::time::Duration;

use dns_proto::{Class, Message, Name, RData, Rcode, Record, RecordType, Ttl};

use crate::server::{Over, Root};
use crate::upstream::Upstream;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name of the test")
}

/// The address `last` of 192.0.2.0/24 at `owner`, for an hour.
fn address(owner: &str, last: u8) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(3_600).expect("a lifetime"),
        RData::A(Ipv4Addr::new(192, 0, 2, last)),
    )
}

/// The response code of `answer`, and the data of its records.
fn given(answer: &Message<'static>) -> (Rcode, Vec<RData<'static>>) {
    let data = answer.answers.iter().map(|record| record.rdata.clone());
    (answer.rcode(), data.collect())
}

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
    let at = |last| {
        (
            Rcode::NOERROR,
            vec![RData::A(Ipv4Addr::new(192, 0, 2, last))],
        )
    };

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
