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

/// The report of the upstreams gives each forwarder a row with its own counts, with the query log
/// off and with no address for the metrics. The first read comes before any question, and counts nothing. A caller with no login gets 401.
/// Breaks: a report of the first upstream in each row; a server whose API has no end of the channel
/// (503).
#[test]
fn each_forwarder_has_its_own_row() {
    let names: Vec<String> = (0..8).map(|n| format!("n{n}.example.com.")).collect();
    let table = || names.iter().map(|name| address(name, 7)).collect();
    let first = Upstream::start(table());
    let second = Upstream::start(table());
    let entries = format!("{}\", \"{}", first.entry(), second.entry());
    // A room of 64 MiB in memory is too small, so the start turns the query log off.
    let root = Root::new(
        "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 64\n",
        &[("server.toml", &forwarding(&entries, false))],
    );
    let server = root.start();
    let (status, body) = server.request("GET", "/api/stats/upstreams", "");
    assert_eq!(status, 401, "a caller with no login: {body}");
    let admin = server.administrator();
    let health = server.read("/api/health", &admin);
    assert_eq!(health["query_log"], "off", "{health}");
    let read = || {
        let report = server.read("/api/stats/upstreams", &admin);
        assert_eq!(report.get("walk"), None, "a server that forwards: {report}");
        let rows = report["upstreams"].as_array().expect("the rows").clone();
        assert_eq!(rows.len(), 2, "{report}");
        for (row, upstream) in rows.iter().zip([&first, &second]) {
            assert_eq!(row["route"], "ordinary", "{report}");
            assert_eq!(row["upstream"], upstream.entry(), "{report}");
            assert_eq!(row["protocol"], "udp", "{report}");
            assert_eq!(row["state"], "in-use", "{report}");
        }
        (rows[0].clone(), rows[1].clone())
    };
    let (before, _) = read();
    assert_eq!(before["asked"], 0, "{before}");
    assert_eq!(before.get("p95"), None, "{before}");

    // The server picks the forwarder of each question, so this asks until both had one.
    for name in &names {
        if !first.asked().is_empty() && !second.asked().is_empty() {
            break;
        }
        let answer = server.ask(Over::Udp, name, RecordType::A);
        assert_eq!(given(&answer), at(7), "{name}");
    }
    let (first_row, second_row) = read();
    for (row, upstream) in [(&first_row, &first), (&second_row, &second)] {
        assert_eq!(row["answered"], upstream.asked().len(), "{row}");
        assert_eq!(row["asked"], row["answered"], "{row}");
        assert_ne!(row["answered"], 0, "a forwarder that nobody asked: {row}");
        assert!(row["p95"]["from_us"].is_u64(), "{row}");
    }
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
