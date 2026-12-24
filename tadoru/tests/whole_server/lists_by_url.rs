//! Blocklists that the server fetches by their URL.

use std::net::Ipv4Addr;

use dns_proto::{RData, Rcode, RecordType};
use serde_json::Value;

use crate::authority::Authority;
use crate::publisher::Publisher;
use crate::server::{Over, Root, given};
use crate::upstream::{Upstream, address, at};

/// How the last read of a source of `row` ended, and why it brought no body.
fn ended(row: &Value) -> (&str, Option<&str>) {
    let last = &row["last_attempt"];
    (
        last["state"].as_str().expect("the end of the last read"),
        last["unreached"].as_str(),
    )
}

/// The names of a list are blocked, the names of its next text are blocked in their place, and they
/// stay blocked after a 304 and after a failed fetch. A source on loopback without `private` is not
/// asked at all, and neither is a web server whose certificate comes from an authority that the
/// server does not trust.
///
/// Breaks: a fetch that ignores `private`, in both directions; a failed fetch that empties the
/// list; a changed body that is not compiled; a client that does not check the certificate; a fetch
/// that sends no entity tag.
#[test]
fn a_list_by_url_blocks_and_outlives_a_failed_fetch() {
    let upstream = Upstream::start(vec![
        address("gone.example.org.", 7),
        address("new.example.org.", 8),
        address("inside.example.org.", 9),
        address("stranger.example.org.", 10),
    ]);
    let authority = Authority::new("The authority of the test");
    let publisher = Publisher::start(authority.serves());
    let stranger = Publisher::start(Authority::new("An unknown authority").serves());
    publisher.publish(
        "/ads.txt",
        "\"one\"",
        "kept.example.org\ngone.example.org\n",
    );
    publisher.publish("/inside.txt", "\"one\"", "inside.example.org\n");
    stranger.publish("/list.txt", "\"one\"", "stranger.example.org\n");
    let sources = format!(
        "[[source]]\nid = \"ads\"\nurl = \"{}\"\nprivate = true\nmin_rules = 1\n\n\
         [[source]]\nid = \"inside\"\nurl = \"{}\"\nmin_rules = 1\n\n\
         [[source]]\nid = \"stranger\"\nurl = \"{}\"\nprivate = true\nmin_rules = 1\n",
        publisher.url("/ads.txt"),
        publisher.url("/inside.txt"),
        stranger.url("/list.txt"),
    );
    let root = Root::new(
        "",
        &[
            ("server.toml", &upstream.forwarding()),
            ("blocking.toml", &sources),
        ],
    );
    root.trust(&authority.pem());
    let server = root.start();
    let blocked = (Rcode::NOERROR, vec![RData::A(Ipv4Addr::UNSPECIFIED)]);
    let ask = |name| given(&server.ask(Over::Udp, name, RecordType::A));

    // The first pass of the server can be the one that read the list, so how this one ended is
    // `read` or `unchanged`.
    let row = server.refresh("ads");
    assert_eq!(row["serving"]["rules"], 2, "{row}");
    assert_eq!(ask("kept.example.org."), blocked, "the first text");
    assert_eq!(ask("gone.example.org."), blocked, "the first text");
    assert_eq!(ask("new.example.org."), at(8), "not in the first text");

    publisher.publish("/ads.txt", "\"two\"", "kept.example.org\nnew.example.org\n");
    let row = server.refresh("ads");
    // The first pass of the server can also start after the refresh above and read this text first.
    // This refresh then ends in `unchanged`, and the names below say which text the server holds.
    let end = ended(&row);
    assert!(matches!(end, ("read" | "unchanged", None)), "{row}");
    assert_eq!(ask("kept.example.org."), blocked, "the second text");
    assert_eq!(ask("new.example.org."), blocked, "the second text");
    assert_eq!(ask("gone.example.org."), at(7), "not in the second text");

    let row = server.refresh("ads");
    assert_eq!(ended(&row), ("unchanged", None), "{row}");
    assert_eq!(publisher.answered("/ads.txt").last(), Some(&304));
    assert_eq!(ask("new.example.org."), blocked, "after a 304");

    publisher.withdraw("/ads.txt");
    let row = server.refresh("ads");
    assert_eq!(ended(&row), ("unreachable", Some("status")), "{row}");
    assert_eq!(publisher.answered("/ads.txt").last(), Some(&500));
    assert_eq!(ask("kept.example.org."), blocked, "after a failed fetch");
    assert_eq!(ask("new.example.org."), blocked, "after a failed fetch");

    let row = server.refresh("inside");
    assert_eq!(ended(&row), ("unreachable", Some("inside")), "{row}");
    assert!(publisher.answered("/inside.txt").is_empty());
    assert_eq!(ask("inside.example.org."), at(9), "without `private`");

    let row = server.refresh("stranger");
    assert_eq!(ended(&row), ("unreachable", Some("unconnected")), "{row}");
    let why = row["last_attempt"]["problem"].as_str().unwrap_or_default();
    assert!(
        why.contains("comes from an authority this server does not trust"),
        "{row}"
    );
    assert!(stranger.answered("/list.txt").is_empty());
    assert_eq!(ask("stranger.example.org."), at(10), "an unknown authority");
    upstream.check();
    server.stop();
}
