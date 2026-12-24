//! Blocking against a plain upstream: the entries of the operator, the modes, the groups, the
//! bypass list and the switch.
//!
//! The upstream holds a blocked name only where a client gets it from there. For each other blocked
//! name, a question that reaches the upstream fails the test.

use std::net::{Ipv4Addr, Ipv6Addr};

use dns_proto::{RData, Rcode, RecordType};

use crate::server::{Given, Over, Root, Whole, given};
use crate::upstream::{Upstream, address, at};

/// A client that no line of `clients.toml` names, so it is in the default group.
const PLAIN: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
/// A client in a group with a mode of its own.
const GUEST: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
/// A client in a group that blocks nothing.
const OPEN: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
/// A client in the bypass list.
const BYPASSED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);

const CLIENTS: &str = r#"
[[client]]
name = "guest"
addresses = ["127.0.0.2"]
group = "guests"

[[client]]
name = "open"
addresses = ["127.0.0.3"]
group = "unblocked"

[[group]]
name = "guests"
sources = "all"
mode = "address"
block_v4 = "192.0.2.99"

[[group]]
name = "unblocked"
sources = "all"
blocking = false
"#;

fn v4(address: [u8; 4]) -> Given {
    (Rcode::NOERROR, vec![RData::A(Ipv4Addr::from(address))])
}

fn v6(address: Ipv6Addr) -> Given {
    (Rcode::NOERROR, vec![RData::Aaaa(address)])
}

fn empty(rcode: Rcode) -> Given {
    (rcode, Vec::new())
}

/// A name of the operator's own block entry gets the answer of `mode`, a name of an allow entry
/// under it goes to the upstream, and each client gets what its group or the bypass list says, in
/// every mode of the server. Each mode after the first arrives by a request to the API. The
/// upstream answers the bypassed client first, so the other clients are blocked with the name in
/// the cache.
///
/// Breaks: a `mode` that the server reads at its start alone; a group that takes the mode of the
/// server; a group with `blocking = false` that blocks; a bypass list that the query path does not
/// get; an allow entry that is read after the block.
#[test]
fn each_client_gets_the_blocked_answer_of_its_group_in_every_mode() {
    let upstream = Upstream::start(vec![
        address("ads.example.net.", 7),
        address("good.ads.example.net.", 8),
    ]);
    let root = Root::new(
        "",
        &[
            ("server.toml", &upstream.forwarding()),
            (
                "blocking.toml",
                "bypass = [\"127.0.0.4\"]\n\n\
                 [[block]]\nname = \"ads.example.net\"\n\n\
                 [[allow]]\nname = \"good.ads.example.net\"\n",
            ),
            ("clients.toml", CLIENTS),
        ],
    );
    let server = root.start();
    let zero = (v4([0, 0, 0, 0]), v6(Ipv6Addr::UNSPECIFIED));
    let nodata = (empty(Rcode::NOERROR), empty(Rcode::NOERROR));
    let nxdomain = (empty(Rcode::NXDOMAIN), empty(Rcode::NXDOMAIN));
    let own = (
        v4([192, 0, 2, 53]),
        v6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53)),
    );
    // The first mode is the default, so no request sets it.
    let modes = [
        ("zero", None, zero),
        ("nodata", Some(r#"{"mode": "nodata"}"#), nodata),
        ("nxdomain", Some(r#"{"mode": "nxdomain"}"#), nxdomain),
        (
            "address",
            Some(r#"{"mode": "address", "block_v4": "192.0.2.53", "block_v6": "2001:db8::53"}"#),
            own,
        ),
    ];
    for (mode, change, (a, aaaa)) in modes {
        if let Some(change) = change {
            server.api("PATCH", "/api/blocking", change);
        }
        let ask = |client, name, qtype| given(&server.ask_from(client, Over::Udp, name, qtype));
        // Every address of 127.0.0.0/8 binds on Linux alone, so the other clients are there alone.
        if cfg!(target_os = "linux") {
            for (client, expected) in [(BYPASSED, at(7)), (OPEN, at(7)), (GUEST, at(99))] {
                assert_eq!(
                    ask(client, "ads.example.net.", RecordType::A),
                    expected,
                    "{client} in the mode {mode}"
                );
            }
        }
        assert_eq!(ask(PLAIN, "ads.example.net.", RecordType::A), a, "{mode}");
        assert_eq!(
            ask(PLAIN, "ads.example.net.", RecordType::AAAA),
            aaaa,
            "{mode}"
        );
        assert_eq!(
            ask(PLAIN, "x.ads.example.net.", RecordType::A),
            a,
            "a name under the entry in the mode {mode}"
        );
        assert_eq!(
            ask(PLAIN, "good.ads.example.net.", RecordType::A),
            at(8),
            "the allowed name in the mode {mode}"
        );
    }
    upstream.check();
    server.stop();
}

/// The switch turns blocking off and on again in a running server, and a switch that is off does
/// not outlive a restart. Breaks: a switch that the query path does not read; a request that turns
/// blocking off and never on; a server that starts with the switch of its last run.
#[test]
fn blocking_goes_off_and_on_by_the_switch_and_is_on_after_a_restart() {
    let upstream = Upstream::start(vec![address("ads.example.net.", 7)]);
    let root = Root::new(
        "",
        &[
            ("server.toml", &upstream.forwarding()),
            ("blocking.toml", "[[block]]\nname = \"ads.example.net\"\n"),
        ],
    );
    let server = root.start();
    let ask = |server: &Whole<'_>| given(&server.ask(Over::Udp, "ads.example.net.", RecordType::A));
    let switch = |server: &Whole<'_>, body| server.api("PUT", "/api/blocking/state", body);
    let blocked = v4([0, 0, 0, 0]);

    assert_eq!(ask(&server), blocked, "at the start");
    switch(&server, r#"{"disabled": true, "seconds": 600}"#);
    assert_eq!(ask(&server), at(7), "off for ten minutes");
    switch(&server, r#"{"disabled": false}"#);
    assert_eq!(ask(&server), blocked, "on again");
    switch(&server, r#"{"disabled": true}"#);
    assert_eq!(ask(&server), at(7), "off with no end");
    server.stop();

    let server = root.start();
    assert_eq!(ask(&server), blocked, "after the restart");
    upstream.check();
    server.stop();
}
