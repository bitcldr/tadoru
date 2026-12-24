//! The recursive mode against a root and two zones on loopback. The walk starts at the root hint.
//! The zone `com` is signed, and `net` is not.

use std::net::Ipv4Addr;

use dns_proto::{Flags, RData, Rcode, RecordType};

use crate::scratch::{COM_SERVER, Fault, NET_SERVER, ROOT_SERVER, Scratch, Server, net_answers};
use crate::server::{Given, Over, Root, Whole, given};
use crate::signed::anchor_of;
use crate::upstream::{self, name};

/// The servers of the scratch root and its zones, on a runtime of their own.
struct Servers {
    root: Server,
    com: Server,
    net: Server,
    anchor: String,
    runtime: tokio::runtime::Runtime,
}

impl Servers {
    /// The servers of a root with `fault`.
    fn new(fault: Fault) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let scratch = Scratch::new();
        let zone = scratch.zone(1, fault);
        let key = zone.iter().find_map(|record| match &record.rdata {
            RData::Dnskey(key) => Some(anchor_of(key)),
            _ => None,
        });
        let (root, com, net) = runtime.block_on(async {
            (
                Server::root(&zone).await,
                Server::authority(scratch.com_answers()).await,
                Server::authority(net_answers()).await,
            )
        });
        Self {
            root,
            com,
            net,
            anchor: key.expect("the key of the root"),
            runtime,
        }
    }

    /// The roots of a server that walks from this root, with `net` as the server of `net`, and validates
    /// what it finds. The routes hold every address of the zones, so no query leaves the machine.
    fn walked(&self, net: &Server) -> Root {
        let mut root = Root::new(
            // With no time of grace, the clock judges the signatures from the start.
            "clock_grace_minutes = 0\n",
            &[(
                "server.toml",
                &format!(
                    "resolution = \"recurse\"\n\
                     root_hints = [\"{ROOT_SERVER}\"]\n\
                     dnssec_validation = true\n\
                     resolution_deadline_ms = 8000\n"
                ),
            )],
        );
        root.anchor(&self.anchor);
        let routes = [
            self.root.route(ROOT_SERVER),
            self.com.route(COM_SERVER),
            net.route(NET_SERVER),
        ]
        .map(|(address, socket)| format!("{address}={socket}"));
        root.variable("TADORU_TEST_WALK_ROUTES", routes.join(","));
        root
    }
}

/// The answer for the address of `name` and its AD, to a query with AD, and with CD where `checks`.
fn asked(server: &Whole<'_>, name: &str, checks: bool) -> (Given, bool) {
    let flags = |flags: Flags| {
        flags
            .with_authentic_data(true)
            .with_checking_disabled(checks)
    };
    let client = Ipv4Addr::LOCALHOST;
    let answer = server.ask_with(flags, client, Over::Udp, name, RecordType::A);
    (given(&answer), answer.flags.authentic_data())
}

fn address(last: u8) -> RData<'static> {
    RData::A(Ipv4Addr::new(192, 0, 2, last))
}

/// The walk answers from the root down. A name of the signed zone is authentic, and one of the zone
/// that the root proves unsigned is not. A broken signature is SERVFAIL, and a client that checks
/// for itself gets the data. An alias from the signed zone into the other is followed, and the
/// answer is not authentic.
///
/// Breaks: a walk that does not get `root_hints`; a walk that validates nothing; an unsigned zone
/// taken as bogus; AD on an answer with an unsigned half; a report of the upstreams with no walk.
#[test]
fn a_walk_from_the_root_tells_signed_unsigned_and_broken_apart() {
    let servers = Servers::new(Fault::None);
    let root = servers.walked(&servers.net);
    let server = root.start();
    let found = |records, authentic| ((Rcode::NOERROR, records), authentic);
    let failed = ((Rcode::SERVFAIL, vec![]), false);
    let alias = vec![RData::Cname(name("www.net.")), address(81)];
    for (name, checks, expected) in [
        ("www.com.", false, found(vec![address(80)], true)),
        ("www.net.", false, found(vec![address(81)], false)),
        ("bad.com.", false, failed),
        ("bad.com.", true, found(vec![address(82)], false)),
        ("alias.com.", false, found(alias, false)),
    ] {
        let answer = asked(&server, name, checks);
        assert_eq!(answer, expected, "{name}, CD {checks}");
    }
    for (zone, fake) in [
        ("the root", &servers.root),
        ("com", &servers.com),
        ("net", &servers.net),
    ] {
        assert!(fake.queries() > 0, "no query reached the server of {zone}");
    }
    let report = server.read("/api/stats/upstreams", &server.administrator());
    assert_eq!(report["upstreams"], serde_json::json!([]), "{report}");
    let answered = report["walk"]["answered"].as_u64().expect("the count");
    let queries = servers.root.queries() + servers.com.queries() + servers.net.queries();
    assert!((3..=queries as u64).contains(&answered), "{report}");
    server.stop();
}

/// Where the signature over the DS set of `com` is broken at the root, every name of `com` is
/// SERVFAIL, and `net` still answers. Break: a DS set that fails its check taken as no DS set.
#[test]
fn a_broken_ds_set_at_the_root_fails_its_zone_alone() {
    let servers = Servers::new(Fault::BrokenDs);
    let root = servers.walked(&servers.net);
    let server = root.start();
    let failed = ((Rcode::SERVFAIL, vec![]), false);
    assert_eq!(asked(&server, "www.com.", false), failed);
    let net = ((Rcode::NOERROR, vec![address(81)]), false);
    assert_eq!(asked(&server, "www.net.", false), net);
    assert!(servers.root.queries() > 0 && servers.net.queries() > 0);
    server.stop();
}

/// The route of an address decides which server answers for it. With the address of the server of
/// `net` routed to another server, the answer is the one of that server, and the server of `net`
/// gets no query. Break: a walk that does not read its routes, which asks port 53 outside this
/// machine.
#[test]
fn the_route_of_an_address_decides_who_answers_for_it() {
    let servers = Servers::new(Fault::None);
    let www = (name("www.net."), RecordType::A);
    let other = servers.runtime.block_on(Server::authority(
        [(www, vec![upstream::address("www.net.", 99)])].into(),
    ));
    let root = servers.walked(&other);
    let server = root.start();
    let found = ((Rcode::NOERROR, vec![address(99)]), false);
    assert_eq!(asked(&server, "www.net.", false), found);
    assert!(other.queries() > 0, "no query reached the other server");
    assert_eq!(servers.net.queries(), 0, "a query past the route");
    server.stop();
}
