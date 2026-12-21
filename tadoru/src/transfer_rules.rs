//! The rules of a zone transfer as the binary builds them for the query path. A config root goes
//! through `config::load` and [`crate::build_settings`], as a revision does, and each decision runs
//! through `DnsService::handle_stream`, which asks `Policy::may_transfer`. These tests ask the
//! pipeline below the listeners, and `tests/zone_transfer.rs` asks the listener of the built
//! binary.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, SocketAddr};
use tadoru_core::Revision;

use dns_proto::transfer::{Limits, Mode, Reader, Step, Transferred};
use dns_proto::{Class, Edns, Message, Name, Opcode, Question, Rcode, RecordType};
use pipeline::{DnsService, Ended, QueryContext, Response, Streamed, Transport};

/// A client that only the rule of `[zones]` allows.
const A: &str = "192.0.2.53";
/// A client that only the rule of the zone `own.example` allows.
const B: &str = "198.51.100.53";

/// What one transfer query got.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// The pipeline admitted a transfer of the zone that was asked.
    Transfer,
    /// REFUSED with Extended DNS Error 18 and no record.
    Refused,
}

/// The `server.toml` of the config test: one rule of `[zones]`, which allows A.
const ZONES_ALLOW_A: &str = "[[zones.transfer.allow]]\nfrom = [\"192.0.2.0/24\"]\n";

/// [`ZONES_ALLOW_A`] where every address may ask the zones, as every zone let it before the default
/// narrowed to the private ranges, so the rules of the transfers decide alone.
fn open_zones_allow_a() -> String {
    format!("[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\n{ZONES_ALLOW_A}")
}

/// A service that runs the settings the binary builds from a config root with `server` as its
/// `server.toml` and four zones:
/// - `open.example`, with no rule of its own;
/// - `own.example`, whose rule allows B alone;
/// - `closed.example`, with `[transfer]` and no rule;
/// - `narrow.example`, with no rule of its own and a `query_from` that leaves A out.
fn service_of(server: &str) -> (tempfile::TempDir, DnsService) {
    service_with(server, "[[transfer.allow]]\nfrom = [\"198.51.100.0/24\"]\n")
}

/// [`service_of`] where the rules of `own.example` are `own` in place of the one that allows B.
fn service_with(server: &str, own: &str) -> (tempfile::TempDir, DnsService) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    std::fs::create_dir_all(&roots.config.path).unwrap();
    std::fs::write(roots.config.path.join("server.toml"), server).unwrap();
    config::prepare(&roots).unwrap();
    for (id, apex, keys) in [
        ("open", "open.example", ""),
        ("own", "own.example", own),
        ("closed", "closed.example", "[transfer]\nallow = []\n"),
        (
            "narrow",
            "narrow.example",
            "query_from = [\"192.0.2.128/25\"]\n",
        ),
    ] {
        let directory = roots.config.path.join("zones").join(id);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("zone.toml"),
            format!("name = \"{apex}\"\n{keys}"),
        )
        .unwrap();
        std::fs::write(
            directory.join("records.zone"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.168.1.5\n",
        )
        .unwrap();
    }
    let config = config::load(&roots).unwrap();
    let snapshot = settings::Snapshot::new(
        Revision::new(1),
        config.node,
        config.server,
        config.blocking,
        config.clients,
        config.patterns,
        config.zones,
    );
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        crate::build_settings(&snapshot, &crate::Walking::default()),
    );
    (dir, service)
}

/// An AXFR query for `apex`, with an OPT record so a refusal can carry its code.
fn axfr(id: u16, apex: &str) -> Vec<u8> {
    let question = Question {
        name: Name::from_text(apex).unwrap(),
        qtype: RecordType::AXFR,
        qclass: Class::IN,
    };
    let mut query = Message::query(id, Opcode::QUERY, question);
    query.edns = Some(Edns::new(1232));
    let mut bytes = Vec::new();
    query.write(&mut bytes).unwrap();
    bytes
}

/// What `client` gets for an AXFR of `apex` over plain TCP, through the stream entry.
async fn verdict(service: &DnsService, apex: &str, client: &str) -> Verdict {
    let client: IpAddr = client.parse().unwrap();
    let context = QueryContext::new(
        pipeline::PeerAddress::new(SocketAddr::new(client, 53535)).unwrap(),
        "192.0.2.1:53".parse().unwrap(),
        Transport::Tcp,
        1232,
        pipeline::Relays::PLAIN,
    );
    let mut out = Vec::new();
    match service
        .handle_stream(&axfr(0x5a01, apex), context, &mut out)
        .await
    {
        Streamed::Transfer(transfer) => {
            assert_eq!(transfer.apex(), &Name::from_text(apex).unwrap());
            transfer.end(Ended::Sent);
            Verdict::Transfer
        }
        Streamed::Once(Response::Answered) => {
            let answer = Message::parse(&out).unwrap();
            assert_eq!(answer.rcode(), Rcode::REFUSED, "{apex} for {client}");
            assert!(answer.answers.is_empty(), "{apex} for {client}");
            let codes: Vec<u16> = answer
                .edns
                .as_ref()
                .map(|edns| {
                    edns.extended_errors()
                        .filter_map(Result::ok)
                        .map(|error| error.code().value())
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(codes, [18], "{apex} for {client}");
            Verdict::Refused
        }
        Streamed::Once(other) => panic!("{apex} for {client}: {other:?}"),
    }
}

/// The six decisions of the config test, as the binary builds them: the rule of `[zones]` covers
/// a zone with no rule of its own, the rules of a zone replace it whole, and `[transfer]` with no
/// rule closes the zone. Beside them, `query_from` still refuses a client that the rule of
/// `[zones]` allows, so both fields of the settings reach the decision.
#[tokio::test]
async fn the_rules_that_the_binary_builds_decide_each_transfer() {
    let (_dir, service) = service_of(&open_zones_allow_a());
    // By hand, as the table of `the_rules_of_a_zone_replace_those_of_the_table_whole` in
    // `config` reads: whether A, then B, can transfer each zone.
    for (apex, wanted) in [
        ("open.example", [Verdict::Transfer, Verdict::Refused]),
        ("own.example", [Verdict::Refused, Verdict::Transfer]),
        ("closed.example", [Verdict::Refused, Verdict::Refused]),
    ] {
        let got = [
            verdict(&service, apex, A).await,
            verdict(&service, apex, B).await,
        ];
        assert_eq!(got, wanted, "{apex}");
    }
    assert_eq!(
        verdict(&service, "narrow.example", A).await,
        Verdict::Refused,
        "a client outside query_from"
    );
}

/// `query_from` of `[zones]`, which `build_settings` hands to the pipeline beside the rules, still
/// refuses a client that the rule of `[zones]` allows, for a zone with no `query_from` of its own.
/// The control is `open.example` for A under the same rule and no `query_from`, in the first test,
/// which transfers.
#[tokio::test]
async fn the_query_from_of_zones_refuses_a_client_that_the_rule_allows() {
    let server = format!("[zones]\nquery_from = [\"192.0.2.128/25\"]\n\n{ZONES_ALLOW_A}");
    let (_dir, service) = service_of(&server);
    assert_eq!(
        verdict(&service, "open.example", A).await,
        Verdict::Refused,
        "a client outside query_from of [zones]"
    );
    assert_eq!(
        verdict(&service, "open.example", "192.0.2.200").await,
        Verdict::Transfer,
        "a client inside query_from of [zones] and the rule"
    );
}

/// The shipped `server.toml` holds its rule in a comment, so no client can transfer a zone with no
/// rule of its own, loopback included. The control is the same zone under the rule of `[zones]`,
/// in the test above.
#[tokio::test]
async fn the_shipped_server_toml_allows_nobody() {
    let (_dir, service) = service_of(settings::ConfigFile::Server.default_text());
    for client in [A, B, "127.0.0.1", "::1"] {
        assert_eq!(
            verdict(&service, "open.example", client).await,
            Verdict::Refused,
            "{client}"
        );
    }
}

/// A client that the rule of `[zones]` allows reads the zone back whole, through the reader of a
/// secondary: the SOA, and the two records of the file, written here by hand.
#[tokio::test]
async fn an_allowed_client_reads_the_zone_back_whole() {
    let (_dir, service) = service_of(&open_zones_allow_a());
    let context = QueryContext::new(
        pipeline::PeerAddress::new(SocketAddr::new(A.parse().unwrap(), 53535)).unwrap(),
        "192.0.2.1:53".parse().unwrap(),
        Transport::Tcp,
        1232,
        pipeline::Relays::PLAIN,
    );
    let mut out = Vec::new();
    let Streamed::Transfer(transfer) = service
        .handle_stream(&axfr(0x5a02, "open.example"), context, &mut out)
        .await
    else {
        panic!("no transfer for A");
    };
    let mut reader = Reader::new(
        0x5a02,
        Name::from_text("open.example").unwrap(),
        Mode::Axfr,
        Limits {
            records: 100,
            messages: 10,
            octets: 1 << 20,
        },
    );
    let mut whole = None;
    for message in transfer.messages() {
        match reader.read(&message.unwrap()).unwrap() {
            Step::More(next) => reader = next,
            Step::Done(done) => {
                whole = Some(done);
                break;
            }
        }
    }
    transfer.end(Ended::Sent);
    let Some(Transferred::Whole { soa, records }) = whole else {
        panic!("not a whole zone");
    };
    assert_eq!(soa.name.to_string(), "open.example.");
    assert_eq!(soa.record_type(), RecordType::SOA);
    let mut held: Vec<(String, RecordType)> = records
        .iter()
        .map(|record| (record.name.to_string(), record.record_type()))
        .collect();
    held.sort_by_key(|(owner, kind)| (owner.clone(), kind.value()));
    assert_eq!(
        held,
        [
            ("ns.open.example.".to_owned(), RecordType::A),
            ("open.example.".to_owned(), RecordType::NS),
        ]
    );
}

/// A rule that needs TLS or QUIC never lets a plain TCP transfer in, in `[zones]` and in a zone of
/// its own, though the address is in its `from`: `encrypted = true`, and a pin. Such a rule takes
/// DNS over TLS on TLS 1.3 or DNS over QUIC alone. The control is each rule without the key, which
/// transfers. Break: `allows` that drops the condition of the channel.
#[tokio::test]
async fn a_rule_that_needs_an_encrypted_channel_refuses_plain_tcp() {
    let pin = format!(
        "client_certificate = [{:?}]\n",
        dns_proto::KeyPin::new([7; 32]).to_string()
    );
    let open = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\n";
    for (channel, wanted) in [
        ("", Verdict::Transfer),
        ("encrypted = true\n", Verdict::Refused),
        (pin.as_str(), Verdict::Refused),
    ] {
        let server = format!("{open}{ZONES_ALLOW_A}{channel}");
        let own = format!("[[transfer.allow]]\nfrom = [\"198.51.100.0/24\"]\n{channel}");
        let (_dir, service) = service_with(&server, &own);
        assert_eq!(
            verdict(&service, "open.example", A).await,
            wanted,
            "[zones] with {channel:?}"
        );
        assert_eq!(
            verdict(&service, "own.example", B).await,
            wanted,
            "the zone with {channel:?}"
        );
    }
}
