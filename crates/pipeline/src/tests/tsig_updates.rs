//! The condition `key` of the rules of updates, as the update path reads it: the sender with its
//! key and its way, from the TSIG step to the request that the applier gets. The denials come
//! first, each beside the request that passes.
//!
//! The service holds [`KEY`] and [`SECOND`]. A test names the rules of `example.test.`. Each
//! request that the policy lets in goes to a channel, whose end answers NOERROR, so a test reads
//! the sender of the request that the applier would get.

use std::sync::atomic::{AtomicU16, Ordering};

use super::tsig::{KEY, key, now, refusal_of};
use super::*;
use crate::update::{UpdateAnswer, UpdateRequest, UpdateResult};
use dns_proto::tsig::TsigError;
use dns_proto::{Record, Ttl};
use tadoru_core::tsig::{Asked as ClientSide, Replays};
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};
use tokio::sync::mpsc;
use zone::{NamePattern, UpdatePolicy, UpdateRule, UpdateTypes};

/// A second key that the service holds.
const SECOND: &str = "second.example.test.";

/// A key that the service does not hold.
const UNHELD: &str = "unheld.example.test.";

/// The secret of the keys of [`super::tsig`].
const SECRET: &[u8] = b"a secret of thirty-two octets!!!";

/// The client of a plain request, the load balancer of `proxy_protocol_from`, and the client that
/// its header names.
const CLIENT: &str = "192.0.2.1";
const BALANCER: &str = "203.0.113.1";
const CLAIMED: &str = "192.0.2.10";

/// The zone of these tests.
const EXAMPLE: &str = "$TTL 300\n\
    @     IN SOA ns.example.test. admin.example.test. ( 7 3600 600 604800 300 )\n\
    @     IN NS  ns.example.test.\n\
    ns    IN A   192.0.2.53\n";

/// The ID of the next update, so no two updates of a test carry the same octets: the replay book
/// refuses a signed update that it saw.
static NEXT_ID: AtomicU16 = AtomicU16::new(0x5a00);

fn nets(list: &[&str]) -> Vec<dns_proto::IpNet> {
    list.iter()
        .map(|net| dns_proto::IpNet::parse(net).expect("a range"))
        .collect()
}

/// A rule of `from`, of the keys `keys`, of `names` and of `types`, with `udp`.
fn rule(from: &[&str], keys: &[&str], names: &[&str], types: UpdateTypes, udp: bool) -> UpdateRule {
    UpdateRule::with_keys(
        nets(from),
        keys.iter()
            .map(|name| Name::from_text(name).expect("a name"))
            .collect(),
        names
            .iter()
            .map(|text| NamePattern::parse(text).expect("a pattern"))
            .collect(),
        types,
        udp,
    )
    .expect("a rule")
}

fn of_a() -> UpdateTypes {
    UpdateTypes::Only(vec![RecordType::A])
}

/// A service of `example.test.` under `rules`, whose zones answer `query_from`, that holds [`KEY`]
/// and [`SECOND`], with [`BALANCER`] in `proxy_protocol_from`. Its updates go to the receiver.
fn served_from(
    rules: Vec<UpdateRule>,
    query_from: &[&str],
) -> (DnsService, mpsc::UnboundedReceiver<UpdateRequest>) {
    let zone = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test.").expect("a name"),
        EXAMPLE,
    )
    .expect("a zone")
    .with_policy(UpdatePolicy::new(rules));
    let mut keys = TsigKeys::new();
    for name in [KEY, SECOND] {
        let held = TsigKey::new(
            &Name::from_text(name).expect("a name"),
            TsigAlgorithm::HmacSha256,
            SECRET,
        );
        keys.add(held.expect("a key")).expect("room");
    }
    let (channel, requests) = mpsc::unbounded_channel();
    let service = DnsService::new()
        .built_with(Settings {
            zones: Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones")),
            zone_query_from: nets(query_from),
            proxy_protocol_from: nets(&[BALANCER]),
            ..settings()
        })
        .with_updates(channel)
        .with_tsig(
            Arc::new(ArcSwap::from_pointee(keys)),
            Arc::new(Replays::new()),
        );
    (service, requests)
}

/// [`served_from`] with zones that every address may ask.
fn served(rules: Vec<UpdateRule>) -> (DnsService, mpsc::UnboundedReceiver<UpdateRequest>) {
    served_from(rules, &["0.0.0.0/0", "::/0"])
}

/// An update of `example.test.` with `records` in its update section, and an OPT record, so a
/// connection carries its codes.
fn update_of(records: &[Record<'_>]) -> Vec<u8> {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&[0x28, 0x00, 0x00, 0x01, 0x00, 0x00]);
    out.extend_from_slice(&u16::try_from(records.len()).expect("a count").to_be_bytes());
    out.extend_from_slice(&[0x00, 0x01]);
    Name::from_text("example.test.")
        .expect("a name")
        .write(&mut out);
    out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    for record in records {
        record.write(&mut out).expect("a record");
    }
    // The OPT record: the root, type 41, a payload of 1232, no flags and no data.
    out.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    out
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(
        Name::from_text(owner).expect("a name"),
        Class::IN,
        Ttl::new(300).expect("a time to live"),
        rdata,
    )
}

/// An add of an A record at `owner`.
fn adding(owner: &str) -> Vec<u8> {
    update_of(&[record(
        owner,
        RData::A("192.0.2.77".parse().expect("an address")),
    )])
}

/// An add of an NS record at the apex.
fn adding_apex_ns() -> Vec<u8> {
    let target = Name::from_text("ns2.example.test.").expect("a name");
    update_of(&[record("example.test.", RData::Ns(target))])
}

/// A query from `peer` over `transport`.
fn from(peer: &str, transport: Transport) -> QueryContext {
    let peer = crate::tests::peer(SocketAddr::new(peer.parse().expect("an address"), 40000));
    context(transport).with_client(peer)
}

/// A datagram from the load balancer with a PROXY header that named `claimed`, or no client.
fn relayed(claimed: Option<&str>) -> QueryContext {
    let header = Relays::Ip {
        proxy_header: true,
        http: None,
    };
    let ctx = from(BALANCER, Transport::Udp).with_relays(header);
    match claimed {
        Some(claimed) => ctx
            .with_client_address(claimed.parse().expect("an address"))
            .expect("a claim a rule can name"),
        None => ctx,
    }
}

/// What the service did with one update.
struct Sent {
    /// The sender of the request that reached the applier, or `None` where none did.
    sender: Option<zone::Sender>,
    /// The answer as it went, with its TSIG record.
    out: Vec<u8>,
}

impl Sent {
    fn rcode(&self) -> Rcode {
        Message::parse(&self.out).expect("an answer").rcode()
    }

    /// The Extended DNS Errors of the answer.
    fn codes(&self) -> Vec<u16> {
        Message::parse(&self.out)
            .expect("an answer")
            .edns
            .iter()
            .flat_map(|edns| edns.extended_errors())
            .filter_map(Result::ok)
            .map(|error| error.code().value())
            .collect()
    }
}

/// `query` signed by `signer` where given, sent to `service` with `ctx`. A request that reaches
/// the channel is answered NOERROR. A signed answer is checked by the client side, which must
/// pass. Every refusal of the TSIG step goes back unchecked.
async fn sent(
    service: &DnsService,
    requests: &mut mpsc::UnboundedReceiver<UpdateRequest>,
    mut query: Vec<u8>,
    signer: Option<&str>,
    ctx: QueryContext,
) -> Sent {
    let check = signer.map(|signer| {
        ClientSide::sign(&mut query, key(signer, TsigAlgorithm::HmacSha256), now())
            .expect("a signature")
    });
    let (sender, out) = answered(service, requests, query, ctx).await;
    if let Some(asked) = &check
        && refusal_of(&out).0 != Rcode::NOTAUTH
    {
        asked.check_reply(&out, now()).expect("the answer checks");
    }
    Sent { sender, out }
}

/// The answer of `service` to `query` with `ctx`, and the sender of the request that reached the
/// channel.
async fn answered(
    service: &DnsService,
    requests: &mut mpsc::UnboundedReceiver<UpdateRequest>,
    query: Vec<u8>,
    ctx: QueryContext,
) -> (Option<zone::Sender>, Vec<u8>) {
    let service = service.clone();
    let mut task = tokio::spawn(async move {
        let mut out = Vec::new();
        match ctx.transport() {
            Transport::Udp => {
                service.handle(&query, ctx, &mut out).await;
            }
            _ => {
                service.handle_stream(&query, ctx, &mut out).await;
            }
        }
        out
    });
    tokio::select! {
        biased;
        request = requests.recv() => {
            let request = request.expect("a request");
            let sender = request.sender.clone();
            request.reply.send(UpdateAnswer {
                rcode: Rcode::NOERROR,
                result: UpdateResult::Applied,
                extended: None,
            });
            (Some(sender), task.await.expect("the query"))
        }
        out = &mut task => (None, out.expect("the query")),
    }
}

/// The denial first: a rule of a key alone refuses an unsigned update and an update of another key
/// that the server holds, each with no code, so neither learns that the zone exists. Neither
/// reaches the applier. The control: the update of the key reaches it, with the key in lower case.
/// Breaks: the sender built without its key (the control fails), or the rule matched by its
/// address alone (the denials fail).
#[tokio::test]
async fn a_rule_of_a_key_takes_its_key_alone() {
    let (service, mut requests) =
        served(vec![rule(&[], &[KEY], &["*.example.test"], of_a(), false)]);
    for (signer, transport) in [(None, Transport::Tcp), (Some(SECOND), Transport::Tcp)] {
        let ctx = from(CLIENT, transport);
        let got = sent(
            &service,
            &mut requests,
            adding("a.example.test."),
            signer,
            ctx,
        )
        .await;
        assert_eq!(got.sender.clone(), None, "{signer:?}");
        assert_eq!(
            (got.rcode(), got.codes()),
            (Rcode::REFUSED, vec![]),
            "{signer:?}"
        );
    }
    let ctx = from(CLIENT, Transport::Tcp);
    let got = sent(
        &service,
        &mut requests,
        adding("a.example.test."),
        Some("XFR.Example.Test."),
        ctx,
    )
    .await;
    let sender = got
        .sender
        .clone()
        .expect("the update of the key reaches the applier");
    assert_eq!(sender.key().map(ToString::to_string).as_deref(), Some(KEY));
    assert_eq!(sender.way(), zone::Transport::Stream);
    assert_eq!(got.rcode(), Rcode::NOERROR);
}

/// A key that the server does not hold gets BADKEY at the TSIG step, unsigned, and its update meets
/// no rule: neither the rule of that key nor a rule by address that holds the client. Breaks: a
/// `Foreign` update passed on as signed by its key, or as unsigned.
#[tokio::test]
async fn a_key_that_the_server_does_not_hold_meets_no_rule() {
    let (service, mut requests) = served(vec![
        rule(&[], &[UNHELD], &["*.example.test"], of_a(), true),
        rule(&[CLIENT], &[], &["*.example.test"], of_a(), true),
    ]);
    for transport in [Transport::Udp, Transport::Tcp] {
        let ctx = from(CLIENT, transport);
        let got = sent(
            &service,
            &mut requests,
            adding("a.example.test."),
            Some(UNHELD),
            ctx,
        )
        .await;
        assert_eq!(got.sender.clone(), None, "{transport:?}");
        let (rcode, error, signed) = refusal_of(&got.out);
        assert_eq!(
            (rcode, error, signed),
            (Rcode::NOTAUTH, Some(TsigError::BADKEY), false)
        );
    }
}

/// The updates of nsupdate, signed by each key: for each of the nine algorithms, the update that
/// nsupdate sent in the fixture of `tadoru-core`, with its TSIG record cut and signed again now by
/// the key of the fixture. Over UDP and TCP, each reaches the applier with its key, and its answer
/// checks. Break: the record cut with ARCOUNT left as it was, so the update does not read.
#[tokio::test]
async fn the_updates_of_nsupdate_signed_by_each_key_reach_the_applier() {
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../core/tests/fixtures/tsig");
    let mut seen = 0;
    for entry in std::fs::read_dir(&fixtures).expect("the fixtures") {
        let path = entry.expect("an entry").path();
        // `pointer.json` holds a query alone, with its key name as a pointer.
        if path.file_name().is_some_and(|name| name == "pointer.json") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a fixture");
        let fixture: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        let name = fixture["key"]["name"].as_str().expect("a key name");
        let algorithm = fixture["key"]["algorithm"]
            .as_str()
            .and_then(TsigAlgorithm::from_name)
            .expect("an algorithm");
        let secret = hex(fixture["key"]["secret_hex"].as_str().expect("a secret"));
        let signer = Arc::new(
            TsigKey::new(&Name::from_text(name).expect("a name"), algorithm, &secret)
                .expect("a key"),
        );
        let update = fixture["exchanges"]
            .as_array()
            .expect("the exchanges")
            .iter()
            .find(|exchange| exchange["case"] == "update")
            .expect("an update");
        let wire = hex(update["messages"][0]["wire"].as_str().expect("the wire"));
        let found = dns_proto::tsig::find(&wire).expect("a record that reads");
        let unsigned = dns_proto::tsig::without(&found.expect("the record of nsupdate"));
        let apex = dns_proto::Update::parse(&unsigned)
            .expect("an update")
            .zone()
            .name
            .clone()
            .into_owned();
        let zone = zone::Zone::read(
            zone::ZoneId::new("fixture").expect("an id"),
            apex,
            EXAMPLE_AT,
        )
        .expect("a zone")
        .with_policy(UpdatePolicy::new(vec![
            UpdateRule::with_keys(
                Vec::new(),
                vec![Name::from_text(name).expect("a name")],
                vec![
                    NamePattern::parse(&format!("*.{}", zone_text(&unsigned))).expect("a pattern"),
                ],
                UpdateTypes::Every,
                true,
            )
            .expect("a rule"),
        ]));
        let mut keys = TsigKeys::new();
        keys.add(
            TsigKey::new(&Name::from_text(name).expect("a name"), algorithm, &secret)
                .expect("a key"),
        )
        .expect("room");
        let (channel, mut requests) = mpsc::unbounded_channel();
        let service = DnsService::new()
            .built_with(Settings {
                zones: Arc::new(
                    zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones"),
                ),
                ..settings()
            })
            .with_updates(channel)
            .with_tsig(
                Arc::new(ArcSwap::from_pointee(keys)),
                Arc::new(Replays::new()),
            );
        for (at, transport) in [Transport::Udp, Transport::Tcp].into_iter().enumerate() {
            let mut query = unsigned.clone();
            // Another ID for each copy, so the replay book takes both.
            query[1] = query[1].wrapping_add(u8::try_from(at).expect("a small count"));
            let asked = ClientSide::sign(&mut query, Arc::clone(&signer), now()).expect("signed");
            let (sender, out) =
                answered(&service, &mut requests, query, from(CLIENT, transport)).await;
            let sender = sender.unwrap_or_else(|| panic!("{}: no request", path.display()));
            assert_eq!(sender.key(), Some(&Name::from_text(name).expect("a name")));
            asked
                .check_reply(&out, now())
                .unwrap_or_else(|fault| panic!("{}: {fault:?}", path.display()));
        }
        seen += 1;
    }
    assert_eq!(seen, 9, "a fixture for each algorithm");
}

/// The records of the zone of a fixture, at its apex.
const EXAMPLE_AT: &str = "$TTL 300\n\
    @     IN SOA ns admin ( 7 3600 600 604800 300 )\n\
    @     IN NS  ns\n\
    ns    IN A   192.0.2.53\n";

/// The name of the zone section of `update`, in presentation form without its last dot.
fn zone_text(update: &[u8]) -> String {
    let zone = dns_proto::Update::parse(update)
        .expect("an update")
        .zone()
        .name
        .to_string();
    zone.trim_end_matches('.').to_owned()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// The key of a rule compares without case: a rule that names the key in mixed case takes the
/// update that the key signs, whose name the TSIG step gives in lower case. Break: `names_key`
/// that compares the octets of the two names with their case.
#[tokio::test]
async fn the_key_of_a_rule_compares_without_case() {
    let (service, mut requests) = served(vec![rule(
        &[],
        &["XFR.Example.TEST."],
        &["*.example.test"],
        of_a(),
        true,
    )]);
    let ctx = from(CLIENT, Transport::Udp);
    let got = sent(
        &service,
        &mut requests,
        adding("a.example.test."),
        Some(KEY),
        ctx,
    )
    .await;
    assert!(
        got.sender.is_some(),
        "the rule takes its key in another case"
    );
}

/// The PROXY header: a signed update over UDP behind a header reaches the applier under a rule of
/// its key, as a relayed sender whose address is the claim. The same update under a rule by
/// address that takes UDP and holds the claim is REFUSED. An unsigned one is REFUSED before every
/// rule, and counts as `proxy_datagram`. A header that names no client is judged as the load
/// balancer under a rule of the key. A claim with no header is a relayed sender too. Breaks: a
/// signed relayed update refused as before, or one that meets every rule.
#[test]
fn a_relayed_update_meets_the_rules_of_a_key_alone() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let by_address = rule(&[CLAIMED, BALANCER], &[], &["*.example.test"], of_a(), true);
            let (service, mut requests) = served(vec![by_address.clone()]);
            let signed = sent(
                &service,
                &mut requests,
                adding("a.example.test."),
                Some(KEY),
                relayed(Some(CLAIMED)),
            )
            .await;
            assert_eq!(
                (signed.sender.clone(), signed.rcode()),
                (None, Rcode::REFUSED)
            );
            let unsigned = sent(
                &service,
                &mut requests,
                adding("a.example.test."),
                None,
                relayed(Some(CLAIMED)),
            )
            .await;
            assert_eq!(
                (unsigned.sender.clone(), unsigned.rcode()),
                (None, Rcode::REFUSED)
            );

            let keyed = rule(
                &[CLAIMED, BALANCER],
                &[KEY],
                &["*.example.test"],
                of_a(),
                true,
            );
            let (service, mut requests) = served(vec![keyed]);
            let got = sent(
                &service,
                &mut requests,
                adding("a.example.test."),
                Some(KEY),
                relayed(Some(CLAIMED)),
            )
            .await;
            let sender = got.sender.expect("a relayed update of the key");
            assert_eq!(sender.way(), zone::Transport::Relayed);
            assert_eq!(
                sender.address(),
                CLAIMED.parse::<std::net::IpAddr>().expect("an address")
            );
            let local = sent(
                &service,
                &mut requests,
                adding("b.example.test."),
                Some(KEY),
                relayed(None),
            )
            .await;
            let sender = local.sender.expect("the load balancer, signed");
            assert_eq!(
                sender.address(),
                BALANCER.parse::<std::net::IpAddr>().expect("an address")
            );
            assert_eq!(sender.way(), zone::Transport::Relayed);
            let claim = from("198.51.100.9", Transport::Udp)
                .with_client_address(CLAIMED.parse().expect("an address"))
                .expect("a claim");
            let bare = sent(
                &service,
                &mut requests,
                adding("c.example.test."),
                Some(KEY),
                claim,
            )
            .await;
            assert_eq!(
                bare.sender.map(|sender| sender.way()),
                Some(zone::Transport::Relayed)
            );
        });
    });
    let refused = Some(("reason", telemetry::REFUSED_PROXY_DATAGRAM));
    assert_eq!(
        tally.of(telemetry::REFUSED, refused),
        1,
        "the unsigned one alone"
    );
}

/// The apex: a signed update of the NS set of the apex reaches the applier under a rule of the key
/// of `*`. Under a rule by address of `*` that names the sender, it is REFUSED with code 18,
/// signed. Break: the check of the apex that reads the key of the sender, not of the rule.
#[tokio::test]
async fn the_apex_is_open_to_a_rule_of_a_key_alone() {
    let (service, mut requests) = served(vec![rule(
        &[],
        &[KEY],
        &["example.test"],
        UpdateTypes::Every,
        true,
    )]);
    let got = sent(
        &service,
        &mut requests,
        adding_apex_ns(),
        Some(KEY),
        from(CLIENT, Transport::Tcp),
    )
    .await;
    assert!(
        got.sender.is_some(),
        "the rule of the key covers the apex NS"
    );
    let (service, mut requests) = served(vec![
        rule(&[CLIENT], &[], &["example.test"], UpdateTypes::Every, true),
        rule(&[], &[KEY], &["example.test"], of_a(), true),
    ]);
    let got = sent(
        &service,
        &mut requests,
        adding_apex_ns(),
        Some(KEY),
        from(CLIENT, Transport::Tcp),
    )
    .await;
    assert_eq!(got.sender.clone(), None);
    assert_eq!((got.rcode(), got.codes()), (Rcode::REFUSED, vec![18]));
}

/// A replay: the same signed update twice. The second gets BADTIME, signed, and the applier gets
/// one request. Break: the book skipped for opcode 5.
#[tokio::test]
async fn a_replayed_update_reaches_the_applier_once() {
    let (service, mut requests) =
        served(vec![rule(&[], &[KEY], &["*.example.test"], of_a(), true)]);
    let mut query = adding("a.example.test.");
    ClientSide::sign(&mut query, key(KEY, TsigAlgorithm::HmacSha256), now()).expect("signed");
    let first = answered(
        &service,
        &mut requests,
        query.clone(),
        from(CLIENT, Transport::Udp),
    )
    .await;
    assert!(first.0.is_some(), "the first copy");
    let second = answered(&service, &mut requests, query, from(CLIENT, Transport::Udp)).await;
    assert_eq!(second.0, None, "the replay");
    let (rcode, error, signed) = refusal_of(&second.1);
    assert_eq!(
        (rcode, error, signed),
        (Rcode::NOTAUTH, Some(TsigError::BADTIME), true)
    );
}

/// A signed update over DNS over HTTPS is REFUSED under a rule of its key, whose sender a proxy can
/// name. Break: the check of HTTP skipped for a signed update.
#[tokio::test]
async fn a_signed_update_over_https_is_refused() {
    let (service, mut requests) =
        served(vec![rule(&[], &[KEY], &["*.example.test"], of_a(), true)]);
    let got = sent(
        &service,
        &mut requests,
        adding("a.example.test."),
        Some(KEY),
        from(CLIENT, Transport::Https),
    )
    .await;
    assert_eq!((got.sender.clone(), got.rcode()), (None, Rcode::REFUSED));
}

/// An update that does not read, over UDP behind a header: signed by the key of a rule, FORMERR,
/// because the rule names the sender. Unsigned, REFUSED, before every rule. Break: `unread` that
/// refuses every relayed datagram.
#[tokio::test]
async fn a_relayed_update_that_does_not_read_is_judged_by_its_key() {
    let (service, mut requests) =
        served(vec![rule(&[], &[KEY], &["*.example.test"], of_a(), true)]);
    // A prerequisite whose TTL is not 0.
    let mut broken = update_of(&[]);
    broken[7] = 1;
    let opt = broken.split_off(broken.len() - 11);
    Name::from_text("x.example.test.")
        .expect("a name")
        .write(&mut broken);
    broken.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1]);
    broken.extend_from_slice(&opt);
    let signed = sent(
        &service,
        &mut requests,
        broken.clone(),
        Some(KEY),
        relayed(Some(CLAIMED)),
    )
    .await;
    assert_eq!(
        (signed.sender.clone(), signed.rcode()),
        (None, Rcode::FORMERR)
    );
    let unsigned = sent(
        &service,
        &mut requests,
        broken,
        None,
        relayed(Some(CLAIMED)),
    )
    .await;
    assert_eq!(
        (unsigned.sender.clone(), unsigned.rcode()),
        (None, Rcode::REFUSED)
    );
}

/// Named: at the apex, a sender of the key whose rule does not cover the name gets REFUSED with
/// code 18, which tells it that the zone exists. A sender of another key gets REFUSED with no code.
/// Break: a sender named by any key.
#[tokio::test]
async fn a_rule_names_the_sender_of_its_key_alone() {
    let (service, mut requests) =
        served(vec![rule(&[], &[KEY], &["www.example.test"], of_a(), true)]);
    let ours = sent(
        &service,
        &mut requests,
        adding("a.example.test."),
        Some(KEY),
        from(CLIENT, Transport::Tcp),
    )
    .await;
    assert_eq!(
        (ours.sender.clone(), ours.rcode(), ours.codes()),
        (None, Rcode::REFUSED, vec![18])
    );
    let other = sent(
        &service,
        &mut requests,
        adding("a.example.test."),
        Some(SECOND),
        from(CLIENT, Transport::Tcp),
    )
    .await;
    assert_eq!(
        (other.sender.clone(), other.rcode(), other.codes()),
        (None, Rcode::REFUSED, vec![])
    );
}

/// A holder of the key outside `query_from` is REFUSED with no code, as every stranger is. Break:
/// `query_from` skipped for a signed sender.
#[tokio::test]
async fn a_holder_of_the_key_outside_query_from_is_refused() {
    let (service, mut requests) = served_from(
        vec![rule(&[], &[KEY], &["*.example.test"], of_a(), true)],
        &["10.0.0.0/8"],
    );
    let got = sent(
        &service,
        &mut requests,
        adding("a.example.test."),
        Some(KEY),
        from(CLIENT, Transport::Tcp),
    )
    .await;
    assert_eq!(
        (got.sender.clone(), got.rcode(), got.codes()),
        (None, Rcode::REFUSED, vec![])
    );
}
