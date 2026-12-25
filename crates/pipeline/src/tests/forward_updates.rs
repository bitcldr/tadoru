//! The forward of a signed update by a secondary, through the query path, against a fake primary
//! on loopback that judges each request with `tadoru_core::tsig::judge` and signs its reply with
//! `Signed::sign`. The denials come first: an update that a gate stops gets the answer of today and
//! reaches no primary.
//!
//! The service holds [`HELD`], the key of its clients, and [`PRIMARY`], the key of its primaries.
//! The fake holds [`PRIMARY`] and [`FOREIGN`], a key of a client that the service does not hold.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::tsig::Tally;
use super::*;
use crate::update::forward::hooks;
use dns_proto::tsig as wire_tsig;
use tadoru_core::destination::DnsListener;
use tadoru_core::tsig::{Judged, Replays, TsigAsked, judge};
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};
use tokio::net::UdpSocket;
use tokio::sync::{Barrier, mpsc, watch};
use zone::{Notifiers, Overrides, TransferRule, UpdateForward};

/// The bounds: the cap, the socket budget, the table of strangers, the book of the updates in
/// flight, the listeners, the resend of a client, a drop, and the key set of a forward.
mod bounds;

/// The replays and the resends of a client: the hold before the check, and the endpoint of a
/// client by its scope and by the port that a proxy names.
mod replays;

/// A secondary whose primaries are encrypted forwards no update, also one held across a switch.
mod encrypted;

/// The secret of every key, and the other secret of [`PRIMARY`] in a later key set.
const SECRET: &[u8] = b"a secret of thirty-two octets!!!";
const OTHER_SECRET: &[u8] = b"another secret, thirty-two long!";

/// The key of the clients of the service, which the service holds.
const HELD: &str = "client.key.";
/// The key of the primaries, which the service and the fake hold.
const PRIMARY: &str = "primary.key.";
/// The key of a client that the service does not hold, and the fake does.
const FOREIGN: &str = "foreign.key.";

/// The client of these tests, and the listener that it asks, which is not global.
const CLIENT: &str = "192.0.2.1";
const LISTENER: &str = "10.0.0.53:53";

/// The secondary of these tests, and a primary beside it.
const SECONDARY: &str = "example.test.";
const PRIMARY_ZONE: &str = "primary.test.";

/// The ID of the next update, so no two updates of a test are the same octets.
static NEXT_ID: AtomicUsize = AtomicUsize::new(0x4100);

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

fn nets(list: &[&str]) -> Vec<dns_proto::IpNet> {
    list.iter()
        .map(|net| dns_proto::IpNet::parse(net).expect("a range"))
        .collect()
}

fn tsig_key(text: &str, secret: &[u8]) -> TsigKey {
    TsigKey::new(&name(text), TsigAlgorithm::HmacSha256, secret).expect("a key")
}

fn set(names: &[&str]) -> TsigKeys {
    let mut keys = TsigKeys::new();
    for text in names {
        keys.add(tsig_key(text, SECRET)).expect("room");
    }
    keys
}

/// A rule of `[[update.forward]]` with `from` and `key`.
fn rule(from: &[&str], keys: &[&str]) -> TransferRule {
    TransferRule::with_keys(nets(from), keys.iter().map(|key| name(key)).collect()).expect("a rule")
}

/// What the secondary of a test is.
struct Secondary {
    primaries: Vec<SocketAddr>,
    rules: Option<Vec<TransferRule>>,
    primary_key: Option<&'static str>,
    query_from: Option<Vec<&'static str>>,
    enabled: bool,
    /// Whether the primaries are encrypted, over TLS or QUIC alone.
    encrypted: bool,
    /// Whether the set withholds the name of the secondary, and stops it for that.
    withheld: bool,
}

impl Secondary {
    /// A secondary of `primaries`, whose `[[update.forward]]` lets [`CLIENT`] through with
    /// [`HELD`] and lets every update of the networks of the test through as it came, with
    /// [`PRIMARY`] for its primaries.
    fn of(primaries: Vec<SocketAddr>) -> Self {
        Self {
            primaries,
            rules: Some(vec![
                rule(&[], &[HELD]),
                rule(&["192.0.2.0/24", "127.0.0.0/8", "2001:db8::/32"], &[]),
            ]),
            primary_key: Some(PRIMARY),
            query_from: None,
            enabled: true,
            encrypted: false,
            withheld: false,
        }
    }

    fn zones(&self) -> Arc<zone::Zones> {
        let overrides = Overrides::new(None, None, self.query_from.as_ref().map(|list| nets(list)))
            .with_notifiers(
                Notifiers::new(self.primaries.clone(), None).map(|notifiers| {
                    notifiers
                        .with_key(self.primary_key.map(name))
                        .with_encrypted(self.encrypted)
                }),
            )
            .with_update_forward(
                self.rules
                    .clone()
                    .map(|rules| UpdateForward::new(rules).expect("rules")),
            );
        let secondary = zone::Zone::unloaded(
            zone::ZoneId::new("example-test").expect("an id"),
            name(SECONDARY),
        )
        .with_overrides(overrides)
        .with_enabled(self.enabled);
        let primary = zone::Zone::read(
            zone::ZoneId::new("primary-test").expect("an id"),
            name(PRIMARY_ZONE),
            "$TTL 300\n@ IN SOA ns.primary.test. admin.primary.test. ( 7 3600 600 604800 300 )\n\
             @ IN NS ns.primary.test.\nns IN A 192.0.2.53\n",
        )
        .expect("a zone");
        let zones =
            zone::Zones::new(vec![secondary, primary], zone::Served::Upstream).expect("zones");
        Arc::new(match self.withheld {
            true => {
                let why: Arc<str> = Arc::from("signed-before: a test");
                let id = zone::ZoneId::new("example-test").expect("an id");
                zones
                    .with_stopped(&[(id, Arc::clone(&why))])
                    .with_withheld(&[(name(SECONDARY), why)])
            }
            false => zones,
        })
    }
}

/// The service of `secondary`, with a socket budget of `sockets`, a deadline of `deadline`, and the
/// key set that `keys` holds.
fn service_of(
    secondary: &Secondary,
    sockets: usize,
    deadline: Duration,
    keys: Arc<ArcSwap<TsigKeys>>,
) -> DnsService {
    let client = resolver::UpstreamClient::new()
        .with_timeout(Duration::from_secs(30))
        .with_budget(resolver::SocketBudget::new(sockets));
    let walk = resolver::Iteration::new(
        client,
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    );
    let (channel, requests) = mpsc::unbounded_channel();
    std::mem::forget(requests);
    DnsService::new()
        .built_with(Settings {
            zones: secondary.zones(),
            walk: Some(WalkBase::Stubs(walk)),
            deadline,
            ..settings()
        })
        .with_updates(channel)
        .with_tsig(keys, Arc::new(Replays::new()))
}

fn keys() -> Arc<ArcSwap<TsigKeys>> {
    Arc::new(ArcSwap::from_pointee(set(&[HELD, PRIMARY])))
}

fn service(secondary: &Secondary) -> DnsService {
    service_of(secondary, 16, Duration::from_secs(2), keys())
}

/// An update of `zone` with a new ID: an add of an address of `laptop` that names the ID too, so
/// no two updates are one update to the book, and an OPT record where `edns` says so.
fn update_of(zone: &str, edns: bool) -> Vec<u8> {
    let id = u16::try_from(NEXT_ID.fetch_add(1, Ordering::Relaxed) % 0xffff).expect("an ID");
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&[0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, u8::from(edns)]);
    name(zone).write(&mut out);
    out.extend_from_slice(&[0, 6, 0, 1]);
    let mut owner = b"\x06laptop".to_vec();
    name(zone).write(&mut owner);
    out.extend_from_slice(&owner);
    out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 10, 0]);
    out.extend_from_slice(&id.to_be_bytes());
    if edns {
        out.extend_from_slice(&[0, 0, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    }
    out
}

fn update() -> Vec<u8> {
    update_of(SECONDARY, true)
}

/// `update` signed by the key `key` of [`SECRET`], and its check of the replies.
fn signed(mut update: Vec<u8>, key: &str) -> (Vec<u8>, TsigAsked) {
    let asked = TsigAsked::sign(
        &mut update,
        Arc::new(tsig_key(key, SECRET)),
        crate::tsig::unix_now(),
    )
    .expect("a signature");
    (update, asked)
}

fn ctx_at(client: &str, listener: &str, transport: Transport) -> QueryContext {
    QueryContext::new(
        peer(SocketAddr::new(client.parse().expect("an address"), 53535)),
        listener.parse().expect("a listener"),
        transport,
        dns_proto::Edns::DEFAULT_PAYLOAD_SIZE,
        Relays::PLAIN,
    )
}

fn ctx(transport: Transport) -> QueryContext {
    ctx_at(CLIENT, LISTENER, transport)
}

async fn ask(service: &DnsService, query: &[u8], ctx: QueryContext) -> (Response, Vec<u8>) {
    let mut out = Vec::new();
    let response = service.handle(query, ctx, &mut out).await;
    (response, out)
}

fn rcode(out: &[u8]) -> Rcode {
    Message::parse(out).expect("an answer").rcode()
}

/// The TSIG error of the record of `out`, where it has one.
fn tsig_error(out: &[u8]) -> Option<wire_tsig::TsigError> {
    wire_tsig::find(out)
        .ok()
        .flatten()
        .map(|found| found.record().error())
}

/// What a fake answers to its `n`th request: each reply after its delay.
type Script = Box<dyn FnMut(usize, &[u8]) -> Vec<(Duration, Vec<u8>)> + Send>;

/// A fake primary over UDP, and every request that it got.
struct Fake {
    address: SocketAddr,
    got: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Fake {
    fn got(&self) -> Vec<Vec<u8>> {
        self.got.lock().expect("the log").clone()
    }
}

async fn fake(mut script: Script) -> Fake {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("a socket"));
    let address = socket.local_addr().expect("an address");
    let got = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&got);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_536];
        let mut n = 0;
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let request = buffer[..len].to_vec();
            log.lock().expect("the log").push(request.clone());
            for (delay, bytes) in script(n, &request) {
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = socket.send_to(&bytes, from).await;
                });
            }
            n += 1;
        }
    });
    Fake { address, got }
}

/// A fake primary over TCP, and every request that it got.
async fn tcp_fake(mut script: Script) -> Fake {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a listener");
    let address = listener.local_addr().expect("an address");
    let got = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&got);
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut n = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            loop {
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    break;
                }
                let mut request = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                if stream.read_exact(&mut request).await.is_err() {
                    break;
                }
                log.lock().expect("the log").push(request.clone());
                for (delay, bytes) in script(n, &request) {
                    tokio::time::sleep(delay).await;
                    let mut framed = u16::try_from(bytes.len())
                        .expect("a frame")
                        .to_be_bytes()
                        .to_vec();
                    framed.extend_from_slice(&bytes);
                    let _ = stream.write_all(&framed).await;
                }
                n += 1;
            }
        }
    });
    Fake { address, got }
}

/// A TCP listener whose queue of connections is full, so a connect to it waits for its handshake,
/// with the connections that fill it.
async fn stalled() -> (
    SocketAddr,
    tokio::net::TcpListener,
    Vec<std::net::TcpStream>,
) {
    let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
    socket
        .bind("127.0.0.1:0".parse().expect("an address"))
        .expect("a bind");
    let listener = socket.listen(1).expect("a listener");
    let address = listener.local_addr().expect("an address");
    let mut fill = Vec::new();
    for _ in 0..4 {
        if let Ok(stream) =
            std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100))
        {
            fill.push(stream);
        }
    }
    (address, listener, fill)
}

/// A fake that says nothing.
async fn silent() -> Fake {
    fake(Box::new(|_, _| Vec::new())).await
}

/// A reply of code `rcode` to `request`, with its zone section, signed by the key of the fake that
/// signed `request`.
fn answered(request: &[u8], rcode: u8) -> Vec<u8> {
    let mut out = request[..2].to_vec();
    out.extend_from_slice(&[0xa8, rcode, 0, 1, 0, 0, 0, 0, 0, 0]);
    name(SECONDARY).write(&mut out);
    out.extend_from_slice(&[0, 6, 0, 1]);
    match judge(
        request,
        &set(&[PRIMARY, FOREIGN]),
        &Replays::new(),
        tadoru_core::Transport::Udp,
        crate::tsig::unix_now(),
    ) {
        Judged::Signed(signed) => signed
            .sign(&mut out, crate::tsig::unix_now())
            .expect("a signature"),
        other => panic!("a request that the fake can check: {other:?}"),
    }
    out
}

/// A fake that answers each request with code `rcode`.
async fn answering(rcode: u8) -> Fake {
    fake(Box::new(move |_, request| {
        vec![(Duration::ZERO, answered(request, rcode))]
    }))
    .await
}

/// An unsigned update keeps its answer of today: REFUSED with code 18 over TCP and plain over UDP,
/// and no primary hears it. Break: forward an unsigned update.
#[tokio::test]
async fn an_unsigned_update_keeps_its_refusal() {
    let primary = answering(0).await;
    let service = service(&Secondary::of(vec![primary.address]));
    for transport in [Transport::Udp, Transport::Tcp] {
        let (response, out) = ask(&service, &update(), ctx(transport)).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(rcode(&out), Rcode::REFUSED, "{transport:?}");
    }
    assert!(primary.got().is_empty());
}

/// An update of a foreign key that only a rule of `key` alone names gets the BADKEY of today, octet
/// for octet as a service with no rule gives it, and is never forwarded. Break: drop the need of
/// `from` for a foreign key.
#[tokio::test]
async fn a_foreign_update_that_a_rule_of_key_alone_names_gets_badkey() {
    let primary = answering(0).await;
    let mut secondary = Secondary::of(vec![primary.address]);
    secondary.rules = Some(vec![rule(&[], &[FOREIGN])]);
    let service = service(&secondary);
    let mut none = Secondary::of(vec![primary.address]);
    none.rules = None;
    let today = service_of(&none, 16, Duration::from_secs(2), keys());
    let (wire, _) = signed(update(), FOREIGN);
    let (_, out) = ask(&service, &wire, ctx(Transport::Udp)).await;
    let (_, before) = ask(&today, &wire, ctx(Transport::Udp)).await;
    assert_eq!(out, before);
    assert_eq!(tsig_error(&out), Some(wire_tsig::TsigError::BADKEY));
    assert!(primary.got().is_empty());
}

/// Each gate stops a foreign update alone with BADKEY and no send: `from` that misses, a `key` that
/// names another name, outside `query_from`, below the apex, a primary zone, DNS over HTTPS and
/// HTTP/3, UDP at a global listener from a client that is not global and from a global client
/// inside `from`, a MAC of 0 and of 9 octets, and an OPT record of another version. The update of
/// the control forwards. Break: skip each gate alone.
#[tokio::test]
async fn each_gate_stops_a_foreign_update() {
    let primary = answering(0).await;
    let base = Secondary::of(vec![primary.address]);
    let control = service(&base);
    let (wire, _) = signed(update(), FOREIGN);
    let (_, out) = ask(&control, &wire, ctx(Transport::Udp)).await;
    assert_eq!(
        tsig_error(&out),
        Some(wire_tsig::TsigError::NOERROR),
        "the control"
    );
    assert_eq!(primary.got().len(), 1);

    let badkey = |out: &[u8], case: &str| {
        assert_eq!(
            tsig_error(out),
            Some(wire_tsig::TsigError::BADKEY),
            "{case}"
        );
    };
    let mut missing = Secondary::of(vec![primary.address]);
    missing.rules = Some(vec![rule(&["198.51.100.0/24"], &[])]);
    let (_, out) = ask(
        &service(&missing),
        &signed(update(), FOREIGN).0,
        ctx(Transport::Tcp),
    )
    .await;
    badkey(&out, "from misses");
    let mut other = Secondary::of(vec![primary.address]);
    other.rules = Some(vec![rule(&["192.0.2.0/24"], &["other.key."])]);
    let (_, out) = ask(
        &service(&other),
        &signed(update(), FOREIGN).0,
        ctx(Transport::Tcp),
    )
    .await;
    badkey(&out, "another key");
    let mut shut = Secondary::of(vec![primary.address]);
    shut.query_from = Some(vec!["10.0.0.0/8"]);
    let (_, out) = ask(
        &service(&shut),
        &signed(update(), FOREIGN).0,
        ctx(Transport::Tcp),
    )
    .await;
    badkey(&out, "outside query_from");
    let below = signed(update_of("below.example.test.", true), FOREIGN).0;
    let (_, out) = ask(&control, &below, ctx(Transport::Tcp)).await;
    badkey(&out, "below the apex");
    let of_primary = signed(update_of(PRIMARY_ZONE, true), FOREIGN).0;
    let (_, out) = ask(&control, &of_primary, ctx(Transport::Tcp)).await;
    badkey(&out, "a primary zone");
    for transport in [Transport::Https, Transport::Http3] {
        let (_, out) = ask(&control, &signed(update(), FOREIGN).0, ctx(transport)).await;
        badkey(&out, "DNS over HTTP");
    }
    for client in ["10.1.2.3", "192.0.2.9"] {
        let at = ctx_at(client, "1.1.1.1:53", Transport::Udp);
        let mut global = Secondary::of(vec![primary.address]);
        global.rules = Some(vec![rule(&["10.0.0.0/8", "192.0.2.0/24"], &[])]);
        let (_, out) = ask(&service(&global), &signed(update(), FOREIGN).0, at).await;
        badkey(&out, client);
    }
    for len in [0usize, 9] {
        let (mut wire, _) = signed(update(), FOREIGN);
        cut_mac(&mut wire, len);
        let (_, out) = ask(&control, &wire, ctx(Transport::Tcp)).await;
        badkey(&out, "a short MAC");
    }
    let mut versioned = update();
    // The version, the sixth octet from the end of the OPT record.
    let at = versioned.len() - 5;
    versioned[at] = 1;
    let (_, out) = ask(&control, &signed(versioned, FOREIGN).0, ctx(Transport::Tcp)).await;
    badkey(&out, "an OPT version not spoken");
    assert_eq!(primary.got().len(), 1, "no gate let one through");
}

/// The TSIG record of `wire` with its MAC cut to `len` octets.
fn cut_mac(wire: &mut Vec<u8>, len: usize) {
    let found = wire_tsig::find(wire).expect("a record").expect("a record");
    let record = found.record().clone().into_owned();
    let mut stripped = wire_tsig::without(&found);
    let mac = record.mac()[..len].to_vec();
    wire_tsig::append(&mut stripped, &record.with_mac(mac)).expect("a record");
    *wire = stripped;
}

/// A held name of another algorithm, a changed MAC and a replay keep their refusals of today, and
/// no primary hears them. Break: judge a held name as foreign.
#[tokio::test]
async fn a_held_key_that_fails_keeps_its_refusal() {
    let primary = answering(0).await;
    let service = service(&Secondary::of(vec![primary.address]));
    let mut wire = update();
    let other = TsigKey::new(&name(HELD), TsigAlgorithm::HmacSha512, SECRET).expect("a key");
    TsigAsked::sign(&mut wire, Arc::new(other), crate::tsig::unix_now()).expect("a signature");
    let (_, out) = ask(&service, &wire, ctx(Transport::Tcp)).await;
    assert_eq!(tsig_error(&out), Some(wire_tsig::TsigError::BADKEY));
    let (mut wire, _) = signed(update(), HELD);
    let at = wire.len() - 8;
    wire[at] ^= 1;
    let (_, out) = ask(&service, &wire, ctx(Transport::Tcp)).await;
    assert_eq!(tsig_error(&out), Some(wire_tsig::TsigError::BADSIG));
    assert!(primary.got().is_empty());
}

/// A name that points into the header: a held update gets SERVFAIL, signed, and a foreign one
/// BADKEY, with no send. The same held update from a signer outside `query_from` gets the plain
/// REFUSED of today, to a secondary with no rule the REFUSED of today, and so it never learns of a
/// fault of its form. Break: drop the read of the copy, run it before `query_from`.
#[tokio::test]
async fn a_name_that_reads_the_header_never_forwards() {
    let primary = answering(0).await;
    let base = Secondary::of(vec![primary.address]);
    let pointing = || {
        let mut out = update();
        // The owner of the add points to QDCOUNT, the root as it came.
        let at = 12 + 14 + 4;
        out.splice(at..at + 7 + 14, b"\x06laptop\xc0\x04".iter().copied());
        out
    };
    assert!(dns_proto::Update::parse(&pointing()).is_ok());
    let (wire, asked) = signed(pointing(), HELD);
    let (_, out) = ask(&service(&base), &wire, ctx(Transport::Tcp)).await;
    assert_eq!(rcode(&out), Rcode::SERVFAIL);
    asked
        .check_reply(&out, crate::tsig::unix_now())
        .expect("signed by the key of the client");
    let (_, out) = ask(
        &service(&base),
        &signed(pointing(), FOREIGN).0,
        ctx(Transport::Tcp),
    )
    .await;
    assert_eq!(tsig_error(&out), Some(wire_tsig::TsigError::BADKEY));
    let mut shut = Secondary::of(vec![primary.address]);
    shut.query_from = Some(vec!["10.0.0.0/8"]);
    let (_, out) = ask(
        &service(&shut),
        &signed(pointing(), HELD).0,
        ctx(Transport::Tcp),
    )
    .await;
    assert_eq!(rcode(&out), Rcode::REFUSED);
    let mut none = Secondary::of(vec![primary.address]);
    none.rules = None;
    let (_, out) = ask(
        &service(&none),
        &signed(pointing(), HELD).0,
        ctx(Transport::Tcp),
    )
    .await;
    assert_eq!(rcode(&out), Rcode::REFUSED);
    assert!(primary.got().is_empty());
}

/// A foreign update goes to the primary as it came but its ID, and its answer comes back with the
/// ID of the client, which checks it. The tests of `resolver` hold the same over TCP. Break: keep
/// the ID of the exchange.
#[tokio::test]
async fn a_foreign_update_is_answered_by_the_primary() {
    for transport in [Transport::Udp] {
        let primary = answering(0).await;
        let service = service(&Secondary::of(vec![primary.address]));
        let (wire, asked) = signed(update(), FOREIGN);
        let (_, out) = ask(&service, &wire, ctx(transport)).await;
        asked
            .check_reply(&out, crate::tsig::unix_now())
            .expect("the reply of the primary, checked by the client");
        let got = primary.got();
        assert_eq!(got.len(), 1);
        assert_eq!(&got[0][2..], &wire[2..]);
    }
}

/// A foreign reply over UDP longer than the update is SERVFAIL, unsigned. Break: relay it.
#[tokio::test]
async fn a_foreign_reply_past_the_datagram_is_servfail() {
    let primary = fake(Box::new(|_, request| {
        let mut out = request[..2].to_vec();
        out.extend_from_slice(&[0xa8, 0, 0, 1, 0, 0, 0, 1, 0, 0]);
        name(SECONDARY).write(&mut out);
        out.extend_from_slice(&[0, 6, 0, 1]);
        // The echo of the add of the update: after the header and the zone section of 18
        // octets, an owner of 21 octets, 10 of fields and 4 of data.
        out.extend_from_slice(&request[30..65]);
        // A record of the client key with a MAC of 32 octets, which this server does not check.
        let asked = wire_tsig::find(request)
            .expect("a record")
            .expect("a record");
        let record = wire_tsig::Tsig::new(
            name(FOREIGN),
            name("hmac-sha256."),
            crate::tsig::unix_now(),
            300,
            asked.record().original_id(),
        )
        .expect("a record")
        .with_mac(vec![0xab; 32]);
        wire_tsig::append(&mut out, &record).expect("a record");
        vec![(Duration::ZERO, out)]
    }))
    .await;
    let service = service(&Secondary::of(vec![primary.address]));
    // A MAC of 16 octets, so the reply with its MAC of 32 is longer than the update.
    let (mut wire, _) = signed(update_of(SECONDARY, false), FOREIGN);
    cut_mac(&mut wire, 16);
    let started = std::time::Instant::now();
    let (_, out) = ask(&service, &wire, ctx(Transport::Udp)).await;
    assert_eq!(rcode(&out), Rcode::SERVFAIL);
    assert_eq!(tsig_error(&out), None);
    assert_eq!(primary.got().len(), 1);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the reply came and was refused, not the deadline"
    );
}

/// A held update goes signed by the key of the primaries, and the code of the primary comes back
/// signed by the key of the client. A code past four bits comes back whole with the OPT record of
/// the client, and as SERVFAIL without it. Break: sign with the key of the client, drop the upper
/// bits.
#[tokio::test]
async fn a_held_update_is_answered_by_the_primary() {
    for code in [0u8, 5] {
        let primary = answering(code).await;
        let service = service(&Secondary::of(vec![primary.address]));
        let (wire, asked) = signed(update(), HELD);
        let (_, out) = ask(&service, &wire, ctx(Transport::Udp)).await;
        asked
            .check_reply(&out, crate::tsig::unix_now())
            .expect("signed by the key of the client");
        assert_eq!(rcode(&out).value(), u16::from(code));
        let got = primary.got();
        assert_eq!(got.len(), 1);
        let owner = wire_tsig::find(&got[0])
            .expect("a record")
            .expect("a record");
        assert_eq!(owner.record().name(), &name(PRIMARY));
    }
    let badvers = fake(Box::new(|_, request| {
        let mut out = request[..2].to_vec();
        out.extend_from_slice(&[0xa8, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
        name(SECONDARY).write(&mut out);
        out.extend_from_slice(&[0, 6, 0, 1, 0, 0, 0x29, 0x04, 0xd0, 0x01, 0, 0, 0, 0, 0]);
        let Judged::Signed(signed) = judge(
            request,
            &set(&[PRIMARY]),
            &Replays::new(),
            tadoru_core::Transport::Udp,
            crate::tsig::unix_now(),
        ) else {
            panic!("a signed request");
        };
        signed
            .sign(&mut out, crate::tsig::unix_now())
            .expect("a signature");
        vec![(Duration::ZERO, out)]
    }))
    .await;
    let service = service(&Secondary::of(vec![badvers.address]));
    let (_, out) = ask(&service, &signed(update(), HELD).0, ctx(Transport::Udp)).await;
    assert_eq!(rcode(&out), Rcode::BADVERS);
    let (_, out) = ask(
        &service,
        &signed(update_of(SECONDARY, false), HELD).0,
        ctx(Transport::Udp),
    )
    .await;
    assert_eq!(rcode(&out), Rcode::SERVFAIL);
}

/// A held update that no rule forwards, or that a zone with no `primary_key` cannot sign, gets
/// REFUSED, and one whose `primary_key` the set does not hold gets SERVFAIL. Each is signed, and
/// no primary hears it. Break: each check alone.
#[tokio::test]
async fn a_held_update_that_cannot_go_is_refused_or_fails() {
    let primary = answering(0).await;
    let mut from_alone = Secondary::of(vec![primary.address]);
    from_alone.rules = Some(vec![rule(&["192.0.2.0/24"], &[])]);
    let mut other_key = Secondary::of(vec![primary.address]);
    other_key.rules = Some(vec![rule(&[], &["other.key."])]);
    let mut no_key = Secondary::of(vec![primary.address]);
    no_key.primary_key = None;
    let mut unheld = Secondary::of(vec![primary.address]);
    unheld.primary_key = Some("unheld.key.");
    for (case, secondary, wanted) in [
        ("from alone", from_alone, Rcode::REFUSED),
        ("another key", other_key, Rcode::REFUSED),
        ("no primary_key", no_key, Rcode::REFUSED),
        ("an unheld primary_key", unheld, Rcode::SERVFAIL),
    ] {
        let (wire, asked) = signed(update(), HELD);
        let (_, out) = ask(&service(&secondary), &wire, ctx(Transport::Tcp)).await;
        assert_eq!(rcode(&out), wanted, "{case}");
        asked
            .check_reply(&out, crate::tsig::unix_now())
            .expect("signed by the key of the client");
    }
    assert!(primary.got().is_empty());
}

/// Each gate alone stops a held update with the answer of today, octet for octet as a service
/// with no rule gives it: outside `query_from`, below the apex, DNS over HTTPS, HTTP/3, and an OPT
/// record of another version. Break: skip each gate alone.
#[tokio::test]
async fn each_gate_stops_a_held_update_with_the_answer_of_today() {
    let primary = answering(0).await;
    let mut shut = Secondary::of(vec![primary.address]);
    shut.query_from = Some(vec!["10.0.0.0/8"]);
    let mut shut_today = Secondary::of(vec![primary.address]);
    shut_today.query_from = Some(vec!["10.0.0.0/8"]);
    shut_today.rules = None;
    let mut today = Secondary::of(vec![primary.address]);
    today.rules = None;
    let mut versioned = update();
    // The version, the sixth octet from the end of the OPT record.
    let at = versioned.len() - 5;
    versioned[at] = 1;
    let cases: Vec<(&str, &Secondary, &Secondary, Vec<u8>, Transport)> = vec![
        (
            "outside query_from",
            &shut,
            &shut_today,
            update(),
            Transport::Tcp,
        ),
        (
            "below the apex",
            &today,
            &today,
            update_of("below.example.test.", true),
            Transport::Tcp,
        ),
        ("DoH", &today, &today, update(), Transport::Https),
        ("HTTP/3", &today, &today, update(), Transport::Http3),
        ("an OPT version", &today, &today, versioned, Transport::Tcp),
    ];
    let forwarding = Secondary::of(vec![primary.address]);
    for (case, ours, before, update, transport) in cases {
        let ours = match case {
            "outside query_from" => ours,
            _ => &forwarding,
        };
        // One signature at one second, so the two answers can be the same octets.
        let _fixed = crate::tsig::FixedNow::at(crate::tsig::unix_now());
        let (wire, _) = signed(update, HELD);
        let (_, out) = ask(&service(ours), &wire, ctx(transport)).await;
        let (_, then) = ask(&service(before), &wire, ctx(transport)).await;
        assert_eq!(out, then, "{case}");
    }
    assert!(primary.got().is_empty());
}

/// No reply by the deadline is SERVFAIL, signed for a held update and unsigned for a foreign one,
/// at the deadline of the query and not the wait of the client. Break: wait the client timeout.
#[tokio::test]
async fn no_reply_by_the_deadline_is_servfail() {
    let primary = silent().await;
    let secondary = Secondary::of(vec![primary.address]);
    let service = service_of(&secondary, 16, Duration::from_millis(300), keys());
    let started = std::time::Instant::now();
    let (wire, asked) = signed(update(), HELD);
    let (_, out) = tokio::time::timeout(
        Duration::from_secs(5),
        ask(&service, &wire, ctx(Transport::Udp)),
    )
    .await
    .expect("an answer in time");
    assert_eq!(rcode(&out), Rcode::SERVFAIL);
    asked
        .check_reply(&out, crate::tsig::unix_now())
        .expect("signed");
    let (wire, _) = signed(update(), FOREIGN);
    let (_, out) = tokio::time::timeout(
        Duration::from_secs(5),
        ask(&service, &wire, ctx(Transport::Udp)),
    )
    .await
    .expect("an answer in time");
    assert_eq!(rcode(&out), Rcode::SERVFAIL);
    assert_eq!(tsig_error(&out), None);
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// The TSIG record of `wire` with the MAC `mac` and the algorithm `algorithm`.
fn with_mac(wire: &mut Vec<u8>, algorithm: &str, mac: &[u8]) {
    let found = wire_tsig::find(wire).expect("a record").expect("a record");
    let record = found.record();
    let made = wire_tsig::Tsig::new(
        record.name().clone().into_owned(),
        name(algorithm),
        record.time_signed(),
        record.fudge(),
        record.original_id(),
    )
    .expect("a record")
    .with_mac(mac.to_vec());
    let mut stripped = wire_tsig::without(&found);
    wire_tsig::append(&mut stripped, &made).expect("a record");
    *wire = stripped;
}

/// Each gate stops a foreign update alone, with BADKEY and no send: a datagram that came through a
/// relay, a zone that is off, a MAC of 10 octets under `hmac-sha256`, whose floor is 16, a MAC
/// longer than the output of `hmac-sha256`, a body that does not read, and a zone section of
/// another class than IN. A MAC of 10 octets under an algorithm that this build does not know
/// forwards, and the primary checks it. Break: skip each gate alone.
#[tokio::test]
async fn each_further_gate_stops_a_foreign_update() {
    let primary = answering(0).await;
    let base = Secondary::of(vec![primary.address]);
    let badkey = |out: &[u8], case: &str| {
        assert_eq!(
            tsig_error(out),
            Some(wire_tsig::TsigError::BADKEY),
            "{case}"
        );
    };
    let relaying = service(&base);
    let running = relaying.settings();
    relaying.reload(
        Revision::new(2),
        Settings {
            proxy_protocol_from: nets(&["192.0.2.0/24"]),
            ..running
        },
    );
    let relayed = ctx(Transport::Udp).with_relays(Relays::Ip {
        proxy_header: true,
        http: None,
    });
    let (_, out) = ask(&relaying, &signed(update(), FOREIGN).0, relayed).await;
    badkey(&out, "a relayed datagram");
    let mut off = Secondary::of(vec![primary.address]);
    off.enabled = false;
    let (_, out) = ask(
        &service(&off),
        &signed(update(), FOREIGN).0,
        ctx(Transport::Udp),
    )
    .await;
    badkey(&out, "a zone that is off");
    let control = service(&base);
    for (case, len) in [
        ("a MAC of 10 under hmac-sha256", 10),
        ("a MAC past the output", 33),
    ] {
        let (mut wire, _) = signed(update(), FOREIGN);
        with_mac(&mut wire, "hmac-sha256.", &vec![0xab; len]);
        let (_, out) = ask(&control, &wire, ctx(Transport::Udp)).await;
        badkey(&out, case);
    }
    // A prerequisite with a lifetime that is not 0, which RFC 2136 section 3.2 refuses.
    let mut unread = update_of(SECONDARY, false);
    unread[7] = 1;
    unread[9] = 0;
    let mut owner = b"\x06laptop".to_vec();
    name(SECONDARY).write(&mut owner);
    let at = 12 + 18;
    unread.truncate(at);
    unread.extend_from_slice(&owner);
    unread.extend_from_slice(&[0, 1, 0, 255, 0, 0, 0, 1, 0, 0]);
    assert!(dns_proto::Update::parse(&unread).is_err());
    let (_, out) = ask(&control, &signed(unread, FOREIGN).0, ctx(Transport::Udp)).await;
    badkey(&out, "a body that does not read");
    let mut chaos = update_of(SECONDARY, false);
    let zone_class = 12 + 14 + 2;
    let add_class = zone_class + 2 + 21 + 2;
    for at in [zone_class, add_class] {
        chaos[at..at + 2].copy_from_slice(&[0, 3]);
    }
    assert!(dns_proto::Update::parse(&chaos).is_ok());
    let (_, out) = ask(&control, &signed(chaos, FOREIGN).0, ctx(Transport::Udp)).await;
    badkey(&out, "another class");
    assert!(primary.got().is_empty(), "no gate let one through");

    let (mut wire, _) = signed(update(), FOREIGN);
    with_mac(&mut wire, "hmac-unknown.", &[0xab; 10]);
    let (_, _) = ask(&control, &wire, ctx(Transport::Udp)).await;
    assert_eq!(
        primary.got().len(),
        1,
        "a MAC of 10 under a name that this build does not know"
    );
}
