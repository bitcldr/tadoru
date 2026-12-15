//! The TSIG step of every request: the drop of a response, each refusal on each transport with its
//! size, its row and its counts, the table of strangers, the rate limit before the step, and the
//! request that goes on without its record.
//!
//! The service of these tests holds one key, `xfr.example.test.` of `hmac-sha256`, and the zone
//! `example.test.`, which `192.0.2.1` may transfer. Each request is signed by the client side of
//! `tadoru-core`, [`ClientSide::sign`], at the time of the wall clock, as a peer signs it.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use dns_proto::Header;
use dns_proto::tsig::{Tsig, TsigError};
use tadoru_core::tsig::{Asked as ClientSide, Replays};
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

/// The secret of every key of these tests, 32 octets.
const SECRET: &[u8] = b"a secret of thirty-two octets!!!";

/// The key that the service holds.
pub(crate) const KEY: &str = "xfr.example.test.";

/// A key that the service does not hold.
const OTHER: &str = "other.example.test.";

/// The client that the transfer rule names, and the one network that the service resolves for.
const NAMED: &str = "192.0.2.1";

/// A client outside the recursion list.
const STRANGER: &str = "198.51.100.7";

/// The zone of these tests.
const EXAMPLE: &str = "$TTL 300\n\
    @     IN SOA ns.example.test. admin.example.test. ( 7 3600 600 604800 300 )\n\
    @     IN NS  ns.example.test.\n\
    ns    IN A   192.0.2.53\n\
    www   IN A   192.0.2.80\n";

/// The seconds of the wall clock, as the step reads them.
pub(crate) fn now() -> u64 {
    crate::tsig::unix_now()
}

/// The key `name` of `algorithm`, with [`SECRET`].
pub(crate) fn key(name: &str, algorithm: TsigAlgorithm) -> Arc<TsigKey> {
    Arc::new(
        TsigKey::new(&Name::from_text(name).expect("a name"), algorithm, SECRET).expect("a key"),
    )
}

/// The set of the service: [`KEY`] of `hmac-sha256`.
pub(crate) fn held() -> TsigKeys {
    let mut keys = TsigKeys::new();
    keys.add(
        TsigKey::new(
            &Name::from_text(KEY).expect("a name"),
            TsigAlgorithm::HmacSha256,
            SECRET,
        )
        .expect("a key"),
    )
    .expect("room for a key");
    keys
}

/// The settings of these tests: the zone, its transfer rule, the recursion list of [`NAMED`],
/// every address may ask the zone, and no limit. A test of a limit writes its own.
pub(crate) fn settings_with(rates: tadoru_core::RateLimits) -> Settings {
    let named = dns_proto::IpNet::parse(NAMED).expect("a range");
    let zone = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test.").expect("a name"),
        EXAMPLE,
    )
    .expect("a zone this test wrote");
    Settings {
        zones: Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones")),
        zone_transfer: zone::TransferRules::new(vec![
            zone::TransferRule::new(vec![named]).expect("a rule"),
        ])
        .expect("rules"),
        recursion: allowing(vec![named]),
        encrypted_recursion: allowing(vec![named]),
        zone_query_from: vec![
            dns_proto::IpNet::parse("0.0.0.0/0").expect("a range"),
            dns_proto::IpNet::parse("::/0").expect("a range"),
        ],
        rates,
        rate_window: rate::Window::of_minutes(60),
        ..Settings::default()
    }
}

/// A service of [`settings_with`] that holds [`held`], with its book.
fn signing_with(rates: tadoru_core::RateLimits) -> (DnsService, Arc<Replays>) {
    let book = Arc::new(Replays::new());
    let service = DnsService::new()
        .with_transfer_limits(transfer::TransferLimits {
            starts: 1_000,
            prefix_starts: 1_000,
            ..transfer::TransferLimits::default()
        })
        .built_with(settings_with(rates))
        .with_tsig(Arc::new(ArcSwap::from_pointee(held())), Arc::clone(&book));
    (service, book)
}

/// [`signing_with`] and no limit.
pub(crate) fn signing() -> (DnsService, Arc<Replays>) {
    signing_with(tadoru_core::RateLimits::off())
}

/// A request of `opcode` for `name` and `qtype`, with an OPT record where `opt`.
fn request(opcode: Opcode, name: &str, qtype: RecordType, opt: bool) -> Vec<u8> {
    let question = Question {
        name: Name::from_text(name).expect("a name"),
        qtype,
        qclass: Class::IN,
    };
    let mut message = Message::query(0x7a01, opcode, question);
    if opt {
        message.edns = Some(Edns::new(1232));
    }
    let mut bytes = Vec::new();
    message.write(&mut bytes).expect("a request");
    bytes
}

/// `unsigned` signed by `key` at `at`.
pub(crate) fn signed_by(mut unsigned: Vec<u8>, key: &Arc<TsigKey>, at: u64) -> Vec<u8> {
    ClientSide::sign(&mut unsigned, Arc::clone(key), at).expect("a signature");
    unsigned
}

/// `unsigned` with a TSIG record of [`KEY`] whose MAC is `mac`, as a signer that this server did
/// not write would send it.
fn with_record(mut unsigned: Vec<u8>, name: &str, mac: &[u8]) -> Vec<u8> {
    let record = Tsig::new(
        Name::from_text(name).expect("a name"),
        Name::from_text("hmac-sha256.").expect("a name"),
        now(),
        300,
        u16::from_be_bytes([unsigned[0], unsigned[1]]),
    )
    .expect("a time")
    .with_mac(mac.to_vec());
    dns_proto::tsig::append(&mut unsigned, &record).expect("room");
    unsigned
}

/// The faults of the step, each beside the request that passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Step 0: the record twice.
    Twice,
    /// Step 1: a key that the set does not hold.
    UnknownKey,
    /// Step 1: the name of the key under another algorithm.
    OtherAlgorithm,
    /// Step 2a: a MAC of 8 octets, shorter than the RFC allows.
    ShortMac,
    /// Step 2b: one octet of the MAC changed.
    BadMac,
    /// Step 3: Time Signed 301 seconds before now.
    Stale,
    /// Step 4: a MAC of 16 octets, which the RFC takes and the key does not.
    Truncated,
}

impl Fault {
    pub(crate) const ALL: [Self; 7] = [
        Self::Twice,
        Self::UnknownKey,
        Self::OtherAlgorithm,
        Self::ShortMac,
        Self::BadMac,
        Self::Stale,
        Self::Truncated,
    ];

    /// `unsigned` with the record of this fault.
    pub(crate) fn of(self, unsigned: Vec<u8>) -> Vec<u8> {
        let ours = key(KEY, TsigAlgorithm::HmacSha256);
        match self {
            Self::Twice => {
                let mut bytes = signed_by(unsigned, &ours, now());
                let at = dns_proto::tsig::find(&bytes)
                    .expect("a record")
                    .expect("a record")
                    .offset();
                let record = bytes[at..].to_vec();
                bytes.extend_from_slice(&record);
                let count = u16::from_be_bytes([bytes[10], bytes[11]]) + 1;
                bytes[10..12].copy_from_slice(&count.to_be_bytes());
                bytes
            }
            Self::UnknownKey => signed_by(unsigned, &key(OTHER, TsigAlgorithm::HmacSha256), now()),
            Self::OtherAlgorithm => signed_by(unsigned, &key(KEY, TsigAlgorithm::HmacSha1), now()),
            Self::ShortMac => with_record(unsigned, KEY, &[0x5a; 8]),
            Self::BadMac => {
                let mut bytes = signed_by(unsigned, &ours, now());
                // The MAC ends before the Original ID, the Error and the length of Other Data.
                let last = bytes.len() - 7;
                bytes[last] ^= 0x01;
                bytes
            }
            Self::Stale => signed_by(unsigned, &ours, now() - 301),
            Self::Truncated => signed_by(
                unsigned,
                &key(KEY, TsigAlgorithm::HmacSha256Trunc128),
                now(),
            ),
        }
    }

    /// The code and the TSIG error of the refusal of this fault, and whether the key signs it.
    pub(crate) fn refusal(self) -> (Rcode, Option<TsigError>, bool) {
        match self {
            Self::Twice | Self::ShortMac => (Rcode::FORMERR, None, false),
            Self::UnknownKey | Self::OtherAlgorithm => {
                (Rcode::NOTAUTH, Some(TsigError::BADKEY), false)
            }
            Self::BadMac => (Rcode::NOTAUTH, Some(TsigError::BADSIG), false),
            Self::Stale => (Rcode::NOTAUTH, Some(TsigError::BADTIME), true),
            Self::Truncated => (Rcode::NOTAUTH, Some(TsigError::BADTRUNC), true),
        }
    }
}

/// The refusal in `out`: its code, its TSIG error, and whether it carries a MAC.
pub(crate) fn refusal_of(out: &[u8]) -> (Rcode, Option<TsigError>, bool) {
    let message = Message::parse(out).expect("a refusal that reads");
    let found = dns_proto::tsig::find(out).expect("a record that reads");
    (
        message.rcode(),
        found.as_ref().map(|found| found.record().error()),
        found.is_some_and(|found| !found.record().mac().is_empty()),
    )
}

/// What `service` answers `query` from `client` over `transport`: one message and its bytes, or
/// a transfer.
async fn ask(
    service: &DnsService,
    query: &[u8],
    client: &str,
    transport: Transport,
) -> (Streamed, Vec<u8>) {
    let ip: std::net::IpAddr = client.parse().expect("an address");
    let ctx = context(transport).with_client(crate::tests::peer(SocketAddr::new(ip, 53535)));
    let mut out = Vec::new();
    let streamed = match transport {
        Transport::Tcp | Transport::Tls => service.handle_stream(query, ctx, &mut out).await,
        _ => Streamed::Once(service.handle(query, ctx, &mut out).await),
    };
    (streamed, out)
}

/// What `streamed` is, for a comparison of two answers: a transfer, a drop, or the code of one
/// message.
fn shape(streamed: &(Streamed, Vec<u8>)) -> String {
    match streamed {
        (Streamed::Transfer(_), _) => String::from("a transfer"),
        (Streamed::Once(Response::Answered), out) => {
            format!("{:?}", Message::parse(out).expect("an answer").rcode())
        }
        (Streamed::Once(other), _) => format!("{other:?}"),
    }
}

/// A recorder of the counters of one thread, which sums every series of a name.
#[derive(Default)]
pub(crate) struct Tally(Mutex<BTreeMap<String, Arc<AtomicU64>>>);

impl Tally {
    /// The count of `name` with the labels `labels`, written as the recorder names them, such as
    /// `outcome=valid`. An empty `labels` sums every series of the name.
    pub(crate) fn of(&self, name: &str, labels: &str) -> u64 {
        let held = self.0.lock().unwrap();
        held.iter()
            .filter(|(series, _)| match labels.is_empty() {
                true => series.starts_with(&format!("{name}{{")),
                false => *series == &format!("{name}{{{labels}}}"),
            })
            .map(|(_, count)| count.load(Ordering::Relaxed))
            .sum()
    }
}

impl metrics::Recorder for Tally {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        let name = format!("{}{{{}}}", key.name(), labels.join(","));
        let count = Arc::clone(self.0.lock().unwrap().entry(name).or_default());
        metrics::Counter::from_arc(count)
    }

    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }

    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// Run `body` on a runtime of this thread, with `tally` recording.
pub(crate) fn counted<T>(tally: &Tally, body: impl std::future::Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(tally, || runtime.block_on(body))
}

/// The requests of the matrix of the step, beside the NOTIFY of its own module.
#[derive(Debug, Clone, Copy)]
enum Asking {
    A,
    Axfr,
    Ixfr,
    Update,
    Other(u8),
}

impl Asking {
    const ALL: [Self; 8] = [
        Self::A,
        Self::Axfr,
        Self::Ixfr,
        Self::Update,
        Self::Other(1),
        Self::Other(2),
        Self::Other(6),
        Self::Other(15),
    ];

    /// The request, unsigned. An IXFR carries the SOA of serial 6 in its authority section.
    fn unsigned(self) -> Vec<u8> {
        match self {
            Self::A => request(Opcode::QUERY, "www.example.test.", RecordType::A, true),
            Self::Axfr => request(Opcode::QUERY, "example.test.", RecordType::AXFR, true),
            Self::Ixfr => {
                let mut message = Message::query(
                    0x7a01,
                    Opcode::QUERY,
                    Question {
                        name: Name::from_text("example.test.").expect("a name"),
                        qtype: RecordType::IXFR,
                        qclass: Class::IN,
                    },
                );
                message.authorities.push(Record::new(
                    Name::from_text("example.test.").expect("a name"),
                    Class::IN,
                    Ttl::new(300).expect("a ttl"),
                    RData::Soa(dns_proto::Soa {
                        mname: Name::from_text("ns.example.test.").expect("a name"),
                        rname: Name::from_text("admin.example.test.").expect("a name"),
                        serial: dns_proto::Serial::new(6),
                        refresh: 3600,
                        retry: 600,
                        expire: 604_800,
                        minimum: 300,
                    }),
                ));
                message.edns = Some(Edns::new(1232));
                let mut bytes = Vec::new();
                message.write(&mut bytes).expect("a request");
                bytes
            }
            Self::Update => request(Opcode::UPDATE, "example.test.", RecordType::SOA, true),
            Self::Other(code) => request(
                Opcode::new(code).expect("an opcode"),
                "www.example.test.",
                RecordType::A,
                true,
            ),
        }
    }

    /// Whether the replay book takes a signed request of this kind over `transport`.
    fn booked(self, transport: Transport) -> bool {
        match self {
            Self::Update | Self::Axfr => true,
            Self::Ixfr => transport != Transport::Udp,
            Self::A | Self::Other(_) => false,
        }
    }
}

/// The matrix of the step, by opcode, question type and transport (UDP and TCP), with each fault.
/// A refusal cell: the code, the error and the form of the refusal; its ID, opcode, RD and
/// question; no update in the channel; no count of a query; one count of its word. A replay and a
/// full book refuse only the requests that the book takes: an UPDATE, an AXFR, and an IXFR off UDP.
/// Every other request passes both and gets what the same request unsigned gets, signed, with its
/// count of a query and `valid`. A transfer that passes streams, and its first message checks as
/// the first of a signed stream. Break: the book takes every opcode, and a replay of a query is
/// refused.
/// Break: the branch of an update runs before the step, and an update with a fault reaches the
/// channel.
#[test]
fn each_request_meets_each_fault_by_its_kind_and_transport() {
    for asked in Asking::ALL {
        for transport in [Transport::Udp, Transport::Tcp] {
            for fault in Fault::ALL {
                let tally = Tally::default();
                counted(&tally, refused_cell(asked, transport, fault, &tally));
            }
            let tally = Tally::default();
            counted(&tally, replayed_cell(asked, transport, &tally));
            #[cfg(debug_assertions)]
            {
                let tally = Tally::default();
                counted(&tally, full_book_cell(asked, transport, &tally));
            }
        }
    }
}

/// A service of [`signing`] with the channel of updates, and its far end.
fn with_updates() -> (
    DnsService,
    Arc<Replays>,
    tokio::sync::mpsc::UnboundedReceiver<UpdateRequest>,
) {
    let (service, book) = signing();
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    (service.with_updates(sender), book, receiver)
}

/// One refusal cell of the matrix.
async fn refused_cell(asked: Asking, transport: Transport, fault: Fault, tally: &Tally) {
    let (service, _, mut updates) = with_updates();
    let query = fault.of(asked.unsigned());
    let (streamed, out) = ask(&service, &query, NAMED, transport).await;
    let cell = format!("{asked:?} {transport:?} {fault:?}");
    assert!(
        matches!(streamed, Streamed::Once(Response::Answered)),
        "{cell}"
    );
    assert_eq!(refusal_of(&out), fault.refusal(), "{cell}");
    let (header, asked_header) = (
        Header::parse(&out).expect("a header"),
        Header::parse(&query).expect("a header"),
    );
    assert_eq!(header.id, asked_header.id, "{cell}");
    assert_eq!(header.flags.opcode(), asked_header.flags.opcode(), "{cell}");
    assert!(header.is_response(), "{cell}");
    assert_eq!(
        header.flags.recursion_desired(),
        asked_header.flags.recursion_desired(),
        "{cell}"
    );
    let refusal = Message::parse(&out).expect("a refusal");
    let unsigned = asked.unsigned();
    let question = Message::parse(&unsigned).expect("a request").questions;
    assert_eq!(refusal.questions, question, "{cell}");
    assert!(updates.try_recv().is_err(), "{cell}: an update went on");
    assert_eq!(tally.of(telemetry::QUERIES, ""), 0, "{cell}");
    let (_, error, _) = fault.refusal();
    let word = match (fault, error) {
        (Fault::Twice | Fault::ShortMac, _) => "malformed",
        (_, Some(TsigError::BADKEY)) => "badkey",
        (_, Some(TsigError::BADSIG)) => "badsig",
        (_, Some(TsigError::BADTIME)) => "badtime",
        _ => "badtrunc",
    };
    assert_eq!(
        tally.of(telemetry::TSIG_REQUESTS, &format!("outcome={word}")),
        1,
        "{cell}"
    );
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, ""), 1, "{cell}");
}

/// The answer that `asked` unsigned gets over `transport`, from a fresh service.
async fn unsigned_shape(asked: Asking, transport: Transport) -> String {
    let (service, _, _updates) = with_updates();
    shape(&ask(&service, &asked.unsigned(), NAMED, transport).await)
}

/// `unsigned` signed by `key` now, and the client side that checks its answer.
fn checked_by(mut unsigned: Vec<u8>, key: &Arc<TsigKey>) -> (Vec<u8>, ClientSide) {
    let client = ClientSide::sign(&mut unsigned, Arc::clone(key), now()).expect("a signature");
    (unsigned, client)
}

/// That `answered` is what a signed request of a passing cell gets: the answer of `control`, the
/// same request unsigned, signed and checked by `client`. A transfer of a signed request streams
/// with its seal, and its first message, signed by the seal, checks as the first of a stream.
fn passes(answered: &(Streamed, Vec<u8>), control: &str, client: &ClientSide, cell: &str) {
    assert_eq!(shape(answered), control, "{cell}");
    match answered {
        (Streamed::Once(Response::Answered), out) => {
            client
                .check_reply(out, now())
                .unwrap_or_else(|fault| panic!("{cell}: the answer does not check: {fault:?}"));
        }
        (Streamed::Transfer(transfer), _) => {
            let seal = transfer
                .seal()
                .unwrap_or_else(|| panic!("{cell}: a signed transfer with no seal"));
            let mut first = transfer
                .messages()
                .next()
                .and_then(Result::ok)
                .unwrap_or_else(|| panic!("{cell}: a transfer with no first message"));
            seal.sign(&mut first).expect("the room of the record");
            client.stream().next(&first, now()).unwrap_or_else(|fault| {
                panic!("{cell}: the first message does not check: {fault:?}")
            });
        }
        (Streamed::Once(_), _) => {}
    }
}

/// The replay cell: the same signed octets twice.
async fn replayed_cell(asked: Asking, transport: Transport, tally: &Tally) {
    let (service, _, _updates) = with_updates();
    let ours = key(KEY, TsigAlgorithm::HmacSha256);
    let (query, client) = checked_by(asked.unsigned(), &ours);
    let cell = format!("{asked:?} {transport:?} replayed");
    let control = unsigned_shape(asked, transport).await;
    let first = ask(&service, &query, NAMED, transport).await;
    passes(
        &first,
        &control,
        &client,
        &format!("{cell}: the first copy"),
    );
    let queries = tally.of(telemetry::QUERIES, "");
    let second = ask(&service, &query, NAMED, transport).await;
    if asked.booked(transport) {
        assert_eq!(
            refusal_of(&second.1),
            (Rcode::NOTAUTH, Some(TsigError::BADTIME), true),
            "{cell}"
        );
        assert_eq!(tally.of(telemetry::QUERIES, ""), queries, "{cell}");
        assert_eq!(
            tally.of(telemetry::TSIG_REQUESTS, "outcome=replayed"),
            1,
            "{cell}"
        );
    } else {
        passes(&second, &control, &client, &cell);
        assert_eq!(
            tally.of(telemetry::TSIG_REQUESTS, "outcome=valid"),
            2,
            "{cell}"
        );
        // A plain query and an opcode that the parse reads count as queries, as unsigned ones
        // do. An update counts in its own counter.
        if !matches!(asked, Asking::Update) {
            assert!(tally.of(telemetry::QUERIES, "") > queries, "{cell}");
        }
    }
}

/// The cell of a full book: the share of the key filled to its bound, then one signed request.
#[cfg(debug_assertions)]
async fn full_book_cell(asked: Asking, transport: Transport, tally: &Tally) {
    let (service, book, _updates) = with_updates();
    fill(&book);
    let ours = key(KEY, TsigAlgorithm::HmacSha256);
    let (query, client) = checked_by(asked.unsigned(), &ours);
    let cell = format!("{asked:?} {transport:?} full book");
    let control = unsigned_shape(asked, transport).await;
    let queries = tally.of(telemetry::QUERIES, "");
    let answered = ask(&service, &query, NAMED, transport).await;
    if asked.booked(transport) {
        assert_eq!(
            refusal_of(&answered.1),
            (Rcode::SERVFAIL, Some(TsigError::NOERROR), true),
            "{cell}"
        );
        assert_eq!(tally.of(telemetry::QUERIES, ""), queries, "{cell}");
        assert_eq!(
            tally.of(telemetry::TSIG_REQUESTS, "outcome=book_full"),
            1,
            "{cell}"
        );
    } else {
        passes(&answered, &control, &client, &cell);
        assert_eq!(
            tally.of(telemetry::TSIG_REQUESTS, "outcome=valid"),
            1,
            "{cell}"
        );
    }
}

/// The share of [`KEY`] in `book`, filled to its bound with MACs of no request.
#[cfg(debug_assertions)]
pub(crate) fn fill(book: &Replays) {
    let keys = held();
    let ours = keys
        .get(&Name::from_text(KEY).expect("a name"))
        .expect("the key");
    for entry in 0..Replays::SHARE_MAX {
        let mut hmac = ours.hmac();
        hmac.update(&u64::try_from(entry).expect("a count").to_be_bytes());
        let mac = hmac.finish();
        book.enter_for_tests(ours, &mac, now(), 300, now())
            .expect("room in the share");
    }
}

/// The refusals of a query of A and of an UPDATE over DoT, DoH, DoQ and HTTP/3: each in its form,
/// with no option in its OPT record, so no padding, and a BADKEY that comes out longer than its
/// request goes out. Break: the size rule of UDP runs on every transport.
#[tokio::test]
async fn each_refusal_goes_out_unpadded_on_each_stream_transport() {
    for transport in [
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ] {
        for asked in [Asking::A, Asking::Update] {
            for fault in Fault::ALL {
                let (service, _) = signing();
                let query = fault.of(asked.unsigned());
                let (streamed, out) = ask(&service, &query, NAMED, transport).await;
                let cell = format!("{asked:?} {transport:?} {fault:?}");
                assert!(
                    matches!(streamed, Streamed::Once(Response::Answered)),
                    "{cell}"
                );
                assert_eq!(refusal_of(&out), fault.refusal(), "{cell}");
                let refusal = Message::parse(&out).expect("a refusal");
                let edns = refusal.edns.as_ref().expect("an OPT record");
                assert!(edns.options().next().is_none(), "{cell}: an option");
            }
        }
        let (service, _) = signing();
        let longer = badkey_into_the_header();
        let (streamed, out) = ask(&service, &longer, NAMED, transport).await;
        assert!(matches!(streamed, Streamed::Once(Response::Answered)));
        assert!(out.len() > longer.len(), "{transport:?}");
    }
}

/// A query of A whose TSIG record names a key that the set does not hold, with MAC Size 0, and
/// whose key name is a pointer of 2 octets into the header of the request: the octets from offset
/// 5 read as the name `\000.`. The refusal writes the header anew and cannot point there, so it
/// writes the name in full, 3 octets, and comes out one octet longer than its request. A pointer
/// into a record that the refusal leaves out cannot do so: the record costs the request more than
/// its name.
fn badkey_into_the_header() -> Vec<u8> {
    let mut bytes = request(Opcode::QUERY, "www.example.test.", RecordType::A, false);
    let rdata = {
        let mut rdata = b"\x0bhmac-sha256\x00".to_vec();
        rdata.extend_from_slice(&now().to_be_bytes()[2..]);
        rdata.extend_from_slice(&300u16.to_be_bytes());
        rdata.extend_from_slice(&[0, 0, 0x7a, 0x01, 0, 0, 0, 0]);
        rdata
    };
    bytes.extend_from_slice(&[0xc0, 5, 0, 250, 0, 255, 0, 0, 0, 0]);
    bytes.extend_from_slice(&u16::try_from(rdata.len()).expect("a length").to_be_bytes());
    bytes.extend_from_slice(&rdata);
    bytes[11] = 1;
    bytes
}

/// A BADKEY that comes out longer than its request goes out over TCP, and gets no answer over UDP,
/// where it counts `dropped`. A BADTRUNC over UDP goes out, at most 158 octets longer than its
/// request: 126 of a key name written in full and 32 of a MAC. Break: the size rule is left out.
#[test]
fn an_unsigned_refusal_longer_than_its_request_is_dropped_over_udp() {
    let tally = Tally::default();
    counted(&tally, async {
        let (service, _) = signing();
        let query = badkey_into_the_header();
        let (streamed, out) = ask(&service, &query, NAMED, Transport::Tcp).await;
        assert!(matches!(streamed, Streamed::Once(Response::Answered)));
        assert_eq!(
            refusal_of(&out),
            (Rcode::NOTAUTH, Some(TsigError::BADKEY), false)
        );
        assert!(out.len() > query.len(), "the refusal is longer");
        let (streamed, out) = ask(&service, &query, NAMED, Transport::Udp).await;
        assert!(matches!(streamed, Streamed::Once(Response::Drop)));
        assert!(out.is_empty());
        let query = Fault::Truncated.of(Asking::A.unsigned());
        let (streamed, out) = ask(&service, &query, NAMED, Transport::Udp).await;
        assert!(matches!(streamed, Streamed::Once(Response::Answered)));
        assert!(
            out.len() <= query.len() + 158,
            "{} {}",
            out.len(),
            query.len()
        );
    });
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=dropped"), 1);
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=badkey"), 1);
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, "outcome=badtrunc"), 1);
}

/// A message with QR set gets no answer on any transport, whatever its record holds, and counts
/// once as malformed: each fault, a valid signature, and no record. Break: the step answers a
/// response with a FORMERR header.
#[test]
fn a_response_gets_no_answer_on_any_transport() {
    let tally = Tally::default();
    let mut sent = 0;
    counted(&tally, async {
        let (service, _) = signing();
        let ours = key(KEY, TsigAlgorithm::HmacSha256);
        let mut queries: Vec<Vec<u8>> = Fault::ALL
            .iter()
            .map(|fault| fault.of(Asking::A.unsigned()))
            .collect();
        queries.push(signed_by(Asking::A.unsigned(), &ours, now()));
        queries.push(Asking::A.unsigned());
        for transport in [
            Transport::Udp,
            Transport::Tcp,
            Transport::Tls,
            Transport::Https,
            Transport::Quic,
            Transport::Http3,
        ] {
            for query in &queries {
                let mut response = query.clone();
                response[2] |= 0x80;
                let (streamed, out) = ask(&service, &response, NAMED, transport).await;
                assert!(
                    matches!(streamed, Streamed::Once(Response::Drop)),
                    "{transport:?}"
                );
                assert!(out.is_empty());
                sent += 1;
            }
        }
    });
    assert_eq!(tally.of(telemetry::MALFORMED, ""), sent);
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, ""), 0);
}

/// A stranger over UDP past the bar of the table of strangers gets no answer to a refusal of the
/// step: a signed one (BADTIME) and an unsigned one (BADKEY). Up to the bar each is answered.
/// Break: refusals skip the charge.
#[tokio::test]
async fn a_refusal_to_a_stranger_past_the_bar_gets_no_answer() {
    // One answer a minute over a window of 60 minutes: a bar of 60.
    let rates = tadoru_core::RateLimits::new(1, Vec::new()).with_strangers(1, 0);
    for fault in [Fault::Stale, Fault::UnknownKey] {
        let (service, _) = signing_with(rates.clone());
        let query = fault.of(Asking::A.unsigned());
        for sent in 0..120 {
            let (streamed, out) = ask(&service, &query, STRANGER, Transport::Udp).await;
            match sent < 60 {
                true => {
                    assert!(
                        matches!(streamed, Streamed::Once(Response::Answered)),
                        "{fault:?} {sent}"
                    );
                    assert_eq!(refusal_of(&out), fault.refusal());
                }
                false => {
                    assert!(
                        matches!(streamed, Streamed::Once(Response::Drop)),
                        "{fault:?} {sent}"
                    );
                    assert!(out.is_empty());
                }
            }
        }
    }
}

/// The rate limit runs before the step: over TCP, a client past its limit sends a valid signed
/// request and one with a bad MAC, and each gets the bare REFUSED of 12 octets with the connection
/// closed after it, no TSIG record, and no count of TSIG. Break: the step runs before the limit.
#[test]
fn the_rate_limit_runs_before_the_step() {
    let tally = Tally::default();
    counted(&tally, async {
        let (service, _) = signing_with(tadoru_core::RateLimits::new(1, Vec::new()));
        // One query a minute over the window of 60 minutes of these tests: a bar of 60.
        let plain = Asking::A.unsigned();
        for _ in 0..60 {
            ask(&service, &plain, NAMED, Transport::Tcp).await;
        }
        let ours = key(KEY, TsigAlgorithm::HmacSha256);
        for query in [
            signed_by(Asking::A.unsigned(), &ours, now()),
            Fault::BadMac.of(Asking::A.unsigned()),
        ] {
            let (streamed, out) = ask(&service, &query, NAMED, Transport::Tcp).await;
            assert!(matches!(
                streamed,
                Streamed::Once(Response::AnsweredThenClose)
            ));
            assert_eq!(out.len(), 12);
            assert_eq!(
                Message::parse(&out).expect("a header").rcode(),
                Rcode::REFUSED
            );
        }
    });
    assert_eq!(tally.of(telemetry::TSIG_REQUESTS, ""), 0);
}

/// A signed IXFR over UDP gets the answer of an unsigned one, and a signed AXFR over TCP from the
/// client that the rule names passes the check of its shape, where each got FORMERR as a transfer
/// with an extra additional record. The rest of the request reads it without its record, and
/// `signed_by` names the key in lower case. Break: the rest reads the request as it came.
#[tokio::test]
async fn a_signed_request_goes_on_without_its_record() {
    let (service, _) = signing();
    let ours = key("XFR.Example.TEST.", TsigAlgorithm::HmacSha256);
    let query = signed_by(Asking::Ixfr.unsigned(), &ours, now());
    let answered = ask(&service, &query, NAMED, Transport::Udp).await;
    assert_eq!(
        shape(&answered),
        unsigned_shape(Asking::Ixfr, Transport::Udp).await
    );
    let axfr = signed_by(Asking::Axfr.unsigned(), &ours, now());
    let transferred = ask(&service, &axfr, NAMED, Transport::Tcp).await;
    assert_ne!(
        shape(&transferred),
        format!("{:?}", Rcode::FORMERR),
        "the shape of a transfer read the TSIG record"
    );
    let mut ctx = context(Transport::Udp);
    let policy = service.inner.policy.load_full();
    let mut out = Vec::new();
    let Ok(verdict) = service.tsig_step(&query, &mut ctx, &policy, true, &mut out) else {
        panic!("no verdict");
    };
    assert_eq!(
        ctx.signed_by().map(ToString::to_string).as_deref(),
        Some(KEY)
    );
    let read = verdict.request(&query);
    assert!(dns_proto::tsig::find(read).expect("walks").is_none());
    let arcount = |bytes: &[u8]| Header::parse(bytes).expect("a header").arcount();
    assert_eq!(arcount(read) + 1, arcount(&query));
}

/// A service with no key set answers every signed request with BADKEY, and an unsigned one as a
/// service with a key set does. Break: the step runs only where the set holds a key.
#[tokio::test]
async fn a_service_with_no_key_refuses_every_signature() {
    let plain = DnsService::new().built_with(settings_with(tadoru_core::RateLimits::off()));
    let ours = key(KEY, TsigAlgorithm::HmacSha256);
    let signed = signed_by(Asking::A.unsigned(), &ours, now());
    let (_, out) = ask(&plain, &signed, NAMED, Transport::Udp).await;
    assert_eq!(
        refusal_of(&out),
        (Rcode::NOTAUTH, Some(TsigError::BADKEY), false)
    );
    let (service, _) = signing();
    let (_, keyed) = ask(&service, &Asking::A.unsigned(), NAMED, Transport::Udp).await;
    let (_, unkeyed) = ask(&plain, &Asking::A.unsigned(), NAMED, Transport::Udp).await;
    assert_eq!(keyed, unkeyed);
}

/// The row of a refusal names the question that it copied, with its type: A for a query of A,
/// AXFR for a transfer, none where the first name points into the header, and SOA at the zone for
/// an update. Its code is that of the refusal. Break: the row names SOA whatever the question.
#[tokio::test]
async fn the_row_of_a_refusal_names_its_question_and_its_type() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (service, _) = signing();
    let service = service.with_query_log(telemetry.log.clone());
    let pointer = {
        let mut bytes = vec![
            0x7a, 0x01, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 5, 0, 1, 0, 1,
        ];
        bytes = Fault::UnknownKey.of(bytes);
        bytes
    };
    let asks = [
        Fault::UnknownKey.of(Asking::A.unsigned()),
        Fault::UnknownKey.of(Asking::Axfr.unsigned()),
        pointer,
        Fault::UnknownKey.of(Asking::Update.unsigned()),
    ];
    for query in &asks {
        let (streamed, _) = ask(&service, query, NAMED, Transport::Tcp).await;
        assert!(matches!(streamed, Streamed::Once(Response::Answered)));
    }
    let rows = wait_for_rows(&telemetry.store, asks.len());
    let mut seen: Vec<(Option<String>, u16, u16, query_log::Kind)> = rows
        .iter()
        .map(|row| (row.name.clone(), row.qtype, row.rcode, row.kind))
        .collect();
    seen.sort_by_key(|(name, qtype, _, _)| (name.clone(), *qtype));
    let notauth = Rcode::NOTAUTH.value();
    let mut wanted = vec![
        (None, 0, notauth, query_log::Kind::Query),
        (
            Some(String::from("example.test.")),
            RecordType::SOA.value(),
            notauth,
            query_log::Kind::Update,
        ),
        (
            Some(String::from("example.test.")),
            RecordType::AXFR.value(),
            notauth,
            query_log::Kind::Query,
        ),
        (
            Some(String::from("www.example.test.")),
            RecordType::A.value(),
            notauth,
            query_log::Kind::Query,
        ),
    ];
    wanted.sort_by_key(|(name, qtype, _, _)| (name.clone(), *qtype));
    assert_eq!(seen, wanted);
}

/// The warn line of the refusals of a key that the set holds comes once a minute, with the count of
/// the refusals since its last line. A name that the set does not hold logs at debug. Break: each
/// refusal logs at warn.
#[test]
fn a_refusal_of_a_held_key_logs_once_a_minute() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (kept, _guard) = crate::capture::logging(tracing::Level::DEBUG);
    let (service, _) = signing();
    runtime.block_on(async {
        for _ in 0..3 {
            ask(
                &service,
                &Fault::BadMac.of(Asking::A.unsigned()),
                NAMED,
                Transport::Tcp,
            )
            .await;
        }
        ask(
            &service,
            &Fault::UnknownKey.of(Asking::A.unsigned()),
            NAMED,
            Transport::Tcp,
        )
        .await;
    });
    let text = kept.text();
    let warned: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("WARN") && line.contains("refused a signed request"))
        .collect();
    assert_eq!(warned.len(), 1, "{text}");
    assert!(warned[0].contains("key=xfr.example.test."), "{text}");
    assert!(
        warned[0].contains("error=\"badsig\"") || warned[0].contains("error=badsig"),
        "{text}"
    );
    assert!(warned[0].contains("count=1"), "{text}");
    let debug: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("DEBUG") && line.contains("refused a signed request"))
        .collect();
    assert_eq!(debug.len(), 1, "{text}");
    assert!(debug[0].contains("other.example.test."), "{text}");
}
