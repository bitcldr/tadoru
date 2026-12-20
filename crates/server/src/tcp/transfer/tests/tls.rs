//! The zone transfers of DNS over TLS. Each connection runs the real handshake of the listener, so
//! the facts of its session come from that handshake: the version, the ALPN, and a resumption. The
//! loop is the one of plain TCP, so these tests hold its limits over TLS: the places of a client,
//! the deadline, the drain at a half-close, the drain of the gate, and the write wait.

use std::net::SocketAddr;

use arc_swap::ArcSwapOption;
use dns_proto::{PADDING, Rcode};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use super::*;
use crate::tcp::Admission;
use crate::tls::{Challenges, Live};

/// The bound of every wait of a test on the real clock, so a test that hangs fails.
const BOUND: Duration = Duration::from_secs(30);

/// The versions of TLS that a client of a test speaks.
type Versions = &'static [&'static rustls::SupportedProtocolVersion];

/// The protocols that a client of a test offers by ALPN.
type Offered = &'static [&'static [u8]];

/// The two versions of TLS that a client of these tests speaks alone.
const TLS12: Versions = &[&rustls::version::TLS12];
const TLS13: Versions = &[&rustls::version::TLS13];

/// A DoT listener of a test: the certificate that it serves, with its own store of sessions, and
/// that certificate as the root that each client trusts. One value serves every connection of a
/// test, so a second connection can resume the session of the first.
struct Dot {
    live: Live,
    root: CertificateDer<'static>,
}

impl Dot {
    fn new() -> Self {
        Self::with_offer(crate::tls::ClientOffer::Off)
    }

    /// A listener that asks for client certificates where `offer` says so.
    fn with_offer(offer: crate::tls::ClientOffer) -> Self {
        let (certified, root) = crate::testing::another_certified();
        Self {
            live: Arc::new(ArcSwapOption::from_pointee(
                crate::tls::server_config(certified, offer).unwrap(),
            )),
            root,
        }
    }

    /// A client of `dot` and `versions` that shows `shown`, with its resolver and its store of
    /// tickets.
    fn showing(
        &self,
        versions: Versions,
        shown: Option<&crate::testing::Identity>,
    ) -> (
        Arc<rustls::ClientConfig>,
        Arc<crate::testing::Showing>,
        Arc<crate::testing::Tickets>,
    ) {
        let resolver = crate::testing::Showing::new(shown.map(crate::testing::Identity::certified));
        let tickets = crate::testing::Tickets::new();
        let client = crate::testing::client_showing(
            self.root.clone(),
            &[b"dot"],
            versions,
            &resolver,
            &tickets,
        );
        (client, resolver, tickets)
    }

    /// A client that trusts the certificate of the listener, speaks `versions` alone, and offers
    /// `alpn`. It keeps the sessions that the server gives it.
    fn client(
        &self,
        versions: &[&'static rustls::SupportedProtocolVersion],
        alpn: &[&[u8]],
    ) -> Arc<rustls::ClientConfig> {
        crate::testing::client_of_versions(self.root.clone(), alpn, versions)
    }

    /// A connection from [`PEER`] over a stream of `capacity` octets each way, through the PROXY
    /// header, the handshake and the profile of the listener, with transfers streamed. `header`
    /// goes before the ClientHello, from a relay that the service lists.
    async fn connect(
        &self,
        service: &DnsService,
        client: &Arc<rustls::ClientConfig>,
        capacity: usize,
        header: Option<&[u8]>,
    ) -> (TlsStream<DuplexStream>, tokio::task::JoinHandle<()>) {
        let peer = crate::testing::peer(PEER);
        let admission = Admission::new(
            service.admit_connection(peer.ip()).unwrap(),
            Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .unwrap(),
            "tls",
        );
        let (mut near, far) = tokio::io::duplex(capacity);
        let task = tokio::spawn(crate::tls::serve_handshake(
            far,
            admission,
            (peer, "192.0.2.53:853".parse().unwrap(), header.is_some()),
            service.clone(),
            (1232, crate::tcp::Waits::DEFAULT),
            (Arc::clone(&self.live), Challenges::default()),
        ));
        if let Some(header) = header {
            near.write_all(header).await.unwrap();
        }
        let stream = tokio_rustls::TlsConnector::from(Arc::clone(client))
            .connect(crate::testing::server_name(), near)
            .await
            .unwrap();
        (stream, task)
    }

    /// A DoT listener of `serve_bound`, the listener of the binary, on 127.0.0.1.
    fn listen(
        &self,
        service: DnsService,
    ) -> (SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>) {
        let bound = crate::tls::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let task = tokio::spawn(crate::tls::serve_bound(
            bound,
            Arc::clone(&self.live),
            Challenges::default(),
            service,
            1232,
            crate::testing::live_waits(crate::tcp::Waits::DEFAULT),
        ));
        (address, task)
    }

    /// A connection over loopback to `address`.
    async fn dial(
        &self,
        address: SocketAddr,
        client: &Arc<rustls::ClientConfig>,
    ) -> TlsStream<TcpStream> {
        let socket = TcpStream::connect(address).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::clone(client))
            .connect(crate::testing::server_name(), socket)
            .await
            .unwrap()
    }
}

/// `query` with an OPT record that advertises `payload` octets, and its ARCOUNT one higher.
fn with_opt(query: &[u8], payload: u16) -> Vec<u8> {
    let mut bytes = query.to_vec();
    let count = u16::from_be_bytes([bytes[10], bytes[11]]) + 1;
    bytes[10..12].copy_from_slice(&count.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 41]);
    bytes.extend_from_slice(&payload.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    bytes
}

/// A service with the zone of `text`, whose one rule allows `from` over TLS or QUIC alone.
fn encrypted(text: &str, from: &[&str]) -> DnsService {
    let service = open(text, from);
    let rule = zone::TransferRule::new(
        from.iter()
            .map(|network| dns_proto::IpNet::parse(network).unwrap())
            .collect(),
    )
    .unwrap()
    .with_encrypted(true);
    let settings = service.settings();
    service.reload(
        tadoru_core::Revision::new(2),
        pipeline::Settings {
            zone_transfer: zone::TransferRules::new(vec![rule]).unwrap(),
            ..settings
        },
    );
    service
}

/// `example.test.` at `serial`, with the hosts `h00` to `h23`, each of `moved` at its own last
/// octet, and `new` where `added`. So each version differs from the one before by more than its
/// SOA.
fn version(serial: u32, moved: &[(u8, u8)], added: bool) -> zone::Zone {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
         @ IN NS ns.example.test.\nns IN A 192.0.2.53\n"
    );
    for host in 0..24u8 {
        let last = moved
            .iter()
            .find(|(moved, _)| *moved == host)
            .map_or(100 + host, |(_, last)| *last);
        text.push_str(&format!("h{host:02} IN A 192.0.2.{last}\n"));
    }
    if added {
        text.push_str("new IN A 192.0.2.250\n");
    }
    zone::Zone::read(
        zone::ZoneId::new("example-test").unwrap(),
        Name::from_text("example.test.").unwrap(),
        &text,
    )
    .unwrap()
    .with_overrides(crate::testing::every_address())
}

/// A service whose `example.test.` went from serial 2 to 3 to 4, each published over the one
/// before, so its list holds two differences, and which answers an IXFR with them.
fn history() -> (DnsService, [zone::Zone; 3]) {
    let versions = [
        version(2, &[], false),
        version(3, &[(3, 203)], false),
        version(4, &[(3, 203), (7, 207)], true),
    ];
    let id = versions[0].id().clone();
    let mut set = zone::Zones::new(Vec::new(), zone::Served::Upstream).unwrap();
    for (at, version) in versions.iter().enumerate() {
        let (after, how) = match at {
            0 => (
                zone::Zones::new(vec![version.clone()], zone::Served::Upstream).unwrap(),
                zone::Publish::Fresh(zone::Fresh::Start),
            ),
            _ => (
                set.with_zone(version.clone()).unwrap(),
                zone::Publish::Generation,
            ),
        };
        set = after
            .with_published(&set, &[zone::Published { id: &id, how }])
            .unwrap()
            .zones;
    }
    let service = open(&texts(0), &["192.0.2.1"]);
    let settings = service.settings();
    service.reload(
        tadoru_core::Revision::new(2),
        pipeline::Settings {
            zones: Arc::new(set),
            ixfr: pipeline::Ixfr::Incremental,
            ..settings
        },
    );
    (service, versions)
}

/// The records of `zone` but its SOA, each in its text form, in order.
fn texts_of(zone: &zone::Zone) -> Vec<String> {
    let mut texts: Vec<String> = zone
        .transfer_order()
        .filter(|record| record.record_type() != RecordType::SOA)
        .map(ToString::to_string)
        .collect();
    texts.sort();
    texts
}

/// The SOA record of `zone` in its text form.
fn soa_text(zone: &zone::Zone) -> String {
    zone.transfer_order().next().unwrap().to_string()
}

/// What a whole transfer of `zone` holds: its SOA record and its other records, each in its text
/// form, the others in order.
fn fixture_of(zone: &zone::Zone) -> (String, Vec<String>) {
    (soa_text(zone), texts_of(zone))
}

/// What a whole transfer of the zone of `text`, as [`open`] serves it, holds.
fn fixture(text: &str) -> (String, Vec<String>) {
    fixture_of(
        &zone::Zone::read(
            zone::ZoneId::new("example-test").unwrap(),
            Name::from_text("example.test.").unwrap(),
            text,
        )
        .unwrap(),
    )
}

/// What a transfer that read back whole holds, in the form of [`fixture_of`].
fn held(read: Result<Transferred, TransferError>) -> Result<(String, Vec<String>), TransferError> {
    match read? {
        Transferred::Whole { soa, records } => Ok((soa.to_string(), sorted(&records))),
        other => panic!("not a whole zone: {other:?}"),
    }
}

/// Read every frame from `stream` until a clean end of the stream at the border of two frames: the
/// `close_notify` of the server. Any other end, an error or a frame cut short, fails the test.
async fn until_clean_end(stream: &mut (impl AsyncRead + Unpin)) -> Vec<Vec<u8>> {
    let mut read = Vec::new();
    loop {
        let mut first = [0u8; 1];
        if stream.read(&mut first).await.unwrap() == 0 {
            return read;
        }
        let mut second = [0u8; 1];
        stream.read_exact(&mut second).await.unwrap();
        let mut message = vec![0u8; usize::from(u16::from_be_bytes([first[0], second[0]]))];
        stream.read_exact(&mut message).await.unwrap();
        read.push(message);
    }
}

/// The bound of a test on the paused clock, past every deadline that it moves to, so a task that
/// stalls fails the test rather than hold it.
const PAUSED_BOUND: Duration = Duration::from_secs(3_600);

/// `test`, or a failure past [`PAUSED_BOUND`].
async fn within_bound<T>(test: impl Future<Output = T>) -> T {
    tokio::time::timeout(PAUSED_BOUND, test)
        .await
        .expect("the test ended within its bound")
}

/// `records` in their text form, in order.
fn sorted(records: &[dns_proto::Record<'static>]) -> Vec<String> {
    let mut texts: Vec<String> = records.iter().map(ToString::to_string).collect();
    texts.sort();
    texts
}

/// What `older` holds and `newer` does not, and what `newer` holds and `older` does not: the
/// deletions and the additions of the difference between them, without the SOA.
fn changes(older: &zone::Zone, newer: &zone::Zone) -> (Vec<String>, Vec<String>) {
    let (older, newer) = (texts_of(older), texts_of(newer));
    let deleted = older
        .iter()
        .filter(|text| !newer.contains(text))
        .cloned()
        .collect();
    let added = newer
        .iter()
        .filter(|text| !older.contains(text))
        .cloned()
        .collect();
    (deleted, added)
}

/// The messages of `id` among `messages`, read in `mode` as a secondary reads them.
fn read_in(id: u16, mode: Mode, messages: &[Vec<u8>]) -> Result<Transferred, TransferError> {
    let mut reader = Reader::new(
        id,
        Name::from_text("example.test.").unwrap(),
        mode,
        Limits {
            records: 1_000_000,
            messages: 100_000,
            octets: 1 << 30,
        },
    );
    for message in messages.iter().filter(|message| id_of(message) == id) {
        match reader.read(message)? {
            Step::More(next) => reader = next,
            Step::Done(done) => return Ok(done),
        }
    }
    Err(reader.finish())
}

/// An IXFR from `serial`, in its mode.
const fn ixfr_from(serial: u32) -> Mode {
    Mode::Ixfr {
        serial: dns_proto::Serial::new(serial),
        datagram: false,
    }
}

/// Read from `stream` until the transfer `id` ends in `mode`, and give every message read on the
/// way.
async fn transfer_in(
    stream: &mut (impl AsyncRead + Unpin),
    id: u16,
    mode: Mode,
) -> (Vec<Vec<u8>>, Result<Transferred, TransferError>) {
    let mut read = Vec::new();
    loop {
        let Ok(message) = read_message(stream).await else {
            let ended = read_in(id, mode, &read);
            return (read, ended);
        };
        read.push(message);
        match read_in(id, mode, &read) {
            Err(TransferError::Unfinished) => {}
            ended => return (read, ended),
        }
    }
}

/// What the AXFR `id` that `stream` reads back whole holds, in the form of [`fixture_of`].
async fn axfr_over(
    stream: &mut (impl AsyncRead + Unpin),
    id: u16,
) -> Result<(String, Vec<String>), TransferError> {
    held(transfer_in(stream, id, Mode::Axfr).await.1)
}

/// What a refusal says.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    /// The ID of the message, which is the ID of its query.
    id: u16,
    /// The name, the type and the class of the one question that it copies, or `None` where it
    /// holds no question.
    asked: Option<(String, RecordType, dns_proto::Class)>,
    rcode: Rcode,
    /// Its count of answer records.
    records: usize,
    /// Its Extended DNS Errors, each with its text.
    errors: Vec<(u16, String)>,
}

/// The refusal of the query `id` of `asked`, with the Extended DNS Error 18 and `text`, and no
/// record.
fn refused(id: u16, asked: RecordType, text: &str) -> Refusal {
    Refusal {
        id,
        asked: Some(("example.test.".to_owned(), asked, dns_proto::Class::IN)),
        rcode: Rcode::REFUSED,
        records: 0,
        errors: vec![(18, text.to_owned())],
    }
}

/// What `message` says, as a refusal.
fn refusal(message: &[u8]) -> Refusal {
    let message = Message::parse(message).unwrap();
    let errors = message
        .edns
        .as_ref()
        .map(|edns| {
            edns.extended_errors()
                .filter_map(Result::ok)
                .map(|error| (error.code().value(), error.text().to_owned()))
                .collect()
        })
        .unwrap_or_default();
    Refusal {
        id: message.id,
        asked: (message.questions.len() == 1).then(|| {
            let question = &message.questions[0];
            (question.name.to_string(), question.qtype, question.qclass)
        }),
        rcode: message.rcode(),
        records: message.answers.len(),
        errors,
    }
}

/// The A query `id` on `stream` gets NOERROR and the one address of the apex.
async fn answers_a_query(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), id: u16) {
    write_message(stream, &asked(id, RecordType::A))
        .await
        .unwrap();
    assert_apex_a(&read_message(stream).await.unwrap(), id);
}

/// `message` answers the A query `id` with NOERROR and the one record of the fixture, the apex at
/// 127.0.0.1 with a TTL of 300.
fn assert_apex_a(message: &[u8], id: u16) {
    let answer = Message::parse(message).unwrap();
    assert_eq!((answer.id, answer.rcode()), (id, Rcode::NOERROR));
    assert_eq!(answer.answers.len(), 1);
    let record = &answer.answers[0];
    assert_eq!(record.name, Name::from_text("example.test.").unwrap());
    assert_eq!(record.class, dns_proto::Class::IN);
    assert_eq!(record.ttl, dns_proto::Ttl::new(300).unwrap());
    assert_eq!(
        record.rdata,
        dns_proto::RData::A(std::net::Ipv4Addr::LOCALHOST)
    );
}

/// The octets of the padding option of `message`, or `None` where it carries none.
fn padding_of(message: &[u8]) -> Option<usize> {
    let message = Message::parse(message).unwrap();
    let edns = message.edns.as_ref()?;
    edns.options()
        .find(|(code, _)| *code == PADDING)
        .map(|(_, data)| data.len())
}

/// An AXFR over TLS reads back whole, through a handshake of TLS 1.3 and `dot`. On a zone with a
/// history, an incremental IXFR reads back as its two differences, and an IXFR from behind the
/// history as the whole zone, each to the records of the fixture. A streamed transfer over DoT
/// whose OPT record advertises 65,535 octets is padded: each message carries the padding option and
/// ends on the block of 468 octets. The
/// transfer metric counts each under the transport `tls`. The control, plain TCP, counts under
/// `tcp`.
///
/// Breaks: no session in the profile of DoT, or no session in the context of a query, and each
/// transfer over TLS is refused.
#[test]
fn an_axfr_and_an_ixfr_over_tls_read_back_whole() {
    let tally = tallied(
        true,
        within_bound(async {
            let dot = Dot::new();
            let client = dot.client(TLS13, &[b"dot"]);
            let service = open(&texts(600), &["192.0.2.1"]);
            let (mut stream, _task) = dot.connect(&service, &client, 64 * 1024, None).await;
            write_message(&mut stream, &asked(0x5101, RecordType::AXFR))
                .await
                .unwrap();
            assert_eq!(
                axfr_over(&mut stream, 0x5101).await,
                Ok(fixture(&texts(600)))
            );

            write_message(
                &mut stream,
                &with_opt(&asked(0x5102, RecordType::AXFR), 65_535),
            )
            .await
            .unwrap();
            let (read, ended) = transfer_in(&mut stream, 0x5102, Mode::Axfr).await;
            assert_eq!(held(ended), Ok(fixture(&texts(600))));
            assert!(read.len() > 2, "{} messages", read.len());
            for (at, message) in read.iter().enumerate() {
                assert!(padding_of(message).is_some(), "message {at} has no padding");
                assert_eq!(
                    message.len() % 468,
                    0,
                    "message {at}: {} octets",
                    message.len()
                );
            }

            let (history, versions) = history();
            let (mut stream, _task) = dot.connect(&history, &client, 64 * 1024, None).await;
            write_message(&mut stream, &ixfr(0x5103, 2)).await.unwrap();
            let (_, ended) = transfer_in(&mut stream, 0x5103, ixfr_from(2)).await;
            match ended {
                Ok(Transferred::Incremental { soa, differences }) => {
                    assert_eq!(
                        soa.to_string(),
                        soa_text(&versions[2]),
                        "the SOA of serial 4"
                    );
                    assert_eq!(differences.len(), 2, "2 to 3, and 3 to 4");
                    for (at, difference) in differences.iter().enumerate() {
                        let (older, newer) = (&versions[at], &versions[at + 1]);
                        assert_eq!(difference.older().to_string(), soa_text(older), "{at}");
                        assert_eq!(difference.newer().to_string(), soa_text(newer), "{at}");
                        let (deleted, added) = changes(older, newer);
                        assert!(!added.is_empty(), "difference {at} changes a record");
                        assert_eq!(sorted(difference.deleted()), deleted, "difference {at}");
                        assert_eq!(sorted(difference.added()), added, "difference {at}");
                    }
                }
                other => panic!("not incremental: {other:?}"),
            }
            write_message(&mut stream, &ixfr(0x5104, 1)).await.unwrap();
            let (_, ended) = transfer_in(&mut stream, 0x5104, ixfr_from(1)).await;
            match ended {
                Ok(Transferred::Whole { soa, records }) => {
                    assert_eq!(
                        (soa.to_string(), sorted(&records)),
                        fixture_of(&versions[2])
                    );
                }
                other => panic!("not whole: {other:?}"),
            }

            let (mut plain, _task) = connected(service, 64 * 1024);
            write_message(&mut plain, &asked(0x5105, RecordType::AXFR))
                .await
                .unwrap();
            assert_eq!(
                axfr_over(&mut plain, 0x5105).await,
                Ok(fixture(&texts(600)))
            );
        }),
    );
    assert_eq!(
        tally.of(pipeline::telemetry::TRANSFERS, "transport", "tls"),
        4
    );
    assert_eq!(
        tally.of(pipeline::telemetry::TRANSFERS, "transport", "tcp"),
        1
    );
}

/// Two transfers and an A query on one DoT connection. The client sees one message of each
/// transfer before it asks, while a small stream holds both back, then closes its half and reads
/// to the end of the stream. Each transfer reads back whole under its own ID. The connection sends
/// one answer to the query, NOERROR with its record, after the first message of each transfer and
/// before the message where its reader finishes (RFC 5936 section 4.1.2).
#[tokio::test(start_paused = true)]
async fn two_transfers_and_a_query_share_one_tls_connection() {
    within_bound(async {
        let dot = Dot::new();
        let service = open(&texts(600), &["192.0.2.1"]);
        let (mut stream, _task) = dot
            .connect(&service, &dot.client(TLS13, &[b"dot"]), 16 * 1024, None)
            .await;
        for id in [0x5201, 0x5202] {
            write_message(&mut stream, &asked(id, RecordType::AXFR))
                .await
                .unwrap();
        }
        let mut read: Vec<Vec<u8>> = Vec::new();
        while ![0x5201, 0x5202]
            .iter()
            .all(|id| read.iter().any(|message| id_of(message) == *id))
        {
            read.push(read_message(&mut stream).await.unwrap());
        }
        write_message(&mut stream, &asked(0x5203, RecordType::A))
            .await
            .unwrap();
        // The client closes its half, so the server drains both transfers and the query, then ends
        // its stream in order: the client reads every message the connection sends.
        stream.shutdown().await.unwrap();
        read.extend(until_clean_end(&mut stream).await);
        assert!(
            read.iter()
                .all(|message| [0x5201, 0x5202, 0x5203].contains(&id_of(message))),
            "a message of another ID"
        );
        for id in [0x5201, 0x5202] {
            assert_eq!(
                held(read_back(id, &read)),
                Ok(fixture(&texts(600))),
                "{id:#x}"
            );
        }
        let answers: Vec<usize> = (0..read.len())
            .filter(|at| id_of(&read[*at]) == 0x5203)
            .collect();
        assert_eq!(answers.len(), 1, "one answer to the query");
        assert_apex_a(&read[answers[0]], 0x5203);
        for id in [0x5201, 0x5202] {
            let first = read
                .iter()
                .position(|message| id_of(message) == id)
                .unwrap();
            let last = finished_at(id, &read);
            assert_eq!(
                read.iter().rposition(|message| id_of(message) == id),
                Some(last),
                "no message of {id:#x} after the one where its reader finished"
            );
            assert!(
                first < answers[0] && answers[0] < last,
                "the answer at {}, the transfer {id:#x} from {first} to {last}",
                answers[0],
            );
        }
    })
    .await;
}

/// The place in `read` of the message where the reader of the transfer `id` finishes.
fn finished_at(id: u16, read: &[Vec<u8>]) -> usize {
    (0..read.len())
        .find(|at| read_back(id, &read[..=*at]) != Err(TransferError::Unfinished))
        .unwrap()
}

/// A client of TLS 1.2 and a client of TLS 1.3 with no ALPN each get REFUSED, Extended DNS Error
/// 18 and the text of their case for an AXFR and for an IXFR with its SOA, and no record. Each
/// connection then answers an A query. The control, TLS 1.3 with `dot`, streams the AXFR whole.
///
/// Breaks: the session reads TLS 1.2 as TLS 1.3, or reads any ALPN as `dot`.
#[tokio::test(start_paused = true)]
async fn a_tls_12_client_and_a_client_with_no_alpn_get_the_refusals() {
    within_bound(async {
        let dot = Dot::new();
        let service = open(&texts(20), &["192.0.2.1"]);
        let needs_13 = "a zone transfer over TLS needs TLS 1.3";
        let needs_dot = "a zone transfer over TLS needs the ALPN dot";
        let cases: [(Versions, Offered, Option<&str>); 3] = [
            (TLS12, &[b"dot"], Some(needs_13)),
            (TLS13, &[], Some(needs_dot)),
            (TLS13, &[b"dot"], None),
        ];
        for (versions, alpn, text) in cases {
            let (mut stream, _task) = dot
                .connect(&service, &dot.client(versions, alpn), 64 * 1024, None)
                .await;
            let axfr = with_opt(&asked(0x5301, RecordType::AXFR), 1232);
            write_message(&mut stream, &axfr).await.unwrap();
            let Some(text) = text else {
                assert_eq!(
                    axfr_over(&mut stream, 0x5301).await,
                    Ok(fixture(&texts(20)))
                );
                continue;
            };
            assert_eq!(
                refusal(&read_message(&mut stream).await.unwrap()),
                refused(0x5301, RecordType::AXFR, text)
            );
            write_message(&mut stream, &with_opt(&ixfr(0x5302, 1), 1232))
                .await
                .unwrap();
            assert_eq!(
                refusal(&read_message(&mut stream).await.unwrap()),
                refused(0x5302, RecordType::IXFR, text)
            );
            answers_a_query(&mut stream, 0x5303).await;
        }
    })
    .await;
}

/// A second connection resumes the session of the first, which read an answer and so took the
/// ticket of the server, while it offers another ALPN. The two clients share one store of tickets.
/// A session of `dot` resumed with no ALPN gets the refusal of no `dot`. A session of no ALPN
/// resumed with `dot` streams the AXFR. So the facts of a resumed session come from its own
/// handshake, not from the ticket that it resumes or from a default.
///
/// Breaks: a resumed session reads as `dot` whatever its handshake agreed, or reads the facts of
/// the handshake that made its ticket.
#[tokio::test(start_paused = true)]
async fn a_resumed_tls_session_keeps_its_own_facts() {
    within_bound(async {
        let dot = Dot::new();
        let service = open(&texts(20), &["192.0.2.1"]);
        let needs_dot = "a zone transfer over TLS needs the ALPN dot";
        let cases: [(Offered, Offered, Option<&str>); 2] =
            [(&[b"dot"], &[], Some(needs_dot)), (&[], &[b"dot"], None)];
        for (made, resumed, text) in cases {
            // A store of tickets of its own for each case, which the two clients share.
            let first_client = dot.client(TLS13, made);
            let mut second_client = (*first_client).clone();
            second_client.alpn_protocols = resumed.iter().map(|name| name.to_vec()).collect();
            let second_client = Arc::new(second_client);

            let (mut first, task) = dot.connect(&service, &first_client, 64 * 1024, None).await;
            assert_eq!(
                first.get_ref().1.handshake_kind(),
                Some(rustls::HandshakeKind::Full)
            );
            answers_a_query(&mut first, 0x5401).await;
            drop(first);
            task.await.unwrap();
            let (mut second, _task) = dot.connect(&service, &second_client, 64 * 1024, None).await;
            assert_eq!(
                second.get_ref().1.handshake_kind(),
                Some(rustls::HandshakeKind::Resumed),
                "{made:?} resumed with {resumed:?}"
            );
            write_message(
                &mut second,
                &with_opt(&asked(0x5402, RecordType::AXFR), 1232),
            )
            .await
            .unwrap();
            match text {
                None => assert_eq!(
                    axfr_over(&mut second, 0x5402).await,
                    Ok(fixture(&texts(20)))
                ),
                Some(text) => assert_eq!(
                    refusal(&read_message(&mut second).await.unwrap()),
                    refused(0x5402, RecordType::AXFR, text)
                ),
            }
        }
    })
    .await;
}

/// A client that sends its `close_notify` alone after an AXFR and a slow query, and keeps its TCP
/// half open, reads both answers whole. Then the server ends its TLS stream in order, and waits for
/// the FIN of the client before it closes the socket. It closes at that FIN, well before its close
/// wait of 1 second ends. The control keeps its TLS half open, and the connection answers a third
/// query.
///
/// Breaks: no drain at a clean end of the stream, a close of the server with no `close_notify`, or
/// a close that waits out its second whatever the client sends.
#[tokio::test]
async fn a_half_close_over_tls_drains_a_transfer_and_a_query() {
    let upstream = crate::testing::slow_upstream(Duration::from_millis(600)).await;
    let dot = Dot::new();
    let client = dot.client(TLS13, &[b"dot"]);
    for half_close in [true, false] {
        let service = opened(
            crate::testing::forwarding(upstream, Duration::from_secs(3)),
            &texts(60),
            &["127.0.0.1"],
        );
        let (address, listener) = dot.listen(service);
        tokio::time::timeout(BOUND, async {
            let mut stream = dot.dial(address, &client).await;
            write_message(&mut stream, &asked(0x5501, RecordType::AXFR))
                .await
                .unwrap();
            write_message(&mut stream, &question(0x5502, SLOW, RecordType::A))
                .await
                .unwrap();
            if half_close {
                stream.get_mut().1.send_close_notify();
                stream.flush().await.unwrap();
            }
            let mut read: Vec<Vec<u8>> = Vec::new();
            while !(read.iter().any(|message| id_of(message) == 0x5502)
                && read_back(0x5501, &read).is_ok())
            {
                read.push(read_message(&mut stream).await.unwrap());
            }
            assert_eq!(held(read_back(0x5501, &read)), Ok(fixture(&texts(60))));
            let answer = read
                .iter()
                .find(|message| id_of(message) == 0x5502)
                .unwrap();
            let answer = Message::parse(answer).unwrap();
            assert_eq!((answer.rcode(), answer.answers.len()), (Rcode::NOERROR, 1));
            if !half_close {
                answers_a_query(&mut stream, 0x5503).await;
                return;
            }
            let mut rest = [0u8; 16];
            assert_eq!(
                stream.read(&mut rest).await.unwrap(),
                0,
                "a clean TLS end of the stream"
            );
            // The close of the server waits 1 second at most for the FIN of the client. A server
            // that waited out that second whatever the client sent would close too late for the
            // bound below.
            let ended = Instant::now();
            let (mut socket, _) = stream.into_inner();
            assert!(
                tokio::time::timeout(Duration::from_millis(200), socket.read(&mut rest))
                    .await
                    .is_err(),
                "the server waits for the FIN of the client"
            );
            socket.shutdown().await.unwrap();
            let closed =
                tokio::time::timeout_at(ended + Duration::from_millis(700), socket.read(&mut rest))
                    .await
                    .expect(
                        "the server closed at the FIN of the client, before its close wait ended",
                    );
            assert_eq!(closed.unwrap(), 0);
        })
        .await
        .expect("the test ended in time");
        listener.abort();
        let _ = listener.await;
    }
}

/// A client over TLS that reads one message every 9 seconds keeps the queue of its transfer full.
/// At the deadline of 10 minutes at most the message in its write still arrives, then one SERVFAIL
/// with the question, and the connection answers the next query. The control, a zone that fits in
/// the time, reads back whole.
#[tokio::test(start_paused = true)]
async fn a_transfer_over_tls_at_its_deadline_ends_with_one_servfail() {
    within_bound(async {
        let log = crate::testing::logged();
        let dot = Dot::new();
        let client = dot.client(TLS13, &[b"dot"]);
        for (count, cut) in [(1_600, true), (200, false)] {
            let service = open(&texts(count), &["192.0.2.1"]);
            let (mut stream, _task) = dot.connect(&service, &client, 1024, None).await;
            let started = Instant::now();
            write_message(&mut stream, &asked(0x5601, RecordType::AXFR))
                .await
                .unwrap();
            let deadline = started + Duration::from_secs(600);
            let (read, ended) = paced(&mut stream, 0x5601, Duration::from_secs(9), deadline).await;
            if !cut {
                assert_eq!(held(ended), Ok(fixture(&texts(count))));
                continue;
            }
            assert_eq!(ended, Err(TransferError::Rcode(Rcode::SERVFAIL)));
            let late = read[..read.len() - 1]
                .iter()
                .filter(|(at, _)| *at >= deadline)
                .count();
            assert!(
                late <= 1,
                "{late} messages of the transfer after its deadline"
            );
            let terminator = Message::parse(&read[read.len() - 1].1).unwrap();
            assert_eq!(terminator.questions[0].qtype, RecordType::AXFR);
            answers_a_query(&mut stream, 0x5602).await;
        }
        assert_eq!(log.cuts(), ["time-limit"]);
    })
    .await;
}

/// A DoT connection behind a listed relay, whose PROXY header names 203.0.113.9 before the
/// ClientHello, streams a transfer of a zone whose rule needs both that network and an encrypted
/// channel. The denials beside it: the same header on plain TCP gets REFUSED with the text of a
/// zone of TLS alone, and DoT from 192.0.2.1 with no header gets REFUSED with no text.
///
/// Then a revision withdraws the trust in the relay while the client reads nothing, after the
/// first message. Once the watcher polled, the client reads again: at most the message in its
/// write, then one SERVFAIL, within a second and the write wait of the revision. The control, the
/// same pause with no revision, reads back whole.
///
/// Break: the handshake path drops the client that the header named, and the transfer is refused.
#[tokio::test(start_paused = true)]
async fn a_withdrawn_relay_ends_a_transfer_over_tls() {
    within_bound(async {
        let log = crate::testing::logged();
        let dot = Dot::new();
        let client = dot.client(TLS13, &[b"dot"]);
        let claimed: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let header = crate::testing::proxy_v2(
            crate::proxy::Header::Proxied {
                source: SocketAddr::new(claimed, 4000),
                destination: "192.0.2.53:853".parse().unwrap(),
            },
            crate::proxy::Carrier::Stream,
            b"",
        );
        let relayed = || {
            let service = encrypted(&texts(300), &["203.0.113.0/24"]);
            let mut settings = service.settings();
            settings.proxy_protocol_from = vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()];
            service.reload(tadoru_core::Revision::new(3), settings);
            service
        };

        let service = relayed();
        let (mut stream, _task) = dot
            .connect(&service, &client, 64 * 1024, Some(&header))
            .await;
        write_message(&mut stream, &asked(0x5701, RecordType::AXFR))
            .await
            .unwrap();
        assert_eq!(
            axfr_over(&mut stream, 0x5701).await,
            Ok(fixture(&texts(300)))
        );

        let (mut plain, server) = tokio::io::duplex(64 * 1024);
        let _plain = tokio::spawn(serve_connection(
            server,
            crate::testing::peer(PEER),
            "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
            service.clone(),
            1232,
            plain_profile(),
            Relayed {
                proxy_header: true,
                client_address: Some(std::net::SocketAddr::new(claimed, 4000)),
            },
        ));
        write_message(
            &mut plain,
            &with_opt(&asked(0x5702, RecordType::AXFR), 1232),
        )
        .await
        .unwrap();
        assert_eq!(
            refusal(&read_message(&mut plain).await.unwrap()),
            refused(
                0x5702,
                RecordType::AXFR,
                "this zone transfers over TLS or QUIC alone"
            )
        );

        let unlisted = encrypted(&texts(300), &["203.0.113.0/24"]);
        let (mut direct, _task) = dot.connect(&unlisted, &client, 64 * 1024, None).await;
        write_message(
            &mut direct,
            &with_opt(&asked(0x5703, RecordType::AXFR), 1232),
        )
        .await
        .unwrap();
        assert_eq!(
            refusal(&read_message(&mut direct).await.unwrap()),
            refused(0x5703, RecordType::AXFR, "")
        );

        for withdraw in [true, false] {
            let service = relayed();
            let (mut stream, task) = dot.connect(&service, &client, 1024, Some(&header)).await;
            write_message(&mut stream, &asked(0x5704, RecordType::AXFR))
                .await
                .unwrap();
            let mut read = vec![read_message(&mut stream).await.unwrap()];
            let revised = Instant::now();
            if withdraw {
                let mut settings = service.settings();
                settings.proxy_protocol_from = Vec::new();
                service.reload(tadoru_core::Revision::new(4), settings);
            }
            // The client reads nothing while the watcher polls.
            tokio::time::sleep(crate::tcp::TRUST_CHECK * 2).await;
            if !withdraw {
                while read_back(0x5704, &read) == Err(TransferError::Unfinished) {
                    read.push(read_message(&mut stream).await.unwrap());
                }
                assert_eq!(held(read_back(0x5704, &read)), Ok(fixture(&texts(300))));
                continue;
            }
            // The connection drains and ends its stream in order, so the client reads every frame
            // that it sends.
            read.extend(until_clean_end(&mut stream).await);
            let ended_at = Instant::now();
            assert!(
                read.iter().all(|message| id_of(message) == 0x5704),
                "a message of another ID"
            );
            assert_eq!(
                read_back(0x5704, &read),
                Err(TransferError::Rcode(Rcode::SERVFAIL))
            );
            assert_eq!(
                finished_at(0x5704, &read),
                read.len() - 1,
                "no message after the SERVFAIL"
            );
            assert!(
                read.len() <= 3,
                "{} messages: the first, the one in its write and the terminator at most",
                read.len()
            );
            assert!(
                ended_at - revised <= crate::tcp::TRUST_CHECK + crate::tcp::Waits::DEFAULT.write,
                "ended {:?} after the revision",
                ended_at - revised
            );
            drop(stream);
            tokio::time::timeout(Duration::from_secs(60), task)
                .await
                .expect("the connection ended")
                .unwrap();
        }
        assert_eq!(log.cuts(), ["drain"]);
    })
    .await;
}

/// The profile of plain TCP with the waits of the node.
fn plain_profile() -> crate::tcp::Profile<fn(DuplexStream) -> crate::tcp::ShutDown<DuplexStream>> {
    plain(crate::tcp::Waits::DEFAULT)
}

/// Two transfers over TLS to a client that reads one message of each and then nothing hold both
/// places of its address and of its prefix. A third from the same address over plain TCP gets
/// SERVFAIL. The write wait closes the DoT connection, both transfers are cut, the places come
/// back, and a fourth transfer over TLS reads back whole.
///
/// Break: three places for a client, and the third transfer streams.
#[tokio::test(start_paused = true)]
async fn a_transfer_over_tls_and_one_over_tcp_share_the_places_of_a_client() {
    within_bound(async {
        let log = crate::testing::logged();
        let dot = Dot::new();
        let client = dot.client(TLS13, &[b"dot"]);
        let service = open(&texts(300), &["192.0.2.1"]);
        let address = crate::testing::peer(PEER).ip();
        let (mut stalled, task) = dot.connect(&service, &client, 1024, None).await;
        for id in [0x5801, 0x5802] {
            write_message(&mut stalled, &asked(id, RecordType::AXFR))
                .await
                .unwrap();
        }
        let mut read: Vec<Vec<u8>> = Vec::new();
        while ![0x5801, 0x5802]
            .iter()
            .all(|id| read.iter().any(|message| id_of(message) == *id))
        {
            read.push(read_message(&mut stalled).await.unwrap());
        }
        assert_eq!(
            service.transfer_places(address),
            pipeline::TransferPlaces {
                address: 2,
                prefix: 2
            }
        );

        let (mut third, _third) = connected(service.clone(), 64 * 1024);
        write_message(&mut third, &asked(0x5803, RecordType::AXFR))
            .await
            .unwrap();
        let busy = read_message(&mut third).await.unwrap();
        let busy = Message::parse(&busy).unwrap();
        assert_eq!(busy.rcode(), Rcode::SERVFAIL, "two places for one address");

        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("the stalled connection closed")
            .unwrap();
        assert!(
            started.elapsed() <= crate::tcp::Waits::DEFAULT.write,
            "{:?}",
            started.elapsed()
        );
        assert_eq!(log.cuts(), ["peer-stopped-reading", "peer-stopped-reading"]);
        assert_eq!(
            service.transfer_places(address),
            pipeline::TransferPlaces::default()
        );

        let (mut fourth, _fourth) = dot.connect(&service, &client, 64 * 1024, None).await;
        write_message(&mut fourth, &asked(0x5804, RecordType::AXFR))
            .await
            .unwrap();
        assert_eq!(
            axfr_over(&mut fourth, 0x5804).await,
            Ok(fixture(&texts(300)))
        );
        drop(stalled);
    })
    .await;
}

/// The DoT listener that the binary runs, `serve_bound`, sends an AXFR whole to a client that the
/// rule allows over TLS 1.3 and `dot`, and its connection answers the next query. On that listener
/// a later client of TLS 1.2, and one of TLS 1.3 with no ALPN, each get the refusal of its own
/// case: each connection reads its own session.
///
/// Breaks: the listener calls `handle` in place of `handle_stream`, or it reads the session of its
/// first connection for every connection.
#[tokio::test]
async fn the_dot_listener_of_the_binary_streams_a_transfer() {
    let dot = Dot::new();
    let service = open(&texts(20), &["127.0.0.1"]);
    let axfr = with_opt(&asked(0x5901, RecordType::AXFR), 1232);
    let client = dot.client(TLS13, &[b"dot"]);
    tokio::time::timeout(BOUND, async {
        let (address, binary) = dot.listen(service.clone());
        let mut stream = dot.dial(address, &client).await;
        write_message(&mut stream, &axfr).await.unwrap();
        assert_eq!(
            axfr_over(&mut stream, 0x5901).await,
            Ok(fixture(&texts(20)))
        );
        answers_a_query(&mut stream, 0x5902).await;
        let later: [(Versions, Offered, &str); 2] = [
            (TLS12, &[b"dot"], "a zone transfer over TLS needs TLS 1.3"),
            (TLS13, &[], "a zone transfer over TLS needs the ALPN dot"),
        ];
        for (versions, alpn, text) in later {
            let mut stream = dot.dial(address, &dot.client(versions, alpn)).await;
            write_message(&mut stream, &axfr).await.unwrap();
            assert_eq!(
                refusal(&read_message(&mut stream).await.unwrap()),
                refused(0x5901, RecordType::AXFR, text)
            );
        }
        binary.abort();
    })
    .await
    .expect("the test ended in time");
}

/// The facts of the session of a handshake on `client`, as the listener reads them.
async fn session_on(dot: &Dot, client: &Arc<rustls::ClientConfig>) -> Option<pipeline::Session> {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let deadline = Instant::now() + Duration::from_secs(10);
    let peer = crate::testing::peer(PEER);
    let challenges = Challenges::default();
    let (served, _client) = tokio::join!(
        crate::tls::accept_tls(far, &dot.live, &challenges, peer, peer.ip(), deadline),
        tokio_rustls::TlsConnector::from(Arc::clone(client))
            .connect(crate::testing::server_name(), near),
    );
    crate::tls::session_of(served.unwrap().get_ref().1)
}

/// The session of TLS 1.3 with `dot` reads as such, TLS 1.2 with `dot` as TLS 1.2, and TLS 1.3
/// with no ALPN as no ALPN. None holds a client key, because the listener asks for no
/// certificate.
#[tokio::test(start_paused = true)]
async fn the_session_of_a_connection_reads_its_version_and_its_alpn() {
    within_bound(async {
        use pipeline::{Alpn, Session, TlsVersion};
        let dot = Dot::new();
        let cases: [(Versions, Offered, Session); 3] = [
            (
                TLS13,
                &[b"dot"],
                Session {
                    version: TlsVersion::Tls13,
                    alpn: Some(Alpn::Dot),
                    client_key: None,
                },
            ),
            (
                TLS12,
                &[b"dot"],
                Session {
                    version: TlsVersion::Tls12,
                    alpn: Some(Alpn::Dot),
                    client_key: None,
                },
            ),
            (
                TLS13,
                &[],
                Session {
                    version: TlsVersion::Tls13,
                    alpn: None,
                    client_key: None,
                },
            ),
        ];
        for (versions, alpn, session) in cases {
            assert_eq!(
                session_on(&dot, &dot.client(versions, alpn)).await,
                Some(session)
            );
        }
    })
    .await;
}

/// A transfer over DoT that runs while a reload of the rules alone takes its pin away goes on to its
/// end, and a fresh request on the same connection gets REFUSED with no text. The stream of the
/// test holds 4 KiB each way, and the zone of 600 records takes about 40 messages. So past the 8
/// messages that the connection queues for a transfer, the transfer waits for the client while the
/// rules change. The messages of both queries share the connection, each with the ID of its query.
///
/// Break: a reload ends each transfer over TLS that runs.
#[tokio::test]
async fn a_transfer_over_tls_ends_whole_across_a_reload_that_removes_its_pin() {
    tokio::time::timeout(BOUND, async {
        let dot = Dot::with_offer(crate::tls::ClientOffer::On);
        let holder = crate::testing::Identity::new();
        let service = pinned(&texts(600), holder.pin());
        let (client, _, _) = dot.showing(TLS13, Some(&holder));
        let (mut stream, _task) = dot.connect(&service, &client, 4 * 1024, None).await;
        write_message(
            &mut stream,
            &with_opt(&asked(0x5501, RecordType::AXFR), 1232),
        )
        .await
        .unwrap();
        let mut read = vec![read_message(&mut stream).await.unwrap()];
        // The rules alone change: the zone and every other setting stay as they are.
        let settings = service.settings();
        service.reload(
            tadoru_core::Revision::new(3),
            pipeline::Settings {
                zone_transfer: zone::TransferRules::default(),
                ..settings
            },
        );
        write_message(
            &mut stream,
            &with_opt(&asked(0x5502, RecordType::AXFR), 1232),
        )
        .await
        .unwrap();
        let unfinished = |read: &[Vec<u8>]| {
            matches!(
                read_in(0x5501, Mode::Axfr, read),
                Err(TransferError::Unfinished)
            )
        };
        while unfinished(&read) || !read.iter().any(|message| id_of(message) == 0x5502) {
            read.push(read_message(&mut stream).await.unwrap());
        }
        let transfer = read
            .iter()
            .filter(|message| id_of(message) == 0x5501)
            .count();
        assert!(transfer > 10, "the transfer took {transfer} messages");
        // The refusal came while the transfer ran, so the transfer ran across the reload.
        let refused_at = read.iter().position(|message| id_of(message) == 0x5502);
        let ended_at = read.iter().rposition(|message| id_of(message) == 0x5501);
        assert!(refused_at < ended_at, "{refused_at:?} after {ended_at:?}");
        assert_eq!(
            held(read_in(0x5501, Mode::Axfr, &read)),
            Ok(fixture(&texts(600)))
        );
        let fresh = read
            .iter()
            .find(|message| id_of(message) == 0x5502)
            .unwrap();
        assert_eq!(refusal(fresh), refused(0x5502, RecordType::AXFR, ""));
    })
    .await
    .expect("the test ended in time");
}

/// A service with the zone of `text`, whose one rule allows the holder of the key of `pin` alone.
fn pinned(text: &str, pin: dns_proto::KeyPin) -> DnsService {
    let service = open(text, &["192.0.2.1"]);
    let rule = zone::TransferRule::with_client_keys(Vec::new(), Vec::new(), vec![pin]).unwrap();
    let settings = service.settings();
    service.reload(
        tadoru_core::Revision::new(2),
        pipeline::Settings {
            zone_transfer: zone::TransferRules::new(vec![rule]).unwrap(),
            ..settings
        },
    );
    service
}

/// A rule that names the pin of a key allows the client that shows a certificate of that key
/// over TLS 1.3: its AXFR reads back whole. After its ticket came, its second connection resumes,
/// is not asked for the certificate, and reads the zone back whole too. A client with another
/// certificate and a client with none get REFUSED and Extended DNS Error 18 with no text. A client
/// of TLS 1.2 with the right certificate gets the refusal of TLS 1.2.
///
/// Breaks: the session keeps no key; DoT issues no ticket; the offer `On` builds no verifier.
#[tokio::test(start_paused = true)]
async fn a_pinned_rule_allows_the_holder_of_the_key_over_tls() {
    within_bound(async {
        let dot = Dot::with_offer(crate::tls::ClientOffer::On);
        let holder = crate::testing::Identity::new();
        let service = pinned(&texts(20), holder.pin());
        let (client, resolver, tickets) = dot.showing(TLS13, Some(&holder));
        for (round, kind) in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed]
            .into_iter()
            .enumerate()
        {
            let (mut stream, _task) = dot.connect(&service, &client, 64 * 1024, None).await;
            assert_eq!(stream.get_ref().1.handshake_kind(), Some(kind), "{round}");
            assert_eq!(
                tickets.taken(),
                round,
                "{round}: the ticket was not offered"
            );
            let axfr = with_opt(&asked(0x5401, RecordType::AXFR), 1232);
            write_message(&mut stream, &axfr).await.unwrap();
            assert_eq!(
                axfr_over(&mut stream, 0x5401).await,
                Ok(fixture(&texts(20))),
                "{round}"
            );
            assert!(tickets.received() > round, "{round}: no ticket came");
        }
        assert_eq!(resolver.asks().len(), 1, "the resumption was asked again");

        let other = crate::testing::Identity::new();
        let cases = [
            (TLS13, Some(&other), ""),
            (TLS13, None, ""),
            (
                TLS12,
                Some(&holder),
                "a zone transfer over TLS needs TLS 1.3",
            ),
        ];
        for (versions, shown, text) in cases {
            let (client, _, _) = dot.showing(versions, shown);
            let (mut stream, _task) = dot.connect(&service, &client, 64 * 1024, None).await;
            let axfr = with_opt(&asked(0x5402, RecordType::AXFR), 1232);
            write_message(&mut stream, &axfr).await.unwrap();
            assert_eq!(
                refusal(&read_message(&mut stream).await.unwrap()),
                refused(0x5402, RecordType::AXFR, text),
                "{versions:?} {text}"
            );
        }
    })
    .await;
}
