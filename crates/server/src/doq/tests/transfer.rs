//! The zone transfers on the streams of a DoQ connection. Each test reads what the client got back
//! through `dns_proto::transfer::Reader`, the check of a secondary. Every test runs on loopback and
//! on the real clock, because a QUIC endpoint on a paused clock jumps its own timers. Where a reset
//! or a race is in play, a test waits for an event of the server first.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwap;
use dns_proto::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{Message, Name, Rcode, RecordType};
use tadoru_core::tsig::{Asked, Replays, StreamCheck};
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

use super::*;

/// The bound of every wait of these tests, so a test that hangs fails.
const BOUND: Duration = Duration::from_secs(10);

/// The stream window of a client that holds about two messages of a transfer.
const SMALL: u32 = 32 * 1024;

/// The zone of these tests: `example.test` with `texts` TXT records of about 1,000 octets each,
/// so about 15 of them fill a message of 16,000 octets.
fn texts(texts: usize) -> String {
    let mut text = String::from(
        "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         @  IN A   127.0.0.1\n\
         ns IN A   127.0.0.1\n",
    );
    let strings = vec![format!("\"{}\"", "t".repeat(250)); 4].join(" ");
    for n in 0..texts {
        text.push_str(&format!("text{n} IN TXT {strings}\n"));
    }
    text
}

/// The zone of `texts(20)` with one record of 65,501 octets, which fits no message.
fn too_large() -> String {
    let strings = format!(
        "{} \"{}\"",
        vec![format!("\"{}\"", "x".repeat(255)); 255].join(" "),
        "x".repeat(254)
    );
    format!("{}big IN TXT {strings}\n", texts(20))
}

/// How many records other than the SOA a whole transfer of the zone of `texts(n)` holds.
const fn records_of(texts: usize) -> usize {
    // The NS record, the two A records, and the TXT records.
    texts + 3
}

/// A service that holds the zone of `text`, open to a transfer from 127.0.0.1.
fn open(text: &str) -> DnsService {
    let read = zone::Zone::read(
        zone::ZoneId::new("example-test").unwrap(),
        Name::from_text("example.test.").unwrap(),
        text,
    )
    .unwrap()
    .with_overrides(testing::every_address());
    let zones = Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).unwrap());
    let rule =
        zone::TransferRule::new(vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()]).unwrap();
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            zones,
            zone_transfer: zone::TransferRules::new(vec![rule]).unwrap(),
            ..service.settings()
        },
    );
    service
}

/// A query for `example.test` of `qtype` with the ID 0, and an OPT record of 1,232 octets where
/// `edns` says so.
fn asked(qtype: RecordType, edns: bool) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(edns)];
    bytes.extend_from_slice(b"\x07example\x04test\x00");
    bytes.extend_from_slice(&qtype.value().to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    if edns {
        bytes.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    }
    bytes
}

/// An AXFR of `example.test` with the ID 0.
fn axfr(edns: bool) -> Vec<u8> {
    asked(RecordType::AXFR, edns)
}

/// `wanted`, or a failure past [`BOUND`].
async fn bounded<T>(wanted: impl Future<Output = T>) -> T {
    tokio::time::timeout(BOUND, wanted)
        .await
        .expect("a wait of the test passed its bound")
}

/// Wait until `done`, polled every 10 milliseconds, and fail past `bound`.
async fn until(bound: Duration, what: &str, done: impl Fn() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(start.elapsed() < bound, "{what}: not within {bound:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Open a stream of `connection`, send `query` on it with its length field, and end it.
async fn transfer_of(
    connection: &quinn::Connection,
    query: &[u8],
) -> (quinn::SendStream, quinn::RecvStream) {
    bounded(async {
        let (mut send, recv) = connection.open_bi().await.unwrap();
        send.write_all(&frame(query.to_vec()).unwrap())
            .await
            .unwrap();
        send.finish().unwrap();
        (send, recv)
    })
    .await
}

/// The next message of `recv` without its length field, or `None` at the end of the stream. A
/// stream that ends inside a message, or a reset, fails the test.
async fn next_message(recv: &mut quinn::RecvStream) -> Option<Vec<u8>> {
    let mut length = [0; 2];
    match bounded(recv.read_exact(&mut length)).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return None,
        Err(error) => panic!("the stream broke before a message: {error}"),
    }
    let mut message = vec![0; usize::from(u16::from_be_bytes(length))];
    bounded(recv.read_exact(&mut message))
        .await
        .expect("a whole message");
    Some(message)
}

/// Every message of `recv` to the end of the stream.
async fn rest(recv: &mut quinn::RecvStream) -> Vec<Vec<u8>> {
    let mut read = Vec::new();
    while let Some(message) = next_message(recv).await {
        read.push(message);
    }
    read
}

/// The messages of `stream`, each without its length field. A stream that ends inside a message
/// fails the test.
fn framed_messages(mut stream: &[u8]) -> Vec<Vec<u8>> {
    let mut messages = Vec::new();
    while let Some((length, after)) = stream.split_first_chunk::<2>() {
        let length = usize::from(u16::from_be_bytes(*length));
        assert!(after.len() >= length, "the stream ends inside a message");
        messages.push(after[..length].to_vec());
        stream = &after[length..];
    }
    assert!(stream.is_empty(), "the stream ends inside a length field");
    messages
}

/// The ID of a message.
fn id_of(message: &[u8]) -> u16 {
    u16::from_be_bytes([message[0], message[1]])
}

/// The records of the answer section of a message.
fn answers_of(message: &[u8]) -> u64 {
    u64::from(u16::from_be_bytes([message[6], message[7]]))
}

/// The response code of a message.
fn rcode_of(message: &[u8]) -> Rcode {
    Message::parse(message).unwrap().rcode()
}

/// The messages of a transfer, read as a secondary reads them. The message that ends the read, the
/// closing SOA or an error, must be the last of the stream.
fn read_back(messages: &[Vec<u8>]) -> Result<Transferred, TransferError> {
    let mut reader = Reader::new(
        0,
        Name::from_text("example.test.").unwrap(),
        Mode::Axfr,
        Limits {
            records: 1_000_000,
            messages: 100_000,
            octets: 1 << 30,
        },
    );
    for (at, message) in messages.iter().enumerate() {
        let after = messages.len() - at - 1;
        match reader.read(message) {
            Ok(Step::More(next)) => reader = next,
            Ok(Step::Done(done)) => {
                assert_eq!(after, 0, "messages after the closing SOA");
                return Ok(done);
            }
            Err(error) => {
                assert_eq!(after, 0, "messages after the end: {error:?}");
                return Err(error);
            }
        }
    }
    Err(reader.finish())
}

/// What this thread logs at the level of `info`, and what quinn traces, from [`traced`] until it
/// drops. A test reads from it the cuts of the pipeline and the RESET_STREAM frames that the
/// client received, with their codes, which quinn hides from a stream that the client stopped.
struct Traced {
    kept: Arc<std::sync::Mutex<Vec<u8>>>,
    _default: tracing::subscriber::DefaultGuard,
}

/// Where [`Traced`] keeps its lines.
#[derive(Clone)]
struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Keep what this thread logs at `info` and what quinn traces, until the value drops.
fn traced() -> Traced {
    // The second dispatcher of `testing::logged`, so the interest of a callsite stays fresh.
    drop(testing::logged());
    let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(Sink(Arc::clone(&kept)))
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::new("info,quinn_proto=trace"))
        .finish();
    Traced {
        kept,
        _default: tracing::subscriber::set_default(subscriber),
    }
}

impl Traced {
    fn lines(&self, needle: &str) -> Vec<String> {
        let kept = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&kept)
            .lines()
            .filter(|line| line.contains(needle))
            .map(str::to_owned)
            .collect()
    }

    /// The reason of each `cut a zone transfer` line so far, in order.
    fn cuts(&self) -> Vec<String> {
        self.lines("cut a zone transfer")
            .iter()
            .filter_map(|line| {
                let reason = line.split("reason=").nth(1)?;
                Some(
                    reason
                        .split_whitespace()
                        .next()?
                        .trim_matches('"')
                        .to_owned(),
                )
            })
            .collect()
    }

    /// How many `sent a zone transfer` lines were logged so far.
    fn sent(&self) -> usize {
        self.lines("sent a zone transfer").len()
    }

    /// The code of each RESET_STREAM of the stream `id` that quinn received so far.
    fn resets_of(&self, id: quinn::StreamId) -> Vec<u64> {
        let frame = format!("ResetStream {{ id: {id:?}, error_code: ");
        self.lines(&frame)
            .iter()
            .filter_map(|line| {
                let code = line.split(frame.as_str()).nth(1)?;
                code.split(|c: char| !c.is_ascii_digit())
                    .next()?
                    .parse()
                    .ok()
            })
            .collect()
    }
}

/// A count of the test, which lives as long as the test binary, for a seam of `Waits`.
fn count() -> &'static std::sync::atomic::AtomicUsize {
    Box::leak(Box::new(std::sync::atomic::AtomicUsize::new(0)))
}

/// A notice of the test, which lives as long as the test binary, for a seam of `Waits`.
fn notice() -> &'static tokio::sync::Notify {
    Box::leak(Box::new(tokio::sync::Notify::new()))
}

/// The records of a whole transfer, or the error that ended it.
fn whole(read: Result<Transferred, TransferError>) -> Result<usize, TransferError> {
    match read? {
        Transferred::Whole { records, .. } => Ok(records.len()),
        other => panic!("not a whole zone: {other:?}"),
    }
}

/// The Extended DNS Errors of a message.
fn extended_errors(message: &[u8]) -> Vec<u16> {
    Message::parse(message)
        .unwrap()
        .edns
        .as_ref()
        .map(|edns| {
            edns.extended_errors()
                .filter_map(Result::ok)
                .map(|error| error.code().value())
                .collect()
        })
        .unwrap_or_default()
}

/// The stream ended with a reset of `DOQ_INTERNAL_ERROR`, whatever octets came first.
fn assert_internal_reset(read: Result<Vec<u8>, quinn::ReadToEndError>) {
    match read {
        Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => {
            // The number of `DOQ_INTERNAL_ERROR` itself, so a change of the constant shows.
            assert_eq!(code.into_inner(), 0x1, "the code of the reset");
        }
        Ok(read) => panic!("the stream ended with a FIN after {} octets", read.len()),
        Err(other) => panic!("the stream ended with {other}"),
    }
}

/// The waits of the binary, with the switch of the tests: the transfers stream.
fn streaming(
    service: DnsService,
    waits: Waits,
) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
    let (address, root, _task) = endpoint(service, waits, Transfers::Streamed);
    (address, root)
}

/// A DoQ endpoint of `crypto` that streams the transfers of `service` under `waits`, and that
/// hands each connection it serves to the test.
fn exposing(
    crypto: Arc<quic::Crypto>,
    service: DnsService,
    waits: Waits,
) -> (
    SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<quinn::Connection>,
) {
    let config = quic::server_config(crypto, TUNING, Protocol::Doq);
    let bound = quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let endpoint = bound.endpoint(Some(config)).unwrap();
    let (told, heard) = tokio::sync::mpsc::unbounded_channel();
    let serving = service.clone();
    tokio::spawn(quic::accept(
        endpoint,
        Protocol::Doq,
        service,
        quic::Places::default(),
        move |connection: quinn::Connection, admission| {
            let _ = told.send(connection.clone());
            serve_within(
                connection,
                admission,
                address,
                serving.clone(),
                1232,
                waits,
                Transfers::Streamed,
            )
        },
    ));
    (address, heard)
}

/// A UDP relay on loopback in front of `server`. It drops each datagram of the server while the
/// flag that it answers is set, so the client neither reads nor acknowledges what the server
/// sends then. Answers the address that a client connects to.
async fn holding_relay(server: SocketAddr) -> (SocketAddr, Arc<AtomicBool>) {
    let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(server).await.unwrap();
    let relay = front.local_addr().unwrap();
    let held = Arc::new(AtomicBool::new(false));
    let holding = Arc::clone(&held);
    tokio::spawn(async move {
        let mut client = None;
        let (mut up, mut down) = (vec![0u8; 65536], vec![0u8; 65536]);
        loop {
            tokio::select! {
                Ok((len, from)) = front.recv_from(&mut up) => {
                    client = Some(from);
                    let _ = back.send(&up[..len]).await;
                }
                Ok(len) = back.recv(&mut down) => {
                    if let Some(client) = client
                        && !holding.load(Ordering::SeqCst)
                    {
                        let _ = front.send_to(&down[..len], client).await;
                    }
                }
                else => break,
            }
        }
    });
    (relay, held)
}

/// Run `test` on a runtime of one thread on the real clock, under a recorder of its metrics.
fn tallied(test: impl Future<Output = ()>) -> testing::Tally {
    let tally = testing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&tally, || runtime.block_on(test));
    tally
}

/// An AXFR over DoQ reads back whole: every message with the ID 0 and its length field, then a
/// FIN, which quinn gives as the end of `read_to_end`. The client takes the whole zone with no
/// read, and reads only after the line `sent a zone transfer`. With an OPT record, every message
/// pads to a block of 468 octets, so the session of the connection reached the padding of the
/// pipeline.
///
/// Breaks: no session on the context; a reset after the last message in place of the FIN; a
/// message without its length field.
#[test]
fn an_axfr_over_doq_has_the_id_zero_in_every_message_and_a_fin_after_the_last() {
    let tally = tallied(async {
        let log = testing::logged();
        let (address, root) = streaming(open(&texts(600)), Waits::SERVED);
        let connection = connect_with(address, root, b"doq", LARGE, UNBOUNDED).await;

        let (_send, mut recv) = transfer_of(&connection, &axfr(false)).await;
        until(BOUND, "the transfer was sent", || log.sent() == 1).await;
        let stream = bounded(recv.read_to_end(LARGE as usize))
            .await
            .expect("a FIN ends the stream");
        let messages = framed_messages(&stream);
        assert!(messages.len() > 30, "{} messages", messages.len());
        assert!(messages.iter().all(|message| id_of(message) == 0));
        assert_eq!(whole(read_back(&messages)), Ok(records_of(600)));

        let (_send, mut recv) = transfer_of(&connection, &axfr(true)).await;
        let stream = bounded(recv.read_to_end(LARGE as usize))
            .await
            .expect("a FIN ends the stream");
        let messages = framed_messages(&stream);
        assert!(
            messages.iter().all(|message| message.len() % 468 == 0),
            "a message that is not padded: {:?}",
            messages.iter().map(Vec::len).collect::<Vec<_>>()
        );
        assert!(messages.iter().all(|message| id_of(message) == 0));
        assert_eq!(whole(read_back(&messages)), Ok(records_of(600)));
        assert_eq!(log.sent(), 2);
        assert!(log.cuts().is_empty(), "{:?}", log.cuts());
    });
    assert_eq!(tally.of(telemetry::TRANSFERS, "transport", "quic"), 2);
    assert_eq!(tally.of(telemetry::TRANSFERS, "outcome", "sent"), 2);
}

/// The DoQ listener of the binary refuses a transfer that the rules allow: one message, REFUSED
/// with Extended DNS Error 18 and no record, then the FIN. The endpoint calls `serve`, the entry
/// of the binary. The connection answers the next query. The control streams the same transfer.
///
/// Breaks: the switch of the binary streams; `serve` passes `Streamed`.
#[tokio::test]
async fn the_doq_listener_of_the_binary_refuses_a_transfer() {
    let (certified, root) = testing::another_certified();
    let crypto = quic::crypto(certified, Protocol::Doq).unwrap();
    let config = quic::server_config(crypto, TUNING, Protocol::Doq);
    let bound = quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let listening = bound.endpoint(Some(config)).unwrap();
    let service = open(&texts(20));
    let serving = service.clone();
    tokio::spawn(quic::accept(
        listening,
        Protocol::Doq,
        service,
        quic::Places::default(),
        move |connection, admission| serve(connection, admission, address, serving.clone(), 1232),
    ));
    let connection = connect(address, root).await;
    let refused = ask(&connection, &frame(axfr(true)).unwrap()).await.unwrap();
    let messages = framed_messages(&refused);
    assert_eq!(messages.len(), 1);
    assert_eq!(rcode_of(&messages[0]), Rcode::REFUSED);
    assert_eq!(answers_of(&messages[0]), 0, "a record of the zone");
    assert_eq!(extended_errors(&messages[0]), [18]);
    let answer = ask(&connection, &frame(asked(RecordType::A, false)).unwrap())
        .await
        .unwrap();
    assert_eq!(rcode_of(unframe(&answer).unwrap()), Rcode::NOERROR);

    let (address, root) = streaming(open(&texts(20)), Waits::SERVED);
    let connection = connect(address, root).await;
    let streamed = ask(&connection, &frame(axfr(true)).unwrap()).await.unwrap();
    assert_eq!(
        whole(read_back(&framed_messages(&streamed))),
        Ok(records_of(20))
    );
}

/// Two transfers on two streams of one connection run at once. Each stream has the credit of
/// about two messages, so the client reads a message of A, then of B, then of A again, while
/// neither is at its end. A query on a third stream answers between them. Then each reads back
/// whole.
///
/// Break: the connection serves one stream at a time.
#[tokio::test]
async fn two_transfers_on_two_streams_of_one_connection_interleave() {
    let (address, root) = streaming(open(&texts(600)), Waits::SERVED);
    let connection = connect_with(address, root, b"doq", SMALL, UNBOUNDED).await;
    let (_a, mut first) = transfer_of(&connection, &axfr(false)).await;
    let (_b, mut second) = transfer_of(&connection, &axfr(false)).await;
    let mut read_first = vec![next_message(&mut first).await.unwrap()];
    let mut read_second = vec![next_message(&mut second).await.unwrap()];
    read_first.push(next_message(&mut first).await.unwrap());

    let answer = ask(&connection, &frame(asked(RecordType::A, false)).unwrap())
        .await
        .unwrap();
    assert_eq!(rcode_of(unframe(&answer).unwrap()), Rcode::NOERROR);

    read_first.extend(rest(&mut first).await);
    read_second.extend(rest(&mut second).await);
    assert_eq!(whole(read_back(&read_first)), Ok(records_of(600)));
    assert_eq!(whole(read_back(&read_second)), Ok(records_of(600)));
}

/// Two transfers of one client hold both of its places, so a third gets one SERVFAIL and the
/// FIN. A STOP_SENDING of the client ends the first as `peer-closed`, and its place comes back:
/// a fourth reads back whole. The second goes on to its end.
///
/// Break: a stop of the client waits for the deadline before the transfer ends.
#[test]
fn a_stop_sending_frees_the_places() {
    let tally = tallied(async {
        let log = testing::logged();
        let (address, root) = streaming(open(&texts(600)), Waits::SERVED);
        let connection = connect_with(address, root, b"doq", SMALL, UNBOUNDED).await;
        let (_a, mut first) = transfer_of(&connection, &axfr(false)).await;
        let (_b, mut second) = transfer_of(&connection, &axfr(false)).await;
        let read_first = next_message(&mut first).await.unwrap();
        assert_eq!(rcode_of(&read_first), Rcode::NOERROR);
        let mut read_second = vec![next_message(&mut second).await.unwrap()];

        let (_c, mut third) = transfer_of(&connection, &axfr(false)).await;
        let refused = rest(&mut third).await;
        assert_eq!(refused.len(), 1);
        assert_eq!(rcode_of(&refused[0]), Rcode::SERVFAIL);
        assert_eq!(answers_of(&refused[0]), 0);

        first.stop(REQUEST_CANCELLED).unwrap();
        until(BOUND, "the stopped transfer was cut", || {
            log.cuts() == ["peer-closed"]
        })
        .await;

        let (_d, mut fourth) = transfer_of(&connection, &axfr(false)).await;
        assert_eq!(
            whole(read_back(&rest(&mut fourth).await)),
            Ok(records_of(600))
        );
        read_second.extend(rest(&mut second).await);
        assert_eq!(whole(read_back(&read_second)), Ok(records_of(600)));
    });
    assert_eq!(tally.of(telemetry::TRANSFERS, "outcome", "cut"), 1);
}

/// A client that stops reading meets the wait of a message. Its credit holds about two messages,
/// and the write of the next waits 500 milliseconds, then resets the stream with
/// `DOQ_INTERNAL_ERROR`. The cut is `peer-stopped-reading`, after the writes of exactly the
/// messages that fit the credit completed, which a count of the server shows. The client then
/// reads the reset, whatever octets came first, and never a FIN. The places came back, and the
/// connection goes on. The control takes the whole zone with no read, so its writes never wait.
///
/// Breaks: no write wait; a stream finished in place of reset at the wait; another reset code.
#[tokio::test]
async fn a_client_that_stops_reading_meets_the_wait_of_a_message() {
    let log = testing::logged();
    let written = count();
    let waits = Waits {
        write: Duration::from_millis(500),
        seams: Seams {
            written: Some(written),
            ..Seams::default()
        },
        ..Waits::SERVED
    };
    let (address, root) = streaming(open(&texts(600)), waits);

    let roomy = connect_with(address, root.clone(), b"doq", LARGE, UNBOUNDED).await;
    let (_send, mut recv) = transfer_of(&roomy, &axfr(false)).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let stream = bounded(recv.read_to_end(LARGE as usize))
        .await
        .expect("the control ends with a FIN");
    let messages = framed_messages(&stream);
    assert_eq!(whole(read_back(&messages)), Ok(records_of(600)));
    assert_eq!(written.load(Ordering::SeqCst), messages.len());
    // The messages whose octets fit the credit of the stingy client whole: their writes complete,
    // and the write of the next one waits.
    let mut credit = SMALL as usize;
    let fits = messages
        .iter()
        .take_while(|message| match credit.checked_sub(2 + message.len()) {
            Some(left) => {
                credit = left;
                true
            }
            None => false,
        })
        .count();
    assert!(fits >= 1 && fits < messages.len(), "{fits} messages fit");
    written.store(0, Ordering::SeqCst);

    let stingy = connect_with(address, root, b"doq", SMALL, UNBOUNDED).await;
    let (_send, mut recv) = transfer_of(&stingy, &axfr(false)).await;
    until(BOUND, "the transfer was cut", || {
        log.cuts() == ["peer-stopped-reading"]
    })
    .await;
    assert_eq!(
        written.load(Ordering::SeqCst),
        fits,
        "the writes that completed before the one that waited"
    );
    assert_internal_reset(bounded(recv.read_to_end(LARGE as usize)).await);

    let (_send, mut again) = transfer_of(&stingy, &axfr(false)).await;
    assert_eq!(
        whole(read_back(&rest(&mut again).await)),
        Ok(records_of(600))
    );
    let answer = ask(&stingy, &frame(asked(RecordType::A, false)).unwrap())
        .await
        .unwrap();
    assert_eq!(rcode_of(unframe(&answer).unwrap()), Rcode::NOERROR);
}

/// A transfer at its deadline ends with one SERVFAIL that copies the question, then the FIN. The
/// client reads one message each 300 milliseconds, so the zone needs about 12 seconds, and the
/// bound is 1 second. The control, under a bound of 60 seconds, reads the zone whole.
///
/// Breaks: no check of the deadline before each message; a stop with no terminator; the bound of
/// the test ignored.
#[tokio::test]
async fn a_transfer_over_doq_at_its_deadline_ends_with_one_servfail_and_a_fin() {
    let log = testing::logged();
    for (bound, cut) in [(1, true), (60, false)] {
        let waits = Waits {
            transfer: Some(Duration::from_secs(bound)),
            ..Waits::SERVED
        };
        let (address, root) = streaming(open(&texts(600)), waits);
        let connection = connect_with(address, root, b"doq", SMALL, UNBOUNDED).await;
        let (_send, mut recv) = transfer_of(&connection, &axfr(false)).await;
        let mut read = Vec::new();
        while let Some(message) = next_message(&mut recv).await {
            read.push(message);
            if cut {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
        match cut {
            true => {
                let (last, before) = read.split_last().unwrap();
                assert_eq!(rcode_of(last), Rcode::SERVFAIL);
                assert_eq!(id_of(last), 0);
                let terminator = Message::parse(last).unwrap();
                assert_eq!(terminator.questions.len(), 1);
                assert_eq!(terminator.questions[0].qtype, RecordType::AXFR);
                assert!(
                    !before.is_empty() && before.len() < 30,
                    "{} messages",
                    before.len()
                );
                assert!(
                    before
                        .iter()
                        .all(|message| rcode_of(message) == Rcode::NOERROR)
                );
                assert_eq!(read_back(&read), Err(TransferError::Rcode(Rcode::SERVFAIL)));
            }
            false => assert_eq!(whole(read_back(&read)), Ok(records_of(600))),
        }
    }
    assert_eq!(log.cuts(), ["time-limit"]);
    assert_eq!(log.sent(), 1);
}

/// A record that fits no message ends the transfer with one SERVFAIL and the FIN. Where that
/// terminator cannot leave within its wait, the stream is reset with `DOQ_INTERNAL_ERROR`, and
/// the cut stays `oversized`. The control measures the octets before the terminator, and the case
/// gives exactly that credit: every message fits, and the terminator does not. A count of the
/// server shows that the write of every message completed, and the write of the terminator did not.
///
/// Breaks: the terminator written with no wait; a stop with no terminator; another reset code.
#[tokio::test]
async fn a_terminator_that_cannot_leave_resets_the_stream() {
    let log = testing::logged();
    let written = count();
    let waits = Waits {
        write: Duration::from_millis(500),
        seams: Seams {
            written: Some(written),
            ..Seams::default()
        },
        ..Waits::SERVED
    };
    let (address, root) = streaming(open(&too_large()), waits);

    let roomy = connect_with(address, root.clone(), b"doq", LARGE, UNBOUNDED).await;
    let (_send, mut recv) = transfer_of(&roomy, &axfr(false)).await;
    let stream = bounded(recv.read_to_end(LARGE as usize))
        .await
        .expect("the control ends with a FIN");
    let messages = framed_messages(&stream);
    let (last, _) = messages.split_last().unwrap();
    assert_eq!(rcode_of(last), Rcode::SERVFAIL);
    assert_eq!(Message::parse(last).unwrap().questions.len(), 1);
    let before = stream.len() - 2 - last.len();
    until(BOUND, "the control was cut", || log.cuts() == ["oversized"]).await;
    assert_eq!(written.load(Ordering::SeqCst), messages.len());
    written.store(0, Ordering::SeqCst);
    let answer = ask(&roomy, &frame(asked(RecordType::A, false)).unwrap())
        .await
        .unwrap();
    assert_eq!(rcode_of(unframe(&answer).unwrap()), Rcode::NOERROR);

    let exact = u32::try_from(before).unwrap();
    let stingy = connect_with(address, root, b"doq", exact, UNBOUNDED).await;
    let (_send, mut recv) = transfer_of(&stingy, &axfr(false)).await;
    until(BOUND, "the case was cut", || log.cuts().len() == 2).await;
    assert_eq!(log.cuts(), ["oversized", "oversized"]);
    // Every message went into quinn whole, and the write of the terminator waited.
    assert_eq!(written.load(Ordering::SeqCst), messages.len() - 1);
    assert_internal_reset(bounded(recv.read_to_end(LARGE as usize)).await);
}

/// The writer of a transfer that a task abort stops in the middle of a message resets its
/// stream, so the client never reads a FIN after part of a message. The client gives 1,000
/// octets of credit, below the first message, and reads them, so the writer waits inside that
/// message. The test aborts the task of that stream alone, and keeps the connection alive.
///
/// A second check retires the listener in the middle of a transfer: the cut is `peer-closed`,
/// and the client never reads a FIN. The connection goes with the listener there, so that check
/// alone does not show the reset of the stream.
///
/// Break: the drop of the stream before its FIN resets nothing.
#[tokio::test]
async fn an_abort_in_the_middle_of_a_message_resets_the_stream() {
    let log = testing::logged();
    let (certified, root) = testing::another_certified();
    let crypto = quic::crypto(certified, Protocol::Doq).unwrap();
    let config = quic::server_config(crypto, TUNING, Protocol::Doq);
    let bound = quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let listening = bound.endpoint(Some(config)).unwrap();
    let service = open(&texts(600));
    let (told, mut heard) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(quic::accept(
        listening,
        Protocol::Doq,
        service.clone(),
        quic::Places::default(),
        move |connection: quinn::Connection, admission| {
            let (service, told) = (service.clone(), told.clone());
            async move {
                let session = session_of(&connection).map(Arc::new);
                let Ok((send, recv)) = connection.accept_bi().await else {
                    return;
                };
                let context = context_of(&connection, address, 1232, session.as_ref()).unwrap();
                let writer = tokio::spawn(answer(
                    send,
                    recv,
                    context,
                    service,
                    Arc::new(tokio::sync::Notify::new()),
                    Waits::SERVED,
                    Transfers::Streamed,
                ));
                let _ = told.send((connection.clone(), writer.abort_handle()));
                connection.closed().await;
                drop(admission);
            }
        },
    ));
    let connection = connect_with(address, root, b"doq", 1_000, UNBOUNDED).await;
    let (_send, mut recv) = transfer_of(&connection, &axfr(false)).await;
    let mut prefix = [0; 1_000];
    bounded(recv.read_exact(&mut prefix)).await.unwrap();
    let first = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
    assert!(first > 2_000, "the first message is {first} octets");
    let (_server, writer) = bounded(heard.recv()).await.unwrap();
    writer.abort();
    until(BOUND, "the aborted transfer was cut", || {
        log.cuts() == ["peer-closed"]
    })
    .await;
    assert_internal_reset(bounded(recv.read_to_end(LARGE as usize)).await);
    assert!(
        connection.close_reason().is_none(),
        "the connection closed, so the reset proves nothing"
    );

    let (address, root, listener) = endpoint(open(&texts(600)), Waits::SERVED, Transfers::Streamed);
    let connection = connect_with(address, root, b"doq", SMALL, UNBOUNDED).await;
    let (_send, mut recv) = transfer_of(&connection, &axfr(false)).await;
    next_message(&mut recv).await.unwrap();
    listener.abort();
    until(
        BOUND,
        "the transfer of the retired listener was cut",
        || log.cuts() == ["peer-closed", "peer-closed"],
    )
    .await;
    assert!(
        bounded(recv.read_to_end(LARGE as usize)).await.is_err(),
        "a FIN after a retired listener"
    );
}

/// The session of a DoQ connection is TLS 1.3 with the ALPN that its handshake agreed, and no key
/// of a client. An endpoint whose TLS agrees `h3` gives no ALPN of DoQ, and the pipeline refuses
/// its transfer with Extended DNS Error 18 and no record. The DoQ endpoint streams the same
/// transfer.
///
/// Breaks: a session with no ALPN; a session that names `doq` without the read.
#[tokio::test]
async fn the_session_of_a_doq_connection_reads_its_alpn() {
    let (certified, root) = testing::another_certified();
    for (alpn, protocol) in [(&b"doq"[..], Protocol::Doq), (&b"h3"[..], Protocol::Http3)] {
        let crypto = quic::crypto(certified.clone(), protocol).unwrap();
        let (address, mut heard) = exposing(crypto, open(&texts(20)), Waits::SERVED);
        let connection = connect_with(address, root.clone(), alpn, LARGE, UNBOUNDED).await;
        let server = bounded(heard.recv()).await.unwrap();
        let session = session_of(&server).expect("handshake data of rustls");
        assert_eq!(session.version, TlsVersion::Tls13);
        assert_eq!(session.client_key, None);
        let read = ask(&connection, &frame(axfr(true)).unwrap()).await.unwrap();
        let messages = framed_messages(&read);
        match protocol {
            Protocol::Doq => {
                assert_eq!(session.alpn, Some(Alpn::Doq));
                assert_eq!(whole(read_back(&messages)), Ok(records_of(20)));
            }
            Protocol::Http3 => {
                assert_eq!(session.alpn, None);
                assert_eq!(messages.len(), 1);
                assert_eq!(rcode_of(&messages[0]), Rcode::REFUSED);
                assert_eq!(answers_of(&messages[0]), 0);
                assert_eq!(extended_errors(&messages[0]), [18]);
            }
        }
    }
}

/// A STOP_SENDING ends a transfer whose writer the credit of the connection holds back. quinn
/// checks that credit before the stop, so such a write never sees the stop itself. Stream B
/// spends the whole credit of the connection first, and the client sees the server blocked on
/// it. Then stream A starts, its writer blocks before any octet of A arrives, and the client
/// stops A. The cut is `peer-closed` within 2 seconds, below the write wait of 5, and the reset of
/// A reaches the client while the credit is still spent. The place of A comes back, and a third
/// transfer takes it while B, unread, still holds its own. Then B and the third read back whole.
///
/// Break: the write does not race a stop of the client.
#[test]
fn a_stop_sending_wins_over_a_write_that_the_connection_blocks() {
    let tally = testing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let log = traced();
            let waits = Waits {
                write: Duration::from_secs(5),
                ..Waits::SERVED
            };
            let (address, root) = streaming(open(&texts(600)), waits);
            let connection = connect_with(address, root, b"doq", LARGE, 48 * 1024).await;
            let (_b, mut second) = transfer_of(&connection, &axfr(false)).await;
            until(
                BOUND,
                "the server is blocked by the credit of the connection",
                || connection.stats().frame_rx.data_blocked >= 1,
            )
            .await;
            let (_a, mut first) = transfer_of(&connection, &axfr(false)).await;
            until(BOUND, "both transfers hold a place", || {
                tally.unlabelled_gauge(pipeline::telemetry::TRANSFERS_IN_FLIGHT) == 2.0
            })
            .await;
            first.stop(REQUEST_CANCELLED).unwrap();
            until(
                Duration::from_secs(2),
                "the stopped transfer was cut",
                || !log.cuts().is_empty(),
            )
            .await;
            assert_eq!(log.cuts(), ["peer-closed"]);
            // A RESET_STREAM needs no credit, so it reaches the client before any read of B.
            until(
                Duration::from_secs(2),
                "the reset of A reached the client",
                || connection.stats().frame_rx.reset_stream >= 1,
            )
            .await;
            // The code of the client, which quinn copied: no reset of the write wait.
            assert_eq!(log.resets_of(first.id()), [0x3]);
            until(BOUND, "the place of A came back", || {
                tally.unlabelled_gauge(pipeline::telemetry::TRANSFERS_IN_FLIGHT) == 1.0
            })
            .await;

            let (_c, mut third) = transfer_of(&connection, &axfr(false)).await;
            until(BOUND, "the third transfer took the place of A", || {
                tally.unlabelled_gauge(pipeline::telemetry::TRANSFERS_IN_FLIGHT) == 2.0
            })
            .await;
            assert_eq!(log.sent(), 0, "B ended before the third started");
            let third = tokio::spawn(async move { rest(&mut third).await });
            assert_eq!(
                whole(read_back(&rest(&mut second).await)),
                Ok(records_of(600))
            );
            assert_eq!(
                whole(read_back(&bounded(third).await.unwrap())),
                Ok(records_of(600))
            );
        });
    });
}

/// A STOP_SENDING wins over the write of an ordinary answer that the credit of the connection
/// holds back. Stream B, a transfer, spends the whole credit first. Then an A query asks on a new
/// stream, and its answer waits for credit. The client stops that stream, and its RESET_STREAM
/// arrives within 2 seconds, below the write wait of 5, before any read of B. quinn answers the
/// stop with the code of the client. A stream that the client stopped reports no reset code, so
/// the test reads the code from the trace of quinn.
///
/// Break: the write of an ordinary answer does not race a stop of the client.
#[test]
fn a_stop_sending_wins_over_an_answer_that_the_connection_blocks() {
    let tally = testing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let log = traced();
            let waits = Waits {
                write: Duration::from_secs(5),
                ..Waits::SERVED
            };
            let (address, root) = streaming(open(&texts(600)), waits);
            let connection = connect_with(address, root, b"doq", LARGE, 48 * 1024).await;
            let (_b, mut second) = transfer_of(&connection, &axfr(false)).await;
            until(
                BOUND,
                "the server is blocked by the credit of the connection",
                || connection.stats().frame_rx.data_blocked >= 1,
            )
            .await;
            let answered = tally.total(telemetry::RESPONSES);
            let (_a, mut first) = transfer_of(&connection, &asked(RecordType::A, false)).await;
            until(BOUND, "the pipeline answered the query", || {
                tally.total(telemetry::RESPONSES) > answered
            })
            .await;
            first.stop(REQUEST_CANCELLED).unwrap();
            until(
                Duration::from_secs(2),
                "the reset of the answer reached the client",
                || connection.stats().frame_rx.reset_stream >= 1,
            )
            .await;
            // The code of the client, which quinn copied: no reset of the write wait.
            assert_eq!(log.resets_of(first.id()), [0x3]);
            assert_eq!(
                whole(read_back(&rest(&mut second).await)),
                Ok(records_of(600))
            );
        });
    });
}

/// The write of the message with the closing SOA that starts before the deadline and completes
/// after it ends the stream with the FIN, not with a terminator after a whole zone. The credit of
/// the client fits every message but the last, so the last write waits. The client reads after
/// 1.5 seconds, past the deadline of 1 second, and then reads the zone whole, with the closing SOA
/// as its last message.
///
/// Break: the loop checks the deadline before it sees that the messages are done.
#[tokio::test]
async fn a_last_write_that_completes_past_the_deadline_ends_with_the_fin() {
    let log = testing::logged();
    let (address, root) = streaming(open(&texts(20)), Waits::SERVED);
    let roomy = connect_with(address, root, b"doq", LARGE, UNBOUNDED).await;
    let (_send, mut recv) = transfer_of(&roomy, &axfr(false)).await;
    let stream = bounded(recv.read_to_end(LARGE as usize)).await.unwrap();
    let messages = framed_messages(&stream);
    assert!(messages.len() >= 2, "{} messages", messages.len());
    let (last, _) = messages.split_last().unwrap();
    let credit = u32::try_from(stream.len() - 2 - last.len() + 100).unwrap();

    let waits = Waits {
        transfer: Some(Duration::from_secs(1)),
        ..Waits::SERVED
    };
    let (address, root) = streaming(open(&texts(20)), waits);
    let stingy = connect_with(address, root, b"doq", credit, UNBOUNDED).await;
    let (_send, mut recv) = transfer_of(&stingy, &axfr(false)).await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let read = rest(&mut recv).await;
    assert_eq!(whole(read_back(&read)), Ok(records_of(20)));
    assert_eq!(log.sent(), 2);
    assert!(log.cuts().is_empty(), "{:?}", log.cuts());
}

/// The hold after the FIN lasts to the deadline of the transfer where that is later than one
/// write wait after the FIN, and it ends at the acknowledgement of the client. With a write wait
/// of 500 milliseconds and a deadline 10 minutes away, the relay holds every datagram of the server
/// back, and the client stops the stream 1 second after the FIN: quinn, which still holds the
/// stream, answers with a RESET_STREAM. Then a client straight to the endpoint reads the zone,
/// acknowledges it, and the task of the stream ends within 2 seconds, long before its deadline.
///
/// Breaks: the hold ends one write wait after the FIN; the hold does not end at the
/// acknowledgement.
#[test]
fn the_hold_after_the_fin_lasts_to_the_deadline_and_ends_at_the_acknowledgement() {
    let tally = testing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let log = testing::logged();
            let ended = notice();
            let waits = Waits {
                write: Duration::from_millis(500),
                seams: Seams {
                    ended: Some(ended),
                    ..Seams::default()
                },
                ..Waits::SERVED
            };
            let (certified, root) = testing::another_certified();
            let crypto = quic::crypto(certified, Protocol::Doq).unwrap();
            let (address, mut heard) = exposing(crypto, open(&texts(600)), waits);
            let (relay, held) = holding_relay(address).await;

            let connection = connect_with(relay, root.clone(), b"doq", LARGE, UNBOUNDED).await;
            let server = bounded(heard.recv()).await.unwrap();
            held.store(true, Ordering::SeqCst);
            let (_send, mut recv) = transfer_of(&connection, &axfr(false)).await;
            until(BOUND, "the transfer was sent", || log.sent() == 1).await;
            // Past one write wait after the FIN, and long before the deadline.
            tokio::time::sleep(Duration::from_secs(1)).await;
            recv.stop(REQUEST_CANCELLED).unwrap();
            until(BOUND, "the server took the stop", || {
                server.stats().frame_rx.stop_sending >= 1
            })
            .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            held.store(false, Ordering::SeqCst);
            until(BOUND, "the client got the reset", || {
                connection.stats().frame_rx.reset_stream >= 1
            })
            .await;
            bounded(ended.notified()).await;

            // Straight to the endpoint, past the relay.
            let reader = connect_with(address, root, b"doq", LARGE, UNBOUNDED).await;
            let (_send, mut recv) = transfer_of(&reader, &axfr(false)).await;
            let stream = bounded(recv.read_to_end(LARGE as usize)).await.unwrap();
            assert_eq!(
                whole(read_back(&framed_messages(&stream))),
                Ok(records_of(600))
            );
            tokio::time::timeout(Duration::from_secs(2), ended.notified())
                .await
                .expect("the acknowledgement ended the hold");
        });
    });
}

/// The key of the service and of its clients.
const KEY: &str = "xfr.example.test.";

const SECRET: &[u8] = b"the secret of a test, 32 octets.";

fn key(secret: &[u8]) -> Arc<TsigKey> {
    Arc::new(
        TsigKey::new(
            &Name::from_text(KEY).unwrap(),
            TsigAlgorithm::HmacSha256,
            secret,
        )
        .unwrap(),
    )
}

/// `service` with [`KEY`] in its set, and a book of its own.
fn keyed(service: DnsService) -> DnsService {
    let mut keys = TsigKeys::new();
    keys.add(
        TsigKey::new(
            &Name::from_text(KEY).unwrap(),
            TsigAlgorithm::HmacSha256,
            SECRET,
        )
        .unwrap(),
    )
    .unwrap();
    service.with_tsig(
        Arc::new(ArcSwap::from_pointee(keys)),
        Arc::new(Replays::new()),
    )
}

/// The seconds of the wall clock.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `query` signed by [`KEY`] with `secret`, and the client side that checks its answer.
fn signing(mut query: Vec<u8>, secret: &[u8]) -> (Vec<u8>, Asked) {
    let asked = Asked::sign(&mut query, key(secret), now()).unwrap();
    (query, asked)
}

/// The messages that `check` gives back for `messages`, each checked in order. Every message
/// carries a TSIG record: a check of a stream takes unsigned messages between signed ones.
fn checked(check: &mut StreamCheck, messages: &[Vec<u8>]) -> Vec<Vec<u8>> {
    messages
        .iter()
        .enumerate()
        .map(|(at, message)| {
            assert!(
                dns_proto::tsig::find(message).unwrap().is_some(),
                "message {at} carries no TSIG record"
            );
            check
                .next(message, now())
                .unwrap_or_else(|fault| panic!("message {at} does not check: {fault:?}"))
                .into_owned()
        })
        .collect()
}

/// A signed AXFR over DoQ signs every message right before its write, so the client checks each
/// in order, and reads the zone whole. The terminator of a record too large is signed too, as the
/// next message of the chain. A request signed with another secret gets one NOTAUTH and no
/// record.
///
/// Breaks: the messages go out unsigned; the terminator goes out unsigned.
#[tokio::test]
async fn a_signed_axfr_over_doq_signs_every_message_and_the_terminator() {
    for (text, cut) in [(texts(600), false), (too_large(), true)] {
        let (address, root) = streaming(keyed(open(&text)), Waits::SERVED);
        let connection = connect_with(address, root, b"doq", LARGE, UNBOUNDED).await;
        let (query, asked) = signing(axfr(false), SECRET);
        let (_send, mut recv) = transfer_of(&connection, &query).await;
        let stream = bounded(recv.read_to_end(LARGE as usize)).await.unwrap();
        let mut check = asked.stream();
        let messages = checked(&mut check, &framed_messages(&stream));
        check.finish().expect("the last message is signed");
        match cut {
            false => assert_eq!(whole(read_back(&messages)), Ok(records_of(600))),
            true => assert_eq!(
                read_back(&messages),
                Err(TransferError::Rcode(Rcode::SERVFAIL))
            ),
        }

        let (forged, _) = signing(axfr(false), b"another secret of a test, 32 oct");
        let refused = ask(&connection, &frame(forged).unwrap()).await.unwrap();
        let refused = framed_messages(&refused);
        assert_eq!(refused.len(), 1);
        assert_eq!(rcode_of(&refused[0]), Rcode::NOTAUTH);
        assert_eq!(answers_of(&refused[0]), 0);
    }
}

/// A stop of the client that quinn takes after `finish` queued the FIN ends the transfer as
/// `peer-closed`, and not as sent: quinn finishes a stopped stream with no error, so the check of
/// a stop comes after the finish. The test seam waits for the stop right after `finish`, and the
/// relay holds every datagram of the server back, so no acknowledgement ends that wait first.
///
/// Break: the check of a stop runs before `finish`, or not at all.
#[tokio::test]
async fn a_stop_at_the_fin_is_no_sent_transfer() {
    let log = testing::logged();
    let at_fin = notice();
    let waits = Waits {
        seams: Seams {
            at_fin: Some(at_fin),
            ..Seams::default()
        },
        ..Waits::SERVED
    };
    let (certified, root) = testing::another_certified();
    let crypto = quic::crypto(certified, Protocol::Doq).unwrap();
    let (address, _heard) = exposing(crypto, open(&texts(20)), waits);
    let (relay, held) = holding_relay(address).await;
    let connection = connect_with(relay, root, b"doq", LARGE, UNBOUNDED).await;
    held.store(true, Ordering::SeqCst);
    let (_send, mut recv) = transfer_of(&connection, &axfr(false)).await;
    bounded(at_fin.notified()).await;
    recv.stop(REQUEST_CANCELLED).unwrap();
    until(BOUND, "the stopped transfer was cut", || {
        !log.cuts().is_empty()
    })
    .await;
    assert_eq!(log.cuts(), ["peer-closed"]);
    assert_eq!(log.sent(), 0);
}

/// After its FIN the stream of a transfer stays held, with no place, until the client
/// acknowledges its data or stops it. That holds for a transfer that was sent, and for the FIN
/// after a terminator: of a cut with time left before its deadline, and of a cut at its deadline,
/// which the hold keeps one write wait after the FIN. The relay holds every datagram of the server
/// back, so nothing is acknowledged. The transfer ends, its place came back, and then the client
/// stops the stream. The server, which still holds it, answers with a RESET_STREAM once the relay
/// lets its datagrams through.
///
/// Breaks: the stream drops at once after its FIN; the hold covers a sent transfer alone; the hold
/// ends at the deadline alone.
#[test]
fn a_stop_after_the_fin_gets_its_reset_while_the_data_is_outstanding() {
    let tally = testing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let log = testing::logged();
            let at_deadline = Waits {
                transfer: Some(Duration::ZERO),
                ..Waits::SERVED
            };
            for (text, waits, ended) in [
                (texts(600), Waits::SERVED, "sent"),
                (too_large(), Waits::SERVED, "oversized"),
                (texts(600), at_deadline, "time-limit"),
            ] {
                let (certified, root) = testing::another_certified();
                let crypto = quic::crypto(certified, Protocol::Doq).unwrap();
                let (address, mut heard) = exposing(crypto, open(&text), waits);
                let (relay, held) = holding_relay(address).await;
                let connection = connect_with(relay, root, b"doq", LARGE, UNBOUNDED).await;
                let server = bounded(heard.recv()).await.unwrap();
                held.store(true, Ordering::SeqCst);
                let (sent, cuts) = (log.sent(), log.cuts().len());
                let (_send, mut recv) = transfer_of(&connection, &axfr(false)).await;
                until(BOUND, "the transfer ended", || {
                    log.sent() + log.cuts().len() > sent + cuts
                })
                .await;
                match ended {
                    "sent" => assert_eq!(log.sent(), sent + 1),
                    reason => assert_eq!(log.cuts().last().map(String::as_str), Some(reason)),
                }
                assert_eq!(
                    tally.unlabelled_gauge(pipeline::telemetry::TRANSFERS_IN_FLIGHT),
                    0.0,
                    "the place of the transfer is still held"
                );
                recv.stop(REQUEST_CANCELLED).unwrap();
                until(BOUND, "the server took the stop", || {
                    server.stats().frame_rx.stop_sending >= 1
                })
                .await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                held.store(false, Ordering::SeqCst);
                until(
                    BOUND,
                    &format!("the client got the reset ({ended})"),
                    || connection.stats().frame_rx.reset_stream >= 1,
                )
                .await;
            }
        });
    });
}

/// A stream that dropped after its FIN, before any acknowledgement, still carries its data: the
/// drop of a finished stream resets nothing. With a wait of 0 after the FIN, the task of the
/// stream ends at once, and a seam tells the test so. The relay holds every datagram of the
/// server back until then. Then the client reads the zone whole with a FIN.
///
/// Breaks: the stream is not marked finished at its FIN, so its drop resets it; the wait after the
/// FIN is ignored, so the task holds the stream until its bound.
#[tokio::test]
async fn a_finished_stream_dropped_before_its_acknowledgement_keeps_its_data() {
    let log = testing::logged();
    let (certified, root) = testing::another_certified();
    let crypto = quic::crypto(certified, Protocol::Doq).unwrap();
    let ended = notice();
    let waits = Waits {
        after_fin: Some(Duration::ZERO),
        seams: Seams {
            ended: Some(ended),
            ..Seams::default()
        },
        ..Waits::SERVED
    };
    let (address, _heard) = exposing(crypto, open(&texts(600)), waits);
    let (relay, held) = holding_relay(address).await;
    let connection = connect_with(relay, root, b"doq", LARGE, UNBOUNDED).await;
    held.store(true, Ordering::SeqCst);
    let (_send, mut recv) = transfer_of(&connection, &axfr(false)).await;
    // Below the write wait of 10 seconds, which a hold that ignores the wait of 0 would take.
    tokio::time::timeout(Duration::from_secs(5), ended.notified())
        .await
        .expect("the task of the stream ended at once after its FIN");
    assert_eq!(log.sent(), 1);
    held.store(false, Ordering::SeqCst);
    let stream = bounded(recv.read_to_end(LARGE as usize))
        .await
        .expect("a FIN ends the stream");
    assert_eq!(
        whole(read_back(&framed_messages(&stream))),
        Ok(records_of(600))
    );
}

/// A service with the zone of `text`, whose one rule allows the holder of the key of `pin` alone.
fn pinned(text: &str, pin: dns_proto::KeyPin) -> DnsService {
    let service = open(text);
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

/// A DoQ client of `root` that shows `shown`, with its resolver and its store of tickets.
fn showing_client(
    root: rustls::pki_types::CertificateDer<'static>,
    shown: Option<&testing::Identity>,
) -> (
    quinn::Endpoint,
    Arc<testing::Showing>,
    Arc<testing::Tickets>,
) {
    let resolver = testing::Showing::new(shown.map(testing::Identity::certified));
    let tickets = testing::Tickets::new();
    let tls = testing::client_showing(
        root,
        &[b"doq"],
        &[&rustls::version::TLS13],
        &resolver,
        &tickets,
    );
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    (client, resolver, tickets)
}

/// A rule that names the pin of a key allows the client that shows a certificate of that key over
/// DoQ: the session of its connection carries the pin, and its AXFR reads back whole. After its
/// ticket came, the second connection takes it and is not asked for the certificate, so it
/// resumed, and it reads the zone back whole too. A client with another certificate and a client
/// with none get REFUSED and Extended DNS Error 18, and no record.
///
/// Breaks: `doq::session_of` keeps no key; `quic::client_key` gives none; DoQ seals no ticket.
#[tokio::test]
async fn a_pinned_rule_allows_the_holder_of_the_key_over_quic() {
    let (certified, root) = testing::another_certified();
    let holder = testing::Identity::new();
    let crypto = quic::crypto_with(
        certified,
        Protocol::Doq,
        &quic::TicketKeys::new(),
        crate::tls::ClientOffer::On,
    )
    .unwrap();
    let (address, mut heard) = exposing(crypto, pinned(&texts(20), holder.pin()), Waits::SERVED);
    let (client, resolver, tickets) = showing_client(root.clone(), Some(&holder));
    for round in 0..2 {
        let connection = bounded(client.connect(address, "example.test").unwrap())
            .await
            .unwrap();
        let server = bounded(heard.recv()).await.unwrap();
        assert_eq!(
            session_of(&server).unwrap().client_key,
            Some(holder.pin()),
            "{round}"
        );
        assert_eq!(
            tickets.taken(),
            round,
            "{round}: the ticket was not offered"
        );
        let read = ask(&connection, &frame(axfr(true)).unwrap()).await.unwrap();
        assert_eq!(
            whole(read_back(&framed_messages(&read))),
            Ok(records_of(20)),
            "{round}"
        );
        until(BOUND, "a ticket", || tickets.received() > 0).await;
        connection.close(quinn::VarInt::from_u32(0), b"");
    }
    assert_eq!(resolver.asks().len(), 1, "the resumption was asked again");

    let other = testing::Identity::new();
    for shown in [Some(&other), None] {
        let (client, _, _) = showing_client(root.clone(), shown);
        let connection = bounded(client.connect(address, "example.test").unwrap())
            .await
            .unwrap();
        let _server = bounded(heard.recv()).await.unwrap();
        let read = ask(&connection, &frame(axfr(true)).unwrap()).await.unwrap();
        let messages = framed_messages(&read);
        assert_eq!(messages.len(), 1, "{}", shown.is_some());
        assert_eq!(rcode_of(&messages[0]), Rcode::REFUSED);
        assert_eq!(answers_of(&messages[0]), 0);
        assert_eq!(extended_errors(&messages[0]), [18]);
        connection.close(quinn::VarInt::from_u32(0), b"");
    }
}
