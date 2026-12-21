//! The tests of the stream of a zone transfer on one connection. Each reads what the client got
//! back through `dns_proto::transfer::Reader`, the check of a secondary.

use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use dns_proto::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{Message, Name, RecordType};
use pipeline::{DnsService, QueryContext, Streamed, Transport};
use tokio::io::{AsyncRead, AsyncReadExt, DuplexStream};

use super::*;
use crate::tcp::{Relayed, plain, read_message, serve_connection, write_answers, write_message};
use crate::testing::transfer::{axfr_reader, id_of, open, records_of, texts, whole};

// The transfers of a signed request: each message signed by the writer, in the order of its
// writes.
mod signed;

// The transfers of DNS over TLS: the facts of the session of each connection, the refusals of TLS
// 1.2 and of no ALPN, and the limits of the loop over TLS.
mod tls;

/// The peer of every connection of these tests, and the address the rules open the zone to.
pub(super) const PEER: &str = "192.0.2.1:53535";

/// A query for `example.test` of `qtype`, in octets written by hand: no flag set, one question.
pub(super) fn asked(id: u16, qtype: RecordType) -> Vec<u8> {
    question(id, b"\x07example\x04test\x00", qtype)
}

/// A query for the name in wire form `name` of `qtype`, with RD set.
pub(super) fn question(id: u16, name: &[u8], qtype: RecordType) -> Vec<u8> {
    let mut bytes = id.to_be_bytes().to_vec();
    let flags: u8 = if qtype == RecordType::AXFR { 0 } else { 1 };
    bytes.extend_from_slice(&[flags, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(&qtype.value().to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes
}

/// An IXFR for `example.test.` with the ID `id`, from a client at `serial`.
pub(super) fn ixfr(id: u16, serial: u32) -> Vec<u8> {
    let mut message = Message::query(
        id,
        dns_proto::Opcode::QUERY,
        dns_proto::Question {
            name: Name::from_text("example.test.").unwrap(),
            qtype: RecordType::IXFR,
            qclass: dns_proto::Class::IN,
        },
    );
    message.authorities.push(dns_proto::Record::new(
        Name::from_text("example.test.").unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(300).unwrap(),
        dns_proto::RData::Soa(dns_proto::Soa {
            mname: Name::from_text("ns.example.test.").unwrap(),
            rname: Name::from_text("admin.example.test.").unwrap(),
            serial: dns_proto::Serial::new(serial),
            refresh: 3600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        }),
    ));
    let mut bytes = Vec::new();
    message.write(&mut bytes).unwrap();
    bytes
}

/// A name that the forwarding service of `crate::testing` sends to its slow upstream.
pub(super) const SLOW: &[u8] = b"\x04slow\x07example\x03net\x00";

/// `service` with the zone of `text` in place of its own, open to a transfer from `from`.
pub(super) fn opened(service: DnsService, text: &str, from: &[&str]) -> DnsService {
    let zones = open(text, from).settings();
    service.reload(
        tadoru_core::Revision::new(2),
        pipeline::Settings {
            zones: zones.zones,
            zone_transfer: zones.zone_transfer,
            ..service.settings()
        },
    );
    service
}

/// Run `test` on a runtime of one thread, paused or on the real clock, under a recorder of its
/// metrics.
pub(super) fn tallied(paused: bool, test: impl Future<Output = ()>) -> crate::testing::Tally {
    let tally = crate::testing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(paused)
        .build()
        .unwrap();
    metrics::with_local_recorder(&tally, || runtime.block_on(test));
    tally
}

/// Serve one plain TCP connection from [`PEER`] over a stream of `capacity` octets each way.
pub(super) fn connected(
    service: DnsService,
    capacity: usize,
) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (client, server) = tokio::io::duplex(capacity);
    let task = tokio::spawn(serve_connection(
        server,
        crate::testing::peer(PEER),
        "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
        service,
        1232,
        plain(crate::tcp::Waits::DEFAULT),
        Relayed::default(),
    ));
    (client, task)
}

/// Every message the client reads until the server closes the connection.
pub(super) async fn until_closed(client: &mut (impl AsyncRead + Unpin)) -> Vec<Vec<u8>> {
    let mut read = Vec::new();
    while let Ok(message) = read_message(client).await {
        read.push(message);
    }
    read
}

/// The messages of `id` among `messages`, read as a secondary reads them.
pub(super) fn read_back(id: u16, messages: &[Vec<u8>]) -> Result<Transferred, TransferError> {
    let mut reader = axfr_reader(id);
    for message in messages.iter().filter(|message| id_of(message) == id) {
        match reader.read(message)? {
            Step::More(next) => reader = next,
            Step::Done(done) => return Ok(done),
        }
    }
    Err(reader.finish())
}

/// A transfer of `service`, as the pipeline hands it to a stream transport, on a connection whose
/// gate is `gate`.
pub(super) async fn begun(service: &DnsService, gate: &Arc<ConnectionGate>) -> Transfer {
    begun_as(service, gate, 0x7001).await
}

/// [`begun`], for the query of the ID `id`.
pub(super) async fn begun_as(
    service: &DnsService,
    gate: &Arc<ConnectionGate>,
    id: u16,
) -> Transfer {
    let context = QueryContext::new(
        crate::testing::peer(PEER),
        "192.0.2.53:53".parse().unwrap(),
        Transport::Tcp,
        1232,
        pipeline::Relays::Ip {
            proxy_header: false,
            http: None,
        },
    )
    .with_gate(Arc::clone(gate));
    let mut out = Vec::new();
    match service
        .handle_stream(&asked(id, RecordType::AXFR), context, &mut out)
        .await
    {
        Streamed::Transfer(transfer) => transfer,
        Streamed::Once(response) => panic!("no transfer: {response:?}"),
    }
}

/// Two transfers and an ordinary query on one connection: each transfer reads back whole under
/// its own ID, and the answer to the query arrives between two messages of each transfer
/// (RFC 5936 section 4.1.2).
#[tokio::test(start_paused = true)]
async fn two_transfers_and_a_query_share_one_connection() {
    let (mut client, task) = connected(open(&texts(600), &["192.0.2.1"]), 64 * 1024);
    write_message(&mut client, &asked(0x0A01, RecordType::AXFR))
        .await
        .unwrap();
    write_message(&mut client, &asked(0x0A02, RecordType::AXFR))
        .await
        .unwrap();
    write_message(&mut client, &asked(0x0A03, RecordType::A))
        .await
        .unwrap();
    let read = until_closed(&mut client).await;
    task.await.unwrap();

    for id in [0x0A01, 0x0A02] {
        assert_eq!(whole(read_back(id, &read)), Ok(records_of(600)), "{id:#x}");
    }
    let place = |id: u16| {
        let at: Vec<usize> = (0..read.len())
            .filter(|at| id_of(&read[*at]) == id)
            .collect();
        (at[0], at[at.len() - 1])
    };
    let (answer, _) = place(0x0A03);
    assert_eq!(
        read.iter()
            .filter(|message| id_of(message) == 0x0A03)
            .count(),
        1
    );
    for id in [0x0A01, 0x0A02] {
        let (first, last) = place(id);
        assert!(
            first < answer && answer < last,
            "the answer at {answer}, the transfer {id:#x} from {first} to {last}"
        );
    }
}

/// A transfer holds at most 8 messages in the channel of its connection, and fills its 8 again
/// as the writer takes them.
#[tokio::test(start_paused = true)]
async fn a_transfer_queues_at_most_eight_messages() {
    let service = open(&texts(600), &["192.0.2.1"]);
    let gate = Arc::new(ConnectionGate::default());
    let streams = Arc::new(Streams::new(
        Arc::clone(&gate),
        Arc::new(Notify::new()),
        crate::tcp::Waits::DEFAULT.write,
    ));
    let (sender, mut pending) = mpsc::channel::<Outgoing>(100);
    let slot = sender.clone().reserve_owned().await.unwrap();
    let streaming = tokio::spawn(stream(begun(&service, &gate).await, slot, streams));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        sender.capacity(),
        92,
        "eight messages wait, the first included"
    );

    for _ in 0..3 {
        drop(pending.recv().await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(sender.capacity(), 92, "the transfer filled its eight again");
    streaming.abort();
}

/// An item of a transfer that ended early is skipped, and one whose write began goes out whole.
#[tokio::test(start_paused = true)]
async fn the_writer_skips_a_cancelled_message_and_never_writes_half() {
    async fn written(cancel_first: bool) -> Vec<Vec<u8>> {
        let (mut client, server) = tokio::io::duplex(1024);
        let (sender, pending) = mpsc::channel::<Outgoing>(8);
        let writer = tokio::spawn(write_answers(
            pending,
            server,
            (
                crate::testing::peer(PEER),
                Transport::Tcp,
                crate::tcp::Waits::DEFAULT.write,
            ),
            Arc::new(Streams::new(
                Arc::new(ConnectionGate::default()),
                Arc::new(Notify::new()),
                crate::tcp::Waits::DEFAULT.write,
            )),
            Arc::new(AtomicBool::new(false)),
        ));
        let line = Arc::new(Line::default());
        let places = Arc::new(Semaphore::new(8));
        let item = |byte: u8, len: usize, transfer: Option<&Arc<Line>>| Outgoing {
            message: vec![byte; len],
            last: false,
            transfer: transfer.map(|line| Queued {
                line: Arc::clone(line),
                deadline: Instant::now() + Duration::from_secs(600),
                _place: Arc::clone(&places).try_acquire_owned().unwrap(),
                last: None,
            }),
            seal: None,
        };
        if cancel_first {
            line.cancel(CutReason::Drain);
        }
        sender.send(item(b'a', 16_000, Some(&line))).await.unwrap();
        sender.send(item(b'b', 40, None)).await.unwrap();
        sender.send(item(b'c', 40, Some(&line))).await.unwrap();
        let mut length = [0u8; 2];
        if !cancel_first {
            // The write of `a` began: its length arrived. The transfer then ends.
            client.read_exact(&mut length).await.unwrap();
            line.cancel(CutReason::Drain);
        }
        drop(sender);
        let mut read = Vec::new();
        if !cancel_first {
            let mut rest = vec![0u8; usize::from(u16::from_be_bytes(length))];
            client.read_exact(&mut rest).await.unwrap();
            read.push(rest);
        }
        // The writer ends once the channel is empty. Its half of the stream then closes.
        drop(writer.await.unwrap());
        read.extend(until_closed(&mut client).await);
        read
    }

    let first = |read: &[Vec<u8>]| {
        read.iter()
            .map(|message| (message[0], message.len()))
            .collect::<Vec<_>>()
    };
    assert_eq!(first(&written(true).await), [(b'b', 40)]);
    assert_eq!(first(&written(false).await), [(b'a', 16_000), (b'b', 40)]);
}

/// A record that fits no message ends the transfer with one SERVFAIL that copies the question,
/// and the connection answers the next query.
#[tokio::test(start_paused = true)]
async fn a_record_too_large_ends_with_one_servfail_and_the_connection_goes_on() {
    let strings = format!(
        "{} \"{}\"",
        vec![format!("\"{}\"", "x".repeat(255)); 255].join(" "),
        "x".repeat(254)
    );
    let log = crate::testing::logged();
    for (text, cut) in [
        (format!("{}big IN TXT {strings}\n", texts(20)), true),
        (texts(20), false),
    ] {
        let (mut client, task) = connected(open(&text, &["192.0.2.1"]), 64 * 1024);
        write_message(&mut client, &asked(0x0B01, RecordType::AXFR))
            .await
            .unwrap();
        let mut read = Vec::new();
        let ended = loop {
            read.push(read_message(&mut client).await.unwrap());
            match read_back(0x0B01, &read) {
                Err(TransferError::Unfinished) => {}
                ended => break ended,
            }
        };
        match cut {
            true => {
                assert_eq!(ended, Err(TransferError::Rcode(Rcode::SERVFAIL)));
                let terminator = Message::parse(read.last().unwrap()).unwrap();
                assert_eq!(terminator.questions.len(), 1);
                assert_eq!(terminator.questions[0].qtype, RecordType::AXFR);
            }
            false => assert_eq!(whole(ended), Ok(records_of(20))),
        }
        write_message(&mut client, &asked(0x0B02, RecordType::A))
            .await
            .unwrap();
        let answer = read_message(&mut client).await.unwrap();
        assert_eq!(id_of(&answer), 0x0B02);
        assert_eq!(Message::parse(&answer).unwrap().rcode(), Rcode::NOERROR);
        drop(client);
        task.await.unwrap();
    }
    assert_eq!(log.cuts(), ["oversized"]);
    assert_eq!(log.sent(), 1);
}

/// A transfer that ends early, in a channel with no slot to give within the write timeout,
/// closes its connection. With a slot, it queues the terminator and leaves the connection open.
#[tokio::test(start_paused = true)]
async fn a_terminator_with_no_free_slot_closes_the_connection() {
    let service = open(&texts(1), &["192.0.2.1"]);
    for room in [false, true] {
        let gate = Arc::new(ConnectionGate::default());
        let closing = Arc::new(Notify::new());
        let streams = Streams::new(
            Arc::clone(&gate),
            Arc::clone(&closing),
            crate::tcp::Waits::DEFAULT.write,
        );
        let transfer = begun(&service, &gate).await;
        let (sender, mut pending) = mpsc::channel::<Outgoing>(if room { 2 } else { 1 });
        sender
            .send(Outgoing::answer(vec![0; 12], false))
            .await
            .unwrap();
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(30),
            terminate(&transfer, None, Some(sender), &streams),
        )
        .await
        .expect("the terminator gave up within its bound");
        assert_eq!(gate.is_draining(), !room, "room {room}");
        drop(pending.recv().await.unwrap());
        match room {
            true => {
                let terminator = pending.recv().await.unwrap();
                assert!(
                    terminator.transfer.is_none(),
                    "the terminator is never skipped"
                );
                let message = Message::parse(&terminator.message).unwrap();
                assert_eq!((message.id, message.rcode()), (0x7001, Rcode::SERVFAIL));
                assert_eq!(message.questions[0].qtype, RecordType::AXFR);
            }
            false => {
                assert_eq!(started.elapsed(), crate::tcp::Waits::DEFAULT.write);
                tokio::time::timeout(Duration::ZERO, closing.notified())
                    .await
                    .expect("the reader was woken");
            }
        }
        drop(transfer);
    }
}

/// The writer never takes the last message of a transfer past its deadline, nor once its connection
/// drains: it cancels the line, and the transfer ends early. Before the deadline it takes the
/// message, and the transfer can no longer end early.
#[tokio::test(start_paused = true)]
async fn the_writer_never_takes_a_last_message_past_its_deadline() {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Case {
        Late,
        Drained,
        // The gate closed, and the drain of the connection did not run yet.
        GateClosed,
        InTime,
    }
    for case in [Case::Late, Case::Drained, Case::GateClosed, Case::InTime] {
        let line = Arc::new(Line::default());
        let gate = Arc::new(ConnectionGate::default());
        let streams = Arc::new(Streams::new(
            Arc::clone(&gate),
            Arc::new(Notify::new()),
            crate::tcp::Waits::DEFAULT.write,
        ));
        let (written, mut heard) = oneshot::channel();
        let deadline = Instant::now() + Duration::from_secs(600);
        let mut queued = Queued {
            line: Arc::clone(&line),
            deadline,
            _place: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            last: Some(Last {
                written,
                streams: Arc::clone(&streams),
                orphan: Arc::new(Orphan {
                    transfer: std::sync::Mutex::new(None),
                    streams: Arc::clone(&streams),
                }),
            }),
        };
        match case {
            Case::Late => tokio::time::advance(Duration::from_secs(600)).await,
            Case::Drained => streams.drain(),
            Case::GateClosed => drop(gate.close()),
            Case::InTime => {}
        }
        let cut = match case {
            Case::Late => Some(CutReason::TimeLimit),
            Case::Drained | Case::GateClosed => Some(CutReason::Drain),
            Case::InTime => None,
        };
        assert_eq!(queued.take(), cut.is_none(), "{case:?}");
        assert_eq!(line.cancelled(), cut, "{case:?}");
        // Once taken, the transfer can no longer end early. Once cut, it keeps its reason.
        assert_eq!(line.cancel(CutReason::Octets), cut, "{case:?}");
        if cut.is_none() {
            queued.written();
            assert_eq!(heard.try_recv(), Ok(()));
        }
    }
}

/// A transfer whose last message waits in the channel when its deadline passes, and which the
/// writer meets before the task of the transfer runs again, is cut: the writer skips the message,
/// and the client reads one SERVFAIL. So is one whose connection drains first. The control, a
/// writer that meets the message in time, writes it whole, and the transfer is sent.
#[tokio::test(start_paused = true)]
async fn a_last_message_the_writer_meets_past_the_deadline_is_cut() {
    let service = open(&texts(1), &["192.0.2.1"]);
    let log = crate::testing::logged();
    for (late, drained) in [(true, false), (false, true), (false, false)] {
        let gate = Arc::new(ConnectionGate::default());
        let streams = Arc::new(Streams::new(
            Arc::clone(&gate),
            Arc::new(Notify::new()),
            crate::tcp::Waits::DEFAULT.write,
        ));
        let (sender, pending) = mpsc::channel::<Outgoing>(8);
        let slot = sender.clone().reserve_owned().await.unwrap();
        drop(sender);
        // Not spawned: the test alone decides when the task of the transfer runs.
        let mut streaming = Box::pin(stream(
            begun(&service, &gate).await,
            slot,
            Arc::clone(&streams),
        ));
        for _ in 0..4 {
            std::future::poll_fn(|context| {
                let _ = streaming.as_mut().poll(context);
                std::task::Poll::Ready(())
            })
            .await;
        }
        if late {
            tokio::time::advance(Duration::from_secs(600)).await;
        }
        if drained {
            streams.drain();
        }
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(write_answers(
            pending,
            server,
            (
                crate::testing::peer(PEER),
                Transport::Tcp,
                crate::tcp::Waits::DEFAULT.write,
            ),
            Arc::clone(&streams),
            Arc::new(AtomicBool::new(false)),
        ));
        // The writer meets the last message before the task of the transfer runs again.
        tokio::task::yield_now().await;
        streaming.await;
        drop(writer.await.unwrap());
        let read = until_closed(&mut client).await;
        match late || drained {
            true => assert_eq!(
                read_back(0x7001, &read),
                Err(TransferError::Rcode(Rcode::SERVFAIL))
            ),
            false => assert_eq!(whole(read_back(0x7001, &read)), Ok(records_of(1))),
        }
    }
    assert_eq!(log.cuts(), ["time-limit", "drain"]);
    assert_eq!(log.sent(), 1);
}

/// The writer of a connection, spawned over a stream of 1 MiB, and a reader of its client side
/// spawned beside it, so neither waits for the test to read.
fn writing(
    pending: mpsc::Receiver<Outgoing>,
    streams: &Arc<Streams>,
) -> (
    tokio::task::JoinHandle<Option<DuplexStream>>,
    tokio::task::JoinHandle<Vec<Vec<u8>>>,
) {
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let writer = tokio::spawn(write_answers(
        pending,
        server,
        (
            crate::testing::peer(PEER),
            Transport::Tcp,
            crate::tcp::Waits::DEFAULT.write,
        ),
        Arc::clone(streams),
        Arc::new(AtomicBool::new(false)),
    ));
    let reader = tokio::spawn(async move { until_closed(&mut client).await });
    (writer, reader)
}

/// Let the writer run until it took every item of the channel of `sender`, while the hand-polled
/// tasks of the transfers wait. Fails where the channel still holds an item after many turns, so a
/// test never polls a transfer again before the writer met its queue.
async fn taken(sender: &mpsc::WeakSender<Outgoing>) {
    let queued = || {
        sender
            .upgrade()
            .map_or(0, |sender| sender.max_capacity() - sender.capacity())
    };
    for _ in 0..1_000 {
        if queued() == 0 {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the writer left {} items in the channel", queued());
}

/// The bound of a test of the writer on the paused clock, past every deadline that it moves to.
const WRITER_BOUND: Duration = Duration::from_secs(3_600);

/// A transfer queues its 8 first messages and is then held back. At its deadline the writer takes
/// all of them from the channel before the task of the transfer runs again. It skips each, and it
/// names the cut `time-limit`: a drain of the connection before the task runs again leaves that
/// reason. The client reads one message of the transfer alone, its SERVFAIL. The control, one
/// second before the deadline, writes the 8 messages, and the transfer then reads back whole.
///
/// Breaks: the writer checks the deadline of the last message alone, and the client reads 8
/// messages past the deadline before the SERVFAIL. Or the writer skips them with no reason, and the
/// drain names the cut.
#[tokio::test(start_paused = true)]
async fn the_writer_skips_a_middle_message_past_the_deadline() {
    tokio::time::timeout(
        WRITER_BOUND,
        the_writer_skips_a_middle_message_past_the_deadline_within(),
    )
    .await
    .expect("the test ended within its bound");
}

/// The body of [`the_writer_skips_a_middle_message_past_the_deadline`].
async fn the_writer_skips_a_middle_message_past_the_deadline_within() {
    let log = crate::testing::logged();
    let service = open(&texts(300), &["192.0.2.1"]);
    for at_deadline in [true, false] {
        let gate = Arc::new(ConnectionGate::default());
        let streams = Arc::new(Streams::new(
            Arc::clone(&gate),
            Arc::new(Notify::new()),
            crate::tcp::Waits::DEFAULT.write,
        ));
        let (sender, pending) = mpsc::channel::<Outgoing>(100);
        let slot = sender.clone().reserve_owned().await.unwrap();
        let weak = sender.downgrade();
        drop(sender);
        let transfer = begun(&service, &gate).await;
        let deadline = transfer.deadline();
        // Not spawned: the test alone decides when the task of the transfer runs.
        let mut streaming = Box::pin(stream(transfer, slot, Arc::clone(&streams)));
        assert!(poll_once(&mut streaming).await.is_none(), "the task waits");
        assert_eq!(pending.len(), QUEUED_PER_TRANSFER, "8 messages queued");
        let at = match at_deadline {
            true => deadline,
            false => deadline - Duration::from_secs(1),
        };
        tokio::time::advance(at - Instant::now()).await;
        assert_eq!(Instant::now(), at);
        // The writer meets the queue before the task of the transfer runs again.
        let (writer, reader) = writing(pending, &streams);
        let read = tokio::time::timeout(WRITER_BOUND, async {
            taken(&weak).await;
            // A drain before the task of the transfer runs again: where the writer skipped the
            // queue without a reason, the drain would name the cut.
            if at_deadline {
                streams.drain();
            }
            streaming.await;
            drop(writer.await.unwrap());
            reader.await.unwrap()
        })
        .await
        .expect("the transfer, the writer and the reader ended");
        match at_deadline {
            true => {
                assert_eq!(read.len(), 1, "the SERVFAIL alone");
                assert_eq!(
                    read_back(0x7001, &read),
                    Err(TransferError::Rcode(Rcode::SERVFAIL))
                );
            }
            false => assert_eq!(whole(read_back(0x7001, &read)), Ok(records_of(300))),
        }
    }
    assert_eq!(log.cuts(), ["time-limit"]);
    assert_eq!(log.sent(), 1);
}

/// Two transfers share the channel of one connection, the second started 300 seconds after the
/// first. At the deadline of the first, the writer skips the queued messages of the first alone,
/// and writes the 8 of the second. Then the connection drains. The client reads one SERVFAIL of
/// the first, cut as `time-limit`, and the 8 messages of the second and its SERVFAIL, cut as
/// `drain`. So each item carries the deadline of its own transfer.
///
/// Break: the writer reads the latest deadline of the connection, and writes the queued messages
/// of the first transfer too.
#[tokio::test(start_paused = true)]
async fn the_writer_reads_the_deadline_of_each_transfer() {
    tokio::time::timeout(
        WRITER_BOUND,
        the_writer_reads_the_deadline_of_each_transfer_within(),
    )
    .await
    .expect("the test ended within its bound");
}

/// The body of [`the_writer_reads_the_deadline_of_each_transfer`].
async fn the_writer_reads_the_deadline_of_each_transfer_within() {
    let log = crate::testing::logged();
    let service = open(&texts(300), &["192.0.2.1"]);
    let gate = Arc::new(ConnectionGate::default());
    let streams = Arc::new(Streams::new(
        Arc::clone(&gate),
        Arc::new(Notify::new()),
        crate::tcp::Waits::DEFAULT.write,
    ));
    let (sender, pending) = mpsc::channel::<Outgoing>(100);
    let first_slot = sender.clone().reserve_owned().await.unwrap();
    let second_slot = sender.clone().reserve_owned().await.unwrap();
    let weak = sender.downgrade();
    drop(sender);
    let first = begun_as(&service, &gate, 0x7101).await;
    let deadline = first.deadline();
    let mut first = Box::pin(stream(first, first_slot, Arc::clone(&streams)));
    assert!(poll_once(&mut first).await.is_none(), "the first waits");
    tokio::time::advance(Duration::from_secs(300)).await;
    let mut second = Box::pin(stream(
        begun_as(&service, &gate, 0x7102).await,
        second_slot,
        Arc::clone(&streams),
    ));
    assert!(poll_once(&mut second).await.is_none(), "the second waits");
    assert_eq!(pending.len(), 2 * QUEUED_PER_TRANSFER, "8 messages of each");
    assert_eq!(streams.latest(), Some(deadline + Duration::from_secs(300)));
    tokio::time::advance(deadline - Instant::now()).await;
    let (writer, reader) = writing(pending, &streams);
    let read = tokio::time::timeout(WRITER_BOUND, async {
        taken(&weak).await;
        // A drain before the tasks of the transfers run again: the first keeps the reason that
        // the writer gave it, and the second, whose messages the writer wrote, is cut by the drain.
        streams.drain();
        tokio::join!(first, second);
        drop(writer.await.unwrap());
        reader.await.unwrap()
    })
    .await
    .expect("both transfers, the writer and the reader ended");
    assert_eq!(
        read.iter()
            .filter(|message| id_of(message) == 0x7101)
            .count(),
        1,
        "the SERVFAIL of the first alone"
    );
    assert_eq!(
        read_back(0x7101, &read),
        Err(TransferError::Rcode(Rcode::SERVFAIL))
    );
    assert_eq!(
        read.iter()
            .filter(|message| id_of(message) == 0x7102)
            .count(),
        QUEUED_PER_TRANSFER + 1,
        "the 8 messages of the second, then its SERVFAIL"
    );
    assert_eq!(
        read_back(0x7102, &read),
        Err(TransferError::Rcode(Rcode::SERVFAIL))
    );
    let mut cuts = log.cuts();
    cuts.sort();
    assert_eq!(cuts, ["drain", "time-limit"]);
    assert_eq!(log.sent(), 0);
}

/// Poll `future` once, and give its output where it is ready.
async fn poll_once<F: Future + Unpin>(future: &mut F) -> Option<F::Output> {
    std::future::poll_fn(|context| {
        std::task::Poll::Ready(match std::pin::Pin::new(&mut *future).poll(context) {
            std::task::Poll::Ready(output) => Some(output),
            std::task::Poll::Pending => None,
        })
    })
    .await
}

/// The end of a transfer, at its deadline or at a drain, and the take of its last message are one
/// step, in either order. The task of the transfer and the writer are polled by hand. Where the
/// task cancels first, the writer skips the message and the client reads one SERVFAIL. Where the
/// writer takes the message first, the cancel of the task at the deadline fails, and the message
/// goes out whole.
#[tokio::test(start_paused = true)]
async fn the_cancel_and_the_take_are_one_step() {
    let log = crate::testing::logged();
    let service = open(&texts(1), &["192.0.2.1"]);
    for (by_drain, cancel_first) in [(false, true), (false, false), (true, true), (true, false)] {
        let gate = Arc::new(ConnectionGate::default());
        let streams = Arc::new(Streams::new(
            Arc::clone(&gate),
            Arc::new(Notify::new()),
            crate::tcp::Waits::DEFAULT.write,
        ));
        let (sender, pending) = mpsc::channel::<Outgoing>(8);
        let slot = sender.clone().reserve_owned().await.unwrap();
        drop(sender);
        let mut streaming = Box::pin(stream(
            begun(&service, &gate).await,
            slot,
            Arc::clone(&streams),
        ));
        // The task queues the one message of the zone and waits for it to go out.
        assert!(poll_once(&mut streaming).await.is_none());
        // A stream of 16 octets: the write of the message waits for the client.
        let (mut client, server) = tokio::io::duplex(16);
        let writer = |pending| {
            tokio::spawn(write_answers(
                pending,
                server,
                (
                    crate::testing::peer(PEER),
                    Transport::Tcp,
                    crate::tcp::Waits::DEFAULT.write,
                ),
                Arc::clone(&streams),
                Arc::new(AtomicBool::new(false)),
            ))
        };
        // The end of the transfer: its deadline, or a drain of its connection, which cancels its
        // line at once.
        let end = || async {
            match by_drain {
                true => streams.drain(),
                false => tokio::time::advance(Duration::from_secs(600)).await,
            }
        };
        let writing = if cancel_first {
            end().await;
            // The task ends the transfer and queues its terminator.
            assert!(poll_once(&mut streaming).await.is_some(), "the task ended");
            writer(pending)
        } else {
            if !by_drain {
                tokio::time::advance(Duration::from_secs(595)).await;
            }
            let writing = writer(pending);
            // The writer takes the message and waits on the client in its write.
            tokio::task::yield_now().await;
            match by_drain {
                true => streams.drain(),
                false => tokio::time::advance(Duration::from_secs(6)).await,
            }
            // The task tries to cancel, and fails: it waits for the write.
            assert!(poll_once(&mut streaming).await.is_none(), "the task waits");
            writing
        };
        let reading = tokio::spawn(async move { until_closed(&mut client).await });
        if !cancel_first {
            streaming.await;
        }
        drop(writing.await.unwrap());
        let read = reading.await.unwrap();
        match cancel_first {
            true => assert_eq!(
                read_back(0x7001, &read),
                Err(TransferError::Rcode(Rcode::SERVFAIL)),
                "drain {by_drain}"
            ),
            false => {
                assert_eq!(whole(read_back(0x7001, &read)), Ok(records_of(1)));
                // No terminator after the closing SOA.
                assert_eq!(
                    read.iter()
                        .filter(|message| id_of(message) == 0x7001)
                        .count(),
                    1
                );
            }
        }
    }
    assert_eq!(log.cuts(), ["time-limit", "drain"]);
    assert_eq!(log.sent(), 2);
}

/// A transfer to a peer that reads one message every 3 seconds takes about 36 seconds, past the
/// idle timeout of 10, and reads back whole. Once it ended, the connection is quiet, and the idle
/// timer closes it 10 seconds later, counted once.
#[test]
fn a_transfer_of_thirty_seconds_outlives_the_idle_timeout() {
    let tally = tallied(true, async {
        let (mut client, task) = connected(open(&texts(180), &["192.0.2.1"]), 1024);
        let started = Instant::now();
        write_message(&mut client, &asked(0x0C01, RecordType::AXFR))
            .await
            .unwrap();
        let mut read = Vec::new();
        let ended = loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            read.push(read_message(&mut client).await.unwrap());
            match read_back(0x0C01, &read) {
                Err(TransferError::Unfinished) => {}
                ended => break ended,
            }
        };
        assert_eq!(whole(ended), Ok(records_of(180)));
        assert!(
            started.elapsed() > Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
        let quiet = Instant::now();
        assert!(until_closed(&mut client).await.is_empty());
        let waited = quiet.elapsed();
        assert!(
            waited >= Duration::from_secs(10) && waited < Duration::from_secs(11),
            "closed {waited:?} after the transfer"
        );
        task.await.unwrap();
    });
    assert_eq!(
        tally.of(pipeline::telemetry::TCP_TIMEOUTS, "kind", "idle"),
        1
    );
}

/// One octet of the length of a query arrives during a transfer, the transfer then ends, which
/// wakes the reader, and the rest of the query comes 2 seconds later. The query is read whole.
#[tokio::test(start_paused = true)]
async fn a_length_split_across_a_wake_is_read_whole() {
    use tokio::io::AsyncWriteExt;
    for split in [true, false] {
        // A small stream, so the transfer waits for the client to read it.
        let (mut client, task) = connected(open(&texts(60), &["192.0.2.1"]), 1024);
        write_message(&mut client, &asked(0x0D01, RecordType::AXFR))
            .await
            .unwrap();
        let mut read = vec![read_message(&mut client).await.unwrap()];
        let framed = crate::tcp::frame(asked(0x0D02, RecordType::A)).unwrap();
        let at = if split { 1 } else { 0 };
        client.write_all(&framed[..at]).await.unwrap();
        // The reader takes the octet before the transfer ends.
        tokio::time::sleep(Duration::from_millis(1)).await;
        while read_back(0x0D01, &read).is_err() {
            read.push(read_message(&mut client).await.unwrap());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        client.write_all(&framed[at..]).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(30), read_message(&mut client))
            .await
            .expect("an answer")
            .expect("the connection is open");
        assert_eq!(id_of(&answer), 0x0D02, "split {split}");
        drop(client);
        task.await.unwrap();
    }
}

/// A client that closes its half of the stream after an AXFR and a slow query still reads both
/// answers, and the connection then closes. The control keeps its half open.
#[tokio::test]
async fn a_half_close_drains_a_transfer_and_a_query() {
    use tokio::io::AsyncWriteExt;
    let upstream = crate::testing::slow_upstream(Duration::from_millis(600)).await;
    for half_close in [true, false] {
        let service = opened(
            crate::testing::forwarding(upstream, Duration::from_secs(3)),
            &texts(60),
            &["192.0.2.1"],
        );
        let (mut client, task) = connected(service, 64 * 1024);
        write_message(&mut client, &asked(0x0E01, RecordType::AXFR))
            .await
            .unwrap();
        write_message(&mut client, &question(0x0E02, SLOW, RecordType::A))
            .await
            .unwrap();
        if half_close {
            client.shutdown().await.unwrap();
        }
        let mut read: Vec<Vec<u8>> = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !(read.iter().any(|message| id_of(message) == 0x0E02)
                && read_back(0x0E01, &read).is_ok())
            {
                match read_message(&mut client).await {
                    Ok(message) => read.push(message),
                    Err(_) => break,
                }
            }
        })
        .await
        .expect("both answers in time");
        assert_eq!(
            whole(read_back(0x0E01, &read)),
            Ok(records_of(60)),
            "half-close {half_close}"
        );
        let answer = read
            .iter()
            .find(|message| id_of(message) == 0x0E02)
            .expect("the query's answer");
        let answer = Message::parse(answer).unwrap();
        assert_eq!((answer.rcode(), answer.answers.len()), (Rcode::NOERROR, 1));
        if half_close {
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("the drained connection closed")
                .unwrap();
        } else {
            drop(client);
            task.await.unwrap();
        }
    }
}

/// A peer that resets its connection while a slow query runs cancels it at once: the connection
/// ends long before the upstream answers.
#[tokio::test]
async fn a_reset_cancels_a_query_in_flight() {
    let upstream = crate::testing::slow_upstream(Duration::from_secs(2)).await;
    let service = crate::testing::forwarding(upstream, Duration::from_secs(5));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, peer) = listener.accept().await.unwrap();
    let task = tokio::spawn(serve_connection(
        server,
        pipeline::PeerAddress::new(peer).unwrap(),
        "127.0.0.1:53".parse().unwrap(),
        service,
        1232,
        plain(crate::tcp::Waits::DEFAULT),
        Relayed::default(),
    ));
    write_message(&mut client, &question(0x0F01, SLOW, RecordType::A))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    socket2::SockRef::from(&client)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(client);
    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the connection ended")
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(1000),
        "{:?}",
        started.elapsed()
    );
}

/// A peer that goes away while a transfer waits on its full stream fails the next write, and
/// that ends the connection at once: the transfer is cut, and the slow query on the same
/// connection is cancelled rather than waited for.
#[test]
fn a_failed_write_ends_the_connection_at_once() {
    let tally = tallied(false, async {
        let log = crate::testing::logged();
        let upstream = crate::testing::slow_upstream(Duration::from_millis(600)).await;
        let service = opened(
            crate::testing::forwarding(upstream, Duration::from_secs(3)),
            &texts(300),
            &["192.0.2.1"],
        );
        let (mut client, task) = connected(service, 1024);
        write_message(&mut client, &asked(0x1001, RecordType::AXFR))
            .await
            .unwrap();
        write_message(&mut client, &question(0x1002, SLOW, RecordType::A))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(client);
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the connection ended")
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(log.cuts(), ["peer-closed"]);
    });
    assert_eq!(
        tally.of(pipeline::telemetry::TRANSFERS, "outcome", "cut"),
        1
    );
}

/// A half-closed connection waits for its answers within a hard bound: a task that never ends
/// is given up 10 minutes and the write timeout after the end of file. The control, a task that
/// ends after 5 seconds, ends the wait then. A transfer that started later moves the bound to its
/// own deadline.
#[tokio::test(start_paused = true)]
async fn a_half_close_drains_within_a_hard_bound() {
    for (lasts, ends_after) in [
        (None, Duration::from_secs(610)),
        (Some(Duration::from_secs(5)), Duration::from_secs(5)),
    ] {
        let streams = Streams::new(
            Arc::new(ConnectionGate::default()),
            Arc::new(Notify::new()),
            crate::tcp::Waits::DEFAULT.write,
        );
        let mut queries = tokio::task::JoinSet::new();
        queries.spawn(async move {
            match lasts {
                Some(lasts) => tokio::time::sleep(lasts).await,
                None => std::future::pending::<()>().await,
            }
        });
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(3600),
            crate::tcp::drain_half_closed(
                &mut queries,
                &Notify::new(),
                &streams,
                crate::tcp::Waits::DEFAULT.write,
            ),
        )
        .await
        .expect("the wait ended by its bound");
        assert_eq!(started.elapsed(), ends_after);
    }

    let streams = Streams::new(
        Arc::new(ConnectionGate::default()),
        Arc::new(Notify::new()),
        crate::tcp::Waits::DEFAULT.write,
    );
    streams.started(Instant::now() + Duration::from_secs(700));
    let mut queries = tokio::task::JoinSet::new();
    queries.spawn(std::future::pending::<()>());
    let started = Instant::now();
    crate::tcp::drain_half_closed(
        &mut queries,
        &Notify::new(),
        &streams,
        crate::tcp::Waits::DEFAULT.write,
    )
    .await;
    assert_eq!(started.elapsed(), Duration::from_secs(710));
}

/// A half-closed connection whose writer holds 99 answers for a client that reads one message
/// every 9 seconds closes by its absolute bound, 610 seconds after the end of file: the writer
/// gets no write timeout of its own past it. The control, a client that reads at once, gets every
/// answer.
#[tokio::test(start_paused = true)]
async fn a_half_closed_connection_with_a_slow_writer_closes_by_its_bound() {
    use tokio::io::AsyncWriteExt;
    for slow in [true, false] {
        let (mut client, task) = connected(open(&texts(1), &["192.0.2.1"]), 16);
        for id in 0..99 {
            write_message(&mut client, &asked(0x1800 + id, RecordType::A))
                .await
                .unwrap();
        }
        client.shutdown().await.unwrap();
        let closed = Instant::now();
        let mut answers = 0;
        loop {
            if slow {
                tokio::time::sleep(Duration::from_secs(9)).await;
            }
            if read_message(&mut client).await.is_err() {
                break;
            }
            answers += 1;
        }
        task.await.unwrap();
        let took = closed.elapsed();
        match slow {
            true => {
                assert!(answers < 99, "{answers} answers");
                assert!(
                    took <= Duration::from_secs(620),
                    "closed {took:?} after the end of file"
                );
            }
            false => assert_eq!(answers, 99),
        }
    }
}

/// Read the messages of the transfer `id` as a client that reads one message every `pace` until
/// `slow_until`, and at once after it, until the transfer ends or the connection closes. Each
/// message comes with the moment it was read.
pub(super) async fn paced(
    client: &mut (impl AsyncRead + Unpin),
    id: u16,
    pace: Duration,
    slow_until: Instant,
) -> (Vec<(Instant, Vec<u8>)>, Result<Transferred, TransferError>) {
    let mut read: Vec<(Instant, Vec<u8>)> = Vec::new();
    loop {
        if Instant::now() < slow_until {
            tokio::time::sleep(pace).await;
        }
        let Ok(message) = read_message(client).await else {
            let messages: Vec<Vec<u8>> = read.iter().map(|(_, message)| message.clone()).collect();
            return (read, read_back(id, &messages));
        };
        read.push((Instant::now(), message));
        let messages: Vec<Vec<u8>> = read.iter().map(|(_, message)| message.clone()).collect();
        match read_back(id, &messages) {
            Err(TransferError::Unfinished) => {}
            ended => return (read, ended),
        }
    }
}

/// A client that reads one message every 9 seconds keeps the queue of its transfer full. At the
/// deadline of 10 minutes the queued messages are skipped: at most the one in its write still
/// arrives, then one SERVFAIL with the question, and the connection answers the next query. The
/// control, a zone that fits in the time, reads back whole.
#[tokio::test(start_paused = true)]
async fn a_transfer_at_its_deadline_with_a_full_queue_ends_with_one_servfail() {
    let log = crate::testing::logged();
    for (count, cut) in [(1_600, true), (200, false)] {
        let (mut client, task) = connected(open(&texts(count), &["192.0.2.1"]), 1024);
        let started = Instant::now();
        write_message(&mut client, &asked(0x1101, RecordType::AXFR))
            .await
            .unwrap();
        let deadline = started + Duration::from_secs(600);
        let (read, ended) = paced(&mut client, 0x1101, Duration::from_secs(9), deadline).await;
        if !cut {
            assert_eq!(whole(ended), Ok(records_of(count)));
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
        let question = Message::parse(&read[read.len() - 1].1).unwrap();
        assert_eq!(question.questions[0].qtype, RecordType::AXFR);
        write_message(&mut client, &asked(0x1102, RecordType::A))
            .await
            .unwrap();
        assert_eq!(id_of(&read_message(&mut client).await.unwrap()), 0x1102);
        drop(client);
        task.await.unwrap();
    }
    assert_eq!(log.cuts(), ["time-limit"]);
}

/// Two transfers to a peer that reads nothing: the third of that address is busy. Ten seconds
/// later the write timeout closes both connections, the places and the gauge come back, and a
/// fourth transfer reads back whole.
#[test]
fn a_peer_that_stops_reading_is_closed_with_its_places_back() {
    let tally = tallied(true, async {
        let log = crate::testing::logged();
        let service = open(&texts(300), &["192.0.2.1"]);
        let mut stalled = Vec::new();
        for id in [0x1201, 0x1202] {
            let (mut client, task) = connected(service.clone(), 1024);
            write_message(&mut client, &asked(id, RecordType::AXFR))
                .await
                .unwrap();
            stalled.push((client, task));
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        let (mut third, _third) = connected(service.clone(), 64 * 1024);
        write_message(&mut third, &asked(0x1203, RecordType::AXFR))
            .await
            .unwrap();
        let busy = read_message(&mut third).await.unwrap();
        let busy = Message::parse(&busy).unwrap();
        assert_eq!(busy.rcode(), Rcode::SERVFAIL, "two places for one address");

        let started = Instant::now();
        let mut clients = Vec::new();
        for (client, task) in stalled {
            tokio::time::timeout(Duration::from_secs(30), task)
                .await
                .expect("the stalled connection closed")
                .unwrap();
            clients.push(client);
        }
        assert!(
            started.elapsed() <= crate::tcp::Waits::DEFAULT.write,
            "{:?}",
            started.elapsed()
        );
        assert_eq!(log.cuts(), ["peer-stopped-reading", "peer-stopped-reading"]);

        let (mut fourth, _fourth) = connected(service, 64 * 1024);
        write_message(&mut fourth, &asked(0x1204, RecordType::AXFR))
            .await
            .unwrap();
        let mut read = Vec::new();
        while read_back(0x1204, &read) == Err(TransferError::Unfinished) {
            read.push(read_message(&mut fourth).await.unwrap());
        }
        assert_eq!(whole(read_back(0x1204, &read)), Ok(records_of(300)));
        drop(clients);
    });
    assert_eq!(
        tally.of(pipeline::telemetry::TCP_TIMEOUTS, "kind", "write"),
        2
    );
    assert_eq!(
        tally.unlabelled_gauge(pipeline::telemetry::TRANSFERS_IN_FLIGHT),
        0.0
    );
}

/// The last message of a transfer waits behind 80 answers to a client that reads one message every
/// 9 seconds. Until the writer takes it, the deadline cuts the transfer, and so does a drain: it
/// never counts as sent. The control, with 10 answers ahead, is sent.
#[tokio::test(start_paused = true)]
async fn the_last_message_is_cut_while_it_waits_behind_other_answers() {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Case {
        Deadline,
        Drain,
        Control,
    }
    for case in [Case::Deadline, Case::Drain, Case::Control] {
        let log = crate::testing::logged();
        let service = open(&texts(1), &["192.0.2.1"]);
        let (mut client, task) = connected(service.clone(), 16);
        write_message(&mut client, &asked(0x1300, RecordType::A))
            .await
            .unwrap();
        assert_eq!(id_of(&read_message(&mut client).await.unwrap()), 0x1300);
        let ahead = if case == Case::Control { 10 } else { 80 };
        for id in 0..ahead {
            write_message(&mut client, &asked(0x1400 + id, RecordType::A))
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        write_message(&mut client, &asked(0x1301, RecordType::AXFR))
            .await
            .unwrap();
        let mut read: Vec<Vec<u8>> = Vec::new();
        if case == Case::Drain {
            // Two answers go out, then a revision lists the peer as a load balancer, and the
            // next query meets the closed gate. The client then reads as fast as it can.
            for _ in 0..2 {
                tokio::time::sleep(Duration::from_secs(9)).await;
                read.push(read_message(&mut client).await.unwrap());
            }
            let mut settings = service.settings();
            settings.proxy_protocol_from = vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()];
            service.reload(tadoru_core::Revision::new(3), settings);
            write_message(&mut client, &asked(0x1302, RecordType::A))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            read.extend(until_closed(&mut client).await);
        } else {
            loop {
                tokio::time::sleep(Duration::from_secs(9)).await;
                let Ok(message) = read_message(&mut client).await else {
                    break;
                };
                read.push(message);
                if read_back(0x1301, &read) != Err(TransferError::Unfinished) {
                    break;
                }
            }
        }
        let ended = read_back(0x1301, &read);
        match case {
            Case::Control => {
                assert_eq!(whole(ended), Ok(records_of(1)));
                assert_eq!(log.sent(), 1);
            }
            Case::Deadline | Case::Drain => {
                assert!(
                    matches!(
                        ended,
                        Err(TransferError::Rcode(Rcode::SERVFAIL) | TransferError::Unfinished)
                    ),
                    "{case:?}: {ended:?}"
                );
                assert_eq!(log.sent(), 0, "{case:?}");
                let reason = if case == Case::Deadline {
                    "time-limit"
                } else {
                    "drain"
                };
                assert_eq!(log.cuts(), [reason], "{case:?}");
            }
        }
        drop(client);
        task.abort();
        let _ = task.await;
    }
}

/// A drain set before a transfer waits is seen by the wait.
#[tokio::test(start_paused = true)]
async fn a_drain_set_before_the_wait_is_seen() {
    let streams = Streams::new(
        Arc::new(ConnectionGate::default()),
        Arc::new(Notify::new()),
        crate::tcp::Waits::DEFAULT.write,
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), streams.drained())
            .await
            .is_err(),
        "no drain, no end"
    );
    streams.drain();
    tokio::time::timeout(Duration::ZERO, streams.drained())
        .await
        .expect("the drain was kept");
}

/// A connection of DNS over TLS whose profile carries no facts of a TLS session refuses a transfer
/// with Extended DNS Error 18, and the connection answers the next query. The control, plain TCP,
/// streams the zone.
#[tokio::test(start_paused = true)]
async fn dns_over_tls_refuses_a_transfer_and_goes_on() {
    for transport in [Transport::Tls, Transport::Tcp] {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let profile = crate::tcp::Profile {
            transport,
            waits: crate::tcp::Waits {
                idle: Duration::from_secs(30),
                ..crate::tcp::Waits::DEFAULT
            },
            close: |stream: DuplexStream| async move { drop(stream) },
            session: None,
        };
        let task = tokio::spawn(serve_connection(
            server,
            crate::testing::peer(PEER),
            "192.0.2.53:853".parse().unwrap(),
            open(&texts(20), &["192.0.2.1"]),
            1232,
            profile,
            Relayed::default(),
        ));
        // With an OPT record, so a refusal can carry its Extended DNS Error.
        let mut query = asked(0x1501, RecordType::AXFR);
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        write_message(&mut client, &query).await.unwrap();
        let mut read = vec![read_message(&mut client).await.unwrap()];
        if transport == Transport::Tls {
            let refused = Message::parse(&read[0]).unwrap();
            assert_eq!(refused.rcode(), Rcode::REFUSED);
            let codes: Vec<u16> = refused
                .edns
                .as_ref()
                .map(|edns| {
                    edns.extended_errors()
                        .filter_map(Result::ok)
                        .map(|error| error.code().value())
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(codes, [18]);
        } else {
            while read_back(0x1501, &read) == Err(TransferError::Unfinished) {
                read.push(read_message(&mut client).await.unwrap());
            }
            assert_eq!(whole(read_back(0x1501, &read)), Ok(records_of(20)));
        }
        write_message(&mut client, &asked(0x1502, RecordType::A))
            .await
            .unwrap();
        assert_eq!(id_of(&read_message(&mut client).await.unwrap()), 0x1502);
        drop(client);
        task.await.unwrap();
    }
}

/// A transfer that ended early at its deadline, and waits for a slot for its terminator when the
/// connection ends, keeps its own reason: `time-limit`. The control, a transfer that the connection
/// ends while it still streams, takes the reason of the connection.
#[tokio::test(start_paused = true)]
async fn a_cut_keeps_its_own_reason_when_the_connection_ends_first() {
    let log = crate::testing::logged();
    let service = open(&texts(300), &["192.0.2.1"]);
    for late in [true, false] {
        let gate = Arc::new(ConnectionGate::default());
        let streams = Arc::new(Streams::new(
            Arc::clone(&gate),
            Arc::new(Notify::new()),
            crate::tcp::Waits::DEFAULT.write,
        ));
        // A channel of 8 that nobody reads: the transfer fills it, and its terminator finds no
        // slot.
        let (sender, pending) = mpsc::channel::<Outgoing>(QUEUED_PER_TRANSFER);
        let slot = sender.clone().reserve_owned().await.unwrap();
        drop(sender);
        let streaming = tokio::spawn(stream(
            begun(&service, &gate).await,
            slot,
            Arc::clone(&streams),
        ));
        tokio::time::sleep(Duration::from_millis(1)).await;
        if late {
            // Past the deadline, the transfer waits up to the write timeout for a slot.
            tokio::time::sleep(Duration::from_secs(605)).await;
        }
        // The writer of the connection timed out, and the connection cancels its tasks.
        streams.end_as(CutReason::PeerStoppedReading);
        streaming.abort();
        let _ = streaming.await;
        drop(pending);
    }
    assert_eq!(log.cuts(), ["time-limit", "peer-stopped-reading"]);
}

/// A drain cancels the line of each transfer of its connection by the compare and swap of the take.
/// So a writer whose check of the drain passed, and whose take comes after the drain, still loses.
/// The control: a take before the drain wins, and the drain leaves the line to the writer.
#[test]
fn a_drain_between_the_check_and_the_take_wins() {
    for drain_first in [true, false] {
        let streams = Streams::new(
            Arc::new(ConnectionGate::default()),
            Arc::new(Notify::new()),
            crate::tcp::Waits::DEFAULT.write,
        );
        let line = Arc::new(Line::default());
        streams.watch(&line);
        if drain_first {
            streams.drain();
            assert!(!line.take(), "the drain won");
            assert_eq!(line.cancelled(), Some(CutReason::Drain));
        } else {
            assert!(line.take(), "the take won");
            streams.drain();
            assert_eq!(line.cancelled(), None);
        }
    }
}

/// A transfer keeps the reason of the first cancel of its line. The writer meets the last message
/// past the deadline and cancels it, a drain follows, and only then the task runs: the cut is
/// `time-limit`. The control, a drain first, is `drain`.
#[tokio::test(start_paused = true)]
async fn a_cut_keeps_the_reason_of_its_first_cancel() {
    let log = crate::testing::logged();
    let service = open(&texts(1), &["192.0.2.1"]);
    for deadline_first in [true, false] {
        let gate = Arc::new(ConnectionGate::default());
        let streams = Arc::new(Streams::new(
            Arc::clone(&gate),
            Arc::new(Notify::new()),
            crate::tcp::Waits::DEFAULT.write,
        ));
        let (sender, pending) = mpsc::channel::<Outgoing>(8);
        let slot = sender.clone().reserve_owned().await.unwrap();
        drop(sender);
        let mut streaming = Box::pin(stream(
            begun(&service, &gate).await,
            slot,
            Arc::clone(&streams),
        ));
        assert!(poll_once(&mut streaming).await.is_none());
        if !deadline_first {
            streams.drain();
        }
        tokio::time::advance(Duration::from_secs(600)).await;
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let writing = tokio::spawn(write_answers(
            pending,
            server,
            (
                crate::testing::peer(PEER),
                Transport::Tcp,
                crate::tcp::Waits::DEFAULT.write,
            ),
            Arc::clone(&streams),
            Arc::new(AtomicBool::new(false)),
        ));
        // The writer meets the last message and skips it.
        tokio::task::yield_now().await;
        if deadline_first {
            streams.drain();
        }
        streaming.await;
        drop(writing.await.unwrap());
        assert_eq!(
            read_back(0x7001, &until_closed(&mut client).await),
            Err(TransferError::Rcode(Rcode::SERVFAIL))
        );
    }
    assert_eq!(log.cuts(), ["time-limit", "drain"]);
}

/// Where the reader of a connection waits when a revision withdraws the trust in its relay.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Waits {
    /// For the length of the next query.
    Length,
    /// For a slot of the channel, which answers to a client that reads nothing fill.
    Slot,
    /// For the rest of a body, of which half arrived.
    Body,
    /// For nothing: the client closed its half right after its query, before the transfer
    /// counted itself.
    HalfClose,
}

/// A revision that withdraws the trust in the load balancer of a connection ends its transfer
/// within the write timeout, with one SERVFAIL, wherever its reader waits, and gives its place
/// back. Each case has a control with no revision, whose transfer reads back whole.
#[test]
fn a_withdrawn_relay_ends_the_transfer_whatever_the_reader_waits_on() {
    use tokio::io::AsyncWriteExt;
    let mut cuts = 0;
    let tally = tallied(true, async {
        let log = crate::testing::logged();
        let mut client_number = 0;
        for waits in [Waits::Length, Waits::Slot, Waits::Body, Waits::HalfClose] {
            for withdraw in [true, false] {
                // Each case has a client of its own, inside the starts of one address.
                client_number += 1;
                let claimed: std::net::IpAddr =
                    format!("203.0.113.{client_number}").parse().unwrap();
                let service = open(&texts(300), &["203.0.113.0/24"]);
                let mut settings = service.settings();
                settings.proxy_protocol_from = vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()];
                service.reload(tadoru_core::Revision::new(2), settings);
                let (client, server) = tokio::io::duplex(1024);
                let task = tokio::spawn(serve_connection(
                    server,
                    crate::testing::peer(PEER),
                    "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
                    service.clone(),
                    1232,
                    plain(crate::tcp::Waits::DEFAULT),
                    Relayed {
                        proxy_header: true,
                        client_address: Some(std::net::SocketAddr::new(claimed, 4000)),
                    },
                ));
                let (mut reading, writing) = tokio::io::split(client);
                let mut writing = Some(writing);
                write_message(writing.as_mut().unwrap(), &asked(0x1601, RecordType::AXFR))
                    .await
                    .unwrap();
                let mut read: Vec<Vec<u8>> = Vec::new();
                let rest = crate::tcp::frame(asked(0x1602, RecordType::A)).unwrap();
                let mut asking = None;
                match waits {
                    Waits::Length => {}
                    // Answers to 120 queries fill the channel of 100 while the client reads
                    // nothing, so the reader waits for a slot. The queries go from a task of
                    // their own, because the stream fills both ways. Once a slot frees, the
                    // query that waited for it meets the trust check of `handle` too, so this
                    // case holds the bound of the cut more than the watcher.
                    Waits::Slot => {
                        // The transfer queues its 8 first, so they wait ahead of the answers.
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        let mut writing = writing.take().unwrap();
                        asking = Some(tokio::spawn(async move {
                            for id in 0..120 {
                                if write_message(&mut writing, &asked(0x1700 + id, RecordType::A))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            writing
                        }));
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Waits::Body => {
                        read.push(read_message(&mut reading).await.unwrap());
                        let writing = writing.as_mut().unwrap();
                        writing.write_all(&rest[..10]).await.unwrap();
                    }
                    Waits::HalfClose => writing.as_mut().unwrap().shutdown().await.unwrap(),
                }
                if waits != Waits::Slot && read.is_empty() {
                    read.push(read_message(&mut reading).await.unwrap());
                }
                let revised = Instant::now();
                if withdraw {
                    let mut settings = service.settings();
                    settings.proxy_protocol_from = Vec::new();
                    service.reload(tadoru_core::Revision::new(3), settings);
                }
                if waits == Waits::Slot {
                    // The client reads nothing for 3 seconds, so the reader keeps waiting.
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                let mut ended_at = revised;
                loop {
                    if waits != Waits::Slot {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    if waits == Waits::Body && !withdraw && read.len() == 3 {
                        let writing = writing.as_mut().unwrap();
                        writing.write_all(&rest[10..]).await.unwrap();
                    }
                    let Ok(message) = read_message(&mut reading).await else {
                        break;
                    };
                    read.push(message);
                    ended_at = Instant::now();
                    if read_back(0x1601, &read) != Err(TransferError::Unfinished) {
                        break;
                    }
                }
                let ended = read_back(0x1601, &read);
                if withdraw {
                    assert_eq!(
                        ended,
                        Err(TransferError::Rcode(Rcode::SERVFAIL)),
                        "{waits:?}"
                    );
                    assert!(
                        ended_at - revised <= crate::tcp::Waits::DEFAULT.write,
                        "{waits:?}: ended {:?} after the revision",
                        ended_at - revised
                    );
                    if waits == Waits::Slot {
                        // Cut while the client read nothing: what it then reads of the transfer
                        // is at most the message in its write, before the terminator.
                        let sent = read
                            .iter()
                            .filter(|message| id_of(message) == 0x1601)
                            .count();
                        assert!(
                            sent <= 3,
                            "{sent} messages of the transfer, the terminator included"
                        );
                    }
                    cuts += 1;
                } else {
                    assert_eq!(whole(ended), Ok(records_of(300)), "{waits:?}");
                }
                if let Some(asking) = asking {
                    asking.abort();
                    let _ = asking.await;
                }
                drop((reading, writing));
                tokio::time::timeout(Duration::from_secs(60), task)
                    .await
                    .expect("the connection ended")
                    .unwrap();
            }
        }
        assert_eq!(log.cuts(), ["drain"; 4]);
        assert_eq!(log.sent(), 4);
    });
    assert_eq!(cuts, 4);
    assert_eq!(
        tally.of(pipeline::telemetry::TRANSFERS, "outcome", "cut"),
        4
    );
    assert_eq!(
        tally.unlabelled_gauge(pipeline::telemetry::TRANSFERS_IN_FLIGHT),
        0.0
    );
}

/// A gate that drains during a half-close keeps the bound of the half-close where that comes
/// first, so a query admitted with a later deadline does not extend it. The control, a drain
/// with no half-close, keeps the bound of its gate.
#[test]
fn a_drain_during_a_half_close_keeps_the_half_close_bound() {
    let now = Instant::now();
    let latest = Some(now + Duration::from_secs(3600));
    let half_closed = now + Duration::from_secs(610);
    assert_eq!(
        crate::tcp::drain_bound(
            latest,
            now,
            Some(half_closed),
            crate::tcp::Waits::DEFAULT.write
        ),
        half_closed
    );
    assert_eq!(
        crate::tcp::drain_bound(latest, now, None, crate::tcp::Waits::DEFAULT.write),
        now + Duration::from_secs(3610)
    );
    // A gate bound that comes first stays.
    let soon = Some(now + Duration::from_secs(5));
    assert_eq!(
        crate::tcp::drain_bound(
            soon,
            now,
            Some(half_closed),
            crate::tcp::Waits::DEFAULT.write
        ),
        now + Duration::from_secs(15)
    );
}

/// The three places of a drain take the write wait of their connection, not the default:
/// the bound of a gate is the latest admitted deadline plus that wait, a
/// half-close drains for its allowance plus that wait, and a terminator with no slot gives up at
/// that wait. Three seconds here, where the default is 10.
#[tokio::test(start_paused = true)]
async fn the_drains_and_the_terminator_take_the_write_wait_of_the_connection() {
    let write = Duration::from_secs(3);
    let now = Instant::now();
    let latest = Some(now + Duration::from_secs(5));
    assert_eq!(
        crate::tcp::drain_bound(latest, now, None, write),
        now + Duration::from_secs(8)
    );

    let streams = Streams::new(
        Arc::new(ConnectionGate::default()),
        Arc::new(Notify::new()),
        write,
    );
    let mut queries = tokio::task::JoinSet::new();
    queries.spawn(std::future::pending::<()>());
    let started = Instant::now();
    crate::tcp::drain_half_closed(&mut queries, &Notify::new(), &streams, write).await;
    assert_eq!(started.elapsed(), Duration::from_secs(603));

    let service = open(&texts(1), &["192.0.2.1"]);
    let gate = Arc::new(ConnectionGate::default());
    let closing = Arc::new(Notify::new());
    let streams = Streams::new(Arc::clone(&gate), Arc::clone(&closing), write);
    let transfer = begun(&service, &gate).await;
    let (sender, mut pending) = mpsc::channel::<Outgoing>(1);
    sender
        .send(Outgoing::answer(vec![0; 12], false))
        .await
        .unwrap();
    let started = Instant::now();
    terminate(&transfer, None, Some(sender), &streams).await;
    assert_eq!(started.elapsed(), write, "the terminator waited for a slot");
    assert!(gate.is_draining(), "no slot, so the connection closes");
    drop(pending.recv().await.unwrap());
    drop(transfer);
}

/// The listener of [`crate::tcp::serve_bound`], which the binary runs for plain TCP, streams a
/// transfer that the rules allow, from 127.0.0.1, whole. A client that no rule names, 127.0.0.2,
/// gets REFUSED with Extended DNS Error 18 and no record, and its connection answers the next
/// query. Break: the listener calls `handle` in place of `handle_stream`, and the first half gets
/// REFUSED too.
#[tokio::test]
async fn the_listener_of_the_binary_streams_a_transfer_that_the_rules_allow() {
    let service = open(&texts(20), &["127.0.0.1"]);
    // With an OPT record, so a refusal can carry its Extended DNS Error.
    let mut query = asked(0x1601, RecordType::AXFR);
    query[11] = 1;
    query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);

    let bound = crate::tcp::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let serving = tokio::spawn(crate::tcp::serve_bound(
        bound,
        service,
        1232,
        crate::testing::live_waits(crate::tcp::Waits::DEFAULT),
    ));

    let mut allowed = tokio::net::TcpStream::connect(address).await.unwrap();
    write_message(&mut allowed, &query).await.unwrap();
    let mut read = vec![read_message(&mut allowed).await.unwrap()];
    while read_back(0x1601, &read) == Err(TransferError::Unfinished) {
        read.push(read_message(&mut allowed).await.unwrap());
    }
    assert_eq!(whole(read_back(0x1601, &read)), Ok(records_of(20)));

    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut stranger = socket.connect(address).await.unwrap();
    write_message(&mut stranger, &query).await.unwrap();
    let refused = read_message(&mut stranger).await.unwrap();
    let refused = Message::parse(&refused).unwrap();
    assert_eq!(refused.id, 0x1601);
    assert_eq!(refused.rcode(), Rcode::REFUSED);
    assert!(refused.answers.is_empty(), "a record of the zone");
    let codes: Vec<u16> = refused
        .edns
        .as_ref()
        .map(|edns| {
            edns.extended_errors()
                .filter_map(Result::ok)
                .map(|error| error.code().value())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(codes, [18]);
    // The connection answers the next query.
    write_message(&mut stranger, &asked(0x1602, RecordType::A))
        .await
        .unwrap();
    let answer = read_message(&mut stranger).await.unwrap();
    let answer = Message::parse(&answer).unwrap();
    assert_eq!((answer.id, answer.rcode()), (0x1602, Rcode::NOERROR));
    serving.abort();
}

/// How the writer meets the last message of a transfer whose task the connection cancels, in
/// [`the_write_of_the_last_message_decides_a_cancelled_transfer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Meets {
    /// The writer takes the message and writes it, and then the task drops.
    WrittenFirst,
    /// The writer takes the message, the task drops, and then the writer writes it.
    WrittenAfter,
    /// The writer takes the message, the connection ends for this reason, the task drops, and the
    /// writer drops the message unwritten.
    Dropped(CutReason),
    /// The task drops before the writer takes the message.
    DroppedFirst,
}

/// A task of a transfer that the connection cancels, as a reset after the closing SOA does, and
/// the writer, both driven by hand in each order. Where the writer took the last message, its
/// write decides: a message written before the drop of the task, or after it, ends the transfer
/// as sent. A message that drops unwritten ends it as cut, with the reason of the connection. A
/// drop before the take cuts it as `peer-closed`, and the writer then skips the message. Each case
/// logs one line, counts one outcome, and gives back the place of its client: no place while the
/// write goes on after the drop is given back early.
///
/// Breaks: the drop of the task names it cut where the word of the write came; or where the write
/// still goes on; the drop of an orphan ends it as sent; or with the reason `peer-closed` that
/// it did not read from the connection.
#[test]
fn the_write_of_the_last_message_decides_a_cancelled_transfer() {
    for meets in [
        Meets::WrittenFirst,
        Meets::WrittenAfter,
        Meets::Dropped(CutReason::PeerClosed),
        Meets::Dropped(CutReason::PeerStoppedReading),
        Meets::DroppedFirst,
    ] {
        let tally = tallied(true, async {
            let log = crate::testing::logged();
            let service = open(&texts(1), &["192.0.2.1"]);
            let client: std::net::IpAddr = "192.0.2.1".parse().unwrap();
            let gate = Arc::new(ConnectionGate::default());
            let streams = Arc::new(Streams::new(
                Arc::clone(&gate),
                Arc::new(Notify::new()),
                crate::tcp::Waits::DEFAULT.write,
            ));
            let (sender, mut pending) = mpsc::channel::<Outgoing>(8);
            let slot = sender.clone().reserve_owned().await.unwrap();
            drop(sender);
            let mut streaming = Box::pin(stream(
                begun(&service, &gate).await,
                slot,
                Arc::clone(&streams),
            ));
            // The task queues the one message of the zone and waits for its write.
            assert!(poll_once(&mut streaming).await.is_none(), "{meets:?}");
            let mut item = pending.try_recv().expect("the message is queued");
            let queued = item.transfer.as_mut().expect("a message of the transfer");
            match meets {
                Meets::WrittenFirst => {
                    assert!(queued.take(), "{meets:?}");
                    queued.written();
                    drop(streaming);
                }
                Meets::WrittenAfter => {
                    assert!(queued.take(), "{meets:?}");
                    drop(streaming);
                    // The write goes on: the transfer has not ended, and holds its place.
                    assert_eq!((log.sent(), log.cuts().len()), (0, 0), "{meets:?}");
                    assert_eq!(service.transfer_places(client).address, 1, "{meets:?}");
                    queued.written();
                }
                Meets::Dropped(reason) => {
                    assert!(queued.take(), "{meets:?}");
                    streams.end_as(reason);
                    drop(streaming);
                    assert_eq!((log.sent(), log.cuts().len()), (0, 0), "{meets:?}");
                }
                Meets::DroppedFirst => {
                    drop(streaming);
                    assert!(!queued.take(), "{meets:?}");
                }
            }
            drop(item);
            let cut = match meets {
                Meets::WrittenFirst | Meets::WrittenAfter => None,
                Meets::Dropped(reason) => Some(reason.label()),
                Meets::DroppedFirst => Some("peer-closed"),
            };
            let ended = (log.sent(), log.cuts());
            let expected = (
                usize::from(cut.is_none()),
                cut.map(str::to_owned).into_iter().collect(),
            );
            assert_eq!(ended, expected, "{meets:?}");
            let places = service.transfer_places(client);
            assert_eq!((places.address, places.prefix), (0, 0), "{meets:?}");
        });
        let sent = matches!(meets, Meets::WrittenFirst | Meets::WrittenAfter);
        for (outcome, count) in [("sent", u64::from(sent)), ("cut", u64::from(!sent))] {
            assert_eq!(
                tally.of(pipeline::telemetry::TRANSFERS, "outcome", outcome),
                count,
                "{meets:?} {outcome}"
            );
        }
    }
}

/// The server side of a stream whose reads fail as a reset once the server wrote anything, and
/// whose write wakes the reader of the connection before the writer goes on: a client that reads
/// the closing SOA and drops its connection at once, with no close of its half.
struct ResetAfterWrite {
    inner: DuplexStream,
    wrote: bool,
    reader: Option<std::task::Waker>,
}

impl AsyncRead for ResetAfterWrite {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.wrote {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
        }
        self.reader = Some(cx.waker().clone());
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ResetAfterWrite {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let written = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(written, std::task::Poll::Ready(Ok(n)) if n > 0) {
            self.wrote = true;
            if let Some(reader) = self.reader.take() {
                reader.wake();
            }
        }
        written
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A connection whose peer resets it as soon as the server writes, end to end through the loop of
/// the connection: the reset fails the read, and the loop cancels the task of the transfer. A zone
/// of one message is sent whole, with one line `sent a zone transfer`, no cut, and the outcome
/// `sent`, whichever of the reader and the task runs first. The control, a zone of 600 records, is
/// cut after its first messages as `peer-closed`: the client reads a valid opening of the AXFR,
/// and the transfer stops `Unfinished`. The orders of the write and of the drop of the task are
/// forced in [`the_write_of_the_last_message_decides_a_cancelled_transfer`].
///
/// Break: the drop of a transfer that the connection cancels names it cut where the writer had
/// written its last message.
#[test]
fn a_reset_after_the_last_message_leaves_the_transfer_sent() {
    for (texts_of, sent) in [(1, true), (600, false)] {
        let tally = tallied(false, async {
            let log = crate::testing::logged();
            let (mut client, server) = tokio::io::duplex(1 << 20);
            let server = ResetAfterWrite {
                inner: server,
                wrote: false,
                reader: None,
            };
            let task = tokio::spawn(serve_connection(
                server,
                crate::testing::peer(PEER),
                "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
                open(&texts(texts_of), &["192.0.2.1"]),
                1232,
                plain(crate::tcp::Waits::DEFAULT),
                Relayed::default(),
            ));
            write_message(&mut client, &asked(0x1101, RecordType::AXFR))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("the connection ended")
                .unwrap();
            let read = until_closed(&mut client).await;
            let ended = (log.sent(), log.cuts());
            match sent {
                true => {
                    let records = whole(read_back(0x1101, &read));
                    assert_eq!(records, Ok(records_of(texts_of)), "{texts_of}");
                    assert_eq!(ended, (1, Vec::<String>::new()), "{texts_of}");
                }
                false => {
                    // The opening message of the AXFR: its ID, NOERROR, and the SOA first.
                    let first = read.first().expect("an opening message");
                    let first = Message::parse(first).unwrap();
                    assert_eq!((first.id, first.rcode()), (0x1101, Rcode::NOERROR));
                    let soa = first.answers.first().map(dns_proto::Record::record_type);
                    assert_eq!(soa, Some(RecordType::SOA));
                    assert_eq!(read_back(0x1101, &read), Err(TransferError::Unfinished));
                    assert_eq!(ended, (0, vec!["peer-closed".to_owned()]), "{texts_of}");
                }
            }
        });
        let outcome = if sent { "sent" } else { "cut" };
        assert_eq!(
            tally.of(pipeline::telemetry::TRANSFERS, "outcome", outcome),
            1,
            "{texts_of}"
        );
    }
}
