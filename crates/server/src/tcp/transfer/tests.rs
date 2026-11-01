//! The tests of the stream of a zone transfer on one connection. Each reads what the client got
//! back through `dns_proto::transfer::Reader`, the check of a secondary.

use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use dns_proto::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{Message, Name, RecordType};
use pipeline::{DnsService, QueryContext, Streamed, Transport};
use tokio::io::{AsyncReadExt, DuplexStream};

use super::*;
use crate::tcp::{Relayed, plain, read_message, serve_connection, write_answers, write_message};

/// The peer of every connection of these tests, and the address the rules open the zone to.
pub(super) const PEER: &str = "192.0.2.1:53535";

/// The zone of these tests: `example.test` with `texts` TXT records of about 1,000 octets each,
/// so about 15 of them fill a message of 16,000 octets.
pub(super) fn texts(texts: usize) -> String {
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

/// A service that holds the zone of `text`, open to a transfer from the addresses in `from`.
pub(super) fn open(text: &str, from: &[&str]) -> DnsService {
    let read = zone::Zone::read(
        zone::ZoneId::new("example-test").unwrap(),
        Name::from_text("example.test.").unwrap(),
        text,
    )
    .unwrap();
    let zones = Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).unwrap());
    let rule = zone::TransferRule::new(
        from.iter()
            .map(|network| dns_proto::IpNet::parse(network).unwrap())
            .collect(),
    )
    .unwrap();
    let service = DnsService::new();
    service.reload(
        1,
        pipeline::Settings {
            zones,
            zone_transfer: zone::TransferRules::new(vec![rule]).unwrap(),
            ..service.settings()
        },
    );
    service
}

/// A query for `example.test` of `qtype`, in octets written by hand: no flag set, one question.
pub(super) fn asked(id: u16, qtype: RecordType) -> Vec<u8> {
    let mut bytes = id.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(b"\x07example\x04test\x00");
    bytes.extend_from_slice(&qtype.value().to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes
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
        plain(),
        Relayed::default(),
    ));
    (client, task)
}

/// Every message the client reads until the server closes the connection.
pub(super) async fn until_closed(client: &mut DuplexStream) -> Vec<Vec<u8>> {
    let mut read = Vec::new();
    while let Ok(message) = read_message(client).await {
        read.push(message);
    }
    read
}

/// The ID of a message.
pub(super) fn id_of(message: &[u8]) -> u16 {
    u16::from_be_bytes([message[0], message[1]])
}

/// The messages of `id` among `messages`, read as a secondary reads them.
pub(super) fn read_back(id: u16, messages: &[Vec<u8>]) -> Result<Transferred, TransferError> {
    let mut reader = Reader::new(
        id,
        Name::from_text("example.test.").unwrap(),
        Mode::Axfr,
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

/// How many records other than the SOA a whole transfer of the zone of `texts(n)` holds.
pub(super) const fn records_of(texts: usize) -> usize {
    // The NS record, the two A records, and the TXT records.
    texts + 3
}

/// The records of a whole transfer, or the error that ended it.
pub(super) fn whole(read: Result<Transferred, TransferError>) -> Result<usize, TransferError> {
    match read? {
        Transferred::Whole { records, .. } => Ok(records.len()),
        other => panic!("not a whole zone: {other:?}"),
    }
}

/// A transfer of `service`, as the pipeline hands it to a stream transport, on a connection whose
/// gate is `gate`.
pub(super) async fn begun(service: &DnsService, gate: &Arc<ConnectionGate>) -> Transfer {
    let context = QueryContext {
        client: crate::testing::peer(PEER),
        arrived_on: "192.0.2.53:53".parse().unwrap(),
        transport: Transport::Tcp,
        max_udp_payload: 1232,
        received_at: std::time::Instant::now(),
        client_address: None,
        relays: pipeline::Relays::Ip {
            proxy_header: false,
            http: None,
        },
        gate: Some(Arc::clone(gate)),
    };
    let mut out = Vec::new();
    match service
        .handle_stream(&asked(0x7001, RecordType::AXFR), context, &mut out)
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
    let streams = Arc::new(Streams::new(Arc::clone(&gate), Arc::new(Notify::new())));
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
            (crate::testing::peer(PEER), Transport::Tcp),
            Arc::new(Notify::new()),
            Arc::new(AtomicBool::new(false)),
        ));
        let line = Arc::new(Line::default());
        let places = Arc::new(Semaphore::new(8));
        let item = |byte: u8, len: usize, transfer: Option<&Arc<Line>>| Outgoing {
            message: vec![byte; len],
            last: false,
            transfer: transfer.map(|line| Queued {
                line: Arc::clone(line),
                _place: Arc::clone(&places).try_acquire_owned().unwrap(),
                last: None,
            }),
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
}

/// A transfer that ends early, in a channel with no slot to give within the write timeout,
/// closes its connection. With a slot, it queues the terminator and leaves the connection open.
#[tokio::test(start_paused = true)]
async fn a_terminator_with_no_free_slot_closes_the_connection() {
    let service = open(&texts(1), &["192.0.2.1"]);
    for room in [false, true] {
        let gate = Arc::new(ConnectionGate::default());
        let closing = Arc::new(Notify::new());
        let streams = Streams::new(Arc::clone(&gate), Arc::clone(&closing));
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
                assert_eq!(started.elapsed(), WRITE_TIMEOUT);
                tokio::time::timeout(Duration::ZERO, closing.notified())
                    .await
                    .expect("the reader was woken");
            }
        }
        drop(transfer);
    }
}

/// The writer never takes the last message of a transfer past its deadline: it cancels the line,
/// and the transfer ends early. Before the deadline it takes the message, and the transfer can no
/// longer end early (review AS-002).
#[tokio::test(start_paused = true)]
async fn the_writer_never_takes_a_last_message_past_its_deadline() {
    for late in [true, false] {
        let line = Arc::new(Line::default());
        let (written, mut heard) = oneshot::channel();
        let deadline = Instant::now() + Duration::from_secs(600);
        let mut queued = Queued {
            line: Arc::clone(&line),
            _place: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            last: Some(Last { written, deadline }),
        };
        if late {
            tokio::time::advance(Duration::from_secs(600)).await;
        }
        assert_eq!(queued.take(), !late, "late {late}");
        let cut = late.then_some(CutReason::TimeLimit);
        assert_eq!(line.cancelled(), cut, "late {late}");
        // Once taken, the transfer can no longer end early. Once cut, it keeps its reason.
        assert_eq!(line.cancel(CutReason::Drain), cut, "late {late}");
        if !late {
            queued.written();
            assert_eq!(heard.try_recv(), Ok(()));
        }
    }
}

/// A transfer whose last message waits in the channel when its deadline passes, and which the
/// writer meets before the task of the transfer runs again, is cut: the writer skips the message,
/// and the client reads one SERVFAIL. The control, a writer that meets the message in time,
/// writes it whole, and the transfer is sent (review AS-002).
#[tokio::test(start_paused = true)]
async fn a_last_message_the_writer_meets_past_the_deadline_is_cut() {
    let service = open(&texts(1), &["192.0.2.1"]);
    for late in [true, false] {
        let gate = Arc::new(ConnectionGate::default());
        let streams = Arc::new(Streams::new(Arc::clone(&gate), Arc::new(Notify::new())));
        let (sender, pending) = mpsc::channel::<Outgoing>(8);
        let slot = sender.clone().reserve_owned().await.unwrap();
        drop(sender);
        // Not spawned: the test alone decides when the task of the transfer runs.
        let mut streaming = Box::pin(stream(begun(&service, &gate).await, slot, streams));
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
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(write_answers(
            pending,
            server,
            (crate::testing::peer(PEER), Transport::Tcp),
            Arc::new(Notify::new()),
            Arc::new(AtomicBool::new(false)),
        ));
        // The writer meets the last message before the task of the transfer runs again.
        tokio::task::yield_now().await;
        streaming.await;
        drop(writer.await.unwrap());
        let read = until_closed(&mut client).await;
        match late {
            true => assert_eq!(
                read_back(0x7001, &read),
                Err(TransferError::Rcode(Rcode::SERVFAIL))
            ),
            false => assert_eq!(whole(read_back(0x7001, &read)), Ok(records_of(1))),
        }
    }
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

/// The end of a transfer at its deadline and the take of its last message are one step, in
/// either order. The task of the transfer and the writer are polled by hand. Where the task
/// cancels first, the writer skips the message and the client reads one SERVFAIL. Where the
/// writer takes the message first, the cancel of the task at the deadline fails, and the message
/// goes out whole (review AS-002).
#[tokio::test(start_paused = true)]
async fn the_cancel_and_the_take_are_one_step() {
    let service = open(&texts(1), &["192.0.2.1"]);
    for cancel_first in [true, false] {
        let gate = Arc::new(ConnectionGate::default());
        let streams = Arc::new(Streams::new(Arc::clone(&gate), Arc::new(Notify::new())));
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
                (crate::testing::peer(PEER), Transport::Tcp),
                Arc::new(Notify::new()),
                Arc::new(AtomicBool::new(false)),
            ))
        };
        let writing = if cancel_first {
            tokio::time::advance(Duration::from_secs(600)).await;
            // The task cancels at its deadline and queues its terminator.
            assert!(poll_once(&mut streaming).await.is_some(), "the task ended");
            writer(pending)
        } else {
            tokio::time::advance(Duration::from_secs(595)).await;
            let writing = writer(pending);
            // The writer takes the message and waits on the client in its write.
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(6)).await;
            // Past the deadline the task tries to cancel, and fails: it waits for the write.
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
                Err(TransferError::Rcode(Rcode::SERVFAIL))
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
}
