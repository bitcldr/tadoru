//! The transfers of a signed request on one connection. The writer signs each message right before
//! it writes it, so the client side of `tadoru-core` checks every message that went out, in order,
//! with `StreamCheck`, and `Reader` reads what the check gives back.

use std::collections::HashMap;
use std::future::Future;

use arc_swap::ArcSwap;
use dns_proto::{Class, Rcode, Record, Ttl};
use tadoru_core::tsig::{Asked, Replays, StreamCheck};
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};
use tokio::io::DuplexStream;

use super::*;

/// The key of the service and of its clients.
const KEY: &str = "xfr.example.test.";

const SECRET: &[u8] = b"the secret of a test, 32 octets.";

/// The bound of every wait of these tests, so a test that hangs fails.
const BOUND: Duration = Duration::from_secs(60);

fn key() -> Arc<TsigKey> {
    Arc::new(
        TsigKey::new(
            &Name::from_text(KEY).unwrap(),
            TsigAlgorithm::HmacSha256,
            SECRET,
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

/// `query` signed by [`KEY`] now, and the client side that checks its answer.
fn signing(mut query: Vec<u8>) -> (Vec<u8>, Asked) {
    let asked = Asked::sign(&mut query, key(), now()).unwrap();
    (query, asked)
}

/// An IXFR for `example.test.` with the ID `id`, from a client at `serial`.
fn ixfr(id: u16, serial: u32) -> Vec<u8> {
    let mut message = Message::query(
        id,
        dns_proto::Opcode::QUERY,
        dns_proto::Question {
            name: Name::from_text("example.test.").unwrap(),
            qtype: RecordType::IXFR,
            qclass: Class::IN,
        },
    );
    message.authorities.push(Record::new(
        Name::from_text("example.test.").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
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

/// `wanted`, or a failure past [`BOUND`].
async fn bounded<T>(wanted: impl Future<Output = T>) -> T {
    tokio::time::timeout(BOUND, wanted)
        .await
        .expect("a wait of the test passed its bound")
}

/// A signed AXFR of `service` with the ID `id`, as the pipeline hands it to a stream transport,
/// on a connection whose gate is `gate`, and the client side that checks its messages.
async fn begun_signed(
    service: &DnsService,
    gate: &Arc<ConnectionGate>,
    id: u16,
) -> (Transfer, Asked) {
    let (query, asked) = signing(asked(id, RecordType::AXFR));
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
    match service.handle_stream(&query, context, &mut out).await {
        Streamed::Transfer(transfer) => (transfer, asked),
        Streamed::Once(response) => panic!("no transfer: {response:?}"),
    }
}

/// The messages that `check` gives back for `messages`, each checked in order. Every message
/// carries a TSIG record.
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

/// The records of the answer sections of `messages`.
fn records_in(messages: &[Vec<u8>]) -> u64 {
    messages
        .iter()
        .map(|message| u64::from(u16::from_be_bytes([message[6], message[7]])))
        .sum()
}

/// The writer of one connection over `server`, with no transfer of its own, and the channel that
/// feeds it.
fn writer(
    server: DuplexStream,
    streams: &Arc<Streams>,
    capacity: usize,
) -> (
    mpsc::Sender<Outgoing>,
    tokio::task::JoinHandle<Option<DuplexStream>>,
) {
    let (sender, pending) = mpsc::channel::<Outgoing>(capacity);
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
    (sender, writer)
}

/// The streams of a connection whose gate is `gate`.
fn streams_of(gate: &Arc<ConnectionGate>) -> Arc<Streams> {
    Arc::new(Streams::new(
        Arc::clone(gate),
        Arc::new(Notify::new()),
        crate::tcp::Waits::DEFAULT.write,
    ))
}

/// On one connection, a signed AXFR of more than 100 messages, a signed query and a signed IXFR
/// from behind the zone, which gets the whole zone. Each message of each transfer carries a TSIG
/// record, the closing SOA included, and checks in order through the `StreamCheck` of its ID.
/// `Reader` reads each to the whole zone, and the answer to the query checks.
///
/// Break: the writer writes a message of a transfer with no call of its seal.
#[tokio::test]
async fn a_signed_axfr_and_ixfr_over_tcp_check_message_by_message() {
    let service = keyed(open(&texts(1700), &["192.0.2.1"]));
    let (mut client, task) = connected(service, 64 * 1024);
    let (axfr, axfr_asked) = signing(asked(0x6101, RecordType::AXFR));
    let (query, query_asked) = signing(asked(0x6102, RecordType::A));
    let (incremental, ixfr_asked) = signing(ixfr(0x6103, 0));
    for message in [&axfr, &query, &incremental] {
        write_message(&mut client, message).await.unwrap();
    }
    let mut checks: HashMap<u16, StreamCheck> =
        HashMap::from([(0x6101, axfr_asked.stream()), (0x6103, ixfr_asked.stream())]);
    let mut readers = HashMap::from([
        (
            0x6101,
            Reader::new(
                0x6101,
                Name::from_text("example.test.").unwrap(),
                Mode::Axfr,
                Limits {
                    records: 1_000_000,
                    messages: 100_000,
                    octets: 1 << 30,
                },
            ),
        ),
        (
            0x6103,
            Reader::new(
                0x6103,
                Name::from_text("example.test.").unwrap(),
                Mode::Ixfr {
                    serial: dns_proto::Serial::new(0),
                    datagram: false,
                },
                Limits {
                    records: 1_000_000,
                    messages: 100_000,
                    octets: 1 << 30,
                },
            ),
        ),
    ]);
    let mut done: HashMap<u16, (Result<usize, TransferError>, usize)> = HashMap::new();
    let mut counts: HashMap<u16, usize> = HashMap::new();
    let mut answered = false;
    while done.len() < 2 || !answered {
        let message = bounded(read_message(&mut client)).await.unwrap();
        let id = id_of(&message);
        if id == 0x6102 {
            let without = query_asked.check_reply(&message, now()).unwrap();
            assert_eq!(Message::parse(&without).unwrap().rcode(), Rcode::NOERROR);
            answered = true;
            continue;
        }
        let check = checks.get_mut(&id).unwrap();
        let without = checked(check, std::slice::from_ref(&message)).remove(0);
        *counts.entry(id).or_default() += 1;
        let reader = readers.remove(&id).unwrap();
        match reader.read(&without).unwrap() {
            Step::More(next) => {
                readers.insert(id, next);
            }
            Step::Done(read) => {
                done.insert(id, (whole(Ok(read)), counts[&id]));
            }
        }
    }
    for (id, check) in checks {
        check
            .finish()
            .unwrap_or_else(|fault| panic!("{id:#x}: {fault:?}"));
    }
    for id in [0x6101, 0x6103] {
        let (records, messages) = &done[&id];
        assert_eq!(*records, Ok(records_of(1700)), "{id:#x}");
        assert!(*messages > 100, "{id:#x}: {messages} messages");
    }
    drop(client);
    bounded(task).await.unwrap();
}

/// A signed AXFR whose client reads two messages and then nothing, so the writer waits on the
/// stream and the transfer queues more messages behind it. The connection then drains. The writer
/// skips what is queued: the client gets fewer records than the transfer gave to its connection.
/// Every message that went out and the terminator check through one `StreamCheck`, and `Reader`
/// ends at the SERVFAIL of the terminator.
///
/// Break: the seal signs each message as `run` queues it, so the skipped messages enter the chain
/// and the terminator does not check.
#[tokio::test]
async fn a_cut_signed_transfer_checks_up_to_its_terminator() {
    let log = crate::testing::logged();
    let service = keyed(open(&texts(300), &["192.0.2.1"]));
    let gate = Arc::new(ConnectionGate::default());
    let streams = streams_of(&gate);
    let (transfer, asked) = begun_signed(&service, &gate, 0x6201).await;
    let (mut client, server) = tokio::io::duplex(20_000);
    let capacity = 16;
    let (responses, writer) = writer(server, &streams, capacity);
    let slot = responses.clone().reserve_owned().await.unwrap();
    let streaming = tokio::spawn(stream(transfer, slot, Arc::clone(&streams)));
    let mut read = Vec::new();
    for _ in 0..2 {
        read.push(bounded(read_message(&mut client)).await.unwrap());
    }
    // The sync point: the writer waits on the full stream, and at least two messages wait in the
    // channel behind it, so the drain cuts a queue that holds items.
    bounded(async {
        while responses.capacity() > capacity - 3 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    streams.drain();
    drop(responses);
    bounded(streaming).await.unwrap();
    let (rest, ()) = tokio::join!(until_closed(&mut client), async {
        drop(bounded(writer).await.unwrap());
    });
    read.extend(rest);
    let mut check = asked.stream();
    let without = checked(&mut check, &read);
    check.finish().unwrap();
    let terminator = Message::parse(without.last().unwrap()).unwrap();
    assert_eq!(terminator.rcode(), Rcode::SERVFAIL);
    assert_eq!(
        read_back(0x6201, &without),
        Err(TransferError::Rcode(Rcode::SERVFAIL))
    );
    let given = log.cut_records();
    assert_eq!(given.len(), 1, "one cut");
    assert!(
        records_in(&without) < given[0],
        "the client got {} records, the transfer gave {}",
        records_in(&without),
        given[0]
    );
}

/// The items of a signed transfer made by hand around its real messages: the line cancelled
/// before the writer meets the first message, so it skips the first two and the terminator goes
/// first, signed over the request MAC. The control: the first message written, then the cancel, so
/// the terminator chains to it. Each checks through one `StreamCheck`.
///
/// Break: the writer signs an item before its skip check.
#[tokio::test]
async fn a_terminator_with_no_message_before_it_is_signed_as_the_first() {
    let service = keyed(open(&texts(40), &["192.0.2.1"]));
    for cancel_first in [true, false] {
        let gate = Arc::new(ConnectionGate::default());
        let streams = streams_of(&gate);
        let id = if cancel_first { 0x6301 } else { 0x6302 };
        let (transfer, asked) = begun_signed(&service, &gate, id).await;
        let (first, second) = {
            let mut messages = transfer.messages();
            (
                messages.next().unwrap().unwrap(),
                messages.next().unwrap().unwrap(),
            )
        };
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let (sender, writer) = writer(server, &streams, 8);
        let line = Arc::new(Line::default());
        let places = Arc::new(Semaphore::new(8));
        let item = |message: Vec<u8>| Outgoing {
            message,
            last: false,
            transfer: Some(Queued {
                line: Arc::clone(&line),
                _place: Arc::clone(&places).try_acquire_owned().unwrap(),
                last: None,
            }),
            seal: transfer.seal().cloned(),
        };
        let mut read = Vec::new();
        if cancel_first {
            line.cancel(CutReason::Drain);
            sender.send(item(first)).await.unwrap();
        } else {
            sender.send(item(first)).await.unwrap();
            read.push(bounded(read_message(&mut client)).await.unwrap());
            line.cancel(CutReason::Drain);
        }
        sender.send(item(second)).await.unwrap();
        sender
            .send(Outgoing {
                message: transfer.terminator(Rcode::SERVFAIL),
                last: false,
                transfer: None,
                seal: transfer.seal().cloned(),
            })
            .await
            .unwrap();
        drop(sender);
        drop(bounded(writer).await.unwrap());
        read.extend(bounded(until_closed(&mut client)).await);
        assert_eq!(
            read.len(),
            if cancel_first { 1 } else { 2 },
            "{cancel_first}"
        );
        let mut check = asked.stream();
        let without = checked(&mut check, &read);
        check.finish().unwrap();
        let last = Message::parse(without.last().unwrap()).unwrap();
        assert_eq!(last.rcode(), Rcode::SERVFAIL, "{cancel_first}");
        drop(transfer);
    }
}

/// A message that its seal cannot sign, 65,535 octets with no room for the record, closes the
/// connection: the client reads nothing. The control: the terminator of the same transfer goes
/// out signed, and checks as the first message of its stream.
///
/// Break: on a refusal of the seal, the writer writes the message unsigned.
#[tokio::test]
async fn a_message_that_the_seal_cannot_sign_closes_the_connection() {
    let service = keyed(open(&texts(1), &["192.0.2.1"]));
    for fits in [false, true] {
        let gate = Arc::new(ConnectionGate::default());
        let streams = streams_of(&gate);
        let id = if fits { 0x6402 } else { 0x6401 };
        let (transfer, asked) = begun_signed(&service, &gate, id).await;
        let message = match fits {
            true => transfer.terminator(Rcode::SERVFAIL),
            false => {
                let mut message = transfer.terminator(Rcode::SERVFAIL);
                message.resize(65_535, 0);
                message
            }
        };
        let (mut client, server) = tokio::io::duplex(128 * 1024);
        let (sender, writer) = writer(server, &streams, 8);
        sender
            .send(Outgoing {
                message,
                last: false,
                transfer: None,
                seal: transfer.seal().cloned(),
            })
            .await
            .unwrap();
        drop(sender);
        let ended = bounded(writer).await.unwrap();
        assert_eq!(ended.is_some(), fits, "{fits}");
        drop(ended);
        let read = bounded(until_closed(&mut client)).await;
        match fits {
            true => {
                let mut check = asked.stream();
                checked(&mut check, &read);
                check.finish().unwrap();
            }
            false => assert!(read.is_empty(), "{} messages went out", read.len()),
        }
        drop(transfer);
    }
}

/// A signed AXFR through a load balancer that the PROXY header trusts: the peer is `192.0.2.1`,
/// and the client that the header names is `203.0.113.9`, the one address that the rule of the
/// zone names. The transfer holds the place of the client that the header names, none of the
/// peer, and every message checks through `StreamCheck`, and reads back whole.
///
/// Break: the transfer decides and charges by the peer, so the rule refuses it.
#[tokio::test]
async fn a_signed_axfr_through_a_relay_charges_the_client_it_names() {
    let claimed: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let service = keyed(open(&texts(300), &["203.0.113.9"]));
    let mut settings = service.settings();
    settings.proxy_protocol_from = vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()];
    service.reload(tadoru_core::Revision::new(2), settings);
    let (mut client, server) = tokio::io::duplex(16 * 1024);
    let task = tokio::spawn(serve_connection(
        server,
        crate::testing::peer(PEER),
        "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
        service.clone(),
        1232,
        plain(crate::tcp::Waits::DEFAULT),
        Relayed {
            proxy_header: true,
            client_address: Some(claimed),
        },
    ));
    let (query, asked) = signing(asked(0x6501, RecordType::AXFR));
    write_message(&mut client, &query).await.unwrap();
    let mut read = vec![bounded(read_message(&mut client)).await.unwrap()];
    assert_eq!(service.transfer_places(claimed).address, 1);
    assert_eq!(
        service
            .transfer_places("192.0.2.1".parse().unwrap())
            .address,
        0
    );
    loop {
        let mut check = asked.stream();
        let without = checked(&mut check, &read);
        match read_back(0x6501, &without) {
            Err(TransferError::Unfinished) => {}
            ended => {
                check.finish().unwrap();
                assert_eq!(whole(ended), Ok(records_of(300)));
                break;
            }
        }
        read.push(bounded(read_message(&mut client)).await.unwrap());
    }
    drop(client);
    bounded(task).await.unwrap();
}
