//! The transfer against a fake primary on loopback, over TCP. Each connection of the primary reads
//! the query, then plays a script: messages, raw octets, pauses on the clock of the test, and a
//! close. The octets of a query are held to literals written by hand from RFC 1035, RFC 1995 and
//! RFC 6891, not to the writer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use dns_proto::transfer::{Bound, Difference};
use dns_proto::{Opcode, Serial};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::*;

/// Limits that no test of a whole answer reaches.
const LIMITS: Limits = Limits {
    records: 1_000,
    messages: 1_000,
    octets: 1 << 20,
};

/// The question of an AXFR: `example.test.` AXFR IN.
const AXFR_QUESTION: &[u8] = b"\x07example\x04test\x00\x00\xfc\x00\x01";

/// The question of an IXFR: `example.test.` IXFR IN.
const IXFR_QUESTION: &[u8] = b"\x07example\x04test\x00\x00\xfb\x00\x01";

/// The OPT record of a query with EDNS: the root, type 41, a payload of 1232, extended code,
/// version and flags all 0 (DO clear), and the data of 4 octets of EDNS EXPIRE with no data.
const OPT_WITH_EXPIRE: &[u8] = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x04\x00\x09\x00\x00";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn apex() -> Name<'static> {
    name("example.test.")
}

fn soa_data(serial: u32) -> Soa<'static> {
    Soa {
        mname: name("ns1.example.test."),
        rname: name("hostmaster.example.test."),
        serial: Serial::new(serial),
        refresh: 3600,
        retry: 900,
        expire: 604_800,
        minimum: 300,
    }
}

fn soa(serial: u32) -> Record<'static> {
    Record::new(
        apex(),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Soa(soa_data(serial)),
    )
}

fn address(owner: &str, last: u8) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::A(Ipv4Addr::new(192, 0, 2, last)),
    )
}

/// The records of the zone at serial 7, after its SOA.
fn zone() -> Vec<Record<'static>> {
    vec![
        Record::new(
            apex(),
            Class::IN,
            Ttl::new(3600).unwrap(),
            RData::Ns(name("ns1.example.test.")),
        ),
        address("ns1.example.test.", 1),
        address("www.example.test.", 2),
    ]
}

/// One message of the answer to `query`: NOERROR with AA set, the question, `records`, and an OPT
/// record with no option where the query carried one.
fn message(query: &Message<'_>, records: Vec<Record<'static>>) -> Vec<u8> {
    let mut reply = Message::response_to(query, 1232).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    reply.answers = records;
    let mut wire = Vec::new();
    reply.write(&mut wire).unwrap();
    wire
}

/// [`message`], with EDNS EXPIRE of `value` written by hand into its OPT record, the last record.
fn with_option(query: &Message<'_>, records: Vec<Record<'static>>, value: &[u8]) -> Vec<u8> {
    assert!(query.edns.is_some());
    let mut wire = message(query, records);
    let len = wire.len();
    let data = 4 + u16::try_from(value.len()).unwrap();
    wire[len - 2..].copy_from_slice(&data.to_be_bytes());
    wire.extend([0x00, 0x09]);
    wire.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
    wire.extend(value);
    wire
}

/// An answer to `query` with the code `rcode` and nothing else, not even an OPT record.
fn code(query: &Message<'_>, rcode: Rcode) -> Vec<u8> {
    let mut reply = Message::response_to(query, 1232).into_owned();
    reply.set_rcode(rcode);
    reply.edns = None;
    let mut wire = Vec::new();
    reply.write(&mut wire).unwrap();
    wire
}

/// `wire` with the ID `id`.
fn with_id(mut wire: Vec<u8>, id: u16) -> Vec<u8> {
    wire[..2].copy_from_slice(&id.to_be_bytes());
    wire
}

/// The whole zone at serial 7 in three messages: the SOA and the NS, the two addresses, and the
/// closing SOA.
fn whole(query: &Message<'_>) -> Vec<Act> {
    let records = zone();
    vec![
        Act::Message(message(query, vec![soa(7), records[0].clone()])),
        Act::Message(message(query, records[1..].to_vec())),
        Act::Message(message(query, vec![soa(7)])),
    ]
}

/// The answer that [`whole`] sends, as the reader gives it.
fn whole_zone() -> Transferred {
    Transferred::Whole {
        soa: soa(7),
        records: zone(),
    }
}

/// What the fake primary does on one connection, after it read the query.
enum Act {
    /// One message, after its length of two octets.
    Message(Vec<u8>),
    /// These octets as they are, such as a length with less of a message after it.
    Octets(Vec<u8>),
    /// A pause, on the clock of the test.
    Sleep(Duration),
    /// The end of the connection.
    Close,
}

/// One query that the primary heard.
#[derive(Debug)]
struct Heard {
    from: SocketAddr,
    wire: Vec<u8>,
}

impl Heard {
    fn id(&self) -> u16 {
        u16::from_be_bytes([self.wire[0], self.wire[1]])
    }
}

/// A fake primary on `127.0.0.1`, over TCP. On its `n`th connection, from 1, it reads one query
/// after its length, and plays what `script` gives for it. A script that does not close keeps the
/// connection open, and the primary counts the connection in `closed` once the client closed it:
/// a read after the script that finds the end, or a write of the script that fails.
struct Primary {
    address: SocketAddr,
    heard: mpsc::UnboundedReceiver<Heard>,
    closed: mpsc::UnboundedReceiver<usize>,
}

impl Primary {
    async fn new<S>(mut script: S) -> Self
    where
        S: FnMut(usize, &Message<'_>) -> Vec<Act> + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (seen, heard) = mpsc::unbounded_channel();
        let (ended, closed) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut count = 0;
            while let Ok((mut stream, from)) = listener.accept().await {
                count += 1;
                let mut prefix = [0u8; 2];
                stream.read_exact(&mut prefix).await.unwrap();
                let mut wire = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut wire).await.unwrap();
                let query = Message::parse(&wire).expect("a query that reads");
                let acts = script(count, &query);
                let _ = seen.send(Heard { from, wire });
                let ended = ended.clone();
                tokio::spawn(async move {
                    for act in acts {
                        let octets = match act {
                            Act::Message(bytes) => {
                                let mut framed =
                                    u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                                framed.extend(bytes);
                                framed
                            }
                            Act::Octets(bytes) => bytes,
                            Act::Sleep(pause) => {
                                tokio::time::sleep(pause).await;
                                continue;
                            }
                            Act::Close => return,
                        };
                        // On loopback, a write fails only where the client closed the connection.
                        if stream.write_all(&octets).await.is_err() {
                            let _ = ended.send(count);
                            return;
                        }
                    }
                    let mut rest = [0u8; 512];
                    while let Ok(1..) = stream.read(&mut rest).await {}
                    let _ = ended.send(count);
                });
            }
        });
        Self {
            address,
            heard,
            closed,
        }
    }

    /// Every query heard by now. The primary reads each query before it answers, so every query
    /// of a transfer that ended is in the channel.
    fn heard(&mut self) -> Vec<Heard> {
        let mut all = Vec::new();
        while let Ok(one) = self.heard.try_recv() {
            all.push(one);
        }
        all
    }
}

/// A transfer of `apex()` at `primary` under `limits`, with a deadline of an hour that no test
/// reaches.
async fn transfer_of(
    client: &UpstreamClient,
    primary: SocketAddr,
    ask: TransferAsk<'_>,
    limits: Limits,
) -> Result<Received, TransferFailed> {
    let until = Instant::now() + Duration::from_secs(3600);
    client
        .transfer(primary, &apex(), ask, None, limits, until)
        .await
}

/// An AXFR of `apex()` at `primary` under [`LIMITS`].
async fn axfr(client: &UpstreamClient, primary: SocketAddr) -> Result<Received, TransferFailed> {
    transfer_of(client, primary, TransferAsk::axfr(), LIMITS).await
}

/// The octets of an AXFR with `id`, from RFC 1035 section 4.1: the header with every flag clear
/// (QR, OPCODE 0, AA, TC, RD, CD), one question, and the OPT record where `edns`.
fn axfr_octets(id: u16, edns: bool) -> Vec<u8> {
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend([0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, u8::from(edns)]);
    wire.extend(AXFR_QUESTION);
    if edns {
        wire.extend(OPT_WITH_EXPIRE);
    }
    wire
}

/// A test under a paused clock, which fails where it does not end within two hours of that clock:
/// a wait with no deadline then fails, rather than holds the run.
async fn within_two_hours<F: std::future::Future>(test: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(7200), test)
        .await
        .expect("the test ended within two hours of the paused clock")
}

/// Assert that the client closed the `connection`th connection of `primary`, as the next that the
/// primary counts, within two minutes. A primary that sends on finds the close at its next write
/// after the one that the close answered, so a pause of 29 seconds between its messages ends
/// within that time.
async fn assert_closed(primary: &mut Primary, connection: usize) {
    let closed = tokio::time::timeout(Duration::from_secs(120), primary.closed.recv()).await;
    assert_eq!(
        closed.expect("a close within two minutes"),
        Some(connection)
    );
}

/// An AXFR answered in three messages gives the whole zone, and the seconds of the EDNS EXPIRE of
/// its first message. The query is one question, AXFR, with every flag clear, also on a client that
/// validates, and an OPT record that asks for EDNS EXPIRE with no data, and DO clear. It goes out
/// on one connection, which the transfer closes at its end.
#[tokio::test]
async fn an_axfr_gives_the_whole_zone_and_the_expire_of_its_first_message() {
    let mut primary = Primary::new(|_, query| {
        let mut acts = whole(query);
        acts[0] = Act::Message(with_option(
            query,
            vec![soa(7), zone()[0].clone()],
            b"\x00\x01\x51\x80",
        ));
        acts
    })
    .await;
    let client = UpstreamClient::new().with_dnssec(true);
    let received = axfr(&client, primary.address).await.unwrap();
    assert_eq!(received.transferred(), &whole_zone());
    assert_eq!(received.expire(), Some(86_400));
    assert!(received.edns());
    assert_eq!(received.into_transferred(), whole_zone());
    let heard = primary.heard();
    assert_eq!(heard.len(), 1, "one connection: {heard:?}");
    assert_eq!(heard[0].wire, axfr_octets(heard[0].id(), true));
    assert_eq!(heard[0].from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let closed = tokio::time::timeout(Duration::from_secs(10), primary.closed.recv()).await;
    assert_eq!(
        closed.unwrap(),
        Some(1),
        "the transfer closed its connection"
    );
}

/// An ask with no OPT record sends a query with none, and reads no EDNS EXPIRE from an answer that
/// carries the option anyway: the query asked for nothing.
#[tokio::test]
async fn an_ask_with_no_opt_record_sends_none_and_reads_no_expire() {
    let mut primary = Primary::new(|_, query| {
        let mut acts = whole(query);
        let mut first = Message::response_to(query, 1232).into_owned();
        first.flags = first.flags.with_authoritative(true);
        first.answers = vec![soa(7), zone()[0].clone()];
        first.edns = Some(Edns::new(1232).with_expire(Some(Expire::Seconds(60))));
        let mut wire = Vec::new();
        first.write(&mut wire).unwrap();
        acts[0] = Act::Message(wire);
        acts
    })
    .await;
    let ask = TransferAsk::axfr().with_edns(false);
    assert!(!ask.edns());
    let received = transfer_of(&UpstreamClient::new(), primary.address, ask, LIMITS)
        .await
        .unwrap();
    assert_eq!(received.transferred(), &whole_zone());
    assert_eq!(received.expire(), None);
    assert!(!received.edns());
    let heard = primary.heard();
    assert_eq!(heard.len(), 1);
    assert_eq!(heard[0].wire, axfr_octets(heard[0].id(), false));
}

/// Only EDNS EXPIRE of four octets in the first message is the expire. An option of another
/// length, no option, and an option in a later message alone are none, so the timer follows the
/// SOA (RFC 5936 section 2.2.5 puts the OPT record in the first message).
#[tokio::test]
async fn only_an_expire_of_four_octets_in_the_first_message_is_an_expire() {
    let cases: [(&[u8], Option<u32>); 5] = [
        (b"\x00\x01\x51\x80", Some(86_400)),
        (b"\x00\x00\x00\x00", Some(0)),
        (b"\x00\x01\x51", None),
        (b"\x00\x00\x00\x01\x00", None),
        (b"", None),
    ];
    for (value, expire) in cases {
        let sent = value.to_vec();
        let primary = Primary::new(move |_, query| {
            let mut acts = whole(query);
            acts[0] = Act::Message(with_option(query, vec![soa(7), zone()[0].clone()], &sent));
            acts
        })
        .await;
        let received = axfr(&UpstreamClient::new(), primary.address).await.unwrap();
        assert_eq!(received.transferred(), &whole_zone(), "{value:?}");
        assert_eq!(received.expire(), expire, "the option {value:?}");
    }
    let primary = Primary::new(|_, query| {
        let mut acts = whole(query);
        acts[1] = Act::Message(with_option(
            query,
            zone()[1..].to_vec(),
            b"\x00\x00\x00\x3c",
        ));
        acts
    })
    .await;
    let received = axfr(&UpstreamClient::new(), primary.address).await.unwrap();
    assert_eq!(received.transferred(), &whole_zone());
    assert_eq!(
        received.expire(),
        None,
        "an option in the second message alone"
    );
}

/// The IXFR query carries the SOA of the copy in its authority section, after the question of
/// type IXFR, with every flag clear and the OPT record of EDNS EXPIRE (RFC 1995 section 3). The
/// names of the SOA point at the apex of the question (RFC 1035 section 4.1.4).
#[tokio::test]
async fn an_ixfr_query_carries_the_soa_of_the_copy() {
    let mut primary =
        Primary::new(|_, query| vec![Act::Message(message(query, vec![soa(5)]))]).await;
    let copy = soa_data(5);
    let client = UpstreamClient::new().with_dnssec(true);
    let received = transfer_of(&client, primary.address, TransferAsk::ixfr(&copy), LIMITS)
        .await
        .unwrap();
    assert_eq!(
        received.transferred(),
        &Transferred::Current { soa: soa(5) }
    );
    let heard = primary.heard();
    assert_eq!(heard.len(), 1);
    let mut wire = heard[0].id().to_be_bytes().to_vec();
    wire.extend([0x00, 0x00, 0, 1, 0, 0, 0, 1, 0, 1]);
    wire.extend(IXFR_QUESTION);
    // The owner points at the apex, then type SOA, class IN, a lifetime of 0, and 39 octets of
    // data: ns1 and hostmaster before a pointer each, then serial 5, refresh 3600, retry 900,
    // expire 604800 and minimum 300.
    wire.extend(b"\xc0\x0c\x00\x06\x00\x01\x00\x00\x00\x00\x00\x27");
    wire.extend(b"\x03ns1\xc0\x0c\x0ahostmaster\xc0\x0c");
    wire.extend(
        b"\x00\x00\x00\x05\x00\x00\x0e\x10\x00\x00\x03\x84\x00\x09\x3a\x80\x00\x00\x01\x2c",
    );
    wire.extend(OPT_WITH_EXPIRE);
    assert_eq!(heard[0].wire, wire);
}

/// An IXFR gives each form of its answer (RFC 1995 section 4): the SOA alone at the serial of the
/// copy, or behind it, is current, with its EDNS EXPIRE; the whole zone in the form of AXFR; and
/// the differences since the serial of the copy, across messages. Differences that start at
/// another serial than the copy fail, so the serial of the ask is the one that the reader holds.
#[tokio::test]
async fn an_ixfr_gives_each_form_of_its_answer() {
    type Script = fn(&Message<'_>) -> Vec<Act>;
    fn current(query: &Message<'_>) -> Vec<Act> {
        vec![Act::Message(with_option(
            query,
            vec![soa(7)],
            b"\x00\x00\x0e\x10",
        ))]
    }
    fn in_full(query: &Message<'_>) -> Vec<Act> {
        let mut records = vec![soa(7)];
        records.extend(zone());
        records.push(soa(7));
        vec![Act::Message(message(query, records))]
    }
    fn incremental(query: &Message<'_>) -> Vec<Act> {
        vec![
            Act::Message(message(
                query,
                vec![soa(7), soa(5), address("www.example.test.", 2)],
            )),
            Act::Message(message(
                query,
                vec![soa(7), address("www.example.test.", 3), soa(7)],
            )),
        ]
    }
    let difference = Difference::new(
        soa(5),
        soa(7),
        vec![address("www.example.test.", 2)],
        vec![address("www.example.test.", 3)],
    )
    .unwrap();
    // The answer and its EDNS EXPIRE, or the refusal of the reader.
    type Expected = Result<(Transferred, Option<u32>), TransferError>;
    let cases: [(u32, Script, Expected); 5] = [
        (
            7,
            current,
            Ok((Transferred::Current { soa: soa(7) }, Some(3600))),
        ),
        (
            9,
            current,
            Ok((Transferred::Current { soa: soa(7) }, Some(3600))),
        ),
        (5, in_full, Ok((whole_zone(), None))),
        (
            5,
            incremental,
            Ok((
                Transferred::Incremental {
                    soa: soa(7),
                    differences: vec![difference],
                },
                None,
            )),
        ),
        (4, incremental, Err(TransferError::Sequence)),
    ];
    for (serial, script, expected) in cases {
        let primary = Primary::new(move |_, query| script(query)).await;
        let copy = soa_data(serial);
        let received = transfer_of(
            &UpstreamClient::new(),
            primary.address,
            TransferAsk::ixfr(&copy),
            LIMITS,
        )
        .await;
        match (expected, received) {
            (Ok((transferred, expire)), Ok(received)) => {
                assert_eq!(received.transferred(), &transferred, "copy {serial}");
                assert_eq!(received.expire(), expire, "copy {serial}");
            }
            (Err(error), Err(TransferFailed::Stream { source, .. })) => {
                assert_eq!(source, error, "copy {serial}");
            }
            (expected, other) => panic!("copy {serial}: {expected:?} {other:?}"),
        }
    }
}

/// A stream past each bound fails with that bound, beside its control at the bound, which loads.
/// The answer of [`whole`] is 5 records, both SOA records counted, in 3 messages.
#[tokio::test]
async fn a_stream_past_each_bound_fails_with_it() {
    let octets = {
        let query = Message::query(
            1,
            Opcode::QUERY,
            Question {
                name: apex(),
                qtype: RecordType::AXFR,
                qclass: Class::IN,
            },
        );
        let mut query = query;
        query.edns = Some(Edns::new(1232));
        whole(&query)
            .iter()
            .map(|act| match act {
                Act::Message(bytes) => bytes.len(),
                _ => 0,
            })
            .sum::<usize>()
    };
    let cases = [
        (
            Bound::Records,
            Limits {
                records: 5,
                ..LIMITS
            },
            Limits {
                records: 4,
                ..LIMITS
            },
        ),
        (
            Bound::Messages,
            Limits {
                messages: 3,
                ..LIMITS
            },
            Limits {
                messages: 2,
                ..LIMITS
            },
        ),
        (
            Bound::Octets,
            Limits { octets, ..LIMITS },
            Limits {
                octets: octets - 1,
                ..LIMITS
            },
        ),
    ];
    let primary = Primary::new(|_, query| whole(query)).await;
    let client = UpstreamClient::new();
    for (bound, at, past) in cases {
        let received = transfer_of(&client, primary.address, TransferAsk::axfr(), at).await;
        assert_eq!(received.unwrap().transferred(), &whole_zone(), "{bound}");
        match transfer_of(&client, primary.address, TransferAsk::axfr(), past).await {
            Err(TransferFailed::Stream {
                source: TransferError::TooLarge(passed),
                ..
            }) => assert_eq!(passed, bound),
            other => panic!("{bound}: {other:?}"),
        }
    }
}

/// A primary that sends without end costs one transfer: the stream ends at the bound of messages,
/// and the transfer closes the connection, which the next write of the primary finds.
#[tokio::test]
async fn a_stream_without_end_ends_at_its_bound() {
    let mut primary = Primary::new(|_, query| {
        let mut acts = vec![Act::Message(message(query, vec![soa(7)]))];
        let again = message(query, vec![address("www.example.test.", 2)]);
        acts.extend((0..1_000).map(|_| Act::Message(again.clone())));
        acts
    })
    .await;
    match transfer_of(
        &UpstreamClient::new(),
        primary.address,
        TransferAsk::axfr(),
        Limits {
            messages: 50,
            ..LIMITS
        },
    )
    .await
    {
        Err(TransferFailed::Stream {
            source: TransferError::TooLarge(Bound::Messages),
            ..
        }) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(primary.heard().len(), 1);
    assert_closed(&mut primary, 1).await;
}

/// A stream that ends before its closing SOA fails as unfinished: a close after a message, before
/// any message, inside the length of a message, and inside a message. The control, the same
/// stream with its closing SOA, loads.
#[tokio::test]
async fn a_stream_that_ends_early_fails_as_unfinished() {
    type Script = fn(&Message<'_>) -> Vec<Act>;
    let cases: [(&str, Script); 4] = [
        ("after a message", |query| {
            let mut acts = whole(query);
            acts[2] = Act::Close;
            acts
        }),
        ("before any message", |_| vec![Act::Close]),
        ("inside a length", |query| {
            let mut acts = whole(query);
            acts[2] = Act::Octets(vec![0x00]);
            acts.push(Act::Close);
            acts
        }),
        ("inside a message", |query| {
            let mut acts = whole(query);
            let Act::Message(last) = &acts[2] else {
                unreachable!()
            };
            let mut cut = u16::try_from(last.len()).unwrap().to_be_bytes().to_vec();
            cut.extend(&last[..last.len() - 1]);
            acts[2] = Act::Octets(cut);
            acts.push(Act::Close);
            acts
        }),
    ];
    let client = UpstreamClient::new();
    for (case, script) in cases {
        let primary = Primary::new(move |_, query| script(query)).await;
        match axfr(&client, primary.address).await {
            Err(TransferFailed::Stream {
                source: TransferError::Unfinished,
                primary: from,
            }) => assert_eq!(from, primary.address, "{case}"),
            other => panic!("{case}: {other:?}"),
        }
    }
    let primary = Primary::new(|_, query| {
        let mut acts = whole(query);
        acts.push(Act::Close);
        acts
    })
    .await;
    assert_eq!(
        axfr(&client, primary.address).await.unwrap().transferred(),
        &whole_zone()
    );
}

/// A record outside the zone fails the transfer with the refusal of the reader, beside its control,
/// the same stream with the record inside the zone, which loads.
#[tokio::test]
async fn a_record_outside_the_zone_fails_the_transfer() {
    for (owner, inside) in [("www.example.test.", true), ("www.example.other.", false)] {
        let primary = Primary::new(move |_, query| {
            let mut acts = whole(query);
            acts[1] = Act::Message(message(query, vec![zone()[1].clone(), address(owner, 2)]));
            acts
        })
        .await;
        match (inside, axfr(&UpstreamClient::new(), primary.address).await) {
            (true, Ok(received)) => assert_eq!(received.transferred(), &whole_zone()),
            (
                false,
                Err(TransferFailed::Stream {
                    source: TransferError::OutOfZone(name),
                    ..
                }),
            ) => assert_eq!(name, Name::from_text(owner).unwrap()),
            (_, other) => panic!("{owner}: {other:?}"),
        }
    }
}

/// A message of another ID fails the transfer, in the first message and in a later one, and the
/// transfer closes the connection at that first error. Every message of the answer is in the
/// stream, so only the ID fails it.
#[tokio::test]
async fn a_message_of_another_id_fails_the_transfer() {
    for at in [0, 1] {
        let mut primary = Primary::new(move |_, query| {
            let mut acts = whole(query);
            let Act::Message(bytes) = &acts[at] else {
                unreachable!()
            };
            acts[at] = Act::Message(with_id(bytes.clone(), query.id.wrapping_add(1)));
            acts
        })
        .await;
        let failed = axfr(&UpstreamClient::new(), primary.address).await;
        let heard = primary.heard();
        let id = heard[0].id();
        match failed {
            Err(TransferFailed::Stream {
                source: TransferError::WrongId { expected, got },
                ..
            }) => {
                assert_eq!(expected, id, "message {at}");
                assert_eq!(got, id.wrapping_add(1), "message {at}");
            }
            other => panic!("message {at}: {other:?}"),
        }
        assert_eq!(heard.len(), 1, "no second transfer: {heard:?}");
        let closed = tokio::time::timeout(Duration::from_secs(10), primary.closed.recv()).await;
        assert_eq!(closed.unwrap(), Some(1), "message {at}");
    }
}

/// A FORMERR or a NOTIMP in the first message to a query with an OPT record asks once more, on a
/// new connection, with none, and the answer says that it carried none. An option in that answer
/// counts for nothing. A REFUSED asks no more. With a budget of one socket, the second transfer
/// still finds its place: the first gave it back.
#[tokio::test]
async fn a_formerr_or_a_notimp_to_the_opt_record_asks_once_more_without_one() {
    for (rcode, again) in [
        (Rcode::FORMERR, true),
        (Rcode::NOTIMP, true),
        (Rcode::REFUSED, false),
    ] {
        let mut primary = Primary::new(move |_, query| {
            if query.edns.is_some() {
                return vec![Act::Message(code(query, rcode))];
            }
            let mut acts = whole(query);
            let mut first = Message::response_to(query, 1232).into_owned();
            first.flags = first.flags.with_authoritative(true);
            first.answers = vec![soa(7), zone()[0].clone()];
            first.edns = Some(Edns::new(1232).with_expire(Some(Expire::Seconds(60))));
            let mut wire = Vec::new();
            first.write(&mut wire).unwrap();
            acts[0] = Act::Message(wire);
            acts
        })
        .await;
        let client = UpstreamClient::new().with_max_sockets(1);
        let received = axfr(&client, primary.address).await;
        let heard = primary.heard();
        match (again, received) {
            (true, Ok(received)) => {
                assert_eq!(received.transferred(), &whole_zone(), "{rcode}");
                assert!(!received.edns(), "{rcode}");
                assert_eq!(received.expire(), None, "{rcode}");
                assert_eq!(heard.len(), 2, "{rcode}: {heard:?}");
                assert_eq!(heard[0].wire, axfr_octets(heard[0].id(), true));
                assert_eq!(heard[1].wire, axfr_octets(heard[1].id(), false));
            }
            (
                false,
                Err(TransferFailed::Stream {
                    source: TransferError::Rcode(got),
                    ..
                }),
            ) => {
                assert_eq!(got, rcode);
                assert_eq!(heard.len(), 1, "{rcode}: {heard:?}");
            }
            (_, other) => panic!("{rcode}: {other:?}"),
        }
    }
}

/// The retry with no OPT record happens once, and only for the first message: a FORMERR to the
/// query with no OPT record, and a FORMERR in a later message, end the transfer with that code.
#[tokio::test]
async fn a_formerr_without_an_opt_record_or_after_the_first_message_ends_the_transfer() {
    let mut primary =
        Primary::new(|_, query| vec![Act::Message(code(query, Rcode::FORMERR))]).await;
    let ask = TransferAsk::axfr().with_edns(false);
    match transfer_of(&UpstreamClient::new(), primary.address, ask, LIMITS).await {
        Err(TransferFailed::Stream {
            source: TransferError::Rcode(Rcode::FORMERR),
            ..
        }) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(primary.heard().len(), 1);

    let mut primary = Primary::new(|_, query| {
        let mut acts = whole(query);
        acts[1] = Act::Message(code(query, Rcode::FORMERR));
        acts
    })
    .await;
    match axfr(&UpstreamClient::new(), primary.address).await {
        Err(TransferFailed::Stream {
            source: TransferError::Rcode(Rcode::FORMERR),
            ..
        }) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(primary.heard().len(), 1);
}

/// A FORMERR to the OPT record, then no message to the query with none before the wait ends: the
/// transfer fails with the code, all that the primary said. The control: a close with no message
/// on the second connection is a stream that ended early.
#[tokio::test(start_paused = true)]
async fn a_refusal_of_the_opt_record_then_no_message_fails_with_its_code() {
    within_two_hours(async {
        let mut primary = Primary::new(|count, query| match count {
            1 => vec![Act::Message(code(query, Rcode::FORMERR))],
            _ => Vec::new(),
        })
        .await;
        let started = Instant::now();
        match axfr(&UpstreamClient::new(), primary.address).await {
            Err(TransferFailed::Stream {
                source: TransferError::Rcode(Rcode::FORMERR),
                ..
            }) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(started.elapsed(), Duration::from_secs(30));
        assert_eq!(primary.heard().len(), 2);

        let primary = Primary::new(|count, query| match count {
            1 => vec![Act::Message(code(query, Rcode::FORMERR))],
            _ => vec![Act::Close],
        })
        .await;
        match axfr(&UpstreamClient::new(), primary.address).await {
            Err(TransferFailed::Stream {
                source: TransferError::Unfinished,
                ..
            }) => {}
            other => panic!("{other:?}"),
        }
    })
    .await;
}

/// A primary that sends a message every 29 seconds and never the end, as the script of
/// [`a_transfer_ends_at_its_time_or_its_deadline`] does.
fn endless(query: &Message<'_>) -> Vec<Act> {
    let mut acts = vec![Act::Message(message(query, vec![soa(7)]))];
    for at in 0..40 {
        acts.push(Act::Sleep(Duration::from_secs(29)));
        acts.push(Act::Message(message(
            query,
            vec![address(&format!("h{at}.example.test."), at)],
        )));
    }
    acts
}

/// Both tries count against the time of a transfer: a FORMERR after 29 seconds, then a retry
/// whose primary sends without end, fails at 10 minutes after the start of the first try, not of
/// the second. The clock is paused, so the time that passed is exactly that time.
#[tokio::test(start_paused = true)]
async fn both_tries_count_against_the_time_of_a_transfer() {
    within_two_hours(async {
        let mut primary = Primary::new(|count, query| match count {
            1 => vec![
                Act::Sleep(Duration::from_secs(29)),
                Act::Message(code(query, Rcode::FORMERR)),
            ],
            _ => endless(query),
        })
        .await;
        let started = Instant::now();
        match axfr(&UpstreamClient::new(), primary.address).await {
            Err(TransferFailed::Overran { .. }) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(started.elapsed(), Duration::from_secs(600));
        assert_eq!(primary.heard().len(), 2);
    })
    .await;
}

/// The retry with no OPT record fails with the code of the first answer only where it got no
/// message. A retry that got its first message and then paused past the wait fails as paused:
/// the primary did answer the query with no OPT record. The FORMERR comes after 29 seconds, so
/// the pause ends 30 seconds after the first message of the retry.
#[tokio::test(start_paused = true)]
async fn a_retry_that_got_a_message_fails_with_its_own_reason() {
    within_two_hours(async {
        let primary = Primary::new(|count, query| match count {
            1 => vec![
                Act::Sleep(Duration::from_secs(29)),
                Act::Message(code(query, Rcode::FORMERR)),
            ],
            _ => vec![Act::Message(message(query, vec![soa(7)]))],
        })
        .await;
        let started = Instant::now();
        match axfr(&UpstreamClient::new(), primary.address).await {
            Err(TransferFailed::Paused { .. }) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(started.elapsed(), Duration::from_secs(59));
    })
    .await;
}

/// A FORMERR to the OPT record, then a retry whose connect never ends: the queue of the listener
/// is full by then. The transfer fails with the code, all that the primary said, at the wait of
/// the connect, 10 seconds. The clock is paused, so the time that passed is exactly the fill of
/// the queue, which ends at a wait of one second, and that wait.
#[tokio::test(start_paused = true)]
async fn a_refusal_of_the_opt_record_then_a_connect_that_never_ends_fails_with_its_code() {
    within_two_hours(async {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let listener = socket.listen(1).unwrap();
        let address = listener.local_addr().unwrap();
        let (filled, full) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).await.unwrap();
            let mut wire = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut wire).await.unwrap();
            let query = Message::parse(&wire).unwrap();
            // No more accepts: fill the queue until a connect waits, and keep each filler open.
            let mut fillers = Vec::new();
            loop {
                let connect = TcpStream::connect(address);
                match tokio::time::timeout(Duration::from_secs(1), connect).await {
                    Ok(filler) => fillers.push(filler.unwrap()),
                    Err(_) => break,
                }
                assert!(fillers.len() < 16, "the queue took 16 connections");
            }
            let answer = code(&query, Rcode::FORMERR);
            let mut framed = u16::try_from(answer.len()).unwrap().to_be_bytes().to_vec();
            framed.extend(answer);
            stream.write_all(&framed).await.unwrap();
            let _ = full.await;
            drop((listener, fillers));
        });
        let started = Instant::now();
        let ended = axfr(&UpstreamClient::new(), address).await;
        let _ = filled.send(());
        match ended {
            Err(TransferFailed::Stream {
                source: TransferError::Rcode(Rcode::FORMERR),
                ..
            }) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(started.elapsed(), Duration::from_secs(11));
    })
    .await;
}

/// A transfer holds its place of the socket budget to its end. With a budget of one socket, a
/// transfer that waits on a pause of its primary leaves no place for a second transfer or for an
/// SOA check of a client that shares the budget. The control: after it ends, a transfer loads.
#[tokio::test(start_paused = true)]
async fn a_transfer_holds_its_place_of_the_budget_to_its_end() {
    within_two_hours(async {
        let mut primary = Primary::new(|_, query| {
            let mut acts = whole(query);
            acts.insert(1, Act::Sleep(Duration::from_secs(20)));
            acts
        })
        .await;
        let client = UpstreamClient::new().with_max_sockets(1);
        let first = tokio::spawn({
            let client = client.clone();
            let address = primary.address;
            async move { axfr(&client, address).await }
        });
        primary.heard.recv().await.expect("the query of the first");
        // The first message is read by now, and the primary pauses.
        tokio::time::sleep(Duration::from_secs(10)).await;
        match axfr(&client.clone(), primary.address).await {
            Err(TransferFailed::Socket(UpstreamError::NoSocketsLeft { limit: 1 })) => {}
            other => panic!("{other:?}"),
        }
        let until = Instant::now() + Duration::from_secs(5);
        match client
            .clone()
            .check_soa(primary.address, &apex(), None, until)
            .await
        {
            Err(crate::CheckFailed::Socket(UpstreamError::NoSocketsLeft { limit: 1 })) => {}
            other => panic!("{other:?}"),
        }
        let received = first.await.unwrap().unwrap();
        assert_eq!(received.transferred(), &whole_zone());
        let control = axfr(&client, primary.address).await;
        assert_eq!(control.unwrap().transferred(), &whole_zone());
    })
    .await;
}

/// A pause past the wait of 30 seconds fails the transfer at the end of the wait: before the first
/// message, between two messages, and inside a message, which has to arrive whole within the wait.
/// The control: a pause just under the wait before each message loads. The clock is paused, so
/// the time that passed is exactly the waits. The transfer closes its connection at each pause.
#[tokio::test(start_paused = true)]
async fn a_pause_past_the_message_wait_fails_the_transfer() {
    within_two_hours(async {
        let wait = Duration::from_secs(30);
        let past = wait + Duration::from_millis(1);
        let under = wait - Duration::from_millis(1);
        // The message at `at`, after a pause of `before`, its length, a pause of `after`, and the
        // rest of the message.
        let cases: [(&str, usize, Duration, Duration); 3] = [
            ("before the first message", 0, past, Duration::ZERO),
            ("between two messages", 1, past, Duration::ZERO),
            ("inside a message", 1, under, past - under),
        ];
        let client = UpstreamClient::new();
        for (case, at, before, after) in cases {
            let mut primary = Primary::new(move |_, query| {
                let mut acts = whole(query);
                let Act::Message(bytes) = acts.remove(at) else {
                    unreachable!()
                };
                let length = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                let inside = [
                    Act::Sleep(before),
                    Act::Octets(length),
                    Act::Sleep(after),
                    Act::Octets(bytes),
                ];
                acts.splice(at..at, inside);
                acts
            })
            .await;
            let started = Instant::now();
            match axfr(&client, primary.address).await {
                Err(TransferFailed::Paused { primary: from }) => {
                    assert_eq!(from, primary.address, "{case}");
                }
                other => panic!("{case}: {other:?}"),
            }
            assert_eq!(started.elapsed(), wait, "{case}");
            assert_closed(&mut primary, 1).await;
        }
        let primary = Primary::new(move |_, query| {
            whole(query)
                .into_iter()
                .flat_map(|act| [Act::Sleep(under), act])
                .collect()
        })
        .await;
        let started = Instant::now();
        let received = axfr(&client, primary.address).await.unwrap();
        assert_eq!(received.transferred(), &whole_zone());
        assert_eq!(started.elapsed(), under * 3);
    })
    .await;
}

/// A primary that sends a message just under each wait, and never the end, fails the transfer at
/// the end of its time of 10 minutes, or at the deadline of the caller where that comes first, also before the
/// first message. The clock is paused, so the time that passed is exactly that time. The transfer
/// closes its connection at each end.
#[tokio::test(start_paused = true)]
async fn a_transfer_ends_at_its_time_or_its_deadline() {
    within_two_hours(async {
        let mut primary = Primary::new(|_, query| endless(query)).await;
        let client = UpstreamClient::new();
        for (connection, until, waited) in [
            (1, Duration::from_secs(3600), Duration::from_secs(600)),
            (2, Duration::from_secs(45), Duration::from_secs(45)),
            (3, Duration::from_secs(10), Duration::from_secs(10)),
        ] {
            let started = Instant::now();
            let ended = client
                .transfer(
                    primary.address,
                    &apex(),
                    TransferAsk::axfr(),
                    None,
                    LIMITS,
                    started + until,
                )
                .await;
            match ended {
                Err(TransferFailed::Overran { primary: from }) => {
                    assert_eq!(from, primary.address);
                }
                other => panic!("{until:?}: {other:?}"),
            }
            assert_eq!(started.elapsed(), waited, "{until:?}");
            assert_closed(&mut primary, connection).await;
        }
        let mut silent = Primary::new(|_, _| Vec::new()).await;
        let started = Instant::now();
        let ended = client
            .transfer(
                silent.address,
                &apex(),
                TransferAsk::axfr(),
                None,
                LIMITS,
                started + Duration::from_secs(10),
            )
            .await;
        assert!(
            matches!(ended, Err(TransferFailed::Overran { .. })),
            "{ended:?}"
        );
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        assert_closed(&mut silent, 1).await;
    })
    .await;
}

/// With sources, the transfer connects from the first of the family of the primary, at each
/// transfer and never one at random. The control: with none, the system picks.
#[tokio::test]
async fn the_source_is_the_first_of_the_family_of_the_primary() {
    let second = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let third = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
    let cases = [
        (vec![], IpAddr::V4(Ipv4Addr::LOCALHOST)),
        (vec![second], second),
        (vec![IpAddr::V6(Ipv6Addr::LOCALHOST), third, second], third),
    ];
    for (sources, from) in cases {
        let client = UpstreamClient::new().with_sources(&sources);
        let mut primary = Primary::new(|_, query| whole(query)).await;
        for _ in 0..4 {
            let received = axfr(&client, primary.address).await.unwrap();
            assert_eq!(received.transferred(), &whole_zone());
        }
        let heard = primary.heard();
        assert_eq!(heard.len(), 4);
        assert!(
            heard.iter().all(|heard| heard.from.ip() == from),
            "{sources:?}: {heard:?}"
        );
    }
}

/// A client whose sources name none of the family of the primary connects to nothing: no fall back
/// to the choice of the system. A source that this machine does not hold fails its bind, and a
/// budget with no room sends nothing. Then a control transfer is the only query that the primary
/// heard.
#[tokio::test]
async fn a_transfer_that_cannot_go_out_sends_nothing() {
    let mut primary = Primary::new(|_, query| whole(query)).await;
    let client = UpstreamClient::new().with_sources(&[IpAddr::V6(Ipv6Addr::LOCALHOST)]);
    match axfr(&client, primary.address).await {
        Err(TransferFailed::Socket(UpstreamError::NoSource { address })) => {
            assert_eq!(address, Destination::Address(primary.address));
        }
        other => panic!("{other:?}"),
    }
    let client = UpstreamClient::new().with_sources(&[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
    match axfr(&client, primary.address).await {
        Err(TransferFailed::Socket(UpstreamError::Socket { source, .. })) => {
            assert_eq!(source.kind(), std::io::ErrorKind::AddrNotAvailable);
        }
        other => panic!("{other:?}"),
    }
    let client = UpstreamClient::new().with_max_sockets(0);
    match axfr(&client, primary.address).await {
        Err(TransferFailed::Socket(UpstreamError::NoSocketsLeft { limit: 0 })) => {}
        other => panic!("{other:?}"),
    }
    let control = axfr(&UpstreamClient::new(), primary.address).await;
    assert_eq!(control.unwrap().transferred(), &whole_zone());
    let heard = primary.heard();
    assert_eq!(heard.len(), 1, "the control alone: {heard:?}");
}

/// The ports that the operator excluded are not the source port of a transfer. The ports left are
/// 65000 to 65535, so a transfer that ignored the rule would pick one of them about once in 120.
#[tokio::test]
async fn the_transfer_keeps_off_the_excluded_ports() {
    let client = UpstreamClient::new().with_excluded_ports(&[1024..=30_000, 30_001..=64_999]);
    let mut primary = Primary::new(|_, query| whole(query)).await;
    for _ in 0..4 {
        axfr(&client, primary.address).await.unwrap();
    }
    let heard = primary.heard();
    assert_eq!(heard.len(), 4);
    assert!(
        heard.iter().all(|heard| heard.from.port() >= 65_000),
        "{heard:?}"
    );
}

/// The words of each reason, as `last_try` and the log show them.
#[test]
fn each_reason_has_its_words() {
    let primary: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let cases = [
        (
            TransferFailed::Stream {
                primary,
                source: TransferError::Unfinished,
            },
            "192.0.2.53:53 sent a transfer that this server refused: the transfer stopped before \
             its closing SOA record",
        ),
        (
            TransferFailed::Stream {
                primary,
                source: TransferError::Rcode(Rcode::REFUSED),
            },
            "192.0.2.53:53 sent a transfer that this server refused: the transfer ended with the \
             code REFUSED",
        ),
        (
            TransferFailed::Paused { primary },
            "192.0.2.53:53 sent no message of the transfer for 30 seconds",
        ),
        (
            TransferFailed::Overran { primary },
            "the transfer from 192.0.2.53:53 did not end before its deadline",
        ),
    ];
    for (failed, words) in cases {
        assert_eq!(failed.to_string(), words);
    }
}

/// The value of the octet counter in `text`, the render of a recorder, or 0 where it holds none.
fn octets_in(text: &str) -> u64 {
    text.lines()
        .find_map(|line| line.strip_prefix("dns_secondary_transfer_octets_total "))
        .map_or(0, |value| value.trim().parse().unwrap())
}

/// A whole transfer counts the octets of each of its messages, without the length of two octets
/// before each. Break: count the length too, and the count is 6 more.
#[tokio::test]
async fn a_whole_transfer_counts_the_octets_of_each_message() {
    let sent = Arc::new(Mutex::new(0usize));
    let counted = Arc::clone(&sent);
    let primary = Primary::new(move |_, query| {
        let acts = whole(query);
        for act in &acts {
            if let Act::Message(bytes) = act {
                *counted.lock().unwrap() += bytes.len();
            }
        }
        acts
    })
    .await;
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let received = axfr(&UpstreamClient::new(), primary.address).await.unwrap();
    assert_eq!(received.transferred(), &whole_zone());
    let sent = *sent.lock().unwrap();
    assert!(sent > 0);
    assert_eq!(octets_in(&handle.render()), u64::try_from(sent).unwrap());
}

/// A stream that the reader refuses at its second message counts the octets of both messages,
/// because both came in. Break: count only the messages of a whole transfer, and the count is 0.
#[tokio::test]
async fn a_refused_stream_counts_each_message_that_came_in() {
    let sent = Arc::new(Mutex::new(0usize));
    let counted = Arc::clone(&sent);
    let primary = Primary::new(move |_, query| {
        let first = message(query, vec![soa(7), zone()[0].clone()]);
        // A record outside the zone, which the reader refuses.
        let second = message(query, vec![address("www.other.test.", 9)]);
        *counted.lock().unwrap() += first.len() + second.len();
        vec![Act::Message(first), Act::Message(second)]
    })
    .await;
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let failed = axfr(&UpstreamClient::new(), primary.address)
        .await
        .unwrap_err();
    assert!(
        matches!(
            failed,
            TransferFailed::Stream {
                source: TransferError::OutOfZone(_),
                ..
            }
        ),
        "{failed:?}"
    );
    let sent = u64::try_from(*sent.lock().unwrap()).unwrap();
    assert_eq!(octets_in(&handle.render()), sent);
}

#[allow(clippy::unwrap_used, clippy::expect_used)]
mod gate;
// The fake signs with the fixture of `tadoru-core`, which a release build lacks.
#[cfg(debug_assertions)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tsig;
