//! The SOA check against a fake primary on loopback, which listens over UDP and TCP on one port.
//! Each test reads the queries that the primary heard, and the octets of a query are held to
//! literals written by hand from RFC 1035 and RFC 6891, not to the writer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dns_proto::{Flags, Opcode, Record, Ttl};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

use super::*;

/// The wait of each send in these tests. Every reply of the fake primary leaves at once, so it
/// only bounds the tests that wait for a reply that never comes.
const WAIT: Duration = Duration::from_millis(300);

/// The question of every query: `example.test.` SOA IN.
const QUESTION: &[u8] = b"\x07example\x04test\x00\x00\x06\x00\x01";

/// The OPT record of a query with EDNS: the root, type 41, a payload of 1232, extended code,
/// version and flags all 0 (DO clear), and the data of 4 octets of EDNS EXPIRE with no data.
const OPT_WITH_EXPIRE: &[u8] = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x04\x00\x09\x00\x00";

fn apex() -> Name<'static> {
    Name::from_text("example.test.").unwrap()
}

fn soa_of(owner: &str, class: Class, serial: u32) -> Record<'static> {
    let name = |text: &str| Name::from_text(text).unwrap();
    Record::new(
        name(owner),
        class,
        Ttl::new(3600).unwrap(),
        RData::Soa(Soa {
            mname: name("ns1.example.test."),
            rname: name("hostmaster.example.test."),
            serial: Serial::new(serial),
            refresh: 3600,
            retry: 900,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

fn soa(serial: u32) -> Record<'static> {
    soa_of("example.test.", Class::IN, serial)
}

/// The octets of the query that a check sends with `id`, from RFC 1035 section 4.1: the header
/// with every flag clear (QR, OPCODE 0, AA, TC, RD), one question, and the OPT record where `edns`.
fn query_octets(id: u16, edns: bool) -> Vec<u8> {
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend([0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, u8::from(edns)]);
    wire.extend(QUESTION);
    if edns {
        wire.extend(OPT_WITH_EXPIRE);
    }
    wire
}

/// An answer to `query`: NOERROR with AA set, the records of `answers`, and EDNS EXPIRE of
/// `expire` seconds where the query carried an OPT record and `expire` is set.
fn answer(
    query: &Message<'_>,
    answers: Vec<Record<'static>>,
    expire: Option<u32>,
) -> Message<'static> {
    let mut reply = Message::response_to(query, 1232).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    reply.answers = answers;
    if let Some(seconds) = expire {
        reply.edns = reply
            .edns
            .map(|edns| edns.with_expire(Some(Expire::Seconds(seconds))));
    }
    reply
}

fn octets(message: &Message<'_>) -> Vec<u8> {
    let mut wire = Vec::new();
    message.write(&mut wire).unwrap();
    wire
}

/// The answer of serial `serial` with EDNS EXPIRE of one day, in octets.
fn good(query: &Message<'_>, serial: u32) -> Vec<u8> {
    octets(&answer(query, vec![soa(serial)], Some(86_400)))
}

/// What the fake primary sends back for one query over UDP.
enum Out {
    /// A datagram from the port that the query went to.
    Datagram(Vec<u8>),
    /// A datagram from another port of the primary.
    FromOtherPort(Vec<u8>),
}

/// One query that the primary heard.
#[derive(Debug)]
struct Heard {
    from: SocketAddr,
    wire: Vec<u8>,
    tcp: bool,
}

impl Heard {
    fn id(&self) -> u16 {
        u16::from_be_bytes([self.wire[0], self.wire[1]])
    }
}

/// A fake primary on `127.0.0.1`, over UDP and TCP on one port. For its `n`th datagram, from 1,
/// it sends what `udp` gives. For each query over TCP it sends the message that `tcp` gives, framed
/// by its length, or closes the connection where it gives none. A primary that holds its streams
/// reads each query over TCP and keeps the connection open with no answer. `accepts` logs each
/// TCP connection that it accepted, a query on it or not.
struct Primary {
    address: SocketAddr,
    heard: mpsc::UnboundedReceiver<Heard>,
    accepts: crate::gate::accepts::Accepts,
}

impl Primary {
    async fn new<U, T>(udp: U, tcp: T) -> Self
    where
        U: FnMut(usize, &Message<'_>) -> Vec<Out> + Send + 'static,
        T: FnMut(&Message<'_>) -> Option<Vec<u8>> + Send + 'static,
    {
        Self::with_streams(udp, tcp, false).await
    }

    /// A primary that answers TC over UDP, and holds each stream open with no answer.
    async fn holding() -> Self {
        Self::with_streams(
            |_, query| vec![Out::Datagram(truncated(query, false))],
            |_| None,
            true,
        )
        .await
    }

    async fn with_streams<U, T>(mut udp: U, mut tcp: T, hold: bool) -> Self
    where
        U: FnMut(usize, &Message<'_>) -> Vec<Out> + Send + 'static,
        T: FnMut(&Message<'_>) -> Option<Vec<u8>> + Send + 'static,
    {
        let (socket, listener) = loop {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = socket.local_addr().unwrap().port();
            if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
                break (socket, listener);
            }
        };
        let address = socket.local_addr().unwrap();
        let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (seen, heard) = mpsc::unbounded_channel();
        let seen_tcp = seen.clone();
        let (noted, accepts) = crate::gate::accepts::log();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            let mut count = 0;
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                count += 1;
                let wire = buffer[..len].to_vec();
                let query = Message::parse(&wire).expect("a query that reads");
                let _ = seen.send(Heard {
                    from,
                    wire: wire.clone(),
                    tcp: false,
                });
                for out in udp(count, &query) {
                    match out {
                        Out::Datagram(bytes) => socket.send_to(&bytes, from).await.unwrap(),
                        Out::FromOtherPort(bytes) => other.send_to(&bytes, from).await.unwrap(),
                    };
                }
            }
        });
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut stream, from)) = listener.accept().await {
                noted.note(from);
                // A connection that closes with no whole query on it carries nothing to answer.
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    continue;
                }
                let mut wire = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                if stream.read_exact(&mut wire).await.is_err() {
                    continue;
                }
                let query = Message::parse(&wire).expect("a query that reads");
                let _ = seen_tcp.send(Heard {
                    from,
                    wire: wire.clone(),
                    tcp: true,
                });
                if hold {
                    held.push(stream);
                    continue;
                }
                if let Some(bytes) = tcp(&query) {
                    let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend(bytes);
                    stream.write_all(&framed).await.unwrap();
                }
            }
        });
        Self {
            address,
            heard,
            accepts,
        }
    }

    /// A primary that answers over UDP alone, with what `udp` gives.
    async fn udp<U>(udp: U) -> Self
    where
        U: FnMut(usize, &Message<'_>) -> Vec<Out> + Send + 'static,
    {
        Self::new(udp, |_| None).await
    }

    /// Every query heard by now. Each test calls it after the check ended, and every query of a
    /// check went out before it ended, so each is in the channel or on its way through loopback.
    fn heard(&mut self) -> Vec<Heard> {
        let mut all = Vec::new();
        while let Ok(one) = self.heard.try_recv() {
            all.push(one);
        }
        all
    }
}

/// A check of `apex()` at `primary`, with the short wait of these tests and a deadline of ten
/// seconds that no test reaches.
async fn check(client: &UpstreamClient, primary: SocketAddr) -> Result<Checked, CheckFailed> {
    let until = Instant::now() + Duration::from_secs(10);
    client
        .check_soa_waiting(primary, &apex(), until, WAIT)
        .await
}

/// A check that a control check after it ran, so every datagram of the first is at the primary.
/// The control's query is the last that the primary heard.
async fn heard_after(primary: &mut Primary) -> Vec<Heard> {
    let control = check(&UpstreamClient::new(), primary.address).await;
    assert!(control.is_ok(), "the control check reads: {control:?}");
    let mut heard = primary.heard();
    heard.pop().expect("the control's query");
    heard
}

/// An answer of NOERROR with AA set and one SOA record of the apex gives its SOA, and the seconds
/// of its EDNS EXPIRE. The query is one question with RD clear and an OPT record that asks for EDNS
/// EXPIRE with no data, and DO clear.
#[tokio::test]
async fn a_check_gives_the_serial_and_the_expire_of_its_answer() {
    let mut primary = Primary::udp(|_, query| vec![Out::Datagram(good(query, 2026_1201))]).await;
    let checked = check(&UpstreamClient::new(), primary.address)
        .await
        .unwrap();
    assert_eq!(checked.serial(), Serial::new(2026_1201));
    assert_eq!(checked.soa().expire, 604_800);
    assert_eq!(checked.expire(), Some(86_400));
    assert!(checked.edns());
    let heard = primary.heard();
    assert_eq!(heard.len(), 1, "one query: {heard:?}");
    assert!(!heard[0].tcp);
    assert_eq!(heard[0].wire, query_octets(heard[0].id(), true));
    assert_eq!(heard[0].from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
}

/// EDNS EXPIRE of four octets is the expire. No option, an option of another length, and an option
/// in an answer to a query that carried no OPT record are none, so the timer follows the SOA.
#[tokio::test]
async fn only_an_expire_of_four_octets_is_an_expire() {
    // An answer with EDNS EXPIRE of `value`, written by hand into its OPT record, the last record.
    fn with_option(query: &Message<'_>, value: &[u8]) -> Vec<u8> {
        let mut wire = octets(&answer(query, vec![soa(7)], None));
        let len = wire.len();
        let data = 4 + u16::try_from(value.len()).unwrap();
        wire[len - 2..].copy_from_slice(&data.to_be_bytes());
        wire.extend([0x00, 0x09]);
        wire.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        wire.extend(value);
        wire
    }
    let cases: [(&[u8], Option<u32>); 5] = [
        (b"\x00\x01\x51\x80", Some(86_400)),
        (b"\x00\x00\x00\x00", Some(0)),
        (b"\x00\x01\x51", None),
        (b"\x00\x00\x00\x01\x00", None),
        (b"", None),
    ];
    for (value, expire) in cases {
        let sent = value.to_vec();
        let primary =
            Primary::udp(move |_, query| vec![Out::Datagram(with_option(query, &sent))]).await;
        let checked = check(&UpstreamClient::new(), primary.address)
            .await
            .unwrap();
        assert_eq!(checked.expire(), expire, "the option {value:?}");
    }
    let primary =
        Primary::udp(|_, query| vec![Out::Datagram(octets(&answer(query, vec![soa(7)], None)))])
            .await;
    assert_eq!(
        check(&UpstreamClient::new(), primary.address)
            .await
            .unwrap()
            .expire(),
        None
    );

    // A FORMERR to the OPT record, then an answer that carries the option anyway.
    let primary = Primary::udp(|count, query| {
        let mut reply = answer(query, vec![soa(7)], None);
        if count == 1 {
            reply.set_rcode(Rcode::FORMERR);
            reply.edns = None;
            reply.answers.clear();
            return vec![Out::Datagram(octets(&reply))];
        }
        reply.edns = Some(Edns::new(1232).with_expire(Some(Expire::Seconds(60))));
        vec![Out::Datagram(octets(&reply))]
    })
    .await;
    let checked = check(&UpstreamClient::new(), primary.address)
        .await
        .unwrap();
    assert!(!checked.edns());
    assert_eq!(checked.expire(), None);
}

/// Each fault of an answer fails the check with its reason, after one query: a code other than
/// NOERROR, AA clear, and an answer section without exactly one SOA record of the apex in class IN.
/// The control, the same answer with no fault, gives the serial.
#[tokio::test]
async fn each_fault_of_an_answer_fails_the_check() {
    type Fault = fn(&mut Message<'static>);
    let faults: [(&str, Fault); 9] = [
        ("refused", |reply| reply.set_rcode(Rcode::REFUSED)),
        ("servfail", |reply| reply.set_rcode(Rcode::SERVFAIL)),
        ("nxdomain", |reply| reply.set_rcode(Rcode::NXDOMAIN)),
        ("aa clear", |reply| {
            reply.flags = reply.flags.with_authoritative(false)
        }),
        ("soa in the authority", |reply| {
            reply.authorities = std::mem::take(&mut reply.answers);
        }),
        ("two soa", |reply| reply.answers.push(soa(8))),
        ("soa of another owner", |reply| {
            reply.answers = vec![soa_of("www.example.test.", Class::IN, 7)];
        }),
        ("soa of another class", |reply| {
            reply.answers = vec![soa_of("example.test.", Class::CH, 7)];
        }),
        ("no fault", |_| {}),
    ];
    for (case, fault) in faults {
        let mut primary = Primary::udp(move |_, query| {
            let mut reply = answer(query, vec![soa(7)], None);
            fault(&mut reply);
            vec![Out::Datagram(octets(&reply))]
        })
        .await;
        let checked = check(&UpstreamClient::new(), primary.address).await;
        let address = primary.address;
        match (case, checked) {
            ("refused", Err(CheckFailed::Code { primary, rcode })) => {
                assert_eq!((primary, rcode), (address, Rcode::REFUSED));
            }
            ("servfail", Err(CheckFailed::Code { rcode, .. })) => {
                assert_eq!(rcode, Rcode::SERVFAIL);
            }
            ("nxdomain", Err(CheckFailed::Code { rcode, .. })) => {
                assert_eq!(rcode, Rcode::NXDOMAIN);
            }
            ("aa clear", Err(CheckFailed::NotAuthoritative { primary })) => {
                assert_eq!(primary, address);
            }
            ("soa in the authority", Err(CheckFailed::SoaCount { count: 0, .. }))
            | ("two soa", Err(CheckFailed::SoaCount { count: 2, .. }))
            | ("soa of another owner", Err(CheckFailed::SoaCount { count: 0, .. }))
            | ("soa of another class", Err(CheckFailed::SoaCount { count: 0, .. })) => {}
            ("no fault", Ok(checked)) => assert_eq!(checked.serial(), Serial::new(7)),
            (case, other) => panic!("{case}: {other:?}"),
        }
        assert_eq!(primary.heard().len(), 1, "{case}: one query");
    }
}

/// The words of each reason, as `last_try` and the log show them.
#[test]
fn each_reason_has_its_words() {
    let primary: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let cases = [
        (
            CheckFailed::Unanswered {
                primary,
                sends: 3,
                unreachable: 2,
                dropped: 1,
            },
            "192.0.2.53:53 gave no answer to the SOA query, sent 3 times. Errors that the system \
             reported, such as an unreachable primary: 2. Datagrams that came back and were not \
             the answer: 1",
        ),
        (
            CheckFailed::Code {
                primary,
                rcode: Rcode::REFUSED,
            },
            "192.0.2.53:53 answered the SOA query with REFUSED",
        ),
        (
            CheckFailed::NotAuthoritative { primary },
            "192.0.2.53:53 answered the SOA query without authority for the zone",
        ),
        (
            CheckFailed::SoaCount { primary, count: 2 },
            "192.0.2.53:53 answered the SOA query with 2 SOA records of the apex, not one",
        ),
        (
            CheckFailed::StreamMismatch { primary },
            "192.0.2.53:53 sent a message over TCP that does not answer the SOA query",
        ),
        (
            CheckFailed::TruncatedOverStream { primary },
            "192.0.2.53:53 set TC in its answer over TCP",
        ),
    ];
    for (failed, words) in cases {
        assert_eq!(failed.to_string(), words);
    }
}

/// A FORMERR or a NOTIMP to the query with an OPT record asks once more with none, and the answer
/// to that query says that it carried none. A REFUSED to the same query asks no more.
#[tokio::test]
async fn a_formerr_or_a_notimp_to_the_opt_record_asks_once_more_without_one() {
    for (code, again) in [
        (Rcode::FORMERR, true),
        (Rcode::NOTIMP, true),
        (Rcode::REFUSED, false),
    ] {
        let mut primary = Primary::udp(move |_, query| {
            let mut reply = answer(query, vec![soa(7)], None);
            if query.edns.is_some() {
                reply.set_rcode(code);
                reply.edns = None;
                reply.answers.clear();
            }
            vec![Out::Datagram(octets(&reply))]
        })
        .await;
        let checked = check(&UpstreamClient::new(), primary.address).await;
        let heard = primary.heard();
        match (again, checked) {
            (true, Ok(checked)) => {
                assert_eq!(checked.serial(), Serial::new(7));
                assert!(!checked.edns(), "{code}");
                assert_eq!(heard.len(), 2, "{code}: {heard:?}");
                assert_eq!(heard[0].wire, query_octets(heard[0].id(), true));
                assert_eq!(heard[1].wire, query_octets(heard[1].id(), false));
            }
            (false, Err(CheckFailed::Code { rcode, .. })) => {
                assert_eq!(rcode, code);
                assert_eq!(heard.len(), 1, "{code}: {heard:?}");
            }
            (_, other) => panic!("{code}: {other:?}"),
        }
    }
}

/// A FORMERR to the query with no OPT record ends the check with that code: the retry with no
/// OPT record happens once.
#[tokio::test]
async fn a_formerr_to_the_query_without_an_opt_record_ends_the_check() {
    let mut primary = Primary::udp(|_, query| {
        let mut reply = answer(query, Vec::new(), None);
        reply.set_rcode(Rcode::FORMERR);
        reply.edns = None;
        vec![Out::Datagram(octets(&reply))]
    })
    .await;
    match check(&UpstreamClient::new(), primary.address).await {
        Err(CheckFailed::Code { rcode, .. }) => assert_eq!(rcode, Rcode::FORMERR),
        other => panic!("{other:?}"),
    }
    assert_eq!(primary.heard().len(), 2);
}

/// A FORMERR or a NOTIMP to the query with an OPT record, where the query with none then gets no
/// answer, fails the check with that code: it is all that the primary said. Once with a primary
/// that is silent to each query with no OPT record, and once with a deadline just past the first
/// answer, so the query with none ends at that deadline. The clock is paused, so the time that
/// passed is exactly the waits.
#[tokio::test(start_paused = true)]
async fn a_refusal_of_the_opt_record_then_no_answer_fails_with_its_code() {
    within_a_minute(async {
        let client = UpstreamClient::new();
        for (code, until, sends, waited) in [
            (Rcode::FORMERR, Duration::from_secs(10), 4, 3 * WAIT),
            (
                Rcode::NOTIMP,
                Duration::from_millis(1),
                2,
                Duration::from_millis(1),
            ),
        ] {
            let mut primary = Primary::udp(move |_, query| {
                if query.edns.is_none() {
                    return Vec::new();
                }
                let mut reply = answer(query, Vec::new(), None);
                reply.set_rcode(code);
                reply.edns = None;
                vec![Out::Datagram(octets(&reply))]
            })
            .await;
            let started = Instant::now();
            let checked = client
                .check_soa_waiting(primary.address, &apex(), started + until, WAIT)
                .await;
            match checked {
                Err(CheckFailed::Code { primary: at, rcode }) => {
                    assert_eq!((at, rcode), (primary.address, code));
                }
                other => panic!("{code}: {other:?}"),
            }
            assert_eq!(started.elapsed(), waited, "{code}");
            assert_eq!(primary.heard().len(), sends, "{code}");
        }
    })
    .await;
}

/// A query with no reply goes out three times, each with an ID of its own, and the check then
/// fails as unanswered. A reply to the second send ends the check there.
#[tokio::test]
async fn a_query_without_a_reply_goes_out_three_times() {
    let mut primary = Primary::udp(|_, _| Vec::new()).await;
    match check(&UpstreamClient::new(), primary.address).await {
        Err(CheckFailed::Unanswered {
            primary: at,
            sends,
            unreachable,
            dropped,
        }) => assert_eq!(
            (at, sends, unreachable, dropped),
            (primary.address, 3, 0, 0)
        ),
        other => panic!("{other:?}"),
    }
    let heard = primary.heard();
    assert_eq!(heard.len(), 3);
    for one in &heard {
        assert_eq!(one.wire, query_octets(one.id(), true));
    }

    let mut primary = Primary::udp(|count, query| match count {
        2 => vec![Out::Datagram(good(query, 7))],
        _ => Vec::new(),
    })
    .await;
    let checked = check(&UpstreamClient::new(), primary.address)
        .await
        .unwrap();
    assert_eq!(checked.serial(), Serial::new(7));
    assert_eq!(primary.heard().len(), 2);
}

/// A test under a paused clock, which fails where it does not end within a minute of that clock:
/// a wait with no deadline then fails at once, rather than holds the run.
async fn within_a_minute<F: std::future::Future>(test: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .expect("the test ended within a minute of the paused clock")
}

/// The check never waits past its deadline: a deadline that already passed sends nothing, and one
/// shorter than a wait ends the check after the first send, at the deadline and not at the end of
/// the wait of two seconds. The clock is paused, so the time that passed is exactly the wait.
#[tokio::test(start_paused = true)]
async fn the_check_ends_at_its_deadline() {
    within_a_minute(async {
        let mut primary = Primary::udp(|_, _| Vec::new()).await;
        let client = UpstreamClient::new();
        let now = Instant::now();
        match client.check_soa(primary.address, &apex(), None, now).await {
            Err(CheckFailed::Unanswered { sends: 0, .. }) => {}
            other => panic!("{other:?}"),
        }
        let started = Instant::now();
        let until = started + Duration::from_millis(200);
        match client
            .check_soa(primary.address, &apex(), None, until)
            .await
        {
            Err(CheckFailed::Unanswered { sends: 1, .. }) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(started.elapsed(), Duration::from_millis(200));
        assert!(primary.heard().len() <= 1);
    })
    .await;
}

/// A primary that takes the connection over TCP and never answers: the check fails with the
/// timeout of the wait, or at `until` where that comes first. The clock is paused, so the time
/// that passed is exactly that wait.
#[tokio::test(start_paused = true)]
async fn a_stream_with_no_answer_ends_at_its_wait() {
    within_a_minute(async {
        let client = UpstreamClient::new();
        for (until, waited) in [
            (Duration::from_secs(10), WAIT),
            (Duration::from_millis(100), Duration::from_millis(100)),
        ] {
            let mut primary = Primary::holding().await;
            let started = Instant::now();
            let checked = client
                .check_soa_waiting(primary.address, &apex(), started + until, WAIT)
                .await;
            match checked {
                Err(CheckFailed::Socket(UpstreamError::TimedOut { address })) => {
                    assert_eq!(address, Destination::Address(primary.address));
                }
                other => panic!("{until:?}: {other:?}"),
            }
            assert_eq!(started.elapsed(), waited, "{until:?}");
            let heard = primary.heard();
            assert_eq!(heard.len(), 2, "{heard:?}");
            assert!(heard[1].tcp);
        }
    })
    .await;
}

/// A reply with another ID is dropped, and the wait goes on to the true reply. Alone, it leaves
/// the check unanswered, and counted as dropped.
#[tokio::test]
async fn a_reply_with_a_forged_id_is_dropped() {
    fn forged(query: &Message<'_>) -> Vec<u8> {
        let mut reply = answer(query, vec![soa(99)], Some(1));
        reply.id ^= 0x5a5a;
        octets(&reply)
    }
    let primary =
        Primary::udp(|_, query| vec![Out::Datagram(forged(query)), Out::Datagram(good(query, 7))])
            .await;
    let checked = check(&UpstreamClient::new(), primary.address)
        .await
        .unwrap();
    assert_eq!(checked.serial(), Serial::new(7));
    assert_eq!(checked.expire(), Some(86_400));

    let primary = Primary::udp(|_, query| vec![Out::Datagram(forged(query))]).await;
    match check(&UpstreamClient::new(), primary.address).await {
        Err(CheckFailed::Unanswered { sends, dropped, .. }) => assert_eq!((sends, dropped), (3, 3)),
        other => panic!("{other:?}"),
    }
}

/// A reply from another port of the primary, with the right ID, never reaches the check: the
/// socket is connected, so the system drops it. The wait goes on to the true reply. Alone, it
/// leaves the check unanswered, with nothing dropped by the check itself.
#[tokio::test]
async fn a_reply_from_another_port_is_dropped() {
    let primary = Primary::udp(|_, query| {
        vec![
            Out::FromOtherPort(good(query, 99)),
            Out::Datagram(good(query, 7)),
        ]
    })
    .await;
    let checked = check(&UpstreamClient::new(), primary.address)
        .await
        .unwrap();
    assert_eq!(checked.serial(), Serial::new(7));

    let primary = Primary::udp(|_, query| vec![Out::FromOtherPort(good(query, 99))]).await;
    match check(&UpstreamClient::new(), primary.address).await {
        Err(CheckFailed::Unanswered { sends, dropped, .. }) => assert_eq!((sends, dropped), (3, 0)),
        other => panic!("{other:?}"),
    }
}

/// A reply with the ID of the query and another question, or one that does not read, is dropped
/// as a forged one is.
#[tokio::test]
async fn a_reply_to_another_question_or_one_that_does_not_read_is_dropped() {
    fn other_question(query: &Message<'_>) -> Vec<u8> {
        let mut reply = answer(query, vec![soa(99)], None);
        reply.questions[0].qtype = RecordType::A;
        octets(&reply)
    }
    fn cut(query: &Message<'_>) -> Vec<u8> {
        let mut wire = good(query, 99);
        wire.truncate(wire.len() - 3);
        wire
    }
    for bad in [other_question as fn(&Message<'_>) -> Vec<u8>, cut] {
        let primary = Primary::udp(move |_, query| {
            vec![Out::Datagram(bad(query)), Out::Datagram(good(query, 7))]
        })
        .await;
        let checked = check(&UpstreamClient::new(), primary.address)
            .await
            .unwrap();
        assert_eq!(checked.serial(), Serial::new(7));
        let primary = Primary::udp(move |_, query| vec![Out::Datagram(bad(query))]).await;
        match check(&UpstreamClient::new(), primary.address).await {
            Err(CheckFailed::Unanswered { dropped: 3, .. }) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// The reply of a datagram with TC set, whole or cut inside a record.
fn truncated(query: &Message<'_>, cut: bool) -> Vec<u8> {
    let mut reply = answer(query, vec![soa(5)], None);
    reply.flags = reply.flags.with_truncated(true);
    let mut wire = octets(&reply);
    if cut {
        wire.truncate(wire.len() - 3);
    }
    wire
}

/// An answer with TC set asks again over TCP, from the same source, with the OPT record and EDNS
/// EXPIRE, and the answer over TCP is the answer of the check. A datagram with TC cut inside a
/// record does the same. The control: the same cut datagram with TC clear is dropped.
#[tokio::test]
async fn a_truncated_answer_asks_again_over_tcp() {
    for cut in [false, true] {
        let mut primary = Primary::new(
            move |_, query| vec![Out::Datagram(truncated(query, cut))],
            |query| Some(good(query, 8)),
        )
        .await;
        let checked = check(&UpstreamClient::new(), primary.address)
            .await
            .unwrap();
        assert_eq!(checked.serial(), Serial::new(8), "cut {cut}");
        assert_eq!(checked.expire(), Some(86_400));
        let heard = primary.heard();
        assert_eq!(heard.len(), 2, "{heard:?}");
        assert!(!heard[0].tcp && heard[1].tcp);
        assert_eq!(heard[1].wire, query_octets(heard[1].id(), true));
        assert_eq!(heard[1].from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    let mut primary = Primary::new(
        |_, query| {
            let mut wire = good(query, 5);
            wire.truncate(wire.len() - 3);
            vec![Out::Datagram(wire)]
        },
        |query| Some(good(query, 8)),
    )
    .await;
    match check(&UpstreamClient::new(), primary.address).await {
        Err(CheckFailed::Unanswered { dropped: 3, .. }) => {}
        other => panic!("{other:?}"),
    }
    assert!(primary.heard().iter().all(|heard| !heard.tcp));
}

/// After a FORMERR to the OPT record, the query over TCP after TC carries no OPT record either.
#[tokio::test]
async fn the_query_over_tcp_keeps_the_form_of_the_query_over_udp() {
    let mut primary = Primary::new(
        |_, query| {
            if query.edns.is_some() {
                let mut reply = answer(query, Vec::new(), None);
                reply.set_rcode(Rcode::NOTIMP);
                reply.edns = None;
                return vec![Out::Datagram(octets(&reply))];
            }
            vec![Out::Datagram(truncated(query, false))]
        },
        |query| Some(good(query, 8)),
    )
    .await;
    let checked = check(&UpstreamClient::new(), primary.address)
        .await
        .unwrap();
    assert!(!checked.edns());
    let heard = primary.heard();
    assert_eq!(heard.len(), 3, "{heard:?}");
    assert!(heard[2].tcp);
    assert_eq!(heard[2].wire, query_octets(heard[2].id(), false));
}

/// Each fault of the answer over TCP fails the check: TC set again, another ID, an answer that does
/// not read, a connection that closes with no answer, and a fault of the answer itself.
#[tokio::test]
async fn each_fault_of_the_answer_over_tcp_fails_the_check() {
    type Over = fn(&Message<'_>) -> Option<Vec<u8>>;
    let faults: [(&str, Over); 5] = [
        ("tc", |query| Some(truncated(query, false))),
        ("another id", |query| {
            let mut reply = answer(query, vec![soa(8)], None);
            reply.id ^= 1;
            Some(octets(&reply))
        }),
        ("does not read", |query| {
            let mut wire = good(query, 8);
            wire.truncate(wire.len() - 3);
            Some(wire)
        }),
        ("closed", |_| None),
        ("aa clear", |query| {
            let mut reply = answer(query, vec![soa(8)], None);
            reply.flags = reply.flags.with_authoritative(false);
            Some(octets(&reply))
        }),
    ];
    for (case, over) in faults {
        let primary = Primary::new(
            |_, query| vec![Out::Datagram(truncated(query, false))],
            over,
        )
        .await;
        let address = primary.address;
        match (case, check(&UpstreamClient::new(), address).await) {
            ("tc", Err(CheckFailed::TruncatedOverStream { primary }))
            | ("another id", Err(CheckFailed::StreamMismatch { primary }))
            | ("does not read", Err(CheckFailed::StreamUnreadable { primary, .. }))
            | ("aa clear", Err(CheckFailed::NotAuthoritative { primary })) => {
                assert_eq!(primary, address, "{case}");
            }
            ("closed", Err(CheckFailed::Socket(UpstreamError::Socket { source, .. }))) => {
                assert_eq!(source.kind(), std::io::ErrorKind::UnexpectedEof);
            }
            (case, other) => panic!("{case}: {other:?}"),
        }
    }
}

/// With sources, the query goes out from the first of the family of the primary, over UDP and over
/// TCP after TC, at each check and never one at random. The control: with none, the system picks.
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
        let mut primary = Primary::new(
            |_, query| vec![Out::Datagram(truncated(query, false))],
            |query| Some(good(query, 8)),
        )
        .await;
        for _ in 0..4 {
            assert_eq!(
                check(&client, primary.address).await.unwrap().serial(),
                Serial::new(8)
            );
        }
        let heard = primary.heard();
        assert_eq!(heard.len(), 8);
        assert!(
            heard.iter().all(|heard| heard.from.ip() == from),
            "{sources:?}: {heard:?}"
        );
    }
}

/// A client whose sources name none of the family of the primary sends nothing: no fall back to
/// the choice of the system. A source that this machine does not hold fails its bind.
#[tokio::test]
async fn a_family_that_the_sources_do_not_name_sends_nothing() {
    let mut primary = Primary::udp(|_, query| vec![Out::Datagram(good(query, 7))]).await;
    let client = UpstreamClient::new().with_sources(&[IpAddr::V6(Ipv6Addr::LOCALHOST)]);
    match check(&client, primary.address).await {
        Err(CheckFailed::Socket(UpstreamError::NoSource { address })) => {
            assert_eq!(address, Destination::Address(primary.address));
        }
        other => panic!("{other:?}"),
    }
    let v6: SocketAddr = (Ipv6Addr::LOCALHOST, primary.address.port()).into();
    let client = UpstreamClient::new().with_sources(&[IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    match check(&client, v6).await {
        Err(CheckFailed::Socket(UpstreamError::NoSource { .. })) => {}
        other => panic!("{other:?}"),
    }
    let client = UpstreamClient::new().with_sources(&[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
    match check(&client, primary.address).await {
        Err(CheckFailed::Socket(UpstreamError::Socket { source, .. })) => {
            assert_eq!(source.kind(), std::io::ErrorKind::AddrNotAvailable);
        }
        other => panic!("{other:?}"),
    }
    assert!(heard_after(&mut primary).await.is_empty());
}

/// A port where nothing listens answers each send with ICMP. Anybody who knows the port can forge
/// that error, so it ends neither the check nor the send: each send waits to its deadline for a
/// true reply, the check sends three times and counts each error, and then fails as unanswered.
/// The clock is paused, so the time that passed is exactly the three waits.
#[tokio::test(start_paused = true)]
async fn an_icmp_error_ends_neither_the_send_nor_the_check() {
    within_a_minute(async {
        let closed = {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            socket.local_addr().unwrap()
        };
        let started = Instant::now();
        match check(&UpstreamClient::new(), closed).await {
            Err(CheckFailed::Unanswered {
                primary,
                sends,
                unreachable,
                dropped,
            }) => assert_eq!((primary, sends, unreachable, dropped), (closed, 3, 3, 0)),
            other => panic!("{other:?}"),
        }
        assert_eq!(started.elapsed(), 3 * WAIT);
    })
    .await;
}

/// An error that the socket reports, such as a forged ICMP parameter problem, and then the true
/// reply in the same send: the check reads the reply, after one query. Any error of a read keeps
/// the send, also one outside the errors that say the primary cannot be reached (`ENOBUFS`).
#[tokio::test]
async fn an_error_before_the_true_reply_keeps_the_send() {
    for code in [71, 90, 111, 105] {
        let mut primary = Primary::udp(|_, query| vec![Out::Datagram(good(query, 7))]).await;
        hooks::fail_reads(primary.address, &[code]);
        let checked = check(&UpstreamClient::new(), primary.address).await;
        assert_eq!(checked.unwrap().serial(), Serial::new(7), "error {code}");
        assert_eq!(primary.heard().len(), 1, "error {code}");
    }
}

/// More than eight errors in one send end that send, so an error that comes again at each read
/// cannot spin it, and the next send goes out and reads its reply. Eight errors keep the send.
#[tokio::test]
async fn more_than_eight_errors_end_the_send() {
    for (errors, queries) in [(8, 1), (9, 2)] {
        let mut primary = Primary::udp(|_, query| vec![Out::Datagram(good(query, 7))]).await;
        hooks::fail_reads(primary.address, &vec![71; errors]);
        let checked = check(&UpstreamClient::new(), primary.address).await;
        assert_eq!(checked.unwrap().serial(), Serial::new(7), "{errors} errors");
        assert_eq!(primary.heard().len(), queries, "{errors} errors");
    }
}

/// A send that fails with an error that says the primary cannot be reached ends that send alone:
/// the next send goes out and reads its answer, so the primary hears two queries. An error of
/// another kind (`EINVAL`) fails the check with the error of the socket.
#[tokio::test]
async fn a_send_that_fails_unreachable_ends_that_send_alone() {
    for code in [111, 71] {
        let mut primary = Primary::udp(|_, query| vec![Out::Datagram(good(query, 7))]).await;
        hooks::fail_sends(primary.address, &[code]);
        let checked = check(&UpstreamClient::new(), primary.address).await;
        assert_eq!(checked.unwrap().serial(), Serial::new(7), "error {code}");
        assert_eq!(primary.heard().len(), 2, "error {code}");
    }
    let primary = Primary::udp(|_, query| vec![Out::Datagram(good(query, 7))]).await;
    hooks::fail_sends(primary.address, &[22]);
    match check(&UpstreamClient::new(), primary.address).await {
        Err(CheckFailed::Socket(UpstreamError::Socket { source, .. })) => {
            assert_eq!(source.raw_os_error(), Some(22));
        }
        other => panic!("{other:?}"),
    }
}

/// The same send error to a primary that never answers: the check counts the one error, sends
/// three times, and fails as unanswered after the two waits of the sends that kept going. The
/// clock is paused, so the time that passed is exactly those waits.
#[tokio::test(start_paused = true)]
async fn a_send_that_fails_unreachable_counts_its_error() {
    within_a_minute(async {
        let primary = Primary::udp(|_, _| Vec::new()).await;
        hooks::fail_sends(primary.address, &[111]);
        let started = Instant::now();
        match check(&UpstreamClient::new(), primary.address).await {
            Err(CheckFailed::Unanswered {
                sends,
                unreachable,
                dropped,
                ..
            }) => assert_eq!((sends, unreachable, dropped), (3, 1, 0)),
            other => panic!("{other:?}"),
        }
        assert_eq!(started.elapsed(), 2 * WAIT);
    })
    .await;
}

/// A new set of errors for an address replaces the set before it, so a port that the system gives
/// again to another test finds no used-up set first.
#[tokio::test]
async fn a_new_set_of_errors_replaces_the_old() {
    let mut primary = Primary::udp(|_, query| vec![Out::Datagram(good(query, 7))]).await;
    hooks::fail_reads(primary.address, &[]);
    hooks::fail_reads(primary.address, &[71; 9]);
    let checked = check(&UpstreamClient::new(), primary.address).await;
    assert_eq!(checked.unwrap().serial(), Serial::new(7));
    assert_eq!(
        primary.heard().len(),
        2,
        "the nine errors ended the first send"
    );
}

/// The errors of a send that say the primary cannot be reached, on Linux: the four with a kind of
/// the standard library, and the five that it leaves without one. Other errors are not.
#[cfg(target_os = "linux")]
#[test]
fn the_errors_that_say_the_primary_cannot_be_reached() {
    // EPROTO, EMSGSIZE, ENOPROTOOPT, EHOSTDOWN, ENONET, EACCES, ECONNREFUSED, ENETUNREACH,
    // EHOSTUNREACH.
    for code in [71, 90, 92, 112, 64, 13, 111, 101, 113] {
        assert!(
            unreachable(&std::io::Error::from_raw_os_error(code)),
            "error {code}"
        );
    }
    // EBADF, EINVAL, EAGAIN, ENOBUFS.
    for code in [9, 22, 11, 105] {
        assert!(
            !unreachable(&std::io::Error::from_raw_os_error(code)),
            "error {code}"
        );
    }
}

/// The check spends the socket budget of the client: a budget with no room sends nothing.
#[tokio::test]
async fn a_full_socket_budget_sends_nothing() {
    let mut primary = Primary::udp(|_, query| vec![Out::Datagram(good(query, 7))]).await;
    let client = UpstreamClient::new().with_max_sockets(0);
    match check(&client, primary.address).await {
        Err(CheckFailed::Socket(UpstreamError::NoSocketsLeft { limit: 0 })) => {}
        other => panic!("{other:?}"),
    }
    assert!(heard_after(&mut primary).await.is_empty());
}

/// The ports that the operator excluded are not the source port of a query, over UDP or TCP. The
/// ports left are 65000 to 65535, so a query that ignored the rule would pick one of them about
/// once in 120.
#[tokio::test]
async fn the_check_keeps_off_the_excluded_ports() {
    let client = UpstreamClient::new().with_excluded_ports(&[1024..=30_000, 30_001..=64_999]);
    let mut primary = Primary::new(
        |_, query| vec![Out::Datagram(truncated(query, false))],
        |query| Some(good(query, 8)),
    )
    .await;
    for _ in 0..4 {
        check(&client, primary.address).await.unwrap();
    }
    let heard = primary.heard();
    assert_eq!(heard.len(), 8);
    assert!(
        heard.iter().all(|heard| heard.from.port() >= 65_000),
        "{heard:?}"
    );
}

/// The flags of a query: RD and CD clear, whatever the client does for its other queries.
#[tokio::test]
async fn the_query_asks_for_no_recursion_and_no_check() {
    let mut primary = Primary::udp(|_, query| vec![Out::Datagram(good(query, 7))]).await;
    check(&UpstreamClient::new().with_dnssec(true), primary.address)
        .await
        .unwrap();
    let heard = primary.heard();
    let query = Message::parse(&heard[0].wire).unwrap();
    assert_eq!(query.flags, Flags::query(Opcode::QUERY));
    assert!(!query.edns.unwrap().dnssec_ok);
}

#[allow(clippy::unwrap_used, clippy::expect_used)]
mod gate;
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tsig;
