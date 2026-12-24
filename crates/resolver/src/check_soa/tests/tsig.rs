//! A check signed by a key, against a fake primary on loopback that judges each query with the
//! check of the server side, `tadoru_core::tsig::judge`, and signs its answer with `Signed::sign`.
//! So the check is held by code that it does not share.
//!
//! The denial comes first in each test: the replies that must not end a signed check, each beside
//! the signed reply that does.

use std::cell::Cell;
use std::sync::Arc;

use dns_proto::tsig::{self, TsigError};
use tadoru_core::tsig::{Judged, Replays, ReplyFault, Signed, TsigAlgorithm, TsigAsked, judge};
use tadoru_core::{Transport, TsigKey, TsigKeys};

use super::*;
use crate::client::unix_now;

/// The secret of the key of the tests.
const SECRET: &[u8] = b"the secret of a test, 32 octets.";

fn key_of(name: &str) -> Arc<TsigKey> {
    Arc::new(
        TsigKey::new(
            &Name::from_text(name).unwrap(),
            TsigAlgorithm::HmacSha256,
            SECRET,
        )
        .unwrap(),
    )
}

/// The key of the check, whose name points into the question `example.test.`.
fn key() -> Arc<TsigKey> {
    key_of("xfr.example.test.")
}

/// A key set that holds `key`, as the primary holds it.
fn held(key: &TsigKey) -> TsigKeys {
    let mut keys = TsigKeys::new();
    keys.add(TsigKey::new(key.name(), key.algorithm(), SECRET).unwrap())
        .unwrap();
    keys
}

/// The judge of the primary at its own wall clock moved by `ahead` seconds.
fn judged_at(wire: &[u8], keys: &TsigKeys, ahead: u64) -> Judged {
    judge(
        wire,
        keys,
        &Replays::new(),
        Transport::Udp,
        unix_now() + ahead,
    )
}

/// The `Signed` of a query that the primary holds the key of.
fn signed(wire: &[u8]) -> Signed {
    match judged_at(wire, &held(&key()), 0) {
        Judged::Signed(signed) => signed,
        other => panic!("a query that the key of the primary signs: {other:?}"),
    }
}

/// The query of `wire`, without its TSIG record where it has one.
fn query_of(wire: &[u8]) -> Message<'static> {
    match judged_at(wire, &held(&key()), 0) {
        Judged::Signed(signed) => Message::parse(signed.request()).unwrap().into_owned(),
        _ => Message::parse(wire).unwrap().into_owned(),
    }
}

/// `answer`, signed for the query `wire` at `now`.
fn sealed(wire: &[u8], mut answer: Vec<u8>, now: u64) -> Vec<u8> {
    signed(wire).sign(&mut answer, now).unwrap();
    answer
}

/// The answer of serial `serial` to the query `wire`, signed by the key.
fn signed_good(wire: &[u8], serial: u32) -> Vec<u8> {
    sealed(wire, good(&query_of(wire), serial), unix_now())
}

/// The same answer with no record.
fn unsigned_good(wire: &[u8], serial: u32) -> Vec<u8> {
    good(&query_of(wire), serial)
}

/// The refusal of the primary to `wire`, judged with `keys` at its clock moved by `ahead`.
fn refusal(wire: &[u8], keys: &TsigKeys, ahead: u64) -> Vec<u8> {
    let Judged::Refused(refusal) = judged_at(wire, keys, ahead) else {
        panic!("a refusal of the primary");
    };
    let mut out = Vec::new();
    refusal.write(1232, &mut out).unwrap();
    out
}

/// The answer of serial `serial` to `wire`, signed by another key that the primary holds.
fn other_key(wire: &[u8], serial: u32) -> Vec<u8> {
    let other = key_of("other.example.test.");
    let mut request = signed(wire).request().to_vec();
    TsigAsked::sign(&mut request, Arc::clone(&other), unix_now()).unwrap();
    let Judged::Signed(by_other) = judge(
        &request,
        &held(&other),
        &Replays::new(),
        Transport::Udp,
        unix_now(),
    ) else {
        panic!("a query signed by the other key");
    };
    let mut answer = good(&query_of(wire), serial);
    by_other.sign(&mut answer, unix_now()).unwrap();
    answer
}

/// The signed answer of serial `serial` to `wire`, with one octet of its MAC changed. The record
/// ends with the Original ID, the Error and Other Len: 6 octets after the MAC.
fn changed_mac(wire: &[u8], serial: u32) -> Vec<u8> {
    let mut answer = signed_good(wire, serial);
    let at = answer.len() - 7;
    answer[at] ^= 1;
    answer
}

/// The signed answer of serial `serial` whose record names another Original ID, with the header
/// ID of the query.
fn other_original_id(wire: &[u8], serial: u32) -> Vec<u8> {
    let mut request = signed(wire).request().to_vec();
    let id = u16::from_be_bytes([request[0], request[1]]);
    request[..2].copy_from_slice(&id.wrapping_add(1).to_be_bytes());
    TsigAsked::sign(&mut request, key(), unix_now()).unwrap();
    let mut answer = good(&query_of(wire), serial);
    signed(&request).sign(&mut answer, unix_now()).unwrap();
    answer
}

/// The question of `wire` in upper case, in place.
fn upper_question(wire: &mut [u8]) {
    let end = Header::LEN + QUESTION.len() - 4;
    wire[Header::LEN..end].make_ascii_uppercase();
}

/// What the fake primary sends over UDP for one query: a datagram now, or one after a wait.
enum Sent {
    Now(Vec<u8>),
    Later(Duration, Vec<u8>),
}

/// What the fake primary does with one query over TCP: the frames that it sends, then a close,
/// or a hold of the connection open with no more.
struct Streamed {
    frames: Vec<Vec<u8>>,
    hold: bool,
}

impl Streamed {
    fn closed(frames: Vec<Vec<u8>>) -> Self {
        Self {
            frames,
            hold: false,
        }
    }
}

type OnUdp = Box<dyn FnMut(usize, &[u8]) -> Vec<Sent> + Send>;
type OnTcp = Box<dyn FnMut(&[u8]) -> Streamed + Send>;

/// One query that the fake primary heard: its octets as they came, and whether over TCP.
#[derive(Debug, Clone)]
struct Query {
    wire: Vec<u8>,
    tcp: bool,
}

impl Query {
    fn id(&self) -> u16 {
        u16::from_be_bytes([self.wire[0], self.wire[1]])
    }

    fn edns(&self) -> bool {
        query_of(&self.wire).edns.is_some()
    }
}

/// A fake primary on `127.0.0.1` over UDP and TCP on one port, which records each query as it came
/// before it answers. `accepts` logs each TCP connection that it accepted, a query on it or not.
struct Fake {
    address: SocketAddr,
    heard: mpsc::UnboundedReceiver<Query>,
    accepts: crate::gate::accepts::Accepts,
}

impl Fake {
    async fn new(mut on_udp: OnUdp, mut on_tcp: OnTcp) -> Self {
        let (socket, listener) = loop {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = socket.local_addr().unwrap().port();
            if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
                break (socket, listener);
            }
        };
        let address = socket.local_addr().unwrap();
        let socket = Arc::new(socket);
        let (seen, heard) = mpsc::unbounded_channel();
        let seen_tcp = seen.clone();
        let (noted, accepts) = crate::gate::accepts::log();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            let mut count = 0;
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                count += 1;
                let wire = buffer[..len].to_vec();
                let _ = seen.send(Query {
                    wire: wire.clone(),
                    tcp: false,
                });
                for sent in on_udp(count, &wire) {
                    match sent {
                        Sent::Now(bytes) => {
                            socket.send_to(&bytes, from).await.unwrap();
                        }
                        Sent::Later(wait, bytes) => {
                            let socket = Arc::clone(&socket);
                            tokio::spawn(async move {
                                tokio::time::sleep(wait).await;
                                let _ = socket.send_to(&bytes, from).await;
                            });
                        }
                    }
                }
            }
        });
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut stream, from)) = listener.accept().await {
                noted.note(from);
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    continue;
                }
                let mut wire = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                if stream.read_exact(&mut wire).await.is_err() {
                    continue;
                }
                let _ = seen_tcp.send(Query {
                    wire: wire.clone(),
                    tcp: true,
                });
                let streamed = on_tcp(&wire);
                for frame in streamed.frames {
                    let mut framed = u16::try_from(frame.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend(frame);
                    let _ = stream.write_all(&framed).await;
                }
                if streamed.hold {
                    held.push(stream);
                }
            }
        });
        Self {
            address,
            heard,
            accepts,
        }
    }

    /// A fake that answers over UDP alone.
    async fn udp(on_udp: OnUdp) -> Self {
        Self::new(on_udp, Box::new(|_| Streamed::closed(Vec::new()))).await
    }

    /// Each query heard by now. The check ended, so each of its queries is in the channel or on its
    /// way through loopback.
    async fn heard(&mut self) -> Vec<Query> {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut all = Vec::new();
        while let Ok(one) = self.heard.try_recv() {
            all.push(one);
        }
        all
    }
}

/// A check of `apex()` at `primary` signed by `key()`, with the short wait of these tests.
async fn signed_check(primary: SocketAddr) -> Result<Checked, CheckFailed> {
    signed_check_at(primary, unix_now).await
}

async fn signed_check_at(primary: SocketAddr, clock: fn() -> u64) -> Result<Checked, CheckFailed> {
    let until = Instant::now() + Duration::from_secs(10);
    UpstreamClient::new()
        .check_soa_at(primary, &apex(), Some(&key()), until, WAIT, clock)
        .await
}

/// The fault of a check that failed for its TSIG records, and the primary that it names.
fn fault_of(checked: Result<Checked, CheckFailed>, primary: SocketAddr) -> ReplyFault {
    match checked {
        Err(CheckFailed::Tsig {
            primary: from,
            fault,
        }) => {
            assert_eq!(from, primary);
            fault
        }
        other => panic!("a TSIG failure: {other:?}"),
    }
}

/// The counts of `dns_tsig_replies_total` by outcome, in the order valid, unsigned, badsig,
/// badtime and error.
fn replies(recorder: &metrics_exporter_prometheus::PrometheusRecorder) -> [u64; 5] {
    let rendered = recorder.handle().render();
    ["valid", "unsigned", "badsig", "badtime", "error"].map(|word| {
        let prefix = format!("{}{{outcome=\"{word}\"}} ", crate::telemetry::TSIG_REPLIES);
        rendered
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .map_or(0, |value| value.parse().unwrap())
    })
}

fn recorder() -> metrics_exporter_prometheus::PrometheusRecorder {
    metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder()
}

/// The denial: an unsigned answer never ends a signed check. The check waits on, and a signed
/// answer after it in the same send gives its serial. An unsigned answer alone, to each of the
/// three sends, fails the check `tsig-unsigned`. Each reply counts once. Break: take the first
/// reply that `read_reply` takes.
#[tokio::test]
async fn an_unsigned_answer_is_dropped_and_a_signed_one_after_it_is_taken() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let mut fake = Fake::udp(Box::new(|_, wire| {
        vec![
            Sent::Now(unsigned_good(wire, 5)),
            Sent::Now(signed_good(wire, 7)),
        ]
    }))
    .await;
    let checked = signed_check(fake.address).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(7));
    assert_eq!(fake.heard().await.len(), 1);
    assert_eq!(replies(&recorder), [1, 1, 0, 0, 0]);

    let mut fake = Fake::udp(Box::new(|_, wire| vec![Sent::Now(unsigned_good(wire, 5))])).await;
    let fault = fault_of(signed_check(fake.address).await, fake.address);
    assert_eq!(fault, ReplyFault::Unsigned);
    assert_eq!(fault.reason(), "tsig-unsigned");
    assert_eq!(fake.heard().await.len(), 3);
    assert_eq!(replies(&recorder), [1, 4, 0, 0, 0]);
}

/// The denial: an answer of another key, and an unsigned NOTAUTH with BADKEY from a primary
/// that does not hold the key, fail the check `tsig-badkey`, with the first fault kept. Each
/// counts. Break: the check fails `Unanswered`, not with the kept fault.
#[tokio::test]
async fn another_key_and_a_badkey_of_the_primary_are_badkey() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let fake = Fake::udp(Box::new(|n, wire| match n {
        1 => vec![Sent::Now(other_key(wire, 7))],
        _ => vec![Sent::Now(refusal(wire, &TsigKeys::new(), 0))],
    }))
    .await;
    let fault = fault_of(signed_check(fake.address).await, fake.address);
    assert_eq!(fault, ReplyFault::Key);
    assert_eq!(fault.reason(), "tsig-badkey");
    assert_eq!(replies(&recorder), [0, 0, 1, 0, 2]);

    let fake = Fake::udp(Box::new(|_, wire| {
        vec![Sent::Now(refusal(wire, &TsigKeys::new(), 0))]
    }))
    .await;
    let fault = fault_of(signed_check(fake.address).await, fake.address);
    assert!(
        matches!(fault, ReplyFault::Refused { error, server_time: None } if error == TsigError::BADKEY),
        "{fault:?}"
    );
    assert_eq!(fault.reason(), "tsig-badkey");
}

/// The control: a signed answer whose question the primary wrote in another case checks, over
/// UDP and over TCP, since the MAC covers the octets as they came. The denial: a record of another
/// Original ID, with the header ID of the query, is `tsig-badsig`. Break: the check reads the
/// octets after `read_reply` put the case back.
#[tokio::test]
async fn a_signed_answer_in_another_case_checks_over_udp_and_tcp() {
    let upper = |wire: &[u8], serial| {
        let mut answer = good(&query_of(wire), serial);
        upper_question(&mut answer);
        sealed(wire, answer, unix_now())
    };
    let fake = Fake::udp(Box::new(move |_, wire| vec![Sent::Now(upper(wire, 7))])).await;
    let checked = signed_check(fake.address).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(7));

    let mut fake = Fake::new(
        Box::new(|_, wire| {
            let mut tc = truncated(&query_of(wire), false);
            tc = sealed(wire, tc, unix_now());
            vec![Sent::Now(tc)]
        }),
        Box::new(move |wire| Streamed::closed(vec![upper(wire, 9)])),
    )
    .await;
    let checked = signed_check(fake.address).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(9));
    let heard = fake.heard().await;
    assert_eq!(heard.iter().filter(|query| query.tcp).count(), 1);

    let fake = Fake::udp(Box::new(|_, wire| {
        vec![Sent::Now(other_original_id(wire, 7))]
    }))
    .await;
    let fault = fault_of(signed_check(fake.address).await, fake.address);
    assert!(matches!(fault, ReplyFault::OriginalId { .. }), "{fault:?}");
    assert_eq!(fault.reason(), "tsig-badsig");
}

/// One send gets two bad answers: one signed 301 seconds ago, past the Fudge, then one with a
/// changed MAC. The check fails with the first, `tsig-badtime`. A signed BADTIME of a primary
/// whose clock is 1,000 seconds ahead fails `tsig-badtime` too, and its words name the time that
/// the primary claims, unchecked. Break: the check keeps the last fault.
#[tokio::test]
async fn the_check_keeps_the_first_fault() {
    let fake = Fake::udp(Box::new(|n, wire| match n {
        1 => vec![
            Sent::Now(sealed(wire, good(&query_of(wire), 7), unix_now() - 301)),
            Sent::Now(changed_mac(wire, 7)),
        ],
        _ => Vec::new(),
    }))
    .await;
    let fault = fault_of(signed_check(fake.address).await, fake.address);
    assert!(matches!(fault, ReplyFault::Time { .. }), "{fault:?}");
    assert_eq!(fault.reason(), "tsig-badtime");

    let fake = Fake::udp(Box::new(|_, wire| {
        vec![Sent::Now(refusal(wire, &held(&key()), 1000))]
    }))
    .await;
    let fault = fault_of(signed_check(fake.address).await, fake.address);
    let ReplyFault::Refused {
        error,
        server_time: Some(time),
    } = fault
    else {
        panic!("a BADTIME with the time of the primary: {fault:?}");
    };
    assert_eq!(error, TsigError::BADTIME);
    assert!(time >= unix_now() + 999, "{time}");
    assert_eq!(fault.reason(), "tsig-badtime");
    assert!(fault.to_string().ends_with("unchecked"), "{fault}");
}

/// Each send is a query of its own: the IDs 100 and 200 that the test gives, each with a record
/// whose Original ID is its header ID, which the primary judges `Signed`. Send 1 gets no answer.
/// Send 2 first gets an answer signed over the query of send 1, with the ID of send 2, which is
/// dropped, then its own: the check gives the serial of its own. Break: one signature for each
/// check.
#[tokio::test]
async fn each_send_signs_its_own_query() {
    let first: Arc<std::sync::Mutex<Option<Vec<u8>>>> = Arc::default();
    let kept = Arc::clone(&first);
    let mut fake = Fake::udp(Box::new(move |n, wire| match n {
        1 => {
            *kept.lock().unwrap() = Some(wire.to_vec());
            Vec::new()
        }
        _ => {
            let before = kept.lock().unwrap().clone().unwrap();
            let mut stale = good(&query_of(wire), 5);
            stale[..2].copy_from_slice(&wire[..2]);
            vec![
                Sent::Now(sealed(&before, stale, unix_now())),
                Sent::Now(signed_good(wire, 7)),
            ]
        }
    }))
    .await;
    hooks::set_ids(fake.address, &[100, 200]);
    let checked = signed_check(fake.address).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(7));
    let heard = fake.heard().await;
    assert_eq!(heard.iter().map(Query::id).collect::<Vec<_>>(), [100, 200]);
    for query in &heard {
        let Judged::Signed(_) = judged_at(&query.wire, &held(&key()), 0) else {
            panic!("a query that the key signs");
        };
        let record = tsig::find(&query.wire).unwrap().expect("a TSIG record");
        assert_eq!(record.record().original_id(), query.id());
    }
}

/// A reply cut inside a record cannot be checked, so it asks over TCP, signed, and the signed
/// answer there gives the serial. The denial: a TC reply that reads and has no record, and one
/// whose record does not read, are dropped, and nothing goes over TCP. After a cut reply, a probe
/// that fails, here an unsigned answer and a close, leaves the socket of the send open, and the
/// true reply that comes on it later gives the serial. Break: the cut reply ends the send.
#[tokio::test]
async fn a_cut_reply_asks_over_tcp_and_a_failed_probe_waits_on() {
    let mut fake = Fake::new(
        Box::new(|_, wire| vec![Sent::Now(truncated(&query_of(wire), true))]),
        Box::new(|wire| Streamed::closed(vec![signed_good(wire, 9)])),
    )
    .await;
    let checked = signed_check(fake.address).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(9));
    let tcp: Vec<Query> = fake.heard().await.into_iter().filter(|q| q.tcp).collect();
    assert_eq!(tcp.len(), 1);
    assert!(matches!(
        judged_at(&tcp[0].wire, &held(&key()), 0),
        Judged::Signed(_)
    ));

    for broken in [false, true] {
        let mut fake = Fake::new(
            Box::new(move |_, wire| {
                let mut tc = truncated(&query_of(wire), false);
                if broken {
                    tc = sealed(wire, tc, unix_now());
                    // The class of the TSIG record, after its owner and its type, which must be
                    // ANY.
                    let start = tsig::find(&tc).unwrap().unwrap().offset();
                    let (_, owner_end) = Name::parse(&tc, start).unwrap();
                    tc[owner_end + 3] ^= 1;
                }
                vec![Sent::Now(tc)]
            }),
            Box::new(|wire| Streamed::closed(vec![signed_good(wire, 9)])),
        )
        .await;
        let failed = signed_check(fake.address).await;
        assert!(
            matches!(failed, Err(CheckFailed::Tsig { .. })),
            "{broken}: {failed:?}"
        );
        assert!(
            fake.heard().await.iter().all(|query| !query.tcp),
            "{broken}"
        );
    }

    let mut fake = Fake::new(
        Box::new(|n, wire| match n {
            1 => vec![
                Sent::Now(truncated(&query_of(wire), true)),
                Sent::Later(Duration::from_millis(100), signed_good(wire, 7)),
            ],
            _ => Vec::new(),
        }),
        Box::new(|wire| Streamed::closed(vec![unsigned_good(wire, 9)])),
    )
    .await;
    let checked = signed_check(fake.address).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(7));
    assert_eq!(fake.heard().await.iter().filter(|q| !q.tcp).count(), 1);
}

/// A gate that fails after the first send stops the probe over TCP of a cut reply before its
/// connect, and the check ends with `Withdrawn` at once: the true reply that comes on the socket
/// later does not give the serial, and the primary takes no TCP connect. The control with the open
/// gate takes the probe on one connection. Breaks: the withdrawn probe lets the socket wait on; no
/// gate check before the TCP connect, where the primary takes one.
#[tokio::test]
async fn a_withdrawn_probe_ends_the_check() {
    for close in [false, true] {
        let shut = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flip = Arc::clone(&shut);
        let mut fake = Fake::new(
            Box::new(move |n, wire| {
                flip.store(close, std::sync::atomic::Ordering::SeqCst);
                match n {
                    1 => vec![
                        Sent::Now(truncated(&query_of(wire), true)),
                        Sent::Later(Duration::from_millis(100), signed_good(wire, 7)),
                    ],
                    _ => Vec::new(),
                }
            }),
            Box::new(|wire| Streamed::closed(vec![signed_good(wire, 9)])),
        )
        .await;
        let gate = move || !shut.load(std::sync::atomic::Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(10);
        let checked = UpstreamClient::new()
            .check_soa_gated(
                fake.address,
                &apex(),
                Some(&key()),
                until,
                (WAIT, unix_now),
                &gate,
            )
            .await;
        let tcp = fake.heard().await.into_iter().filter(|q| q.tcp).count();
        let connects = fake.accepts.before_a_control(fake.address).await;
        match close {
            true => {
                assert!(
                    matches!(checked, Err(CheckFailed::Withdrawn { .. })),
                    "{checked:?}"
                );
                assert_eq!(tcp, 0, "the probe asked over TCP");
                assert_eq!(connects, 0, "the probe made a TCP connect");
            }
            false => {
                assert_eq!(checked.unwrap().serial(), Serial::new(9));
                assert_eq!((tcp, connects), (1, 1));
            }
        }
    }
}

/// The denial: an unsigned FORMERR is dropped like any unsigned reply, so each send goes on
/// with its OPT record, and the check fails `tsig-unsigned`. The control: a signed FORMERR asks
/// once more with no OPT record, and that query carries a signature of its own, which the primary
/// judges and answers with an answer bound to it. The check takes it. Break: the query with no OPT
/// record checks its answer with the first signature.
#[tokio::test]
async fn only_a_signed_formerr_drops_the_opt_record() {
    let formerr = |wire: &[u8]| {
        let mut reply = answer(&query_of(wire), Vec::new(), None);
        reply.set_rcode(Rcode::FORMERR);
        reply.edns = None;
        octets(&reply)
    };
    let mut fake = Fake::udp(Box::new(move |_, wire| vec![Sent::Now(formerr(wire))])).await;
    let fault = fault_of(signed_check(fake.address).await, fake.address);
    assert_eq!(fault, ReplyFault::Unsigned);
    let heard = fake.heard().await;
    assert_eq!(heard.len(), 3);
    assert!(heard.iter().all(Query::edns));

    let mut fake = Fake::udp(Box::new(move |_, wire| {
        let query = query_of(wire);
        match query.edns {
            Some(_) => vec![Sent::Now(sealed(wire, formerr(wire), unix_now()))],
            None => vec![Sent::Now(signed_good(wire, 7))],
        }
    }))
    .await;
    let checked = signed_check(fake.address).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(7));
    assert!(!checked.edns());
    let heard = fake.heard().await;
    assert_eq!(heard.len(), 2);
    assert!(!heard[1].edns());
    assert_ne!(
        tsig::find(&heard[0].wire).unwrap().unwrap().record().mac(),
        tsig::find(&heard[1].wire).unwrap().unwrap().record().mac()
    );
}

/// Over TCP, a frame whose signature fails is dropped and the stream is read on: a signed
/// answer after it gives the serial. The denial: a bad frame and then a close, and a bad frame and
/// then a frame of another ID, fail with the kept fault, `tsig-badsig`. Break: the first bad frame
/// ends the probe with its own failure.
#[tokio::test]
async fn a_stream_drops_a_bad_frame_and_keeps_its_fault() {
    let tc = |wire: &[u8]| {
        vec![Sent::Now(sealed(
            wire,
            truncated(&query_of(wire), false),
            unix_now(),
        ))]
    };
    let fake = Fake::new(
        Box::new(move |_, wire| tc(wire)),
        Box::new(|wire| Streamed::closed(vec![changed_mac(wire, 5), signed_good(wire, 9)])),
    )
    .await;
    let checked = signed_check(fake.address).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(9));

    for then in ["close", "mismatch", "hold"] {
        let fake = Fake::new(
            Box::new(move |_, wire| tc(wire)),
            Box::new(move |wire| {
                let mut frames = vec![changed_mac(wire, 5)];
                if then == "mismatch" {
                    let mut other = signed_good(wire, 9);
                    other[0] ^= 0xFF;
                    frames.push(other);
                }
                Streamed {
                    frames,
                    hold: then == "hold",
                }
            }),
        )
        .await;
        let fault = fault_of(signed_check(fake.address).await, fake.address);
        assert_eq!(fault, ReplyFault::Mac, "{then}");
        assert_eq!(fault.reason(), "tsig-badsig", "{then}");
    }
}

thread_local! {
    /// The reads of [`fails_at_third`] on this thread.
    static READS: Cell<u32> = const { Cell::new(0) };
}

/// A clock past the 48 bits of Time Signed from its third read on: the sign of the query over UDP
/// and the check of its reply read it first.
fn fails_at_third() -> u64 {
    READS.with(|reads| {
        let n = reads.get();
        reads.set(n + 1);
        match n {
            0 | 1 => unix_now(),
            _ => 1 << 48,
        }
    })
}

/// A query that the key cannot sign, here at a clock past 48 bits, ends the check with
/// `Socket(Unparsable)` and nothing sent, over UDP and over TCP after TC. No kept fault replaces
/// it. Break: a query that does not sign goes out unsigned.
#[tokio::test]
async fn a_query_that_does_not_sign_ends_the_check_with_nothing_sent() {
    let mut fake = Fake::udp(Box::new(|_, wire| vec![Sent::Now(signed_good(wire, 7))])).await;
    let failed = signed_check_at(fake.address, || 1 << 48).await;
    assert!(
        matches!(
            failed,
            Err(CheckFailed::Socket(UpstreamError::Unparsable { .. }))
        ),
        "{failed:?}"
    );
    assert!(fake.heard().await.is_empty());

    READS.with(|reads| reads.set(0));
    let mut fake = Fake::new(
        Box::new(|_, wire| {
            vec![Sent::Now(sealed(
                wire,
                truncated(&query_of(wire), false),
                unix_now(),
            ))]
        }),
        Box::new(|wire| Streamed::closed(vec![signed_good(wire, 9)])),
    )
    .await;
    let failed = signed_check_at(fake.address, fails_at_third).await;
    assert!(
        matches!(
            failed,
            Err(CheckFailed::Socket(UpstreamError::Unparsable { .. }))
        ),
        "{failed:?}"
    );
    assert!(fake.heard().await.iter().all(|query| !query.tcp));
}

/// A check with no key signs nothing and counts nothing, and takes an unsigned answer.
#[tokio::test]
async fn a_check_with_no_key_signs_nothing() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let mut fake = Fake::udp(Box::new(|_, wire| vec![Sent::Now(unsigned_good(wire, 7))])).await;
    let until = Instant::now() + Duration::from_secs(10);
    let checked = UpstreamClient::new()
        .check_soa_at(fake.address, &apex(), None, until, WAIT, unix_now)
        .await
        .unwrap();
    assert_eq!(checked.serial(), Serial::new(7));
    let heard = fake.heard().await;
    assert_eq!(heard.len(), 1);
    assert!(tsig::find(&heard[0].wire).unwrap().is_none());
    assert_eq!(replies(&recorder), [0; 5]);
}

/// The probe over TCP runs beside the reads of the socket of its send. A probe that stalls, here
/// on a stream that the primary holds open, does not hide the true reply that comes over UDP
/// while it waits, on the one send that the primary answers. Two cut replies start one probe.
/// Break: the send waits for its probe before it reads the socket again.
#[tokio::test]
async fn a_stalled_probe_does_not_hide_the_reply_over_udp() {
    let mut fake = Fake::new(
        Box::new(|n, wire| match n {
            1 => vec![
                Sent::Now(truncated(&query_of(wire), true)),
                // After the first probe connected, so a second probe would show.
                Sent::Later(Duration::from_millis(40), truncated(&query_of(wire), true)),
                Sent::Later(Duration::from_millis(100), signed_good(wire, 7)),
            ],
            _ => Vec::new(),
        }),
        Box::new(|_| Streamed {
            frames: Vec::new(),
            hold: true,
        }),
    )
    .await;
    let started = Instant::now();
    let checked = signed_check(fake.address).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(7));
    assert!(started.elapsed() < WAIT, "{:?}", started.elapsed());
    let heard = fake.heard().await;
    assert_eq!(heard.iter().filter(|query| query.tcp).count(), 1);
    assert_eq!(heard.iter().filter(|query| !query.tcp).count(), 1);
}

/// The probe over TCP keeps its fault in the cell of the check as it meets it. A bad frame over
/// TCP and then a stream held open, with no more datagrams, fails the check with that fault, also
/// where the deadline of the send drops the probe. Break: the probe keeps its fault in a cell of
/// its own, which its end alone hands back.
#[tokio::test]
async fn a_probe_that_its_send_drops_still_leaves_its_fault() {
    let fake = Fake::new(
        Box::new(|n, wire| match n {
            1 => vec![Sent::Now(truncated(&query_of(wire), true))],
            _ => Vec::new(),
        }),
        Box::new(|wire| Streamed {
            frames: vec![changed_mac(wire, 5)],
            hold: true,
        }),
    )
    .await;
    let fault = fault_of(signed_check(fake.address).await, fake.address);
    assert_eq!(fault, ReplyFault::Mac);
    assert_eq!(fault.reason(), "tsig-badsig");
}

/// The fault that came first counts, whatever transport it came by. A bad frame over TCP comes
/// first, and a reply over UDP under another key comes after it: the check fails with the fault of
/// the frame. The count of both faults shows that the check met the reply over UDP too, before
/// its end. Break: as above, the fault of the probe counts only at its end.
#[tokio::test]
async fn the_first_fault_counts_over_tcp_and_udp() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let fake = Fake::new(
        Box::new(|n, wire| match n {
            1 => vec![
                Sent::Now(truncated(&query_of(wire), true)),
                Sent::Later(Duration::from_millis(150), other_key(wire, 7)),
            ],
            _ => Vec::new(),
        }),
        Box::new(|wire| Streamed {
            frames: vec![changed_mac(wire, 5)],
            hold: true,
        }),
    )
    .await;
    let fault = fault_of(signed_check(fake.address).await, fake.address);
    assert_eq!(fault, ReplyFault::Mac);
    assert_eq!(
        replies(&recorder)[2],
        2,
        "the frame over TCP and the reply over UDP each counted"
    );
}
