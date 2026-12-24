//! A transfer signed by a key, against a fake primary on loopback that judges each query with the
//! check of the server side, `tadoru_core::tsig::judge`, and signs its messages with the chain of
//! the fixture of `tadoru-core`, which can leave a message unsigned as RFC 8945 section 5.3.1
//! allows. So the transfer is held by code that it does not share.
//!
//! The denial comes first in each test.

use std::cell::Cell;

use dns_proto::tsig::TsigError;
use tadoru_core::tsig::testing::stream_for_tests;
use tadoru_core::tsig::{Judged, Replays, ReplyFault, Signed, TsigAlgorithm, TsigAsked, judge};
use tadoru_core::{Transport, TsigKey, TsigKeys};

use super::*;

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

fn key() -> Arc<TsigKey> {
    key_of("xfr.example.test.")
}

fn held(key: &TsigKey) -> TsigKeys {
    let mut keys = TsigKeys::new();
    keys.add(TsigKey::new(key.name(), key.algorithm(), SECRET).unwrap())
        .unwrap();
    keys
}

/// The judge of the primary at its wall clock moved by `ahead` seconds.
fn judged_at(wire: &[u8], keys: &TsigKeys, ahead: u64) -> Judged {
    judge(
        wire,
        keys,
        &Replays::new(),
        Transport::Tcp,
        unix_now() + ahead,
    )
}

fn signed(wire: &[u8]) -> Signed {
    match judged_at(wire, &held(&key()), 0) {
        Judged::Signed(signed) => signed,
        other => panic!("a query that the key of the primary signs: {other:?}"),
    }
}

/// The query of `wire` without its TSIG record.
fn query_of(wire: &[u8]) -> Message<'static> {
    Message::parse(signed(wire).request()).unwrap().into_owned()
}

/// `bodies`, each signed for the query `wire` where `signs` says so.
fn frames(wire: &[u8], bodies: &[Vec<u8>], signs: &[bool]) -> Vec<Vec<u8>> {
    stream_for_tests(&signed(wire), bodies, signs, unix_now()).unwrap()
}

/// The three messages of the whole zone at serial 7.
fn whole_bodies(query: &Message<'_>) -> Vec<Vec<u8>> {
    whole(query)
        .into_iter()
        .map(|act| match act {
            Act::Message(bytes) => bytes,
            _ => unreachable!("whole sends messages alone"),
        })
        .collect()
}

/// The acts that send `frames` and then keep the connection open.
fn sent(frames: Vec<Vec<u8>>) -> Vec<Act> {
    frames.into_iter().map(Act::Message).collect()
}

/// What the fake primary plays on its `n`th connection, for the query `wire` as it came.
type Script = Box<dyn FnMut(usize, &[u8]) -> Vec<Act> + Send>;

/// A fake primary on `127.0.0.1` over TCP, as [`Primary`] of the tests of the transfer, with the
/// query as it came, its TSIG record included.
struct Fake {
    address: SocketAddr,
    heard: mpsc::UnboundedReceiver<Vec<u8>>,
    closed: mpsc::UnboundedReceiver<usize>,
}

impl Fake {
    async fn new(mut script: Script) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (seen, heard) = mpsc::unbounded_channel();
        let (ended, closed) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut count = 0;
            while let Ok((mut stream, _)) = listener.accept().await {
                count += 1;
                let mut prefix = [0u8; 2];
                stream.read_exact(&mut prefix).await.unwrap();
                let mut wire = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut wire).await.unwrap();
                let _ = seen.send(wire.clone());
                let acts = script(count, &wire);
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

    fn heard(&mut self) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        while let Ok(one) = self.heard.try_recv() {
            all.push(one);
        }
        all
    }

    /// Assert that the client closed connection `n` within two seconds. A client that read on
    /// after a fault would wait the 30 seconds of a message first.
    async fn closed_soon(&mut self, n: usize) {
        let closed = tokio::time::timeout(Duration::from_secs(2), self.closed.recv()).await;
        assert_eq!(closed.expect("a close within two seconds"), Some(n));
    }
}

/// A transfer of `apex()` signed by `key()`, under `limits`.
async fn signed_transfer(
    primary: SocketAddr,
    ask: TransferAsk<'_>,
    limits: Limits,
) -> Result<Received, TransferFailed> {
    signed_transfer_at(primary, ask, limits, unix_now).await
}

async fn signed_transfer_at(
    primary: SocketAddr,
    ask: TransferAsk<'_>,
    limits: Limits,
    clock: fn() -> u64,
) -> Result<Received, TransferFailed> {
    let until = Instant::now() + Duration::from_secs(60);
    UpstreamClient::new()
        .transfer_at(primary, &apex(), ask, Some(&key()), limits, until, clock)
        .await
}

fn fault_of(got: Result<Received, TransferFailed>) -> ReplyFault {
    match got {
        Err(TransferFailed::Tsig { fault, .. }) => fault,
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

/// The control: a signed AXFR, the same with its middle message unsigned, and a signed IXFR of
/// differences give their answers, each counted `valid` once. The query is judged `Signed`.
#[tokio::test]
async fn a_signed_transfer_gives_its_answer() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    for signs in [[true, true, true], [true, false, true]] {
        let mut fake = Fake::new(Box::new(move |_, wire| {
            sent(frames(wire, &whole_bodies(&query_of(wire)), &signs))
        }))
        .await;
        let received = signed_transfer(fake.address, TransferAsk::axfr(), LIMITS)
            .await
            .unwrap();
        assert_eq!(received.transferred(), &whole_zone(), "{signs:?}");
        assert_eq!(received.expire(), None);
        let heard = fake.heard();
        assert_eq!(heard.len(), 1);
        assert!(matches!(
            judged_at(&heard[0], &held(&key()), 0),
            Judged::Signed(_)
        ));
    }
    let fake = Fake::new(Box::new(|_, wire| {
        let query = query_of(wire);
        let bodies = vec![
            message(
                &query,
                vec![soa(7), soa(5), address("www.example.test.", 2)],
            ),
            message(
                &query,
                vec![soa(7), address("www.example.test.", 3), soa(7)],
            ),
        ];
        sent(frames(wire, &bodies, &[true, true]))
    }))
    .await;
    let copy = soa_data(5);
    let received = signed_transfer(fake.address, TransferAsk::ixfr(&copy), LIMITS)
        .await
        .unwrap();
    assert!(
        matches!(received.transferred(), Transferred::Incremental { .. }),
        "{received:?}"
    );
    assert_eq!(replies(&recorder), [3, 0, 0, 0, 0]);
}

/// How the first message of [`each_fault_ends_the_transfer_at_its_message`] goes wrong.
#[derive(Debug, Clone, Copy)]
enum Wrong {
    Unsigned,
    OtherKey,
    /// The MAC of the third message of four.
    ThirdMac,
    /// A BADTIME of the primary, whose clock is 1,000 seconds ahead.
    BadTime,
}

/// The denial: an unsigned first message, a first message of another key, a changed MAC at the
/// third message of four, and a BADTIME of the primary each end the transfer with their reason,
/// count once, and close the connection at once: the fake reads the close within two seconds.
/// Break: read on after a fault.
#[tokio::test]
async fn each_fault_ends_the_transfer_at_its_message() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let cases = [
        (Wrong::Unsigned, "tsig-unsigned"),
        (Wrong::OtherKey, "tsig-badkey"),
        (Wrong::ThirdMac, "tsig-badsig"),
        (Wrong::BadTime, "tsig-badtime"),
    ];
    for (wrong, reason) in cases {
        let mut fake = Fake::new(Box::new(move |_, wire| {
            let query = query_of(wire);
            let mut bodies = whole_bodies(&query);
            bodies.insert(1, message(&query, vec![address("ns.example.test.", 1)]));
            match wrong {
                Wrong::Unsigned => sent(bodies),
                Wrong::OtherKey => {
                    let other = key_of("other.example.test.");
                    let mut request = signed(wire).request().to_vec();
                    TsigAsked::sign(&mut request, Arc::clone(&other), unix_now()).unwrap();
                    let Judged::Signed(by_other) = judge(
                        &request,
                        &held(&other),
                        &Replays::new(),
                        Transport::Tcp,
                        unix_now(),
                    ) else {
                        panic!("a query of the other key");
                    };
                    sent(stream_for_tests(&by_other, &bodies, &[true; 4], unix_now()).unwrap())
                }
                Wrong::ThirdMac => {
                    let mut frames = frames(wire, &bodies, &[true; 4]);
                    let at = frames[2].len() - 7;
                    frames[2][at] ^= 1;
                    sent(frames)
                }
                Wrong::BadTime => {
                    let Judged::Refused(refusal) = judged_at(wire, &held(&key()), 1000) else {
                        panic!("a BADTIME");
                    };
                    let mut out = Vec::new();
                    refusal.write(1232, &mut out).unwrap();
                    vec![Act::Message(out)]
                }
            }
        }))
        .await;
        let fault = fault_of(signed_transfer(fake.address, TransferAsk::axfr(), LIMITS).await);
        assert_eq!(fault.reason(), reason, "{wrong:?}: {fault:?}");
        if let Wrong::BadTime = wrong {
            assert!(
                matches!(fault, ReplyFault::Refused { error, .. } if error == TsigError::BADTIME)
            );
        }
        fake.closed_soon(1).await;
        assert_eq!(fake.heard().len(), 1, "{wrong:?}");
    }
    assert_eq!(replies(&recorder), [0, 1, 2, 0, 1]);
}

/// One changed octet in a message: in a signed middle message, its own MAC fails there. In an
/// unsigned middle message, which the reader takes, the next signed message fails. Neither gives
/// an answer. Break: only the first message goes through the check of the stream.
#[tokio::test]
async fn a_changed_message_fails_at_the_next_signed_one() {
    for middle_signed in [true, false] {
        let fake = Fake::new(Box::new(move |_, wire| {
            let bodies = whole_bodies(&query_of(wire));
            let mut frames = frames(wire, &bodies, &[true, middle_signed, true]);
            // The last octet of the address of `www`, 192.0.2.2, the last record of the answer.
            let at = bodies[1]
                .windows(4)
                .rposition(|octets| octets == [192, 0, 2, 2])
                .unwrap()
                + 3;
            frames[1][at] ^= 1;
            sent(frames)
        }))
        .await;
        let fault = fault_of(signed_transfer(fake.address, TransferAsk::axfr(), LIMITS).await);
        assert_eq!(fault, ReplyFault::Mac, "{middle_signed}");
    }
}

/// The closing SOA in an unsigned last message: the reader has the whole answer, and the check
/// of the stream refuses it, `tsig-unsigned`. Break: the answer goes back before `finish`.
#[tokio::test]
async fn an_unsigned_last_message_gives_no_answer() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let fake = Fake::new(Box::new(|_, wire| {
        sent(frames(
            wire,
            &whole_bodies(&query_of(wire)),
            &[true, true, false],
        ))
    }))
    .await;
    let fault = fault_of(signed_transfer(fake.address, TransferAsk::axfr(), LIMITS).await);
    assert_eq!(fault, ReplyFault::Unsigned);
    assert_eq!(replies(&recorder), [0, 1, 0, 0, 0]);
}

/// A stream cut short after an unsigned message, at a close or inside the next frame, fails
/// `tsig-unsigned`: the check of the stream runs before the reader. After a signed message, the
/// reader says `Unfinished`. A stream cut short counts nothing, and neither does a connection
/// closed before any message. Break: `Reader::finish` first.
#[tokio::test]
async fn a_cut_stream_vouches_for_its_last_message_first() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    for (last_signed, inside, expected) in [
        (false, false, Some(ReplyFault::Unsigned)),
        (false, true, Some(ReplyFault::Unsigned)),
        (true, false, None),
        (true, true, None),
    ] {
        let fake = Fake::new(Box::new(move |_, wire| {
            let bodies = whole_bodies(&query_of(wire));
            let frames = frames(wire, &bodies[..2], &[true, last_signed]);
            let mut acts = sent(frames);
            if inside {
                acts.push(Act::Octets(vec![0, 40, 1, 2, 3]));
            }
            acts.push(Act::Close);
            acts
        }))
        .await;
        let got = signed_transfer(fake.address, TransferAsk::axfr(), LIMITS).await;
        match expected {
            Some(fault) => assert_eq!(fault_of(got), fault),
            None => assert!(
                matches!(
                    got,
                    Err(TransferFailed::Stream {
                        source: TransferError::Unfinished,
                        ..
                    })
                ),
                "{got:?}"
            ),
        }
    }
    let fake = Fake::new(Box::new(|_, _| vec![Act::Close])).await;
    let got = signed_transfer(fake.address, TransferAsk::axfr(), LIMITS).await;
    assert!(
        matches!(
            got,
            Err(TransferFailed::Stream {
                source: TransferError::Unfinished,
                ..
            })
        ),
        "{got:?}"
    );
    assert_eq!(replies(&recorder), [0; 5]);
}

/// The reader refuses an unsigned middle message, here a record out of the zone: the check of
/// the stream decides first, so the transfer fails `tsig-unsigned` and not with the error of the
/// reader. The control: the same message signed gives the error of the reader, and counts
/// `valid`. Break: the error of the reader first.
#[tokio::test]
async fn a_refused_unsigned_message_is_a_fault_of_the_stream() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    for middle_signed in [false, true] {
        let fake = Fake::new(Box::new(move |_, wire| {
            let query = query_of(wire);
            let mut bodies = whole_bodies(&query);
            bodies[1] = message(&query, vec![address("www.other.test.", 9)]);
            sent(frames(wire, &bodies, &[true, middle_signed, true]))
        }))
        .await;
        let got = signed_transfer(fake.address, TransferAsk::axfr(), LIMITS).await;
        match middle_signed {
            false => assert_eq!(fault_of(got), ReplyFault::Unsigned),
            true => assert!(matches!(got, Err(TransferFailed::Stream { .. })), "{got:?}"),
        }
    }
    assert_eq!(replies(&recorder), [1, 1, 0, 0, 0]);
}

/// The denial: an unsigned FORMERR as the first message is no code of the primary, so no second
/// connection goes. The control: a signed FORMERR asks once more with no OPT record, on a second
/// connection whose query carries a signature of its own, and the answer that the fake binds to it
/// gives the zone. Each authenticated connection counts once. Break: the retry checks its answer
/// with the signature of the first query.
#[tokio::test]
async fn only_a_signed_formerr_asks_again() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    for first_signed in [false, true] {
        let mut fake = Fake::new(Box::new(move |n, wire| {
            let query = query_of(wire);
            match n {
                1 => sent(frames(
                    wire,
                    &[code(&query, Rcode::FORMERR)],
                    &[first_signed],
                )),
                _ => sent(frames(wire, &whole_bodies(&query), &[true; 3])),
            }
        }))
        .await;
        let got = signed_transfer(fake.address, TransferAsk::axfr(), LIMITS).await;
        let heard = fake.heard();
        match first_signed {
            false => {
                assert_eq!(fault_of(got), ReplyFault::Unsigned);
                assert_eq!(heard.len(), 1);
            }
            true => {
                let received = got.unwrap();
                assert_eq!(received.transferred(), &whole_zone());
                assert!(!received.edns());
                assert_eq!(heard.len(), 2);
                assert!(query_of(&heard[1]).edns.is_none());
            }
        }
    }
    assert_eq!(replies(&recorder), [2, 1, 0, 0, 0]);
}

/// A signed later message with another header ID fails `tsig-badsig` exactly, since the check of
/// the stream reads the header ID before the reader does. Break: no check of the header ID in the
/// stream, so the reader refuses it with an error of its own.
#[tokio::test]
async fn a_signed_message_with_another_id_is_badsig() {
    let fake = Fake::new(Box::new(|_, wire| {
        let mut frames = frames(wire, &whole_bodies(&query_of(wire)), &[true; 3]);
        frames[1][0] ^= 0xFF;
        sent(frames)
    }))
    .await;
    let fault = fault_of(signed_transfer(fake.address, TransferAsk::axfr(), LIMITS).await);
    assert!(matches!(fault, ReplyFault::HeaderId { .. }), "{fault:?}");
    assert_eq!(fault.reason(), "tsig-badsig");
}

/// The bound of the octets of a transfer counts each message as it came, its TSIG record
/// included: a bound that the messages without their records meet and the messages as they came
/// pass refuses the transfer, and nothing counts. At the bound of the messages as they came, the
/// answer is whole. Break: the octets counted after the strip.
#[tokio::test]
async fn the_bound_of_octets_counts_the_records_of_tsig() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let sizes: Arc<Mutex<(usize, usize)>> = Arc::default();
    let seen = Arc::clone(&sizes);
    let fake = Fake::new(Box::new(move |_, wire| {
        let bodies = whole_bodies(&query_of(wire));
        let frames = frames(wire, &bodies, &[true; 3]);
        *seen.lock().unwrap() = (
            bodies.iter().map(Vec::len).sum(),
            frames.iter().map(Vec::len).sum(),
        );
        sent(frames)
    }))
    .await;
    // The first transfer learns the sizes, under limits that no answer reaches.
    signed_transfer(fake.address, TransferAsk::axfr(), LIMITS)
        .await
        .unwrap();
    let (stripped, whole) = *sizes.lock().unwrap();
    assert!(whole > stripped);
    let at = |octets| Limits { octets, ..LIMITS };
    let got = signed_transfer(fake.address, TransferAsk::axfr(), at(whole - 1)).await;
    assert!(
        matches!(
            got,
            Err(TransferFailed::Stream {
                source: TransferError::TooLarge(Bound::Octets),
                ..
            })
        ),
        "{got:?}"
    );
    let got = signed_transfer(fake.address, TransferAsk::axfr(), at(stripped)).await;
    assert!(matches!(got, Err(TransferFailed::Stream { .. })), "{got:?}");
    signed_transfer(fake.address, TransferAsk::axfr(), at(whole))
        .await
        .unwrap();
    assert_eq!(replies(&recorder), [2, 0, 0, 0, 0]);
}

thread_local! {
    /// Whether [`no_clock`] was read on this thread.
    static READ: Cell<bool> = const { Cell::new(false) };
}

/// A clock past the 48 bits of Time Signed.
fn no_clock() -> u64 {
    READ.with(|read| read.set(true));
    1 << 48
}

/// A query that the key cannot sign ends the transfer with `Socket(Unparsable)` before any
/// connection. Break: a query that does not sign goes out unsigned.
#[tokio::test]
async fn a_query_that_does_not_sign_opens_no_connection() {
    let mut fake = Fake::new(Box::new(|_, wire| {
        sent(frames(wire, &whole_bodies(&query_of(wire)), &[true; 3]))
    }))
    .await;
    let got = signed_transfer_at(fake.address, TransferAsk::axfr(), LIMITS, no_clock).await;
    assert!(
        matches!(
            got,
            Err(TransferFailed::Socket(UpstreamError::Unparsable { .. }))
        ),
        "{got:?}"
    );
    assert!(READ.with(Cell::get));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(fake.heard().is_empty());
}
