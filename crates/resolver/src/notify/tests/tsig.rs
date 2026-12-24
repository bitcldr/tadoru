//! A round signed by a key, against a fake secondary on loopback that judges each request with the
//! check of the server side, `tadoru_core::tsig::judge`, and signs its reply with `Signed::sign`. So
//! the round is checked by code that it does not share, beside the reader `Received::read`.
//!
//! The denial comes first in each test: the replies that must not end a signed round, each beside
//! the signed reply that does.

use std::cell::Cell;
use std::rc::Rc;

use dns_proto::ProtoError;
use dns_proto::notify::{NOTIFY_LIMIT, Notify};
use dns_proto::tsig::{self, TsigError};
use tadoru_core::tsig::{Judged, Replays, Signed, TsigAlgorithm, judge};
use tadoru_core::{Transport, TsigKeys};

use super::*;

/// The secret of the key of the tests.
const SECRET: &[u8] = b"the secret of a test, 32 octets.";

/// The key name of most tests, which points into the question `example.test.`.
const KEY: &str = "xfr.example.test.";

fn key_of(name: &str, algorithm: TsigAlgorithm) -> Arc<TsigKey> {
    Arc::new(TsigKey::new(&Name::from_text(name).unwrap(), algorithm, SECRET).unwrap())
}

fn key() -> Arc<TsigKey> {
    key_of(KEY, TsigAlgorithm::HmacSha256)
}

/// A key set that holds `key`, as the secondary holds it.
fn held(key: &TsigKey) -> TsigKeys {
    let mut keys = TsigKeys::new();
    keys.add(TsigKey::new(key.name(), key.algorithm(), SECRET).unwrap())
        .unwrap();
    keys
}

/// The judge of the secondary at its own wall clock, with `keys`.
fn judged(wire: &[u8], keys: &TsigKeys) -> Judged {
    judge(wire, keys, &Replays::new(), Transport::Udp, unix_now())
}

/// The `Signed` of a request that the secondary holds the key of.
fn signed(wire: &[u8], keys: &TsigKeys) -> Signed {
    match judged(wire, keys) {
        Judged::Signed(signed) => signed,
        other => panic!("a request that the key of the secondary signs: {other:?}"),
    }
}

/// The reply NOERROR of the request `id`, signed by `signed` at `now`.
fn signed_reply(signed: &Signed, id: u16, now: u64) -> Vec<u8> {
    let mut wire = reply(id, ANSWERED, true);
    signed.sign(&mut wire, now).unwrap();
    wire
}

/// What the fake secondary answers the `n`th datagram, from 1, whose octets are `wire` and whose ID
/// is `id`.
type Answer = Box<dyn FnMut(usize, &[u8], u16) -> Vec<Vec<u8>> + Send>;

/// A fake secondary on `127.0.0.1`, which reports the octets of each datagram.
async fn secondary(mut answer: Answer) -> (SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let (seen, heard) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        let mut count = 0;
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            count += 1;
            let wire = buffer[..len].to_vec();
            let id = Received::read(&wire).expect("a NOTIFY that reads").id();
            for datagram in answer(count, &wire, id) {
                socket.send_to(&datagram, from).await.unwrap();
            }
            let _ = seen.send(wire);
        }
    });
    (address, heard)
}

/// Each datagram that the secondary heard by now.
async fn all(heard: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Vec<Vec<u8>> {
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut all = Vec::new();
    while let Ok(one) = heard.try_recv() {
        all.push(one);
    }
    all
}

/// A clock that moves one second at each read, from the wall clock. A request signed again for a
/// later send then has other octets, which a test of one signature for each round can see.
fn moving() -> impl Fn() -> u64 {
    let at = Rc::new(Cell::new(unix_now()));
    move || {
        let now = at.get();
        at.set(now + 1);
        now
    }
}

/// One round of the hint of `soa(7)` at `apex()`, signed by `key`, on the clock `clock`.
async fn signed_round(
    target: SocketAddr,
    key: Option<Arc<TsigKey>>,
    waits: &[Duration],
    clock: impl Fn() -> u64,
) -> NotifyExchange {
    let mut counted = 0;
    let exchange = UpstreamClient::new()
        .exchange_notify_at(
            &apex(),
            Some(&soa(7)),
            key,
            target,
            waits,
            || counted += 1,
            clock,
        )
        .await;
    assert_eq!(counted, exchange.sends, "sent runs once for each send");
    exchange
}

/// The counts of `dns_tsig_replies_total` by outcome, in the order valid, unsigned, badsig,
/// badtime and error.
fn replies(recorder: &metrics_exporter_prometheus::PrometheusRecorder) -> [u64; 5] {
    let rendered = recorder.handle().render();
    ["valid", "unsigned", "badsig", "badtime", "error"].map(|word| {
        let prefix = format!("{}{{outcome=\"{word}\"}} ", telemetry::TSIG_REPLIES);
        rendered
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .map_or(0, |value| value.parse().unwrap())
    })
}

fn recorder() -> metrics_exporter_prometheus::PrometheusRecorder {
    metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder()
}

/// The round signs its request once: the three sends are the same octets, the secondary judges
/// each `Signed` by the key, and the header ID of each is the Original ID of its record. The signed
/// reply to the third send ends the round, and counts `valid`. The clock moves a second at each
/// read, so a request signed again for a send would have other octets. Breaks: the key left
/// unused (the judge finds no record), and a signature for each send.
#[tokio::test]
async fn a_round_signs_once_and_the_secondary_checks_it() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let keys = held(&key());
    let (target, mut heard) = secondary(Box::new(move |n, wire, id| match n {
        3 => vec![signed_reply(&signed(wire, &keys), id, unix_now())],
        _ => vec![],
    }))
    .await;
    let done = signed_round(target, Some(key()), &waits(200, 200), moving()).await;
    // The octets first, so a signature for each send fails here and not at the reply.
    let heard = all(&mut heard).await;
    assert!(heard.len() >= 3, "{done:?}");
    assert_eq!(heard[0], heard[1], "one signature for each round");
    assert_eq!(heard[1], heard[2], "one signature for each round");
    assert!(
        matches!(done.outcome, NotifyOutcome::Replied(Rcode::NOERROR)),
        "{done:?}"
    );
    assert_eq!(done.sends, 3);
    assert_eq!(heard.len(), 3);
    assert!(done.dropped.is_none(), "{done:?}");
    let keys = held(&key());
    let request = Received::read(&heard[0]).unwrap();
    assert!(request.signed());
    assert!(matches!(judged(&heard[0], &keys), Judged::Signed(_)));
    let record = tsig::find(&heard[0]).unwrap().expect("a TSIG record");
    assert_eq!(record.record().original_id(), request.id());
    assert_eq!(request.serial(), Some(dns_proto::Serial::new(7)));
    assert_eq!(replies(&recorder), [1, 0, 0, 0, 0]);
}

/// The denial: an unsigned NOERROR to a signed NOTIFY never ends the round. It ends `Unanswered`
/// after its waits, and keeps the fault. Control: a signed reply after an unsigned one ends the
/// round there, and the round still names the reply that it dropped. Break: no check of the
/// record of a reply.
#[tokio::test]
async fn an_unsigned_reply_to_a_signed_round_is_dropped() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (target, _heard) = secondary(Box::new(|_, _, id| vec![reply(id, ANSWERED, true)])).await;
    let done = signed_round(target, Some(key()), &waits(20, 20), unix_now).await;
    assert!(
        matches!(done.outcome, NotifyOutcome::Unanswered),
        "{done:?}"
    );
    assert_eq!(done.sends, 6);
    assert_eq!(done.dropped, Some(ReplyFault::Unsigned));
    assert_eq!(replies(&recorder), [0, 6, 0, 0, 0]);

    let keys = held(&key());
    let (target, _heard) = secondary(Box::new(move |n, wire, id| match n {
        1 => vec![reply(id, ANSWERED, true)],
        _ => vec![signed_reply(&signed(wire, &keys), id, unix_now())],
    }))
    .await;
    let done = signed_round(target, Some(key()), &waits(200, 200), unix_now).await;
    assert!(
        matches!(done.outcome, NotifyOutcome::Replied(Rcode::NOERROR)),
        "{done:?}"
    );
    assert_eq!(done.sends, 2);
    assert_eq!(done.dropped, Some(ReplyFault::Unsigned));
    assert_eq!(replies(&recorder), [1, 7, 0, 0, 0]);
}

/// The TSIG errors of a secondary end no round: an unsigned NOTAUTH with BADKEY from a secondary
/// that does not hold the key, and a BADTIME signed by the key from a secondary whose clock is 1000
/// seconds ahead. Each is dropped, keeps its error, and counts `error`. Break: a round that ends at
/// any reply that the check of the NOTIFY takes, a NOTAUTH included.
#[tokio::test]
async fn a_tsig_error_of_the_secondary_ends_no_round() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    for (keys, ahead, error, reason) in [
        (TsigKeys::new(), 0, TsigError::BADKEY, "tsig-badkey"),
        (held(&key()), 1000, TsigError::BADTIME, "tsig-badtime"),
    ] {
        let (target, _heard) = secondary(Box::new(move |_, wire, _| {
            let judged = judge(
                wire,
                &keys,
                &Replays::new(),
                Transport::Udp,
                unix_now() + ahead,
            );
            let Judged::Refused(refusal) = judged else {
                panic!("a refusal of the secondary: {judged:?}");
            };
            let mut out = Vec::new();
            refusal.write(512, &mut out).unwrap();
            vec![out]
        }))
        .await;
        let done = signed_round(target, Some(key()), &waits(20, 20), unix_now).await;
        assert!(
            matches!(done.outcome, NotifyOutcome::Unanswered),
            "{done:?}"
        );
        let fault = done.dropped.expect("the error of the secondary");
        assert!(
            matches!(fault, ReplyFault::Refused { error: got, .. } if got == error),
            "{fault:?}"
        );
        assert_eq!(fault.reason(), reason);
    }
    assert_eq!(replies(&recorder), [0, 0, 0, 0, 12]);
}

/// What the secondary answers in each case of [`a_reply_that_fails_its_record_is_dropped`].
#[derive(Debug, Clone, Copy)]
enum Forged {
    /// Signed by another key that the secondary holds.
    OtherKey,
    /// One octet of the MAC changed.
    Mac,
    /// The header ID of the request, and a record of another Original ID.
    OriginalId,
    /// Signed 301 seconds ago, past the Fudge of 300.
    Stale,
}

/// The reply that `forged` names to the request `wire` of ID `id`.
fn forged(forged: Forged, wire: &[u8], id: u16) -> Vec<u8> {
    let keys = held(&key());
    let now = unix_now();
    match forged {
        Forged::OtherKey => {
            let other = key_of("other.example.test.", TsigAlgorithm::HmacSha256);
            let mut request = Signed::request(&signed(wire, &keys)).to_vec();
            TsigAsked::sign(&mut request, Arc::clone(&other), now).unwrap();
            signed_reply(&signed(&request, &held(&other)), id, now)
        }
        Forged::Mac => {
            let mut reply = signed_reply(&signed(wire, &keys), id, now);
            // The record ends with the Original ID, the Error and Other Len: 6 octets after the
            // MAC.
            let at = reply.len() - 7;
            reply[at] ^= 1;
            reply
        }
        Forged::OriginalId => {
            let mut request = Signed::request(&signed(wire, &keys)).to_vec();
            request[..2].copy_from_slice(&id.wrapping_add(1).to_be_bytes());
            TsigAsked::sign(&mut request, key(), now).unwrap();
            signed_reply(&signed(&request, &keys), id, now)
        }
        Forged::Stale => signed_reply(&signed(wire, &keys), id, now - 301),
    }
}

/// Each reply whose record fails its check is dropped with its fault, and counts its word: another
/// key, a changed MAC, another Original ID with the header ID of the request, and a Time Signed
/// past the Fudge. Control: the same secondary signs its reply to the second send right, which
/// ends the round. Break: a reply checked at its own Time Signed in place of the clock.
#[tokio::test]
async fn a_reply_that_fails_its_record_is_dropped() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    for (case, want, word) in [
        (Forged::OtherKey, ReplyFault::Key, 2),
        (Forged::Mac, ReplyFault::Mac, 2),
        (Forged::OriginalId, ReplyFault::OriginalId { got: 0 }, 2),
        (Forged::Stale, ReplyFault::Time { time_signed: 0 }, 3),
    ] {
        let before = replies(&recorder);
        let keys = held(&key());
        let (target, _heard) = secondary(Box::new(move |n, wire, id| match n {
            1 => vec![forged(case, wire, id)],
            _ => vec![signed_reply(&signed(wire, &keys), id, unix_now())],
        }))
        .await;
        let done = signed_round(target, Some(key()), &waits(200, 200), unix_now).await;
        assert!(
            matches!(done.outcome, NotifyOutcome::Replied(Rcode::NOERROR)),
            "{case:?}: {done:?}"
        );
        assert_eq!(done.sends, 2, "{case:?}");
        let fault = done.dropped.expect("the forged reply");
        assert_eq!(
            std::mem::discriminant(&fault),
            std::mem::discriminant(&want),
            "{case:?}: {fault:?}"
        );
        let after = replies(&recorder);
        assert_eq!(after[word], before[word] + 1, "{case:?}: {after:?}");
        assert_eq!(after[0], before[0] + 1, "{case:?}: the valid reply");
    }
}

/// The first fault stays: the secondary answers the first send with a reply with no record, then
/// a reply with a changed MAC, then the signed reply. The round ends at the third, keeps the fault
/// of the first, and counts each under its own word. Break: the fault of each dropped reply in
/// place of the one before.
#[tokio::test]
async fn the_round_keeps_the_first_fault_that_it_dropped() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let keys = held(&key());
    let (target, _heard) = secondary(Box::new(move |n, wire, id| match n {
        1 => vec![
            reply(id, ANSWERED, true),
            forged(Forged::Mac, wire, id),
            signed_reply(&signed(wire, &keys), id, unix_now()),
        ],
        _ => vec![],
    }))
    .await;
    let done = signed_round(target, Some(key()), &waits(2000, 2000), unix_now).await;
    assert!(
        matches!(done.outcome, NotifyOutcome::Replied(Rcode::NOERROR)),
        "{done:?}"
    );
    assert_eq!(done.sends, 1);
    assert_eq!(done.dropped, Some(ReplyFault::Unsigned), "the first fault");
    assert_eq!(replies(&recorder), [1, 1, 1, 0, 0]);
}

/// The round checks a reply as it came, and a check of the NOTIFY can also run on the reply without
/// its TSIG record. The two give the same verdict on every reply of the tests above and on the
/// signed control: the same code, or the same refusal, of `Notify::check_reply`, and so the same
/// acceptance beside `TsigAsked::check_reply`. The record is the last record, and it is no OPT record.
/// Break: a check of the NOTIFY that reads a TSIG record as an OPT record.
#[test]
fn the_check_of_the_notify_reads_a_reply_as_it_reads_it_without_its_record() {
    let now = unix_now();
    let key = key();
    let request = Notify::new(
        0x2b1c,
        &apex(),
        Some(&soa(7)),
        TsigAsked::room(&key, &apex()),
    );
    let mut wire = request.wire().to_vec();
    let asked = TsigAsked::sign(&mut wire, Arc::clone(&key), now).unwrap();
    let id = request.id();
    let keys = held(&key);
    let refused = |keys: &TsigKeys, at: u64| {
        let Judged::Refused(refusal) = judge(&wire, keys, &Replays::new(), Transport::Udp, at)
        else {
            panic!("a refusal of the secondary");
        };
        let mut out = Vec::new();
        refusal.write(512, &mut out).unwrap();
        out
    };
    let valid = signed_reply(&signed(&wire, &keys), id, now);
    let cases = [
        ("unsigned", reply(id, ANSWERED, true), false),
        ("BADKEY", refused(&TsigKeys::new(), now), false),
        ("BADTIME", refused(&keys, now + 1000), false),
        ("another key", forged(Forged::OtherKey, &wire, id), false),
        ("a changed MAC", forged(Forged::Mac, &wire, id), false),
        (
            "another Original ID",
            forged(Forged::OriginalId, &wire, id),
            false,
        ),
        ("a stale time", forged(Forged::Stale, &wire, id), false),
        (
            "another header ID",
            signed_reply(&signed(&wire, &keys), id.wrapping_add(1), now),
            false,
        ),
        ("the signed control", valid, true),
    ];
    for (case, reply, taken) in cases {
        let stripped = match tsig::find(&reply) {
            Ok(Some(found)) => tsig::without(&found),
            _ => reply.clone(),
        };
        let raw = request.check_reply(&reply);
        assert_eq!(raw, request.check_reply(&stripped), "{case}");
        let accepted = raw.is_ok() && asked.check_reply(&reply, now).is_ok();
        assert_eq!(accepted, taken, "{case}");
    }
}

/// A reply with another header ID fails the check of the NOTIFY before its record is read, so it
/// keeps no fault and counts nothing: the check of the NOTIFY comes first. Control: the signed
/// reply of the right ID ends the round. Break: the record of a reply counted before the check of
/// the NOTIFY.
#[tokio::test]
async fn a_reply_with_another_id_is_not_checked_for_its_record() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let keys = held(&key());
    let (target, _heard) = secondary(Box::new(move |n, wire, id| {
        let signed = signed(wire, &keys);
        match n {
            1 => vec![signed_reply(&signed, id.wrapping_add(1), unix_now())],
            _ => vec![signed_reply(&signed, id, unix_now())],
        }
    }))
    .await;
    let done = signed_round(target, Some(key()), &waits(200, 200), unix_now).await;
    assert!(
        matches!(done.outcome, NotifyOutcome::Replied(Rcode::NOERROR)),
        "{done:?}"
    );
    assert_eq!(done.sends, 2);
    assert!(done.dropped.is_none(), "{done:?}");
    assert_eq!(replies(&recorder), [1, 0, 0, 0, 0]);
}

/// A round with no key counts no reply in `dns_tsig_replies_total`. Break: a count with no key.
#[tokio::test]
async fn a_round_with_no_key_counts_no_reply() {
    let recorder = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (target, _heard) = secondary(Box::new(|_, _, id| vec![reply(id, ANSWERED, true)])).await;
    let done = signed_round(target, None, &waits(200, 200), unix_now).await;
    assert!(
        matches!(done.outcome, NotifyOutcome::Replied(Rcode::NOERROR)),
        "{done:?}"
    );
    assert!(replies(&recorder).iter().all(|count| *count == 0));
}

/// A key that cannot sign, at a clock past the 48 bits of Time Signed, sends nothing: no unsigned
/// NOTIFY goes in place of a signed one.
#[tokio::test]
async fn a_round_that_cannot_sign_sends_nothing() {
    let (target, mut heard) = secondary(Box::new(|_, _, id| vec![reply(id, ANSWERED, true)])).await;
    let done = signed_round(target, Some(key()), &waits(20, 20), || 1 << 48).await;
    assert!(
        matches!(done.outcome, NotifyOutcome::NotSigned(_)),
        "{done:?}"
    );
    assert_eq!(done.sends, 0);
    assert!(all(&mut heard).await.is_empty());
}

/// The apex `size` octets long in wire format, from 14 to 255: labels of `a` under `test.`.
fn apex_of(size: usize) -> Name<'static> {
    let mut left = size - 6;
    let mut labels = Vec::new();
    while left > 0 {
        let mut len = (left - 1).min(63);
        // A label of no octet is the root, so the last label takes two at least.
        if left - (len + 1) == 1 {
            len -= 1;
        }
        labels.push("a".repeat(len));
        left -= len + 1;
    }
    let name = Name::from_text(&format!("{}.test.", labels.join("."))).unwrap();
    assert_eq!(name.wire_len(), size);
    name
}

/// An SOA at `apex` that names the apex as its server and its mailbox, so it fits an apex of 255
/// octets.
fn soa_at(apex: &Name<'static>) -> Record<'static> {
    Record::new(
        apex.clone(),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Soa(Soa {
            mname: apex.clone(),
            rname: apex.clone(),
            serial: dns_proto::Serial::new(7),
            refresh: 3600,
            retry: 900,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// The request of one round of `apex` with its hint, signed by `key`, as the secondary got it.
async fn request_of(apex: &Name<'static>, key: &Arc<TsigKey>) -> Vec<u8> {
    let (target, mut heard) = secondary(Box::new(|_, _, _| vec![])).await;
    let done = UpstreamClient::new()
        .exchange_notify(
            apex,
            Some(&soa_at(apex)),
            Some(Arc::clone(key)),
            target,
            &[Duration::from_millis(10)],
            || {},
        )
        .await;
    assert_eq!(done.sends, 1);
    all(&mut heard).await.remove(0)
}

/// The hint goes in only where the signed message fits in 512 octets. An apex of 255 octets and a
/// key name of 128 with `hmac-sha512`, the longest MAC of a request: no hint, and 502 octets at
/// most. A short apex: the hint, within 512. And the edge, for a key name of 128 with
/// `hmac-sha384`, whose room is 20 octets less than the longest record of an answer: the longest
/// apex whose hinted message and its record fit keeps its hint, and one octet more leaves it out.
/// Each request is signed, and within 512. Breaks: no room (the edge passes 512), and the room of
/// the longest record of an answer in place of the room of this key (the hint goes where it fits).
#[tokio::test]
async fn the_hint_goes_in_only_where_the_signed_notify_fits() {
    let longest = format!("{}.{}.", "k".repeat(63), "l".repeat(62));
    let long_key = key_of(&longest, TsigAlgorithm::HmacSha512);
    let wire = request_of(&apex_of(255), &long_key).await;
    let request = Received::read(&wire).unwrap();
    assert!(request.signed());
    assert_eq!(request.serial(), None, "no hint");
    assert!(wire.len() <= 502, "{}", wire.len());

    let wire = request_of(&apex(), &long_key).await;
    let request = Received::read(&wire).unwrap();
    assert_eq!(request.serial(), Some(dns_proto::Serial::new(7)));
    assert!(wire.len() <= 512, "{}", wire.len());

    // The size of the hinted message with no record, and the room of its record, at each apex.
    let edge_key = key_of(&longest, TsigAlgorithm::HmacSha384);
    let fits = |size: usize| {
        let apex = apex_of(size);
        let hinted = Notify::new(0, &apex, Some(&soa_at(&apex)), 0).wire().len();
        hinted + TsigAsked::room(&edge_key, &apex) <= NOTIFY_LIMIT
    };
    let edge = (14..=255)
        .rev()
        .find(|size| fits(*size))
        .expect("a short apex fits");
    assert!(edge < 255 && !fits(edge + 1));
    for (size, hint) in [(edge, true), (edge + 1, false)] {
        let wire = request_of(&apex_of(size), &edge_key).await;
        let request = Received::read(&wire).unwrap();
        assert!(request.signed());
        assert_eq!(request.serial().is_some(), hint, "an apex of {size} octets");
        assert!(wire.len() <= NOTIFY_LIMIT, "{size}: {}", wire.len());
    }
}

/// The word of each fault in `dns_tsig_replies_total`.
#[test]
fn each_fault_has_its_word() {
    use dns_proto::tsig::TsigFault;
    for (fault, word) in [
        (None, "valid"),
        (Some(ReplyFault::Unsigned), "unsigned"),
        (Some(ReplyFault::After), "unsigned"),
        (Some(ReplyFault::Time { time_signed: 1 }), "badtime"),
        (
            Some(ReplyFault::Refused {
                error: TsigError::BADTIME,
                server_time: Some(1),
            }),
            "error",
        ),
        (
            Some(ReplyFault::Refused {
                error: TsigError::BADKEY,
                server_time: None,
            }),
            "error",
        ),
        (Some(ReplyFault::Key), "badsig"),
        (Some(ReplyFault::Mac), "badsig"),
        (Some(ReplyFault::OriginalId { got: 1 }), "badsig"),
        (Some(ReplyFault::HeaderId { got: 1 }), "badsig"),
        (Some(ReplyFault::OtherData { len: 6 }), "badsig"),
        (Some(ReplyFault::Size { got: 1 }), "badsig"),
        (
            Some(ReplyFault::Malformed(TsigFault::Malformed(
                ProtoError::UnexpectedEnd {
                    offset: 0,
                    needed: 1,
                    available: 0,
                },
            ))),
            "badsig",
        ),
    ] {
        assert_eq!(
            telemetry::tsig_reply_word(fault.as_ref()),
            word,
            "{fault:?}"
        );
    }
}
