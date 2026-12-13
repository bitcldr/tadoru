//! The tests of the replay book. Each signed request is made by the signer of `dns-proto` and the
//! HMAC of a key, and read back the way a receiver reads it: the record, the key, the full MAC,
//! the time, then the book where it covers the request. Every expected RCODE and TSIG error is a
//! number of RFC 1035 and RFC 8945, written by hand.

use std::sync::Barrier;

use dns_proto::tsig::{self, Tsig, TsigError};
use dns_proto::{Header, Name, Opcode, Question, Rcode, RecordType};
use rand::rngs::StdRng;
use rand::{Rng as _, SeedableRng as _};

use super::{NotBooked, Replays, Truncation};
use crate::Transport;
use crate::tsig::{TsigAlgorithm, TsigKey, TsigKeys, TsigMac};

/// Seconds since 1970 of the tests.
const NOW: u64 = 1_700_000_000;

/// The fudge of every request that the tests sign, the value that RFC 8945 recommends.
const FUDGE: u16 = 300;

const SECRET: &[u8] = b"the secret of a test, 32 octets.";

/// The key name of most tests. It ends in the zone of the question, so the signer writes it as a
/// pointer into the question.
const KEY: &str = "key.example.com.";

const ZONE: &str = "example.com.";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name of a test")
}

fn key(text: &str) -> TsigKey {
    TsigKey::new(&name(text), TsigAlgorithm::HmacSha256, SECRET).expect("a key of a test")
}

fn keys(names: &[&str]) -> TsigKeys {
    let mut set = TsigKeys::new();
    for text in names {
        set.add(key(text)).expect("a key that the set takes");
    }
    set
}

/// The kinds of request of the tests.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Axfr,
    Ixfr,
    Update,
    Notify,
    Query,
}

/// A request of `kind` for `zone`, with the ID `id`, written by hand.
///
/// An IXFR carries the SOA of serial 41 in its authority section. An update deletes the A set of
/// the apex. A NOTIFY has AA set, and a query asks for the SOA.
fn request(kind: Kind, id: u16, zone: &str) -> Vec<u8> {
    let (opcode, flags, qtype, nscount): (u8, u8, u16, u16) = match kind {
        Kind::Axfr => (0, 0, 252, 0),
        Kind::Ixfr => (0, 0, 251, 1),
        Kind::Update => (5, 0, 6, 1),
        Kind::Notify => (4, 0x04, 6, 0),
        Kind::Query => (0, 0, 6, 0),
    };
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend_from_slice(&[(opcode << 3) | flags, 0, 0, 1, 0, 0]);
    wire.extend_from_slice(&nscount.to_be_bytes());
    wire.extend_from_slice(&[0, 0]);
    wire.extend_from_slice(name(zone).wire());
    wire.extend_from_slice(&qtype.to_be_bytes());
    wire.extend_from_slice(&[0, 1]);
    match kind {
        // The owner a pointer to the question, the type SOA, the class IN, the TTL 0, 22 octets
        // of data: two root names, serial 41, and four timers of 0.
        Kind::Ixfr => {
            wire.extend_from_slice(b"\xC0\x0C\x00\x06\x00\x01\x00\x00\x00\x00\x00\x16\x00\x00");
            wire.extend_from_slice(&41u32.to_be_bytes());
            wire.extend_from_slice(&[0; 16]);
        }
        // The owner a pointer to the zone, the type A, the class ANY, the TTL 0, no data.
        Kind::Update => {
            wire.extend_from_slice(b"\xC0\x0C\x00\x01\x00\xFF\x00\x00\x00\x00\x00\x00");
        }
        Kind::Axfr | Kind::Notify | Kind::Query => {}
    }
    wire
}

/// `message` signed by `key` at `time_signed`, as a client signs it: the record of RFC 8945
/// section 5.1 with the MAC of the key, appended with the key name compressed where it can be.
fn sign(message: &[u8], key: &TsigKey, time_signed: u64) -> Vec<u8> {
    let id = u16::from_be_bytes([message[0], message[1]]);
    let algorithm = name(&format!("{}.", key.algorithm().wire_name()));
    let record = Tsig::new(key.name().clone(), algorithm, time_signed, FUDGE, id).unwrap();
    let mut hmac = key.hmac();
    tsig::request_input(message, &record, |octets| hmac.update(octets)).unwrap();
    let record = record.with_mac(hmac.finish().for_wire().to_vec());
    let mut signed = message.to_vec();
    tsig::append(&mut signed, &record).unwrap();
    signed
}

/// `signed` with the owner of its TSIG record, the key name, replaced by `owner`.
fn with_owner(signed: &[u8], owner: &[u8]) -> Vec<u8> {
    let found = tsig::find(signed).unwrap().unwrap();
    let (_, end) = Name::parse(signed, found.offset()).unwrap();
    let mut changed = signed[..found.offset()].to_vec();
    changed.extend_from_slice(owner);
    changed.extend_from_slice(&signed[end..]);
    changed
}

/// `signed` with its record MAC cut to `len` octets, the key name in full.
fn with_mac_of(signed: &[u8], len: usize) -> Vec<u8> {
    let found = tsig::find(signed).unwrap().unwrap();
    let record = found.record().clone();
    let short = record.mac()[..len].to_vec();
    let mut changed = tsig::without(&found);
    tsig::append(&mut changed, &record.with_mac(short)).unwrap();
    with_owner(&changed, name(KEY).wire())
}

/// What the answer to a signed request carries.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Served,
    /// The RCODE and the Error of the TSIG record of the refusal.
    Refused(Rcode, TsigError),
}

/// BADTIME: RCODE 9, NOTAUTH, and TSIG error 18 (RFC 8945 section 5.2.3).
fn badtime() -> Answer {
    Answer::Refused(Rcode::new(9).unwrap(), TsigError::new(18))
}

/// SERVFAIL: RCODE 2, with a TSIG record of Error 0.
fn servfail() -> Answer {
    Answer::Refused(Rcode::new(2).unwrap(), TsigError::new(0))
}

/// The receiver side of a signed request at `now`: the record, the key, the full MAC, the time,
/// and then the book where [`Replays::covers`] says so. Every request of the tests carries a MAC
/// that checks, which this asserts.
fn answer(
    replays: &Replays,
    keys: &TsigKeys,
    signed: &[u8],
    transport: Transport,
    now: u64,
) -> Answer {
    let found = tsig::find(signed).unwrap().expect("a signed request");
    let record = found.record();
    let key = keys.get(record.name()).expect("a key of the set");
    let mut hmac = key.hmac();
    tsig::request_input(&tsig::without(&found), record, |octets| hmac.update(octets)).unwrap();
    let mac = hmac.finish();
    assert!(mac.matches(record.mac()), "the MAC of the request checks");
    let fudge = u64::from(record.fudge());
    if now.abs_diff(record.time_signed()) > fudge {
        return badtime();
    }
    let opcode = Opcode::new((signed[2] >> 3) & 0x0F).unwrap();
    let asks = Header::parse(signed).unwrap().qdcount() > 0;
    let question_type = asks.then(|| Question::parse(signed, Header::LEN).unwrap().0.qtype);
    if Replays::covers(opcode, question_type, transport) {
        let entered = replays.enter(
            key,
            &mac,
            record.time_signed(),
            record.fudge(),
            now,
            Truncation::Taken,
        );
        if let Err(refused) = entered {
            return Answer::Refused(refused.rcode(), refused.error());
        }
    }
    Answer::Served
}

/// A full MAC of `key` over its name and the four octets of `input`. The keys of the tests share
/// one secret, and the input of a true MAC holds the key name, so two keys never give one MAC.
fn mac_of(key: &TsigKey, input: u32) -> TsigMac {
    let mut hmac = key.hmac();
    hmac.update(key.name().wire());
    hmac.update(&input.to_be_bytes());
    hmac.finish()
}

/// An exact replay of an AXFR, an IXFR over TCP and an update gets BADTIME, inside the window of
/// the first copy. The same request signed again, a second later, is a new request and passes.
///
/// Break: `covers` false for UPDATE, or for AXFR, or for IXFR over TCP; or `enter` with no look
/// for a held MAC.
#[test]
fn an_exact_replay_of_a_transfer_or_an_update_gets_badtime() {
    let set = keys(&[KEY]);
    let key = set.get(&name(KEY)).unwrap();
    let cases = [
        (Kind::Axfr, Transport::Tcp),
        (Kind::Ixfr, Transport::Tcp),
        (Kind::Update, Transport::Udp),
        (Kind::Update, Transport::Tcp),
    ];
    for (kind, transport) in cases {
        let replays = Replays::new();
        let message = request(kind, 0x1234, ZONE);
        let first = sign(&message, key, NOW);
        assert_eq!(
            answer(&replays, &set, &first, transport, NOW),
            Answer::Served,
            "{kind:?}"
        );
        assert_eq!(
            answer(&replays, &set, &first, transport, NOW + 10),
            badtime(),
            "{kind:?}"
        );
        let again = sign(&message, key, NOW + 1);
        assert_eq!(
            answer(&replays, &set, &again, transport, NOW + 10),
            Answer::Served,
            "{kind:?}"
        );
        assert_eq!(replays.len(), 2, "{kind:?}");
    }
}

/// A replay with a shorter MAC, another ID, the key name in upper case or the key name as a
/// pointer computes the same full MAC, and gets BADTIME. Each copy differs in its octets from the
/// first, and each passes in a book of its own, so the book alone refuses it.
///
/// Break: key the book on the MAC of the record in place of the MAC computed here (the shorter
/// MAC then passes), or on the octets of the message.
#[test]
fn a_replay_in_another_form_gets_badtime() {
    let set = keys(&[KEY]);
    let key = set.get(&name(KEY)).unwrap();
    let compressed = sign(&request(Kind::Axfr, 0x1234, ZONE), key, NOW);
    // The signer wrote the key name as `key` and a pointer to the question at 12.
    assert!(
        compressed
            .windows(6)
            .any(|octets| octets == b"\x03key\xC0\x0C"),
        "the signer compressed the key name"
    );
    let first = with_owner(&compressed, b"\x03key\x07example\x03com\x00");
    let mut other_id = first.clone();
    other_id[..2].copy_from_slice(&0x4321u16.to_be_bytes());
    let replays = [
        ("a MAC of 16 octets", with_mac_of(&first, 16)),
        ("another ID", other_id),
        (
            "the key name in upper case",
            with_owner(&first, b"\x03KEY\x07EXAMPLE\x03COM\x00"),
        ),
        ("the key name as a pointer", compressed.clone()),
    ];
    for (form, copy) in &replays {
        assert_ne!(copy, &first, "{form}");
        let alone = Replays::new();
        assert_eq!(
            answer(&alone, &set, copy, Transport::Tcp, NOW),
            Answer::Served,
            "{form} alone"
        );
        let book = Replays::new();
        assert_eq!(
            answer(&book, &set, &first, Transport::Tcp, NOW),
            Answer::Served,
            "{form}"
        );
        assert_eq!(
            answer(&book, &set, copy, Transport::Tcp, NOW + 1),
            badtime(),
            "{form}"
        );
    }
}

/// Two copies of one request at once: one enters and the other gets BADTIME, in every round,
/// whatever the order of the two threads.
///
/// Break: look for the MAC and insert it under two takes of the lock.
#[test]
fn a_concurrent_pair_of_one_request_lets_one_through() {
    let replays = Replays::new();
    let key = key(KEY);
    for round in 0..500 {
        let mac = mac_of(&key, round);
        let barrier = Barrier::new(2);
        let results: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        replays.enter(&key, &mac, NOW, FUDGE, NOW, Truncation::Taken)
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(
            results.iter().filter(|result| result.is_ok()).count(),
            1,
            "round {round}: {results:?}"
        );
        assert!(
            results.contains(&Err(NotBooked::Replayed)),
            "round {round}: {results:?}"
        );
    }
    assert_eq!(replays.len(), 500);
}

/// Eight threads enter the same 256 MACs, each in its own order: each MAC enters once over all of
/// them, and every other try finds it.
///
/// Break: look for the MAC and insert it under two takes of the lock.
#[test]
fn many_threads_enter_each_mac_once() {
    let replays = Replays::new();
    let key = key(KEY);
    let macs: Vec<TsigMac> = (0..256).map(|input| mac_of(&key, input)).collect();
    let entered: Vec<usize> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                let (replays, key, macs) = (&replays, &key, &macs);
                scope.spawn(move || {
                    let mut entered = Vec::new();
                    for at in 0..macs.len() {
                        let index = (at + thread * 31) % macs.len();
                        match replays.enter(key, &macs[index], NOW, FUDGE, NOW, Truncation::Taken) {
                            Ok(()) => entered.push(index),
                            Err(refused) => assert_eq!(refused, NotBooked::Replayed),
                        }
                    }
                    entered
                })
            })
            .collect();
        threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect()
    });
    let mut sorted = entered.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(entered.len(), 256, "each MAC entered once");
    assert_eq!(sorted.len(), 256, "no MAC entered twice");
    assert_eq!(replays.len(), 256);
}

/// A query, an IXFR over UDP and a NOTIFY, each replayed inside its window, pass: they meet the
/// window of the time alone. An IXFR over TCP, the control, meets the book.
///
/// Break: `covers` true for a query, for a NOTIFY, or for an IXFR over UDP.
#[test]
fn a_query_and_a_notify_replayed_inside_the_window_pass() {
    let set = keys(&[KEY]);
    let key = set.get(&name(KEY)).unwrap();
    let replays = Replays::new();
    for (kind, transport) in [
        (Kind::Query, Transport::Udp),
        (Kind::Query, Transport::Tcp),
        (Kind::Ixfr, Transport::Udp),
        (Kind::Notify, Transport::Udp),
        (Kind::Notify, Transport::Tcp),
    ] {
        let signed = sign(&request(kind, 7, ZONE), key, NOW);
        for later in [0, 1, 299] {
            assert_eq!(
                answer(&replays, &set, &signed, transport, NOW + later),
                Answer::Served,
                "{kind:?} over {transport:?}, {later} s later"
            );
        }
    }
    assert!(replays.is_empty());
    let signed = sign(&request(Kind::Ixfr, 7, ZONE), key, NOW);
    assert_eq!(
        answer(&replays, &set, &signed, Transport::Tcp, NOW),
        Answer::Served
    );
    assert_eq!(
        answer(&replays, &set, &signed, Transport::Tcp, NOW + 1),
        badtime()
    );
}

/// Which requests the book covers, by opcode, question type and transport.
///
/// Break: any arm of `covers`.
#[test]
fn the_book_covers_transfers_and_updates_alone() {
    let opcode = |value| Opcode::new(value).unwrap();
    let streams = [
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ];
    for transport in streams.into_iter().chain([Transport::Udp]) {
        assert!(Replays::covers(opcode(5), None, transport));
        assert!(Replays::covers(
            opcode(5),
            Some(RecordType::new(6)),
            transport
        ));
        assert!(Replays::covers(
            opcode(0),
            Some(RecordType::new(252)),
            transport
        ));
        for other in [1, 6, 16, 255] {
            let other = Some(RecordType::new(other));
            assert!(!Replays::covers(opcode(0), other, transport), "{other:?}");
        }
        assert!(!Replays::covers(opcode(0), None, transport));
        for value in [1, 2, 3, 4, 6, 15] {
            for question in [None, Some(252), Some(251), Some(6)] {
                let question = question.map(RecordType::new);
                assert!(
                    !Replays::covers(opcode(value), question, transport),
                    "opcode {value}, {question:?}"
                );
            }
        }
    }
    for transport in streams {
        assert!(Replays::covers(
            opcode(0),
            Some(RecordType::new(251)),
            transport
        ));
    }
    assert!(!Replays::covers(
        opcode(0),
        Some(RecordType::new(251)),
        Transport::Udp
    ));
}

/// Two zones send NOTIFY under one key in interleaved rounds. The first send of zone A in a round
/// is lost, and its retry, with the same octets and a Time Signed earlier than the send of zone B
/// that came before it, passes. A rule of the latest Time Signed of a key would refuse it.
///
/// An AXFR of the same key, replayed between the rounds, gets BADTIME, so the book is at work for
/// that key.
///
/// Break: a latest Time Signed per key in the book, or `covers` true for a NOTIFY.
#[test]
fn interleaved_notify_rounds_under_one_key_pass_with_a_retry() {
    let set = keys(&[KEY]);
    let key = set.get(&name(KEY)).unwrap();
    let replays = Replays::new();
    for (round, start) in [(0u16, NOW), (1, NOW + 60)] {
        let a = sign(
            &request(Kind::Notify, 100 + round, "a.example.com."),
            key,
            start,
        );
        let b = sign(
            &request(Kind::Notify, 200 + round, "b.example.com."),
            key,
            start + 1,
        );
        // The first send of zone A is lost. Zone B arrives, then the retry of zone A, which is the
        // same message, and a second retry of it.
        for (signed, now) in [(&b, start + 1), (&a, start + 3), (&a, start + 6)] {
            assert_eq!(
                answer(&replays, &set, signed, Transport::Udp, now),
                Answer::Served,
                "round {round}"
            );
        }
        let transfer = sign(&request(Kind::Axfr, 300 + round, ZONE), key, start + 2);
        assert_eq!(
            answer(&replays, &set, &transfer, Transport::Tcp, start + 7),
            Answer::Served,
            "round {round}"
        );
        assert_eq!(
            answer(&replays, &set, &transfer, Transport::Tcp, start + 8),
            badtime(),
            "round {round}"
        );
    }
}

/// A full share of one key refuses its new entries with SERVFAIL, while another key still enters.
/// Eight keys fill the book, and a ninth gets SERVFAIL. A held MAC in a full book still gets
/// BADTIME, because the look comes before the bounds.
///
/// Break: `>=` to `>` on either bound, or the look after the bounds.
#[test]
fn a_full_share_and_a_full_book_refuse_new_entries_with_servfail() {
    assert_eq!(NotBooked::Full.word(), "book_full");
    assert_eq!(NotBooked::Replayed.word(), "replayed");
    let names: Vec<String> = (0..9).map(|index| format!("k{index}.test.")).collect();
    let made: Vec<TsigKey> = names.iter().map(|text| key(text)).collect();
    let replays = Replays::new();
    for input in 0..8_192 {
        assert_eq!(
            replays.enter(
                &made[0],
                &mac_of(&made[0], input),
                NOW,
                FUDGE,
                NOW,
                Truncation::Taken
            ),
            Ok(())
        );
    }
    let refused = replays
        .enter(
            &made[0],
            &mac_of(&made[0], 8_192),
            NOW,
            FUDGE,
            NOW,
            Truncation::Taken,
        )
        .unwrap_err();
    assert_eq!(
        Answer::Refused(refused.rcode(), refused.error()),
        servfail()
    );
    assert_eq!(refused.word(), "book_full");
    let held = replays
        .enter(
            &made[0],
            &mac_of(&made[0], 0),
            NOW,
            FUDGE,
            NOW,
            Truncation::Taken,
        )
        .unwrap_err();
    assert_eq!(Answer::Refused(held.rcode(), held.error()), badtime());
    for key in &made[1..8] {
        for input in 0..8_192 {
            assert_eq!(
                replays.enter(key, &mac_of(key, input), NOW, FUDGE, NOW, Truncation::Taken),
                Ok(())
            );
        }
    }
    assert_eq!(replays.len(), 65_536);
    assert_eq!(
        replays.enter(
            &made[8],
            &mac_of(&made[8], 0),
            NOW,
            FUDGE,
            NOW,
            Truncation::Taken
        ),
        Err(NotBooked::Full)
    );
    assert_eq!(
        replays.enter(
            &made[7],
            &mac_of(&made[7], 8_191),
            NOW,
            FUDGE,
            NOW,
            Truncation::Taken
        ),
        Err(NotBooked::Replayed)
    );
    assert_eq!(replays.len(), 65_536);
}

/// The share of one key through the receiver: the request past the share gets SERVFAIL, signed.
///
/// Break: `Full` mapped to another RCODE or Error.
#[test]
fn a_request_past_the_share_of_its_key_gets_servfail() {
    let set = keys(&[KEY]);
    let key = set.get(&name(KEY)).unwrap();
    let replays = Replays::bounded_for_tests(10, 2);
    for id in 0..2 {
        let signed = sign(&request(Kind::Update, id, ZONE), key, NOW);
        assert_eq!(
            answer(&replays, &set, &signed, Transport::Udp, NOW),
            Answer::Served
        );
    }
    let signed = sign(&request(Kind::Update, 2, ZONE), key, NOW);
    assert_eq!(
        answer(&replays, &set, &signed, Transport::Udp, NOW),
        servfail()
    );
}

/// An entry stays to the last second of its window, Time Signed plus Fudge, and leaves after it:
/// a full share takes new entries, the count drops, and the first copy, whose window ended, is
/// refused as behind the mark.
///
/// Break: `ends < mark` to `ends <= mark` in the sweep, or no sweep, or no give-back of the share.
#[test]
fn an_entry_leaves_at_the_end_of_its_window() {
    let key = key(KEY);
    let replays = Replays::bounded_for_tests(10, 2);
    let first = mac_of(&key, 1);
    assert_eq!(
        replays.enter(&key, &first, NOW, FUDGE, NOW, Truncation::Taken),
        Ok(())
    );
    // Time Signed 100 seconds ahead, inside the fudge: its window ends 100 seconds later.
    let ahead = mac_of(&key, 2);
    assert_eq!(
        replays.enter(&key, &ahead, NOW + 100, FUDGE, NOW, Truncation::Taken),
        Ok(())
    );
    let ends = NOW + u64::from(FUDGE);
    assert_eq!(
        replays.enter(&key, &first, NOW, FUDGE, ends, Truncation::Taken),
        Err(NotBooked::Replayed)
    );
    assert_eq!(
        replays.enter(&key, &mac_of(&key, 3), ends, FUDGE, ends, Truncation::Taken),
        Err(NotBooked::Full)
    );
    assert_eq!(replays.len(), 2);
    assert_eq!(
        replays.enter(
            &key,
            &mac_of(&key, 4),
            ends + 1,
            FUDGE,
            ends + 1,
            Truncation::Taken
        ),
        Ok(()),
        "the share took a new entry once the first left"
    );
    assert_eq!(replays.len(), 2, "the first left");
    assert_eq!(
        replays.enter(&key, &first, NOW, FUDGE, ends + 1, Truncation::Taken),
        Err(NotBooked::Behind)
    );
    assert_eq!(
        replays.enter(
            &key,
            &ahead,
            NOW + 100,
            FUDGE,
            ends + 100,
            Truncation::Taken
        ),
        Err(NotBooked::Replayed)
    );
    assert_eq!(
        replays.enter(
            &key,
            &mac_of(&key, 5),
            ends + 701,
            0,
            ends + 701,
            Truncation::Taken
        ),
        Ok(())
    );
    assert_eq!(replays.len(), 1, "every older entry left");

    // A sweep at the mark m, which takes out an entry that ended before m, keeps an entry that
    // ends at m: its copy at m still gets BADTIME.
    let book = Replays::bounded_for_tests(10, 5);
    let (early, edge) = (mac_of(&key, 6), mac_of(&key, 7));
    assert_eq!(
        book.enter(&key, &early, NOW, 0, NOW, Truncation::Taken),
        Ok(())
    );
    assert_eq!(
        book.enter(&key, &edge, NOW + 1, 0, NOW, Truncation::Taken),
        Ok(())
    );
    let mark = NOW + 1;
    assert_eq!(
        book.enter(&key, &mac_of(&key, 8), mark, FUDGE, mark, Truncation::Taken),
        Ok(())
    );
    assert_eq!(
        book.len(),
        2,
        "the sweep took out the early entry and kept the edge"
    );
    assert_eq!(
        book.enter(&key, &edge, NOW + 1, 0, mark, Truncation::Taken),
        Err(NotBooked::Replayed)
    );
    assert_eq!(book.len(), 2);
}

/// A request that sweeps the book at a later second does not let in a replay whose caller read
/// the clock a second earlier: the replay is still inside its window, and gets BADTIME.
///
/// Break: no check of the mark before the look.
#[test]
fn a_replay_read_a_second_earlier_than_the_sweep_gets_badtime() {
    let set = keys(&[KEY]);
    let key = set.get(&name(KEY)).unwrap();
    let replays = Replays::new();
    let first = sign(&request(Kind::Axfr, 1, ZONE), key, NOW);
    assert_eq!(
        answer(&replays, &set, &first, Transport::Tcp, NOW),
        Answer::Served
    );
    let ends = NOW + u64::from(FUDGE);
    let later = sign(&request(Kind::Update, 2, ZONE), key, ends + 1);
    assert_eq!(
        answer(&replays, &set, &later, Transport::Udp, ends + 1),
        Answer::Served
    );
    assert_eq!(
        answer(&replays, &set, &first, Transport::Tcp, ends),
        badtime()
    );
    assert_eq!(
        replays.len(),
        1,
        "the first entry left, and its copy did not come back"
    );
}

/// A clock that steps back after a later request does not let a replay in: A at 1000 with a fudge
/// of 300 enters, B enters at 1301, the clock returns to 1299, and A again is behind the mark.
///
/// Break: no check of the mark before the look, or the mark that follows `now` back.
#[test]
fn a_replay_after_the_clock_steps_back_is_refused() {
    let key = key(KEY);
    let replays = Replays::new();
    let a = mac_of(&key, 1);
    assert_eq!(
        replays.enter(&key, &a, 1000, 300, 1000, Truncation::Taken),
        Ok(())
    );
    assert_eq!(
        replays.enter(&key, &mac_of(&key, 2), 1301, 300, 1301, Truncation::Taken),
        Ok(())
    );
    let refused = replays
        .enter(&key, &a, 1000, 300, 1299, Truncation::Taken)
        .unwrap_err();
    assert_eq!(refused, NotBooked::Behind);
    assert_eq!(Answer::Refused(refused.rcode(), refused.error()), badtime());
    assert_eq!(refused.word(), "replayed");
    // A new request at 1299 whose window reaches the mark still enters.
    assert_eq!(
        replays.enter(&key, &mac_of(&key, 3), 1299, 300, 1299, Truncation::Taken),
        Ok(())
    );
}

/// After the clock jumps forward and is set right, every transfer and update whose window ends
/// before the mark is refused, and a query is not. Once the window of a request reaches the mark,
/// it enters again.
///
/// Break: no check of the mark, or `ends < mark` to `ends <= mark` in the check.
#[test]
fn after_a_forward_jump_transfers_wait_for_the_clock_to_pass_the_mark() {
    let set = keys(&[KEY]);
    let key = set.get(&name(KEY)).unwrap();
    let replays = Replays::new();
    let mark = NOW + 10_000;
    let jumped = sign(&request(Kind::Axfr, 1, ZONE), key, mark);
    assert_eq!(
        answer(&replays, &set, &jumped, Transport::Tcp, mark),
        Answer::Served
    );
    let fudge = u64::from(FUDGE);
    for now in [NOW + 5, mark - fudge - 1] {
        let transfer = sign(&request(Kind::Axfr, 2, ZONE), key, now);
        assert_eq!(
            answer(&replays, &set, &transfer, Transport::Tcp, now),
            badtime(),
            "at {now}"
        );
        let query = sign(&request(Kind::Query, 3, ZONE), key, now);
        assert_eq!(
            answer(&replays, &set, &query, Transport::Udp, now),
            Answer::Served,
            "at {now}"
        );
    }
    let now = mark - fudge;
    let transfer = sign(&request(Kind::Axfr, 4, ZONE), key, now);
    assert_eq!(
        answer(&replays, &set, &transfer, Transport::Tcp, now),
        Answer::Served
    );
}

/// Where a key leaves the set, its entries leave the book, and a key made again under the same
/// name starts with an empty share. The entries of a key that stays, named in any case, stay.
///
/// Break: `retain` that keeps every entry, or that drops every entry.
#[test]
fn the_entries_of_a_key_leave_with_the_key() {
    let (a, b) = (key("a.test."), key("b.test."));
    let replays = Replays::bounded_for_tests(10, 3);
    for input in 0..3 {
        assert_eq!(
            replays.enter(&a, &mac_of(&a, input), NOW, FUDGE, NOW, Truncation::Taken),
            Ok(())
        );
        assert_eq!(
            replays.enter(&b, &mac_of(&b, input), NOW, FUDGE, NOW, Truncation::Taken),
            Ok(())
        );
    }
    replays.retain(&keys(&["a.test.", "B.TEST."]));
    assert_eq!(replays.len(), 6, "both keys stay");
    replays.retain(&keys(&["B.Test."]));
    assert_eq!(replays.len(), 3, "the entries of a left");
    let again = key("a.test.");
    for input in 0..3 {
        assert_eq!(
            replays.enter(
                &again,
                &mac_of(&again, input),
                NOW,
                FUDGE,
                NOW,
                Truncation::Taken
            ),
            Ok(()),
            "a made again has an empty share"
        );
    }
    assert_eq!(
        replays.enter(&b, &mac_of(&b, 3), NOW, FUDGE, NOW, Truncation::Taken),
        Err(NotBooked::Full),
        "the share of b stays full"
    );
    assert_eq!(
        replays.enter(&b, &mac_of(&b, 0), NOW, FUDGE, NOW, Truncation::Taken),
        Err(NotBooked::Replayed)
    );
    replays.retain(&TsigKeys::new());
    assert!(replays.is_empty());
}

/// One request of the model: its key, its input, and the fields that the window takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Made {
    key: usize,
    input: u8,
    time_signed: u64,
    fudge: u16,
}

/// The rules of the book over a plain list, written apart from the book, with no sweep: the list
/// keeps every request that passed, and the mark is the latest `now` of an entry. A request whose
/// window ended before the mark is behind it. A request that passed before and whose window still
/// reaches the mark is a replay. The requests that passed and still reach the mark are held, and a
/// full count of them, or of those of one key, refuses.
struct Model {
    passed: Vec<Made>,
    mark: u64,
    max: usize,
    share_max: usize,
}

impl Model {
    fn ends(made: &Made) -> u64 {
        made.time_signed + u64::from(made.fudge)
    }

    fn held(&self) -> impl Iterator<Item = &Made> {
        self.passed
            .iter()
            .filter(|made| Self::ends(made) >= self.mark)
    }

    fn enter(&mut self, made: Made, now: u64) -> Result<(), NotBooked> {
        self.mark = self.mark.max(now);
        if Self::ends(&made) < self.mark {
            return Err(NotBooked::Behind);
        }
        if self.held().any(|held| *held == made) {
            return Err(NotBooked::Replayed);
        }
        let share = self.held().filter(|held| held.key == made.key).count();
        if self.held().count() >= self.max || share >= self.share_max {
            return Err(NotBooked::Full);
        }
        self.passed.push(made);
        Ok(())
    }
}

/// The book against the plain list, over many seeded runs: random entries of three keys with
/// times inside their windows, a clock that goes forward and at times back, and random sets of
/// keys to retain. Each outcome and each count match, and every outcome comes up.
///
/// Break: any of the breaks of the tests above.
#[test]
fn the_book_matches_a_plain_list() {
    let names = ["p0.test.", "p1.test.", "p2.test."];
    let made_keys: Vec<TsigKey> = names.iter().map(|text| key(text)).collect();
    let mut seen = [0usize; 4];
    for seed in 0..64 {
        let mut random = StdRng::seed_from_u64(seed);
        let replays = Replays::bounded_for_tests(6, 3);
        let mut model = Model {
            passed: Vec::new(),
            mark: 0,
            max: 6,
            share_max: 3,
        };
        let mut now = NOW;
        for step in 0..400 {
            match random.random_range(0..10) {
                0 => {
                    let mask: usize = random.random_range(0..8);
                    let kept: Vec<&str> = (0..3)
                        .filter(|index| mask & (1 << index) != 0)
                        .map(|index| names[index])
                        .collect();
                    replays.retain(&keys(&kept));
                    model.passed.retain(|held| mask & (1 << held.key) != 0);
                }
                1 => now -= random.random_range(1..=3),
                2 | 3 => now += random.random_range(1..=4),
                _ => {
                    let fudge: u16 = random.random_range(0..=3);
                    let reach = i64::from(fudge);
                    let offset = random.random_range(-reach..=reach);
                    let made = Made {
                        key: random.random_range(0..3),
                        input: random.random_range(0..3),
                        time_signed: now.saturating_add_signed(offset),
                        fudge,
                    };
                    let mut hmac = made_keys[made.key].hmac();
                    hmac.update(made_keys[made.key].name().wire());
                    hmac.update(&[made.input]);
                    hmac.update(&made.time_signed.to_be_bytes());
                    hmac.update(&made.fudge.to_be_bytes());
                    let mac = hmac.finish();
                    let expected = model.enter(made, now);
                    let got = replays.enter(
                        &made_keys[made.key],
                        &mac,
                        made.time_signed,
                        fudge,
                        now,
                        Truncation::Taken,
                    );
                    assert_eq!(got, expected, "seed {seed}, step {step}, {made:?} at {now}");
                    let slot = match expected {
                        Ok(()) => 0,
                        Err(NotBooked::Replayed) => 1,
                        Err(NotBooked::Full) => 2,
                        Err(NotBooked::Behind) => 3,
                    };
                    seen[slot] += 1;
                }
            }
            assert_eq!(
                replays.len(),
                model.held().count(),
                "seed {seed}, step {step}"
            );
        }
    }
    assert!(seen.iter().all(|count| *count > 50), "{seen:?}");
}

/// The print of a book holds its counts and no octet of a MAC.
#[test]
fn a_book_prints_no_mac() {
    let key = key(KEY);
    let replays = Replays::new();
    let mac = mac_of(&key, 1);
    replays
        .enter(&key, &mac, NOW, FUDGE, NOW, Truncation::Taken)
        .unwrap();
    let printed = format!("{replays:?}");
    assert_eq!(printed, "Replays { entries: 1, keys: 1, .. }");
    let octets: String = mac
        .full()
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect();
    assert!(!printed.contains(&octets[..8]));
}

/// A request whose MAC the policy of its key refuses enters nothing. In an empty book it passes
/// the bounds and takes no entry, so the retry with the full MAC enters once, and the copy of that
/// retry is a replay. In a full book it is `Full`, and a held MAC is `Replayed`, because the policy
/// comes after the look and the bounds.
///
/// Break: the policy before the bounds, or an entry for a refused MAC.
#[test]
fn a_mac_that_the_policy_refuses_enters_nothing() {
    let key = key(KEY);
    let replays = Replays::new();
    let short = mac_of(&key, 1);
    assert_eq!(
        replays.enter(&key, &short, NOW, FUDGE, NOW, Truncation::Refused),
        Ok(())
    );
    assert_eq!(replays.len(), 0, "a refused MAC takes no entry");
    assert_eq!(
        replays.enter(&key, &short, NOW, FUDGE, NOW, Truncation::Taken),
        Ok(())
    );
    assert_eq!(
        replays.enter(&key, &short, NOW, FUDGE, NOW, Truncation::Taken),
        Err(NotBooked::Replayed)
    );
    assert_eq!(
        replays.enter(&key, &short, NOW, FUDGE, NOW, Truncation::Refused),
        Err(NotBooked::Replayed)
    );

    let full = Replays::bounded_for_tests(1, 1);
    let held = mac_of(&key, 2);
    assert_eq!(
        full.enter(&key, &held, NOW, FUDGE, NOW, Truncation::Taken),
        Ok(())
    );
    assert_eq!(
        full.enter(&key, &mac_of(&key, 3), NOW, FUDGE, NOW, Truncation::Refused),
        Err(NotBooked::Full)
    );
    assert_eq!(
        full.enter(&key, &held, NOW, FUDGE, NOW, Truncation::Refused),
        Err(NotBooked::Replayed)
    );
    assert_eq!(full.len(), 1);
}
