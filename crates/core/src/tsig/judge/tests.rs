//! The tests of the check of a signed request and of the signature of its answer. Each request is
//! written by hand and signed by the input of `dns-proto` and the HMAC of a key, with each field
//! of its record apart. Every expected RCODE and TSIG error is a number of RFC 1035 and RFC 8945,
//! written by hand.

use dns_proto::tsig::{self, Tsig, TsigError};
use dns_proto::{Header, Message, Name};

use super::{Judged, judge};
use crate::Transport;
use crate::tsig::{Replays, TsigAlgorithm, TsigKey, TsigKeys, TsigRefusal};

/// Seconds since 1970 of the tests.
pub(super) const NOW: u64 = 1_700_000_000;

pub(super) const SECRET: &[u8] = b"the secret of a test, 32 octets.";

/// The key name of most tests, in full: it shares no labels with the zone.
const KEY: &str = "key.test.";

const ZONE: &str = "example.com.";

/// The opcodes and the types of question of the tests.
pub(super) const QUERY: u8 = 0;
pub(super) const UPDATE: u8 = 5;
pub(super) const SOA: u16 = 6;
pub(super) const IXFR: u16 = 251;
pub(super) const AXFR: u16 = 252;

/// What a refusal is: its RCODE, the Error of its record where it has one, and whether the key
/// signed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    Unsigned,
    Response,
    Signed,
    Refused(u16, Option<u16>, bool),
    Foreign,
}

pub(super) const FORMERR: Verdict = Verdict::Refused(1, None, false);
pub(super) const BADSIG: Verdict = Verdict::Refused(9, Some(16), false);
pub(super) const BADKEY: Verdict = Verdict::Refused(9, Some(17), false);
pub(super) const BADTIME: Verdict = Verdict::Refused(9, Some(18), true);
pub(super) const BADTRUNC: Verdict = Verdict::Refused(9, Some(22), true);
pub(super) const BOOK_FULL: Verdict = Verdict::Refused(2, Some(0), true);

pub(super) fn verdict(judged: &Judged) -> Verdict {
    match judged {
        Judged::Unsigned => Verdict::Unsigned,
        Judged::Response => Verdict::Response,
        Judged::Signed(_) => Verdict::Signed,
        Judged::Refused(refusal) => Verdict::Refused(
            refusal.rcode().value(),
            refusal.error().map(TsigError::value),
            refusal.is_signed(),
        ),
        Judged::Foreign(_) => Verdict::Foreign,
    }
}

pub(super) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name of a test")
}

pub(super) fn key_of(text: &str, algorithm: TsigAlgorithm) -> TsigKey {
    TsigKey::new(&name(text), algorithm, SECRET).expect("a key of a test")
}

fn key() -> TsigKey {
    key_of(KEY, TsigAlgorithm::HmacSha256)
}

pub(super) fn set(keys: &[&TsigKey]) -> TsigKeys {
    let mut set = TsigKeys::new();
    for key in keys {
        let made = TsigKey::new(key.name(), key.algorithm(), SECRET).expect("the same key");
        set.add(made).expect("a key that the set takes");
    }
    set
}

/// A request written by hand: the header ID `id`, the opcode, and one question of `qtype` for
/// `zone`, with no record.
pub(super) fn request(id: u16, opcode: u8, zone: &str, qtype: u16) -> Vec<u8> {
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend_from_slice(&[opcode << 3, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    wire.extend_from_slice(name(zone).wire());
    wire.extend_from_slice(&qtype.to_be_bytes());
    wire.extend_from_slice(&[0, 1]);
    wire
}

fn query() -> Vec<u8> {
    request(0x1234, QUERY, ZONE, SOA)
}

fn axfr() -> Vec<u8> {
    request(0x1234, QUERY, ZONE, AXFR)
}

/// `message` with an OPT record of payload size 1232 and no option.
fn with_opt(message: &[u8]) -> Vec<u8> {
    let mut wire = message.to_vec();
    wire.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    let arcount = u16::from_be_bytes([wire[10], wire[11]]) + 1;
    wire[10..12].copy_from_slice(&arcount.to_be_bytes());
    wire
}

/// How a test signs a request: each field of the record apart.
#[derive(Clone)]
pub(super) struct Sign<'k> {
    pub(super) key: &'k TsigKey,
    pub(super) owner: Name<'static>,
    pub(super) algorithm: String,
    pub(super) time_signed: u64,
    pub(super) fudge: u16,
    /// `None` for the header ID.
    pub(super) original_id: Option<u16>,
    /// The first octets of the output, padded with zeros past it.
    pub(super) mac_size: usize,
    pub(super) error: TsigError,
}

impl<'k> Sign<'k> {
    /// As a client of `key` signs at `NOW`: the key name, the name of its hash, Fudge 300 and the
    /// MAC that the key sends.
    pub(super) fn by(key: &'k TsigKey) -> Self {
        Self {
            key,
            owner: key.name().clone(),
            algorithm: format!("{}.", key.algorithm().wire_name()),
            time_signed: NOW,
            fudge: 300,
            original_id: None,
            mac_size: key.algorithm().mac_len(),
            error: TsigError::NOERROR,
        }
    }

    pub(super) fn of(&self, message: &[u8]) -> Vec<u8> {
        let id = u16::from_be_bytes([message[0], message[1]]);
        let record = Tsig::new(
            self.owner.clone(),
            name(&self.algorithm),
            self.time_signed,
            self.fudge,
            self.original_id.unwrap_or(id),
        )
        .unwrap()
        .with_error(self.error);
        let mut hmac = self.key.hmac();
        tsig::request_input(message, &record, |octets| hmac.update(octets)).unwrap();
        let mut mac = hmac.finish().full().to_vec();
        mac.resize(self.mac_size, 0);
        let mut signed = message.to_vec();
        tsig::append(&mut signed, &record.with_mac(mac)).unwrap();
        signed
    }
}

/// Where the parts of the TSIG record of `signed` start: the fixed fields after the owner, the
/// data, and the MAC.
pub(super) struct Layout {
    pub(super) fixed: usize,
    pub(super) data: usize,
    pub(super) mac: usize,
}

pub(super) fn layout(signed: &[u8]) -> Layout {
    let found = tsig::find(signed).unwrap().unwrap();
    let (_, fixed) = Name::parse(signed, found.offset()).unwrap();
    let data = fixed + 10;
    let (_, after_algorithm) = Name::parse(signed, data).unwrap();
    Layout {
        fixed,
        data,
        mac: after_algorithm + 10,
    }
}

/// `signed` with the octet `at` of its MAC changed.
fn mac_changed(signed: &[u8], at: usize) -> Vec<u8> {
    let mut changed = signed.to_vec();
    changed[layout(signed).mac + at] ^= 0x01;
    changed
}

pub(super) fn record_of(wire: &[u8]) -> Tsig<'static> {
    tsig::find(wire)
        .unwrap()
        .expect("a TSIG record")
        .into_record()
        .into_owned()
}

pub(super) fn judge_at(wire: &[u8], keys: &TsigKeys, now: u64) -> Judged {
    judge(wire, keys, &Replays::new(), Transport::Udp, now)
}

pub(super) fn refusal(judged: Judged) -> TsigRefusal {
    match judged {
        Judged::Refused(refusal) => refusal,
        other => panic!("not a refusal: {other:?}"),
    }
}

pub(super) fn written(refusal: &TsigRefusal) -> Vec<u8> {
    let mut out = Vec::new();
    refusal.write(1232, &mut out).unwrap();
    out
}

/// Whether `key` signed `answer` over `request_mac`, as a client checks it.
pub(super) fn answer_checks(key: &TsigKey, request_mac: &[u8], answer: &[u8]) -> bool {
    let found = tsig::find(answer).unwrap().expect("a TSIG record");
    let unsigned = tsig::without(&found);
    let mut hmac = key.hmac();
    tsig::answer_input(request_mac, &unsigned, found.record(), |octets| {
        hmac.update(octets);
    })
    .unwrap();
    hmac.finish().matches(found.record().mac())
}

/// The answer that a test signs: the request of `signed` with QR set.
pub(super) fn signed_answer(judged: &Judged, now: u64) -> Vec<u8> {
    let Judged::Signed(signed) = judged else {
        panic!("not signed: {judged:?}");
    };
    let mut answer = signed.request().to_vec();
    answer[2] |= 0x80;
    signed.sign(&mut answer, now).unwrap();
    answer
}

/// The 48 bits of `now`, as Other Data of a BADTIME carries them.
pub(super) fn six(now: u64) -> Vec<u8> {
    now.to_be_bytes()[2..].to_vec()
}

/// Step 0: each fault of the place and the form of the record but `Malformed` is FORMERR, with no
/// record, beside the same request as it was signed, which passes.
///
/// Break BK4: `Repeated` gives `Unsigned`.
#[test]
fn each_fault_of_the_record_is_formerr_with_no_record() {
    let key = key();
    let keys = set(&[&key]);
    let signed = Sign::by(&key).of(&query());
    assert_eq!(verdict(&judge_at(&signed, &keys, NOW)), Verdict::Signed);
    let at = layout(&signed);

    let mut repeated = signed.clone();
    tsig::append(&mut repeated, &record_of(&signed)).unwrap();
    // The record in the answer and in the authority section: the counts move it there.
    let mut answer = signed.clone();
    answer[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
    let mut authority = signed.clone();
    authority[6..12].copy_from_slice(&[0, 0, 0, 1, 0, 0]);
    // An A record after the TSIG record.
    let mut not_last = signed.clone();
    not_last.extend_from_slice(b"\xC0\x0C\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\x01\x02\x03\x04");
    not_last[11] += 1;
    let mut class = signed.clone();
    class[at.fixed + 3] = 1;
    let mut ttl = signed.clone();
    ttl[at.fixed + 7] = 1;
    // One octet more of data than the fields take.
    let mut data = signed.clone();
    data[at.fixed + 9] += 1;
    data.push(0);
    // The algorithm name as a pointer to a question that names it.
    let asked = request(0x1234, QUERY, "hmac-sha256.", SOA);
    let named = Sign::by(&key).of(&asked);
    let named_at = layout(&named);
    let mut compressed = named[..named_at.data].to_vec();
    compressed.extend_from_slice(&[0xC0, 0x0C]);
    compressed.extend_from_slice(&named[named_at.data + 13..]);
    let rdlength = u16::from_be_bytes([named[named_at.fixed + 8], named[named_at.fixed + 9]]) - 11;
    compressed[named_at.fixed + 8..named_at.fixed + 10].copy_from_slice(&rdlength.to_be_bytes());

    for (fault, wire) in [
        ("repeated", repeated),
        ("answer", answer),
        ("authority", authority),
        ("not last", not_last),
        ("class", class),
        ("ttl", ttl),
        ("data", data),
        ("compressed algorithm", compressed),
    ] {
        let judged = judge_at(&wire, &keys, NOW);
        assert_eq!(verdict(&judged), FORMERR, "{fault}");
        let out = written(&refusal(judged));
        assert_eq!(tsig::find(&out), Ok(None), "{fault}: a record");
        assert_eq!(Message::parse(&out).unwrap().rcode().value(), 1, "{fault}");
    }
}

/// Step 1: a name that the set does not hold, and a known name under another algorithm, are
/// BADKEY, unsigned, beside the right key, which passes.
///
/// Break BK5: step 1 does not check the algorithm.
#[test]
fn an_unknown_name_and_another_algorithm_are_badkey() {
    let key = key();
    let keys = set(&[&key]);
    let other = key_of("other.test.", TsigAlgorithm::HmacSha256);
    assert_eq!(
        verdict(&judge_at(&Sign::by(&other).of(&query()), &keys, NOW)),
        BADKEY
    );
    let sha1 = key_of(KEY, TsigAlgorithm::HmacSha1);
    let judged = judge_at(&Sign::by(&sha1).of(&query()), &keys, NOW);
    assert_eq!(verdict(&judged), BADKEY);
    let record = record_of(&written(&refusal(judged)));
    assert!(record.mac().is_empty());
    assert_eq!(record.algorithm(), &name("hmac-sha1."));
    assert_eq!(
        verdict(&judge_at(&Sign::by(&key).of(&query()), &keys, NOW)),
        Verdict::Signed
    );
}

/// Step 2b: the first octet, then the last octet, of the MAC changed, at the full length and at a
/// truncated length, is BADSIG with no MAC.
///
/// Break BK6: the compare takes the MAC of the record less its last octet. Only the change of the
/// last octet at the full length catches it. Break BK1: the MAC input is the message with its
/// record, not without it.
#[test]
fn a_changed_mac_is_badsig_at_each_end_and_each_length() {
    for algorithm in [TsigAlgorithm::HmacSha256, TsigAlgorithm::HmacSha256Trunc128] {
        let key = key_of(KEY, algorithm);
        let keys = set(&[&key]);
        let signed = Sign::by(&key).of(&query());
        assert_eq!(verdict(&judge_at(&signed, &keys, NOW)), Verdict::Signed);
        for at in [0, algorithm.mac_len() - 1] {
            let judged = judge_at(&mac_changed(&signed, at), &keys, NOW);
            assert_eq!(verdict(&judged), BADSIG, "{} octet {at}", algorithm.name());
            let record = record_of(&written(&refusal(judged)));
            assert!(record.mac().is_empty());
            assert!(record.other_data().is_empty());
        }
    }
}

/// The book by transport: an AXFR twice over TCP is `Signed`, then a signed BADTIME. An IXFR twice
/// over UDP is `Signed` twice. A full book is SERVFAIL, signed, with the Error 0. A booked AXFR,
/// then a copy with one octet of its MAC changed, is BADSIG, not BADTIME.
///
/// Break BK8: the book is skipped. Break BK9: `covers` gets `Tcp` whatever came. Break BK25: the
/// book before the MAC.
#[test]
fn the_book_refuses_a_replayed_transfer_by_transport() {
    let key = key();
    let keys = set(&[&key]);
    let replays = Replays::new();
    let signed = Sign::by(&key).of(&axfr());
    let first = judge(&signed, &keys, &replays, Transport::Tcp, NOW);
    assert_eq!(verdict(&first), Verdict::Signed);
    let again = judge(&signed, &keys, &replays, Transport::Tcp, NOW);
    assert_eq!(verdict(&again), BADTIME);
    let out = written(&refusal(again));
    assert!(answer_checks(&key, record_of(&signed).mac(), &out));
    let changed = mac_changed(&signed, 3);
    assert_eq!(
        verdict(&judge(&changed, &keys, &replays, Transport::Tcp, NOW)),
        BADSIG
    );
    assert_eq!(replays.len(), 1);

    let ixfr = Sign::by(&key).of(&request(0x1234, QUERY, ZONE, IXFR));
    for _ in 0..2 {
        assert_eq!(
            verdict(&judge(&ixfr, &keys, &replays, Transport::Udp, NOW)),
            Verdict::Signed
        );
    }
    assert_eq!(
        verdict(&judge(&ixfr, &keys, &replays, Transport::Tcp, NOW)),
        Verdict::Signed
    );
    assert_eq!(
        verdict(&judge(&ixfr, &keys, &replays, Transport::Tls, NOW)),
        BADTIME
    );

    let full = Replays::bounded_for_tests(1, 1);
    assert_eq!(
        verdict(&judge(&signed, &keys, &full, Transport::Tcp, NOW)),
        Verdict::Signed
    );
    let update = Sign::by(&key).of(&request(0x1234, UPDATE, ZONE, SOA));
    let judged = judge(&update, &keys, &full, Transport::Udp, NOW + 3);
    assert_eq!(verdict(&judged), BOOK_FULL);
    let out = written(&refusal(judged));
    let record = record_of(&out);
    assert_eq!(record.time_signed(), NOW + 3);
    assert_eq!(record.fudge(), 300);
    assert!(record.other_data().is_empty());
    assert!(answer_checks(&key, record_of(&update).mac(), &out));
}

/// A replay of an update that the book refused, turned `looped`, is SERVFAIL, signed, with the
/// Error 0, Time Signed `now` and Fudge 300, and it still counts `replayed`. Another refusal stays
/// as it is. Break: keep the BADTIME of the book.
#[test]
fn a_looped_replay_is_a_signed_servfail() {
    let key = key();
    let keys = set(&[&key]);
    let replays = Replays::new();
    let update = Sign::by(&key).of(&request(0x1234, UPDATE, ZONE, SOA));
    let first = judge(&update, &keys, &replays, Transport::Udp, NOW);
    assert_eq!(verdict(&first), Verdict::Signed);
    let again = refusal(judge(&update, &keys, &replays, Transport::Udp, NOW + 2)).looped();
    assert_eq!(
        verdict(&Judged::Refused(again)),
        BOOK_FULL,
        "SERVFAIL, the Error 0, signed"
    );
    let again = refusal(judge(&update, &keys, &replays, Transport::Udp, NOW + 2)).looped();
    assert_eq!(again.word(), "replayed");
    let out = written(&again);
    let record = record_of(&out);
    assert_eq!(record.time_signed(), NOW + 2);
    assert_eq!(record.fudge(), 300);
    assert!(record.other_data().is_empty());
    assert!(answer_checks(&key, record_of(&update).mac(), &out));
    let changed = refusal(judge(
        &mac_changed(&update, 3),
        &keys,
        &replays,
        Transport::Udp,
        NOW,
    ))
    .looped();
    assert_eq!(verdict(&Judged::Refused(changed)), BADSIG);
}

/// A MAC that the policy of its key refuses, on a request that the book covers, is BADTRUNC,
/// signed, and takes no entry. Its record has Time Signed `now`, Fudge 300, the Error 22, no
/// Other Data, the MAC Size of the output and the Original ID of the request, and the MAC checks.
/// The retry with the full MAC passes once, and its copy is BADTIME.
///
/// Break BK26: the entry before the policy. Break: the BADTRUNC of the book writes the Time Signed
/// of the request.
#[test]
fn a_short_mac_in_the_book_is_badtrunc_and_takes_no_entry() {
    let key = key();
    let keys = set(&[&key]);
    let replays = Replays::new();
    let now = NOW + 7;
    let short = Sign {
        mac_size: 16,
        original_id: Some(0x4321),
        ..Sign::by(&key)
    }
    .of(&axfr());
    let judged = judge(&short, &keys, &replays, Transport::Tcp, now);
    assert_eq!(verdict(&judged), BADTRUNC);
    assert_eq!(replays.len(), 0, "a BADTRUNC takes no entry");
    let out = written(&refusal(judged));
    let record = record_of(&out);
    assert_eq!(record.time_signed(), now);
    assert_eq!(record.fudge(), 300);
    assert_eq!(record.error(), TsigError::BADTRUNC);
    assert!(record.other_data().is_empty());
    assert_eq!(record.mac().len(), 32);
    assert_eq!(record.original_id(), 0x4321);
    assert_eq!(&out[..2], &[0x12, 0x34]);
    assert!(answer_checks(&key, record_of(&short).mac(), &out));

    let full = Sign {
        original_id: Some(0x4321),
        ..Sign::by(&key)
    }
    .of(&axfr());
    assert_eq!(
        verdict(&judge(&full, &keys, &replays, Transport::Tcp, now)),
        Verdict::Signed
    );
    assert_eq!(
        verdict(&judge(&full, &keys, &replays, Transport::Tcp, now)),
        BADTIME
    );
}

/// Each pair of faults gets the answer of the first in the order of RFC 8945 section 5.2: the
/// key, the size, the MAC, the time, the book, then the truncation. A time fault leaves the book as
/// it was.
///
/// Break BK11: the time before the MAC. Break BK12: the time before the key. Break BK27: the book
/// after the truncation.
#[test]
fn each_pair_of_faults_gets_the_first_in_the_order_of_the_rfc() {
    let key = key();
    let keys = set(&[&key]);
    let stranger = key_of("stranger.test.", TsigAlgorithm::HmacSha256);
    let hour = NOW - 3600;
    let unknown = Sign::by(&stranger);
    let good = Sign::by(&key);
    let rows: Vec<(&str, Sign<'_>, bool, Verdict)> = vec![
        (
            "key, size",
            Sign {
                mac_size: 5,
                ..unknown.clone()
            },
            false,
            BADKEY,
        ),
        (
            "key, time",
            Sign {
                time_signed: hour,
                ..unknown.clone()
            },
            false,
            BADKEY,
        ),
        (
            "key, truncation",
            Sign {
                mac_size: 16,
                ..unknown.clone()
            },
            false,
            BADKEY,
        ),
        (
            "size, time",
            Sign {
                mac_size: 5,
                time_signed: hour,
                ..good.clone()
            },
            false,
            FORMERR,
        ),
        (
            "time, truncation",
            Sign {
                mac_size: 16,
                time_signed: hour,
                ..good.clone()
            },
            false,
            BADTIME,
        ),
        ("key, MAC", unknown.clone(), true, BADKEY),
        (
            "size, MAC",
            Sign {
                mac_size: 5,
                ..good.clone()
            },
            true,
            FORMERR,
        ),
        (
            "MAC, time",
            Sign {
                time_signed: hour,
                ..good.clone()
            },
            true,
            BADSIG,
        ),
        (
            "MAC, truncation",
            Sign {
                mac_size: 16,
                ..good.clone()
            },
            true,
            BADSIG,
        ),
    ];
    for (pair, sign, wrong_mac, expected) in rows {
        let mut wire = sign.of(&query());
        if wrong_mac {
            let at = layout(&wire).mac;
            wire[at] ^= 0x01;
        }
        assert_eq!(verdict(&judge_at(&wire, &keys, NOW)), expected, "{pair}");
    }

    // Twice as an AXFR, over a book of its own.
    for (pair, sign, expected) in [
        ("key, book", unknown.clone(), BADKEY),
        (
            "size, book",
            Sign {
                mac_size: 5,
                ..good.clone()
            },
            FORMERR,
        ),
    ] {
        let replays = Replays::new();
        let wire = sign.of(&axfr());
        for _ in 0..2 {
            assert_eq!(
                verdict(&judge(&wire, &keys, &replays, Transport::Tcp, NOW)),
                expected,
                "{pair}"
            );
        }
        assert_eq!(replays.len(), 0, "{pair}");
    }

    let replays = Replays::new();
    let booked = good.of(&axfr());
    assert_eq!(
        verdict(&judge(&booked, &keys, &replays, Transport::Tcp, NOW)),
        Verdict::Signed
    );
    let copy = mac_changed(&booked, 0);
    assert_eq!(
        verdict(&judge(&copy, &keys, &replays, Transport::Tcp, NOW)),
        BADSIG,
        "MAC, book"
    );
    // The same request with a MAC of 16: the book holds its full MAC.
    let short = Sign {
        mac_size: 16,
        ..good.clone()
    }
    .of(&axfr());
    assert_eq!(
        verdict(&judge(&short, &keys, &replays, Transport::Tcp, NOW)),
        BADTIME,
        "book, truncation"
    );

    let full = Replays::bounded_for_tests(1, 1);
    let other = good.of(&request(0x5678, QUERY, ZONE, AXFR));
    assert_eq!(
        verdict(&judge(&other, &keys, &full, Transport::Tcp, NOW)),
        Verdict::Signed
    );
    let late = Sign {
        time_signed: hour,
        ..good.clone()
    }
    .of(&axfr());
    assert_eq!(
        verdict(&judge(&late, &keys, &full, Transport::Tcp, NOW)),
        BADTIME,
        "time, book"
    );
    assert_eq!(full.len(), 1, "time, book: the book as it was");
    assert_eq!(
        verdict(&judge(&short, &keys, &full, Transport::Tcp, NOW)),
        BOOK_FULL,
        "book full, truncation"
    );
}

/// The MAC sizes at each bound, for each algorithm: below the RFC and past the output are
/// FORMERR, below the policy of the key is BADTRUNC, and the rest is `Signed`.
///
/// Break BK13: the size check refuses the shortest size that the RFC allows.
#[test]
fn each_mac_size_at_its_bound() {
    for algorithm in TsigAlgorithm::ALL {
        let key = key_of(KEY, algorithm);
        let keys = set(&[&key]);
        let (shortest, policy, output) = (
            algorithm.shortest_mac_len(),
            algorithm.mac_len(),
            algorithm.output_len(),
        );
        let mut sizes = vec![
            (0, FORMERR),
            (shortest - 1, FORMERR),
            (
                shortest,
                if shortest < policy {
                    BADTRUNC
                } else {
                    Verdict::Signed
                },
            ),
            (policy, Verdict::Signed),
            (output, Verdict::Signed),
            (output + 1, FORMERR),
        ];
        if policy - 1 > shortest {
            sizes.push((policy - 1, BADTRUNC));
        }
        for (size, expected) in sizes {
            let wire = Sign {
                mac_size: size,
                ..Sign::by(&key)
            }
            .of(&query());
            assert_eq!(
                verdict(&judge_at(&wire, &keys, NOW)),
                expected,
                "{} with a MAC of {size}",
                algorithm.name()
            );
        }
    }
}

/// The MAC Size of an answer is the longer of the MAC that the key sends and the request MAC, and
/// each answer checks. A full key that gets a MAC of 16 answers BADTRUNC with its full MAC.
///
/// Break BK14: the MAC Size is the policy of the key alone. Break BK28: the MAC Size is that of
/// the request alone.
#[test]
fn the_mac_of_an_answer_is_as_long_as_the_longer_of_the_key_and_the_request() {
    for (algorithm, sizes) in [
        (TsigAlgorithm::HmacSha256Trunc128, &[16, 24, 32][..]),
        (TsigAlgorithm::HmacSha512Trunc256, &[32, 40][..]),
    ] {
        let key = key_of(KEY, algorithm);
        let keys = set(&[&key]);
        for &size in sizes {
            let wire = Sign {
                mac_size: size,
                ..Sign::by(&key)
            }
            .of(&query());
            let answer = signed_answer(&judge_at(&wire, &keys, NOW), NOW);
            let record = record_of(&answer);
            assert_eq!(record.mac().len(), size, "{} {size}", algorithm.name());
            assert!(answer_checks(&key, record_of(&wire).mac(), &answer));
        }
    }
    let key = key();
    let keys = set(&[&key]);
    let wire = Sign {
        mac_size: 16,
        ..Sign::by(&key)
    }
    .of(&query());
    let judged = judge_at(&wire, &keys, NOW);
    assert_eq!(verdict(&judged), BADTRUNC);
    let out = written(&refusal(judged));
    assert_eq!(record_of(&out).mac().len(), 32);
    assert!(answer_checks(&key, record_of(&wire).mac(), &out));
}

/// A signed BADTIME through `write`, out of its window on each side: the header ID of the
/// request, and the Time Signed, the Fudge and the Original ID of the request record, Other Data
/// the 48 bits of `now`, and a MAC that checks. At exactly Fudge from `now` the request passes.
///
/// Break BK15: Other Data is the Time Signed of the request. Break BK7: `>=` for `>` in the time
/// check. Break BK29: BADTIME writes Fudge 300.
#[test]
fn a_badtime_carries_the_timers_of_the_request_and_the_time_of_the_server() {
    let key = key();
    let keys = set(&[&key]);
    let wire = Sign {
        fudge: 37,
        original_id: Some(0x2222),
        ..Sign::by(&key)
    }
    .of(&request(0x0101, QUERY, ZONE, SOA));
    for now in [NOW + 38, NOW - 38] {
        let judged = judge_at(&wire, &keys, now);
        assert_eq!(verdict(&judged), BADTIME, "at {now}");
        let out = written(&refusal(judged));
        let record = record_of(&out);
        assert_eq!(&out[..2], &[0x01, 0x01]);
        assert_eq!(record.time_signed(), NOW);
        assert_eq!(record.fudge(), 37);
        assert_eq!(record.original_id(), 0x2222);
        assert_eq!(record.other_data(), six(now).as_slice());
        assert_eq!(record.mac().len(), 32);
        assert!(answer_checks(&key, record_of(&wire).mac(), &out));
    }
    for now in [NOW + 37, NOW - 37] {
        assert_eq!(verdict(&judge_at(&wire, &keys, now)), Verdict::Signed);
    }
}

/// A forwarded request: the header ID 0x0101, the Original ID 0x2222 and Fudge 120. Its request
/// keeps the header ID, and its answer carries the Original ID, Fudge 300 and Time Signed `now`,
/// and checks. Its BADSIG and its BADKEY carry the Time Signed, the Fudge and the Original ID of
/// the request.
///
/// Break BK30: the signer writes the header ID as Original ID. Break BK31: the answer takes the
/// Fudge of the request. Breaks BK32, BK33 and BK34: an unsigned refusal writes `now`, Fudge 300,
/// or the header ID.
#[test]
fn a_forwarded_request_keeps_its_header_id_and_its_answer_the_original_id() {
    let key = key();
    let keys = set(&[&key]);
    let sign = Sign {
        fudge: 120,
        original_id: Some(0x2222),
        ..Sign::by(&key)
    };
    let message = request(0x0101, QUERY, ZONE, SOA);
    let wire = sign.of(&message);
    let now = NOW + 9;
    let judged = judge_at(&wire, &keys, now);
    let Judged::Signed(signed) = &judged else {
        panic!("not signed: {judged:?}");
    };
    assert_eq!(signed.request(), message.as_slice());
    assert_eq!(signed.key().name(), key.name());
    let answer = signed_answer(&judged, now);
    let record = record_of(&answer);
    assert_eq!(record.original_id(), 0x2222);
    assert_eq!(record.fudge(), 300);
    assert_eq!(record.time_signed(), now);
    assert_eq!(record.error(), TsigError::NOERROR);
    assert!(record.other_data().is_empty());
    assert!(answer_checks(&key, record_of(&wire).mac(), &answer));

    let stranger = key_of("stranger.test.", TsigAlgorithm::HmacSha256);
    let unknown = Sign {
        key: &stranger,
        owner: stranger.name().clone(),
        ..sign.clone()
    }
    .of(&message);
    for (wire, expected) in [(mac_changed(&wire, 0), BADSIG), (unknown, BADKEY)] {
        let judged = judge_at(&wire, &keys, NOW + 5);
        assert_eq!(verdict(&judged), expected);
        let out = written(&refusal(judged));
        let record = record_of(&out);
        assert_eq!(&out[..2], &[0x01, 0x01]);
        assert_eq!(record.time_signed(), NOW);
        assert_eq!(record.fudge(), 120);
        assert_eq!(record.original_id(), 0x2222);
        assert!(record.mac().is_empty());
        assert!(record.other_data().is_empty());
    }
}

/// The key name of a refusal is a pointer into the question where the two share labels, unsigned
/// and signed, and the signed one still checks.
///
/// Break BK16: the refusal writes no question.
#[test]
fn the_key_name_of_a_refusal_is_a_pointer_into_the_question() {
    let key = key_of("xfr.example.test.", TsigAlgorithm::HmacSha256);
    let other = key_of("other.test.", TsigAlgorithm::HmacSha256);
    let message = request(0x1234, QUERY, "example.test.", SOA);
    let wire = Sign::by(&key).of(&message);
    for (keys, now, expected) in [
        (set(&[&other]), NOW, BADKEY),
        (set(&[&key]), NOW + 3600, BADTIME),
    ] {
        let judged = judge_at(&wire, &keys, now);
        assert_eq!(verdict(&judged), expected);
        let out = written(&refusal(judged));
        let found = tsig::find(&out).unwrap().unwrap();
        assert_eq!(
            &out[found.offset()..found.offset() + 6],
            b"\x03xfr\xC0\x0C",
            "{expected:?}"
        );
        if expected == BADTIME {
            assert!(answer_checks(&key, record_of(&wire).mac(), &out));
        }
    }
}

/// A request of QDCOUNT 50 over UDP: the first name of 255 octets, and each later question a
/// pointer of 2 octets to it. Its FORMERR and its BADKEY carry one question and are no longer than
/// the request, and its signed BADTIME is at most 170 octets longer. A request of QDCOUNT 0 gets a
/// refusal of QDCOUNT 0.
///
/// Break BK35: the refusal writes every question in full.
#[test]
fn a_refusal_carries_the_first_question_alone() {
    let mut message = vec![0x12, 0x34, 0, 0, 0, 50, 0, 0, 0, 0, 0, 0];
    for _ in 0..3 {
        message.push(63);
        message.extend_from_slice(&[b'a'; 63]);
    }
    message.push(61);
    message.extend_from_slice(&[b'b'; 61]);
    message.extend_from_slice(&[0, 0, 6, 0, 1]);
    for _ in 1..50 {
        message.extend_from_slice(&[0xC0, 0x0C, 0, 6, 0, 1]);
    }
    let key = key();
    let keys = set(&[&key]);
    let stranger = key_of("stranger.test.", TsigAlgorithm::HmacSha256);
    let signed = Sign::by(&key).of(&message);
    let mut ttl = signed.clone();
    ttl[layout(&signed).fixed + 7] = 1;
    for (wire, now, expected, longer) in [
        (ttl, NOW, FORMERR, 0),
        (Sign::by(&stranger).of(&message), NOW, BADKEY, 0),
        (signed.clone(), NOW + 3600, BADTIME, 170),
    ] {
        let out = written(&refusal(judge_at(&wire, &keys, now)));
        let parsed = Message::parse(&out).unwrap();
        assert_eq!(parsed.questions.len(), 1, "{expected:?}");
        assert_eq!(Header::parse(&out).unwrap().qdcount(), 1);
        assert!(
            out.len() <= wire.len() + longer,
            "{expected:?}: {}",
            out.len()
        );
    }

    let mut none = request(0x1234, QUERY, ZONE, SOA);
    none.truncate(Header::LEN);
    none[5] = 0;
    let out = written(&refusal(judge_at(
        &Sign::by(&stranger).of(&none),
        &keys,
        NOW,
    )));
    assert_eq!(Header::parse(&out).unwrap().qdcount(), 0);
    assert_eq!(out.len(), 12 + record_of(&out).wire_len());
}

/// A first question whose name is a pointer into the header, `C0 02` or `C0 03`, reads the flags
/// or the counts of the request, which the refusal changes. So the refusal carries no question.
/// Each refusal reads, has QDCOUNT 0 and is no longer than its request, apart from the signed
/// BADTIME, which is within 170 octets of it.
///
/// Break: the refusal copies the octets of the first question whatever they hold.
#[test]
fn a_first_name_that_points_into_the_header_is_left_out() {
    let key = key();
    let keys = set(&[&key]);
    let stranger = key_of("stranger.test.", TsigAlgorithm::HmacSha256);
    for target in [2u8, 3] {
        // The octet at the target is 0, so the name reads as the root.
        let mut message = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        message.extend_from_slice(&[0xC0, target, 0, 6, 0, 1]);
        let signed = Sign::by(&key).of(&message);
        assert_eq!(verdict(&judge_at(&signed, &keys, NOW)), Verdict::Signed);
        let mut ttl = signed.clone();
        ttl[layout(&signed).fixed + 7] = 1;
        for (wire, now, expected, longer) in [
            (ttl, NOW, FORMERR, 0),
            (Sign::by(&stranger).of(&message), NOW, BADKEY, 0),
            (mac_changed(&signed, 0), NOW, BADSIG, 0),
            (signed.clone(), NOW + 3600, BADTIME, 170),
        ] {
            let place = format!("C0 {target:02X} {expected:?}");
            let judged = judge_at(&wire, &keys, now);
            assert_eq!(verdict(&judged), expected, "{place}");
            let out = written(&refusal(judged));
            let parsed = Message::parse(&out)
                .unwrap_or_else(|error| panic!("{place}: does not read: {error}"));
            assert!(parsed.questions.is_empty(), "{place}");
            assert_eq!(Header::parse(&out).unwrap().qdcount(), 0, "{place}");
            assert!(out.len() <= wire.len() + longer, "{place}: {}", out.len());
            if expected == BADTIME {
                assert!(answer_checks(&key, record_of(&signed).mac(), &out));
            }
        }
    }
}

/// A refusal carries an OPT record where the request carried one, with the payload size of the
/// server and no option, and none where it carried none.
#[test]
fn a_refusal_carries_an_opt_record_where_the_request_did() {
    let key = key();
    let keys = set(&[&key]);
    let stranger = key_of("stranger.test.", TsigAlgorithm::HmacSha256);
    for (message, edns) in [(with_opt(&query()), true), (query(), false)] {
        let wire = Sign::by(&stranger).of(&message);
        let mut out = Vec::new();
        refusal(judge_at(&wire, &keys, NOW))
            .write(1400, &mut out)
            .unwrap();
        let parsed = Message::parse(&out).unwrap();
        assert_eq!(
            parsed.edns.as_ref().map(|edns| edns.payload_size),
            edns.then_some(1400)
        );
        assert!(out.len() <= wire.len());
    }
}

/// A message whose records do not walk is `Unsigned`: octets after the record, and a record that
/// the counts promise and the octets do not hold. Beside them, a TTL of 1 on the record is
/// FORMERR with no record.
///
/// Break BK17: `Malformed` gives a FORMERR refusal.
#[test]
fn a_message_that_does_not_walk_is_unsigned() {
    let key = key();
    let keys = set(&[&key]);
    let signed = Sign::by(&key).of(&query());
    let mut trailing = signed.clone();
    trailing.push(0);
    let mut short = signed.clone();
    short[11] += 1;
    for wire in [trailing, short] {
        assert_eq!(verdict(&judge_at(&wire, &keys, NOW)), Verdict::Unsigned);
    }
    let mut ttl = signed.clone();
    ttl[layout(&signed).fixed + 7] = 1;
    let out = written(&refusal(judge_at(&ttl, &keys, NOW)));
    assert_eq!(tsig::find(&out), Ok(None));
}

/// A request whose Error is 16 with a good MAC is `Signed`, and its answer is signed. With a bad
/// MAC it is BADSIG. Nothing judges the Error of a request.
///
/// Break BK18: a request whose Error is not 0 is FORMERR.
#[test]
fn the_error_of_a_request_is_not_judged() {
    let key = key();
    let keys = set(&[&key]);
    let wire = Sign {
        error: TsigError::BADSIG,
        ..Sign::by(&key)
    }
    .of(&query());
    let judged = judge_at(&wire, &keys, NOW);
    let answer = signed_answer(&judged, NOW);
    assert!(answer_checks(&key, record_of(&wire).mac(), &answer));
    assert_eq!(
        verdict(&judge_at(&mac_changed(&wire, 1), &keys, NOW)),
        BADSIG
    );
}

/// QR set is `Response`, whatever the record holds: a good signature, an unknown key, a fault of
/// the record, and no record at all.
///
/// Break BK19: no check of QR.
#[test]
fn a_response_is_never_answered() {
    let key = key();
    let keys = set(&[&key]);
    let stranger = key_of("stranger.test.", TsigAlgorithm::HmacSha256);
    let mut answered = query();
    answered[2] |= 0x80;
    let good = Sign::by(&key).of(&answered);
    let mut ttl = good.clone();
    ttl[layout(&good).fixed + 7] = 1;
    for wire in [good, Sign::by(&stranger).of(&answered), ttl, answered] {
        assert_eq!(verdict(&judge_at(&wire, &keys, NOW)), Verdict::Response);
    }
}

/// An UPDATE of a name that the set does not hold is `Foreign`, with the name as it came, and its
/// refusal is BADKEY. A query of that name is BADKEY, and so is an UPDATE of a known name under
/// another algorithm.
///
/// Break BK20: `Foreign` for every opcode.
#[test]
fn an_update_of_an_unknown_name_is_foreign() {
    let key = key();
    let keys = set(&[&key]);
    let stranger = key_of("stranger.test.", TsigAlgorithm::HmacSha256);
    let update = request(0x1234, UPDATE, ZONE, SOA);
    let wire = Sign {
        owner: name("Stranger.TEST."),
        ..Sign::by(&stranger)
    }
    .of(&update);
    let Judged::Foreign(foreign) = judge_at(&wire, &keys, NOW) else {
        panic!("not foreign");
    };
    assert!(foreign.name().eq_exact(&name("Stranger.TEST.")));
    let out = written(&foreign.into_refusal());
    assert_eq!(record_of(&out).error(), TsigError::BADKEY);
    assert_eq!(out[3] & 0x0F, 9);
    assert_eq!(
        verdict(&judge_at(&Sign::by(&stranger).of(&query()), &keys, NOW)),
        BADKEY
    );
    let sha1 = key_of(KEY, TsigAlgorithm::HmacSha1);
    assert_eq!(
        verdict(&judge_at(&Sign::by(&sha1).of(&update), &keys, NOW)),
        BADKEY
    );
}

/// An unsigned message is `Unsigned`, and so is one shorter than a header.
///
/// Break BK21: no record gives FORMERR.
#[test]
fn an_unsigned_message_is_unsigned() {
    let keys = set(&[&key()]);
    assert_eq!(verdict(&judge_at(&query(), &keys, NOW)), Verdict::Unsigned);
    assert_eq!(
        verdict(&judge_at(&query()[..11], &keys, NOW)),
        Verdict::Unsigned
    );
    assert_eq!(verdict(&judge_at(&[], &keys, NOW)), Verdict::Unsigned);
}

/// No print of a verdict holds the secret or the octets of a MAC.
///
/// Break BK22: the print of `Signed` is derived.
#[test]
fn no_print_holds_a_secret_or_a_mac() {
    let key = key();
    let keys = set(&[&key]);
    let stranger = key_of("stranger.test.", TsigAlgorithm::HmacSha256);
    let wire = Sign::by(&key).of(&query());
    let mac = record_of(&wire).mac().to_vec();
    let hex: String = mac.iter().map(|octet| format!("{octet:02x}")).collect();
    let listed = format!("{:?}", &mac[..4]);
    let listed = listed.trim_matches(['[', ']']);
    let update = Sign::by(&stranger).of(&request(1, UPDATE, ZONE, SOA));
    for judged in [
        judge_at(&wire, &keys, NOW),
        judge_at(&wire, &keys, NOW + 3600),
        judge_at(&update, &keys, NOW),
    ] {
        let printed = format!("{judged:?}");
        assert!(!printed.contains("the secret of a test"), "{printed}");
        assert!(!printed.contains(&hex[..8]), "{printed}");
        assert!(!printed.contains(listed), "{printed}");
    }
}

/// `trailer_len` bounds what `sign` adds, for each algorithm, with a key name of 128 octets in full
/// and with a key name that is a pointer into the question.
///
/// Break BK23: `trailer_len` leaves out the MAC.
#[test]
fn the_trailer_bounds_what_the_signature_adds() {
    let long = format!("{}.{}.", "a".repeat(63), "b".repeat(62));
    assert_eq!(name(&long).wire_len(), TsigKey::NAME_MAX);
    for algorithm in TsigAlgorithm::ALL {
        for text in [long.as_str(), "key.example.com."] {
            let key = key_of(text, algorithm);
            let keys = set(&[&key]);
            let wire = Sign {
                mac_size: algorithm.output_len(),
                ..Sign::by(&key)
            }
            .of(&query());
            let judged = judge_at(&wire, &keys, NOW);
            let Judged::Signed(signed) = &judged else {
                panic!("not signed: {judged:?}");
            };
            let before = signed.request().len();
            let answer = signed_answer(&judged, NOW);
            let added = answer.len() - before;
            assert!(added <= signed.trailer_len(), "{} {text}", algorithm.name());
            if text == long {
                assert_eq!(added, signed.trailer_len(), "{}", algorithm.name());
            }
        }
    }
}

/// `TsigKey::TRAILER_MAX` bounds every trailer that this server signs: each algorithm, each
/// algorithm name that it takes on the wire, and the longest request MAC, the output, with a key
/// name of 128 octets. The largest is 235 octets, a literal: `hmac-sha512-256` named in full with a
/// MAC of 64 octets.
///
/// Break: `TRAILER_MAX` counts the MAC that the key sends, 32 octets for `hmac-sha512-256`.
#[test]
fn the_longest_trailer_is_235_octets() {
    assert_eq!(TsigKey::TRAILER_MAX, 235);
    let long = format!("{}.{}.", "a".repeat(63), "b".repeat(62));
    let mut longest = 0;
    for algorithm in TsigAlgorithm::ALL {
        let key = key_of(&long, algorithm);
        let keys = set(&[&key]);
        let names = [algorithm.wire_name(), algorithm.name()];
        for named in names.into_iter().filter(|named| *named != "hmac-sha1-96") {
            let wire = Sign {
                algorithm: format!("{named}."),
                mac_size: algorithm.output_len(),
                ..Sign::by(&key)
            }
            .of(&query());
            let judged = judge_at(&wire, &keys, NOW);
            let Judged::Signed(signed) = &judged else {
                panic!("not signed: {} as {named}: {judged:?}", algorithm.name());
            };
            assert!(
                signed.trailer_len() <= TsigKey::TRAILER_MAX,
                "{} as {named}",
                algorithm.name()
            );
            longest = longest.max(signed.trailer_len());
        }
    }
    assert_eq!(longest, 235);
}

/// `appended_len` is what `sign` adds to an answer, by the first question of the answer alone: a
/// key name in full, a key name that shares the labels of the question (`k.a.` and `a.`, and
/// `key.example.com.` and `example.com.`), and an answer with no question, where the key name goes
/// in full. The request of each was a query of another name, so the count comes from the answer.
///
/// Break: `appended_len` gives `trailer_len`.
#[test]
fn the_appended_length_is_what_the_signature_adds_to_the_answer() {
    let long = format!("{}.{}.", "a".repeat(63), "b".repeat(62));
    for algorithm in TsigAlgorithm::ALL {
        for text in [long.as_str(), "key.example.com.", "k.a."] {
            let key = key_of(text, algorithm);
            let keys = set(&[&key]);
            let wire = Sign::by(&key).of(&request(0x1234, QUERY, "other.test.", SOA));
            let judged = judge_at(&wire, &keys, NOW);
            let Judged::Signed(signed) = &judged else {
                panic!("not signed: {judged:?}");
            };
            for asked in ["example.com.", "a.", "other.test."] {
                let mut answer = request(0x1234, QUERY, asked, SOA);
                answer[2] |= 0x80;
                let before = answer.len();
                signed.sign(&mut answer, NOW).unwrap();
                assert_eq!(
                    answer.len() - before,
                    signed.appended_len(Some(&name(asked))),
                    "{} {text} {asked}",
                    algorithm.name()
                );
            }
            let mut bare = vec![0x12, 0x34, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            signed.sign(&mut bare, NOW).unwrap();
            assert_eq!(bare.len() - 12, signed.appended_len(None), "{text}");
            assert_eq!(signed.appended_len(None), signed.trailer_len(), "{text}");
            if text == "k.a." {
                assert!(signed.appended_len(Some(&name("a."))) < signed.trailer_len());
            }
        }
    }
}

/// An answer names the algorithm name of its request, in lower case, and checks. A key of the
/// truncated form takes its own name and the name of its hash, and `hmac-sha1-96` takes
/// `hmac-sha1` alone.
///
/// Break BK36: the answer names the name of the hash always.
#[test]
fn an_answer_names_the_algorithm_name_of_its_request() {
    for (algorithm, spellings) in [
        (
            TsigAlgorithm::HmacSha256Trunc128,
            &[
                "hmac-sha256-128.",
                "HMAC-SHA256-128.",
                "hmac-sha256.",
                "Hmac-Sha256.",
            ][..],
        ),
        (
            TsigAlgorithm::HmacSha384Trunc192,
            &["hmac-sha384-192.", "HMAC-SHA384.", "hmac-sha384."][..],
        ),
        (
            TsigAlgorithm::HmacSha512Trunc256,
            &["Hmac-Sha512-256.", "hmac-sha512."][..],
        ),
        (TsigAlgorithm::HmacSha1Trunc96, &["HMAC-SHA1."][..]),
    ] {
        let key = key_of(KEY, algorithm);
        let keys = set(&[&key]);
        for spelling in spellings {
            let wire = Sign {
                algorithm: (*spelling).to_string(),
                ..Sign::by(&key)
            }
            .of(&query());
            let answer = signed_answer(&judge_at(&wire, &keys, NOW), NOW);
            assert_eq!(
                record_of(&answer).algorithm().wire(),
                name(&spelling.to_ascii_lowercase()).wire(),
                "{spelling}"
            );
            assert!(answer_checks(&key, record_of(&wire).mac(), &answer));
        }
    }
    let key = key_of(KEY, TsigAlgorithm::HmacSha1Trunc96);
    let wire = Sign {
        algorithm: "hmac-sha1-96.".to_string(),
        ..Sign::by(&key)
    }
    .of(&query());
    assert_eq!(verdict(&judge_at(&wire, &set(&[&key]), NOW)), BADKEY);
}

/// The words that `dns_tsig_requests_total` counts.
#[test]
fn each_refusal_has_its_word() {
    let key = key();
    let keys = set(&[&key]);
    let stranger = key_of("stranger.test.", TsigAlgorithm::HmacSha256);
    let good = Sign::by(&key).of(&query());
    let mut ttl = good.clone();
    ttl[layout(&good).fixed + 7] = 1;
    let short = Sign {
        mac_size: 16,
        ..Sign::by(&key)
    }
    .of(&query());
    let replays = Replays::new();
    let axfr = Sign::by(&key).of(&axfr());
    let _ = judge(&axfr, &keys, &replays, Transport::Tcp, NOW);
    let full = Replays::bounded_for_tests(0, 0);
    for (judged, word) in [
        (judge_at(&ttl, &keys, NOW), "malformed"),
        (
            judge_at(&Sign::by(&stranger).of(&query()), &keys, NOW),
            "badkey",
        ),
        (judge_at(&mac_changed(&good, 0), &keys, NOW), "badsig"),
        (judge_at(&good, &keys, NOW + 3600), "badtime"),
        (judge_at(&short, &keys, NOW), "badtrunc"),
        (
            judge(&axfr, &keys, &replays, Transport::Tcp, NOW),
            "replayed",
        ),
        (judge(&axfr, &keys, &full, Transport::Tcp, NOW), "book_full"),
    ] {
        assert_eq!(refusal(judged).word(), word);
    }
}

/// A signed UPDATE with an OPT record, and a delete of class ANY with RDLENGTH 0 and a delete of
/// type ANY, which the parse of a message refuses. Its BADTIME and its BADSIG still carry an OPT
/// record with the payload size of the server.
///
/// Break: the OPT record is found by the parse of the message.
#[test]
fn the_refusal_of_an_update_with_a_delete_keeps_its_opt_record() {
    let key = key();
    let keys = set(&[&key]);
    let mut update = request(0x1234, UPDATE, ZONE, SOA);
    update[9] = 2;
    update.extend_from_slice(b"\xC0\x0C\x00\x01\x00\xFF\x00\x00\x00\x00\x00\x00");
    update.extend_from_slice(b"\xC0\x0C\x00\xFF\x00\xFF\x00\x00\x00\x00\x00\x00");
    let update = with_opt(&update);
    assert!(
        Message::parse(&update).is_err(),
        "the parse takes the deletes"
    );
    let signed = Sign::by(&key).of(&update);
    for (wire, now, expected) in [
        (signed.clone(), NOW + 3600, BADTIME),
        (mac_changed(&signed, 0), NOW, BADSIG),
    ] {
        let judged = judge_at(&wire, &keys, now);
        assert_eq!(verdict(&judged), expected);
        let mut out = Vec::new();
        refusal(judged).write(1400, &mut out).unwrap();
        let parsed = Message::parse(&out).unwrap();
        assert_eq!(
            parsed.edns.as_ref().map(|edns| edns.payload_size),
            Some(1400),
            "{expected:?}"
        );
    }
}

/// A request signed an hour ahead of the clock is BADTIME before the book: against a full book it
/// is not SERVFAIL, and against an empty book it takes no entry, which would stay until its window
/// ends an hour from now.
///
/// Break: the book before the time.
#[test]
fn a_request_ahead_of_the_clock_never_meets_the_book() {
    let key = key();
    let keys = set(&[&key]);
    let ahead = Sign {
        time_signed: NOW + 3600,
        ..Sign::by(&key)
    }
    .of(&axfr());
    let full = Replays::bounded_for_tests(1, 1);
    let other = Sign::by(&key).of(&request(0x5678, QUERY, ZONE, AXFR));
    assert_eq!(
        verdict(&judge(&other, &keys, &full, Transport::Tcp, NOW)),
        Verdict::Signed
    );
    assert_eq!(
        verdict(&judge(&ahead, &keys, &full, Transport::Tcp, NOW)),
        BADTIME
    );
    let empty = Replays::new();
    assert_eq!(
        verdict(&judge(&ahead, &keys, &empty, Transport::Tcp, NOW)),
        BADTIME
    );
    assert_eq!(empty.len(), 0);
}

/// The header of a refusal: QR, the opcode and RD of the request, and the RCODE. AA, TC, RA, Z,
/// AD and CD of the request are not echoed. An UPDATE and a NOTIFY with every flag set, for
/// FORMERR, BADKEY and BADTIME.
///
/// Breaks: the refusal drops QR, or echoes the whole third octet.
#[test]
fn a_refusal_has_qr_the_opcode_and_rd_and_no_other_flag() {
    let key = key();
    let keys = set(&[&key]);
    let stranger = key_of("stranger.test.", TsigAlgorithm::HmacSha256);
    for opcode in [UPDATE, 4] {
        let mut message = request(0x1234, opcode, ZONE, SOA);
        // AA, TC and RD in the third octet, and RA, Z, AD and CD in the fourth.
        message[2] |= 0x07;
        message[3] = 0xF0;
        let signed = Sign::by(&key).of(&message);
        let mut ttl = signed.clone();
        ttl[layout(&signed).fixed + 7] = 1;
        for (wire, now, rcode) in [
            (ttl, NOW, 1),
            (Sign::by(&stranger).of(&message), NOW, 9),
            (signed.clone(), NOW + 3600, 9),
        ] {
            let refusal = match judge_at(&wire, &keys, now) {
                Judged::Refused(refusal) => refusal,
                Judged::Foreign(foreign) => foreign.into_refusal(),
                other => panic!("not refused: {other:?}"),
            };
            let out = written(&refusal);
            assert_eq!(out[2], 0x80 | (message[2] & 0x79), "opcode {opcode}");
            assert_eq!(out[3], rcode, "opcode {opcode}");
        }
    }
}

/// The key name of a refusal, for its log line: the name that the request record carried for
/// BADKEY and BADSIG, in its case, the name of the key for a signed refusal, and none for FORMERR,
/// which has no record. Break: the key of a FORMERR of step 2a.
#[test]
fn the_key_of_a_refusal_is_the_name_of_its_record() {
    let key = key();
    let keys = set(&[&key]);
    let other = key_of("other.test.", TsigAlgorithm::HmacSha256);
    let badkey = refusal(judge_at(&Sign::by(&other).of(&query()), &keys, NOW));
    assert_eq!(badkey.key(), Some(&name("other.test.")));
    let changed = mac_changed(&Sign::by(&key).of(&query()), 0);
    let badsig = refusal(judge_at(&changed, &keys, NOW));
    assert_eq!(badsig.key(), Some(&name(KEY)));
    let badtime = refusal(judge_at(&Sign::by(&key).of(&query()), &keys, NOW + 301));
    assert!(badtime.is_signed());
    assert_eq!(badtime.key(), Some(&name(KEY)));
    let short = Sign {
        mac_size: 8,
        ..Sign::by(&key)
    };
    let formerr = refusal(judge_at(&short.of(&query()), &keys, NOW));
    assert_eq!(formerr.error(), None);
    assert_eq!(formerr.key(), None);
}
