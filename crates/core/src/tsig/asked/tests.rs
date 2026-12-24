//! The tests of `TsigAsked`: the signature of a request, and the check of its reply, step by step,
//! each fault beside the good reply. Every RCODE and TSIG error is a number of RFC 1035 and RFC
//! 8945, written by hand. The helpers here serve the tests of a stream too.

use std::sync::Arc;

use dns_proto::Name;
use dns_proto::tsig::{self, Tsig, TsigError, TsigFault};

use super::TsigAsked;
use crate::Transport;
use crate::tsig::mac::TsigHmac;
use crate::tsig::{Judged, Replays, ReplyFault, Signed, TsigAlgorithm, TsigKey, TsigKeys, judge};

/// The clock of a test: 2023-11-14.
pub(in crate::tsig) const NOW: u64 = 1_700_000_000;

pub(in crate::tsig) const SECRET: &[u8] = b"the secret of a test, 32 octets.";

/// The key name of most tests.
pub(in crate::tsig) const KEY: &str = "key.test.";

/// The ID of most requests.
pub(in crate::tsig) const ID: u16 = 0x1234;

pub(in crate::tsig) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name of a test")
}

pub(in crate::tsig) fn key_of(text: &str, algorithm: TsigAlgorithm) -> Arc<TsigKey> {
    Arc::new(TsigKey::new(&name(text), algorithm, SECRET).expect("a key of a test"))
}

pub(in crate::tsig) fn key() -> Arc<TsigKey> {
    key_of(KEY, TsigAlgorithm::HmacSha256)
}

/// A request of `qtype` for `example.com.`, with the header ID `id` and no record.
pub(in crate::tsig) fn request(id: u16, qtype: u16) -> Vec<u8> {
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    wire.extend_from_slice(b"\x07example\x03com\x00");
    wire.extend_from_slice(&qtype.to_be_bytes());
    wire.extend_from_slice(&[0, 1]);
    wire
}

/// A request of `key` for an AXFR, signed at `now` by `TsigAsked`, and the `Signed` of the server
/// that judged it at the same time.
pub(in crate::tsig) fn exchange(key: &Arc<TsigKey>, now: u64) -> (TsigAsked, Signed) {
    let mut wire = request(ID, 252);
    let asked = TsigAsked::sign(&mut wire, Arc::clone(key), now).expect("a request that signs");
    let mut keys = TsigKeys::new();
    keys.add(TsigKey::new(key.name(), key.algorithm(), SECRET).expect("the same key"))
        .expect("a key that the set takes");
    match judge(&wire, &keys, &Replays::new(), Transport::Tcp, now) {
        Judged::Signed(signed) => (asked, signed),
        other => panic!("the request that TsigAsked signed: {other:?}"),
    }
}

/// The answer that the server signs at `now`: the request with QR set.
pub(in crate::tsig) fn answer(signed: &Signed, now: u64) -> Vec<u8> {
    let mut wire = signed.request().to_vec();
    wire[2] |= 0x80;
    signed.sign(&mut wire, now).expect("an answer that signs");
    wire
}

/// A message of a stream before its signature: the header ID `id`, QR and AA, the question, and
/// `records` records of type A with a pointer to the question as owner.
pub(in crate::tsig) fn body(id: u16, records: u16) -> Vec<u8> {
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend_from_slice(&[0x84, 0, 0, 1]);
    wire.extend_from_slice(&records.to_be_bytes());
    wire.extend_from_slice(&[0, 0, 0, 0]);
    wire.extend_from_slice(b"\x07example\x03com\x00\x00\xFC\x00\x01");
    for index in 0..records {
        wire.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4, 192, 0, 2]);
        wire.push(u8::try_from(index % 256).unwrap());
    }
    wire
}

/// The fields of a record that a test signs by hand.
#[derive(Clone)]
pub(in crate::tsig) struct Fields {
    pub(in crate::tsig) owner: Name<'static>,
    pub(in crate::tsig) algorithm: Name<'static>,
    pub(in crate::tsig) time_signed: u64,
    pub(in crate::tsig) fudge: u16,
    pub(in crate::tsig) original_id: u16,
    pub(in crate::tsig) error: TsigError,
    pub(in crate::tsig) other_data: Vec<u8>,
    /// The first octets of the output, padded with zeros past it.
    pub(in crate::tsig) mac_size: usize,
}

impl Fields {
    /// As the server signs for `key` at `now`.
    pub(in crate::tsig) fn of(key: &TsigKey, now: u64) -> Self {
        Self {
            owner: key.name().clone(),
            algorithm: name(&format!("{}.", key.algorithm().wire_name())),
            time_signed: now,
            fudge: 300,
            original_id: ID,
            error: TsigError::NOERROR,
            other_data: Vec::new(),
            mac_size: key.algorithm().mac_len(),
        }
    }

    fn record(&self) -> Tsig<'static> {
        Tsig::new(
            self.owner.clone(),
            self.algorithm.clone(),
            self.time_signed,
            self.fudge,
            self.original_id,
        )
        .unwrap()
        .with_error(self.error)
        .with_other_data(self.other_data.clone())
    }

    fn sealed(
        &self,
        key: &TsigKey,
        body: &[u8],
        feed: impl FnOnce(&mut TsigHmac, &Tsig<'_>),
    ) -> Vec<u8> {
        let record = self.record();
        let mut hmac = key.hmac();
        feed(&mut hmac, &record);
        let mut mac = hmac.finish().full().to_vec();
        mac.resize(self.mac_size, 0);
        let mut wire = body.to_vec();
        tsig::append(&mut wire, &record.with_mac(mac)).unwrap();
        wire
    }

    /// `body` signed by hand as an answer over `request_mac`.
    pub(in crate::tsig) fn answer(
        &self,
        key: &TsigKey,
        request_mac: &[u8],
        body: &[u8],
    ) -> Vec<u8> {
        self.sealed(key, body, |hmac, record| {
            tsig::answer_input(request_mac, body, record, |octets| hmac.update(octets)).unwrap();
        })
    }

    /// `body` signed by hand as a later message of a stream, over `prior` and `unsigned`.
    pub(in crate::tsig) fn later(
        &self,
        key: &TsigKey,
        prior: &[u8],
        unsigned: &[&[u8]],
        body: &[u8],
    ) -> Vec<u8> {
        self.sealed(key, body, |hmac, record| {
            tsig::prior_mac_input(prior, |octets| hmac.update(octets)).unwrap();
            for message in unsigned {
                hmac.update(message);
            }
            tsig::later_input(body, record, |octets| hmac.update(octets)).unwrap();
        })
    }
}

/// The MAC of the TSIG record of `wire`.
pub(in crate::tsig) fn mac_of(wire: &[u8]) -> Vec<u8> {
    tsig::find(wire).unwrap().unwrap().record().mac().to_vec()
}

/// Where the parts of the TSIG record of `wire` start: the owner, the fixed fields after it, the
/// algorithm name, and the MAC.
pub(in crate::tsig) struct Layout {
    pub(in crate::tsig) owner: usize,
    pub(in crate::tsig) fixed: usize,
    pub(in crate::tsig) algorithm: usize,
    pub(in crate::tsig) mac: usize,
}

pub(in crate::tsig) fn layout(wire: &[u8]) -> Layout {
    let found = tsig::find(wire).unwrap().unwrap();
    let (_, fixed) = Name::parse(wire, found.offset()).unwrap();
    let algorithm = fixed + 10;
    let (_, after) = Name::parse(wire, algorithm).unwrap();
    Layout {
        owner: found.offset(),
        fixed,
        algorithm,
        mac: after + 10,
    }
}

/// The request MAC that `asked` keeps, read from its print-free field.
fn request_mac(asked: &TsigAsked) -> Vec<u8> {
    asked.request_mac.to_vec()
}

fn changed(wire: &[u8], at: usize, mask: u8) -> Vec<u8> {
    let mut wire = wire.to_vec();
    wire[at] ^= mask;
    wire
}

/// A request signed by `TsigAsked` passes `judge` for each algorithm, carries the fields of RFC 8945
/// section 5.1, and a MAC of `mac_len` octets.
#[test]
fn a_request_that_asked_signs_passes_judge_for_each_algorithm() {
    for algorithm in TsigAlgorithm::ALL {
        let key = key_of(KEY, algorithm);
        let mut wire = request(ID, 6);
        let before = wire.clone();
        let asked = TsigAsked::sign(&mut wire, Arc::clone(&key), NOW).unwrap();
        let found = tsig::find(&wire).unwrap().unwrap();
        let record = found.record();
        assert_eq!(tsig::without(&found), before, "{algorithm:?}");
        assert_eq!(record.name(), &name(KEY), "{algorithm:?}");
        assert_eq!(
            record.algorithm(),
            &name(&format!("{}.", algorithm.wire_name())),
            "{algorithm:?}"
        );
        assert_eq!(record.time_signed(), NOW, "{algorithm:?}");
        assert_eq!(record.fudge(), 300, "{algorithm:?}");
        assert_eq!(record.original_id(), ID, "{algorithm:?}");
        assert_eq!(record.error(), TsigError::NOERROR, "{algorithm:?}");
        assert!(record.other_data().is_empty(), "{algorithm:?}");
        assert_eq!(record.mac().len(), algorithm.mac_len(), "{algorithm:?}");
        assert_eq!(request_mac(&asked), record.mac(), "{algorithm:?}");
        let mut keys = TsigKeys::new();
        keys.add(TsigKey::new(&name(KEY), algorithm, SECRET).unwrap())
            .unwrap();
        assert!(
            matches!(
                judge(&wire, &keys, &Replays::new(), Transport::Udp, NOW),
                Judged::Signed(_)
            ),
            "{algorithm:?}"
        );
    }
}

/// A refusal of `append` and an HMAC of no output give a `ProtoError`, with the message as it was.
#[test]
fn a_request_that_cannot_be_signed_stays_as_it_was() {
    let mut full = request(ID, 6);
    full[10..12].copy_from_slice(&u16::MAX.to_be_bytes());
    let before = full.clone();
    assert!(TsigAsked::sign(&mut full, key(), NOW).is_err());
    assert_eq!(full, before, "an ARCOUNT of 65,535");

    let mut long = request(ID, 6);
    long.resize(65_500, 0);
    let before = long.clone();
    assert!(TsigAsked::sign(&mut long, key(), NOW).is_err());
    assert_eq!(long, before, "a message that does not fit");

    let mut short = vec![0x12, 0x34, 0];
    assert!(TsigAsked::sign(&mut short, key(), NOW).is_err());
    assert_eq!(short, [0x12, 0x34, 0], "a message shorter than a header");

    let mut late = request(ID, 6);
    let before = late.clone();
    assert!(TsigAsked::sign(&mut late, key(), Tsig::MAX_TIME + 1).is_err());
    assert_eq!(late, before, "a time past 48 bits");

    let mut unkeyed = request(ID, 6);
    let before = unkeyed.clone();
    let key = key();
    let error = TsigAsked::sign_with(
        &mut unkeyed,
        Arc::clone(&key),
        NOW,
        TsigHmac::unkeyed(key.algorithm()),
    )
    .unwrap_err();
    assert_eq!(
        error,
        dns_proto::ProtoError::UnexpectedEnd {
            offset: 0,
            needed: 32,
            available: 0
        }
    );
    assert_eq!(unkeyed, before, "an HMAC of no output");
}

/// The rows of the check of a reply, each beside the good reply, which passes and gives the reply
/// without its record.
#[test]
fn each_step_of_the_check_of_a_reply() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let good = answer(&signed, NOW);
    let mut unsigned = signed.request().to_vec();
    unsigned[2] |= 0x80;
    assert_eq!(asked.check_reply(&good, NOW), Ok(unsigned.clone()));

    let mac = request_mac(&asked);
    let fields = Fields::of(&key, NOW);
    let by_hand = |change: &dyn Fn(&mut Fields)| {
        let mut fields = fields.clone();
        change(&mut fields);
        fields.answer(&key, &mac, &unsigned)
    };
    assert_eq!(
        asked.check_reply(&by_hand(&|_| {}), NOW),
        Ok(unsigned.clone())
    );

    // The record.
    assert_eq!(asked.check_reply(&unsigned, NOW), Err(ReplyFault::Unsigned));
    let mut twice = good.clone();
    let record = good[layout(&good).owner..].to_vec();
    twice.extend_from_slice(&record);
    twice[11] += 1;
    assert_eq!(
        asked.check_reply(&twice, NOW),
        Err(ReplyFault::Malformed(TsigFault::Repeated))
    );
    let mut in_class = good.clone();
    let at = layout(&good).fixed + 2;
    in_class[at..at + 2].copy_from_slice(&[0, 1]);
    assert_eq!(
        asked.check_reply(&in_class, NOW),
        Err(ReplyFault::Malformed(TsigFault::Class(
            dns_proto::Class::IN
        )))
    );
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(matches!(
        asked.check_reply(&trailing, NOW),
        Err(ReplyFault::Malformed(TsigFault::Malformed(_)))
    ));

    // The key, the IDs and the error.
    let other_key = by_hand(&|fields| fields.owner = name("other.test."));
    assert_eq!(asked.check_reply(&other_key, NOW), Err(ReplyFault::Key));
    let other_algorithm = by_hand(&|fields| fields.algorithm = name("hmac-sha512."));
    assert_eq!(
        asked.check_reply(&other_algorithm, NOW),
        Err(ReplyFault::Key)
    );
    let other_original = by_hand(&|fields| fields.original_id = 0x4321);
    assert_eq!(
        asked.check_reply(&other_original, NOW),
        Err(ReplyFault::OriginalId { got: 0x4321 })
    );
    let other_header = changed(&good, 1, 0x01);
    assert_eq!(
        asked.check_reply(&other_header, NOW),
        Err(ReplyFault::HeaderId { got: 0x1235 })
    );
    let both_ids = changed(&other_original, 1, 0x01);
    assert_eq!(
        asked.check_reply(&both_ids, NOW),
        Err(ReplyFault::OriginalId { got: 0x4321 }),
        "the Original ID comes before the header ID"
    );
    for code in [1, 16, 17, 18, 19, 20, 21, 22, 23, 300] {
        let error = TsigError::new(code);
        let refused = by_hand(&|fields| fields.error = error);
        assert_eq!(
            asked.check_reply(&refused, NOW),
            Err(ReplyFault::Refused {
                error,
                server_time: None
            }),
            "{code}"
        );
    }
    let badtime = by_hand(&|fields| {
        fields.error = TsigError::BADTIME;
        fields.other_data = (NOW + 7).to_be_bytes()[2..].to_vec();
    });
    assert_eq!(
        asked.check_reply(&badtime, NOW),
        Err(ReplyFault::Refused {
            error: TsigError::BADTIME,
            server_time: Some(NOW + 7)
        })
    );
    let unsigned_badkey = by_hand(&|fields| {
        fields.error = TsigError::BADKEY;
        fields.mac_size = 0;
    });
    assert_eq!(
        asked.check_reply(&unsigned_badkey, NOW),
        Err(ReplyFault::Refused {
            error: TsigError::BADKEY,
            server_time: None
        }),
        "an unsigned BADKEY has no MAC to check"
    );
    let other_data = by_hand(&|fields| fields.other_data = (NOW + 7).to_be_bytes()[2..].to_vec());
    assert_eq!(
        asked.check_reply(&other_data, NOW),
        Err(ReplyFault::OtherData { len: 6 }),
        "a record with no error carries no Other Data"
    );

    // The MAC.
    for (size, why) in [
        (0, "none"),
        (9, "below the bound"),
        (16, "below mac_len"),
        (33, "above the output"),
    ] {
        let reply = by_hand(&|fields| fields.mac_size = size);
        assert_eq!(
            asked.check_reply(&reply, NOW),
            Err(ReplyFault::Size { got: size }),
            "{why}"
        );
    }
    let at = layout(&good).mac;
    assert_eq!(
        asked.check_reply(&changed(&good, at, 0x01), NOW),
        Err(ReplyFault::Mac)
    );
    assert_eq!(
        asked.check_reply(&changed(&good, at + 31, 0x80), NOW),
        Err(ReplyFault::Mac)
    );
    let body_changed = changed(&good, 14, 0x01);
    assert_eq!(asked.check_reply(&body_changed, NOW), Err(ReplyFault::Mac));

    // The time, at and past the Fudge.
    assert_eq!(asked.check_reply(&good, NOW + 300), Ok(unsigned.clone()));
    assert_eq!(asked.check_reply(&good, NOW - 300), Ok(unsigned.clone()));
    assert_eq!(
        asked.check_reply(&good, NOW + 301),
        Err(ReplyFault::Time { time_signed: NOW })
    );
    let narrow = by_hand(&|fields| fields.fudge = 10);
    assert_eq!(
        asked.check_reply(&narrow, NOW + 11),
        Err(ReplyFault::Time { time_signed: NOW }),
        "the Fudge of the record"
    );

    // The pairs: the first step in the order wins.
    assert_eq!(
        asked.check_reply(&changed(&good, at, 0x01), NOW + 400),
        Err(ReplyFault::Mac),
        "a bad MAC and a bad time"
    );
    let other_key_bad_mac = changed(&other_key, layout(&other_key).mac, 0x01);
    assert_eq!(
        asked.check_reply(&other_key_bad_mac, NOW),
        Err(ReplyFault::Key)
    );
}

/// The key name and the algorithm name compare in any case, and the MAC covers them in lower case,
/// so a reply with their case changed checks.
#[test]
fn a_reply_with_its_names_in_another_case_checks() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let mut unsigned = signed.request().to_vec();
    unsigned[2] |= 0x80;
    let mut fields = Fields::of(&key, NOW);
    fields.owner = name("KeY.TEST.");
    fields.algorithm = name("HMAC-Sha256.");
    let reply = fields.answer(&key, &request_mac(&asked), &unsigned);
    assert_eq!(asked.check_reply(&reply, NOW), Ok(unsigned));
}

/// A reply to another request of the same key and the same ID, signed a second later, has another
/// request MAC, and fails the first request. Each passes its own.
#[test]
fn a_reply_to_another_request_of_the_same_key_and_id_fails() {
    let key = key();
    let (first, first_signed) = exchange(&key, NOW);
    let (second, second_signed) = exchange(&key, NOW + 1);
    assert_ne!(request_mac(&first), request_mac(&second));
    let to_first = answer(&first_signed, NOW);
    let to_second = answer(&second_signed, NOW + 1);
    assert!(first.check_reply(&to_first, NOW).is_ok());
    assert!(second.check_reply(&to_second, NOW).is_ok());
    assert_eq!(second.check_reply(&to_first, NOW), Err(ReplyFault::Mac));
    assert_eq!(first.check_reply(&to_second, NOW), Err(ReplyFault::Mac));

    let mut stream = second.stream();
    assert_eq!(stream.next(&to_first, NOW), Err(ReplyFault::Mac));
}

/// No print of the types of the client side holds the secret or the octets of a MAC, in either
/// form of `Debug`.
#[test]
fn no_print_holds_the_secret_or_a_mac() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let mut signer = signed.stream();
    let mut first = body(ID, 2);
    signer.sign(&mut first, NOW).unwrap();
    let mut stream = asked.stream();
    stream.next(&first, NOW).unwrap();
    let macs = [request_mac(&asked), mac_of(&first)];
    let prints = [
        format!("{asked:?}"),
        format!("{asked:#?}"),
        format!("{stream:?}"),
        format!("{stream:#?}"),
        format!("{signer:?}"),
        format!("{signer:#?}"),
        format!("{:?}", ReplyFault::Mac),
        format!("{}", ReplyFault::Mac),
    ];
    for print in &prints {
        assert!(!print.contains("secret of a test"), "{print}");
        for mac in &macs {
            assert!(!leaks(print, mac), "{print} holds the MAC {mac:?}");
        }
    }
}

/// Whether `print` shows the first four octets of `mac`. The search drops each space and line
/// break first, so that the indented lines of `{:#?}` read as the list of `{:?}`. Then it looks
/// for a decimal list, as a slice or an array prints, and for hex in either case.
fn leaks(print: &str, mac: &[u8]) -> bool {
    let print = print
        .chars()
        .filter(|letter| !letter.is_whitespace())
        .collect::<String>();
    let head = &mac[..4];
    let list = head.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    let lower = head.iter().map(|octet| format!("{octet:02x}")).collect();
    let upper = head.iter().map(|octet| format!("{octet:02X}")).collect();
    [list, lower, upper]
        .iter()
        .any(|form: &String| print.contains(form.as_str()))
}

/// The search finds a MAC that a print shows only in the alternate form, as `{:#?}` indents it.
#[test]
fn the_search_finds_a_mac_in_the_alternate_form_alone() {
    struct Leaky(Vec<u8>);
    impl std::fmt::Debug for Leaky {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            if formatter.alternate() {
                formatter
                    .debug_struct("Leaky")
                    .field("mac", &self.0)
                    .finish()
            } else {
                formatter.write_str("Leaky")
            }
        }
    }
    let mac = vec![201, 7, 88, 154, 3];
    let leaky = Leaky(mac.clone());
    assert!(!leaks(&format!("{leaky:?}"), &mac));
    let pretty = format!("{leaky:#?}");
    assert!(pretty.contains("        201,\n        7,\n"), "{pretty}");
    assert!(leaks(&pretty, &mac), "{pretty}");
    assert!(leaks("mac: c9 07 58 9a", &mac));
    assert!(leaks("mac: C907589A", &mac));
}

/// The four reasons of a failed try of a secondary, for each fault.
#[test]
fn the_reason_of_each_fault() {
    let refused = |code| ReplyFault::Refused {
        error: TsigError::new(code),
        server_time: None,
    };
    let rows = [
        (ReplyFault::Unsigned, "tsig-unsigned"),
        (ReplyFault::After, "tsig-unsigned"),
        (ReplyFault::Key, "tsig-badkey"),
        (refused(17), "tsig-badkey"),
        (ReplyFault::Malformed(TsigFault::Repeated), "tsig-badsig"),
        (ReplyFault::OriginalId { got: 1 }, "tsig-badsig"),
        (ReplyFault::HeaderId { got: 1 }, "tsig-badsig"),
        (ReplyFault::OtherData { len: 6 }, "tsig-badsig"),
        (ReplyFault::Size { got: 0 }, "tsig-badsig"),
        (ReplyFault::Mac, "tsig-badsig"),
        (refused(16), "tsig-badsig"),
        (refused(22), "tsig-badsig"),
        (refused(5), "tsig-badsig"),
        (ReplyFault::Time { time_signed: 0 }, "tsig-badtime"),
        (refused(18), "tsig-badtime"),
    ];
    for (fault, reason) in rows {
        assert_eq!(fault.reason(), reason, "{fault:?}");
    }
}

/// The text of a BADTIME names the time of the server as unchecked.
#[test]
fn the_time_of_a_server_reads_as_unchecked() {
    let fault = ReplyFault::Refused {
        error: TsigError::BADTIME,
        server_time: Some(NOW),
    };
    assert_eq!(
        fault.to_string(),
        "the server refused the request with the TSIG error BADTIME, and claims the time \
         1700000000, unchecked"
    );
}

/// A NOTIFY of `apex` with the header ID [`ID`]: the header, then its one question, SOA IN.
fn notify_of(apex: &Name<'_>) -> Vec<u8> {
    let mut wire = ID.to_be_bytes().to_vec();
    wire.extend_from_slice(&[0x24, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    wire.extend_from_slice(apex.wire());
    wire.extend_from_slice(&[0, 6, 0, 1]);
    wire
}

/// `TsigAsked::room` is the exact octets that `TsigAsked::sign` adds, for each of the nine algorithms: a
/// key name that points into the question, one that shares nothing with it, and the longest key
/// name of 128 octets. So a NOTIFY that keeps this room for its hint keeps no octet too few or too
/// many. Break: the room without the MAC.
#[test]
fn the_room_is_the_octets_that_the_signature_adds() {
    let longest = format!("{}.", ["a".repeat(63), "b".repeat(62)].join("."));
    let apex = name("example.test.");
    for algorithm in TsigAlgorithm::ALL {
        for key_name in ["xfr.example.test.", "key.other.", longest.as_str()] {
            let key = key_of(key_name, algorithm);
            let mut wire = notify_of(&apex);
            let before = wire.len();
            TsigAsked::sign(&mut wire, Arc::clone(&key), NOW).expect("a NOTIFY that signs");
            assert_eq!(
                TsigAsked::room(&key, &apex),
                wire.len() - before,
                "{algorithm:?} {key_name}"
            );
        }
    }
    let shared = key_of("xfr.example.test.", TsigAlgorithm::HmacSha256);
    let apart = key_of("key.other.", TsigAlgorithm::HmacSha256);
    assert!(
        TsigAsked::room(&shared, &apex) < TsigAsked::room(&apart, &apex),
        "a key name that points into the question takes less room"
    );
}
