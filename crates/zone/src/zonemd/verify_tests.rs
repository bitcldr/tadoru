//! The tests of [`verify`] and [`Copy::verify_zonemd`] on zones that the tests write by hand: the
//! words of each failure, the SOA, the order of the candidates, the pairs that this build does not
//! support, a copy whose set holds two lifetimes, and the seeds of the fuzz target
//! `zonemd_verify`. The cases over the zones of RFC 8976 Appendix A are in
//! `tests/zonemd_vectors.rs`.

use dns_proto::text::Word;
use dns_proto::{Class, Name, RData, Record, RecordType, Serial, Ttl};

use super::{
    HashAlgorithm, Scheme, ZonemdFailure, ZonemdOutcome, hooks, no_soa, simple_digest, verify,
    verify_hashing,
};
use crate::ZoneId;
use crate::copy::Copy;

/// The record of a line `owner ttl IN type data...` whose data has no quoted word.
fn record(line: &str) -> Record<'static> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let [owner, ttl, "IN", rtype, data @ ..] = &words[..] else {
        panic!("{line}");
    };
    let rtype = RecordType::parse(rtype).unwrap();
    let data: Vec<Word> = data.iter().map(|word| Word::new(*word, false)).collect();
    Record::new(
        Name::from_text(owner).unwrap(),
        Class::IN,
        Ttl::new(ttl.parse().unwrap()).unwrap(),
        RData::from_text(rtype, &data, &Name::root())
            .unwrap_or_else(|error| panic!("{line}: {error}")),
    )
}

fn example() -> Name<'static> {
    Name::from_text("example.").unwrap()
}

const SERIAL: u32 = 2018031900;

/// A zone of an SOA of [`SERIAL`] at `owner`, an NS at the apex and the address of its server.
fn zone_with_soa_at(owner: &str) -> Vec<Record<'static>> {
    vec![
        record(&format!(
            "{owner} 86400 IN SOA ns1.example. admin.example. {SERIAL} 1800 900 604800 86400"
        )),
        record("example. 86400 IN NS ns1.example."),
        record("ns1.example. 3600 IN A 203.0.113.63"),
    ]
}

/// An apex ZONEMD of the serial, the pair and the digest.
fn zonemd(serial: u32, (scheme, algorithm): (u8, u8), digest: &[u8]) -> Record<'static> {
    let mut data = serial.to_be_bytes().to_vec();
    data.extend_from_slice(&[scheme, algorithm]);
    data.extend_from_slice(digest);
    Record::new(
        example(),
        Class::IN,
        Ttl::new(86400).unwrap(),
        RData::parse(&data, RecordType::ZONEMD, 0..data.len())
            .unwrap()
            .into_owned(),
    )
}

/// `records` with an apex ZONEMD of each pair and the true digest of the records by its algorithm,
/// or by SHA-384 for an algorithm that this build does not support.
fn with_true(mut records: Vec<Record<'static>>, pairs: &[(u8, u8)]) -> Vec<Record<'static>> {
    let added: Vec<Record<'static>> = pairs
        .iter()
        .map(|&pair| {
            let algorithm = HashAlgorithm::from_value(pair.1).unwrap_or(HashAlgorithm::Sha384);
            zonemd(
                SERIAL,
                pair,
                &simple_digest(&example(), &records, algorithm),
            )
        })
        .collect();
    records.extend(added);
    records
}

#[test]
fn the_words_of_each_failure_are_those_that_an_operator_reads() {
    let cases = [
        (
            ZonemdFailure::Digest {
                scheme: Scheme::Simple,
                algorithm: HashAlgorithm::Sha384,
            },
            "the SHA-384 digest of the zone does not match its ZONEMD record",
        ),
        (
            ZonemdFailure::Serial {
                zonemd: Serial::new(2018031901),
                soa: Serial::new(2018031900),
            },
            "the ZONEMD record covers the serial 2018031901, and the SOA holds the serial 2018031900",
        ),
        (
            ZonemdFailure::Length {
                algorithm: HashAlgorithm::Sha512,
                octets: 48,
            },
            "the ZONEMD record holds a SHA-512 digest of 48 octets, and SHA-512 gives 64",
        ),
        (
            ZonemdFailure::Twice {
                scheme: Scheme::Simple,
                algorithm: HashAlgorithm::Sha384,
            },
            "two ZONEMD records hold the scheme SIMPLE and the algorithm SHA-384",
        ),
        (
            ZonemdFailure::Malformed { octets: 5 },
            "an apex record of the type ZONEMD holds 5 octets of data, fewer than the 6 of its \
             serial, its scheme and its algorithm",
        ),
        (
            ZonemdFailure::NoSoa { count: 0 },
            "the apex holds no SOA record",
        ),
        (
            ZonemdFailure::NoSoa { count: 2 },
            "the apex holds 2 SOA records that differ",
        ),
    ];
    for (failure, words) in cases {
        assert_eq!(failure.to_string(), words);
    }
    assert_eq!(no_soa(3), "the apex holds 3 SOA records that differ");
}

/// An SOA below the apex is no SOA of the zone, so the zone has no serial for step 5.1, whatever
/// its ZONEMD. The control: the same zone with its SOA at the apex verifies.
#[test]
fn an_soa_below_the_apex_gives_no_soa() {
    let below = with_true(zone_with_soa_at("sub.example."), &[(1, 1)]);
    assert_eq!(
        verify(&example(), &below),
        ZonemdOutcome::Failed(ZonemdFailure::NoSoa { count: 0 })
    );
    let at_apex = with_true(zone_with_soa_at("EXAMPLE."), &[(1, 1)]);
    assert_eq!(
        verify(&example(), &at_apex),
        ZonemdOutcome::Verified {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        }
    );
}

/// The candidates go in the order of their data, which starts with the serial, then the scheme
/// and the algorithm. Where none verifies, the reason is that of the first one, whatever the
/// order of the input.
#[test]
fn the_first_failure_in_the_order_of_the_data_names_the_reason() {
    let zone = zone_with_soa_at("example.");
    let sha384 = simple_digest(&example(), &zone, HashAlgorithm::Sha384);
    let sha512 = simple_digest(&example(), &zone, HashAlgorithm::Sha512);
    let mut wrong384 = sha384.clone();
    wrong384[0] ^= 0x80;
    let mut wrong512 = sha512.clone();
    wrong512[63] ^= 0x01;
    let cases = [
        (
            zonemd(SERIAL, (1, 1), &sha384[..47]),
            zonemd(SERIAL, (1, 2), &wrong512),
            ZonemdFailure::Length {
                algorithm: HashAlgorithm::Sha384,
                octets: 47,
            },
        ),
        (
            zonemd(SERIAL, (1, 1), &wrong384),
            zonemd(SERIAL, (1, 2), &sha512[..63]),
            ZonemdFailure::Digest {
                scheme: Scheme::Simple,
                algorithm: HashAlgorithm::Sha384,
            },
        ),
        (
            zonemd(SERIAL, (1, 1), &wrong384),
            zonemd(SERIAL - 1, (1, 2), &sha512),
            ZonemdFailure::Serial {
                zonemd: Serial::new(SERIAL - 1),
                soa: Serial::new(SERIAL),
            },
        ),
    ];
    for (one, other, expected) in cases {
        for pair in [[one.clone(), other.clone()], [other.clone(), one.clone()]] {
            let mut records = zone.clone();
            records.extend(pair);
            assert_eq!(
                verify(&example(), &records),
                ZonemdOutcome::Failed(expected.clone())
            );
        }
    }
}

/// The verification says whether it hashed, apart from its outcome: a SHA-384 record of a wrong
/// serial before a SHA-512 record of the right serial and a wrong digest gives the reason
/// `serial`, and hashed. The control: a wrong serial alone, no ZONEMD, and a private pair alone
/// hash nothing, and a record that verifies hashed. Break: `hashed` taken from the outcome.
#[test]
fn the_verification_says_whether_it_hashed_apart_from_its_outcome() {
    let zone = zone_with_soa_at("example.");
    let sha384 = simple_digest(&example(), &zone, HashAlgorithm::Sha384);
    let mut wrong512 = simple_digest(&example(), &zone, HashAlgorithm::Sha512);
    wrong512[0] ^= 0x01;
    let serial = ZonemdFailure::Serial {
        zonemd: Serial::new(SERIAL - 1),
        soa: Serial::new(SERIAL),
    };
    let with = |added: Vec<Record<'static>>| {
        let mut records = zone.clone();
        records.extend(added);
        verify_hashing(&example(), &records)
    };
    let mixed = with(vec![
        zonemd(SERIAL - 1, (1, 1), &sha384),
        zonemd(SERIAL, (1, 2), &wrong512),
    ]);
    assert_eq!(mixed, (ZonemdOutcome::Failed(serial.clone()), true));
    let alone = with(vec![zonemd(SERIAL - 1, (1, 1), &sha384)]);
    assert_eq!(alone, (ZonemdOutcome::Failed(serial), false));
    assert_eq!(with(Vec::new()), (ZonemdOutcome::Absent, false));
    let private = with(vec![zonemd(SERIAL, (1, 240), &sha384)]);
    assert!(!private.1, "{private:?}");
    let verified = with(vec![zonemd(SERIAL, (1, 1), &sha384)]);
    assert_eq!(
        verified,
        (
            ZonemdOutcome::Verified {
                scheme: Scheme::Simple,
                algorithm: HashAlgorithm::Sha384,
            },
            true
        )
    );
}

/// A record of a pair that this build does not support is passed over before its serial is read:
/// the private algorithm 240 with a wrong serial gives `Unsupported`, and SHA-384 with the same
/// serial fails by it.
#[test]
fn a_pair_that_this_build_does_not_support_is_passed_over_before_its_serial() {
    let zone = zone_with_soa_at("example.");
    let digest = simple_digest(&example(), &zone, HashAlgorithm::Sha384);
    let mut private = zone.clone();
    private.push(zonemd(SERIAL + 1, (1, 240), &digest));
    assert_eq!(
        verify(&example(), &private),
        ZonemdOutcome::Unsupported {
            pairs: vec![(1, 240)]
        }
    );
    let mut supported = zone;
    supported.push(zonemd(SERIAL + 1, (1, 1), &digest));
    assert_eq!(
        verify(&example(), &supported),
        ZonemdOutcome::Failed(ZonemdFailure::Serial {
            zonemd: Serial::new(SERIAL + 1),
            soa: Serial::new(SERIAL),
        })
    );
}

/// The reserved numbers of both registries are pairs that this build does not support, as the
/// private ones are. Eleven such pairs, given in descending order and one of them twice, are
/// listed once each, in ascending order, the first eight of them. So are pairs whose records come
/// in another order by their serials.
#[test]
fn the_pairs_that_this_build_does_not_support_are_listed_once_in_ascending_order_at_most_eight() {
    let pairs = [
        (255, 255),
        (254, 1),
        (241, 1),
        (240, 2),
        (1, 255),
        (1, 254),
        (1, 241),
        (1, 240),
        (1, 3),
        (1, 0),
        (0, 1),
    ];
    let mut records = with_true(zone_with_soa_at("example."), &pairs);
    records.push(zonemd(SERIAL, (240, 2), &[7; 12]));
    assert_eq!(
        verify(&example(), &records),
        ZonemdOutcome::Unsupported {
            pairs: vec![
                (0, 1),
                (1, 0),
                (1, 3),
                (1, 240),
                (1, 241),
                (1, 254),
                (1, 255),
                (240, 2),
            ]
        }
    );
    // The order of the data starts with the serial, so here the record of (1, 240) comes before
    // that of (0, 1), and a second record of (1, 240) after both. The list keeps its order.
    let mut serials = zone_with_soa_at("example.");
    serials.push(zonemd(SERIAL, (1, 240), &[1; 12]));
    serials.push(zonemd(SERIAL + 1, (0, 1), &[2; 12]));
    serials.push(zonemd(SERIAL + 2, (1, 240), &[3; 12]));
    assert_eq!(
        verify(&example(), &serials),
        ZonemdOutcome::Unsupported {
            pairs: vec![(0, 1), (1, 240)]
        }
    );
    for reserved in [(0, 1), (1, 0), (255, 255), (1, 255), (255, 1)] {
        let records = with_true(zone_with_soa_at("example."), &[reserved]);
        assert_eq!(
            verify(&example(), &records),
            ZonemdOutcome::Unsupported {
                pairs: vec![reserved]
            },
            "{reserved:?}"
        );
    }
}

/// One data at another lifetime and with its owner in capitals is the same record, so a ZONEMD
/// that a transfer sends twice verifies. The control: two records of one pair whose digests differ
/// fail by step 4, though one of them holds the true digest.
#[test]
fn the_same_zonemd_twice_is_one_record_and_two_of_one_pair_fail() {
    let zone = with_true(zone_with_soa_at("example."), &[(1, 1)]);
    let mut again = zonemd_like(&zone[3], "EXAMPLE.", 60);
    let mut twice = zone.clone();
    twice.push(again.clone());
    assert_eq!(
        verify(&example(), &twice),
        ZonemdOutcome::Verified {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        }
    );
    let RData::Zonemd(held) = &zone[3].rdata else {
        panic!("{:?}", zone[3].rdata);
    };
    let mut other = held.digest().to_vec();
    other[10] ^= 0x01;
    again = zonemd(SERIAL, (1, 1), &other);
    let mut two = zone;
    two.push(again);
    assert_eq!(
        verify(&example(), &two),
        ZonemdOutcome::Failed(ZonemdFailure::Twice {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        })
    );
}

/// `record` at the owner `owner` and the lifetime `ttl`.
fn zonemd_like(record: &Record<'static>, owner: &str, ttl: u32) -> Record<'static> {
    Record::new(
        Name::from_text(owner).unwrap(),
        record.class,
        Ttl::new(ttl).unwrap(),
        record.rdata.clone(),
    )
}

/// The verification of a copy runs over its records as the primary sent them, at their own
/// lifetimes, which the publisher hashed. The zone that the copy serves holds the set of `www` at
/// its lowest lifetime, so its records give another digest: the control fails over them.
#[test]
fn a_copy_verifies_over_its_records_at_the_lifetimes_that_its_primary_sent() {
    let mut records = zone_with_soa_at("example.");
    records.push(record("www.example. 3600 IN A 192.0.2.1"));
    records.push(record("www.example. 60 IN A 192.0.2.2"));
    let records = with_true(records, &[(1, 1), (1, 2)]);
    let copy = Copy::whole(ZoneId::new("example").unwrap(), example(), records).unwrap();
    assert_eq!(
        copy.verify_zonemd(),
        ZonemdOutcome::Verified {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        }
    );
    let served: Vec<&Record<'static>> = copy.zone().holds().collect();
    assert_eq!(
        verify(&example(), served.iter().copied()),
        ZonemdOutcome::Failed(ZonemdFailure::Digest {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        })
    );
}

/// A primary can send many apex ZONEMD records of one pair. 50,000 of them, each with its own
/// digest, fail by step 4, which counts each candidate once and hashes nothing. A count for each
/// candidate over all of them would take some 2.5 billion steps here.
#[test]
fn fifty_thousand_records_of_one_pair_give_twice_and_count_each_record_once() {
    let mut records = zone_with_soa_at("example.");
    records.extend((0..50_000u32).map(|at| {
        let mut digest = vec![0; 48];
        digest[..4].copy_from_slice(&at.to_be_bytes());
        zonemd(SERIAL, (1, 1), &digest)
    }));
    hooks::take();
    assert_eq!(
        verify(&example(), &records),
        ZonemdOutcome::Failed(ZonemdFailure::Twice {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        })
    );
    assert_eq!(hooks::take(), (0, 0, 50_000));
}

/// The work of one verification, by its counters: the forms built, the hashes and the candidates
/// counted for step 4. With SHA-384 and SHA-512 both present, the forms are built once, and each
/// algorithm hashes once at most: twice where the SHA-384 record fails by its digest, once where
/// it verifies, and never where no record reaches its digest.
#[test]
fn the_forms_are_built_once_and_each_algorithm_hashes_once() {
    let zone = zone_with_soa_at("example.");
    let sha384 = simple_digest(&example(), &zone, HashAlgorithm::Sha384);
    let sha512 = simple_digest(&example(), &zone, HashAlgorithm::Sha512);
    let mut wrong = sha384.clone();
    wrong[7] ^= 0x01;
    let cases = [
        (
            vec![
                zonemd(SERIAL, (1, 1), &wrong),
                zonemd(SERIAL, (1, 2), &sha512),
            ],
            ZonemdOutcome::Verified {
                scheme: Scheme::Simple,
                algorithm: HashAlgorithm::Sha512,
            },
            (1, 2, 2),
        ),
        (
            vec![
                zonemd(SERIAL, (1, 1), &sha384),
                zonemd(SERIAL, (1, 2), &sha512),
                zonemd(SERIAL, (1, 240), &sha384),
            ],
            ZonemdOutcome::Verified {
                scheme: Scheme::Simple,
                algorithm: HashAlgorithm::Sha384,
            },
            (1, 1, 3),
        ),
        (
            vec![
                zonemd(SERIAL + 1, (1, 1), &sha384),
                zonemd(SERIAL, (1, 2), &sha512[..63]),
            ],
            // The record of the older serial comes first in the order of the data.
            ZonemdOutcome::Failed(ZonemdFailure::Length {
                algorithm: HashAlgorithm::Sha512,
                octets: 63,
            }),
            (0, 0, 2),
        ),
    ];
    for (added, outcome, work) in cases {
        let mut records = zone.clone();
        records.extend(added);
        hooks::take();
        assert_eq!(verify(&example(), &records), outcome);
        assert_eq!(hooks::take(), work, "{outcome:?}");
    }
}

/// The seeds of the fuzz target `zonemd_verify`, one for each outcome and failure, each laid out
/// as the documentation of the target reads them: the flags, the serial, the drawn records, the
/// apex ZONEMD records as a pair and a flaw, and the rotation. Written by
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer here.
#[test]
fn seeds_for_the_zonemd_verify_target() {
    // A flaw of an apex ZONEMD: the true digest, an octet changed, the serial ahead, one octet
    // less, one octet more, data of 5 octets.
    let (good, octet, serial, short, long, five) = (0, 1 | 5 << 3, 2, 3, 4, 5 | 5 << 3);
    let seeds: Vec<(&str, Vec<u8>)> = vec![
        ("verified", vec![0, 0, 0, 1, 0, good, 3]),
        ("change", vec![0, 0, 0, 2, 0, good, 1, good, 0]),
        ("sha512", vec![0, 0, 0, 2, 0, octet, 1, good, 0]),
        ("octet", vec![0, 0, 0, 1, 0, octet, 0]),
        ("serial", vec![0, 0, 0, 1, 0, serial, 0]),
        ("short", vec![0, 0, 0, 1, 0, short, 0]),
        ("long", vec![0, 0, 0, 1, 1, long, 0]),
        ("twice", vec![0, 0, 0, 2, 0, good, 0, octet, 0]),
        (
            "twice-beside",
            vec![0, 0, 0, 3, 0, good, 0, octet, 1, good, 0],
        ),
        ("malformed", vec![0, 0, 0, 1, 0, five, 0]),
        ("malformed-beside", vec![0, 0, 0, 2, 0, five, 0, good, 0]),
        ("private", vec![0, 0, 0, 2, 2, good, 3, good, 0]),
        ("below", vec![0, 0, 1, 1, 5, 7, 0, 0]),
        ("no-soa", vec![1, 0, 0, 1, 0, good, 0]),
        ("two-soa", vec![2, 0, 0, 1, 0, good, 0]),
        ("same-soa", vec![4 | 8 | 16 | 32, 0, 0, 1, 0, good, 7]),
        (
            "drawn",
            vec![
                0x38, 7, 4, 0, 0, 9, 2, 1, 3, 3, 2, 4, 1, 3, 5, 2, 0, good, 1, good, 5,
            ],
        ),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/zonemd_verify");
    for (label, bytes) in seeds {
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}
