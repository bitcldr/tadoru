//! The tests of [`simple_digest`] on zones that the tests write by hand: the numbers of the two
//! registries, the length of each digest, the next name of an NSEC in capitals, a copy whose set
//! holds two lifetimes, and a zone that holds nothing to digest. The digests of RFC 8976 Appendix
//! A, and the properties over its zones, are in `tests/zonemd_vectors.rs`.
//!
//! Each expected form below is written out in hex, and each expected digest is the hash of those
//! octets by another implementation than this crate (Python `hashlib`). The test also hashes the
//! octets with `sha2` itself, so a wrong literal shows as a mismatch of the two.

use dns_proto::text::Word;
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};
use sha2::{Digest, Sha384, Sha512};

use super::{HashAlgorithm, Scheme, simple_digest};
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

fn records(lines: &[&str]) -> Vec<Record<'static>> {
    lines.iter().map(|line| record(line)).collect()
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

fn octets(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "{hex}");
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

/// The SHA-384 and the SHA-512 of `forms` joined, by `sha2` alone.
fn hashed(forms: &[&str]) -> (String, String) {
    let stream: Vec<u8> = forms.iter().flat_map(|form| octets(form)).collect();
    (hex(&Sha384::digest(&stream)), hex(&Sha512::digest(&stream)))
}

fn example() -> Name<'static> {
    Name::from_text("example.").unwrap()
}

/// The canonical forms of the SOA, the NS of the apex and the address of `ns1.example.` that the
/// zones below share, each its own line.
const NS_FORM: &str = "076578616d706c65000002000100015180000d036e7331076578616d706c6500";
const SOA_FORM: &str = "076578616d706c650000060001000151800030036e7331076578616d706c65000561646d696e\
                        076578616d706c65007848b91c000007080000038400093a8000015180";
const NS1_A_FORM: &str = "036e7331076578616d706c65000001000100000e100004cb00713f";

const SOA: &str =
    "example. 86400 IN SOA ns1.example. admin.example. 2018031900 1800 900 604800 86400";
const NS: &str = "example. 86400 IN NS ns1.example.";
const NS1_A: &str = "ns1.example. 3600 IN A 203.0.113.63";

#[test]
fn the_numbers_of_the_schemes_and_the_algorithms_are_those_of_the_registries() {
    // RFC 8976 sections 5.2 and 5.3: SIMPLE is 1, SHA-384 is 1 and SHA-512 is 2. Every other number
    // is reserved, private or not assigned.
    for value in 0..=u8::MAX {
        let scheme = match value {
            1 => Some(Scheme::Simple),
            _ => None,
        };
        assert_eq!(Scheme::from_value(value), scheme, "{value}");
        let algorithm = match value {
            1 => Some(HashAlgorithm::Sha384),
            2 => Some(HashAlgorithm::Sha512),
            _ => None,
        };
        assert_eq!(HashAlgorithm::from_value(value), algorithm, "{value}");
    }
    assert_eq!(Scheme::Simple.value(), 1);
    assert_eq!(HashAlgorithm::Sha384.value(), 1);
    assert_eq!(HashAlgorithm::Sha512.value(), 2);
}

#[test]
fn each_algorithm_gives_a_digest_of_the_length_of_its_output() {
    let zone = records(&[SOA, NS, NS1_A]);
    for (algorithm, octets) in [(HashAlgorithm::Sha384, 48), (HashAlgorithm::Sha512, 64)] {
        assert_eq!(algorithm.digest_len(), octets, "{algorithm:?}");
        assert_eq!(
            simple_digest(&example(), &zone, algorithm).len(),
            octets,
            "{algorithm:?}"
        );
    }
}

/// RFC 6840 section 5.1 took NSEC off the list of types whose names fold, so the next name keeps
/// its capitals in the digest. A verifier that reads RFC 4034 without that update folds it, and
/// gets the other digest that the test names.
#[test]
fn the_next_name_of_an_nsec_keeps_its_capitals_in_the_digest() {
    let nsec_kept =
        "076578616d706c6500002f000100000e100015034e5331074578616d706c65000006220000000003";
    let nsec_folded =
        "076578616d706c6500002f000100000e100015036e7331076578616d706c65000006220000000003";
    let kept = (
        "b746c527d66a70be9f95d74aa262b05c24cc469e97b6e364830bfbb8b69772d26f55f826e40e21ffe9f3eeeb3ea8aef5",
        "6f97a9949280f7d5802e5f915fdc8bbed85a3e4b54b4a0498c8bdaf4592c5652791c1d62d0a5786ac5ca812243f09f663cffb220339eeeff384fe58e1cabdb46",
    );
    let folded = (
        "000e4b8dfb0b1f77b5f764b548b22781fd2d0a3129cd1ea520afcf8ff3e698a0c44b46cd96da83b17a218bd4314e9ef2",
        "7b5e7a3e3fd46fa5b2bfa939284eb4ea21009973c52174b40d47d5bd8c37f9bb0249660c3cda6fe066c306a42064ee9b537e34f19f89e895f45660141b5661d8",
    );
    let (sha384, sha512) = hashed(&[NS_FORM, SOA_FORM, nsec_kept, NS1_A_FORM]);
    assert_eq!((sha384.as_str(), sha512.as_str()), kept);
    let (sha384, sha512) = hashed(&[NS_FORM, SOA_FORM, nsec_folded, NS1_A_FORM]);
    assert_eq!((sha384.as_str(), sha512.as_str()), folded);

    // The records in another order than the stream, the NSEC owner in capitals too: the owner
    // folds, the next name does not.
    let zone = records(&[
        NS1_A,
        "EXAMPLE. 3600 IN NSEC NS1.Example. NS SOA RRSIG NSEC",
        SOA,
        NS,
    ]);
    let nsec = &zone[1];
    let mut data = Vec::new();
    nsec.rdata.write(&mut data);
    assert_eq!(
        hex(&data),
        nsec_kept[nsec_kept.len() - 2 * 21..],
        "the data of the NSEC"
    );
    assert_eq!(
        hex(&simple_digest(&example(), &zone, HashAlgorithm::Sha384)),
        kept.0
    );
    assert_eq!(
        hex(&simple_digest(&example(), &zone, HashAlgorithm::Sha512)),
        kept.1
    );

    // The control: the same zone with the next name in lowercase gives the folded digest.
    let lowered = records(&[
        NS1_A,
        "example. 3600 IN NSEC ns1.example. NS SOA RRSIG NSEC",
        SOA,
        NS,
    ]);
    assert_eq!(
        hex(&simple_digest(&example(), &lowered, HashAlgorithm::Sha384)),
        folded.0
    );
}

/// A primary that sends one set at two lifetimes: the records of the copy keep each lifetime, and
/// the digest over them takes each record at its own. The zone that the copy serves holds the set
/// at its lowest lifetime, which gives another digest. Two copies of one record at two lifetimes
/// are one record of the copy, at the lower.
#[test]
fn a_copy_with_two_lifetimes_in_one_set_digests_each_record_at_its_own_lifetime() {
    let www_1_at_300 = "03777777076578616d706c6500000100010000012c0004c0000201";
    let www_2_at_600 = "03777777076578616d706c650000010001000002580004c0000202";
    let www_2_at_300 = "03777777076578616d706c6500000100010000012c0004c0000202";
    let each = (
        "4e275c526bbb816ff6945c1d15ca7cbcf6537064cbf2a20cad2e081ca6657f621ed886f2d9e78e3eec488455266dab8c",
        "f1450b1ca7dd7fb190e8d6ba7970c3e4f3533c6232e7004a09230ff039a81e33da531415f09f179f790293462e46bcc3202d4c7bb571d72b93a9d96628d98be8",
    );
    let lowest = (
        "000ff6cbad4293870d70136c868fe1e108b8ed7c3ee5bda713c5150df63dc3e000cb34dbe5d5d2b34034cef8aa667d72",
        "1d3f2619a34744c311b5ae3079fb56323aed708c00a79d27425fab25829d81383e7bb21513b029cb59e85935211f6064dc1aa1b0067aa82bdaa210c8de9ea039",
    );
    let (sha384, sha512) = hashed(&[NS_FORM, SOA_FORM, NS1_A_FORM, www_1_at_300, www_2_at_600]);
    assert_eq!((sha384.as_str(), sha512.as_str()), each);
    let (sha384, sha512) = hashed(&[NS_FORM, SOA_FORM, NS1_A_FORM, www_1_at_300, www_2_at_300]);
    assert_eq!((sha384.as_str(), sha512.as_str()), lowest);

    let copy = Copy::whole(
        ZoneId::new("example").unwrap(),
        example(),
        records(&[
            "www.example. 900 IN A 192.0.2.1",
            "www.example. 600 IN A 192.0.2.2",
            SOA,
            "www.example. 300 IN A 192.0.2.1",
            NS1_A,
            NS,
        ]),
    )
    .unwrap();
    let received: Vec<&Record<'static>> = copy.received().collect();
    assert_eq!(
        received.len(),
        5,
        "the duplicate at 900 is one record of the copy"
    );
    for (algorithm, expected) in [
        (HashAlgorithm::Sha384, each.0),
        (HashAlgorithm::Sha512, each.1),
    ] {
        assert_eq!(
            hex(&simple_digest(&example(), copy.received(), algorithm)),
            expected,
            "{algorithm:?}"
        );
    }
    assert_eq!(
        hex(&simple_digest(
            &example(),
            copy.zone().holds(),
            HashAlgorithm::Sha384
        )),
        lowest.0,
        "the zone that the copy serves"
    );
}

/// Records outside the zone, a name whose text ends in the text of the apex but is no name below
/// it, and the apex ZONEMD with its RRSIG: the stream holds nothing, and the digest is the hash of
/// no octet.
#[test]
fn a_zone_with_nothing_to_digest_gives_the_hash_of_no_octet() {
    let zone = records(&[
        "example.com. 300 IN A 192.0.2.1",
        "xexample. 300 IN A 192.0.2.1",
        ". 300 IN A 192.0.2.1",
        "example. 86400 IN ZONEMD 2018031900 1 1 c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c",
        "Example. 86400 IN ZONEMD 2018031900 1 2 c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3",
        "EXAMPLE. 86400 IN RRSIG ZONEMD 8 1 86400 20210217232440 20210120232440 37444 example. AAAA",
    ]);
    assert_eq!(
        hex(&simple_digest(&example(), &zone, HashAlgorithm::Sha384)),
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
    );
    assert_eq!(
        hex(&simple_digest(&example(), &zone, HashAlgorithm::Sha512)),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );
    // The control: the address of `ns1.example.` alone is the one form of the stream.
    let mut more = zone.clone();
    more.push(record(NS1_A));
    let (sha384, _) = hashed(&[NS1_A_FORM]);
    assert_eq!(
        hex(&simple_digest(&example(), &more, HashAlgorithm::Sha384)),
        sha384
    );
}

/// An apex ZONEMD of fewer than 6 octets stays opaque, and the digest leaves it out by its type, as
/// it leaves out every apex ZONEMD. The same data below the apex is an ordinary record.
#[test]
fn an_apex_zonemd_whose_data_does_not_read_is_left_out_by_its_type() {
    let short = |owner: &str| {
        let data = [0x78, 0x48, 0xb9, 0x1c, 1];
        Record::new(
            Name::from_text(owner).unwrap(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::parse(&data, RecordType::ZONEMD, 0..data.len())
                .unwrap()
                .into_owned(),
        )
    };
    let zone = records(&[SOA, NS, NS1_A]);
    let alone = simple_digest(&example(), &zone, HashAlgorithm::Sha384);
    let at_apex = short("example.");
    assert!(
        matches!(at_apex.rdata, RData::Unknown(_)),
        "{:?}",
        at_apex.rdata
    );
    let mut with = zone.clone();
    with.push(at_apex);
    assert_eq!(
        simple_digest(&example(), &with, HashAlgorithm::Sha384),
        alone
    );
    let mut below = zone;
    below.push(short("below.example."));
    assert_ne!(
        simple_digest(&example(), &below, HashAlgorithm::Sha384),
        alone
    );
}

/// Two records with one owner, one type and the same data, one of the class IN and one of the
/// class CH, are two records of the stream: the class tells them apart, as RFC 8976 section
/// 3.3.1.1 names the class among the fields of a duplicate.
#[test]
fn records_that_differ_in_their_class_alone_are_both_in_the_stream() {
    let ns1_a_ch = "036e7331076578616d706c65000001000300000e100004cb00713f";
    let expected = (
        "021fefc54f9b93e3730736e46fcf66807f7da2431c8761d1fdbb12ecc47335c46bd5b485139448020a6d5704a0fd29cc",
        "2a594e5cf1c768733853bb834e1bae1926ebd11297238248ab6effc9d88b7dd5339dd34e468ab7f9ba0116dfb5641556bf6a4a04286b7733935fc2df618493e9",
    );
    let (sha384, sha512) = hashed(&[NS_FORM, SOA_FORM, NS1_A_FORM, ns1_a_ch]);
    assert_eq!((sha384.as_str(), sha512.as_str()), expected);

    let mut chaos = record(NS1_A);
    chaos.class = Class::CH;
    let zone = vec![chaos, record(SOA), record(NS1_A), record(NS)];
    assert_eq!(
        hex(&simple_digest(&example(), &zone, HashAlgorithm::Sha384)),
        expected.0
    );
    assert_eq!(
        hex(&simple_digest(&example(), &zone, HashAlgorithm::Sha512)),
        expected.1
    );
}

/// An RRSIG read from a message with its Signer's Name as a pointer: its signature of 65,450
/// octets fits the payload, but with the signer in full, 251 octets, its canonical data is 65,719
/// octets, past the bound of the length field. The digest does not panic, and its form holds the
/// length 65535, `ff ff`. The record still changes the digest.
#[test]
fn canonical_data_past_the_bound_of_its_length_writes_the_length_65535() {
    let signer =
        Name::from_text(&format!("{0}.{0}.{0}.{1}.", "a".repeat(63), "b".repeat(57))).unwrap();
    assert_eq!(signer.wire_len(), 251);
    let signature: Vec<u8> = (0..65_450u32)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect();
    // RRSIG SOA 8 2 3600 20210217232440 20210120232440 37444, then the signer at offset 0.
    let fields = octets("0006080200000e10602da5b86008bbb89244");
    let mut message = signer.wire().to_vec();
    let start = message.len();
    message.extend_from_slice(&fields);
    message.extend_from_slice(&[0xc0, 0x00]);
    message.extend_from_slice(&signature);
    assert_eq!(
        message.len() - start,
        65_470,
        "the payload fits its length field"
    );
    let rdata = RData::parse(&message, RecordType::RRSIG, start..message.len())
        .unwrap()
        .into_owned();
    let big = Record::new(
        Name::from_text("big.example.").unwrap(),
        Class::IN,
        Ttl::new(3600).unwrap(),
        rdata,
    );

    // The form written by hand: the owner, RRSIG, IN, 3600, the saturated length, then the fields,
    // the signer in full and the signature.
    let mut form = octets("03626967076578616d706c6500002e000100000e10ffff");
    form.extend_from_slice(&fields);
    form.extend_from_slice(signer.wire());
    form.extend_from_slice(&signature);
    let mut stream = octets(NS_FORM);
    stream.extend(octets(SOA_FORM));
    stream.extend(&form);
    stream.extend(octets(NS1_A_FORM));
    let expected = "394925da0d91367e4019c8a1ea2a1bdcb98ac4abed92a8bc231c9fa1cf8fa79cfe2b95bc0c4b4c21ac8d49980e871eb6";
    assert_eq!(hex(&Sha384::digest(&stream)), expected);

    let without = records(&[SOA, NS, NS1_A]);
    let mut with = without.clone();
    with.insert(1, big);
    let digest = hex(&simple_digest(&example(), &with, HashAlgorithm::Sha384));
    assert_eq!(digest, expected);
    assert_ne!(
        digest,
        hex(&simple_digest(&example(), &without, HashAlgorithm::Sha384))
    );
}
