//! Rules 9 to 11 and the hand-off (task 13): the kinds of bag, the one key, and the chain ordered by
//! the names of its certificates, read as the bytes of the file. The certificates of these tests are
//! `cert.der` with other names and serials, so their signatures no longer hold, which the reader
//! never checks. The chain of OpenSSL (`openssl3-chain-iter-8.p12`) is held to the DER that OpenSSL
//! wrote (`chain-leaf.der`, `chain-ca.der`, `chain-root.der`).

use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Encode, Reader, SliceReader};
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use super::{
    CERT_BAG, CRL_BAG, Edit, SAFE_CONTENTS_BAG, SDSI_CERTIFICATE, SECRET, WRONG, X509_CERTIFICATE,
    bag, plain_bags, secret, terminated, tlv,
};
use crate::pkcs12::{Bounds, LeftOut, Opened, Unopened, open_within};

macro_rules! testdata {
    ($name:literal) => {
        include_bytes!(concat!("../../../testdata/pkcs12/", $name)).as_slice()
    };
}

const KEY_DER: &[u8] = testdata!("key.der");
const CERT_DER: &[u8] = testdata!("cert.der");
const CLEAR: &[u8] = testdata!("openssl3-clear-iter-8.p12");
const ITER_8: &[u8] = testdata!("openssl3-iter-8.p12");
const CHAIN: &[u8] = testdata!("openssl3-chain-iter-8.p12");
const CHAIN_LEAF: &[u8] = testdata!("chain-leaf.der");
const CHAIN_CA: &[u8] = testdata!("chain-ca.der");
const CHAIN_ROOT: &[u8] = testdata!("chain-root.der");
const KEY_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.1");
const SECRET_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.5");
/// The type of an attribute of a name: commonName and organizationName, as DER.
const CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const O: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x0a];

// ----- The encoder of certificates and files -----

/// A file of one safe in the clear that holds these bags, with its MAC under `password`.
pub(super) fn file_of(bags: &[Vec<u8>], password: &str) -> Vec<u8> {
    file_of_safes(&[bags.to_vec()], password)
}

/// A file of these safes, each in the clear, with its MAC under `password`.
fn file_of_safes(safes: &[Vec<Vec<u8>>], password: &str) -> Vec<u8> {
    let mut edit = Edit::of(CLEAR);
    let plain = edit.safes[0].clone();
    edit.safes = safes
        .iter()
        .map(|bags| {
            let mut safe = plain.clone();
            safe.content =
                Any::encode_from(&OctetString::new(tlv(0x30, &bags.concat())).unwrap()).unwrap();
            safe
        })
        .collect();
    edit.write(&terminated(password))
}

/// The bag of the test key in the clear, with no attributes.
pub(super) fn key() -> Vec<u8> {
    bag(KEY_BAG, KEY_DER)
}

/// The bag of an X.509 certificate.
pub(super) fn certificate(der: &[u8]) -> Vec<u8> {
    let value = OctetString::new(der).unwrap().to_der().unwrap();
    bag(
        CERT_BAG,
        &tlv(
            0x30,
            &[X509_CERTIFICATE.to_der().unwrap(), tlv(0xA0, &value)].concat(),
        ),
    )
}

/// `cert.der` with this subject, this issuer and this serial in its TBS, which is written again.
fn issued_with(subject: &[u8], issuer: &[u8], serial: &[u8]) -> Vec<u8> {
    let mut reader = SliceReader::new(CERT_DER).unwrap();
    let (mut fields, tail) = reader
        .sequence(|certificate| {
            let fields = certificate.sequence(|tbs| {
                let mut fields = Vec::new();
                while !tbs.is_finished() {
                    fields.push(tbs.tlv_bytes()?.to_vec());
                }
                Ok(fields)
            })?;
            let tail = certificate
                .read_slice(certificate.remaining_len())?
                .to_vec();
            Ok((fields, tail))
        })
        .unwrap();
    // The version, the serial, the algorithm, the issuer, the validity, the subject, the key, and
    // the extensions.
    assert_eq!((fields.len(), fields[0][0]), (8, 0xA0));
    fields[1] = tlv(0x02, serial);
    fields[3] = issuer.to_vec();
    fields[5] = subject.to_vec();
    tlv(0x30, &[tlv(0x30, &fields.concat()), tail].concat())
}

/// A certificate of `subject`, issued by `issuer`, each a common name, with a serial of its own.
pub(super) fn issued(subject: &str, issuer: &str, serial: u8) -> Vec<u8> {
    issued_with(&cn(subject), &cn(issuer), &[serial])
}

fn utf8(text: &str) -> Vec<u8> {
    tlv(0x0C, text.as_bytes())
}

fn printable(text: &str) -> Vec<u8> {
    tlv(0x13, text.as_bytes())
}

/// One `AttributeTypeAndValue`.
fn value(kind: &[u8], text: &[u8]) -> Vec<u8> {
    tlv(0x30, &[kind, text].concat())
}

/// A name of these RDNs, each a SET of its values in the order given, which DER may not keep.
fn name(rdns: &[&[Vec<u8>]]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = rdns.iter().map(|rdn| tlv(0x31, &rdn.concat())).collect();
    tlv(0x30, &rdns.concat())
}

fn cn(text: &str) -> Vec<u8> {
    name(&[&[value(CN, &utf8(text))]])
}

/// The file of the test key and these certificates, opened and judged.
fn opens(certificates: &[Vec<u8>]) -> Result<Opened, Unopened> {
    let mut bags = vec![key()];
    bags.extend(certificates.iter().map(|der| certificate(der)));
    open_within(&file_of(&bags, SECRET), &secret(SECRET), Bounds::FILE)
}

/// The places of the chain and the certificates left out, or the refusal.
fn order(certificates: &[Vec<u8>]) -> Result<(Vec<usize>, Vec<LeftOut>), Unopened> {
    let opened = opens(certificates)?;
    let chain: Vec<&[u8]> = opened.chain().iter().map(Vec::as_slice).collect();
    let by_place: Vec<&[u8]> = opened
        .places()
        .iter()
        .map(|&place| certificates[place - 1].as_slice())
        .collect();
    assert_eq!(
        chain, by_place,
        "the chain holds the certificates of its places"
    );
    Ok((opened.places().to_vec(), opened.left_out().to_vec()))
}

/// Every order of the list, as indices.
fn orders(count: usize) -> Vec<Vec<usize>> {
    if count == 0 {
        return vec![Vec::new()];
    }
    let mut every = Vec::new();
    for shorter in orders(count - 1) {
        for at in 0..=shorter.len() {
            let mut order = shorter.clone();
            order.insert(at, count - 1);
            every.push(order);
        }
    }
    every
}

/// The DER of the chain of each order of `certificates`, which must be the same: `expected`.
fn orders_alike(certificates: &[Vec<u8>], expected: &[&[u8]]) {
    for order in orders(certificates.len()) {
        let shuffled: Vec<Vec<u8>> = order.iter().map(|&at| certificates[at].clone()).collect();
        let opened = opens(&shuffled).unwrap_or_else(|refusal| panic!("{order:?}: {refusal}"));
        let chain: Vec<&[u8]> = opened.chain().iter().map(Vec::as_slice).collect();
        assert_eq!(chain, expected, "{order:?}");
    }
}

/// The refusal of each order of `certificates`, whose kind must be the same as `kind` gives.
fn refused_alike(certificates: &[Vec<u8>], kind: fn(&Unopened) -> bool) {
    for order in orders(certificates.len()) {
        let shuffled: Vec<Vec<u8>> = order.iter().map(|&at| certificates[at].clone()).collect();
        let refusal = opens(&shuffled).expect_err("a refusal");
        assert!(kind(&refusal), "{order:?}: {refusal:?}");
    }
}

// ----- The hand-off -----

#[test]
fn the_files_of_openssl_hand_on_their_certificate_and_their_key() {
    for (name, file) in [
        ("openssl3", testdata!("openssl3.p12")),
        ("openssl11", testdata!("openssl11.p12")),
        ("openssl10", testdata!("openssl10.p12")),
        ("openssl10-aes256", testdata!("openssl10-aes256.p12")),
        ("openssl3-legacy", testdata!("openssl3-legacy.p12")),
        ("openssl3-keybag", testdata!("openssl3-keybag.p12")),
        ("openssl3-nocertpbe", testdata!("openssl3-nocertpbe.p12")),
        ("openssl3-aes128", testdata!("openssl3-aes128.p12")),
        ("openssl3-iter-8", ITER_8),
        ("openssl3-clear-iter-8", CLEAR),
    ] {
        let opened = open_within(file, &secret(SECRET), Bounds::FILE)
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        assert_eq!(opened.chain(), [CERT_DER.to_vec()], "{name}");
        assert_eq!(
            (opened.places(), opened.left_out()),
            (&[1][..], &[][..]),
            "{name}"
        );
        assert_eq!(opened.key(), KEY_DER, "{name}");
    }
}

#[test]
fn the_chain_of_openssl_orders_in_every_order_of_its_bags() {
    let opened = open_within(CHAIN, &secret(SECRET), Bounds::FILE).unwrap();
    assert_eq!(opened.chain(), [CHAIN_LEAF, CHAIN_CA, CHAIN_ROOT]);
    assert_eq!(opened.key(), KEY_DER);
    assert!(opened.left_out().is_empty());
    // The leaf that OpenSSL issued for the test key is not the certificate of `cert.der`.
    assert_ne!(CHAIN_LEAF, CERT_DER);
    let certificates = [CHAIN_ROOT.to_vec(), CHAIN_LEAF.to_vec(), CHAIN_CA.to_vec()];
    orders_alike(&certificates, &[CHAIN_LEAF, CHAIN_CA, CHAIN_ROOT]);
}

#[test]
fn debug_holds_no_byte_of_the_key() {
    let opened = opens(&[issued("a", "a", 1)]).unwrap();
    assert_eq!(
        format!("{opened:?}"),
        "Opened { places: [1], left_out: [], .. }"
    );
    let hex: String = KEY_DER.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!format!("{opened:?}").contains(&hex[..16]));
}

#[test]
fn a_note_says_what_was_left_out() {
    assert_eq!(
        LeftOut::Copy { place: 3, of: 1 }.to_string(),
        "certificate 3 is a copy of certificate 1, and is left out"
    );
    assert_eq!(
        LeftOut::OffChain { place: 2 }.to_string(),
        "certificate 2 is not on the chain of the leaf, and is left out"
    );
    assert_eq!(LeftOut::Copy { place: 3, of: 1 }.place(), 3);
}

// ----- Rule 11 -----

#[test]
fn a_bag_of_another_type_is_refused_after_the_mac() {
    let crl = bag(
        CRL_BAG,
        &OctetString::new([5; 3]).unwrap().to_der().unwrap(),
    );
    let secret_bag = bag(SECRET_BAG, &tlv(0x30, &[]));
    let unknown = bag(
        ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2"),
        &[0x05, 0x00],
    );
    let sdsi_value = der::asn1::Ia5String::new("sdsi").unwrap().to_der().unwrap();
    let sdsi = bag(
        CERT_BAG,
        &tlv(
            0x30,
            &[SDSI_CERTIFICATE.to_der().unwrap(), tlv(0xA0, &sdsi_value)].concat(),
        ),
    );
    let one = certificate(&issued("a", "a", 1));
    for (other, kind) in [
        (crl, CRL_BAG),
        (secret_bag, SECRET_BAG),
        (unknown, ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2")),
    ] {
        let file = file_of(&[key(), one.clone(), other], SECRET);
        assert_eq!(
            open_within(&file, &secret(SECRET), Bounds::FILE).unwrap_err(),
            Unopened::BagType { kind }
        );
        // After the MAC: a wrong password is refused by the MAC.
        assert_eq!(
            open_within(&file, &secret(WRONG), Bounds::FILE).unwrap_err(),
            Unopened::Refused
        );
    }
    let file = file_of(&[key(), sdsi, one.clone()], SECRET);
    assert_eq!(
        open_within(&file, &secret(SECRET), Bounds::FILE).unwrap_err(),
        Unopened::CertificateType {
            kind: SDSI_CERTIFICATE
        }
    );
    // The control.
    assert!(
        open_within(
            &file_of(&[key(), one], SECRET),
            &secret(SECRET),
            Bounds::FILE
        )
        .is_ok()
    );
}

// ----- Rule 9 -----

#[test]
fn exactly_one_key_is_taken() {
    let one = certificate(&issued("a", "a", 1));
    let shrouded = plain_bags(&Edit::of(ITER_8)).remove(0);
    let judged = |safes: &[Vec<Vec<u8>>]| {
        open_within(&file_of_safes(safes, SECRET), &secret(SECRET), Bounds::FILE)
    };
    // Two clear keys, a clear key with no attributes beside a shrouded one, two shrouded keys, and
    // two keys in two safes.
    for safes in [
        vec![vec![key(), key(), one.clone()]],
        vec![vec![shrouded.clone(), key(), one.clone()]],
        vec![vec![shrouded.clone(), shrouded.clone(), one.clone()]],
        vec![vec![key(), one.clone()], vec![shrouded.clone()]],
    ] {
        assert_eq!(judged(&safes).unwrap_err(), Unopened::ManyKeys { count: 2 });
    }
    assert_eq!(judged(&[vec![one.clone()]]).unwrap_err(), Unopened::NoKey);
    // The controls: each key alone opens, and is the test key.
    for safes in [vec![vec![key(), one.clone()]], vec![vec![shrouded, one]]] {
        assert_eq!(judged(&safes).unwrap().key(), KEY_DER);
    }
}

// ----- Rule 10 -----

#[test]
fn a_self_signed_certificate_is_a_chain_of_one() {
    assert_eq!(order(&[issued("a", "a", 1)]), Ok((vec![1], vec![])));
}

#[test]
fn a_chain_with_its_root_and_one_without_order_in_every_order() {
    let (leaf, ca, root) = (
        issued("l", "i", 1),
        issued("i", "r", 2),
        issued("r", "r", 3),
    );
    orders_alike(
        &[leaf.clone(), ca.clone(), root.clone()],
        &[&leaf[..], &ca[..], &root[..]],
    );
    orders_alike(&[leaf.clone(), ca.clone()], &[&leaf[..], &ca[..]]);
    // The places are those of the file.
    assert_eq!(
        order(&[root.clone(), leaf.clone(), ca.clone()]),
        Ok((vec![2, 3, 1], vec![]))
    );
}

#[test]
fn a_chain_that_does_not_order_is_refused() {
    assert_eq!(opens(&[]).unwrap_err(), Unopened::NoCertificate);
    // Two leaves.
    assert_eq!(
        order(&[issued("l", "i", 1), issued("x", "y", 2)]),
        Err(Unopened::TwoLeaves {
            first: 1,
            second: 2
        })
    );
    // Two certificates that fit the place after the leaf.
    assert_eq!(
        order(&[
            issued("l", "i", 1),
            issued("i", "r", 2),
            issued("i", "r", 3)
        ]),
        Err(Unopened::OnePlace {
            issued: 1,
            first: 2,
            second: 3
        })
    );
    // A cycle after the leaf.
    assert_eq!(
        order(&[
            issued("l", "a", 1),
            issued("a", "b", 2),
            issued("b", "a", 3)
        ]),
        Err(Unopened::Cycle { at: 2 })
    );
    // No leaf: each one issued the other.
    assert_eq!(
        order(&[issued("a", "b", 1), issued("b", "a", 2)]),
        Err(Unopened::NoLeaf)
    );
}

/// PB-P-001: two roots of one name after an intermediate fit one place; the walk prefers neither.
/// The stop before the search holds only where the current link issued itself.
#[test]
fn a_cross_signed_root_fits_the_place_of_the_root_too() {
    let certificates = [
        issued("l", "i", 1),
        issued("i", "r", 2),
        issued("r", "r", 3),
        issued("r", "x", 4),
    ];
    assert_eq!(
        order(&certificates),
        Err(Unopened::OnePlace {
            issued: 2,
            first: 3,
            second: 4
        })
    );
    refused_alike(&certificates, |refusal| {
        matches!(refusal, Unopened::OnePlace { .. })
    });
    // A leaf that issued itself stops the walk before the search finds another of its name.
    let (leaf, other) = (issued("s", "s", 1), issued("s", "x", 2));
    orders_alike(&[leaf.clone(), other.clone()], &[&leaf[..]]);
    assert_eq!(
        order(&[leaf, other]),
        Ok((vec![1], vec![LeftOut::OffChain { place: 2 }]))
    );
}

/// PB-P-005 and decision 663: two certificates of one name and a cycle, both off the chain, are
/// left out. A refusal of two subjects anywhere in the file would refuse this.
#[test]
fn certificates_off_the_chain_are_left_out_whatever_they_hold() {
    let certificates = [
        issued("l", "r", 1),
        issued("r", "r", 2),
        issued("a", "b", 3),
        issued("b", "a", 4),
        issued("b", "a", 5),
        issued("c", "d", 6),
        issued("d", "c", 7),
    ];
    let off = |place| LeftOut::OffChain { place };
    assert_eq!(
        order(&certificates),
        Ok((vec![1, 2], vec![off(3), off(4), off(5), off(6), off(7)]))
    );
}

/// Decision 663: a copy byte for byte folds into the first, at every place of the chain.
#[test]
fn a_copy_of_a_certificate_folds_into_the_first() {
    let (leaf, ca, root) = (
        issued("l", "i", 1),
        issued("i", "r", 2),
        issued("r", "r", 3),
    );
    let copy = |place, of| LeftOut::Copy { place, of };
    for (certificates, chain, left_out) in [
        (
            vec![leaf.clone(), ca.clone(), root.clone(), leaf.clone()],
            vec![1, 2, 3],
            vec![copy(4, 1)],
        ),
        (
            vec![leaf.clone(), ca.clone(), ca.clone(), root.clone()],
            vec![1, 2, 4],
            vec![copy(3, 2)],
        ),
        (
            vec![root.clone(), leaf.clone(), ca.clone(), root.clone()],
            vec![2, 3, 1],
            vec![copy(4, 1)],
        ),
        (
            vec![
                issued("s", "s", 9),
                issued("s", "s", 9),
                issued("s", "s", 9),
            ],
            vec![1],
            vec![copy(2, 1), copy(3, 1)],
        ),
    ] {
        assert_eq!(order(&certificates), Ok((chain, left_out)));
    }
    // A copy that differs in its serial is a certificate of its own.
    assert_eq!(
        order(&[leaf.clone(), ca.clone(), issued("l", "i", 4)]),
        Err(Unopened::TwoLeaves {
            first: 1,
            second: 3
        })
    );
    assert_eq!(
        order(&[issued("s", "s", 1), issued("s", "s", 2)]),
        Err(Unopened::NoLeaf)
    );
    assert_eq!(
        order(&[leaf.clone(), ca.clone(), issued("i", "r", 5)]),
        Err(Unopened::OnePlace {
            issued: 1,
            first: 2,
            second: 3
        })
    );
    assert_eq!(
        order(&[leaf, ca, root, issued("r", "r", 6)]),
        Err(Unopened::OnePlace {
            issued: 2,
            first: 3,
            second: 4
        })
    );
}

/// PB-P-002: names are the bytes of the file. Two encodings of one name in the view of RFC 5280 are
/// two names here, as they are to `webpki`.
#[test]
fn names_compare_as_the_bytes_of_the_file() {
    let (cn_a, o_b) = (value(CN, &utf8("a")), value(O, &utf8("b")));
    for (issuer, subject) in [
        // One RDN of two values, the SET in each order.
        (
            name(&[&[cn_a.clone(), o_b.clone()]]),
            name(&[&[o_b.clone(), cn_a.clone()]]),
        ),
        // Two RDNs, in each order.
        (
            name(&[std::slice::from_ref(&cn_a), std::slice::from_ref(&o_b)]),
            name(&[std::slice::from_ref(&o_b), std::slice::from_ref(&cn_a)]),
        ),
        // One text, as a PrintableString and as a UTF8String.
        (
            name(&[&[value(CN, &printable("a"))]]),
            name(&[&[value(CN, &utf8("a"))]]),
        ),
    ] {
        let leaf = issued_with(&cn("l"), &issuer, &[1]);
        let ca = issued_with(&subject, &cn("r"), &[2]);
        assert_eq!(
            order(&[leaf.clone(), ca]),
            Err(Unopened::TwoLeaves {
                first: 1,
                second: 2
            })
        );
        // The control: the same bytes on both sides join.
        let ca = issued_with(&issuer, &cn("r"), &[2]);
        assert_eq!(order(&[leaf, ca]), Ok((vec![1, 2], vec![])));
    }
}

/// PB-P-003: a serial is an INTEGER of any length, as `webpki` reads it. RFC 5280 bounds it to 20
/// bytes, and a decoder of that profile refuses 22.
#[test]
fn a_serial_past_20_bytes_reads() {
    for length in [20, 22] {
        let mut serial = vec![0x11; length];
        serial[0] = 0x01;
        let leaf = issued_with(&cn("l"), &cn("i"), &serial);
        assert_eq!(
            order(&[leaf, issued("i", "i", 2)]),
            Ok((vec![1, 2], vec![])),
            "{length}"
        );
    }
}

/// A file of the test key and a chain of two, whose link is one RDN of 2,200 values in reverse
/// order: a name of about 28 KiB, held twice, behind a valid MAC. A seed of `pkcs12_read` too.
pub(super) fn large_names() -> Vec<u8> {
    let values: Vec<Vec<u8>> = (0..2200)
        .rev()
        .map(|at| value(CN, &utf8(&format!("{at:04}"))))
        .collect();
    let large = name(&[&values]);
    let leaf = issued_with(&cn("l"), &large, &[1]);
    let ca = issued_with(&large, &cn("r"), &[2]);
    file_of(&[key(), certificate(&leaf), certificate(&ca)], SECRET)
}

/// PB-P-004: hostile names behind a valid MAC. No SET is decoded or sorted, so each is bytes to
/// compare, and the cost of a file stays the walk of its bytes and the compares of its names.
#[test]
fn hostile_names_behind_a_valid_mac_order_by_their_bytes() {
    let file = large_names();
    assert!(file.len() <= crate::pkcs12::MAX_FILE, "{}", file.len());
    let started = std::time::Instant::now();
    let opened = open_within(&file, &secret(SECRET), Bounds::FILE).unwrap();
    eprintln!(
        "a file of {} bytes of large names: {:?}",
        file.len(),
        started.elapsed()
    );
    assert_eq!(opened.places(), [1, 2]);
    // A SET that holds one value twice, and a name with no RDN: bytes too.
    let twice = name(&[&[value(CN, &utf8("a")), value(CN, &utf8("a"))]]);
    let empty = name(&[]);
    for odd in [twice, empty] {
        let leaf = issued_with(&cn("l"), &odd, &[1]);
        let ca = issued_with(&odd, &odd, &[2]);
        assert_eq!(order(&[leaf, ca]), Ok((vec![1, 2], vec![])));
    }
}

/// A certificate whose fields do not read is refused with its place among the certificates, which
/// the key bag before them does not move.
#[test]
fn a_certificate_that_does_not_read_is_refused_with_its_place() {
    let good = issued("a", "a", 1);
    let swapped_tag = {
        // The issuer as a SET.
        let mut der = issued_with(&cn("b"), &cn("b"), &[2]);
        let issuer = cn("b");
        let at = der
            .windows(issuer.len())
            .position(|window| window == issuer.as_slice())
            .unwrap();
        der[at] = 0x31;
        der
    };
    let no_signature = {
        let der = issued("b", "b", 2);
        let mut reader = SliceReader::new(&der).unwrap();
        let tbs = reader
            .sequence(|certificate| {
                let tbs = certificate.tlv_bytes()?.to_vec();
                certificate.read_slice(certificate.remaining_len())?;
                Ok(tbs)
            })
            .unwrap();
        tlv(0x30, &tbs)
    };
    let trailing = {
        let der = issued("b", "b", 2);
        let mut reader = SliceReader::new(&der).unwrap();
        let inner = reader
            .sequence(|certificate| {
                Ok(certificate
                    .read_slice(certificate.remaining_len())?
                    .to_vec())
            })
            .unwrap();
        tlv(0x30, &[inner.as_slice(), &[0x05, 0x00]].concat())
    };
    let not_a_certificate = tlv(0x02, &[1]);
    for broken in [swapped_tag, no_signature, trailing, not_a_certificate] {
        let refusal = order(&[good.clone(), broken]).unwrap_err();
        let Unopened::CertificateUnreadable { place, .. } = &refusal else {
            panic!("{refusal:?}");
        };
        assert_eq!(*place, 2);
        assert!(
            refusal
                .to_string()
                .starts_with("its certificate 2 is not an X.509 certificate in DER ("),
            "{refusal}"
        );
    }
    // The control: a certificate of version 1 has no `[0]`, and reads.
    let version_1 = {
        let der = issued("b", "b", 2);
        let mut reader = SliceReader::new(&der).unwrap();
        reader
            .sequence(|certificate| {
                let mut fields = certificate.sequence(|tbs| {
                    let mut fields = Vec::new();
                    while !tbs.is_finished() {
                        fields.push(tbs.tlv_bytes()?.to_vec());
                    }
                    Ok(fields)
                })?;
                fields.remove(0);
                fields.pop();
                let tail = certificate
                    .read_slice(certificate.remaining_len())?
                    .to_vec();
                Ok(tlv(0x30, &[tlv(0x30, &fields.concat()), tail].concat()))
            })
            .unwrap()
    };
    assert_eq!(
        order(&[good, version_1]),
        Err(Unopened::TwoLeaves {
            first: 1,
            second: 2
        })
    );
}

// ----- The order of the refusals -----

#[test]
fn the_refusals_come_in_the_order_of_their_rules() {
    let judged = |bags: &[Vec<u8>]| {
        open_within(&file_of(bags, SECRET), &secret(SECRET), Bounds::FILE).unwrap_err()
    };
    let crl = bag(
        CRL_BAG,
        &OctetString::new([5; 3]).unwrap().to_der().unwrap(),
    );
    let sdsi_value = der::asn1::Ia5String::new("sdsi").unwrap().to_der().unwrap();
    let sdsi = bag(
        CERT_BAG,
        &tlv(
            0x30,
            &[SDSI_CERTIFICATE.to_der().unwrap(), tlv(0xA0, &sdsi_value)].concat(),
        ),
    );
    let (l, x) = (
        certificate(&issued("l", "i", 1)),
        certificate(&issued("x", "y", 2)),
    );
    // Rule 11 before rule 9: the bag after the two keys.
    assert_eq!(
        judged(&[key(), key(), crl]),
        Unopened::BagType { kind: CRL_BAG }
    );
    assert_eq!(
        judged(&[key(), key(), sdsi]),
        Unopened::CertificateType {
            kind: SDSI_CERTIFICATE
        }
    );
    // Rule 9 before rule 10.
    assert_eq!(
        judged(&[l.clone(), key(), x.clone(), key()]),
        Unopened::ManyKeys { count: 2 }
    );
    assert_eq!(judged(&[]), Unopened::NoKey);
    // Every certificate reads before the leaf is sought.
    let broken = certificate(&tlv(0x02, &[1]));
    assert!(matches!(
        judged(&[key(), l.clone(), x.clone(), broken]),
        Unopened::CertificateUnreadable { place: 3, .. }
    ));
    // The leaf before the walk.
    assert_eq!(
        judged(&[
            key(),
            l,
            x,
            certificate(&issued("i", "r", 3)),
            certificate(&issued("i", "r", 4)),
        ]),
        Unopened::TwoLeaves {
            first: 1,
            second: 2
        }
    );
}

// ----- A rule each -----

/// A row of the table of rules: the rule, the file that breaks it, its refusal, and the control.
type Row = (&'static str, Vec<u8>, fn(&Unopened) -> bool, Vec<u8>);

/// Each rule of the reader, with a file that breaks it alone and its refusal, and a file that
/// differs by that one thing and opens. So each row fails without its rule.
#[test]
fn each_rule_refuses_its_file() {
    use super::{OPENSSL3, pbes2, with_plain_bags};
    let with_safes = |extra: usize| {
        let mut edit = Edit::of(OPENSSL3);
        let encrypted = edit.safes[edit.encrypted()].clone();
        edit.safes.extend(std::iter::repeat_n(encrypted, extra));
        edit.write(&terminated(SECRET))
    };
    let with_bags = |count: usize| {
        let mut bags = vec![key()];
        bags.extend(std::iter::repeat_n(certificate(CERT_DER), count));
        file_of(&bags, SECRET)
    };
    let scrypt = Edit::of(OPENSSL3)
        .with_scheme(pbes2(
            super::SCRYPT,
            &[3; 8],
            2048,
            None,
            super::HMAC_SHA256,
            super::AES_256_CBC,
            &[7; 16],
        ))
        .write(&terminated(SECRET));
    let nested = with_plain_bags(
        Edit::of(OPENSSL3),
        &[
            plain_bags(&Edit::of(OPENSSL3)).remove(0),
            bag(SAFE_CONTENTS_BAG, &tlv(0x30, &[])),
        ],
    );
    let crl = bag(
        CRL_BAG,
        &OctetString::new([5; 3]).unwrap().to_der().unwrap(),
    );
    let one = certificate(CERT_DER);
    let rows: Vec<Row> = vec![
        (
            "1 BER",
            testdata!("openssl3-ber.p12").to_vec(),
            |r| *r == Unopened::Ber,
            OPENSSL3.to_vec(),
        ),
        (
            "2 a MAC",
            testdata!("openssl3-nomac.p12").to_vec(),
            |r| *r == Unopened::NoMac,
            OPENSSL3.to_vec(),
        ),
        (
            "3 the salt of the MAC",
            testdata!("openssl3-salt-65.p12").to_vec(),
            |r| matches!(r, Unopened::Salt { length: 65 }),
            testdata!("openssl3-iter-100000.p12").to_vec(),
        ),
        (
            "4 four safes",
            with_safes(3),
            |r| matches!(r, Unopened::TooManySafes { count: 5 }),
            with_safes(2),
        ),
        (
            "4b no safe in a safe",
            nested,
            |r| *r == Unopened::NestedSafe,
            with_plain_bags(Edit::of(OPENSSL3), &plain_bags(&Edit::of(OPENSSL3))),
        ),
        (
            "5 the schemes",
            scrypt,
            |r| matches!(r, Unopened::Scheme { .. }),
            OPENSSL3.to_vec(),
        ),
        (
            "6 sixteen bags",
            with_bags(16),
            |r| *r == Unopened::TooManyBags,
            with_bags(15),
        ),
        (
            "7 the iterations of a KDF",
            testdata!("openssl3-iter-100001.p12").to_vec(),
            |r| {
                matches!(
                    r,
                    Unopened::Iterations {
                        iterations: 100_001,
                        ..
                    }
                )
            },
            testdata!("openssl3-iter-100000.p12").to_vec(),
        ),
        (
            "7 the budget",
            testdata!("openssl3-legacy-iter-100000.p12").to_vec(),
            |r| matches!(r, Unopened::OverBudget { .. }),
            testdata!("openssl3-legacy.p12").to_vec(),
        ),
        (
            "8 no key under RC2",
            testdata!("openssl3-key-rc2.p12").to_vec(),
            |r| *r == Unopened::KeyUnderRc2,
            testdata!("openssl3-legacy.p12").to_vec(),
        ),
        (
            "9 one key",
            file_of(&[key(), key(), one.clone()], SECRET),
            |r| matches!(r, Unopened::ManyKeys { count: 2 }),
            file_of(&[key(), one.clone()], SECRET),
        ),
        (
            "10 one leaf",
            file_of(
                &[
                    key(),
                    certificate(&issued("l", "i", 1)),
                    certificate(&issued("x", "y", 2)),
                ],
                SECRET,
            ),
            |r| matches!(r, Unopened::TwoLeaves { .. }),
            file_of(
                &[
                    key(),
                    certificate(&issued("l", "i", 1)),
                    certificate(&issued("i", "y", 2)),
                ],
                SECRET,
            ),
        ),
        (
            "11 keys and certificates alone",
            file_of(&[key(), one.clone(), crl], SECRET),
            |r| matches!(r, Unopened::BagType { .. }),
            file_of(&[key(), one], SECRET),
        ),
    ];
    for (rule, broken, refusal, control) in rows {
        let result = open_within(&broken, &secret(SECRET), Bounds::FILE);
        assert!(
            result.as_ref().is_err_and(refusal),
            "rule {rule}: {result:?}"
        );
        let control = open_within(&control, &secret(SECRET), Bounds::FILE);
        assert!(control.is_ok(), "rule {rule}, the control: {control:?}");
    }
}

// ----- A property over generated sets -----

/// One generated certificate: its DER and its two names.
#[derive(Clone)]
struct Made {
    der: Vec<u8>,
    subject: &'static str,
    issuer: &'static str,
}

/// What the rules say of the certificates after the fold: the index of each first copy, the leaves,
/// and the certificates that fit the place after `at`.
struct Rules<'a> {
    made: &'a [Made],
    distinct: Vec<usize>,
}

impl Rules<'_> {
    fn of(made: &[Made]) -> Rules<'_> {
        let distinct = (0..made.len())
            .filter(|&at| !made[..at].iter().any(|earlier| earlier.der == made[at].der))
            .collect();
        Rules { made, distinct }
    }

    fn leaves(&self) -> Vec<usize> {
        self.distinct
            .iter()
            .copied()
            .filter(|&at| {
                !self
                    .distinct
                    .iter()
                    .any(|&other| other != at && self.made[other].issuer == self.made[at].subject)
            })
            .collect()
    }

    fn fits(&self, at: usize) -> Vec<usize> {
        self.distinct
            .iter()
            .copied()
            .filter(|&other| other != at && self.made[other].subject == self.made[at].issuer)
            .collect()
    }

    fn is_root(&self, at: usize) -> bool {
        self.made[at].subject == self.made[at].issuer
    }
}

/// Holds the result of a generated set to the rules: a chain by its links, a refusal by its witness
/// on the walk from the leaf (PB-P-005).
fn holds_the_rules(made: &[Made], result: &Result<Opened, Unopened>) {
    let rules = Rules::of(made);
    let leaves = rules.leaves();
    let place = |at: usize| at + 1;
    match result {
        Ok(opened) => {
            assert_eq!(leaves.len(), 1);
            let chain: Vec<usize> = opened.places().iter().map(|p| p - 1).collect();
            assert_eq!(chain[0], leaves[0]);
            for link in chain.windows(2) {
                assert!(!rules.is_root(link[0]));
                assert_eq!(rules.fits(link[0]), [link[1]]);
            }
            let last = *chain.last().unwrap();
            assert!(rules.is_root(last) || rules.fits(last).is_empty());
            for (link, der) in chain.iter().zip(opened.chain()) {
                assert_eq!(&made[*link].der, der);
            }
            // The chain and the notes part the places.
            let mut every: Vec<usize> = opened.places().to_vec();
            for left in opened.left_out() {
                every.push(left.place());
                match *left {
                    LeftOut::Copy { place, of } => {
                        assert_eq!(made[place - 1].der, made[of - 1].der);
                        assert!(rules.distinct.contains(&(of - 1)) && of < place);
                    }
                    LeftOut::OffChain { place } => {
                        assert!(rules.distinct.contains(&(place - 1)));
                        assert!(!chain.contains(&(place - 1)));
                    }
                }
            }
            every.sort_unstable();
            assert_eq!(every, (1..=made.len()).collect::<Vec<_>>());
        }
        Err(Unopened::NoLeaf) => assert!(leaves.is_empty()),
        Err(Unopened::TwoLeaves { first, second }) => {
            assert!(leaves.len() >= 2);
            assert_eq!((*first, *second), (place(leaves[0]), place(leaves[1])));
        }
        Err(refusal @ (Unopened::OnePlace { .. } | Unopened::Cycle { .. })) => {
            assert_eq!(leaves.len(), 1);
            // The walk from the leaf by the rules, each step its one fit, up to the witness.
            let mut walk = vec![leaves[0]];
            loop {
                let at = *walk.last().unwrap();
                assert!(!rules.is_root(at), "{refusal:?} after a root");
                let fits = rules.fits(at);
                if let Unopened::OnePlace {
                    issued,
                    first,
                    second,
                } = *refusal
                    && fits.len() >= 2
                {
                    assert_eq!(
                        (issued, first, second),
                        (place(at), place(fits[0]), place(fits[1]))
                    );
                    break;
                }
                assert_eq!(fits.len(), 1, "{refusal:?}: the walk ends at {}", place(at));
                if walk.contains(&fits[0]) {
                    assert_eq!(*refusal, Unopened::Cycle { at: place(fits[0]) });
                    break;
                }
                walk.push(fits[0]);
            }
        }
        Err(other) => panic!("{other:?}"),
    }
}

/// Sets of 1 to 8 certificates of four names, with copies, behind a valid MAC, a fixed seed. Each
/// result holds the rules, and the same set in another order gives the same chain or the same
/// kind of refusal.
#[test]
fn generated_sets_of_certificates_order_by_the_rules() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x7ad0_c4a1);
    const NAMES: [&str; 4] = ["a", "b", "c", "d"];
    let mut outcomes = std::collections::BTreeMap::<&str, usize>::new();
    for round in 0..2000u32 {
        let count = rng.random_range(1..=8);
        let mut made: Vec<Made> = Vec::new();
        for at in 0..count {
            if at > 0 && rng.random_bool(0.15) {
                let copy = made[rng.random_range(0..at)].clone();
                made.push(copy);
                continue;
            }
            let (subject, issuer) = (NAMES[rng.random_range(0..4)], NAMES[rng.random_range(0..4)]);
            let serial = [round.to_be_bytes().as_slice(), &[at as u8]].concat();
            made.push(Made {
                der: issued_with(
                    &cn(subject),
                    &cn(issuer),
                    &[&[0x01], serial.as_slice()].concat(),
                ),
                subject,
                issuer,
            });
        }
        let ders: Vec<Vec<u8>> = made.iter().map(|m| m.der.clone()).collect();
        let result = opens(&ders);
        holds_the_rules(&made, &result);
        let mut shuffled = made.clone();
        shuffled.shuffle(&mut rng);
        let ders: Vec<Vec<u8>> = shuffled.iter().map(|m| m.der.clone()).collect();
        let other = opens(&ders);
        holds_the_rules(&shuffled, &other);
        match (&result, &other) {
            (Ok(one), Ok(two)) => assert_eq!(one.chain(), two.chain()),
            (Err(one), Err(two)) => {
                assert_eq!(std::mem::discriminant(one), std::mem::discriminant(two));
            }
            _ => panic!("{result:?} and {other:?}"),
        }
        let outcome = match &result {
            Ok(opened) if opened.chain().len() >= 2 => "a chain of 2 or more",
            Ok(_) => "a chain of 1",
            Err(Unopened::NoLeaf) => "NoLeaf",
            Err(Unopened::TwoLeaves { .. }) => "TwoLeaves",
            Err(Unopened::OnePlace { .. }) => "OnePlace",
            Err(Unopened::Cycle { .. }) => "Cycle",
            Err(other) => panic!("{other:?}"),
        };
        *outcomes.entry(outcome).or_default() += 1;
    }
    // Each refusal of the walk and a chain of 2 or more are met, so each witness check runs.
    for outcome in [
        "a chain of 2 or more",
        "NoLeaf",
        "TwoLeaves",
        "OnePlace",
        "Cycle",
    ] {
        assert!(
            outcomes.get(outcome).is_some_and(|&count| count > 0),
            "{outcome}: {outcomes:?}"
        );
    }
}

/// One file of each refusal of rules 9 to 11, as its bags, for the test of what a refusal says.
pub(super) fn refusing_bags() -> Vec<Vec<Vec<u8>>> {
    let crl = bag(
        CRL_BAG,
        &OctetString::new([5; 3]).unwrap().to_der().unwrap(),
    );
    let sdsi_value = der::asn1::Ia5String::new("sdsi").unwrap().to_der().unwrap();
    let sdsi = bag(
        CERT_BAG,
        &tlv(
            0x30,
            &[SDSI_CERTIFICATE.to_der().unwrap(), tlv(0xA0, &sdsi_value)].concat(),
        ),
    );
    let by = |subject, issuer, serial| certificate(&issued(subject, issuer, serial));
    vec![
        vec![key(), by("a", "a", 1), crl],
        vec![key(), sdsi],
        vec![by("a", "a", 1)],
        vec![key(), key(), by("a", "a", 1)],
        vec![key()],
        vec![key(), by("a", "b", 1), by("b", "a", 2)],
        vec![key(), by("l", "i", 1), by("x", "y", 2)],
        vec![key(), by("l", "i", 1), by("i", "r", 2), by("i", "r", 3)],
        vec![key(), by("l", "a", 1), by("a", "b", 2), by("b", "a", 3)],
        vec![key(), certificate(&tlv(0x02, &[1]))],
    ]
}
