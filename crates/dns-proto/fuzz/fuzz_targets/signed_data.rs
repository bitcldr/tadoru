//! Fuzz the octets that an RRSIG covers: the canonical set, and the signed data of one signature.
//!
//! The first 10 bytes give the length of the signature, Labels, the type, the class and the
//! original TTL. Two names follow, the owner and the signer. The rest is payloads, each behind two
//! length bytes. Checks these properties:
//! - the set is refused exactly where it holds no payload, one with no canonical form, or one whose
//!   canonical form is longer than 65535 octets;
//! - a signature of another type, by a signer that is not the owner or above it, or with a label
//!   count above the owner's or below the signer's, is refused, and the buffer of the caller stays as
//!   it was;
//! - a reader written here reads the output to its end: the bytes the caller had, the fields of the
//!   RRSIG, and one record for each distinct payload, in rising order, at the owner that was signed;
//! - the order of the payloads, a second copy of each, the case of the two names and the signature
//!   itself change nothing.
//!
//! Each run starts with one fixed input, whose payload grows to 65536 octets in canonical form. It
//! is no seed, because a seed of that size makes every input of the fuzzer as long.

#![no_main]

use std::collections::BTreeSet;

use dns_proto::{Algorithm, CanonicalSet, Class, Name, ProtoError, RData, RecordType, Rrsig};
use libfuzzer_sys::fuzz_target;

/// What the caller's buffer holds before the write.
const BEFORE: &[u8] = b"before";

fuzz_target!(
    init: { judge(&too_long()) },
    |data: &[u8]| { judge(data) }
);

/// A SIG record of 65535 octets whose signer is a pointer to the name `a` in its first octets. The
/// canonical form has the name in full, which is one octet longer than the pointer.
fn too_long() -> Vec<u8> {
    let rtype = RecordType::new(24);
    let mut payload = vec![0; 65535];
    payload[4..7].copy_from_slice(b"\x01a\x00");
    payload[18..20].copy_from_slice(&[0xC0, 4]);
    let rdata = [RData::parse(&payload, rtype, 0..payload.len()).expect("a SIG record")];
    let set = CanonicalSet::new(&Name::root(), Class::IN, rtype, &rdata).map(|_| ());
    assert_eq!(set, Err(ProtoError::RdataTooLong { len: 65536 }));

    let mut input = vec![0, 0, 0, 24, 0, 1, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF];
    input.extend(payload);
    input
}

fn judge(data: &[u8]) {
    let Some((&control, rest)) = data.split_first_chunk::<10>() else {
        return;
    };
    let [signature_len, labels, t0, t1, c0, c1, ttl @ ..] = control;
    let rtype = RecordType::new(u16::from_be_bytes([t0, t1]));
    let class = Class::new(u16::from_be_bytes([c0, c1]));
    let original_ttl = u32::from_be_bytes(ttl);
    let Ok((owner, at)) = Name::parse(rest, 0) else {
        return;
    };
    let Ok((signer, at)) = Name::parse(rest, at) else {
        return;
    };
    let rdata = payloads(&rest[at..], rtype);

    // What the set must hold, or that it must be refused.
    let mut wanted = Some(BTreeSet::new());
    for payload in &rdata {
        let mut bytes = Vec::new();
        match payload.write_canonical(&mut bytes) {
            Ok(()) if bytes.len() <= 65535 => {
                if let Some(wanted) = &mut wanted {
                    wanted.insert(bytes);
                }
            }
            _ => wanted = None,
        }
    }
    let (set, wanted) = match (CanonicalSet::new(&owner, class, rtype, &rdata), wanted) {
        (Err(error), wanted) => {
            let empty = matches!(error, ProtoError::EmptySet { .. });
            assert_eq!(empty, rdata.is_empty(), "the reason of the refusal");
            assert!(empty || wanted.is_none(), "a good set is refused: {error}");
            return;
        }
        (Ok(_), None) => panic!("a payload with no signed form is in a set"),
        (Ok(set), Some(wanted)) => (set, wanted),
    };
    assert!(!wanted.is_empty(), "an empty set is accepted");

    let rrsig = |covered: RecordType, signer: &Name<'_>, fill: u8| {
        Rrsig::new(
            covered,
            Algorithm::ED25519,
            labels,
            original_ttl,
            0x0102_0304,
            0x0506_0708,
            0x090A,
            signer.clone().into_owned(),
            vec![fill; usize::from(signature_len)],
        )
    };
    let mut out = BEFORE.to_vec();

    let other = RecordType::new(rtype.value() ^ 1);
    assert!(
        set.write_signed_data(&rrsig(other, &signer, 0xEE), &mut out)
            .is_err(),
        "a signature of another type is written"
    );
    assert_eq!(out, BEFORE, "a refusal changed the buffer");

    let written = set.write_signed_data(&rrsig(rtype, &signer, 0xEE), &mut out);
    let Some(signed_owner) = signed_owner(&owner, &signer, usize::from(labels)) else {
        assert!(
            written.is_err(),
            "Labels or the signer does not fit the owner"
        );
        assert_eq!(out, BEFORE, "a refusal changed the buffer");
        return;
    };
    assert_eq!(written, Ok(()), "a signature that fits is refused");

    // The reader.
    let mut left = &out[..];
    let mut expect = |bytes: &[u8], what: &str| {
        let (head, tail) = left.split_at_checked(bytes.len()).expect(what);
        assert_eq!(head, bytes, "{what}");
        left = tail;
    };
    expect(BEFORE, "the bytes of the caller");
    expect(&rtype.value().to_be_bytes(), "the type covered");
    expect(&[15, labels], "the algorithm and Labels");
    expect(&original_ttl.to_be_bytes(), "the original TTL");
    expect(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], "the times and the tag");
    expect(&signer.wire().to_ascii_lowercase(), "the signer");
    // A `BTreeSet` of byte strings rises as RFC 4034 section 6.3 orders the payloads.
    for payload in &wanted {
        expect(&signed_owner, "the owner");
        expect(&rtype.value().to_be_bytes(), "the type");
        expect(&class.value().to_be_bytes(), "the class");
        expect(&original_ttl.to_be_bytes(), "the TTL of a record");
        let length = u16::try_from(payload.len()).expect("a length that fits");
        expect(&length.to_be_bytes(), "the length");
        expect(payload, "the payload");
    }
    assert!(left.is_empty(), "bytes after the last record");

    // The same records in the other order, each one twice, with the names in upper case and
    // another signature.
    let twice: Vec<&RData<'_>> = rdata.iter().rev().chain(&rdata).collect();
    let (loud_owner, loud_signer) = (shout(&owner), shout(&signer));
    let again = CanonicalSet::new(&loud_owner, class, rtype, twice).expect("the same set");
    let mut second = BEFORE.to_vec();
    again
        .write_signed_data(&rrsig(rtype, &loud_signer, 0x11), &mut second)
        .expect("the same signature");
    assert_eq!(out, second, "the same set signs other octets");
}

/// The payloads of `bytes` that read as `rtype`, each behind two length bytes.
fn payloads(mut bytes: &[u8], rtype: RecordType) -> Vec<RData<'_>> {
    let mut found = Vec::new();
    while let Some((length, rest)) = bytes.split_first_chunk::<2>() {
        let length = usize::from(u16::from_be_bytes(*length)).min(rest.len());
        let (payload, rest) = rest.split_at(length);
        found.extend(RData::parse(payload, rtype, 0..length));
        bytes = rest;
    }
    found
}

/// The owner that a signature with this signer and this Labels field covers, in lower case, or
/// `None` where they do not fit the owner. It reads the labels from the wire form, and calls none of
/// the name methods that the writer calls.
fn signed_owner(owner: &Name<'_>, signer: &Name<'_>, labels: usize) -> Option<Vec<u8>> {
    let owner = owner.wire().to_ascii_lowercase();
    let signer = signer.wire().to_ascii_lowercase();
    let (starts, zone) = (starts(&owner), starts(&signer));
    if !starts.iter().any(|&at| owner[at..] == signer) {
        return None;
    }
    // The root byte is the last start of each name, and no label.
    let count = starts.len() - 1 - usize::from(owner.starts_with(b"\x01*"));
    if labels > count || labels < zone.len() - 1 {
        return None;
    }
    if labels == count {
        return Some(owner);
    }
    let suffix = &owner[starts[starts.len() - 1 - labels]..];
    Some([b"\x01*", suffix].concat())
}

/// Where each label of a name in wire form starts, and its root byte.
fn starts(wire: &[u8]) -> Vec<usize> {
    let mut starts = vec![0];
    let mut at = 0;
    while wire[at] != 0 {
        at += 1 + usize::from(wire[at]);
        starts.push(at);
    }
    starts
}

/// The name in upper case. A length byte is 63 at most, so it stays as it is.
fn shout(name: &Name<'_>) -> Name<'static> {
    let wire = name.wire().to_ascii_uppercase();
    let (name, _) = Name::parse(&wire, 0).expect("the same name in upper case");
    name.into_owned()
}
