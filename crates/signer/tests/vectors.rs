//! The published examples, and signatures of openssl: RFC 6605 section 6.1, RFC 8080 section 6.1
//! with erratum 4935, and the RSA keys of `fixtures/keys.txt`. Each expected value is from an RFC,
//! from openssl or from the script beside the keys, and none is from the crate.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use dns_proto::{Algorithm, DigestType, Name};
use signer::{DsError, KeyRole, NewKeyAlgorithm, SigningAlgorithm, SigningKey};
use support::{base64, ed25519_pkcs8, hex, holds, load, p256_pkcs8, rsa_key};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// Asserts the DNSKEY, its tag and its DS.
fn publishes(key: &SigningKey, flags: u16, number: u8, public: &[u8], tag: u16, ds: (&str, &[u8])) {
    let dnskey = key.dnskey();
    assert_eq!(dnskey.flags().value(), flags);
    assert_eq!(dnskey.protocol(), 3);
    assert_eq!(dnskey.algorithm(), Algorithm::new(number));
    assert_eq!(dnskey.public_key(), public);
    assert_eq!(dnskey.key_tag(), tag);
    let made = key.ds(&name(ds.0)).unwrap();
    assert_eq!(made.key_tag(), tag);
    assert_eq!(made.algorithm(), Algorithm::new(number));
    assert_eq!(made.digest_type(), DigestType::new(2));
    assert_eq!(made.digest(), ds.1);
}

/// RFC 6605 section 6.1. A signature of P-256 has a random part, so ours is checked with the public
/// key of the RFC. Break: sign in the ASN.1 form, or keep the 0x04 of the public key.
#[test]
fn a_p256_key_gives_the_records_of_rfc_6605() {
    let public = base64(support::RFC_6605_PUBLIC);
    let file = p256_pkcs8(&base64(support::RFC_6605_PRIVATE), &public);
    let algorithm = SigningAlgorithm::EcdsaP256Sha256;
    let key = load(algorithm, KeyRole::Ksk, &file).unwrap();
    let ds = hex("b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17");
    publishes(&key, 257, 13, &public, 55648, ("example.net", &ds));

    let octets = hex(support::RFC_6605_OCTETS);
    let printed = base64(
        "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
    );
    assert!(
        holds(algorithm, &public, &octets, &printed),
        "the octets are those of the RFC"
    );
    let signed = key.sign(&octets).unwrap();
    assert_eq!(signed.len(), 64);
    assert!(holds(algorithm, &public, &octets, &signed));
}

/// RFC 8080 section 6.1. The signatures are those of erratum 4935, with 2 labels, because the
/// printed ones cover 3.
#[test]
fn both_ed25519_keys_give_the_records_of_rfc_8080() {
    let cases = [
        (
            support::RFC_8080_PRIVATE,
            "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
            3613,
            "0e1d",
            "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b",
            "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==",
        ),
        (
            "DSSF3o0s0f+ElWzj9E/Osxw8hLpk55chkmx0LYN5WiY=",
            "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=",
            35217,
            "8991",
            "401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c",
            "zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg==",
        ),
    ];
    for (private, public, tag, tag_octets, ds, signature) in cases {
        let file = ed25519_pkcs8(&base64(private));
        let key = load(SigningAlgorithm::Ed25519, KeyRole::Ksk, &file).unwrap();
        publishes(
            &key,
            257,
            15,
            &base64(public),
            tag,
            ("example.com", &hex(ds)),
        );
        let octets = hex(&format!(
            "000f0f0200000e1055d4fc6055b94ce0{tag_octets}076578616d706c6503636f6d00\
             076578616d706c6503636f6d00000f000100000e100014\
             000a046d61696c076578616d706c6503636f6d00"
        ));
        assert_eq!(key.sign(&octets).unwrap(), base64(signature));
    }
}

/// The signature of PKCS #1 v1.5 has no random part, so it is that of openssl, octet for octet. The
/// last key has an exponent of five octets. Break: leave out the length of the exponent, or put a
/// zero octet before the modulus.
#[test]
fn an_rsa_key_signs_as_openssl_and_gives_the_records_of_rfc_3110() {
    for (name, octets, exponent) in [
        ("rsa-2048", 256, "03010001"),
        ("rsa-3072", 384, "03010001"),
        ("rsa-4096", 512, "03010001"),
        ("rsa-2048-e33", 256, "0501ffffffff"),
    ] {
        let expected = rsa_key(name);
        let key = load(SigningAlgorithm::RsaSha256, KeyRole::Ksk, &expected.pkcs8).unwrap();
        let exponent = hex(exponent);
        let public = &expected.dnskey[4..];
        assert!(public.starts_with(&exponent), "{name}");
        assert_eq!(public.len(), exponent.len() + octets, "{name}");
        let ds = ("example.net", &expected.ds[..]);
        publishes(&key, 257, 8, public, expected.tag, ds);
        assert_eq!(
            key.sign(support::MESSAGE).unwrap(),
            expected.signature,
            "{name}"
        );
    }
}

/// The digest of a DS covers the owner in lowercase (RFC 4034 section 5.1.4). Break: hash the name
/// as it is written.
#[test]
fn the_ds_of_an_apex_in_mixed_case_is_that_of_the_name_in_lowercase() {
    let expected = rsa_key("rsa-2048");
    let key = load(SigningAlgorithm::RsaSha256, KeyRole::Ksk, &expected.pkcs8).unwrap();
    assert_eq!(key.ds(&name("eXample.NET")).unwrap().digest(), expected.ds);
    assert_ne!(key.ds(&name("example.org")).unwrap().digest(), expected.ds);
}

/// Break: no look at the role.
#[test]
fn a_zsk_gives_no_ds() {
    let expected = rsa_key("rsa-2048");
    let apex = name("example.net");
    for (role, ds) in [
        (KeyRole::Zsk, Err(DsError::ZoneSigningKey)),
        (KeyRole::Ksk, Ok(&expected.ds)),
        (KeyRole::Csk, Ok(&expected.ds)),
    ] {
        let key = load(SigningAlgorithm::RsaSha256, role, &expected.pkcs8).unwrap();
        let given = key.ds(&apex).map(|given| given.digest().to_vec());
        assert_eq!(given.as_ref(), ds.as_ref().copied(), "{role:?}");
    }
    assert_eq!(
        DsError::ZoneSigningKey.to_string(),
        "a zone signing key has no DS"
    );
}

/// Break: give the CSK the flags of a ZSK.
#[test]
fn the_role_decides_the_flags_and_the_tag() {
    let file = ed25519_pkcs8(&base64(support::RFC_8080_PRIVATE));
    // The Secure Entry Point bit is worth 1 in the sum of the key tag.
    for (role, flags, tag) in [
        (KeyRole::Zsk, 256, 3612),
        (KeyRole::Ksk, 257, 3613),
        (KeyRole::Csk, 257, 3613),
    ] {
        let key = load(SigningAlgorithm::Ed25519, role, &file).unwrap();
        assert_eq!(key.role(), role);
        assert_eq!(key.dnskey().flags().value(), flags);
        assert_eq!(key.dnskey().key_tag(), tag);
    }
}

/// A new key signs, its stored form reads back as the same key, and a second one is another key.
#[test]
fn a_new_key_signs_and_reads_back() {
    for (new, algorithm, number) in [
        (
            NewKeyAlgorithm::EcdsaP256Sha256,
            SigningAlgorithm::EcdsaP256Sha256,
            13,
        ),
        (NewKeyAlgorithm::Ed25519, SigningAlgorithm::Ed25519, 15),
    ] {
        let (key, stored) = SigningKey::generate(new, KeyRole::Csk).unwrap();
        assert_eq!(key.algorithm(), algorithm);
        assert_eq!(key.dnskey().algorithm(), Algorithm::new(number));
        let read = SigningKey::from_pkcs8(algorithm, KeyRole::Csk, &stored).unwrap();
        assert_eq!(read.dnskey(), key.dnskey());
        let public = key.dnskey().public_key();
        let signed = read.sign(support::MESSAGE).unwrap();
        assert!(holds(algorithm, public, support::MESSAGE, &signed));
        let (other, _) = SigningKey::generate(new, KeyRole::Csk).unwrap();
        assert_ne!(other.dnskey(), key.dnskey());
    }
}

/// A signature holds at the block sizes of the hashes and past 65535 octets. One changed bit of the
/// input makes it bad.
#[test]
fn a_signature_holds_for_each_length_and_for_no_other_octets() {
    let public = base64(support::RFC_6605_PUBLIC);
    let p256 = p256_pkcs8(&base64(support::RFC_6605_PRIVATE), &public);
    let ed25519 = ed25519_pkcs8(&base64(support::RFC_8080_PRIVATE));
    for (algorithm, file) in [
        (SigningAlgorithm::RsaSha256, rsa_key("rsa-2048").pkcs8),
        (SigningAlgorithm::EcdsaP256Sha256, p256),
        (SigningAlgorithm::Ed25519, ed25519),
    ] {
        let key = load(algorithm, KeyRole::Zsk, &file).unwrap();
        let public = key.dnskey().public_key();
        for length in [
            0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 65_535, 65_536, 70_000,
        ] {
            let mut octets = vec![0xA5; length];
            let signed = key.sign(&octets).unwrap();
            assert!(
                holds(algorithm, public, &octets, &signed),
                "{key:?} over {length}"
            );
            if let Some(last) = octets.last_mut() {
                *last ^= 1;
                assert!(
                    !holds(algorithm, public, &octets, &signed),
                    "{key:?} over {length}"
                );
            }
        }
    }
}
