//! What the tests and the benchmark share: the RSA test keys of `fixtures/keys.txt`, the keys and
//! the signed octets of the RFC examples, and a check of a signature that uses ring and no code of
//! the crate.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use signer::{KeyError, KeyRole, Pkcs8, SigningAlgorithm, SigningKey};
use zeroize::Zeroizing;

const FIXTURE: &str = include_str!("../fixtures/keys.txt");

/// What the signature of each RSA test key covers.
pub const MESSAGE: &[u8] = b"the octets of one signed set";

/// The A record of RFC 6605 section 6.1, as its RRSIG covers it, written by hand from the RFC.
pub const RFC_6605_OCTETS: &str = "00010d0300000e104c88b1374c63c737d960\
    076578616d706c65036e657400\
    03777777076578616d706c65036e6574000001000100000e100004c0000201";

/// The private key of RFC 6605 section 6.1, then its DNSKEY key, in base64.
pub const RFC_6605_PRIVATE: &str = "GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=";
pub const RFC_6605_PUBLIC: &str =
    "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==";

/// The first private key of RFC 8080 section 6.1, in base64.
pub const RFC_8080_PRIVATE: &str = "ODIyNjAzODQ2MjgwODAxMjI2NDUxOTAyMDQxNDIyNjI=";

/// One line of `keys.txt`. The last four are empty for a key that the crate refuses.
pub struct RsaKey {
    pub pkcs8: Vec<u8>,
    /// The whole DNSKEY data, with the flags 257.
    pub dnskey: Vec<u8>,
    pub tag: u16,
    /// The SHA-256 digest of a DS for `example.net.`.
    pub ds: Vec<u8>,
    pub signature: Vec<u8>,
}

pub fn rsa_key(name: &str) -> RsaKey {
    let line = FIXTURE
        .lines()
        .find(|line| line.split(' ').next() == Some(name))
        .unwrap_or_else(|| panic!("keys.txt has no key {name}"));
    let fields: Vec<&str> = line.split(' ').collect();
    let read = |at: usize| match fields[at] {
        "-" => Vec::new(),
        text => hex(text),
    };
    RsaKey {
        pkcs8: read(1),
        dnskey: read(2),
        tag: fields[3].parse().unwrap_or_default(),
        ds: read(4),
        signature: read(5),
    }
}

pub fn load(
    algorithm: SigningAlgorithm,
    role: KeyRole,
    octets: &[u8],
) -> Result<SigningKey, KeyError> {
    SigningKey::from_pkcs8(
        algorithm,
        role,
        &Pkcs8::new(Zeroizing::new(octets.to_vec())),
    )
}

/// The PKCS #8 file of a P-256 key, version 1 with the public key inside (RFC 5915, RFC 5958).
pub fn p256_pkcs8(private: &[u8], public: &[u8]) -> Vec<u8> {
    let mut file = hex("308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420");
    file.extend_from_slice(private);
    file.extend(hex("a14403420004"));
    file.extend_from_slice(public);
    file
}

/// The PKCS #8 file of an Ed25519 key, version 1, as openssl writes it (RFC 8410 section 7).
pub fn ed25519_pkcs8(private: &[u8]) -> Vec<u8> {
    let mut file = hex("302e020100300506032b657004220420");
    file.extend_from_slice(private);
    file
}

/// Whether `signed` is the signature over `octets` by the public key `dnskey`, the Public Key field
/// of a DNSKEY.
pub fn holds(algorithm: SigningAlgorithm, dnskey: &[u8], octets: &[u8], signed: &[u8]) -> bool {
    let unparsed = |algorithm: &'static dyn VerificationAlgorithm, key: &[u8]| {
        UnparsedPublicKey::new(algorithm, key)
            .verify(octets, signed)
            .is_ok()
    };
    match algorithm {
        SigningAlgorithm::RsaSha256 => {
            let (e, n) = dnskey[1..].split_at(usize::from(dnskey[0]));
            signature::RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, octets, signed)
                .is_ok()
        }
        SigningAlgorithm::EcdsaP256Sha256 => unparsed(
            &signature::ECDSA_P256_SHA256_FIXED,
            &[&[0x04], dnskey].concat(),
        ),
        SigningAlgorithm::Ed25519 => unparsed(&signature::ED25519, dnskey),
    }
}

pub fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u32> = text
        .chars()
        .map(|digit| digit.to_digit(16).unwrap())
        .collect();
    assert!(digits.len().is_multiple_of(2), "whole octets");
    digits
        .chunks(2)
        .map(|pair| (pair[0] * 16 + pair[1]) as u8)
        .collect()
}

pub fn base64(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0u32;
    let mut held = 0;
    let mut out = Vec::new();
    for digit in text.bytes().filter(|digit| *digit != b'=') {
        let value = ALPHABET.iter().position(|known| *known == digit).unwrap();
        bits = bits << 6 | value as u32;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
        }
    }
    out
}
