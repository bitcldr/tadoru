//! The one file that calls the crypto library: keys, signatures and digests.
//!
//! ring checks every algorithm this server supports. Nothing else in the crate names it,
//! and a test holds that. So a change of crypto library is a change of this file.

use dns_proto::{Algorithm, DigestType};
use ring::{digest as hash, signature};

use crate::keys::{Support, Unusable};

/// A public key in the form the crypto call takes. An enum, because the set of algorithms is closed
/// here and each needs its own bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PublicKey {
    Rsa {
        hash: RsaHash,
        modulus: Box<[u8]>,
        exponent: Box<[u8]>,
    },
    /// 0x04, then x, then y: the uncompressed point ring reads.
    EcdsaP256(Box<[u8; 65]>),
    EcdsaP384(Box<[u8; 97]>),
    Ed25519([u8; 32]),
}

/// The hash inside an RSA signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RsaHash {
    Sha1,
    Sha256,
    Sha512,
}

/// The fewest and the most bits of an RSA modulus this server takes: RFC 5702 section 2 at the top,
/// and at the bottom 1024 bits, the least that the RSA verifiers of ring take.
const RSA_BITS: core::ops::RangeInclusive<usize> = 1024..=4096;

/// The largest RSA exponent ring takes, 2 to the power 33 less one.
const RSA_EXPONENT_MAX: u64 = (1 << 33) - 1;

impl PublicKey {
    /// Read the key of one DNSKEY record, by the format of its algorithm.
    ///
    /// An algorithm `support` does not take is `Unusable::Algorithm`, or `Unusable::Sha1` for
    /// algorithms 5 and 7, whatever the bytes are. Whether an ECDSA point is on its curve is ring's
    /// test, in the crypto call.
    pub(crate) fn read(
        algorithm: Algorithm,
        key: &[u8],
        support: Support,
    ) -> Result<Self, Unusable> {
        if !support.algorithm(algorithm) {
            return Err(match algorithm {
                Algorithm::RSASHA1 | Algorithm::RSASHA1_NSEC3_SHA1 => Unusable::Sha1,
                other => Unusable::Algorithm(other),
            });
        }
        match algorithm {
            Algorithm::RSASHA1 | Algorithm::RSASHA1_NSEC3_SHA1 => rsa(RsaHash::Sha1, key),
            Algorithm::RSASHA256 => rsa(RsaHash::Sha256, key),
            Algorithm::RSASHA512 => rsa(RsaHash::Sha512, key),
            Algorithm::ECDSAP256SHA256 => Ok(Self::EcdsaP256(Box::new(point(key)?))),
            Algorithm::ECDSAP384SHA384 => Ok(Self::EcdsaP384(Box::new(point(key)?))),
            Algorithm::ED25519 => key
                .try_into()
                .map(Self::Ed25519)
                .map_err(|_| Unusable::Malformed),
            other => Err(Unusable::Algorithm(other)),
        }
    }

    /// Whether `signature` is this key's signature over `data`.
    ///
    /// The length is tested first: the modulus length for RSA, 64 or 96 bytes for ECDSA, 64 for
    /// Ed25519. A wrong length fails with no crypto call. ring's errors carry no detail, so the
    /// answer is a `bool`.
    pub(crate) fn verify(&self, data: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.signature_len() {
            return false;
        }
        match self {
            Self::Rsa {
                hash,
                modulus,
                exponent,
            } => {
                let parameters = match hash {
                    RsaHash::Sha1 => &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                    RsaHash::Sha256 => &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                    RsaHash::Sha512 => &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                };
                let components = signature::RsaPublicKeyComponents {
                    n: &modulus[..],
                    e: &exponent[..],
                };
                components.verify(parameters, data, signature).is_ok()
            }
            Self::EcdsaP256(point) => {
                let key = signature::UnparsedPublicKey::new(
                    &signature::ECDSA_P256_SHA256_FIXED,
                    &point[..],
                );
                key.verify(data, signature).is_ok()
            }
            Self::EcdsaP384(point) => {
                let key = signature::UnparsedPublicKey::new(
                    &signature::ECDSA_P384_SHA384_FIXED,
                    &point[..],
                );
                key.verify(data, signature).is_ok()
            }
            Self::Ed25519(key) => {
                let key = signature::UnparsedPublicKey::new(&signature::ED25519, &key[..]);
                key.verify(data, signature).is_ok()
            }
        }
    }

    /// The only length a signature of this key can have. A caller tests it before it reserves a
    /// crypto call, so a signature of the wrong length costs nothing.
    pub(crate) fn signature_len(&self) -> usize {
        match self {
            Self::Rsa { modulus, .. } => modulus.len(),
            Self::EcdsaP256(_) => 64,
            Self::EcdsaP384(_) => 96,
            Self::Ed25519(_) => 64,
        }
    }
}

/// An RSA key by RFC 3110 section 2: the exponent length, the exponent, then the modulus.
///
/// The length is one byte for an exponent of 1 to 255 bytes, and a zero byte then two more for a
/// longer one. The three-byte form with a length under 256 is not a form RFC 3110 allows. A leading
/// zero byte in the exponent or the modulus is forbidden. Each is `Malformed`. So is an exponent
/// ring refuses, which is one under 3, one that is even, or one past [`RSA_EXPONENT_MAX`]: refused
/// here, such a key spends no crypto call. A modulus outside [`RSA_BITS`] is `KeySize`, with its size.
fn rsa(hash: RsaHash, key: &[u8]) -> Result<PublicKey, Unusable> {
    let (length, rest) = match key {
        [0, high, low, rest @ ..] => match usize::from(u16::from_be_bytes([*high, *low])) {
            long if long > 255 => (long, rest),
            _ => return Err(Unusable::Malformed),
        },
        [length, rest @ ..] if *length != 0 => (usize::from(*length), rest),
        _ => return Err(Unusable::Malformed),
    };
    if rest.len() < length {
        return Err(Unusable::Malformed);
    }
    let (exponent, modulus) = rest.split_at(length);
    let leading_zero = |bytes: &[u8]| bytes.first().is_none_or(|first| *first == 0);
    if leading_zero(exponent) || leading_zero(modulus) {
        return Err(Unusable::Malformed);
    }
    let value = exponent.iter().try_fold(0u64, |value, byte| {
        value.checked_mul(256)?.checked_add(u64::from(*byte))
    });
    if value.is_none_or(|value| value < 3 || value % 2 == 0 || value > RSA_EXPONENT_MAX) {
        return Err(Unusable::Malformed);
    }
    let bits = modulus.len() * 8 - modulus[0].leading_zeros() as usize;
    if !RSA_BITS.contains(&bits) {
        return Err(Unusable::KeySize(u32::try_from(bits).unwrap_or(u32::MAX)));
    }
    Ok(PublicKey::Rsa {
        hash,
        modulus: modulus.into(),
        exponent: exponent.into(),
    })
}

/// An ECDSA key by RFC 6605 section 4: `x` then `y`, which ring reads after a `0x04` byte.
fn point<const WITH_TAG: usize>(key: &[u8]) -> Result<[u8; WITH_TAG], Unusable> {
    if key.len() + 1 != WITH_TAG {
        return Err(Unusable::Malformed);
    }
    let mut point = [0u8; WITH_TAG];
    point[0] = 0x04;
    point[1..].copy_from_slice(key);
    Ok(point)
}

/// A digest, of a length its type decides.
#[derive(Debug)]
pub(crate) struct Digest(hash::Digest);

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

/// The crypto provider of the TLS clients of the encrypted upstreams: `ring`, which the server
/// uses. Named here rather than taken from the process, because a provider another crate installed
/// is not the one that the server uses, and this file is the one that names `ring`.
pub(crate) fn tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}

/// The digest of `data` by the hash of a DS digest type, or `None` for a type this server does not
/// compute: SHA-1, SHA-256 and SHA-384 alone.
pub(crate) fn digest(digest_type: DigestType, data: &[u8]) -> Option<Digest> {
    let algorithm = match digest_type {
        DigestType::SHA1 => &hash::SHA1_FOR_LEGACY_USE_ONLY,
        DigestType::SHA256 => &hash::SHA256,
        DigestType::SHA384 => &hash::SHA384,
        _ => return None,
    };
    Some(Digest(hash::digest(algorithm, data)))
}

/// A signer for the tests of the other files, which must not name ring themselves. The
/// `test-signing` feature lends it to the tests of other crates, through `resolver::testing`.
#[cfg(any(test, feature = "test-signing"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod testing {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    /// An Ed25519 key made for one test.
    pub(crate) struct Signer(Ed25519KeyPair);

    impl Signer {
        pub(crate) fn new() -> Self {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            Self(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap())
        }

        /// The public key as a DNSKEY record holds it.
        pub(crate) fn public_key(&self) -> Vec<u8> {
            self.0.public_key().as_ref().to_vec()
        }

        pub(crate) fn sign(&self, data: &[u8]) -> Vec<u8> {
            self.0.sign(data).as_ref().to_vec()
        }
    }
    /// Base64 back to bytes, for the keys and signatures the RFC examples print that way.
    #[cfg(test)]
    pub(crate) fn base64(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let digits: Vec<u32> = text
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=')
            .map(|byte| ALPHABET.iter().position(|a| *a == byte).unwrap() as u32)
            .collect();
        let mut out = Vec::new();
        for chunk in digits.chunks(4) {
            let word = chunk
                .iter()
                .enumerate()
                .fold(0u32, |word, (at, digit)| word | digit << (18 - 6 * at));
            for at in 0..chunk.len() - 1 {
                out.push((word >> (16 - 8 * at)) as u8);
            }
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::keys::Sha1;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair};

    const DATA: &[u8] = b"the signed data of one record set";

    /// A key this test makes, and its signature over [`DATA`], in DNSSEC form.
    fn signed_by(algorithm: Algorithm) -> (Vec<u8>, Vec<u8>) {
        let random = SystemRandom::new();
        match algorithm {
            Algorithm::ED25519 => {
                let pkcs8 = Ed25519KeyPair::generate_pkcs8(&random).unwrap();
                let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
                (
                    pair.public_key().as_ref().to_vec(),
                    pair.sign(DATA).as_ref().to_vec(),
                )
            }
            _ => {
                let signing = match algorithm {
                    Algorithm::ECDSAP256SHA256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    _ => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                };
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(signing, &random).unwrap();
                let pair = EcdsaKeyPair::from_pkcs8(signing, pkcs8.as_ref(), &random).unwrap();
                // ring gives the point with its 0x04 byte, and DNSSEC leaves the byte out.
                let key = pair.public_key().as_ref()[1..].to_vec();
                (key, pair.sign(&random, DATA).unwrap().as_ref().to_vec())
            }
        }
    }

    /// A signature by each elliptic algorithm verifies, and fails with one bit flipped in the
    /// signature, in the data or in the key.
    #[test]
    fn each_elliptic_signature_verifies_and_one_bit_breaks_it() {
        for algorithm in [
            Algorithm::ECDSAP256SHA256,
            Algorithm::ECDSAP384SHA384,
            Algorithm::ED25519,
        ] {
            let (key, sig) = signed_by(algorithm);
            let public = PublicKey::read(algorithm, &key, Support::default()).unwrap();
            assert!(public.verify(DATA, &sig), "{algorithm}");

            let mut flipped = sig.clone();
            flipped[10] ^= 1;
            assert!(!public.verify(DATA, &flipped), "{algorithm}: the signature");
            let mut data = DATA.to_vec();
            data[0] ^= 1;
            assert!(!public.verify(&data, &sig), "{algorithm}: the data");
            let mut other = key.clone();
            other[5] ^= 1;
            if let Ok(other) = PublicKey::read(algorithm, &other, Support::default()) {
                assert!(!other.verify(DATA, &sig), "{algorithm}: the key");
            }
        }
    }

    /// A signature of the wrong length fails before any crypto call.
    #[test]
    fn a_wrong_length_fails() {
        let (key, sig) = signed_by(Algorithm::ECDSAP256SHA256);
        let public = PublicKey::read(Algorithm::ECDSAP256SHA256, &key, Support::default()).unwrap();
        assert!(!public.verify(DATA, &sig[..63]));
        assert!(!public.verify(DATA, &[sig.clone(), vec![0]].concat()));
        assert!(!public.verify(DATA, &[]));
    }

    /// The elliptic keys have one length each.
    #[test]
    fn an_elliptic_key_of_the_wrong_length_is_malformed() {
        let support = Support::default();
        for (algorithm, length) in [
            (Algorithm::ECDSAP256SHA256, 64),
            (Algorithm::ECDSAP384SHA384, 96),
            (Algorithm::ED25519, 32),
        ] {
            assert!(
                PublicKey::read(algorithm, &vec![1; length], support).is_ok(),
                "{algorithm}"
            );
            for wrong in [0, length - 1, length + 1] {
                let read = PublicKey::read(algorithm, &vec![1; wrong], support);
                assert_eq!(
                    read,
                    Err(Unusable::Malformed),
                    "{algorithm} of {wrong} bytes"
                );
            }
        }
    }

    /// An RSA key of `bits` with the exponent 65537, as RFC 3110 section 2 lays it out.
    fn rsa_key(bits: usize) -> Vec<u8> {
        let mut modulus = vec![0xFF; bits.div_ceil(8)];
        modulus[0] = 0xFF >> ((8 - bits % 8) % 8);
        [&[3, 1, 0, 1][..], &modulus].concat()
    }

    #[test]
    fn an_rsa_key_reads_by_rfc_3110() {
        let read =
            PublicKey::read(Algorithm::RSASHA256, &rsa_key(2048), Support::default()).unwrap();
        let PublicKey::Rsa {
            hash,
            modulus,
            exponent,
        } = &read
        else {
            panic!("an RSA key");
        };
        assert_eq!(*hash, RsaHash::Sha256);
        assert_eq!(&exponent[..], [1, 0, 1]);
        assert_eq!(modulus.len(), 256);
        assert_eq!(read.signature_len(), 256);

        // An exponent longer than 255 bytes takes the three-byte length. This one is too large
        // for ring, which is the other rule.
        let long = [&[0, 1, 0][..], &[1; 256], &rsa_key(2048)[4..]].concat();
        assert_eq!(
            PublicKey::read(Algorithm::RSASHA256, &long, Support::default()),
            Err(Unusable::Malformed)
        );
    }

    /// The modulus is 1024 to 4096 bits, counted from its first bit that is set.
    #[test]
    fn an_rsa_modulus_outside_1024_to_4096_bits_is_key_size() {
        let read = |bits| PublicKey::read(Algorithm::RSASHA256, &rsa_key(bits), Support::default());
        assert!(read(1024).is_ok());
        assert!(read(4096).is_ok());
        assert!(read(1500).is_ok());
        assert_eq!(read(1023), Err(Unusable::KeySize(1023)));
        assert_eq!(
            read(512),
            Err(Unusable::KeySize(512)),
            "the example of RFC 5702 section 6.1"
        );
        assert_eq!(read(4097), Err(Unusable::KeySize(4097)));
    }

    /// The layouts RFC 3110 forbids, and the exponents ring refuses.
    #[test]
    fn a_broken_rsa_key_is_malformed() {
        let support = Support::default();
        let modulus = &rsa_key(2048)[4..];
        let broken: [Vec<u8>; 9] = [
            vec![],
            vec![0],
            [&[3, 0, 1, 1][..], modulus].concat(),
            [&[3, 1, 0, 1][..], &[0], modulus].concat(),
            [&[4, 1, 0, 1][..]].concat(),
            [&[5, 2, 0, 0, 0, 1][..], modulus].concat(),
            [&[0, 0, 3, 1, 0, 1][..], modulus].concat(),
            [&[1, 1][..], modulus].concat(),
            [&[1, 4][..], modulus].concat(),
        ];
        for key in &broken {
            assert_eq!(
                PublicKey::read(Algorithm::RSASHA256, key, support),
                Err(Unusable::Malformed),
                "{key:?}"
            );
        }
        let largest = [&[5, 1, 0xFF, 0xFF, 0xFF, 0xFF][..], modulus].concat();
        assert!(
            PublicKey::read(Algorithm::RSASHA256, &largest, support).is_ok(),
            "2 to the 33, less one"
        );
    }

    /// An algorithm this server does not support reads as `Algorithm`, and SHA-1 as `Sha1` until the
    /// operator turns it on.
    #[test]
    fn an_unsupported_algorithm_is_named() {
        let key = rsa_key(2048);
        let strict = Support::default();
        assert_eq!(
            PublicKey::read(Algorithm::RSAMD5, &key, strict),
            Err(Unusable::Algorithm(Algorithm::RSAMD5))
        );
        assert_eq!(
            PublicKey::read(Algorithm::ED448, &[1; 57], strict),
            Err(Unusable::Algorithm(Algorithm::ED448))
        );
        assert_eq!(
            PublicKey::read(Algorithm::RSASHA1, &key, strict),
            Err(Unusable::Sha1)
        );
        assert_eq!(
            PublicKey::read(Algorithm::RSASHA1_NSEC3_SHA1, &key, strict),
            Err(Unusable::Sha1)
        );
        let lenient = Support::new(Sha1::Validate);
        let read = PublicKey::read(Algorithm::RSASHA1, &key, lenient).unwrap();
        assert!(matches!(
            read,
            PublicKey::Rsa {
                hash: RsaHash::Sha1,
                ..
            }
        ));
    }

    /// The three digests have their lengths, and the digest of the empty string is the published
    /// one. Every other type is not computed.
    #[test]
    fn the_three_digests() {
        let sha256 = digest(DigestType::SHA256, b"").unwrap();
        assert_eq!(sha256.as_ref()[..4], [0xE3, 0xB0, 0xC4, 0x42]);
        assert_eq!(digest(DigestType::SHA1, b"").unwrap().as_ref().len(), 20);
        assert_eq!(digest(DigestType::SHA384, b"").unwrap().as_ref().len(), 48);
        for other in [0, 3, 5, 6, 255] {
            assert!(digest(DigestType::new(other), b"").is_none(), "{other}");
        }
    }

    /// ring is named in this file and nowhere else in the crate, so a change of crypto library is a
    /// change of one file. A name counts as a path that starts with `ring` (`ring::`, with or
    /// without spaces), and as the crate in a `use` or an `extern crate`, with or without an alias.
    #[test]
    fn only_this_file_names_ring() {
        let root = std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/src"));
        let this = root.join("crypto.rs");
        let mut stack = vec![root];
        while let Some(path) = stack.pop() {
            if path.is_dir() {
                stack.extend(
                    std::fs::read_dir(&path)
                        .unwrap()
                        .map(|entry| entry.unwrap().path()),
                );
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs") || path == this {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(!names_ring(&text), "{} names ring", path.display());
        }
    }

    /// Whether Rust source names the crate `ring`: the word followed by `::`, or the word after
    /// `use` or `crate`. The words are split on everything that is not part of an identifier, so
    /// `String::` and `during` are not the crate.
    fn names_ring(text: &str) -> bool {
        let words: Vec<(usize, &str)> = text
            .match_indices(|c: char| c.is_alphanumeric() || c == '_')
            .fold(Vec::new(), |mut words: Vec<(usize, &str)>, (at, piece)| {
                match words.last_mut() {
                    Some((start, word)) if *start + word.len() == at => {
                        *word = &text[*start..at + piece.len()];
                    }
                    _ => words.push((at, piece)),
                }
                words
            });
        words.iter().enumerate().any(|(index, (at, word))| {
            if *word != "ring" {
                return false;
            }
            let after = text[at + word.len()..].trim_start();
            let before = index.checked_sub(1).map(|previous| words[previous].1);
            after.starts_with("::") || matches!(before, Some("use" | "crate"))
        })
    }

    #[test]
    fn the_ring_test_finds_each_form() {
        for named in [
            "use ring;",
            "use ring as r;",
            "extern crate ring;",
            "ring ::digest",
            "x = ring::rand;",
        ] {
            assert!(names_ring(named), "{named}");
        }
        for innocent in [
            "String::new()",
            "during::x",
            "the ring provider",
            "use rings;",
            "a_ring::b",
        ] {
            assert!(!names_ring(innocent), "{innocent}");
        }
    }
}

/// The published test vectors: RFC 5702 section 6, RFC 6605 section 6 and RFC 8080 section 6.1, a
/// root zone answer captured on 2026-09-27, and an RSA/SHA-1 set signed for this test with a key
/// made by openssl. Each verifies, and fails with one bit flipped in the signature, in the data or
/// in the key, but for the RSA/SHA-256 example of RFC 5702. Its key of 512 bits is refused, so its test
/// compares the digest inside the signature. The signed data comes from `dns_proto::CanonicalSet`, as in the check, so the published
/// signatures judge it.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod vectors {
    use super::*;
    use crate::keys::Sha1;
    use dns_proto::{CanonicalSet, Class, Message, Name, RData, Record, RecordType, Rrsig, Ttl};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn base64(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let digits: Vec<u32> = text
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=')
            .map(|byte| ALPHABET.iter().position(|a| *a == byte).unwrap() as u32)
            .collect();
        let mut out = Vec::new();
        for chunk in digits.chunks(4) {
            let word = chunk
                .iter()
                .enumerate()
                .fold(0u32, |word, (at, digit)| word | digit << (18 - 6 * at));
            for at in 0..chunk.len() - 1 {
                out.push((word >> (16 - 8 * at)) as u8);
            }
        }
        out
    }

    /// A time of the form YYYYMMDDHHmmSS as seconds since 1970 (RFC 4034 section 3.2).
    fn time(text: &str) -> u32 {
        let field = |range: core::ops::Range<usize>| text[range].parse::<i64>().unwrap();
        let (year, month, day) = (field(0..4), field(4..6), field(6..8));
        // Days from the civil date, by the algorithm of Howard Hinnant.
        let year = if month <= 2 { year - 1 } else { year };
        let era = year.div_euclid(400);
        let of_era = year - era * 400;
        let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
        let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
        let days = era * 146_097 + of_era_days - 719_468;
        let seconds = days * 86_400 + field(8..10) * 3600 + field(10..12) * 60 + field(12..14);
        u32::try_from(seconds).unwrap()
    }

    /// The signed data of `rrsig` over the set that `records` hold.
    fn signed_data(rrsig: &Rrsig<'_>, records: &[Record<'_>]) -> Vec<u8> {
        let first = &records[0];
        let rdata = records.iter().map(|record| &record.rdata);
        let set = CanonicalSet::new(&first.name, first.class, first.record_type(), rdata).unwrap();
        let mut data = Vec::new();
        set.write_signed_data(rrsig, &mut data).unwrap();
        data
    }

    /// The check of one vector: it verifies, and one bit flipped anywhere breaks it.
    fn holds(algorithm: Algorithm, key: &[u8], data: &[u8], signature: &[u8], support: Support) {
        let public = PublicKey::read(algorithm, key, support).expect("the key reads");
        assert!(public.verify(data, signature), "{algorithm}: the vector");

        let mut flipped = signature.to_vec();
        flipped[signature.len() / 2] ^= 1;
        assert!(!public.verify(data, &flipped), "{algorithm}: the signature");
        let mut changed = data.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        assert!(!public.verify(&changed, signature), "{algorithm}: the data");
        let mut other = key.to_vec();
        *other.last_mut().unwrap() ^= 1;
        if let Ok(other) = PublicKey::read(algorithm, &other, support) {
            assert!(!other.verify(data, signature), "{algorithm}: the key");
        }
    }

    fn address(owner: &str, octets: [u8; 4]) -> Record<'static> {
        Record::new(
            name(owner),
            Class::IN,
            Ttl::new(3600).unwrap(),
            RData::A(octets.into()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn rrsig(
        covered: RecordType,
        algorithm: Algorithm,
        labels: u8,
        expiration: &str,
        inception: &str,
        tag: u16,
        signer: &str,
        signature: &str,
    ) -> Rrsig<'static> {
        Rrsig::new(
            covered,
            algorithm,
            labels,
            3600,
            time(expiration),
            time(inception),
            tag,
            name(signer),
            base64(signature),
        )
    }

    #[test]
    fn rfc_5702_rsa_sha512() {
        let key = base64(
            "AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFD
             xj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQ
             BlZ3PFY12ZTSncorffcGmhOL",
        );
        let sig = rrsig(
            RecordType::A,
            Algorithm::RSASHA512,
            3,
            "20300101000000",
            "20000101000000",
            3740,
            "example.net",
            "tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRa
             eUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOLDiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=",
        );
        let data = signed_data(&sig, &[address("www.example.net", [192, 0, 2, 91])]);
        holds(
            Algorithm::RSASHA512,
            &key,
            &data,
            sig.signature(),
            Support::default(),
        );
    }

    /// The 512-bit key of RFC 5702 section 6.1 is under the 1024 bits this server takes.
    #[test]
    fn rfc_5702_rsa_sha256_of_512_bits_is_key_size() {
        let key = base64(
            "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=",
        );
        let read = PublicKey::read(Algorithm::RSASHA256, &key, Support::default());
        assert_eq!(read, Err(Unusable::KeySize(512)));
    }

    /// No verifier here takes the key of RFC 5702 section 6.1, so this holds the signed data to the
    /// digest inside the published signature. The digest is the last 32 octets of `s^65537 mod n`,
    /// where `s` is the signature and `n` the modulus of the key.
    #[test]
    fn rfc_5702_rsa_sha256_signs_this_digest() {
        let sig = rrsig(
            RecordType::A,
            Algorithm::RSASHA256,
            3,
            "20300101000000",
            "20000101000000",
            9033,
            "example.net",
            "kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==",
        );
        let data = signed_data(&sig, &[address("www.example.net", [192, 0, 2, 91])]);
        let hex: String = digest(DigestType::SHA256, &data)
            .unwrap()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hex,
            "1f3cb0b430354865876f3a70a5d34ed10a4346fd67869aca7b824bf9218d90cc"
        );
    }

    #[test]
    fn rfc_6605_ecdsa_p256() {
        let key = base64(
            "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
        );
        let sig = rrsig(
            RecordType::A,
            Algorithm::ECDSAP256SHA256,
            3,
            "20100909100439",
            "20100812100439",
            55648,
            "example.net",
            "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
        );
        let data = signed_data(&sig, &[address("www.example.net", [192, 0, 2, 1])]);
        holds(
            Algorithm::ECDSAP256SHA256,
            &key,
            &data,
            sig.signature(),
            Support::default(),
        );
    }

    #[test]
    fn rfc_6605_ecdsa_p384() {
        let key = base64(
            "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8
             /uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
        );
        let sig = rrsig(
            RecordType::A,
            Algorithm::ECDSAP384SHA384,
            3,
            "20100909102025",
            "20100812102025",
            10771,
            "example.net",
            "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz
             WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm",
        );
        let data = signed_data(&sig, &[address("www.example.net", [192, 0, 2, 1])]);
        holds(
            Algorithm::ECDSAP384SHA384,
            &key,
            &data,
            sig.signature(),
            Support::default(),
        );
    }

    /// Both Ed25519 examples, as verified erratum 4935 corrects them. The script that made the
    /// examples left out the algorithm and counted the root as a label, so the printed signatures
    /// cover a label count of 3. The corrected ones cover 2, the count of `example.com`.
    #[test]
    fn rfc_8080_ed25519() {
        let cases = [
            (
                "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
                3613,
                "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==",
            ),
            (
                "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=",
                35217,
                "zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg==",
            ),
        ];
        for (key, tag, signature) in cases {
            let sig = Rrsig::new(
                RecordType::MX,
                Algorithm::ED25519,
                2,
                3600,
                1_440_021_600,
                1_438_207_200,
                tag,
                name("example.com"),
                base64(signature),
            );
            let mx = Record::new(
                name("example.com"),
                Class::IN,
                Ttl::new(3600).unwrap(),
                RData::Mx {
                    preference: 10,
                    exchange: name("mail.example.com"),
                },
            );
            let data = signed_data(&sig, &[mx]);
            holds(
                Algorithm::ED25519,
                &base64(key),
                &data,
                sig.signature(),
                Support::default(),
            );
        }
    }

    /// The DS digests the RFC examples print: SHA-256 and SHA-384 over the owner and the key.
    #[test]
    fn the_rfc_ds_digests() {
        let ds =
            |owner: &str, flags: u16, algorithm: u8, key: &str, digest_type, expected: &str| {
                let mut data = Vec::new();
                name(owner).write_canonical(&mut data);
                data.extend_from_slice(&flags.to_be_bytes());
                data.extend_from_slice(&[3, algorithm]);
                data.extend_from_slice(&base64(key));
                let hex: String = digest(digest_type, &data)
                    .unwrap()
                    .as_ref()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                assert_eq!(hex, expected, "{owner} {algorithm}");
            };
        ds(
            "example.net",
            257,
            13,
            "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
            DigestType::SHA256,
            "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17",
        );
        ds(
            "example.net",
            257,
            14,
            "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
            DigestType::SHA384,
            "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6",
        );
        ds(
            "example.com",
            257,
            15,
            "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
            DigestType::SHA256,
            "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b",
        );
    }

    /// The records of one type from a captured reply, and the signature over them.
    fn captured(reply: &Message<'_>, rtype: RecordType) -> (Vec<Record<'static>>, Rrsig<'static>) {
        let records: Vec<Record<'static>> = reply
            .answers
            .iter()
            .filter(|record| record.record_type() == rtype)
            .map(|record| record.clone().into_owned())
            .collect();
        let rrsig = reply
            .answers
            .iter()
            .find_map(|record| match &record.rdata {
                RData::Rrsig(rrsig) if rrsig.type_covered() == rtype => {
                    Some(rrsig.clone().into_owned())
                }
                _ => None,
            })
            .expect("a signature over the set");
        (records, rrsig)
    }

    /// The root zone signs with RSA/SHA-256 keys of 2048 bits. Its SOA set is signed by a zone
    /// signing key, and its DNSKEY set of four keys by KSK-2017, which also holds the canonical
    /// order of four payloads to the bytes the root signed.
    #[test]
    fn the_root_zone_rsa_sha256() {
        let soa_reply = include_bytes!("../testdata/dnssec/root-soa.bin");
        let key_reply = include_bytes!("../testdata/dnssec/root-dnskey.bin");
        let soa_reply = Message::parse(soa_reply).unwrap();
        let key_reply = Message::parse(key_reply).unwrap();
        let (keys, keys_rrsig) = captured(&key_reply, RecordType::DNSKEY);
        let key_by_tag = |tag: u16| {
            keys.iter()
                .find_map(|record| match &record.rdata {
                    RData::Dnskey(key) if key.key_tag() == tag => Some(key.public_key().to_vec()),
                    _ => None,
                })
                .expect("the key the signature names")
        };

        let (soa, soa_rrsig) = captured(&soa_reply, RecordType::SOA);
        let data = signed_data(&soa_rrsig, &soa);
        let zsk = key_by_tag(soa_rrsig.key_tag());
        holds(
            Algorithm::RSASHA256,
            &zsk,
            &data,
            soa_rrsig.signature(),
            Support::default(),
        );

        assert_eq!(keys.len(), 4);
        assert_eq!(
            keys_rrsig.key_tag(),
            20326,
            "KSK-2017 signs the root DNSKEY set"
        );
        let data = signed_data(&keys_rrsig, &keys);
        let ksk = key_by_tag(20326);
        holds(
            Algorithm::RSASHA256,
            &ksk,
            &data,
            keys_rrsig.signature(),
            Support::default(),
        );
    }

    /// RSA/SHA-1, from a set signed for this test: `www.example.test A 192.0.2.1`, with a key of
    /// 2048 bits that openssl made. It verifies where `dnssec_sha1` is `validate`, and the key does
    /// not read where it is `insecure`.
    #[test]
    fn rsa_sha1_signed_for_the_test() {
        let dnskey = include_bytes!("../testdata/dnssec/sha1-dnskey.bin");
        let rrsig = include_bytes!("../testdata/dnssec/sha1-rrsig.bin");
        let RData::Dnskey(key) = RData::parse(dnskey, RecordType::DNSKEY, 0..dnskey.len()).unwrap()
        else {
            panic!("a DNSKEY");
        };
        let RData::Rrsig(sig) = RData::parse(rrsig, RecordType::RRSIG, 0..rrsig.len()).unwrap()
        else {
            panic!("an RRSIG");
        };
        assert_eq!(key.key_tag(), sig.key_tag());
        let data = signed_data(&sig, &[address("www.example.test", [192, 0, 2, 1])]);
        let validate = Support::new(Sha1::Validate);
        holds(
            Algorithm::RSASHA1,
            key.public_key(),
            &data,
            sig.signature(),
            validate,
        );
        let insecure = PublicKey::read(Algorithm::RSASHA1, key.public_key(), Support::default());
        assert_eq!(insecure, Err(Unusable::Sha1));
    }
}
