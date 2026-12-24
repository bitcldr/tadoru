//! The keys that the crate refuses, and what an error and a `Debug` show of a key.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use signer::{KeyError, KeyRole, Pkcs8, SignError, SigningAlgorithm, SigningKey};
use support::{base64, ed25519_pkcs8, hex, load, p256_pkcs8, rsa_key};

const RSA: SigningAlgorithm = SigningAlgorithm::RsaSha256;
const P256: SigningAlgorithm = SigningAlgorithm::EcdsaP256Sha256;
const ED25519: SigningAlgorithm = SigningAlgorithm::Ed25519;

fn refusal(algorithm: SigningAlgorithm, octets: &[u8]) -> Option<KeyError> {
    load(algorithm, KeyRole::Zsk, octets).err()
}

fn p256() -> Vec<u8> {
    p256_pkcs8(
        &base64(support::RFC_6605_PRIVATE),
        &base64(support::RFC_6605_PUBLIC),
    )
}

fn ed25519() -> Vec<u8> {
    ed25519_pkcs8(&base64(support::RFC_8080_PRIVATE))
}

/// Whether ring loads the key, and whether it then signs with it.
fn ring_takes(octets: &[u8]) -> (bool, bool) {
    let Ok(pair) = RsaKeyPair::from_pkcs8(octets) else {
        return (false, false);
    };
    let mut signature = vec![0; pair.public().modulus_len()];
    let signs = pair.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        support::MESSAGE,
        &mut signature,
    );
    (true, signs.is_ok())
}

/// ring loads a key that is one bit short and signs with it, and its modulus is as many octets long
/// as that of a whole one. Break: compare the length in octets.
#[test]
fn an_rsa_key_one_bit_short_is_refused() {
    for name in ["rsa-2047", "rsa-3071", "rsa-4095"] {
        let key = rsa_key(name).pkcs8;
        assert_eq!(ring_takes(&key), (true, true), "{name}");
        assert_eq!(refusal(RSA, &key), Some(KeyError::RsaSize), "{name}");
    }
}

/// ring loads this key and finds the fault when it signs. Break: no trial signature.
#[test]
fn an_rsa_key_with_a_wrong_crt_exponent_is_refused() {
    let key = rsa_key("rsa-2048-crt").pkcs8;
    assert_eq!(ring_takes(&key), (true, false));
    assert_eq!(refusal(RSA, &key), Some(KeyError::RsaTrial));
}

/// `vectors.rs` holds the control: the sizes and the exponents that load.
#[test]
fn an_rsa_key_of_another_size_exponent_or_product_is_refused() {
    for name in [
        "rsa-1024",
        "rsa-2560",
        "rsa-8192",
        "rsa-2048-e3",
        "rsa-2048-product",
    ] {
        let key = rsa_key(name).pkcs8;
        assert_eq!(refusal(RSA, &key), Some(KeyError::NotLoaded), "{name}");
    }
}

#[test]
fn a_key_is_refused_as_a_key_of_another_algorithm() {
    let keys = [
        (RSA, rsa_key("rsa-2048").pkcs8),
        (P256, p256()),
        (ED25519, ed25519()),
    ];
    for (of, key) in &keys {
        for named in [RSA, P256, ED25519] {
            let expected = (named != *of).then_some(KeyError::NotLoaded);
            assert_eq!(refusal(named, key), expected, "{of:?} read as {named:?}");
        }
    }
}

/// A file whose public key belongs to another private key is refused, and so is a P-256 file with
/// no public key.
#[test]
fn a_public_part_of_another_key_is_refused() {
    let private = base64(support::RFC_6605_PRIVATE);
    let public = base64(support::RFC_6605_PUBLIC);
    let mut other = private.clone();
    other[31] ^= 1;
    let mut alone = hex("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420");
    alone.extend(&private);
    assert_eq!(refusal(P256, &p256_pkcs8(&private, &public)), None);
    for file in [p256_pkcs8(&other, &public), alone] {
        assert_eq!(refusal(P256, &file), Some(KeyError::NotLoaded));
    }

    // Version 2 of PKCS #8 holds the public key of an Ed25519 key. This is the form that older
    // versions of ring write, with the tag of a constructed field.
    let version_2 = |public: &[u8]| {
        let mut file = hex("3053020101300506032b657004220420");
        file.extend(base64(support::RFC_8080_PRIVATE));
        file.extend(hex("a123032100"));
        file.extend_from_slice(public);
        file
    };
    let public = base64("l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=");
    let mut other = public.clone();
    other[0] ^= 1;
    assert_eq!(refusal(ED25519, &version_2(&public)), None);
    assert_eq!(
        refusal(ED25519, &version_2(&other)),
        Some(KeyError::NotLoaded)
    );
}

/// Each prefix of a file is refused, the empty one included, and so is a file with one more octet.
#[test]
fn a_file_of_another_length_is_refused() {
    for (algorithm, whole) in [
        (RSA, rsa_key("rsa-2048").pkcs8),
        (P256, p256()),
        (ED25519, ed25519()),
    ] {
        assert_eq!(refusal(algorithm, &whole), None);
        for length in 0..whole.len() {
            assert_eq!(
                refusal(algorithm, &whole[..length]),
                Some(KeyError::NotLoaded),
                "{algorithm:?} at {length}"
            );
        }
        let longer = [&whole[..], &[0]].concat();
        assert_eq!(refusal(algorithm, &longer), Some(KeyError::NotLoaded));
    }
}

/// The parser is that of ring. These cases hold what it must refuse inside a file whose outer
/// lengths are right: a length in the long form that fits the short one, an INTEGER with one more
/// sign octet, and more octets inside the structure of the private key. ring skips the attributes
/// of a file, so what they hold is not read. The good case is the form of RFC 8410 section 7 with a
/// public key.
#[test]
fn a_bad_field_inside_right_lengths_is_refused() {
    let seed = base64(support::RFC_8080_PRIVATE);
    let public = base64("l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=");
    let good = [
        &hex("3051020101300506032b657004220420")[..],
        &seed,
        &hex("812100"),
        &public,
    ]
    .concat();
    assert_eq!(refusal(ED25519, &good), None);

    let long_length = [&hex("302f020100300506032b65700481220420")[..], &seed].concat();
    assert_eq!(refusal(ED25519, &long_length), Some(KeyError::NotLoaded));

    // The modulus starts at octet 37, and the lengths of what holds it are at these places.
    let mut sign_octet = rsa_key("rsa-2048").pkcs8;
    assert_eq!(sign_octet[33..38], [0x02, 0x82, 0x01, 0x01, 0x00]);
    for at in [2, 24, 28, 35] {
        let length = u16::from_be_bytes([sign_octet[at], sign_octet[at + 1]]) + 1;
        sign_octet[at..at + 2].copy_from_slice(&length.to_be_bytes());
    }
    sign_octet.insert(37, 0);
    assert_eq!(refusal(RSA, &sign_octet), Some(KeyError::NotLoaded));

    // A NULL after the public key, inside the ECPrivateKey.
    let mut more = p256();
    for (at, length) in [(2, 0x87), (28, 0x6d), (30, 0x6b)] {
        assert_eq!(more[at], length);
        more[at] += 2;
    }
    more.extend([0x05, 0x00]);
    assert_eq!(refusal(P256, &more), Some(KeyError::NotLoaded));
}

/// The whole text is compared, so nothing of a key can be in it. Break: print another field.
#[test]
fn a_debug_of_a_key_shows_the_algorithm_the_role_and_the_tag_alone() {
    let rsa = rsa_key("rsa-2048");
    let rsa_text = format!(
        "SigningKey {{ algorithm: RsaSha256, role: Ksk, key_tag: {}, .. }}",
        rsa.tag
    );
    for (algorithm, role, file, expected) in [
        (
            ED25519,
            KeyRole::Ksk,
            ed25519(),
            "SigningKey { algorithm: Ed25519, role: Ksk, key_tag: 3613, .. }",
        ),
        (
            P256,
            KeyRole::Csk,
            p256(),
            "SigningKey { algorithm: EcdsaP256Sha256, role: Csk, key_tag: 55648, .. }",
        ),
        (RSA, KeyRole::Ksk, rsa.pkcs8, &rsa_text),
    ] {
        let key = load(algorithm, role, &file).unwrap();
        assert_eq!(format!("{key:?}"), expected);
    }
}

/// The error of each refused key, and its whole text.
#[test]
fn an_error_shows_nothing_of_the_key() {
    let cut = ed25519();
    for (algorithm, file, debug, text) in [
        (
            ED25519,
            &cut[..cut.len() - 1],
            "NotLoaded",
            "the crypto library did not load the key",
        ),
        (
            RSA,
            &rsa_key("rsa-2047").pkcs8,
            "RsaSize",
            "an RSA key must have 2048, 3072 or 4096 bits",
        ),
        (
            RSA,
            &rsa_key("rsa-2048-crt").pkcs8,
            "RsaTrial",
            "the private part of the RSA key does not fit its public part",
        ),
    ] {
        let error = load(algorithm, KeyRole::Zsk, file).unwrap_err();
        assert_eq!(format!("{error:?}"), debug);
        assert_eq!(error.to_string(), text);
    }
    // No test can make the system give no random numbers, so these two are read as they stand.
    assert_eq!(
        KeyError::NotMade.to_string(),
        "the crypto library made no key"
    );
    assert_eq!(
        SignError::NotSigned.to_string(),
        "the crypto library gave no signature"
    );
}

/// Fails the build where the type has the trait: both impls then fit, and the compiler cannot
/// choose one.
macro_rules! lacks {
    ($of:ty: $($unwanted:path),+) => {$(
        const _: fn() = || {
            trait Lacks<A> {
                fn it() {}
            }
            impl<T: ?Sized> Lacks<()> for T {}
            struct Unwanted;
            impl<T: ?Sized + $unwanted> Lacks<Unwanted> for T {}
            let _ = <$of as Lacks<_>>::it;
        };
    )+};
}

// Break: a `Debug` of `Pkcs8`, derived or by hand.
lacks!(Pkcs8: std::fmt::Debug, std::fmt::Display, Clone, AsRef<[u8]>, std::ops::Deref);
lacks!(SigningKey: std::fmt::Display, Clone);

/// A large run signs on the blocking pool.
#[test]
fn a_key_goes_to_another_thread() {
    fn shared<T: Send + Sync>() {}
    shared::<SigningKey>();
    shared::<Pkcs8>();
}
