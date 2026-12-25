//! The import of a key in PEM and DER.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use signer::{
    Import, ImportError, KeyError, KeyRole, Pkcs8, RolloverState, SigningAlgorithm, StoredKey,
};
use support::{ed25519, p256, padded_ed25519, pem, rsa_key};

const RSA: SigningAlgorithm = SigningAlgorithm::RsaSha256;
const P256: SigningAlgorithm = SigningAlgorithm::EcdsaP256Sha256;
const ED25519: SigningAlgorithm = SigningAlgorithm::Ed25519;

fn import(algorithm: SigningAlgorithm, input: &[u8]) -> Result<StoredKey, ImportError> {
    Import::read_from(&mut &input[..])?.key(algorithm, KeyRole::Csk, RolloverState::Active)
}

fn refusal(input: impl AsRef<[u8]>) -> ImportError {
    import(ED25519, input.as_ref()).unwrap_err()
}

/// Break: decode the lines of a PEM block one by one, or take LF alone as a line end.
#[test]
fn pem_and_der_give_one_key() {
    for (algorithm, file) in [
        (RSA, rsa_key("rsa-2048").pkcs8),
        (RSA, rsa_key("rsa-4096").pkcs8),
        (P256, p256()),
        (ED25519, ed25519(1)),
    ] {
        let expected = support::load(algorithm, KeyRole::Csk, &file).unwrap();
        let block = pem("PRIVATE KEY", &file);
        for input in [
            file.clone(),
            block.clone().into_bytes(),
            block.replace('\n', "\r\n").into_bytes(),
            block.replace('\n', "\r").into_bytes(),
            block.replace("KEY-----\n", "KEY----- \t\n").into_bytes(),
            block.trim_end().as_bytes().to_vec(),
            format!("\n  {block}\n\n").into_bytes(),
        ] {
            let key = import(algorithm, &input).unwrap();
            assert_eq!(key.key().dnskey(), expected.dnskey(), "{algorithm:?}");
            assert_eq!(key.key().role(), KeyRole::Csk);
            assert_eq!(key.state(), RolloverState::Active);
        }
    }
}

/// Break: take each label as PKCS #8.
#[test]
fn another_block_is_refused_by_its_name() {
    let of = |label| refusal(pem(label, &ed25519(1)));
    assert_eq!(of("ENCRYPTED PRIVATE KEY"), ImportError::Encrypted);
    for label in [
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "CERTIFICATE",
        "",
        "private key",
    ] {
        assert_eq!(of(label), ImportError::OtherForm, "{label}");
    }
}

/// Break: take the first block and leave the rest.
#[test]
fn an_input_with_more_than_one_key_is_refused() {
    let block = pem("PRIVATE KEY", &ed25519(1));
    for after in [&block[..], "x", "-----BEGIN CERTIFICATE-----\n"] {
        assert_eq!(refusal(format!("{block}{after}")), ImportError::MoreThanOne);
    }
    assert_eq!(
        refusal([&ed25519(1)[..], &ed25519(1)].concat()),
        ImportError::Key(KeyError::NotLoaded)
    );
}

#[test]
fn an_input_that_is_no_key_is_refused() {
    let block = pem("PRIVATE KEY", &ed25519(1));
    for input in [
        String::new(),
        " \n".to_owned(),
        "Private-key-format: v1.3\n".to_owned(),
        format!("Bag Attributes\n{block}"),
        block.replace("-----BEGIN PRIVATE KEY-----\n", "-----BEGIN PRIVATE KEY"),
        block.replace(
            "-----BEGIN PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----",
        ),
        block.replace("\n-----END", "-----END"),
        block.replace("END PRIVATE", "END EC PRIVATE"),
        block.replace("MC4C", "MC4!"),
        block.replace("MC4C", "MC4"),
    ] {
        assert_eq!(refusal(&input), ImportError::NotAKey, "{input:?}");
    }
    // Each cut of the block that loses more than its last line end.
    for length in 0..block.len() - 1 {
        assert!(
            import(ED25519, &block.as_bytes()[..length]).is_err(),
            "{length}"
        );
    }
}

/// The error is the same as for each other key that does not load, because one load says no more.
#[test]
fn a_key_of_another_algorithm_is_refused() {
    for (algorithm, file) in [(ED25519, p256()), (P256, ed25519(1)), (RSA, p256())] {
        let refused = import(algorithm, &file).unwrap_err();
        assert_eq!(refused, ImportError::Key(KeyError::NotLoaded));
        assert!(refused.to_string().contains("of this algorithm"));
    }
}

/// Break: no bound on a DER file or on the octets of a PEM block.
#[test]
fn a_key_has_one_bound_in_pem_and_der() {
    let fits = padded_ed25519(4096);
    assert!(import(ED25519, &fits).is_ok());
    assert!(import(ED25519, pem("PRIVATE KEY", &fits).as_bytes()).is_ok());
    for large in [4097, 4098].map(padded_ed25519) {
        // The control: ring takes the longer one.
        assert!(support::load(ED25519, KeyRole::Csk, &large).is_ok());
        assert_eq!(refusal(&large), ImportError::TooLarge);
        assert_eq!(refusal(pem("PRIVATE KEY", &large)), ImportError::TooLarge);
    }
    let long = pem("PRIVATE KEY", &fits) + &" ".repeat(Import::MAX_OCTETS);
    assert_eq!(refusal(long), ImportError::TooLarge);
}

/// Break: an error that keeps the text or the place of the fault.
#[test]
fn an_error_shows_nothing_of_the_input() {
    const SENTINEL: &str = "U2VudGluZWxTZWNyZXQ5";
    let block = pem("PRIVATE KEY", &ed25519(1));
    let label = "-----BEGIN PRIVATE KEY-----";
    for (input, text) in [
        (
            SENTINEL.to_owned(),
            "the input is not one PKCS #8 key in PEM or DER",
        ),
        (
            block.replace("MC4C", &format!("{SENTINEL}!")),
            "the input is not one PKCS #8 key in PEM or DER",
        ),
        (
            block.replace(label, &format!("-----BEGIN {SENTINEL}-----")),
            "the PEM block is not a PRIVATE KEY, the form of PKCS #8 with no encryption",
        ),
        (
            block.clone() + SENTINEL,
            "something follows the first key, and only one is taken",
        ),
        (
            block.replace("MC4C", SENTINEL),
            "the input gives no key of this algorithm: the crypto library did not load the key",
        ),
    ] {
        let error = refusal(&input);
        assert_eq!(error.to_string(), text);
        assert!(!format!("{error:?}").contains("U2Vu"));
    }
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

// Break: `derive(Debug)` with a `Debug` of `Pkcs8`.
lacks!(Import: std::fmt::Debug, std::fmt::Display, Clone, AsRef<[u8]>, std::ops::Deref);
lacks!(StoredKey: std::fmt::Display, Clone, AsRef<[u8]>, std::ops::Deref);
lacks!(signer::KeyFile: std::fmt::Display, Clone, AsRef<[u8]>, std::ops::Deref);
lacks!(Pkcs8: std::fmt::Debug);

/// The secret task and a run on the blocking pool take these.
#[test]
fn the_types_go_to_another_thread() {
    fn shared<T: Send + Sync>() {}
    shared::<Import>();
    shared::<StoredKey>();
    shared::<signer::KeyFile>();
}
