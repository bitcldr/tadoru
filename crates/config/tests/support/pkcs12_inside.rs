//! What the fuzz target `pkcs12_inside` holds the reader of a PKCS #12 file to, after a valid MAC.
//! The target and `tests/regressions.rs` share this file, with `pkcs12_seal.rs`, which makes a file
//! of an input, and `pkcs12_read.rs`, whose rules every file of the sealer holds too.
//!
//! A change of a whole file fails its MAC, so `pkcs12_read` rarely gets past it. Here the sealer
//! computes the MAC of each input, so a change reaches the safes, their decryption, the bags, the
//! keys and the chain. As in `pkcs12_read`, the fuzz build reads with the bounds of a fuzz build, 16
//! iterations for each KDF and 64 in all, and the replay under `cargo test` with the bounds of a
//! server. Each KDF of the sealer takes one iteration, within both. A scheme that the input holds
//! keeps its own count, so a crash that hangs on the bounds of a fuzz build may take another path in
//! the replay. Its named test goes in `src/pkcs12/tests`: it makes the file with
//! `seeds::pkcs12_seal::seal` and opens it with `open_within(&file, &secret(..), Bounds::FUZZ)`,
//! which runs the judge of the bags too.
//!
//! What the reader must hold (`11-console-parity/07-web-service.md`, task 14):
//!
//! - Every rule of `pkcs12_read`, on the file of the sealer.
//! - The MAC takes the password of the seal wherever the preflight passes. Only the bare form of
//!   the empty text, which the reader tries second, can be refused instead, as `OverBudget`, where
//!   the budget allows no second try.
//! - What comes after the MAC does not hang on its digest: where the MAC passed, the same rest under
//!   the other digest opens with the same chain, places, notes and key, or is refused with the same
//!   refusal. A twin past 64 KiB is left out, because the MAC of SHA-256 is 12 bytes longer.
//! - A safe under RC2 holds no key (rule 8), so a file whose one safe the sealer put under RC2
//!   never opens.
//! - Where the sealer encrypted the one safe, the input holds each certificate of the chain as the
//!   whole content of an OCTET STRING, as its bag holds it, because every bag of the file comes from
//!   the plaintext that the input gives. So a certificate cut short, or a part of one, is no match.

use config::pkcs12::{self, LeftOut, MAX_FILE, Opened, Reached, Unopened};
use der::Encode;
use der::asn1::OctetStringRef;
use tadoru_core::Secret;

use super::pkcs12_read::{self, Verdict};
use super::pkcs12_seal::{self, Digest, Password, Seal, Way};

/// Seals the input, opens the file, and holds the rules above. A broken rule panics. An empty input
/// has no seal, so it has no verdict.
pub fn check(input: &[u8]) -> Option<Verdict> {
    let sealed = pkcs12_seal::seal(input)?;
    let file = &sealed.file;
    let seal = sealed.seal;
    let verdict = pkcs12_read::check(file);
    let mut reached = Reached::default();
    let result = pkcs12::open_noting(file, &Secret::new(seal.password.text()), &mut reached);
    if reached.preflight && !reached.mac {
        assert!(
            seal.password == Password::EmptyBare
                && matches!(result, Err(Unopened::OverBudget { .. })),
            "{seal:?}: the MAC of the seal failed, with {result:?}"
        );
    }
    if let Ok(opened) = &result {
        assert_ne!(seal.way, Way::Rc2, "a key under RC2 opens: {opened:?}");
        if seal.way != Way::Plain {
            for der in opened.chain() {
                let held = OctetStringRef::new(der)
                    .and_then(|octets| octets.to_der())
                    .expect("a certificate within 64 KiB is an OCTET STRING");
                assert!(
                    input
                        .windows(held.len())
                        .any(|window| window == held.as_slice()),
                    "{seal:?}: a certificate of {} bytes is not the value of a bag of the input",
                    der.len()
                );
            }
        }
    }
    // The same rest under the other digest of the MAC, where this MAC passed.
    if reached.mac {
        let digest = match seal.digest {
            Digest::Sha256 => Digest::Sha1,
            Digest::Sha1 => Digest::Sha256,
        };
        let twin = pkcs12_seal::seal(&pkcs12_seal::input(Seal { digest, ..seal }, &input[1..]))
            .expect("the twin of a sealed input is sealed");
        if twin.file.len() <= MAX_FILE {
            let other = pkcs12::open(&twin.file, &Secret::new(seal.password.text()));
            assert_eq!(
                outcome(&result),
                outcome(&other),
                "{seal:?}: the outcome hangs on the digest of the MAC"
            );
        }
    }
    Some(verdict)
}

/// What an open hands on, or its refusal, to compare.
type Outcome<'a> = Result<(&'a [Vec<u8>], &'a [usize], &'a [LeftOut], &'a [u8]), &'a Unopened>;

fn outcome(result: &Result<Opened, Unopened>) -> Outcome<'_> {
    result.as_ref().map(|opened| {
        (
            opened.chain(),
            opened.places(),
            opened.left_out(),
            opened.key(),
        )
    })
}
