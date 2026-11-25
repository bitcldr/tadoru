//! The seeds of the fuzz targets `pkcs12_read` and `pkcs12_inside`.
//!
//! The seeds of `pkcs12_read`, in `fuzz/seeds/pkcs12_read/`, are the files of OpenSSL with `-iter
//! 8`, which open within the bounds of a fuzz build, and files that the encoder makes of
//! `openssl3-iter-8.p12` and `openssl3-empty-iter-8.p12`. They are also the file of each seed of
//! `pkcs12_inside` that reaches the bags, as its sealer makes it, under the names `bags-*`.
//!
//! The seeds of `pkcs12_inside`, in `fuzz/seeds/pkcs12_inside/`, are a byte of the seal and the
//! rest that the sealer of the target (`tests/support/pkcs12_seal.rs`) makes a file of: the
//! authenticated safe of each file of OpenSSL with `-iter 8`, and the bags that the encoder writes,
//! of the rules 4b, 6, 8, 9, 10 and 11, as they stand or in a safe that the sealer encrypts.
//!
//! The seeds are written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the files. Each
//! seed is held to what the reader makes of it within the bounds of a fuzz build, and to the same
//! verdict within the bounds of a server.

use der::Encode;
use der::asn1::ObjectIdentifier;

use super::chain::{certificate, issued, key, large_names, refusing_bags};
use super::{
    CRL_BAG, Edit, SAFE_CONTENTS_BAG, SDSI_CERTIFICATE, SECRET, bag, bag_value, plain_bags, secret,
    tlv, with_plain_bags,
};
use crate::pkcs12::{Bounds, MAX_FILE, SHROUDED_KEY_BAG, Unopened, open_within};

/// The sealer of the target `pkcs12_inside`, which the target and `tests/regressions.rs` share. The
/// named test of a crash of the target makes its file with it, from any module of the tests.
#[path = "../../../tests/support/pkcs12_seal.rs"]
pub(super) mod pkcs12_seal;

use pkcs12_seal::{Digest, Password, Seal, Way};

macro_rules! testdata {
    ($name:literal) => {
        include_bytes!(concat!("../../../testdata/pkcs12/", $name)).as_slice()
    };
}

const ITER_8: &[u8] = testdata!("openssl3-iter-8.p12");
const EMPTY_ITER_8: &[u8] = testdata!("openssl3-empty-iter-8.p12");
const CERT_DER: &[u8] = testdata!("cert.der");
const CHAIN_LEAF: &[u8] = testdata!("chain-leaf.der");
const CHAIN_CA: &[u8] = testdata!("chain-ca.der");
const CHAIN_ROOT: &[u8] = testdata!("chain-root.der");

/// The OID of the attribute that pads the file of 64 KiB, under the enterprise number for examples
/// (RFC 5612), which no reader gives a meaning.
const PADDING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.1");

/// The third password of the target, which `openssl3-other-iter-8.p12` alone takes.
const OTHER: &str = "another-password";

/// What the reader makes of a seed, with each of the three passwords of the target.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Expect {
    /// This password opens it, and the MAC refuses the other two.
    Opens(&'static str),
    /// The MAC takes this password, the file is refused after it, and the MAC refuses the other
    /// two. The text of a reason, which comes from `der`, is not compared.
    After(&'static str, Unopened),
    /// The MAC refuses all three.
    Refused,
    /// All three find it unreadable.
    Unreadable,
    /// All three find it past 64 KiB.
    TooLarge,
}

fn seeds() -> Vec<(String, Vec<u8>, Expect)> {
    let openssl = |name, bytes: &[u8], password| (name, bytes.to_vec(), Expect::Opens(password));
    let broken = |name, bytes: Vec<u8>| (name, bytes, Expect::Unreadable);
    // The outer SEQUENCE of a file of OpenSSL is `30 82 LL LL`, and its last TLV is the INTEGER of
    // the iterations of the MAC, `02 01 08`.
    assert_eq!(&ITER_8[..2], &[0x30, 0x82]);
    assert_eq!(&ITER_8[ITER_8.len() - 3..], &[0x02, 0x01, 0x08]);
    let mut outer_too_long = ITER_8.to_vec();
    outer_too_long[3] += 1;
    let mut last_too_long = ITER_8.to_vec();
    let at = last_too_long.len() - 2;
    last_too_long[at] = 0x02;
    // The last byte of the MAC, before the salt of 16 bytes and the iterations: the file reads,
    // and its MAC matches no password.
    let mut mac_of_no_password = ITER_8.to_vec();
    let at = mac_of_no_password.len() - 3 - 18 - 1;
    assert_eq!(&ITER_8[at + 1..at + 3], &[0x04, 0x10]);
    mac_of_no_password[at] ^= 1;
    let (at_bound, past_bound) = at_64_kib();
    let seeds = vec![
        openssl("openssl3-iter-8", ITER_8, SECRET),
        openssl(
            "openssl3-legacy-iter-8",
            testdata!("openssl3-legacy-iter-8.p12"),
            SECRET,
        ),
        openssl(
            "openssl3-keybag-iter-8",
            testdata!("openssl3-keybag-iter-8.p12"),
            SECRET,
        ),
        openssl(
            "openssl3-nocertpbe-iter-8",
            testdata!("openssl3-nocertpbe-iter-8.p12"),
            SECRET,
        ),
        // Nothing is encrypted, so only the MAC refuses the other password.
        openssl(
            "openssl3-clear-iter-8",
            testdata!("openssl3-clear-iter-8.p12"),
            SECRET,
        ),
        openssl(
            "openssl3-sha1-iter-8",
            testdata!("openssl3-sha1-iter-8.p12"),
            SECRET,
        ),
        openssl("openssl3-empty-iter-8", EMPTY_ITER_8, ""),
        openssl(
            "openssl3-other-iter-8",
            testdata!("openssl3-other-iter-8.p12"),
            OTHER,
        ),
        ("mac-of-no-password", mac_of_no_password, Expect::Refused),
        // The bare form of the empty password: its first try fails, and its second opens it.
        (
            "bare-empty-iter-8",
            Edit::of(EMPTY_ITER_8).write(&[]),
            Expect::Opens(""),
        ),
        broken("truncated-to-1", ITER_8[..1].to_vec()),
        broken("truncated-to-header", ITER_8[..4].to_vec()),
        broken("truncated-to-half", ITER_8[..ITER_8.len() / 2].to_vec()),
        broken("truncated-by-1", ITER_8[..ITER_8.len() - 1].to_vec()),
        broken("outer-length-too-long", outer_too_long),
        broken("last-length-too-long", last_too_long),
        broken("trailing-byte", [ITER_8, &[0]].concat()),
        broken("trailing-null", [ITER_8, &[0x05, 0x00]].concat()),
        ("exactly-64-kib", at_bound, Expect::Opens(SECRET)),
        // A chain of three that OpenSSL issued, and a chain of two whose link is a name of about
        // 28 KiB, held twice.
        openssl(
            "openssl3-chain-iter-8",
            testdata!("openssl3-chain-iter-8.p12"),
            SECRET,
        ),
        (
            "large-names",
            super::chain::large_names(),
            Expect::Opens(SECRET),
        ),
        ("past-64-kib", past_bound, Expect::TooLarge),
    ];
    let mut seeds: Vec<(String, Vec<u8>, Expect)> = seeds
        .into_iter()
        .map(|(name, bytes, expect)| (name.to_owned(), bytes, expect))
        .collect();
    // The files of the seeds of `pkcs12_inside` that reach the bags. The files of OpenSSL are seeds
    // already, with their own MAC.
    for (name, input, expect) in inside_seeds() {
        if !name.starts_with("openssl3-") && name != "large-names" {
            let sealed = pkcs12_seal::seal(&input).expect("a seed has a seal");
            seeds.push((format!("bags-{name}"), sealed.file, expect));
        }
    }
    seeds
}

/// `openssl3-iter-8.p12` padded to exactly 64 KiB, which opens, and to one byte more. The padding
/// is an attribute of the bag of its key, so the bags stay those of the file. The second seed lets
/// libFuzzer, which bounds an input by its largest seed, reach the bound of the size.
fn at_64_kib() -> (Vec<u8>, Vec<u8>) {
    let value = bag_value(&plain_bags(&Edit::of(ITER_8))[0]);
    let at = |padding: usize| {
        let attribute = tlv(
            0x30,
            &[
                PADDING.to_der().unwrap(),
                tlv(0x31, &tlv(0x04, &vec![0x5A; padding])),
            ]
            .concat(),
        );
        let key = tlv(
            0x30,
            &[
                SHROUDED_KEY_BAG.to_der().unwrap(),
                tlv(0xA0, &value),
                tlv(0x31, &attribute),
            ]
            .concat(),
        );
        with_plain_bags(Edit::of(ITER_8), &[key])
    };
    // The length of a length moves with the padding, so a few steps find the size.
    let mut padding = MAX_FILE - ITER_8.len();
    let mut file = at(padding);
    for _ in 0..8 {
        if file.len() == MAX_FILE {
            break;
        }
        padding = padding + MAX_FILE - file.len();
        file = at(padding);
    }
    let past = at(padding + 1);
    assert_eq!((file.len(), past.len()), (MAX_FILE, MAX_FILE + 1));
    (file, past)
}

/// What each password makes of a seed within these bounds. Each open is the whole reader, the
/// judgment of the bags included.
fn holds(name: &str, seed: &[u8], expect: &Expect, bounds: Bounds) {
    let results = [SECRET, "", OTHER]
        .map(|password| (password, open_within(seed, &secret(password), bounds)));
    match expect {
        Expect::Opens(opener) => {
            for (password, result) in results {
                if password == *opener {
                    assert!(result.is_ok(), "{name} {bounds:?}: {result:?}");
                } else {
                    assert_eq!(result.unwrap_err(), Unopened::Refused, "{name} {bounds:?}");
                }
            }
        }
        Expect::After(opener, refusal) => {
            for (password, result) in results {
                let found = result.unwrap_err();
                if password == *opener {
                    assert_eq!(without_reason(found), *refusal, "{name} {bounds:?}");
                } else {
                    assert_eq!(found, Unopened::Refused, "{name} {bounds:?}");
                }
            }
        }
        Expect::Refused => {
            for (_, result) in results {
                assert_eq!(result.unwrap_err(), Unopened::Refused, "{name} {bounds:?}");
            }
        }
        Expect::Unreadable => {
            for (_, refusal) in results {
                assert!(
                    matches!(refusal, Err(Unopened::Unreadable { .. })),
                    "{name} {bounds:?}: {refusal:?}"
                );
            }
        }
        Expect::TooLarge => {
            for (_, refusal) in results {
                assert_eq!(
                    refusal.unwrap_err(),
                    Unopened::TooLarge { size: seed.len() },
                    "{name} {bounds:?}"
                );
            }
        }
    }
}

/// A refusal with the text of its reason left out, as `Expect::After` names it.
fn without_reason(refusal: Unopened) -> Unopened {
    match refusal {
        Unopened::Unreadable { .. } => Unopened::Unreadable {
            reason: String::new(),
        },
        Unopened::CertificateUnreadable { place, .. } => Unopened::CertificateUnreadable {
            place,
            reason: String::new(),
        },
        other => other,
    }
}

#[test]
fn seeds_are_written_and_hold() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/pkcs12_read");
    for (name, bytes, expect) in seeds() {
        holds(&name, &bytes, &expect, Bounds::FUZZ);
        holds(&name, &bytes, &expect, Bounds::FILE);
        written_or_held(&dir.join(&name), &bytes);
    }
}

/// The seed at `path`: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the file.
fn written_or_held(path: &std::path::Path, bytes: &[u8]) {
    if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    assert_eq!(
        std::fs::read(path).ok().as_deref(),
        Some(bytes),
        "{} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p cert-files seeds",
        path.display()
    );
}

// ----- The seeds of `pkcs12_inside` -----

/// A seal of `pkcs12_inside`.
fn sealed_by(password: Password, digest: Digest, way: Way) -> Seal {
    Seal {
        password,
        digest,
        way,
    }
}

/// The seeds of `pkcs12_inside`, each an input of the sealer, with what the reader makes of its
/// file. Each of the four passwords of a seal, each digest and each way leads at least one seed.
fn inside_seeds() -> Vec<(&'static str, Vec<u8>, Expect)> {
    use Digest::{Sha1, Sha256};
    use Password::{Empty, EmptyBare, Other, Secret};
    use Way::{Aes, Plain, Rc2, TripleDes};
    // The authenticated safe of a file, as it stands, with a MAC of the sealer.
    let plain = |name, file: &[u8], password: Password, digest, expect| {
        let content = Edit::of(file).safes.to_der().unwrap();
        let input = pkcs12_seal::input(sealed_by(password, digest, Plain), &content);
        (name, input, expect)
    };
    // The bags of one safe that the sealer encrypts.
    let sealed = |name, bags: &[Vec<u8>], seal: Seal, expect| {
        let input = pkcs12_seal::input(seal, &tlv(0x30, &bags.concat()));
        (name, input, expect)
    };
    // The bags of one safe in the clear, in the authenticated safe of a file of OpenSSL.
    let clear = |name, bags: &[Vec<u8>], expect| {
        let file = super::chain::file_of(bags, SECRET);
        plain(name, &file, Secret, Sha256, expect)
    };
    let opens = Expect::Opens;
    let after = |refusal| Expect::After(SECRET, refusal);
    let refusing = refusing_bags();
    let chain = [
        certificate(CHAIN_ROOT),
        key(),
        certificate(CHAIN_LEAF),
        certificate(CHAIN_CA),
    ];
    let cert = certificate(CERT_DER);
    // A leaf and its root, two that issued each other off the chain, and a copy of the leaf.
    let (leaf, root) = (certificate(&issued("l", "r", 1)), issued("r", "r", 2));
    let noted = [
        key(),
        leaf.clone(),
        certificate(&root),
        certificate(&issued("a", "b", 3)),
        certificate(&issued("b", "a", 4)),
        leaf,
    ];
    let unreadable = || Unopened::Unreadable {
        reason: String::new(),
    };
    vec![
        plain("openssl3-iter-8", ITER_8, Secret, Sha256, opens(SECRET)),
        plain(
            "openssl3-legacy-iter-8",
            testdata!("openssl3-legacy-iter-8.p12"),
            Secret,
            Sha1,
            opens(SECRET),
        ),
        plain(
            "openssl3-keybag-iter-8",
            testdata!("openssl3-keybag-iter-8.p12"),
            Secret,
            Sha256,
            opens(SECRET),
        ),
        plain(
            "openssl3-nocertpbe-iter-8",
            testdata!("openssl3-nocertpbe-iter-8.p12"),
            Secret,
            Sha256,
            opens(SECRET),
        ),
        plain(
            "openssl3-clear-iter-8",
            testdata!("openssl3-clear-iter-8.p12"),
            Secret,
            Sha1,
            opens(SECRET),
        ),
        plain(
            "openssl3-chain-iter-8",
            testdata!("openssl3-chain-iter-8.p12"),
            Secret,
            Sha256,
            opens(SECRET),
        ),
        plain(
            "openssl3-empty-iter-8",
            EMPTY_ITER_8,
            Empty,
            Sha256,
            opens(""),
        ),
        // The bare form opens a file of PBES2 too, which takes the empty text as no bytes.
        plain(
            "openssl3-empty-bare-iter-8",
            EMPTY_ITER_8,
            EmptyBare,
            Sha1,
            opens(""),
        ),
        plain(
            "openssl3-other-iter-8",
            testdata!("openssl3-other-iter-8.p12"),
            Other,
            Sha256,
            opens(OTHER),
        ),
        plain("large-names", &large_names(), Secret, Sha256, opens(SECRET)),
        // Rules 11, 9 and 10, in the order of `refusing_bags`.
        clear(
            "clear-crl-bag",
            &refusing[0],
            after(Unopened::BagType { kind: CRL_BAG }),
        ),
        clear(
            "clear-sdsi-certificate",
            &refusing[1],
            after(Unopened::CertificateType {
                kind: SDSI_CERTIFICATE,
            }),
        ),
        clear("clear-no-key", &refusing[2], after(Unopened::NoKey)),
        clear(
            "clear-two-keys",
            &refusing[3],
            after(Unopened::ManyKeys { count: 2 }),
        ),
        clear(
            "clear-no-certificate",
            &refusing[4],
            after(Unopened::NoCertificate),
        ),
        clear("clear-no-leaf", &refusing[5], after(Unopened::NoLeaf)),
        clear(
            "clear-two-leaves",
            &refusing[6],
            after(Unopened::TwoLeaves {
                first: 1,
                second: 2,
            }),
        ),
        clear(
            "clear-one-place",
            &refusing[7],
            after(Unopened::OnePlace {
                issued: 1,
                first: 2,
                second: 3,
            }),
        ),
        clear(
            "clear-cycle",
            &refusing[8],
            after(Unopened::Cycle { at: 2 }),
        ),
        clear(
            "clear-certificate-unreadable",
            &refusing[9],
            after(Unopened::CertificateUnreadable {
                place: 1,
                reason: String::new(),
            }),
        ),
        // One safe that the sealer encrypts.
        sealed(
            "aes-key-and-certificate",
            &[key(), cert.clone()],
            sealed_by(Secret, Sha256, Aes),
            opens(SECRET),
        ),
        // The shrouded key of OpenSSL, with `-iter 8`, inside the decrypted safe.
        sealed(
            "aes-shrouded-key",
            &[plain_bags(&Edit::of(ITER_8)).remove(0), cert.clone()],
            sealed_by(Secret, Sha1, Aes),
            opens(SECRET),
        ),
        sealed(
            "aes-chain-empty",
            &chain,
            sealed_by(Empty, Sha256, Aes),
            opens(""),
        ),
        sealed(
            "3des-chain-bare",
            &chain,
            sealed_by(EmptyBare, Sha1, TripleDes),
            opens(""),
        ),
        sealed(
            "aes-notes",
            &noted,
            sealed_by(Other, Sha1, Aes),
            opens(OTHER),
        ),
        sealed(
            "rc2-key",
            &[key(), cert.clone()],
            sealed_by(Secret, Sha1, Rc2),
            after(Unopened::KeyUnderRc2),
        ),
        // The control of rule 8: certificates alone pass under RC2, and the file has no key.
        sealed(
            "rc2-certificate",
            std::slice::from_ref(&cert),
            sealed_by(Other, Sha256, Rc2),
            Expect::After(OTHER, Unopened::NoKey),
        ),
        sealed(
            "3des-nested-safe",
            &[bag(SAFE_CONTENTS_BAG, &tlv(0x30, &key()))],
            sealed_by(Secret, Sha256, TripleDes),
            after(Unopened::NestedSafe),
        ),
        sealed(
            "aes-17-bags",
            &vec![cert.clone(); 17],
            sealed_by(Secret, Sha256, Aes),
            after(Unopened::TooManyBags),
        ),
        sealed(
            "aes-not-der",
            &[b"not DER".to_vec()],
            sealed_by(Secret, Sha256, Aes),
            after(unreadable()),
        ),
    ]
}

#[test]
fn inside_seeds_are_written_and_hold() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/pkcs12_inside");
    let seeds = inside_seeds();
    for (name, input, expect) in &seeds {
        let sealed = pkcs12_seal::seal(input).expect("a seed has a seal");
        assert_eq!(
            pkcs12_seal::input(sealed.seal, &input[1..]),
            *input,
            "{name}"
        );
        holds(name, &sealed.file, expect, Bounds::FUZZ);
        holds(name, &sealed.file, expect, Bounds::FILE);
        written_or_held(&dir.join(name), input);
    }
    // Every password, digest and way of a seal leads a seed.
    let seals: Vec<Seal> = seeds
        .iter()
        .filter_map(|(_, input, _)| pkcs12_seal::seal(input))
        .map(|sealed| sealed.seal)
        .collect();
    for password in [
        Password::Secret,
        Password::Empty,
        Password::EmptyBare,
        Password::Other,
    ] {
        assert!(
            seals.iter().any(|seal| seal.password == password),
            "{password:?}"
        );
    }
    for digest in [Digest::Sha256, Digest::Sha1] {
        assert!(seals.iter().any(|seal| seal.digest == digest), "{digest:?}");
    }
    for way in [Way::Plain, Way::Aes, Way::TripleDes, Way::Rc2] {
        assert!(seals.iter().any(|seal| seal.way == way), "{way:?}");
    }
}
