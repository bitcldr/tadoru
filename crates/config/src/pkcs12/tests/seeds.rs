//! The seeds of the fuzz target `pkcs12_read`, in `fuzz/seeds/pkcs12_read/`: the files of OpenSSL
//! with `-iter 8`, which open within the bounds of a fuzz build, and files that the encoder makes
//! of `openssl3-iter-8.p12` and `openssl3-empty-iter-8.p12`. They are written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held
//! to the files. Each seed is held to what the reader makes of it within the bounds of a fuzz build,
//! and to the same verdict within the bounds of a server.

use der::Encode;
use der::asn1::ObjectIdentifier;

use super::{Edit, SECRET, bag_value, opened_within, plain_bags, tlv, with_plain_bags};
use crate::pkcs12::{Bounds, MAX_FILE, SHROUDED_KEY_BAG, Unopened};

macro_rules! testdata {
    ($name:literal) => {
        include_bytes!(concat!("../../../testdata/pkcs12/", $name)).as_slice()
    };
}

const ITER_8: &[u8] = testdata!("openssl3-iter-8.p12");
const EMPTY_ITER_8: &[u8] = testdata!("openssl3-empty-iter-8.p12");

/// The OID of the attribute that pads the file of 64 KiB, under the enterprise number for examples
/// (RFC 5612), which no reader gives a meaning.
const PADDING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.1");

/// The third password of the target, which `openssl3-other-iter-8.p12` alone takes.
const OTHER: &str = "another-password";

/// What the reader makes of a seed, with each of the three passwords of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// This password opens it, and the MAC refuses the other two.
    Opens(&'static str),
    /// The MAC refuses all three.
    Refused,
    /// All three find it unreadable.
    Unreadable,
    /// All three find it past 64 KiB.
    TooLarge,
}

fn seeds() -> Vec<(&'static str, Vec<u8>, Expect)> {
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
    vec![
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
    ]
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

/// What each password makes of a seed within these bounds.
fn holds(name: &str, seed: &[u8], expect: Expect, bounds: Bounds) {
    let results =
        [SECRET, "", OTHER].map(|password| (password, opened_within(seed, password, bounds).0));
    match expect {
        Expect::Opens(opener) => {
            for (password, result) in results {
                if password == opener {
                    assert!(result.is_ok(), "{name} {bounds:?}: {result:?}");
                } else {
                    assert_eq!(result.unwrap_err(), Unopened::Refused, "{name} {bounds:?}");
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

#[test]
fn seeds_are_written_and_hold() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/pkcs12_read");
    for (name, bytes, expect) in seeds() {
        holds(name, &bytes, expect, Bounds::FUZZ);
        holds(name, &bytes, expect, Bounds::FILE);
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(bytes),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds"
        );
    }
}
