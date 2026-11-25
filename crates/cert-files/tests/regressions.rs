//! Every input that ever failed the `pkcs12_read` and `pkcs12_inside` fuzz targets, replayed under
//! `cargo test`, and the seeds of the targets, replayed here. The seeds are written by the encoder
//! of the tests of `cert_files::pkcs12` (`src/pkcs12/tests/seeds.rs`).
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`: a named test per
//! input stating what it must do, and a replay of every file so a new crash file joins by being
//! copied in.

// Tests panic on purpose: an input that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::PathBuf;

/// The input of the target `pkcs12_read` and what it holds the reader of a PKCS #12 file to.
#[path = "support/pkcs12_read.rs"]
mod pkcs12_read;

/// The sealer of the target `pkcs12_inside`, which makes a PKCS #12 file of an input with its MAC.
#[path = "support/pkcs12_seal.rs"]
mod pkcs12_seal;

/// What the target `pkcs12_inside` holds the reader to, behind the MAC of the sealer.
#[path = "support/pkcs12_inside.rs"]
mod pkcs12_inside;

fn target_dir(kind: &str, target: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join(target)
}

/// Every input file of `dir`, in a stable order. The README is not an input.
fn inputs(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));
    let mut found = Vec::new();
    for entry in entries {
        let path = entry.expect("an entry of the directory").path();
        let name = path
            .file_name()
            .expect("a file name")
            .to_string_lossy()
            .into_owned();
        // A file of the system, such as `.DS_Store`, is not an input either.
        if !path.is_file()
            || name.starts_with('.')
            || path.extension().is_some_and(|extension| extension == "md")
        {
            continue;
        }
        found.push((name, std::fs::read(&path).expect("an input file")));
    }
    found.sort();
    found
}

/// The seeds of `pkcs12_read` that open, each with the password that opens it. Every other seed is
/// refused.
const PKCS12_OPENS: &[(&str, pkcs12_read::Verdict)] = &[
    ("bags-3des-chain-bare", pkcs12_read::Verdict::Empty),
    ("bags-aes-chain-empty", pkcs12_read::Verdict::Empty),
    (
        "bags-aes-key-and-certificate",
        pkcs12_read::Verdict::Password,
    ),
    ("bags-aes-notes", pkcs12_read::Verdict::Other),
    ("bags-aes-shrouded-key", pkcs12_read::Verdict::Password),
    ("bare-empty-iter-8", pkcs12_read::Verdict::Empty),
    ("exactly-64-kib", pkcs12_read::Verdict::Password),
    ("large-names", pkcs12_read::Verdict::Password),
    ("openssl3-chain-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-clear-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-empty-iter-8", pkcs12_read::Verdict::Empty),
    ("openssl3-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-keybag-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-legacy-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-nocertpbe-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-other-iter-8", pkcs12_read::Verdict::Other),
    ("openssl3-sha1-iter-8", pkcs12_read::Verdict::Password),
];

/// Every seed of `pkcs12_read` holds the rules of the target. The files of OpenSSL, the bare form of
/// the empty password, the file of exactly 64 KiB and the files of the sealer that reach the bags
/// open with their password, and the rest are refused: among them a file whose MAC matches no
/// password, so that the rules of a MAC that fails run on a file that passes its preflight, and the
/// files of the sealer that are refused after the MAC. So the rules that a file that opens must hold
/// (a byte more or less is refused, and its chain names each place once) run on every file that
/// opens.
#[test]
fn pkcs12_seeds_hold() {
    let found = inputs(&target_dir("seeds", "pkcs12_read"));
    let mut opened = Vec::new();
    for (name, bytes) in &found {
        match pkcs12_read::check(bytes) {
            pkcs12_read::Verdict::Refused(_) => {}
            verdict => opened.push((name.as_str(), verdict)),
        }
    }
    assert_eq!(opened, PKCS12_OPENS);
    assert!(found.len() > PKCS12_OPENS.len(), "no refused seed");
}

/// Every file under `regressions/pkcs12_read/` holds the rules of the target. The target has found
/// no crash, so the directory holds no input, and this says so rather than passing on nothing.
#[test]
fn every_pkcs12_regression_holds() {
    let dir = target_dir("regressions", "pkcs12_read");
    assert!(
        inputs(&dir).is_empty(),
        "flip this assertion with the first crash file"
    );
    for (name, bytes) in inputs(&dir) {
        eprintln!("replaying {name}");
        let _ = pkcs12_read::check(&bytes);
    }
}

/// The seeds of `pkcs12_inside` that open, each with the password of its seal. Every other seed is
/// refused after the MAC, by a rule of the bags.
const PKCS12_INSIDE_OPENS: &[(&str, pkcs12_read::Verdict)] = &[
    ("3des-chain-bare", pkcs12_read::Verdict::Empty),
    ("aes-chain-empty", pkcs12_read::Verdict::Empty),
    ("aes-key-and-certificate", pkcs12_read::Verdict::Password),
    ("aes-notes", pkcs12_read::Verdict::Other),
    ("aes-shrouded-key", pkcs12_read::Verdict::Password),
    ("large-names", pkcs12_read::Verdict::Password),
    ("openssl3-chain-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-clear-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-empty-bare-iter-8", pkcs12_read::Verdict::Empty),
    ("openssl3-empty-iter-8", pkcs12_read::Verdict::Empty),
    ("openssl3-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-keybag-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-legacy-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-nocertpbe-iter-8", pkcs12_read::Verdict::Password),
    ("openssl3-other-iter-8", pkcs12_read::Verdict::Other),
];

/// Every seed of `pkcs12_inside` holds the rules of the target. The authenticated safes of the
/// files of OpenSSL and the safes that the sealer encrypts around a key and its chain open with the
/// password of their seal. The rest are refused after the MAC: a bag of another type, no key or two,
/// no certificate, a chain that does not order, a certificate that does not read, a key under RC2, a
/// safe inside a safe, 17 bags, and a decrypted safe that is not DER.
#[test]
fn pkcs12_inside_seeds_hold() {
    let found = inputs(&target_dir("seeds", "pkcs12_inside"));
    let mut opened = Vec::new();
    for (name, input) in &found {
        match pkcs12_inside::check(input).expect("a seed has a seal") {
            pkcs12_read::Verdict::Refused(_) => {
                // Refused after the MAC, which takes the password of the seal.
                let sealed = pkcs12_seal::seal(input).expect("a seal");
                let mut reached = cert_files::pkcs12::Reached::default();
                let password = cert_files::Password::new(sealed.seal.password.text());
                let refusal =
                    cert_files::pkcs12::open_noting(&sealed.file, &password, &mut reached)
                        .expect_err("a refused seed");
                assert!(reached.mac, "{name}: {refusal:?}");
            }
            verdict => opened.push((name.as_str(), verdict)),
        }
    }
    assert_eq!(opened, PKCS12_INSIDE_OPENS);
    assert!(found.len() > PKCS12_INSIDE_OPENS.len(), "no refused seed");
}

/// The first byte of an input is its seal: its five low bits read back as the byte that the sealer
/// writes, and the three high bits mean nothing. An input of no byte has no seal.
#[test]
fn every_seal_of_pkcs12_inside_reads_back() {
    assert_eq!(pkcs12_seal::seal(&[]), None);
    for byte in 0..=u8::MAX {
        let sealed = pkcs12_seal::seal(&[byte, 0x30, 0x00]).expect("a seal");
        assert_eq!(
            pkcs12_seal::input(sealed.seal, &[0x30, 0x00]),
            [byte & 0x1F, 0x30, 0x00],
            "{byte:#04x}"
        );
    }
}

/// Every file under `regressions/pkcs12_inside/` holds the rules of the target. The target has found
/// no crash, so the directory holds no input, and this says so rather than passing on nothing.
#[test]
fn every_pkcs12_inside_regression_holds() {
    let dir = target_dir("regressions", "pkcs12_inside");
    assert!(
        inputs(&dir).is_empty(),
        "flip this assertion with the first crash file"
    );
    for (name, input) in inputs(&dir) {
        eprintln!("replaying {name}");
        let _ = pkcs12_inside::check(&input);
    }
}
