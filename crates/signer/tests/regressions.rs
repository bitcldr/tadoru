//! Each seed and each found input of the fuzz targets `key_file` and `pkcs8_import`, replayed under
//! `cargo test`. The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p signer seeds`. The
//! keys in them are test keys.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/key_input.rs"]
mod key_input;
mod support;

use std::path::{Path, PathBuf};

use signer::KeyRole::{Csk, Ksk, Zsk};
use signer::RolloverState::{Active, Incoming, Outgoing};
use signer::{KeyFile, KeyMode, SigningAlgorithm};
use support::{apex, ed25519, ed25519_file, p256, padded_ed25519, pem, rsa_key, stored, text};

/// The files of a target, a good one first or a bad one, by name.
fn seeds() -> Vec<(&'static str, &'static str, bool, Vec<u8>)> {
    let split = [(Ksk, Active), (Zsk, Active), (Zsk, Outgoing)];
    let split = text(&ed25519_file(KeyMode::KskZsk, &split).unwrap());
    let two = text(&ed25519_file(KeyMode::Csk, &[(Csk, Active), (Csk, Incoming)]).unwrap());
    let single = |algorithm, file: &[u8]| {
        let keys = vec![stored(algorithm, Csk, Active, file)];
        let apex = apex("example.org.");
        text(&KeyFile::new(1, &apex, algorithm, KeyMode::Csk, keys).unwrap())
    };
    let rsa = rsa_key("rsa-2048").pkcs8;
    let one = single(SigningAlgorithm::EcdsaP256Sha256, &p256());
    let block = pem("PRIVATE KEY", &ed25519(1));
    vec![
        ("key_file", "p256", true, one.clone().into()),
        (
            "key_file",
            "rsa",
            true,
            single(SigningAlgorithm::RsaSha256, &rsa).into(),
        ),
        ("key_file", "split", true, split.into()),
        ("key_file", "rollover", true, two.clone().into()),
        (
            "key_file",
            "count",
            false,
            two.replace("keys = 2", "keys = 1").into(),
        ),
        (
            "key_file",
            "version-2",
            false,
            one.replace("version = 1", "version = 2").into(),
        ),
        ("pkcs8_import", "p256-der", true, p256()),
        ("pkcs8_import", "rsa-der", true, rsa),
        ("pkcs8_import", "ed25519-der", true, ed25519(1)),
        ("pkcs8_import", "attributes", true, padded_ed25519(600)),
        ("pkcs8_import", "ed25519-pem", true, block.clone().into()),
        (
            "pkcs8_import",
            "crlf-pem",
            true,
            block.replace('\n', "\r\n").into(),
        ),
        (
            "pkcs8_import",
            "encrypted-pem",
            false,
            pem("ENCRYPTED PRIVATE KEY", &ed25519(1)).into(),
        ),
        ("pkcs8_import", "two-pem", false, block.repeat(2).into()),
    ]
}

fn takes(target: &str, data: &[u8]) -> bool {
    match target {
        "key_file" => key_input::key_file(data).is_none(),
        "pkcs8_import" => key_input::pkcs8_import(data),
        _ => panic!("{target} is no target"),
    }
}

fn folder(kind: &str, target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join(target)
}

/// The seeds on the disk are those of this file, and each one does what it is for.
#[test]
fn the_seeds_are_current() {
    for (target, name, taken, data) in seeds() {
        let path = folder("seeds", target).join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &data).unwrap();
        }
        let held = std::fs::read(&path).expect(name);
        assert!(held == data, "{name} is not what this file makes");
        assert_eq!(takes(target, &data), taken, "{name}");
    }
}

/// Every input that a fuzz run found. A new one joins with its copy into the folder.
#[test]
fn each_found_input_is_replayed() {
    for target in ["key_file", "pkcs8_import"] {
        let Ok(entries) = std::fs::read_dir(folder("regressions", target)) else {
            continue;
        };
        for entry in entries {
            takes(target, &std::fs::read(entry.unwrap().path()).unwrap());
        }
    }
}

/// 2000 texts, each a good file with a part of another one, or with octets that a small generator
/// gives. None panics, and each one that reads keeps the rules of the target.
#[test]
fn a_mixed_file_never_panics() {
    let good: Vec<Vec<u8>> = seeds().into_iter().map(|(.., data)| data).collect();
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    for _ in 0..2000 {
        let mut data = good[next(good.len())].clone();
        let other = &good[next(good.len())];
        let (at, from) = (next(data.len()), next(other.len()));
        let length = next(40).min(data.len() - at).min(other.len() - from);
        data[at..at + length].copy_from_slice(&other[from..from + length]);
        let at = next(data.len());
        data[at] = next(256) as u8;
        key_input::key_file(&data);
        key_input::pkcs8_import(&data);
    }
}
