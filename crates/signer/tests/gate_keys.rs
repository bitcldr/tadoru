//! The key files of the signed zones of `tools/differential/run.sh --signing-gate` and
//! `--rollover-gate`. Each one runs its ignored test here and then has BIND judge what the server signs
//! with these keys. Each key is a test key of `support`, so a run that fails signs the same way again.
//! None is a secret.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use dns_proto::Name;
use signer::{KeyFile, KeyMode, KeyRole, RolloverState, SigningAlgorithm};
use support::{ed25519, p256, rsa_key, stored};

/// The directory of the variable, which stands for `secrets/dnssec` of a state root.
fn directory() -> PathBuf {
    PathBuf::from(std::env::var_os("TADORU_GATE_KEYS").expect("TADORU_GATE_KEYS"))
}

/// Writes `file` as the key file of `zone` below `to`, whose directory is the name with dashes for dots.
fn write_key_file(to: &Path, zone: &str, file: &KeyFile) {
    let directory = to.join(zone.replace('.', "-"));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join("keys.toml"))
        .unwrap();
    file.write_to(&out).unwrap();
}

/// Writes a key file for each zone and prints how many. The script names the same six zones.
#[test]
#[ignore = "writes key files for tools/differential/run.sh, named by TADORU_GATE_KEYS"]
fn key_files_are_written_for_the_signing_gate() {
    let to = directory();
    let algorithms = [
        (
            "rsa",
            SigningAlgorithm::RsaSha256,
            rsa_key("rsa-2048").pkcs8,
        ),
        ("p256", SigningAlgorithm::EcdsaP256Sha256, p256()),
        ("ed", SigningAlgorithm::Ed25519, ed25519(3)),
    ];
    let mut written = 0;
    for (short, algorithm, octets) in &algorithms {
        for form in ["nsec", "nsec3"] {
            let zone = format!("{short}-{form}.gate.example");
            let apex = Name::from_text(&zone).unwrap();
            let keys = vec![stored(
                *algorithm,
                KeyRole::Csk,
                RolloverState::Active,
                octets,
            )];
            let file = KeyFile::new(1, &apex, *algorithm, KeyMode::Csk, keys).unwrap();
            write_key_file(&to, &zone, &file);
            written += 1;
        }
    }
    println!("{written} key files");
}

/// Writes the key file of a zone with a KSK and a ZSK. No command makes one yet, so the gate of the
/// rollover starts from it.
#[test]
#[ignore = "writes a key file for tools/differential/run.sh, named by TADORU_GATE_KEYS"]
fn a_key_file_is_written_for_the_rollover_gate() {
    let zone = "split.gate.example";
    let keys = [(KeyRole::Ksk, 1), (KeyRole::Zsk, 2)].map(|(role, number)| {
        let octets = ed25519(number);
        stored(
            SigningAlgorithm::Ed25519,
            role,
            RolloverState::Active,
            &octets,
        )
    });
    let apex = Name::from_text(zone).unwrap();
    let (algorithm, mode) = (SigningAlgorithm::Ed25519, KeyMode::KskZsk);
    let file = KeyFile::new(1, &apex, algorithm, mode, keys.into()).unwrap();
    write_key_file(&directory(), zone, &file);
}
