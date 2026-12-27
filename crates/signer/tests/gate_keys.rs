//! The key files of the signed zones of `tools/differential/run.sh --signing-gate`, which runs the
//! ignored test here and then has BIND and delv judge what the server signs with these keys. Each
//! key is a test key of `support`, so a run that fails signs the same way again. None is a secret.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::PathBuf;

use dns_proto::Name;
use signer::{KeyFile, KeyMode, KeyRole, RolloverState, SigningAlgorithm};
use support::{ed25519, p256, rsa_key, stored};

/// Writes `ZONE/keys.toml` for each zone into the directory of the variable, as the directory
/// `secrets/dnssec` of a state root holds them, and prints how many. `ZONE` is the name of the zone
/// with dashes for dots. The script names the same six zones.
#[test]
#[ignore = "writes key files for tools/differential/run.sh, named by TADORU_GATE_KEYS"]
fn key_files_are_written_for_the_signing_gate() {
    let to = PathBuf::from(std::env::var_os("TADORU_GATE_KEYS").expect("TADORU_GATE_KEYS"));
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
            written += 1;
        }
    }
    println!("{written} key files");
}
