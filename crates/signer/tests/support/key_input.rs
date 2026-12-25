//! What the fuzz targets `key_file` and `pkcs8_import` hold the two readers to. The targets and
//! `tests/regressions.rs` share this file.
//!
//! - `key_file`: an input is a whole file of the zone `example.org.`. The reader never panics. If
//!   it takes the file, the same parts make a file with the same identity, which is that of the
//!   octets, so each content has one spelling. A file that is cut or has one more octet is refused.
//!   The readers of the revision alone and of the apex alone never panic, and give the same one.
//! - `pkcs8_import`: an input is a whole import. The reader never panics. If a DER file loads, its
//!   PEM form gives the same DNSKEY.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use dns_proto::Name;
use signer::{Import, KeyFile, KeyFileError, KeyFileId, KeyRole, RolloverState, SigningAlgorithm};

/// Holds the reader of a key file to its rules, and gives its error.
pub fn key_file(data: &[u8]) -> Option<KeyFileError> {
    let Some(apex) = Name::from_text("example.org.") else {
        panic!("the apex is a name");
    };
    let revision = KeyFile::revision_of(&apex, &mut &data[..]);
    let head = KeyFile::apex_of(&mut &data[..]);
    let file = match KeyFile::read_from(&apex, &mut &data[..]) {
        Ok(file) => file,
        Err(error) => return Some(error),
    };
    assert_eq!(KeyFileId::read_from(&mut &data[..]), Ok(file.identity()));
    assert_eq!(revision, Ok(file.revision()));
    assert_eq!(head.as_ref(), Ok(file.apex()));
    let longer = [data, b"\n"].concat();
    for other in [&data[..data.len() - 1], &longer] {
        assert!(KeyFile::read_from(&apex, &mut &other[..]).is_err());
    }
    let identity = file.identity();
    let (revision, algorithm, mode) = (file.revision(), file.algorithm(), file.mode());
    let again = KeyFile::new(revision, &apex, algorithm, mode, file.into_keys());
    assert_eq!(again.map(|file| file.identity()).ok(), Some(identity));
    None
}

/// Holds the import to its rules, and says whether a key came out.
pub fn pkcs8_import(data: &[u8]) -> bool {
    let load = |data: &[u8], algorithm| {
        Import::read_from(&mut &data[..])
            .and_then(|import| import.key(algorithm, KeyRole::Csk, RolloverState::Active))
    };
    let mut loads = false;
    for algorithm in [
        SigningAlgorithm::RsaSha256,
        SigningAlgorithm::EcdsaP256Sha256,
        SigningAlgorithm::Ed25519,
    ] {
        if let Ok(key) = load(data, algorithm) {
            loads = true;
            if data.first() == Some(&0x30) {
                let pem = format!(
                    "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                    STANDARD.encode(data)
                );
                let other = load(pem.as_bytes(), algorithm);
                let other = other.ok().map(|other| other.key().dnskey().clone());
                assert_eq!(other.as_ref(), Some(key.key().dnskey()));
            }
        }
    }
    loads
}
