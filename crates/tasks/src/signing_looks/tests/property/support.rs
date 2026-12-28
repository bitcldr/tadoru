//! What the model of the truth takes from the tests of `signer`.

use signer::{Import, SigningAlgorithm, StoredKey};

use super::*;

pub(super) fn apex(text: &str) -> Name<'static> {
    name(text)
}

pub(super) fn stored(
    algorithm: SigningAlgorithm,
    role: KeyRole,
    state: RolloverState,
    file: &[u8],
) -> StoredKey {
    let import = Import::read_from(&mut &file[..]).unwrap();
    import.key(algorithm, role, state).unwrap()
}

/// The PKCS #8 file of the Ed25519 key with the number `number`.
pub(super) fn ed25519(number: u32) -> Vec<u8> {
    let head = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let mut private = [0xE7; 32];
    private[..4].copy_from_slice(&number.to_be_bytes());
    [&head[..], &private].concat()
}
