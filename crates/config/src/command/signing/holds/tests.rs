use signer::{KeyMode, SigningAlgorithm};
use zone::PolicyAlgorithm;
use zone::signed_file::Denial;

use super::*;

/// Each read of a key file, for a zone that is on and whose name was served with `served`.
/// Breaks: a read that failed holds the zone. A key file whose name the store does not know is another
/// one.
#[test]
fn only_a_key_file_that_reads_as_another_one_holds_a_signed_zone() {
    let policy = SigningPolicy::new(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec, 14, false);
    let [served, other] = [1, 2].map(|octet| KeyFileId::from_octets([octet; 32]));
    let reads = |identity, algorithm| {
        KeyRead::Reads(Reads {
            identity,
            algorithm,
            mode: KeyMode::Csk,
        })
    };
    let two_keys = KeyRead::Reads(Reads {
        identity: served,
        algorithm: SigningAlgorithm::EcdsaP256Sha256,
        mode: KeyMode::KskZsk,
    });
    let (own, ed25519) = (SigningAlgorithm::EcdsaP256Sha256, SigningAlgorithm::Ed25519);
    let fault = |error: KeyFileError| KeyRead::Fault(KeyFileFault::Content(error));
    let step = KeyRead::Fault(KeyFileFault::Step {
        step: "a read",
        code: None,
    });
    for (read, known, expected) in [
        (reads(served, own), Some(served), AtStart::Stays),
        (reads(served, ed25519), Some(served), AtStart::TableDiffers),
        (two_keys, Some(served), AtStart::TableDiffers),
        (
            reads(other, own),
            Some(served),
            AtStart::Hold(HoldWord::Archive),
        ),
        (
            reads(other, ed25519),
            Some(served),
            AtStart::Hold(HoldWord::Archive),
        ),
        // The row can have no key file, and then nothing says that this is another one.
        (reads(other, own), None, AtStart::Stays),
        (
            fault(KeyFileError::OtherApex),
            Some(served),
            AtStart::Hold(HoldWord::None),
        ),
        (
            KeyRead::Missing,
            Some(served),
            AtStart::NoKey(KeyRead::Missing),
        ),
        (
            KeyRead::NotOpen,
            Some(served),
            AtStart::NoKey(KeyRead::NotOpen),
        ),
        (step, Some(served), AtStart::NoKey(step)),
        (
            fault(KeyFileError::Version),
            Some(served),
            AtStart::NoKey(fault(KeyFileError::Version)),
        ),
        (
            KeyRead::Fault(KeyFileFault::Linked),
            Some(served),
            AtStart::NoKey(KeyRead::Fault(KeyFileFault::Linked)),
        ),
    ] {
        assert_eq!(judge(read, known, &policy), expected, "{read:?}");
    }
}

/// A start asks nothing of a name that is held already, because its hold says what it needs.
/// Break: each protected name is asked again.
#[test]
fn a_start_asks_only_the_names_that_are_served_signed() {
    let apex = b"\x07example\x04test\x00".to_vec();
    let held = Protected::default().with_held([apex]);
    assert_eq!(held.served_names().count(), 0);
}
