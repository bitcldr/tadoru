use dns_proto::{DigestType, Ds, Name};
use signer::{
    DsSet, KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, SigningAlgorithm, StoredKey,
};
use zone::signed_file::Denial;
use zone::{PolicyAlgorithm, SigningPolicy};

use super::*;

fn stored(role: KeyRole, state: RolloverState) -> StoredKey {
    StoredKey::generate(NewKeyAlgorithm::EcdsaP256Sha256, role, state).unwrap()
}

fn file_of(keys: Vec<StoredKey>, mode: KeyMode) -> KeyFile {
    let apex = Name::from_text("example.test").unwrap();
    KeyFile::new(1, &apex, SigningAlgorithm::EcdsaP256Sha256, mode, keys).unwrap()
}

fn ds(file: &KeyFile, at: usize) -> Ds<'static> {
    file.keys()[at].key().ds(file.apex()).unwrap()
}

fn names(set: Vec<Ds<'static>>) -> ParentEvidence {
    ParentEvidence::Names(DsSet::new(set).unwrap())
}

fn table(algorithm: PolicyAlgorithm) -> Named {
    Named {
        apex: Name::from_text("example.test").unwrap(),
        policy: Some(SigningPolicy::new(algorithm, Denial::Nsec, 14, false)),
        enabled: true,
        kind: Kind::Primary,
    }
}

/// A try to end a hold needs the word `node`, the key file of the served version, a primary that is on
/// and whose table agrees with it, and a parent whose each DS is of a key that signs the set of keys. The incoming key alone
/// is enough, because late in a rollover the parent names only that one.
/// Breaks: each of the conditions left out. Only the active key counts. One DS that fits is enough.
#[test]
fn a_parent_that_names_the_keys_of_the_served_version_admits_a_try() {
    let keys = |states: &[RolloverState]| {
        let key = |state: &RolloverState| stored(KeyRole::Csk, *state);
        states.iter().map(key).collect::<Vec<_>>()
    };
    let one = file_of(keys(&[RolloverState::Active]), KeyMode::Csk);
    let other = file_of(keys(&[RolloverState::Active]), KeyMode::Csk);
    let two = file_of(
        keys(&[RolloverState::Active, RolloverState::Incoming]),
        KeyMode::Csk,
    );
    let same = table(PolicyAlgorithm::EcdsaP256Sha256);
    let admits = |file: &KeyFile, seen: &ParentEvidence| {
        evidence_admits(HoldWord::Node, (file, Some(file.identity())), &same, seen)
    };
    assert!(admits(&one, &names(vec![ds(&one, 0)])));
    assert!(admits(&two, &names(vec![ds(&two, 1)])));
    assert!(admits(&two, &names(vec![ds(&two, 0), ds(&two, 1)])));
    // A key of another file, and one that fits beside one that does not.
    assert!(!admits(&one, &names(vec![ds(&other, 0)])));
    assert!(!admits(&one, &names(vec![ds(&one, 0), ds(&other, 0)])));
    let own = ds(&one, 0);
    let unread = Ds::new(
        own.key_tag(),
        own.algorithm(),
        DigestType::new(250),
        vec![7; 32],
    );
    assert!(!admits(&one, &names(vec![own.clone(), unread])));
    for seen in [
        ParentEvidence::Unknown,
        ParentEvidence::Absent,
        ParentEvidence::AbsentUnsigned,
    ] {
        assert!(!admits(&one, &seen), "{seen:?}");
    }
    let seen = names(vec![own]);
    let served = Some(one.identity());
    for word in [HoldWord::Archive, HoldWord::None] {
        assert!(
            !evidence_admits(word, (&one, served), &same, &seen),
            "{word:?}"
        );
    }
    let node = HoldWord::Node;
    for served in [None, Some(other.identity())] {
        assert!(
            !evidence_admits(node, (&one, served), &same, &seen),
            "{served:?}"
        );
    }
    let ed25519 = table(PolicyAlgorithm::Ed25519);
    assert!(!evidence_admits(node, (&one, served), &ed25519, &seen));
    for zone in [
        Named {
            enabled: false,
            ..table(PolicyAlgorithm::EcdsaP256Sha256)
        },
        Named {
            policy: None,
            ..table(PolicyAlgorithm::EcdsaP256Sha256)
        },
        Named {
            kind: Kind::NeverSigned,
            ..table(PolicyAlgorithm::EcdsaP256Sha256)
        },
    ] {
        assert!(
            !evidence_admits(node, (&one, served), &zone, &seen),
            "{zone:?}"
        );
    }
}
