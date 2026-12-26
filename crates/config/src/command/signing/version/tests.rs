//! A version is made only by the keys that the policy asks for.

use signer::{KeyRole, NewKeyAlgorithm, RolloverState, StoredKey};
use zone::signed_file::Denial;

use super::*;

/// A key file of `example.test` with one new key for each of `roles`.
fn keys(mode: KeyMode, roles: &[KeyRole], algorithm: NewKeyAlgorithm) -> KeyFile {
    let keys = roles
        .iter()
        .map(|role| StoredKey::generate(algorithm, *role, RolloverState::Active));
    let keys = keys.collect::<Result<Vec<_>, _>>().unwrap();
    let apex = dns_proto::Name::from_text("example.test").unwrap();
    KeyFile::new(1, &apex, algorithm.into(), mode, keys).unwrap()
}

/// The key file has the algorithm and the number of keys of the policy, or no version is made. Each one
/// alone refuses. Break: either of the two conditions out of `keys_fit`.
#[test]
fn a_key_file_of_another_form_makes_no_version() {
    let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let apex = dns_proto::Name::from_text("example.test").unwrap();
    let zone = Zone::read(zone::ZoneId::new("example-test").unwrap(), apex, text).unwrap();
    let p256 = NewKeyAlgorithm::EcdsaP256Sha256;
    let one = keys(KeyMode::Csk, &[KeyRole::Csk], p256);
    let two = keys(KeyMode::KskZsk, &[KeyRole::Ksk, KeyRole::Zsk], p256);
    let judged = |keys: &KeyFile, algorithm, split_keys| {
        let policy = SigningPolicy::new(algorithm, Denial::Nsec, 30, split_keys);
        let size = zone.signed_size(&keys.shape(), policy.denial());
        Sources::takes(keys, &policy, &size, 0)
    };
    let (asked, other) = (PolicyAlgorithm::EcdsaP256Sha256, PolicyAlgorithm::Ed25519);
    assert!(judged(&one, asked, false).is_ok());
    assert!(judged(&two, asked, true).is_ok());
    assert!(matches!(judged(&one, asked, true), Err(NotMade::OtherMode)));
    assert!(matches!(
        judged(&two, asked, false),
        Err(NotMade::OtherMode)
    ));
    for (keys, split_keys) in [(&one, false), (&two, true)] {
        let refused = judged(keys, other, split_keys);
        assert!(matches!(refused, Err(NotMade::OtherAlgorithm)));
    }
}
