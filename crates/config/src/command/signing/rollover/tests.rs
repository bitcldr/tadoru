use dns_proto::Name;
use signer::{KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, SigningAlgorithm, StoredKey};
use state::ActiveZsk;

use super::*;

const NOW: i64 = 1_800_000_000;

fn key(role: KeyRole, state: RolloverState) -> StoredKey {
    StoredKey::generate(NewKeyAlgorithm::EcdsaP256Sha256, role, state).unwrap()
}

fn file(mode: KeyMode, keys: Vec<StoredKey>) -> KeyFile {
    let apex = Name::from_text("a.test").unwrap();
    KeyFile::new(1, &apex, SigningAlgorithm::EcdsaP256Sha256, mode, keys).unwrap()
}

fn two_keys() -> KeyFile {
    let active = RolloverState::Active;
    let keys = vec![key(KeyRole::Ksk, active), key(KeyRole::Zsk, active)];
    file(KeyMode::KskZsk, keys)
}

/// What the witness says of a zone with `file` whose last look saw `zsk` first `days` days ago.
fn served(file: &KeyFile, zsk: Option<[u8; 32]>, days: i64) -> ServedSigned {
    ServedSigned {
        apex: b"\x01a\x04test\x00".to_vec(),
        since: UnixSeconds::new(0),
        key: Some(*file.identity().octets()),
        ds_ready: None,
        brought: None,
        zsk: zsk.map(|key| ActiveZsk {
            key,
            since: UnixSeconds::new(NOW - days * DAY),
        }),
    }
}

fn due(file: &KeyFile, served: &ServedSigned, days: Option<u16>) -> bool {
    is_due(file, served, days, UnixSeconds::new(NOW))
}

/// A key is due from the day that the policy says, and never with no such day.
/// Breaks: count the day before it. Take 0 days as due at once.
#[test]
fn a_key_is_due_after_its_days() {
    let file = two_keys();
    let of = |days| served(&file, signer::active_zsk(&file), days);
    assert!(!due(&file, &of(89), Some(90)));
    assert!(due(&file, &of(90), Some(90)));
    assert!(due(&file, &of(400), Some(90)));
    for days in [None, Some(0)] {
        assert!(!due(&file, &of(400), days), "{days:?}");
    }
    // The clock went back after the look.
    assert!(!due(&file, &of(-1), Some(90)));
    assert!(!due(&file, &of(i64::MIN / DAY), Some(90)));
}

/// After a change of keys, and before the next look, the row has the old key with its old time. That
/// says nothing of the new key, so the new key is not due.
/// Break: read the time with no look at its key.
#[test]
fn a_new_key_with_no_look_yet_is_not_due() {
    let (before, after) = (two_keys(), two_keys());
    let old = signer::active_zsk(&before);
    assert!(old.is_some() && old != signer::active_zsk(&after));
    assert!(due(&before, &served(&before, old, 400), Some(90)));
    assert!(!due(&after, &served(&after, old, 400), Some(90)));
    assert!(!due(&after, &served(&after, None, 400), Some(90)));
}

/// The time counts for the key file that signs what is served, and for the ZSK that is active in it.
/// Breaks: leave out the key file. Take the new ZSK of a rollover for the active one. Take a file with
/// one key for one with a ZSK.
#[test]
fn only_the_active_zsk_of_the_served_key_file_is_due() {
    let read = two_keys();
    let elsewhere = ServedSigned {
        key: Some(*two_keys().identity().octets()),
        ..served(&read, signer::active_zsk(&read), 400)
    };
    assert!(!due(&read, &elsewhere, Some(90)));

    let active = RolloverState::Active;
    let (old, new) = (
        key(KeyRole::Zsk, active),
        key(KeyRole::Zsk, RolloverState::Incoming),
    );
    let digest = new.key().dnskey().clone();
    let rolling = file(KeyMode::KskZsk, vec![new, key(KeyRole::Ksk, active), old]);
    let found = rolling.keys().iter().find(|key| key.state() == active);
    assert!(found.is_some_and(|key| *key.key().dnskey() != digest));
    let of_active = signer::active_zsk(&rolling);
    assert!(due(&rolling, &served(&rolling, of_active, 400), Some(90)));

    let single = file(KeyMode::Csk, vec![key(KeyRole::Csk, active)]);
    assert_eq!(signer::active_zsk(&single), None);
    assert!(!due(&single, &served(&single, None, 400), Some(90)));
}
