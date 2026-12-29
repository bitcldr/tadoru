use dns_proto::Name;
use signer::{KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, SigningAlgorithm, StoredKey};
use state::ActiveZsk;

use super::*;
use crate::command::witness::tests::sweeps::clock_with;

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
        started: None,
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
    // No clock gives this time, and it says nothing of the age.
    let mut far = of(0);
    if let Some(seen) = &mut far.zsk {
        seen.since = UnixSeconds::new(i64::MIN);
    }
    assert!(!due(&file, &far, Some(90)));
}

/// In a process with the pace of a test, a day of a key is 10 seconds.
/// Break: the age of a key keeps its days there.
#[cfg(debug_assertions)]
#[test]
fn a_day_of_a_key_is_short_where_a_test_asks_for_it() {
    const WORD: &str = "TADORU_TEST_SIGNING_PACE";
    let old_enough = |age| {
        let now = UnixSeconds::new(NOW);
        is_of_age(UnixSeconds::new(NOW - age), Some(30), now)
    };
    let is_paced = std::env::var_os(WORD).is_some();
    assert_eq!(old_enough(300), is_paced);
    assert!(!old_enough(299));
    assert!(old_enough(30 * DAY) && !old_enough(-1));
    if !is_paced {
        let name =
            "command::signing::rollover::tests::a_day_of_a_key_is_short_where_a_test_asks_for_it";
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact"])
            .env(WORD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success() && said.contains("1 passed"), "{said}");
    }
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

    // The new ZSK is the first key of the file, and signs nothing yet.
    let active = RolloverState::Active;
    let plain = two_keys();
    let old = signer::active_zsk(&plain);
    let mut keys = plain.into_keys();
    keys.insert(0, key(KeyRole::Zsk, RolloverState::Incoming));
    let rolling = file(KeyMode::KskZsk, keys);
    let of_active = signer::active_zsk(&rolling);
    assert!(old.is_some() && of_active == old);
    assert!(due(&rolling, &served(&rolling, of_active, 400), Some(90)));

    let single = file(KeyMode::Csk, vec![key(KeyRole::Csk, active)]);
    assert_eq!(signer::active_zsk(&single), None);
    assert!(!due(&single, &served(&single, None, 400), Some(90)));
}

/// A new key whose tag a key of the zone has is made again, and a start that never gets another tag
/// ends. Each other refusal ends it at once.
/// Breaks: the first such tag ends the start. The tries have no end.
#[test]
fn a_start_makes_another_key_for_a_taken_tag() {
    let (apex, zone) = (Name::from_text("a.test").unwrap(), two_keys());
    let mut octets = tempfile::NamedTempFile::new().unwrap();
    zone.write_to(octets.as_file()).unwrap();
    let mut held = Vec::new();
    std::io::Seek::rewind(&mut octets).unwrap();
    std::io::Read::read_to_end(&mut octets, &mut held).unwrap();
    let read = || Ok(KeyFile::read_from(&apex, &mut held.as_slice()).unwrap());
    let tags: Vec<u16> = (zone.keys().iter())
        .map(|key| key.key().dnskey().key_tag())
        .collect();
    let made = |is_taken: bool| loop {
        let key = key(KeyRole::Zsk, RolloverState::Incoming);
        if tags.contains(&key.key().dnskey().key_tag()) == is_taken {
            return key;
        }
    };
    for (taken, is_made) in [(0, true), (1, true), (2, true), (8, false)] {
        let mut calls = 0;
        let started = started(
            read,
            |_| {
                calls += 1;
                Ok(made(calls <= taken))
            },
            2,
        );
        assert_eq!(started.is_ok(), is_made, "{taken}");
        assert_eq!(calls, (taken + 1).min(MOST_KEYS_MADE), "{taken}");
    }
    let mut calls = 0;
    let old = started(
        read,
        |_| {
            calls += 1;
            Ok(made(false))
        },
        1,
    );
    assert!(old.is_err() && calls == 1);
    assert!(new_key(KeyRole::Zsk, SigningAlgorithm::RsaSha256).is_err());
}

/// A look is good while it is under one hour old. One of another boot has no age.
/// Breaks: a look of one whole hour is good. The bound has a second of room.
#[test]
fn a_look_is_good_for_an_hour() {
    let hour = Duration::from_secs(60 * 60);
    assert!(is_fresh(Some(Duration::ZERO)));
    assert!(is_fresh(Some(hour - Duration::from_nanos(1))));
    assert!(!is_fresh(Some(hour)));
    assert!(!is_fresh(None));
}

/// The transaction of a step asks again for a look that spoke after the marks were held: it says so
/// with no wait for them.
/// Breaks: the transaction asks for the age alone, or for the first wait alone.
#[test]
fn a_look_that_speaks_while_the_marks_are_held_takes_the_step_back() {
    let (_dir, clock) = clock_with(
        u64::try_from(NOW).unwrap(),
        tadoru_core::Clock::Synchronized,
    );
    let now = clock.with_signing_time(Ask::default(), |moment| moment.wait);
    let now = now.unwrap();
    let wait = SigningWait {
        apex: b"\x01a\x04test\x00".to_vec(),
        kind: WaitKind::Dnskey,
        restore: None,
        key_identity: None,
        serial: None,
        needed_ms: 0,
        proved_ms: 0,
        boot_id: [0; 16],
        boot_ms: 0,
        goal: 0,
        revision: 1,
    };
    let other = SigningWait {
        kind: WaitKind::Signature,
        ..wait.clone()
    };
    let rests = Rests::Looked(Box::new(Looked {
        waits: vec![other, wait.clone()],
        goal: 0,
        facts: Vec::new(),
        ds_ttl: DsTtlSeen::default(),
        look: now,
        ends: Ends::Nothing,
    }));
    let seen = OldSeen::default();
    let marks = rests.hold(&seen, &now).unwrap();
    assert!(rests.is_good(&clock, marks.as_ref()));
    seen.say(&wait);
    assert!(!rests.is_good(&clock, marks.as_ref()));
}
