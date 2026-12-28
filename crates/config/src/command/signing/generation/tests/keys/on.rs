//! Turning signing on: which change it is by what stands at the zone and at its key file, what a
//! repeat answers, and what each refusal leaves.

use signer::SigningAlgorithm;
use state::{NewOverride, OverrideEnd, OverrideWay};
use tadoru_core::rights::{Authority, Level, Rights, Section, Word};
use zone::PolicyAlgorithm;
use zone::signed_file::Denial;

use super::super::turns::outside;
use super::brought::Bare;
use super::doubts::new_pair;
use super::firsts::First;
use super::*;
use crate::command::signing::on::{
    KeyOutcome, SignChoice, SignOn, SignOnError, TurnedOn, made_keys,
};

type On = Result<TurnedOn, SignOnError>;

const NOTE: &str = "# a note of a person\n";

pub(super) fn on() -> SignOn {
    SignOn {
        old_ds_is_gone: None,
        zone: id(),
        algorithm: SignChoice::Keep,
        denial: SignChoice::Keep,
        signature_days: SignChoice::Keep,
        new_key: false,
        may_replace: true,
    }
}

pub(super) fn with_new_key() -> SignOn {
    SignOn {
        new_key: true,
        ..on()
    }
}

fn rsa() -> SignOn {
    SignOn {
        algorithm: SignChoice::Is(PolicyAlgorithm::RsaSha256),
        ..on()
    }
}

pub(super) fn ed25519() -> SignOn {
    SignOn {
        algorithm: SignChoice::Is(PolicyAlgorithm::Ed25519),
        ..on()
    }
}

fn turn_on(manager: &ConfigManager, name: &str, ask: &SignOn, authority: Authority) -> On {
    let by = (
        ChangeOrigin::Api {
            user: String::from("a"),
        },
        authority,
        tadoru_core::Acting::server(),
    );
    let name = CommandId::new(name).unwrap();
    manager.zones().signing().turn_on(&name, &by, ask, at(20))
}

impl Server {
    pub(super) fn on(&self, name: &str, ask: &SignOn) -> On {
        self.on_by(name, ask, Authority::Socket)
    }

    pub(super) fn on_by(&self, name: &str, ask: &SignOn, authority: Authority) -> On {
        turn_on(&self.manager, name, ask, authority)
    }

    fn meta(&self) -> String {
        let running = self.manager.generations.current().unwrap().unwrap();
        let meta = std::path::Path::new(META);
        self.manager.running_text(running, meta).unwrap()
    }

    /// A refusal of `ask` that leaves the zone, its settings, its key files and the ledger as they
    /// were.
    pub(super) fn refuses(&self, keys: &Store, ask: &SignOn, case: &str) -> SignOnError {
        let state = || {
            let names: Vec<_> = keys
                .names()
                .into_iter()
                .map(|name| (keys.octets(&name), name))
                .collect();
            (self.serves(), self.meta(), self.live.revision(), names)
        };
        let before = state();
        let refused = self.on("refused", ask).expect_err(case);
        assert!(state() == before, "{case}: {refused}");
        let id = CommandId::new("refused").unwrap();
        assert!(self.manager.control.get(&id).unwrap().is_none(), "{case}");
        refused
    }
}

/// A key file of `example.test` in the format of a rollover or of two keys, or with another algorithm.
pub(super) fn other_file(algorithm: NewKeyAlgorithm) -> Vec<u8> {
    let key = StoredKey::generate(algorithm, KeyRole::Csk, RolloverState::Active).unwrap();
    let apex = Name::from_text(APEX).unwrap();
    let file = KeyFile::new(4, &apex, algorithm.into(), KeyMode::Csk, vec![key]);
    octets_of(&file.unwrap())
}

fn split_file() -> Vec<u8> {
    let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
    let made = |role| StoredKey::generate(algorithm, role, RolloverState::Active).unwrap();
    let apex = Name::from_text(APEX).unwrap();
    let keys = vec![made(KeyRole::Ksk), made(KeyRole::Zsk)];
    let file = KeyFile::new(4, &apex, algorithm.into(), KeyMode::KskZsk, keys);
    octets_of(&file.unwrap())
}

/// The settings of a zone with no signature that asks for two keys, or for one.
pub(super) fn asks_for(two: bool) -> Payload {
    let text = format!("{PLAIN}[signing]\nenabled = false\nsplit_keys = {two}\n");
    replace(META, &text)
}

fn roles_in(keys: &Store) -> Vec<KeyRole> {
    let apex = Name::from_text(APEX).unwrap();
    let octets = keys.octets(CURRENT).unwrap();
    let file = KeyFile::read_from(&apex, &mut octets.as_slice()).unwrap();
    file.keys().iter().map(|key| key.key().role()).collect()
}

/// A key file with one key does not fit a zone that asks for two, and the other way round. The refusal has
/// both numbers. A new key is what the zone asks for, and the file of before has a retired name. A file
/// that fits is used.
/// Breaks: the number is not compared. The refusal has the number of the file twice. A new key is one key.
#[test]
fn the_zone_gets_as_many_keys_as_it_asks_for() {
    let one = other_file(NewKeyAlgorithm::EcdsaP256Sha256);
    for two in [false, true] {
        let zone = Bare::new(true);
        let server = zone.start();
        server.save("number", asks_for(two)).unwrap();
        let (fits, other, says, roles) = match two {
            false => (
                one.clone(),
                split_file(),
                "has two keys of ecdsap256sha256, and the zone asks for one key of ecdsap256sha256. ",
                vec![KeyRole::Csk],
            ),
            true => (
                split_file(),
                one.clone(),
                "has one key of ecdsap256sha256, and the zone asks for two keys of ecdsap256sha256. ",
                vec![KeyRole::Ksk, KeyRole::Zsk],
            ),
        };
        zone.keys.put(CURRENT, other.clone());
        let refused = server.refuses(&zone.keys, &on(), says).to_string();
        let way = match two {
            false => "With split_keys = true in its zone.toml the zone uses this file. --new-key",
            true => {
                "Take split_keys out of its zone.toml, and zsk_days too where the table has it, and the \
                 zone uses this file. --new-key"
            }
        };
        assert!(
            refused.contains(says) && refused.contains(way),
            "{two}: {refused}"
        );
        // No single setting makes a file fit that has another algorithm too.
        let refused = server.refuses(&zone.keys, &ed25519(), says).to_string();
        assert!(!refused.contains("uses this file"), "{two}: {refused}");
        // The server makes no RSA key, so no text offers one.
        let rsa = server.refuses(&zone.keys, &rsa(), says).to_string();
        let no_key = "This server makes no RSA key";
        assert!(
            rsa.contains(no_key) && !rsa.contains("--new-key"),
            "{two}: {rsa}"
        );
        assert_eq!(rsa.contains("so import one"), !two, "{two}: {rsa}");
        zone.keys.put(CURRENT, Vec::new());
        let damaged = server.refuses(&zone.keys, &self::rsa(), says);
        let is_rsa = match two {
            false => matches!(damaged, SignOnError::NoRsaKey(_)),
            true => matches!(damaged, SignOnError::NoRsaPair(_)),
        };
        assert!(is_rsa, "{two}: {damaged}");
        zone.keys.put(CURRENT, other.clone());
        let done = server.on("k", &with_new_key()).unwrap();
        let KeyOutcome::Made {
            retired: Some(name),
            ..
        } = &done.key
        else {
            panic!("{two}: {done:?}");
        };
        assert!(zone.keys.octets(name) == Some(other), "{two}");
        assert_eq!(roles_in(&zone.keys), roles);
        assert!(server.zone().signed().is_some(), "{two}");

        let zone = Bare::new(true);
        let server = zone.start();
        server.save("number", asks_for(two)).unwrap();
        zone.keys.put(CURRENT, fits);
        let done = server.on("k", &on()).unwrap();
        assert_eq!(done.key, KeyOutcome::InPlaceBefore, "{two}");
        assert!(server.zone().signed().is_some(), "{two}");
    }
}

/// The way from two keys to one that the refusal names works for a table with `zsk_days` too.
/// Break: the text names `split_keys` alone.
#[test]
fn the_way_to_one_key_takes_the_days_out_too() {
    let zone = Bare::new(true);
    let server = zone.start();
    let table = format!("{PLAIN}[signing]\nenabled = false\n");
    let two = format!("{table}split_keys = true\nzsk_days = 40\n");
    server.save("two", replace(META, &two)).unwrap();
    let refused = server.refuses(&zone.keys, &on(), "one key").to_string();
    assert!(refused.contains("and zsk_days too"), "{refused}");
    let half = format!("{table}zsk_days = 40\n");
    assert!(server.save("half", replace(META, &half)).is_err());
    server.save("one", replace(META, &table)).unwrap();
    let done = server.on("k", &on()).unwrap();
    assert_eq!(done.key, KeyOutcome::InPlaceBefore);
}

/// Two new keys never share a key tag: the second one is made again, and a maker that never gives another tag
/// ends the change.
/// Breaks: the first such pair is taken. The tries have no end.
#[test]
fn two_new_keys_have_two_tags() {
    let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
    let make = |role| StoredKey::generate(algorithm, role, RolloverState::Active).unwrap();
    let tag_of = |key: &StoredKey| key.key().dnskey().key_tag();
    // Two of a few hundred keys on each side share a tag.
    let mut ksks: BTreeMap<u16, StoredKey> = BTreeMap::new();
    let mut zsks: BTreeMap<u16, StoredKey> = BTreeMap::new();
    let pair = loop {
        let (ksk, zsk) = (make(KeyRole::Ksk), make(KeyRole::Zsk));
        ksks.insert(tag_of(&ksk), ksk);
        zsks.insert(tag_of(&zsk), zsk);
        if let Some(tag) = ksks.keys().find(|tag| zsks.contains_key(tag)).copied() {
            break [ksks.remove(&tag).unwrap(), zsks.remove(&tag).unwrap()];
        }
    };
    let tag = tag_of(&pair[0]);
    let apex = Name::from_text(APEX).unwrap();
    let mode = KeyMode::KskZsk;
    let file = KeyFile::new(1, &apex, algorithm.into(), mode, pair.into()).unwrap();
    let octets = octets_of(&file);
    let held = |role| {
        let file = KeyFile::read_from(&apex, &mut octets.as_slice()).unwrap();
        let mut keys = file.into_keys().into_iter();
        keys.find(|key| key.key().role() == role).unwrap()
    };
    for (taken, is_made) in [(0, true), (1, true), (7, true), (8, false)] {
        let mut calls = 0;
        let made = made_keys(mode, |role| {
            calls += usize::from(role == KeyRole::Zsk);
            Ok(match role == KeyRole::Zsk && calls > taken {
                true => loop {
                    let key = make(role);
                    if tag_of(&key) != tag {
                        break key;
                    }
                },
                false => held(role),
            })
        });
        assert_eq!(made.is_ok(), is_made, "{taken}");
        assert_eq!(calls, (taken + 1).min(8), "{taken}");
        if let Ok(keys) = made {
            assert_ne!(tag_of(&keys[0]), tag_of(&keys[1]), "{taken}");
        }
    }
}

/// A zone with no key gets one, and a zone with a key that agrees uses it. Each other line of its
/// `zone.toml` stays. A repeat with the same id gets the same answer, and one with a new id changes
/// nothing, also after an edit and a start.
/// Breaks: a key is always made. The repeat makes a second key. The file is written from its values.
#[test]
fn a_zone_is_turned_on_once() {
    for has_key in [false, true] {
        let case = format!("{has_key}");
        let zone = Bare::new(has_key);
        let server = zone.start();
        let noted =
            format!("{NOTE}{PLAIN}[signing] # mine\nenabled = false\nsignature_days = 20\n");
        server.save("note", replace(META, &noted)).unwrap();
        let ask = SignOn {
            denial: SignChoice::Is(Denial::Nsec3),
            ..on()
        };
        let done = server.on("k", &ask).unwrap();
        assert_eq!(done.problem, None, "{case}");
        assert_eq!(done.revision, Some(server.live.revision()), "{case}");
        assert_eq!(
            done.key == KeyOutcome::InPlaceBefore,
            has_key,
            "{case}: {done:?}"
        );
        let text = noted.replace("false", "true") + "denial = \"nsec3\"\n";
        assert_eq!(server.meta(), text, "{case}");
        let key = zone.keys.identity(CURRENT).unwrap();
        assert!(zone.from.is_none_or(|from| from == key), "{case}");
        assert_eq!(served_key_of(&zone.disk), Some(key), "{case}");
        assert!(server.zone().signed().is_some(), "{case}");
        if let KeyOutcome::Made {
            tag,
            algorithm,
            retired,
        } = &done.key
        {
            let apex = Name::from_text(APEX).unwrap();
            let octets = zone.keys.octets(CURRENT).unwrap();
            let file = KeyFile::read_from(&apex, &mut octets.as_slice()).unwrap();
            assert_eq!(file.keys()[0].key().dnskey().key_tag(), *tag);
            assert_eq!(*algorithm, SigningAlgorithm::EcdsaP256Sha256.algorithm());
            assert_eq!((retired, file.revision()), (&None, 1));
        }
        server.edit("edit", 5, 9).unwrap();
        // The same settings as the ones of `on`, by a save of another client.
        let own = Payload::Batch(vec![Payload::Set {
            path: std::path::PathBuf::from(META),
            setting: String::from("signing.enabled"),
            value: String::from("true"),
        }]);
        server.save("own", own).unwrap();
        let is_same = |server: &Server| {
            assert_eq!(server.on("k", &ask).unwrap(), done, "{case}");
            let nothing = server.on("k2", &on()).unwrap();
            assert_eq!(
                (nothing.revision, nothing.key),
                (None, KeyOutcome::InPlaceBefore)
            );
            assert_eq!(zone.keys.names(), [CURRENT], "{case}");
            assert_eq!(zone.keys.identity(CURRENT), Some(key), "{case}");
            let other = server.on("k", &with_new_key()).unwrap_err().to_string();
            assert!(other.contains("names another command"), "{case}: {other}");
            let new = SignOn {
                new_key: true,
                ..ask.clone()
            };
            for (id, ask) in [("k", &new), ("edit", &on()), ("own", &on())] {
                let other = server.on(id, ask).unwrap_err().to_string();
                assert!(other.contains("names another command"), "{case}: {other}");
            }
        };
        is_same(&server);
        drop(server);
        is_same(&zone.start());
    }
}

/// A zone with the settings and no version gets a new key by a change of its keys, and it gets the
/// settings with the key where they differ too. With a key that agrees nothing is to do.
/// Breaks: the same settings are "nothing to do". The other settings are dropped with no word.
#[test]
fn a_zone_that_waits_for_its_key_gets_one() {
    for (has_key, denial) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("{has_key}, {denial}");
        let first = First::new((true, has_key));
        let server = first.start();
        let revision = server.live.revision();
        let ask = SignOn {
            denial: if denial {
                SignChoice::Is(Denial::Nsec3)
            } else {
                SignChoice::Keep
            },
            ..on()
        };
        let done = server.on("k", &ask).unwrap();
        assert_eq!(done.revision.is_some(), denial, "{case}");
        assert_eq!(server.live.revision() > revision, denial, "{case}");
        assert_eq!(done.key == KeyOutcome::InPlaceBefore, has_key, "{case}");
        assert_eq!(server.meta().contains("nsec3"), denial, "{case}");
        let is_signed = server.zone().signed().is_some();
        assert_eq!(is_signed, denial || !has_key, "{case}");
        assert_eq!(server.on("k", &ask).unwrap(), done, "{case}");

        let new = server.on("k2", &with_new_key());
        match is_signed {
            true => assert!(
                matches!(new, Err(SignOnError::IsSigned(_))),
                "{case}: {new:?}"
            ),
            false => {
                let KeyOutcome::Made {
                    retired: Some(name),
                    ..
                } = new.unwrap().key
                else {
                    panic!("{case}: no file has a retired name");
                };
                assert_eq!(zone_identity(&first, &name), first.from, "{case}");
            }
        }
    }
}

fn zone_identity(first: &First, name: &str) -> Option<KeyFileId> {
    first.keys.identity(name)
}

/// A key file that the settings do not fit, or that is damaged, stays until the caller asks for a new
/// key. Then it has a retired name with each octet, and that needs an admin. A file that can be a good
/// one stays in each case.
/// Breaks: each file that does not fit leaves. A file of a later form does. The right is not asked.
#[test]
fn a_key_file_in_place_leaves_only_where_it_is_asked() {
    let of_apex = |apex: &str| octets_of(&new_file(apex, 3));
    let mut later = of_apex(APEX);
    let at = later
        .windows(9)
        .position(|part| part == b"version =")
        .unwrap();
    later[at + 10] = b'9';
    let own = octets_of(&new_pair(3));
    for (case, octets, says, leaves) in [
        (
            "another algorithm",
            other_file(NewKeyAlgorithm::Ed25519),
            "--algorithm ed25519",
            true,
        ),
        (
            "two keys",
            split_file(),
            "two keys of ecdsap256sha256, and the zone asks for one key of",
            true,
        ),
        ("empty", Vec::new(), "damaged", true),
        ("cut", own[..own.len() / 2].to_vec(), "damaged", true),
        (
            "another zone",
            of_apex("other.test"),
            "cannot be used",
            false,
        ),
        ("a later form", later, "cannot be used", false),
    ] {
        for waits in [false, true] {
            let case = format!("{case}, {waits}");
            let (disk, keys, server);
            if waits {
                let first = First::new((true, true));
                (disk, keys) = (first.disk, first.keys);
            } else {
                let bare = Bare::new(true);
                (disk, keys) = (bare.disk, bare.keys);
            }
            keys.put(CURRENT, octets.clone());
            server = disk.start_with(Clock::Synchronized, T0, keys.clone());
            let refused = server.refuses(&keys, &on(), &case).to_string();
            assert!(refused.contains(says), "{case}: {refused}");
            assert_eq!(refused.contains("--new-key"), leaves, "{case}: {refused}");
            let no_admin = SignOn {
                may_replace: false,
                ..with_new_key()
            };
            let refused = server.refuses(&keys, &no_admin, &case);
            let needs = matches!(refused, SignOnError::NeedsAdmin(_));
            assert_eq!(needs, leaves, "{case}: {refused}");
            if !leaves {
                server.refuses(&keys, &with_new_key(), &case);
                continue;
            }
            let done = server.on("k", &with_new_key()).unwrap();
            let KeyOutcome::Made {
                retired: Some(name),
                ..
            } = &done.key
            else {
                panic!("{case}: {done:?}");
            };
            assert!(keys.octets(name).as_ref() == Some(&octets), "{case}");
            assert!(server.zone().signed().is_some(), "{case}");
            assert_eq!(server.on("k", &with_new_key()).unwrap(), done, "{case}");
        }
    }
    let zone = Bare::new(true);
    zone.keys.fail("read", STEP, usize::MAX);
    let server = zone.start();
    for ask in [on(), with_new_key()] {
        let refused = server.refuses(&zone.keys, &ask, "a read that fails");
        assert!(
            matches!(refused, SignOnError::KeyRefused { .. }),
            "{refused}"
        );
    }
}

/// The algorithm of the question is the one of the key, and a file with that algorithm is used. RSA
/// needs a key that a person brings, and two of them are not possible.
/// Breaks: the file of before gives the algorithm. The refusal of two keys names an import.
#[test]
fn the_key_has_the_algorithm_that_is_asked() {
    let zone = Bare::new(false);
    let server = zone.start();
    let refused = server.refuses(&zone.keys, &rsa(), "RSA");
    assert!(matches!(refused, SignOnError::NoRsaKey(_)), "{refused}");
    // An import brings one key, so it is no way to two.
    server.save("two", asks_for(true)).unwrap();
    let refused = server.refuses(&zone.keys, &rsa(), "two of RSA");
    assert!(matches!(refused, SignOnError::NoRsaPair(_)), "{refused}");
    server.save("one", asks_for(false)).unwrap();
    let done = server.on("k", &ed25519()).unwrap();
    let KeyOutcome::Made { algorithm, .. } = done.key else {
        panic!("{done:?}");
    };
    assert_eq!(algorithm, SigningAlgorithm::Ed25519.algorithm());
    assert!(server.meta().contains("algorithm = \"ed25519\""));

    let zone = Bare::new(true);
    zone.keys.put(CURRENT, other_file(NewKeyAlgorithm::Ed25519));
    let server = zone.start();
    let done = server.on("k", &ed25519()).unwrap();
    assert_eq!(done.key, KeyOutcome::InPlaceBefore);
    assert!(server.zone().signed().is_some());
}

/// A zone that is off, that is of another kind, or that is not there is not turned on, and nothing of it
/// changes.
/// Breaks: each of the looks left out.
#[test]
fn a_zone_that_cannot_be_signed_is_refused() {
    let off = format!("{PLAIN}enabled = false\n");
    let secondary = "name = \"example.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.9\"]\n";
    for (case, meta, says) in [
        ("off", &*off, "turned off"),
        ("a secondary", secondary, "no primary zone"),
    ] {
        let zone = Bare::with_no_journal();
        let server = zone.start();
        let mut files = vec![replace(META, meta)];
        if case == "a secondary" {
            files.push(Payload::DeleteFile {
                path: std::path::PathBuf::from(RECORDS),
            });
        }
        server.save("note", Payload::Batch(files)).unwrap();
        let refused = server.refuses(&zone.keys, &on(), case).to_string();
        assert!(refused.contains(says), "{case}: {refused}");
    }
    let zone = Bare::new(false);
    let server = zone.start();
    let nothing = SignOn {
        zone: ZoneId::new("no-such-zone").unwrap(),
        ..on()
    };
    let refused = server.refuses(&zone.keys, &nothing, "no zone");
    assert!(matches!(refused, SignOnError::NoZone { .. }), "{refused}");
}

/// A zone that serves signed with the key file in place takes other days and no new key. With another
/// key file in place it takes nothing.
/// Breaks: a new key goes into a signed zone. The file in place is not compared with the one that
/// signed last.
#[test]
fn a_signed_zone_gets_no_new_key() {
    let zone = Zoned::new();
    let server = zone.start();
    let refused = server.refuses(&zone.keys, &with_new_key(), "a new key");
    assert!(matches!(refused, SignOnError::IsSigned(_)), "{refused}");
    let days = SignOn {
        signature_days: SignChoice::Is(40),
        may_replace: false,
        ..on()
    };
    let done = server.on("days", &days).unwrap();
    assert_eq!(done.key, KeyOutcome::InPlaceBefore);
    assert!(done.revision.is_some() && server.meta().contains("signature_days = 40"));
    let default = SignOn {
        signature_days: SignChoice::Default,
        ..on()
    };
    server.on("default", &default).unwrap();
    assert!(
        !server.meta().contains("signature_days"),
        "{}",
        server.meta()
    );
    assert_eq!(zone.keys.identity(CURRENT), Some(zone.from));

    // A setting with the default value is written and goes, though the policy is the same.
    let own = zone::SigningPolicy::SIGNATURE_DAYS;
    let line = format!("signature_days = {own}");
    for (name, days, is_there) in [
        ("write", SignChoice::Is(own), true),
        ("write again", SignChoice::Is(own), true),
        ("goes", SignChoice::Default, false),
    ] {
        let had = server.meta().contains(&line);
        let ask = SignOn {
            signature_days: days,
            ..on()
        };
        let done = server.on(name.replace(' ', "-").as_str(), &ask).unwrap();
        assert_eq!(done.revision.is_some(), had != is_there, "{name}");
        assert_eq!(done.key, KeyOutcome::InPlaceBefore, "{name}");
        assert_eq!(
            server.meta().contains(&line),
            is_there,
            "{name}: {}",
            server.meta()
        );
        assert_eq!(zone.keys.identity(CURRENT), Some(zone.from), "{name}");
    }

    let other = octets_of(&new_file(APEX, 9));
    for octets in [Some(other), Some(Vec::new()), None] {
        match octets {
            Some(octets) => zone.keys.put(CURRENT, octets),
            None => drop(zone.keys.take(CURRENT)),
        }
        for ask in [on(), with_new_key(), days.clone()] {
            let refused = server.refuses(&zone.keys, &ask, "another file");
            assert!(matches!(refused, SignOnError::OtherKeyFile(_)), "{refused}");
        }
    }
}

/// A held name gets a new key only where it is asked, by an admin, with its settings there and with
/// another file in place than the one that signed it last. The hold stays, and the key is there.
/// Breaks: the hold alone is asked. Other settings are dropped with no word. The refusal names one step.
#[test]
fn a_held_name_gets_a_key_alone() {
    let zone = Zoned::new();
    drop(zone.start());
    hold(&zone.disk.dir, APEX);
    let server = zone.start();
    let refused = server.refuses(&zone.keys, &on(), "no new key");
    assert!(matches!(refused, SignOnError::IsHeld { .. }), "{refused}");
    let refused = server
        .refuses(&zone.keys, &with_new_key(), "its own key")
        .to_string();
    assert!(refused.contains("--serve"), "{refused}");

    let left = zone.keys.take(CURRENT).unwrap();
    let foreign = octets_of(&new_file(APEX, 9));
    for (name, place) in [
        ("k1", None),
        ("k2", Some(foreign)),
        ("k3", Some(Vec::new())),
    ] {
        zone.keys.take(CURRENT);
        if let Some(octets) = place.clone() {
            zone.keys.put(CURRENT, octets);
        }
        let other = SignOn {
            new_key: true,
            ..ed25519()
        };
        let refused = server.refuses(&zone.keys, &other, name).to_string();
        let edit = refused.find("tadoru config edit zones/example-test/zone.toml");
        let new = refused.find("tadoru zone signing on example-test --new-key");
        assert!(edit.is_some() && edit < new, "{refused}");
        let no_admin = SignOn {
            may_replace: false,
            ..with_new_key()
        };
        let refused = server.refuses(&zone.keys, &no_admin, name);
        assert!(matches!(refused, SignOnError::NeedsAdmin(_)), "{refused}");
        let done = server.on(name, &with_new_key()).unwrap();
        let KeyOutcome::Made { retired, .. } = &done.key else {
            panic!("{name}: {done:?}");
        };
        let kept = retired.as_ref().map(|name| zone.keys.octets(name).unwrap());
        assert!(kept == place, "{name}");
        assert_eq!(done.revision, None, "{name}");
        assert!(
            doubts::is_held(&server) && server.serves().is_err(),
            "{name}"
        );
        assert_eq!(server.on(name, &with_new_key()).unwrap(), done, "{name}");
    }
    assert!(!left.is_empty());
}

/// A held name whose zone asks for two keys gets both by a new key alone.
/// Break: a key alone is one key.
#[test]
fn a_held_name_gets_two_keys_where_it_asks_for_them() {
    let zone = Zoned::split();
    drop(zone.start());
    hold(&zone.disk.dir, APEX);
    let server = zone.start();
    zone.keys.take(CURRENT);
    let done = server.on("k", &with_new_key()).unwrap();
    assert!(matches!(done.key, KeyOutcome::Made { .. }), "{done:?}");
    assert_eq!(roles_in(&zone.keys), [KeyRole::Ksk, KeyRole::Zsk]);
    assert!(doubts::is_held(&server));
}

/// Another key file or another policy that comes while the first version is signed ends the change, and
/// what came stays.
/// Breaks: the way is chosen once.
#[test]
fn a_change_of_another_writer_ends_it() {
    for case in ["a key file", "the settings", "the key file goes"] {
        let is_there = case == "the key file goes";
        let zone = Bare::new(is_there);
        let server = zone.start();
        let keys = zone.keys.clone();
        let came = octets_of(&new_file(APEX, 7));
        let other = came.clone();
        let (_hooked, runs) = outside(move |manager, run| {
            if run > 1 {
                return;
            }
            match case {
                "a key file" => keys.put(CURRENT, other.clone()),
                "the settings" => {
                    let note = command("note", asks_for(true));
                    manager.submit(note, at(20)).unwrap();
                }
                _ => drop(keys.take(CURRENT)),
            }
        });
        let refused = server.on("k", &on()).unwrap_err();
        assert!(runs.get() > 0, "{case}");
        assert!(
            matches!(refused, SignOnError::Moved(_)),
            "{case}: {refused}"
        );
        let left = (case == "a key file").then_some(came);
        assert!(zone.keys.octets(CURRENT) == left, "{case}");
        assert!(zone.keys.octets(NEXT).is_none(), "{case}");
        assert!(server.zone().signed().is_none(), "{case}");
        assert_eq!(served_key_of(&zone.disk), None, "{case}");
    }
}

/// A change that found all in place changed nothing, and its repeat says so also after the signing ended.
/// The zone stays without a signature.
/// Break: the ledger does not have it.
#[test]
fn a_repeat_of_no_change_never_turns_it_on_again() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let same = server.on("same", &on()).unwrap();
    assert_eq!(same.key, KeyOutcome::InPlaceBefore);
    zoned.leave_with_its_key(&server);
    let repeats = |server: &Server| {
        assert_eq!(server.on("same", &on()).unwrap(), same);
        assert!(server.zone().signed().is_none());
        let refused = server.on("same", &with_new_key()).unwrap_err().to_string();
        assert!(refused.contains("names another command"), "{refused}");
    };
    repeats(&server);
    drop(server);
    repeats(&zoned.start());
}

/// A second call of the same command finds all in place while the first one signs, because a person put a
/// key file there. Both get one answer.
/// Break: the row of the second call is the one of another command.
#[test]
fn two_calls_of_one_change_get_one_answer() {
    let first = First::new((true, false));
    let server = first.start();
    let keys = first.keys.clone();
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let second = std::rc::Rc::clone(&seen);
    let (_hooked, _runs) = outside(move |manager, run| {
        if run == 1 {
            keys.put(CURRENT, octets_of(&new_file(APEX, 1)));
            *second.borrow_mut() = Some(turn_on(manager, "k", &on(), Authority::Socket));
        }
    });
    let done = server.on("k", &on()).unwrap();
    assert_eq!(done.key, KeyOutcome::InPlaceBefore);
    assert_eq!(seen.borrow_mut().take().unwrap().unwrap(), done);
    assert_eq!(first.keys.names(), [CURRENT]);
}

/// A new key with no decision whose prepared file does not go for certain has no end yet, and the first call
/// says so. A later try ends the row.
/// Break: the first call gives the error of the decision.
#[test]
fn a_key_that_leaves_a_file_has_no_end_yet() {
    let first = First::new((true, false));
    let server = first.start();
    first.keys.fail("sync of discard", STEP, 1);
    server.store(state::SerialWitness::fail_next_write);
    for call in ["first", "repeat"] {
        let open = server.on("k", &on());
        assert!(
            matches!(
                open,
                Err(SignOnError::Command(CommandError::NotSettled { .. }))
            ),
            "{call}: {open:?}"
        );
        assert_eq!(server.state("k"), CommandState::Received, "{call}");
    }
    server.settle();
    assert_eq!(server.state("k"), CommandState::Failed);
    assert!(server.on("k", &on()).is_err());
    assert_eq!(first.keys.names(), Vec::<String>::new());
}

/// Between two turns the zone gets another name. The change ends, and no key file has that name.
/// Break: the name is no part of what the change does.
#[test]
fn turning_on_follows_no_other_name() {
    let zone = Bare::new(false);
    let server = zone.start();
    let (_hooked, runs) = outside(move |manager, run| {
        if run == 1 {
            let renames = command("rename", super::alone::renames(PLAIN));
            manager.submit(renames, at(20)).unwrap();
        }
    });
    let refused = server.on("k", &on()).unwrap_err();
    assert!(runs.get() > 0);
    assert!(matches!(refused, SignOnError::Moved(_)), "{refused:?}");
    assert!(zone.keys.names().is_empty(), "{:?}", zone.keys.names());
    assert_eq!(server.state("k"), CommandState::Failed);
}

/// Have a block list land in the directory of the zone, and a damaged key file in `keys`, while the first
/// version is signed. Where `is_open` says so, a generation that this build does not end is open then.
pub(super) fn asks_one_more_right(
    keys: &Store,
    is_open: bool,
) -> (
    super::super::turns::Hooked,
    std::rc::Rc<std::cell::Cell<usize>>,
) {
    let keys = keys.clone();
    outside(move |manager, run| {
        if run == 1 {
            let list = "[[source]]\nid = \"own\"\npath = \"zones/example-test/records.zone\"\n";
            let list = command("list", replace("blocking.toml", list));
            manager.submit(list, at(20)).unwrap();
            keys.put(CURRENT, b"nothing".to_vec());
            if is_open {
                let applying = manager.hold_plain();
                let open = CommandId::new("open").unwrap();
                applying.locked().owner().put(&open, Some(State::OtherKind));
            }
        }
    })
}

pub(super) fn is_not_allowed(refused: &SignOnError) -> bool {
    matches!(
        refused,
        SignOnError::Command(CommandError::NotAllowed { .. })
    )
}

/// Between two turns the zone gets a block list in its directory, so its change needs one more right. The
/// change of a caller without it ends before it looks at the key file: a key alone, the settings alone,
/// and both.
/// An open generation of another command changes nothing of that, and is not named.
/// Breaks: the age of the rights alone is asked. The right is asked after the look at the key file. The
/// save does not ask, or the settings alone. The open generation comes before the right.
#[test]
fn a_right_that_went_between_two_turns_ends_the_change() {
    for (case, is_open) in [
        ("a key alone", false),
        ("the settings", false),
        ("the settings", true),
        ("both", false),
        ("both", true),
    ] {
        let (first, bare) = (First::new((true, false)), Bare::new(case == "the settings"));
        let (server, keys) = match case {
            "a key alone" => (first.start(), &first.keys),
            _ => (bare.start(), &bare.keys),
        };
        let case = format!("{case}, {is_open}");
        let (_hooked, runs) = asks_one_more_right(keys, is_open);
        let refused = server.on_by("k", &on(), account(on_all_zones(), 0));
        let refused = refused.unwrap_err();
        assert!(runs.get() > 0, "{case}");
        assert!(is_not_allowed(&refused), "{case}: {refused:?}");
        assert_eq!(keys.names(), [CURRENT], "{case}");
        assert!(keys.octets(CURRENT) == Some(b"nothing".to_vec()), "{case}");
        assert!(server.zone().signed().is_none(), "{case}");
        assert!(!server.has_row("k"), "{case}");
    }
}

/// A key that did not come into place is told apart from one that was there before, with the reason.
/// Break: both have one answer.
#[test]
fn a_key_that_did_not_come_is_named_as_such() {
    let zone = Bare::new(false);
    let server = zone.start();
    let keys = zone.keys.clone();
    let came = octets_of(&new_file(APEX, 7));
    crate::generation::BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_| keys.put(CURRENT, came.clone())));
    });
    let done = server.on("k", &on());
    crate::generation::BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    let done = done.unwrap();
    assert_eq!(done.key, KeyOutcome::NotInPlace);
    assert!(done.problem.as_ref().unwrap().contains("example-test"));
    assert_eq!(server.on("k", &on()).unwrap(), done);
}

/// A new key file that came into place is named in the answer also where the version that it signed is
/// lost after the change of the configuration ran. The next change goes on with that key.
/// Break: the answer says that the key did not come.
#[test]
fn a_key_that_came_with_no_version_is_named() {
    let zone = Bare::new(false);
    let server = zone.start();
    let next = zone.disk.path(Which::Next);
    BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_| std::fs::remove_file(&next).unwrap()));
    });
    let done = server.on("k", &on());
    BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    let done = done.unwrap();
    let key = zone.keys.identity(CURRENT);
    assert!(key.is_some());
    assert!(
        matches!(&done.key, KeyOutcome::Made { retired: None, .. }),
        "{done:?}"
    );
    assert!(done.revision.is_some());
    let problem = done.problem.as_ref().unwrap();
    assert!(
        problem.contains("its new key file is in place"),
        "{problem}"
    );
    drop(server);
    let server = zone.start();
    assert_eq!(server.on("k", &on()).unwrap(), done);
    assert_eq!(zone.keys.identity(CURRENT), key);
}

/// The ledger cuts a long list of failed zones. The zone with the new key comes first in it, so the answer
/// has the key also then, and each other part of the answer is the same.
/// Break: the list goes by the names of the zones.
#[test]
fn a_long_list_of_failed_zones_names_the_key() {
    let zone = Bare::new(false);
    let server = zone.start();
    let next = zone.disk.path(Which::Next);
    let ledger = state_root(&zone.disk.dir).join(state::STATE_FILE);
    BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_| {
            std::fs::remove_file(&next).unwrap();
            // The row of the command waits for its end, so the record of the change stays.
            let connection = rusqlite::Connection::open(&ledger).unwrap();
            let stops = "CREATE TRIGGER no_end BEFORE UPDATE ON commands
                         BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END";
            connection.execute_batch(stops).unwrap();
        }));
    });
    let done = server.on("k", &on());
    BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    assert!(done.is_err(), "{done:?}");
    drop(server);
    for number in 1..=5 {
        zone.disk.outside(&format!(
            "CREATE TEMP TABLE one AS SELECT * FROM signing_targets WHERE zone_id = 'example-test';
             UPDATE one SET apex = x'02613{number}047465737400', name = 'a{number}.test.',
                 zone_id = 'a{number}-test', key_before = key_after,
                 problem = printf('%.1000c', 'x');
             INSERT INTO signing_targets SELECT * FROM one;
             DROP TABLE one;"
        ));
    }
    zone.disk.outside("DROP TRIGGER no_end");
    let server = zone.start();
    let done = server.on("k", &on()).unwrap();
    let problem = done.problem.as_ref().unwrap();
    assert_eq!(problem.len(), state::MAX_TEXT, "{problem}");
    assert!(problem.contains("zone a1-test") && !problem.contains("zone a5-test"));
    assert!(matches!(done.key, KeyOutcome::Made { .. }), "{done:?}");
    assert!(
        problem.contains("its new key file is in place"),
        "{problem}"
    );
}

/// A change that fails whole after its new key file came says that the file is there, also where the
/// reason is longer than the store keeps.
/// Break: the reason comes first.
#[test]
fn a_long_reason_leaves_the_key_in_the_refusal() {
    let zone = Bare::new(false);
    let server = zone.start();
    BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_| panic!("the crash of the test")));
    });
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| server.on("k", &on())));
    BEFORE_POINTER.with(|hook| {
        if let Ok(mut hook) = hook.try_borrow_mut() {
            hook.take();
        }
    });
    assert!(done.is_err());
    drop(server);
    let key = zone.keys.identity(CURRENT);
    assert!(key.is_some());
    REFUSED_PORT.with(|port| *port.borrow_mut() = Some("x".repeat(2000)));
    let server = zone.start();
    REFUSED_PORT.with(|port| port.borrow_mut().take());
    let refused = server.on("k", &on()).unwrap_err();
    let SignOnError::Command(CommandError::AlreadyFailed { problem, .. }) = &refused else {
        panic!("{refused:?}");
    };
    assert!(problem.ends_with("xxx"), "{problem}");
    assert!(
        problem.contains("the new key file is in place all the same, and it stays: example-test"),
        "{problem}"
    );
    assert_eq!(zone.keys.identity(CURRENT), key);
}

/// The words of a change that runs say whether the new key file of a zone came, and nothing says it where
/// a restore ended the change.
/// Break: a restore reads as each other end.
#[test]
fn the_words_of_a_change_say_whether_its_key_came() {
    use crate::command::signing::owed::{failed_with, has_key_of};
    let own = format!("zone example-test: {}", failed_with("no version", true));
    let without = format!("zone example-test: {}", failed_with("no version", false));
    for (problem, came) in [
        (None, Some(true)),
        (Some("a restore ended the rest of the change"), None),
        (
            Some(
                "a restore ended the rest of the change; zone other-test ended its signing. Its key \
                 file has a new name",
            ),
            None,
        ),
        (Some("zone other-test: no"), Some(true)),
        (Some(&*own), Some(true)),
        (Some(&*format!("zone other-test: no; {own}")), Some(true)),
        (Some(&*without), Some(false)),
        (
            Some(&*format!("zone other-test: no; {without}")),
            Some(false),
        ),
        (
            Some(&*format!("{without}; {}", own.replace("example", "other"))),
            Some(false),
        ),
    ] {
        assert_eq!(has_key_of(problem, &id()), came, "{problem:?}");
    }
    let zone = Bare::new(false);
    let server = zone.start();
    server.on("k", &on()).unwrap();
    zone.disk.outside(
        "UPDATE commands SET problem = 'a restore ended the rest of the change' WHERE id = 'k'",
    );
    assert_eq!(server.on("k", &on()).unwrap().key, KeyOutcome::NotKnown);
}

/// A setting that another client changes while the first version is signed stays, where this change does
/// not name it.
/// Break: the whole table comes from the first look.
#[test]
fn a_setting_of_another_writer_stays() {
    let zone = Bare::new(false);
    let server = zone.start();
    let table = |days: u16| {
        let text = format!("{PLAIN}[signing]\nenabled = false\nsignature_days = {days}\n");
        replace(META, &text)
    };
    server.save("before", table(20)).unwrap();
    let (_hooked, runs) = outside(move |manager, run| {
        if run == 1 {
            manager.submit(command("note", table(33)), at(20)).unwrap();
        }
    });
    let done = server.on("k", &on()).unwrap();
    assert!(runs.get() > 1, "{}", runs.get());
    assert!(matches!(done.key, KeyOutcome::Made { .. }), "{done:?}");
    let text = server.meta();
    assert!(
        text.contains("signature_days = 33") && text.contains("enabled = true"),
        "{text}"
    );
}

/// A clock that allows no signature ends the change before a key is made: with the settings, and for a
/// key alone.
/// Breaks: the look at the clock left out, for each of the two.
#[test]
fn a_clock_that_allows_no_signature_gets_no_key() {
    let (bare, first) = (Bare::new(false), First::new((true, false)));
    let made = std::cell::Cell::new(0);
    let mut make = |base: &KeyBase<'_>| {
        made.set(made.get() + 1);
        Ok(new_file(APEX, base.revision))
    };
    let start = |disk: &Disk, keys: &Store| disk.start_with(Clock::Wrong, T0, keys.clone());
    let server = start(&bare.disk, &bare.keys);
    let policy = replace(META, &signed_for(14));
    let refused = server.save_keys_by("k", policy, ("w", None), &mut make);
    assert!(refused.is_err());
    let server = start(&first.disk, &first.keys);
    let refused = server.change_by("k", ("w", None), &mut make);
    assert!(refused.is_err());
    assert_eq!(made.get(), 0);
    assert!(bare.keys.names().is_empty() && first.keys.names().is_empty());
}

/// The row of an end of the signing of `example.test`, by the command `name`.
pub(super) fn ended(server: &Server, name: &str, end: OverrideEnd<'_>) {
    let command = CommandId::new(name).unwrap();
    let apex = wire(APEX);
    let new = NewOverride {
        audit: [name.len() as u8; 16],
        command: &command,
        apex: &apex,
        asked: OverrideWay::Leave,
        actor: "a person",
        by: &tadoru_core::Acting::socket("a person"),
        shown: "the state",
        said: "the words",
    };
    let control = &server.manager.control;
    control.end_override(&new, end, at(20)).unwrap();
}

/// Each way to a first signature of a name whose signing ended asks whether the old DS record left:
/// signing on, a save, a dry run, a change of keys and a renewal. No key is made, and nothing of the
/// disk changes. An end that failed asks nothing.
/// Breaks: the question at one of the ways left out. An end that failed counts.
#[test]
fn a_name_whose_signing_ended_gets_no_first_signature() {
    for has_key in [false, true] {
        let zone = Bare::new(has_key);
        let server = zone.start();
        ended(&server, "failed", OverrideEnd::Failed("no"));
        ended(&server, "applied", OverrideEnd::Applied("yes"));
        let mut mark = String::new();
        for ask in [on(), with_new_key()] {
            let refused = server.refuses(&zone.keys, &ask, "on").to_string();
            assert!(
                refused.contains("old key") && refused.contains("by command applied"),
                "{refused}"
            );
            let ends = server
                .manager
                .control
                .open_ends(&wire(APEX))
                .unwrap()
                .unwrap();
            assert!(refused.contains(&ends.mark.to_string()), "{refused}");
            mark = ends.mark.to_string();
        }
        let policy = || replace(META, &signed_for(14));
        for refused in [
            server.save("save", policy()).map(drop),
            server
                .manager
                .check(&command("dry", policy()), false, at(20))
                .outcome
                .map(drop),
        ] {
            let refused = refused.unwrap_err().to_string();
            assert!(
                refused.contains("run tadoru zone signing on") && !refused.contains(&mark),
                "{refused}"
            );
        }
        assert_eq!(zone.keys.octets(NEXT), None);

        let first = First::new((true, has_key));
        let server = first.start();
        ended(&server, "applied", OverrideEnd::Unknown);
        let refused = server.change("k").unwrap_err().to_string();
        assert!(
            refused.contains("run tadoru zone signing on") && !refused.contains("The mark"),
            "{refused}"
        );
        let renewed = server.renew(T0);
        assert!(format!("{renewed:?}").contains("OldDs"), "{renewed:?}");
        first.waits(&server, first.from, "a renewal");
    }
    let zone = Bare::new(false);
    let server = zone.start();
    ended(&server, "failed", OverrideEnd::Failed("no"));
    assert!(server.on("k", &on()).is_ok());
}

/// An edit that asks for the signing of a zone with no key, or with keys of another algorithm, is
/// refused with the command that makes the key. The same edit with a key that agrees passes.
/// Break: the refusal names the missing file alone.
#[test]
fn an_edit_with_no_key_names_the_command() {
    for octets in [
        None,
        Some(other_file(NewKeyAlgorithm::Ed25519)),
        Some(split_file()),
    ] {
        let zone = Bare::new(false);
        if let Some(octets) = octets {
            zone.keys.put(CURRENT, octets);
        }
        let server = zone.start();
        let refused = server.save("k", replace(META, &signed_for(14)));
        let refused = refused.unwrap_err().to_string();
        assert!(
            refused.contains("tadoru zone signing on example-test"),
            "{refused}"
        );
    }
}

/// A place that takes no signed version ends the change before a key is made. A second turn does not
/// ask again.
/// Breaks: the key is made first. A dry run asks the place.
#[test]
fn a_place_that_takes_no_version_gets_no_key() {
    let zone = Bare::with_no_journal();
    let server = zone.start();
    let place = zone.disk.path(Which::Next);
    let directory = place.parent().unwrap().to_owned();
    std::fs::create_dir_all(directory.parent().unwrap()).unwrap();
    std::fs::write(&directory, "no directory").unwrap();
    let mut made = 0;
    let refused = server.save_keys_by(
        "k",
        replace(META, &signed_for(14)),
        ("w", None),
        &mut |base| {
            made += 1;
            Ok(new_file(APEX, base.revision))
        },
    );
    assert!(refused.is_err() && made == 0, "{made}, {refused:?}");
    assert!(server.on("k2", &on()).is_err());
    assert!(zone.keys.names().is_empty());
    std::fs::remove_file(&directory).unwrap();
    assert!(server.on("k3", &on()).is_ok());
}

pub(super) fn account(rights: Rights, age: u64) -> Authority {
    let now = std::time::Instant::now();
    Authority::Account {
        rights,
        word: Word::Role,
        read: now
            .checked_sub(std::time::Duration::from_secs(age))
            .unwrap(),
    }
}

pub(super) fn on_all_zones() -> Rights {
    Rights::on_section(Section::Zones, Level::Modify).unwrap()
}

/// An account needs the right to change each zone, as for each edit of a `zone.toml`, also where a key
/// alone is made and for the answer of a repeat.
/// Breaks: the right is asked by the save alone. The answer goes out before the look.
#[test]
fn turning_on_needs_the_right_on_the_zones() {
    let one_zone = || Rights::on_zone(Name::from_text(APEX).unwrap(), Level::Modify);
    let (bare, first) = (Bare::new(false), First::new((true, false)));
    let zones = [
        (bare.start(), &bare.keys, false),
        (first.start(), &first.keys, true),
    ];
    for (server, keys, has_settings) in zones {
        let refused = || {
            let refused = server
                .on_by("k", &on(), account(one_zone(), 0))
                .unwrap_err();
            let is_right = matches!(
                refused,
                SignOnError::Command(CommandError::NotAllowed { .. })
            );
            assert!(is_right, "{has_settings}: {refused:?}");
            assert!(!refused.to_string().contains(APEX), "{refused}");
        };
        refused();
        assert!(keys.names().is_empty(), "{has_settings}");
        let done = server
            .on_by("k", &on(), account(on_all_zones(), 0))
            .unwrap();
        assert!(matches!(done.key, KeyOutcome::Made { .. }), "{done:?}");
        assert_eq!(done.revision.is_none(), has_settings);
        refused();
        let again = server.on_by("k", &on(), account(on_all_zones(), 0));
        assert_eq!(again.unwrap(), done);
    }
}

/// Rights that were read too long ago change nothing, and the same id is free. They still get the answer
/// of a change that is done.
/// Breaks: a change of a key alone does not ask for the age. The refusal is kept.
#[test]
fn turning_on_with_old_rights_is_refused() {
    let (bare, first) = (Bare::new(false), First::new((true, false)));
    let zones = [
        (bare.start(), &bare.keys, false),
        (first.start(), &first.keys, true),
    ];
    for (server, keys, has_settings) in zones {
        let refused = server.on_by("k", &on(), account(on_all_zones(), 21));
        let is_late = matches!(refused, Err(SignOnError::Command(CommandError::TooLate)));
        assert!(is_late, "{has_settings}: {refused:?}");
        assert!(keys.names().is_empty(), "{has_settings}");
        let done = server
            .on_by("k", &on(), account(on_all_zones(), 0))
            .unwrap();
        let again = server.on_by("k", &on(), account(on_all_zones(), 21));
        assert_eq!(again.unwrap(), done, "{has_settings}");
    }
}

/// The rights are asked again in the turn that writes the key, after a run with no lock.
/// Break: the first turn alone asks.
#[test]
fn a_run_past_the_age_of_the_rights_changes_no_key() {
    let first = First::new((true, true));
    let server = first.start();
    let old = first.keys.octets(CURRENT).unwrap();
    let (_hooked, runs) = outside(|_, _| std::thread::sleep(std::time::Duration::from_secs(4)));
    let refused = server.on_by("k", &with_new_key(), account(on_all_zones(), 17));
    let is_late = matches!(refused, Err(SignOnError::Command(CommandError::TooLate)));
    assert!(is_late, "{refused:?}");
    assert!(runs.get() > 0, "the rights were too old before the run");
    assert!(first.keys.octets(CURRENT) == Some(old));
    assert_eq!(first.keys.names(), [CURRENT]);
}

/// A zone that is frozen, and one beside a change that is not settled, are not turned on. No key is
/// made.
/// Breaks: each of the two looks left out.
#[test]
fn a_zone_that_waits_for_another_step_is_refused() {
    let zone = Bare::new(false);
    let server = zone.start();
    let lab = SignOn {
        zone: ZoneId::new("lab-test").unwrap(),
        ..on()
    };
    let by = (
        ChangeOrigin::Api {
            user: String::from("a"),
        },
        Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let freeze = CommandId::new("freeze").unwrap();
    let zones = server.manager.zones();
    zones.freeze(&lab.zone, freeze, by, at(5)).unwrap();
    let refused = server.on("k", &lab).unwrap_err();
    let is_frozen = matches!(refused, SignOnError::Command(CommandError::Frozen(_)));
    assert!(is_frozen, "{refused:?}");

    let zone = Zoned::new();
    let server = zone.start();
    stop_proofs(&zone.disk, None);
    server.store(state::SerialWitness::fail_next_write_after_commit);
    assert!(server.edit("open", 5, 9).is_err());
    let days = SignOn {
        signature_days: SignChoice::Is(40),
        ..on()
    };
    let refused = server.on("k", &days).unwrap_err();
    let waits = matches!(
        refused,
        SignOnError::NotSettled(_) | SignOnError::Command(CommandError::NotSettled { .. })
    );
    assert!(waits, "{refused:?}");
    let_proofs(&zone.disk);
    assert!(server.on("k", &days).is_ok());
}
