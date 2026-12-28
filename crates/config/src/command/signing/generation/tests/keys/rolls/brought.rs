//! The start of a rollover with a key that a person brings: what it needs of the key, what a repeat answers,
//! and where such a key is another one than a key that the server made.

use std::collections::HashMap;
use std::time::Instant;

use signer::Import;
use state::GoalChoice;
use tadoru_core::Role;
use tadoru_core::rights::{Authority, Rights};

use super::super::imports::Pem;
use super::super::on::{account, on_all_zones};
use super::start::{Start, is_not_settled};
use super::*;
use crate::command::signing::import::FirstWrite;
use crate::command::signing::rollover::bring::RolloverKey;
use crate::command::signing::rollover::start::{StartRefused, StartRollover, StartedDs};
use crate::command::witness::lists::tests::logged_debug;

const ECDSA: NewKeyAlgorithm = NewKeyAlgorithm::EcdsaP256Sha256;
const ROLES: [KeyRole; 3] = [KeyRole::Ksk, KeyRole::Csk, KeyRole::Zsk];

/// The text of the file of a new key.
fn new_pem(algorithm: NewKeyAlgorithm) -> Pem {
    let key = StoredKey::generate(algorithm, KeyRole::Csk, RolloverState::Active).unwrap();
    pem_of(key)
}

fn pem_of(key: StoredKey) -> Pem {
    let (apex, algorithm) = (Name::from_text(APEX).unwrap(), key.key().algorithm());
    let keys = vec![key.with_state(RolloverState::Active)];
    Pem::of(&octets_of(
        &KeyFile::new(1, &apex, algorithm, KeyMode::Csk, keys).unwrap(),
    ))
}

fn public(key: &StoredKey) -> Vec<u8> {
    key.key().dnskey().public_key().to_vec()
}

/// The key `name` of the RSA keys for tests, in DER.
fn rsa(name: &str) -> Vec<u8> {
    let keys = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../signer/tests/fixtures/keys.txt"
    );
    let keys = std::fs::read_to_string(keys).unwrap();
    let of = |line: &str| line.split(' ').next() == Some(name);
    let line = keys.lines().find(|line| of(line)).unwrap();
    let text = line.split(' ').nth(1).unwrap();
    let octet = |at| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(octet).collect()
}

fn rsa_key(name: &str, role: KeyRole) -> StoredKey {
    let read = Import::read_from(&mut rsa(name).as_slice()).unwrap();
    let algorithm = signer::SigningAlgorithm::RsaSha256;
    read.key(algorithm, role, RolloverState::Active).unwrap()
}

/// Whether `text` has the private part of the RSA key `name`: its whole text, or the end of its octets, which
/// is a private number, in one of the forms in which a value is printed.
fn has_rsa(text: &str, name: &str) -> bool {
    let octets = rsa(name);
    let last = &octets[octets.len() - 16..];
    let digits: String = last.iter().map(|octet| format!("{octet:02x}")).collect();
    let as_list = |list: String| list.trim_matches(['[', ']']).to_owned();
    let forms = [
        digits.to_uppercase(),
        digits,
        as_list(format!("{last:?}")),
        as_list(format!("{last:02x?}")),
        as_list(format!("{last:x?}")),
    ];
    let is_whole = pem_of(rsa_key(name, KeyRole::Csk)).is_in(text);
    is_whole || forms.iter().any(|form| text.contains(form))
}

impl Server {
    /// The start `name` with the key of `octets`, where the write can begin until `first` ends.
    fn bring_until(
        &self,
        name: &str,
        (role, mark, octets): (KeyRole, String, &[u8]),
        (authority, first_write): (Authority, Option<FirstWrite>),
    ) -> Start {
        let origin = match authority {
            Authority::Server => ChangeOrigin::Signing {
                zone: String::from(id().as_str()),
            },
            _ => ChangeOrigin::Api {
                user: String::from("a person"),
            },
        };
        let by = (origin, authority, tadoru_core::Acting::server());
        let ask = StartRollover {
            zone: id(),
            role,
            key_file: mark,
        };
        let key = RolloverKey {
            first_write,
            ..RolloverKey::read(octets).unwrap()
        };
        let name = CommandId::new(name).unwrap();
        let signing = self.manager.zones().signing();
        signing.start_rollover_with(&name, &by, &ask, key)
    }

    fn bring_by(&self, name: &str, role: KeyRole, octets: &[u8], authority: Authority) -> Start {
        let ask = (role, self.key_mark(), octets);
        self.bring_until(name, ask, (authority, None))
    }

    /// The start `name` with the key of `octets`, and each text that it leaves: the lines of the log, the words
    /// of the refusal, the answer and the row.
    fn told(&self, name: &str, role: KeyRole, octets: &[u8]) -> (Start, [String; 4]) {
        let mut done = None;
        let log = logged_debug(|| {
            done = Some(self.bring_by(name, role, octets, Authority::Socket));
        });
        let done = done.unwrap();
        let row = self.manager.control.get(&CommandId::new(name).unwrap());
        let words = (done.as_ref().err()).map_or_else(String::new, ToString::to_string);
        let texts = [log, words, format!("{done:?}"), format!("{row:?}")];
        (done, texts)
    }

    /// The start `name` with the key `key`. No answer, row or line of the log has the private part.
    fn bring(&self, name: &str, role: KeyRole, key: &Pem) -> Start {
        let (done, texts) = self.told(name, role, key.text().as_bytes());
        for text in texts {
            assert!(!key.is_in(&text), "{name}: a text has the private key");
        }
        done
    }
}

/// The new key is the one that the person brought, and the zone is in the first step. The store says of no
/// imported ZSK that it signed nothing.
fn is_in_place(zone: &Zoned, server: &Server, (role, key): (KeyRole, &Pem), case: &str) {
    let new = zone.incoming();
    assert_eq!(new.len(), 1, "{case}");
    assert_eq!(new[0].key().role(), role, "{case}");
    let brought = key.import();
    let brought = brought.key(new[0].key().algorithm(), role, RolloverState::Active);
    assert!(public(&new[0]) == public(&brought.unwrap()), "{case}");
    let served = server.served();
    let own = Some(*zone.file().identity().octets());
    assert_eq!((served.key, served.started), (own, None), "{case}");
    assert!(served.ds_ready.is_some(), "{case}");
    assert_eq!(server.goal().is_some(), role != KeyRole::Zsk, "{case}");
}

fn ready(role: KeyRole) -> (Zoned, Server) {
    match role {
        KeyRole::Csk => Zoned::ready(KeyRole::Csk),
        _ => Zoned::ready(KeyRole::Ksk),
    }
}

/// A person starts the rollover of each role with a key of their own. The row names the key by the digest of
/// its public part. A repeat with the same key gets the first answer, also after a start of the server. The
/// same command with another key, or with none, is another command, and so is one with a key after a start
/// with none.
/// Breaks: the server makes a key. The row has no digest. The words are those of a start with no key.
#[test]
fn a_person_brings_the_new_key_of_a_rollover() {
    for role in ROLES {
        let case = format!("{role:?}");
        let (zone, mut server) = ready(role);
        let key = new_pem(ECDSA);
        let started = server.bring("k", role, &key).unwrap();
        is_in_place(&zone, &server, (role, &key), &case);
        let new = &zone.incoming()[0];
        assert_eq!(started.tag, new.key().dnskey().key_tag(), "{case}");
        assert_eq!(started.serial, server.serves().ok(), "{case}");
        assert_eq!(started.problem, None, "{case}");
        let is_of_zsk = started.ds == Ok(StartedDs::NoneOfAZsk);
        assert_eq!(is_of_zsk, role == KeyRole::Zsk, "{case}");
        let row = KeysRow::of(&server.row("k")).unwrap();
        let digest = <sha2::Sha256 as sha2::Digest>::digest(public(new));
        let digest: String = digest.iter().map(|octet| format!("{octet:02x}")).collect();
        let words = format!(
            "with an imported key: algorithm ecdsap256sha256, SHA-256 of the public key {digest}"
        );
        assert!(row.what.ends_with(&words), "{case}: {}", row.what);
        let octets = zone.keys.octets(CURRENT);
        for _ in 0..2 {
            assert_eq!(server.bring("k", role, &key).unwrap(), started, "{case}");
            for other in [
                server.bring("k", role, &new_pem(ECDSA)),
                server.start_of("k", role),
            ] {
                let refused = other.unwrap_err().to_string();
                assert!(refused.contains("another command"), "{case}: {refused}");
            }
            assert!(zone.keys.octets(CURRENT) == octets, "{case}");
            drop(server);
            server = zone.start();
        }
        zone.is_clean(&case);

        let (_zone, server) = ready(role);
        server.start_of("k", role).unwrap();
        let refused = server.bring("k", role, &key).unwrap_err().to_string();
        assert!(refused.contains("another command"), "{case}: {refused}");
    }
}

/// What a start with a key of a person does not take: a key of the zone, a key of another algorithm, a role
/// that the zone has not, another key file than the one that the person saw, a zone that is not ready, and a
/// request that is over. Nothing is left of it.
/// Breaks: each look left out.
#[test]
fn a_key_that_is_no_new_key_of_the_zone_is_refused() {
    for case in ["same", "algorithm", "role", "mark", "runs", "no ds", "late"] {
        let role = KeyRole::Zsk;
        let zone = Zoned::with(KeyRole::Ksk);
        let server = zone.start();
        if case != "no ds" {
            server.get_ready(&zone.file());
        }
        if case == "runs" {
            server.start_of("first", KeyRole::Ksk).unwrap();
        }
        let key = match case {
            "same" => Pem::of(&zone.keys.octets(CURRENT).unwrap()),
            "algorithm" => new_pem(NewKeyAlgorithm::Ed25519),
            _ => new_pem(ECDSA),
        };
        let role = if case == "role" { KeyRole::Csk } else { role };
        let mark = match case {
            "mark" => String::from("another"),
            _ => server.key_mark(),
        };
        let first = FirstWrite::until(Instant::now() + Duration::from_secs(60));
        if case == "late" {
            assert!(first.take_back());
        }
        let stood = (zone.keys.names(), zone.keys.identity(CURRENT));
        let ask = (role, mark, key.text().as_bytes());
        let refused = server.bring_until("k", ask, (Authority::Socket, Some(first)));
        let refused = refused.unwrap_err();
        let is_it = match case {
            "same" => matches!(refused, StartRefused::SameKey(_)),
            "algorithm" => matches!(refused, StartRefused::NoKey { .. }),
            "role" => matches!(refused, StartRefused::OtherRole { .. }),
            "mark" => matches!(refused, StartRefused::OtherKeyFile(_)),
            "runs" => matches!(refused, StartRefused::Runs { .. }),
            "no ds" => matches!(refused, StartRefused::DsNotReady(_)),
            _ => matches!(refused, StartRefused::Command(CommandError::TooLate)),
        };
        assert!(is_it, "{case}: {refused:?}");
        let words = refused.to_string();
        assert!(!key.is_in(&words), "{case}");
        if case == "algorithm" {
            assert!(words.contains("ecdsap256sha256"), "{words}");
        }
        assert!(!server.has_row("k"), "{case}");
        let stands = (zone.keys.names(), zone.keys.identity(CURRENT));
        assert_eq!(stands, stood, "{case}");
    }
}

/// A private key comes in on the server itself alone, so no account can bring one, also no admin. A person with
/// no right hears nothing else. All of it comes before the key loads.
/// Breaks: the right is not asked first. An account can bring a key.
#[test]
fn only_the_host_brings_a_key() {
    let (zone, server) = ready(KeyRole::Ksk);
    let viewer = || account(Rights::of_role(Role::Viewer), 0);
    let operator = || account(on_all_zones(), 0);
    let admin = || account(Rights::of_role(Role::Admin), 0);
    let (other, key) = (new_pem(NewKeyAlgorithm::Ed25519), new_pem(ECDSA));
    for (role, authority, has_right) in [
        (KeyRole::Zsk, viewer(), false),
        (KeyRole::Ksk, operator(), false),
        (KeyRole::Zsk, Authority::Server, false),
        (KeyRole::Zsk, operator(), true),
        (KeyRole::Zsk, admin(), true),
        (KeyRole::Ksk, admin(), true),
    ] {
        for key in [&other, &key] {
            let octets = key.text().as_bytes();
            let refused = server.bring_by("k", role, octets, authority.clone());
            let refused = refused.unwrap_err();
            let is_it = match has_right {
                true => matches!(refused, StartRefused::NotOnTheHost),
                false => matches!(
                    refused,
                    StartRefused::Command(CommandError::NotAllowed { .. })
                ),
            };
            assert!(is_it, "{role:?}, {authority:?}: {refused:?}");
            assert!(!server.has_row("k"), "{role:?}");
            assert_eq!(zone.keys.identity(CURRENT), Some(zone.from));
        }
    }
    server.bring("k", KeyRole::Zsk, &key).unwrap();
    is_in_place(&zone, &server, (KeyRole::Zsk, &key), "the host");
}

/// A zone with RSA keys takes an RSA key of a person, and the server still makes none.
/// Breaks: each start in such a zone is refused. The server makes a key of another algorithm.
#[test]
fn a_zone_with_rsa_keys_takes_an_rsa_key() {
    let own = rsa_key("rsa-2048", KeyRole::Csk);
    let text = signed_for(14) + "algorithm = \"rsasha256\"\n";
    let zone = Zoned::signed_by(KeyMode::Csk, vec![own], replace(META, &text));
    let server = zone.start();
    server.get_ready(&zone.file());
    let role = KeyRole::Csk;
    let refused = server.start_of("made", role).unwrap_err();
    assert!(matches!(refused, StartRefused::Rsa(_)), "{refused:?}");
    let other = new_pem(ECDSA);
    let refused = server.bring("other", role, &other).unwrap_err();
    assert!(matches!(refused, StartRefused::NoKey { .. }), "{refused:?}");
    let started = server.bring_by("k", role, &rsa("rsa-2048-e33"), Authority::Socket);
    let started = started.unwrap();
    let new = zone.incoming().remove(0);
    let brought = rsa_key("rsa-2048-e33", role);
    assert!(public(&new) == public(&brought));
    assert_eq!(started.tag, brought.key().dnskey().key_tag());
    assert_eq!(server.serves().ok(), started.serial);
    zone.is_clean("RSA");
}

/// The private part of an RSA key is in no answer, no refusal, no row and no line of the log. The key comes as
/// octets and as text, and a zone of another algorithm refuses it.
/// Break: one of these texts has the key.
#[test]
fn no_text_has_the_private_part_of_an_rsa_key() {
    let (name, role) = ("rsa-2048-e33", KeyRole::Csk);
    let (octets, text) = (rsa(name), pem_of(rsa_key(name, role)));
    let last = &octets[octets.len() - 20..];
    for shown in [
        format!("{octets:?}"),
        format!("{last:02x?}"),
        text.text().to_owned(),
    ] {
        assert!(has_rsa(&shown, name), "the look finds no key");
    }
    let table = signed_for(14) + "algorithm = \"rsasha256\"\n";
    for key in [octets.as_slice(), text.text().as_bytes()] {
        let own = vec![rsa_key("rsa-2048", role)];
        let zone = Zoned::signed_by(KeyMode::Csk, own, replace(META, &table));
        let server = zone.start();
        server.get_ready(&zone.file());
        let (_other, of_ecdsa) = ready(role);
        let (refused, of_refusal) = of_ecdsa.told("k", role, key);
        assert!(
            matches!(refused, Err(StartRefused::NoKey { .. })),
            "{refused:?}"
        );
        let (started, of_start) = server.told("k", role, key);
        let [log, _, _, row] = &of_start;
        assert!(started.is_ok() && row.contains("SHA-256"), "{started:?}");
        assert!(!log.is_empty(), "the log has no line of the start");
        let (again, of_repeat) = server.told("k", role, key);
        assert_eq!(again.unwrap(), started.unwrap());
        for text in of_refusal.iter().chain(&of_start).chain(&of_repeat) {
            assert!(!has_rsa(text, name), "a text has the private key");
        }
    }
}

/// A key of a person can have the tag of a key of the zone, because the person cannot make another one.
/// Break: the tag is asked as for a key of the server.
#[test]
fn a_brought_key_can_have_the_tag_of_the_old_key() {
    let mut seen = HashMap::new();
    let (old, new) = std::iter::repeat_with(|| {
        let algorithm = NewKeyAlgorithm::Ed25519;
        StoredKey::generate(algorithm, KeyRole::Csk, RolloverState::Active).unwrap()
    })
    .find_map(|key| {
        let tag = key.key().dnskey().key_tag();
        match seen.remove(&tag) {
            Some(before) => Some((before, key)),
            None => {
                seen.insert(tag, key);
                None
            }
        }
    })
    .unwrap();
    let tag = old.key().dnskey().key_tag();
    let text = signed_for(14) + "algorithm = \"ed25519\"\n";
    let zone = Zoned::signed_by(KeyMode::Csk, vec![old], replace(META, &text));
    let server = zone.start();
    server.get_ready(&zone.file());
    let key = pem_of(new);
    let started = server.bring("k", KeyRole::Csk, &key).unwrap();
    assert_eq!(started.tag, tag);
    is_in_place(&zone, &server, (KeyRole::Csk, &key), "one tag");
    zone.is_clean("one tag");
}

/// The ZSK of a person can be a key that signed before, so its rollover is canceled only once the caches
/// forgot each signature of it. It also ends as each other one where nobody cancels it.
/// Breaks: the start leaves the mark of a key that signed nothing. The cancel needs no wait.
#[test]
fn a_cancel_of_a_brought_zsk_waits_for_the_caches() {
    let (zone, server) = ready(KeyRole::Zsk);
    let old = signer::active_zsk(&zone.file());
    server.bring("k", KeyRole::Zsk, &new_pem(ECDSA)).unwrap();
    server.choose(GoalChoice::Cancel);
    let doubled = zone.file();
    let look = server.whole_look(&doubled);
    let [wait] = &look.waits[..] else {
        panic!("one wait");
    };
    let week = 7 * 24 * 60 * 60 * 1_000;
    assert_eq!((wait.kind, wait.needed_ms), (WaitKind::Signature, week));
    server.step(&look).unwrap();
    assert_eq!(zone.stage(), RolloverStage::Idle);
    assert_eq!(signer::active_zsk(&zone.file()), old);

    let key = new_pem(ECDSA);
    server.bring("again", KeyRole::Zsk, &key).unwrap();
    is_in_place(&zone, &server, (KeyRole::Zsk, &key), "again");
    let new = public(&zone.incoming()[0]);
    for stage in [RolloverStage::ZskReplaced, RolloverStage::Idle] {
        server.step(&server.look(&zone.file())).unwrap();
        assert_eq!(zone.stage(), stage);
    }
    let file = zone.file();
    let mut keys = file.keys().iter();
    assert!(keys.any(|key| key.key().role() == KeyRole::Zsk && public(key) == new));
    zone.is_clean("the end");
}

/// The server stops at each step of a start with a key of a person. With no decision nothing is left. With
/// one the next start goes on, whatever the id looks like, and a repeat with the key gets one answer.
/// Breaks: the name alone says that it is a step of the server. The mark of a made ZSK comes at the settle.
#[test]
fn a_start_with_a_brought_key_goes_on_after_each_cut() {
    let cuts = [
        ("no decision", false),
        ("the decision", true),
        ("the rename", true),
        ("the sync of the rename", true),
        ("the result", true),
    ];
    let names = ["k", "zsk-rollover:k", "key-rollover:k"];
    for (role, name, (cut, applies)) in [KeyRole::Zsk, KeyRole::Ksk]
        .into_iter()
        .flat_map(|role| names.map(|name| (role, name)))
        .flat_map(|(role, name)| cuts.map(|cut| (role, name, cut)))
    {
        let case = format!("{role:?}, {name}, {cut}");
        let (zone, server) = ready(role);
        match cut {
            "no decision" => {
                stop_proofs(&zone.disk, None);
                server.store(SerialWitness::fail_next_write);
            }
            "the decision" => {
                stop_proofs(&zone.disk, None);
                server.store(SerialWitness::fail_next_write_after_commit);
            }
            "the rename" => zone.keys.fail("commit", STEP, usize::MAX),
            "the sync of the rename" => zone.keys.fail_the_sync(),
            _ => stop_ledger(&zone.disk),
        }
        let key = new_pem(ECDSA);
        let open = server.bring(name, role, &key);
        assert!(is_not_settled(&open), "{case}: {open:?}");
        drop(server);
        zone.keys.heal();
        match cut {
            "no decision" | "the decision" => let_proofs(&zone.disk),
            "the result" => zone.disk.outside("DROP TRIGGER no_end"),
            _ => {}
        }
        let mut first = None;
        for _ in 0..2 {
            let server = zone.start();
            let again = server.bring(name, role, &key);
            assert_eq!(again.is_ok(), applies, "{case}: {again:?}");
            match applies {
                true => is_in_place(&zone, &server, (role, &key), &case),
                false => assert_eq!(zone.keys.identity(CURRENT), Some(zone.from), "{case}"),
            }
            let again = again.ok();
            assert_eq!(first.get_or_insert_with(|| again.clone()), &again, "{case}");
        }
        zone.is_clean(&case);
    }
}

/// A retired file takes the number of the new one while the first version is signed. The key went into a file
/// already and no copy of it is there, so the start ends with a word of its own, and the request can come
/// again.
/// Break: the second base gets a key that the server makes.
#[test]
fn a_brought_key_goes_into_one_file_alone() {
    let (zone, server) = ready(KeyRole::Csk);
    let (keys, name) = (zone.keys.clone(), "keys.retired-9.toml");
    let came = octets_of(&new_file(APEX, 9));
    let (hooked, runs) = outside(move |_, run| {
        if run == 1 {
            keys.put(name, came.clone());
        }
    });
    let key = new_pem(ECDSA);
    let refused = server.bring("k", KeyRole::Csk, &key).unwrap_err();
    assert!(runs.get() > 0);
    drop(hooked);
    assert!(matches!(refused, StartRefused::Moved(_)), "{refused:?}");
    assert_eq!(zone.keys.identity(CURRENT), Some(zone.from));
    assert!(!server.has_row("k"));
    server.bring("k", KeyRole::Csk, &key).unwrap();
    is_in_place(&zone, &server, (KeyRole::Csk, &key), "again");
}
