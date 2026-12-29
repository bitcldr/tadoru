//! The import of a key that a person brings: what it changes, what a repeat answers, and what each refusal
//! leaves.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use signer::{Import, SigningAlgorithm};
use state::OverrideEnd;
use tadoru_core::rights::{Authority, Level, Rights};

use super::super::turns::outside;
use super::brought::Bare;
use super::firsts::First;
use super::on::{account, asks_one_more_right, ended, is_not_allowed, on_all_zones, other_file};
use super::*;
use crate::command::applying::Purpose;
use crate::command::signing::guard::hooks::with_later_build;
use crate::command::signing::import::{FirstWrite, KeyImport, KeyImported};
use crate::command::signing::on::{KeyOutcome, SignOnError};
use crate::command::witness::restore_keys::tests::rsa_file;

type Done = Result<KeyImported, SignOnError>;

/// A key that a person brings, as the text of its file. It has no `Debug`.
pub(super) struct Pem(String);

impl Pem {
    /// The one key of the key file `octets`.
    pub(super) fn of(octets: &[u8]) -> Self {
        let text = std::str::from_utf8(octets).unwrap();
        let (_, rest) = text.split_once("private = \"").unwrap();
        let (private, _) = rest.split_once('"').unwrap();
        Self(format!(
            "-----BEGIN PRIVATE KEY-----\n{private}\n-----END PRIVATE KEY-----\n"
        ))
    }

    pub(super) fn import(&self) -> Import {
        Import::read_from(&mut self.0.as_bytes()).unwrap()
    }

    pub(super) fn text(&self) -> &str {
        &self.0
    }

    /// Whether `text` has the private part.
    pub(super) fn is_in(&self, text: &str) -> bool {
        text.contains(self.0.lines().nth(1).unwrap())
    }
}

/// How an import is asked for.
#[derive(Clone)]
pub(super) struct How {
    algorithm: Option<SigningAlgorithm>,
    may_replace: bool,
    authority: Authority,
}

pub(super) fn asked() -> How {
    How {
        algorithm: None,
        may_replace: true,
        authority: Authority::Socket,
    }
}

pub(super) fn says_import(key: &Pem, how: &How) -> KeyImport {
    KeyImport {
        zone: id(),
        key: key.import(),
        algorithm: how.algorithm,
        may_replace: how.may_replace,
        first_write: None,
    }
}

pub(super) fn import_by(manager: &ConfigManager, name: &str, key: &Pem, how: &How) -> Done {
    let by = (
        ChangeOrigin::Api {
            user: String::from("a"),
        },
        how.authority.clone(),
        tadoru_core::Acting::server(),
    );
    let import = says_import(key, how);
    let command = CommandId::new(name).unwrap();
    manager.zones().signing().import_key(&command, &by, import)
}

impl Server {
    pub(super) fn import_with(
        &self,
        name: &str,
        key: &Pem,
        algorithm: Option<SigningAlgorithm>,
    ) -> Done {
        let how = How {
            algorithm,
            ..asked()
        };
        self.import_as(name, key, &how)
    }

    pub(super) fn import(&self, name: &str, key: &Pem) -> Done {
        self.import_as(name, key, &asked())
    }

    fn import_as(&self, name: &str, key: &Pem, how: &How) -> Done {
        let done = import_by(&self.manager, name, key, how);
        let row = self.manager.control.get(&CommandId::new(name).unwrap());
        for text in [format!("{done:?}"), format!("{row:?}")] {
            assert!(!key.is_in(&text), "{name}: a text has the private key");
        }
        if let Err(refused) = &done {
            assert!(!key.is_in(&refused.to_string()), "{name}");
        }
        done
    }

    /// A refusal that leaves each key file and no row.
    fn refuses_import(&self, keys: &Store, key: &Pem, how: &How, case: &str) -> SignOnError {
        let files = || {
            let names = keys.names().into_iter();
            names
                .map(|name| (keys.identity(&name), name))
                .collect::<Vec<_>>()
        };
        let before = files();
        let refused = self.import_as("refused", key, how).expect_err(case);
        assert!(files() == before, "{case}: {refused}");
        let id = CommandId::new("refused").unwrap();
        assert!(self.manager.control.get(&id).unwrap().is_none(), "{case}");
        refused
    }
}

/// Whether the key file `name` of `keys` has the key `key` alone.
pub(super) fn has_key(keys: &Store, name: &str, key: &Pem) -> bool {
    keys.octets(name)
        .is_some_and(|octets| Pem::of(&octets).0 == key.0)
}

/// A zone that asks for signing gets the key that a person brings, and its first version by it. A key
/// file in place leaves for a retired name with each octet, also one that is damaged. A repeat gets the
/// same answer, and the same key again is no change.
/// Breaks: the file in place goes. The repeat is judged again. The same key makes another file.
#[test]
fn a_zone_that_asks_for_signing_gets_the_key() {
    for case in ["no file", "a file", "a damaged file"] {
        let first = First::new((true, case == "a file"));
        if case == "a damaged file" {
            first.keys.put(CURRENT, b"nothing".to_vec());
        }
        let old = first.keys.octets(CURRENT);
        let server = first.start();
        let key = Pem::of(&octets_of(&new_file(APEX, 1)));
        if old.is_some() {
            let how = How {
                may_replace: false,
                ..asked()
            };
            let refused = server.refuses_import(&first.keys, &key, &how, case);
            assert!(matches!(refused, SignOnError::NeedsAdmin(_)), "{refused}");
        }
        let done = server.import("k", &key).unwrap();
        assert_eq!(done.problem, None, "{case}");
        let KeyOutcome::Made {
            tag,
            algorithm,
            retired,
        } = &done.key
        else {
            panic!("{case}: {done:?}");
        };
        assert!(has_key(&first.keys, CURRENT, &key), "{case}");
        let kept = retired
            .as_ref()
            .map(|name| first.keys.octets(name).unwrap());
        assert!(kept == old, "{case}");
        let apex = Name::from_text(APEX).unwrap();
        let octets = first.keys.octets(CURRENT).unwrap();
        let file = KeyFile::read_from(&apex, &mut octets.as_slice()).unwrap();
        assert_eq!(file.keys()[0].key().dnskey().key_tag(), *tag, "{case}");
        assert_eq!(*algorithm, SigningAlgorithm::EcdsaP256Sha256.algorithm());
        assert!(server.zone().signed().is_some(), "{case}");
        assert_eq!(served_key_of(&first.disk), Some(file.identity()), "{case}");

        let names = first.keys.names();
        let is_same = |server: &Server| {
            assert_eq!(server.import("k", &key).unwrap(), done, "{case}");
            let again = server.import("k2", &key).unwrap();
            assert_eq!(again.key, KeyOutcome::InPlaceBefore, "{case}");
            assert_eq!(first.keys.names(), names, "{case}");
            assert_eq!(first.keys.identity(CURRENT), Some(file.identity()));
            let other = Pem::of(&octets_of(&new_file(APEX, 1)));
            let refused = server.import("k", &other).unwrap_err().to_string();
            assert!(refused.contains("names another command"), "{refused}");
            let refused = server.import("k3", &other).unwrap_err();
            assert!(matches!(refused, SignOnError::IsSigned(_)), "{refused}");
        };
        is_same(&server);
        drop(server);
        is_same(&first.start());
    }
}

/// A held name gets the key file alone, and the hold stays. The key file that signed it last is not
/// replaced, and an import of that same key is no change.
/// Breaks: the served key leaves. The zone answers after the import.
#[test]
fn a_held_name_gets_the_key_file_alone() {
    let zone = Zoned::new();
    drop(zone.start());
    hold(&zone.disk.dir, APEX);
    let server = zone.start();
    let own = Pem::of(&zone.keys.octets(CURRENT).unwrap());
    let key = Pem::of(&octets_of(&new_file(APEX, 1)));
    let refused = server.refuses_import(&zone.keys, &key, &asked(), "its own key");
    assert!(
        matches!(refused, SignOnError::HeldOwnKey { .. }),
        "{refused}"
    );
    let same = server.import("same", &own).unwrap();
    assert_eq!(same.key, KeyOutcome::InPlaceBefore);

    for (name, place) in [
        ("k1", None),
        ("k2", Some(octets_of(&new_file(APEX, 9)))),
        ("k3", Some(Vec::new())),
    ] {
        zone.keys.take(CURRENT);
        if let Some(octets) = place.clone() {
            zone.keys.put(CURRENT, octets);
        }
        let key = Pem::of(&octets_of(&new_file(APEX, 1)));
        let how = How {
            may_replace: false,
            ..asked()
        };
        let refused = server.refuses_import(&zone.keys, &key, &how, name);
        assert!(matches!(refused, SignOnError::NeedsAdmin(_)), "{refused}");
        let done = server.import(name, &key).unwrap();
        let KeyOutcome::Made { retired, .. } = &done.key else {
            panic!("{name}: {done:?}");
        };
        let kept = retired.as_ref().map(|name| zone.keys.octets(name).unwrap());
        assert!(kept == place, "{name}");
        assert!(has_key(&zone.keys, CURRENT, &key), "{name}");
        assert!(
            doubts::is_held(&server) && server.serves().is_err(),
            "{name}"
        );
        assert_eq!(server.import(name, &key).unwrap(), done, "{name}");
    }
}

/// What an import does not take: a key of another algorithm than the
/// one of the zone or than the one that is named, a file that can be a good one, a name whose signing
/// ended, a zone that asks for two keys, and a signed zone. Nothing changes.
/// Breaks: each look left out.
#[test]
fn what_an_import_does_not_take() {
    let key = Pem::of(&octets_of(&new_file(APEX, 1)));
    let edwards = Pem::of(&other_file(NewKeyAlgorithm::Ed25519));
    let as_edwards = How {
        algorithm: Some(SigningAlgorithm::Ed25519),
        ..asked()
    };

    let bare = Bare::new(false);
    // The refusal of the table comes before the one of a key that does not load as the default algorithm.
    hold(&bare.disk.dir, APEX);
    let server = bare.start();
    let refused = server.refuses_import(&bare.keys, &edwards, &asked(), "no table in a hold");
    assert!(matches!(refused, SignOnError::HeldImport(_)), "{refused}");
    // No command brings the table back, so the refusal names the write of the settings.
    let said = refused.to_string();
    assert!(said.contains("send PATCH /api/zones/"), "{said}");
    assert!(!said.contains("tadoru config"), "{said}");

    let first = First::new((true, false));
    let server = first.start();
    let refused = server.refuses_import(&first.keys, &edwards, &as_edwards, "the zone");
    assert!(
        matches!(refused, SignOnError::OtherImport { .. }),
        "{refused}"
    );
    for (key, how) in [(&edwards, &asked()), (&key, &as_edwards)] {
        let refused = server.refuses_import(&first.keys, key, how, "the name");
        assert!(matches!(refused, SignOnError::NoImport { .. }), "{refused}");
        assert!(refused.to_string().contains("--algorithm"), "{refused}");
    }
    first.keys.put(CURRENT, b"version = 9\n".to_vec());
    let refused = server.refuses_import(&first.keys, &key, &asked(), "a later form");
    assert!(
        matches!(refused, SignOnError::KeyRefused { .. }),
        "{refused}"
    );
    first.keys.take(CURRENT);
    ended(&server, "applied", OverrideEnd::Applied("yes"));
    let refused = server.refuses_import(&first.keys, &key, &asked(), "an old DS record");
    assert!(matches!(refused, SignOnError::OldDs { .. }), "{refused}");

    // An import brings one key, and the refusal says how the zone gets two.
    let first = First::new((true, false));
    let server = first.start();
    let two = replace(META, &(signed_for(14) + "split_keys = true\n"));
    with_later_build(|| server.save("two", two)).unwrap();
    let refused = server.refuses_import(&first.keys, &key, &asked(), "two keys");
    assert!(
        matches!(refused, SignOnError::SplitKeys { .. }),
        "{refused}"
    );
    let way = "tadoru zone signing on example-test with";
    assert!(refused.to_string().contains(way), "{refused}");
    server.on("both", &on::on()).unwrap();

    let split = signed_for(14) + "split_keys = true\nalgorithm = \"rsasha256\"\n";
    let first = First::new((true, false));
    let server = first.start();
    with_later_build(|| server.save("two", replace(META, &split))).unwrap();
    let rsa = Pem::of(&rsa_file(APEX));
    let as_rsa = How {
        algorithm: Some(SigningAlgorithm::RsaSha256),
        ..asked()
    };
    let refused = server.refuses_import(&first.keys, &rsa, &as_rsa, "two keys of RSA");
    assert!(matches!(refused, SignOnError::NoRsaPair(_)), "{refused}");

    // A zone that two keys sign, and then a hold of its name.
    let zone = Zoned::split();
    let server = zone.start();
    let refused = server.refuses_import(&zone.keys, &key, &asked(), "signed by two keys");
    assert!(matches!(refused, SignOnError::IsSigned(_)), "{refused}");
    let own = zone.keys.take(CURRENT).unwrap();
    let refused = server.refuses_import(&zone.keys, &key, &asked(), "its two keys went");
    assert!(matches!(refused, SignOnError::OtherKeyFile(_)), "{refused}");
    zone.keys.put(CURRENT, own);
    drop(server);
    hold(&zone.disk.dir, APEX);
    let server = zone.start();
    let refused = server.refuses_import(&zone.keys, &key, &asked(), "held, with its keys");
    assert!(
        matches!(refused, SignOnError::HeldOwnKey { .. }),
        "{refused}"
    );
    zone.keys.take(CURRENT);
    let refused = server.refuses_import(&zone.keys, &key, &asked(), "held, with no key");
    let way = "tadoru zone signing on example-test --new-key with";
    assert!(refused.to_string().contains(way), "{refused}");

    let zone = Zoned::new();
    let server = zone.start();
    let refused = server.refuses_import(&zone.keys, &key, &asked(), "a signed zone");
    assert!(matches!(refused, SignOnError::IsSigned(_)), "{refused}");
    let own = Pem::of(&zone.keys.octets(CURRENT).unwrap());
    let same = server.import("same", &own).unwrap();
    assert_eq!(same.key, KeyOutcome::InPlaceBefore);
    // The key file that signed the zone went, or a person put its key back in another file.
    let apex = Name::from_text(APEX).unwrap();
    let served = KeyFile::read_from(&apex, &mut zone.keys.octets(CURRENT).unwrap().as_slice());
    let served = served.unwrap();
    let text = String::from_utf8(zone.keys.octets(CURRENT).unwrap()).unwrap();
    let revision = |number: u64| format!("revision = {number}\n");
    let copy = text.replace(
        &revision(served.revision()),
        &revision(served.revision() + 1),
    );
    assert!(copy != text);
    for place in [None, Some(copy)] {
        let case = format!("{}", place.is_some());
        zone.keys.take(CURRENT);
        if let Some(copy) = place {
            zone.keys.put(CURRENT, copy.into_bytes());
        }
        let refused = server.refuses_import(&zone.keys, &own, &asked(), &case);
        assert!(
            matches!(refused, SignOnError::OtherKeyFile(_)),
            "{case}: {refused}"
        );
    }
}

/// The id of another command says nothing of it: neither the algorithm of a key of another zone, nor the
/// one of another change of this zone. The id of an import of this zone gives its algorithm.
/// Breaks: the row of each zone counts. The row of each change of keys counts.
#[test]
fn an_id_says_nothing_of_another_command() {
    use state::{ApexText, KeysKind, KeysRow};
    let first = First::new((true, false));
    let server = first.start();
    let edwards = Pem::of(&other_file(NewKeyAlgorithm::Ed25519));
    for (kind, zone, is_own) in [
        (KeysKind::Import, "other-test", false),
        (KeysKind::NewKey, id().as_str(), false),
        (KeysKind::Import, id().as_str(), true),
    ] {
        let case = format!("{kind:?} {zone}");
        let row = KeysRow {
            kind,
            zone: String::from(zone),
            what: String::from("another one"),
            apex: ApexText::of(&wire(APEX)).unwrap(),
            key: [7; 32],
            serial: None,
            tag: 7,
            algorithm: SigningAlgorithm::Ed25519.algorithm().value(),
            retired: None,
        };
        let name = CommandId::new(format!("{kind:?}-{zone}")).unwrap();
        let api = ChangeOrigin::Api {
            user: String::from("b"),
        };
        let acting = tadoru_core::Acting::server();
        let control = &server.manager.control;
        control
            .record_keys(&name, &api, &acting, "keys", &row, at(5))
            .unwrap();
        control
            .set_state(&name, CommandState::Activated, None, at(5))
            .unwrap();
        let refused = server.import(name.as_str(), &edwards).unwrap_err();
        match refused {
            SignOnError::NoImport { algorithm, .. } => {
                assert!(!is_own, "{case}");
                assert_eq!(algorithm, SigningAlgorithm::EcdsaP256Sha256, "{case}");
            }
            other => {
                assert!(is_own, "{case}: {other}");
                assert!(
                    other.to_string().contains("names another command"),
                    "{other}"
                );
            }
        }
    }
    assert!(first.keys.names().is_empty());
}

/// An import that found its key in place changed nothing, and its repeat says so also after another key
/// came, with the server started again too. The other key stays.
/// Break: the ledger does not have it.
#[test]
fn a_repeat_of_no_change_never_brings_the_key_back() {
    let zone = Zoned::new();
    drop(zone.start());
    hold(&zone.disk.dir, APEX);
    let key = || Pem::of(&octets_of(&new_file(APEX, 1)));
    zone.keys.take(CURRENT);
    let server = zone.start();
    let (old, new) = (key(), key());
    server.import("first", &old).unwrap();
    let same = server.import("a", &old).unwrap();
    assert_eq!(same.key, KeyOutcome::InPlaceBefore);
    server.import("b", &new).unwrap();
    let names = zone.keys.names();
    let repeats = |server: &Server| {
        assert_eq!(server.import("a", &old).unwrap(), same);
        assert!(has_key(&zone.keys, CURRENT, &new));
        assert_eq!(zone.keys.names(), names);
        let refused = server.import("a", &new).unwrap_err().to_string();
        assert!(refused.contains("names another command"), "{refused}");
    };
    repeats(&server);
    drop(server);
    repeats(&zone.start());
}

/// A second call of the same command finds its key in place while the first one signs, because a person put
/// it there. Both get one answer. Another key under that id is refused.
/// Break: the row of the second call is the one of another command.
#[test]
fn two_calls_of_one_import_get_one_answer() {
    let first = First::new((true, false));
    let server = first.start();
    let octets = octets_of(&new_file(APEX, 1));
    let key = Pem::of(&octets);
    let keys = first.keys.clone();
    let (pem, seen) = (Pem(key.0.clone()), Rc::new(RefCell::new(None)));
    let second = Rc::clone(&seen);
    let (_hooked, _runs) = outside(move |manager, run| {
        if run == 1 {
            keys.put(CURRENT, octets.clone());
            *second.borrow_mut() = Some(import_by(manager, "k", &pem, &asked()));
        }
    });
    let done = server.import("k", &key).unwrap();
    assert_eq!(done.key, KeyOutcome::InPlaceBefore);
    assert_eq!(seen.borrow_mut().take().unwrap().unwrap(), done);
    assert_eq!(first.keys.names(), [CURRENT]);
    let other = Pem::of(&octets_of(&new_file(APEX, 1)));
    let refused = server.import("k", &other).unwrap_err().to_string();
    assert!(refused.contains("names another command"), "{refused}");
}

/// Rights that are too old write no row, so the id stays free. A repeat that has its row gets its answer.
/// Break: the row is written with no look at the age.
#[test]
fn rights_that_are_too_old_leave_no_row() {
    let zone = Zoned::new();
    let server = zone.start();
    let own = Pem::of(&zone.keys.octets(CURRENT).unwrap());
    let old = How {
        authority: account(on_all_zones(), 21),
        ..asked()
    };
    let refused = server.refuses_import(&zone.keys, &own, &old, "old rights");
    let is_late = matches!(refused, SignOnError::Command(CommandError::TooLate));
    assert!(is_late, "{refused:?}");
    let done = server.import("refused", &own).unwrap();
    assert_eq!(done.key, KeyOutcome::InPlaceBefore);
    assert_eq!(server.import_as("refused", &own, &old).unwrap(), done);
}

/// An import that waits for the lock of the applier past the time of its request writes no row and no key.
/// An import whose write began keeps it, and nothing takes it back.
/// Breaks: the time is not asked under the lock. The row of an unchanged zone is written with no look at it.
#[test]
fn an_import_that_waits_past_its_time_writes_nothing() {
    let zone = Zoned::new();
    drop(zone.start());
    hold(&zone.disk.dir, APEX);
    zone.keys.take(CURRENT);
    let server = zone.start();
    let new = Pem::of(&octets_of(&new_file(APEX, 1)));
    let by = || {
        let api = ChangeOrigin::Api {
            user: String::from("a"),
        };
        (api, Authority::Socket, tadoru_core::Acting::server())
    };
    let asks = |name: &str, key: &Pem, first: &FirstWrite| {
        let mut import = says_import(key, &asked());
        import.first_write = Some(first.clone());
        let command = CommandId::new(name).unwrap();
        server
            .manager
            .zones()
            .signing()
            .import_key(&command, &by(), import)
    };
    let late = |name: &str, key: &Pem| {
        let first = FirstWrite::until(Instant::now() + Duration::from_millis(100));
        let held = server.manager.hold_for(Purpose::Command).unwrap();
        let done = std::thread::scope(|scope| {
            let runs = scope.spawn(|| {
                let _open = settings::open_signing_for_tests();
                asks(name, key, &first)
            });
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
            runs.join().unwrap()
        });
        assert!(
            matches!(done, Err(SignOnError::Command(CommandError::TooLate))),
            "{done:?}"
        );
        assert!(!server.has_row(name), "{name}");
    };
    // A key that comes.
    late("comes", &new);
    assert!(zone.keys.octets(CURRENT).is_none());
    // A write that begins in time goes on, and nothing takes it back.
    let first = FirstWrite::until(Instant::now() + Duration::from_secs(20));
    asks("in-time", &new, &first).unwrap();
    assert!(!first.take_back());
    assert!(has_key(&zone.keys, CURRENT, &new));
    // A key that is in its place gets a row alone.
    late("stays", &new);
}

/// Between two turns the zone gets a block list in its directory, so its change needs one more right. The
/// import of a caller without it ends, before it looks at the key file, and no key comes.
/// Breaks: the age of the rights alone is asked. The right is asked after the look at the key file.
#[test]
fn a_right_that_went_between_two_turns_ends_the_import() {
    let first = First::new((true, false));
    let server = first.start();
    let (_hooked, runs) = asks_one_more_right(&first.keys, false);
    let key = Pem::of(&octets_of(&new_file(APEX, 1)));
    let how = How {
        authority: account(on_all_zones(), 0),
        ..asked()
    };
    let refused = server.import_as("k", &key, &how).unwrap_err();
    assert!(runs.get() > 0);
    assert!(is_not_allowed(&refused), "{refused:?}");
    assert_eq!(first.keys.names(), [CURRENT]);
    assert!(first.keys.octets(CURRENT) == Some(b"nothing".to_vec()));
    assert!(server.zone().signed().is_none());
    assert!(!server.has_row("k"));
}

/// An import needs the right to change each zone, also for the answer of a repeat, and rights that are
/// not too old.
/// Break: the algorithm of the zone goes out before the right is asked.
#[test]
fn an_import_needs_the_right_on_the_zones() {
    let first = First::new((true, false));
    let server = first.start();
    let key = Pem::of(&octets_of(&new_file(APEX, 1)));
    let one_zone = How {
        authority: account(
            Rights::on_zone(Name::from_text(APEX).unwrap(), Level::Modify),
            0,
        ),
        ..asked()
    };
    let old = How {
        authority: account(on_all_zones(), 21),
        ..asked()
    };
    let named = How {
        algorithm: Some(SigningAlgorithm::EcdsaP256Sha256),
        ..one_zone.clone()
    };
    let refuses = || {
        for how in [&one_zone, &named] {
            let refused = server.import_as("k", &key, how).unwrap_err();
            let is_right = matches!(
                refused,
                SignOnError::Command(CommandError::NotAllowed { .. })
            );
            assert!(is_right, "{refused:?}");
        }
    };
    refuses();
    // The refusal of a key that does not load names the algorithm of the zone.
    let edwards = Pem::of(&other_file(NewKeyAlgorithm::Ed25519));
    let refused = server.import_as("k", &edwards, &one_zone).unwrap_err();
    assert!(
        matches!(
            refused,
            SignOnError::Command(CommandError::NotAllowed { .. })
        ),
        "{refused:?}"
    );
    let refused = server.import_as("k", &key, &old).unwrap_err();
    let is_late = matches!(refused, SignOnError::Command(CommandError::TooLate));
    assert!(is_late, "{refused:?}");
    assert!(first.keys.names().is_empty());
    let done = server.import("k", &key).unwrap();
    refuses();
    assert_eq!(server.import_as("k", &key, &old).unwrap(), done);
}

/// Another key file that comes while the first version is signed ends the import, and what came stays.
/// The same holds for a retired file that takes the number of the new one, because the key of an import is
/// there once.
/// Breaks: the way is chosen once. The second base gets a file with no key.
#[test]
fn a_file_of_another_writer_ends_the_import() {
    for name in [CURRENT, "keys.retired-9.toml"] {
        let first = First::new((true, false));
        let server = first.start();
        let keys = first.keys.clone();
        let came = octets_of(&new_file(APEX, 9));
        let other = came.clone();
        let (_hooked, runs) = outside(move |_, run| {
            if run == 1 {
                keys.put(name, other.clone());
            }
        });
        let key = Pem::of(&octets_of(&new_file(APEX, 1)));
        let refused = server.import("k", &key).unwrap_err();
        assert!(runs.get() > 0, "{name}");
        assert!(
            matches!(refused, SignOnError::Moved(_)),
            "{name}: {refused:?}"
        );
        assert!(first.keys.octets(name) == Some(came), "{name}");
        assert_eq!(first.keys.names(), [name]);
        assert!(server.zone().signed().is_none(), "{name}");
    }
}

/// The key file of an ended signing stays out of use, so an import of its key does not say that the key is
/// in place. Another key retires that file. It signs the zone, and a held name gets the file alone.
/// Break: the key in place is taken with no question.
#[test]
fn the_key_of_an_ended_signing_is_not_in_place() {
    use crate::command::signing::guard::hooks::with_later_build;
    for is_held in [false, true] {
        let zoned = Zoned::new();
        let own = Pem::of(&zoned.keys.octets(CURRENT).unwrap());
        let server = zoned.start();
        zoned.leave_with_its_key(&server);
        drop(server);
        crate::command::witness::tests::offline(&zoned.disk.dir, NOW + 40, |manager| {
            let table = command("offline", replace(META, &signed_for(14)));
            with_later_build(|| manager.submit(table, at(40))).unwrap();
        });
        if is_held {
            hold(&zoned.disk.dir, APEX);
        }
        let server = zoned.start();
        let refused = server.refuses_import(&zoned.keys, &own, &asked(), "the ended key");
        let says = refused.to_string();
        assert!(
            says.contains("is the one of a signing that ended"),
            "{is_held}: {says}"
        );
        let other = Pem::of(&octets_of(&new_file(APEX, 1)));
        let done = server.import("k", &other).unwrap();
        let KeyOutcome::Made { retired, .. } = done.key else {
            panic!("{is_held}: {done:?}");
        };
        assert!(has_key(&zoned.keys, CURRENT, &other), "{is_held}");
        assert_eq!(zoned.keys.identity(&retired.unwrap()), Some(zoned.from));
        assert_eq!(server.serves().is_err(), is_held);
    }
}
