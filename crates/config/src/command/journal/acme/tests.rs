use super::*;
use crate::command::ConfigManager;
use crate::command::tests::{ZONE_RECORDS, id, manager};
use std::sync::Arc;
use tadoru_core::UnixSeconds;
use tadoru_core::acme::acme_id;

/// A value of a challenge.
pub(super) const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";
/// Another value of a challenge.
const OTHER: &str = "AeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";

/// A manager that serves `example.test` with no update policy, and orders a certificate of
/// `example.test` with dns-01.
pub(super) fn serving() -> (tempfile::TempDir, ConfigManager, Arc<settings::live::Live>) {
    serving_with(ZONE_RECORDS)
}

/// The same, with `records` as the records of the zone.
fn serving_with(records: &str) -> (tempfile::TempDir, ConfigManager, Arc<settings::live::Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(settings::live::Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    change(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            file(
                "zones/example-test/zone.toml",
                "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            file("zones/example-test/records.zone", records),
        ]),
    );
    change(
        &manager,
        "acme-node",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from(settings::node::FILE),
            content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                      acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n"
                .into(),
        },
    );
    (dir, manager, live)
}

/// A file of a batch.
fn file(path: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from(path),
        content: content.into(),
    }
}

/// Submit `payload` from the files, as a revision.
fn change(manager: &ConfigManager, name: &str, payload: Payload) {
    manager
        .submit(
            Command {
                id: id(name),
                origin: ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload,
            },
            UnixSeconds::new(150),
        )
        .unwrap();
}

/// The TXT set at the owner of the challenge in the zone served.
pub(super) fn txt(live: &settings::live::Live) -> Vec<Record<'static>> {
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .unwrap();
    match zone.look_up(&owner(), dns_proto::RecordType::TXT) {
        zone::Found::Data(set) => set.to_vec(),
        _ => Vec::new(),
    }
}

fn owner() -> Name<'static> {
    Name::from_text("_acme-challenge.example.test").unwrap()
}

pub(super) fn example_test() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// The removal of `value` that the add of `add` put at the owner of `example.test`.
pub(super) fn removal(value: &str, add: &CommandId) -> AcmeRecord {
    AcmeRecord::remove(example_test(), owner(), value, add.clone()).unwrap()
}

/// Add the record of `example.test` with `value`, and give the id of the add.
fn added(manager: &ConfigManager, live: &settings::live::Live, value: &str) -> CommandId {
    added_at(manager, live, value, 200)
}

/// [`added`] at the time `now`.
fn added_at(
    manager: &ConfigManager,
    live: &settings::live::Live,
    value: &str,
    now: i64,
) -> CommandId {
    let record = AcmeRecord::add(&live.load(), "example.test", value).unwrap();
    let add = acme_id();
    assert_eq!(
        manager
            .zones()
            .submit_acme_record(record, add.clone(), UnixSeconds::new(now)),
        AcmeOutcome::Applied
    );
    add
}

/// Whether the ledger holds the add `add` for its record.
fn held(manager: &ConfigManager, add: &CommandId) -> bool {
    manager.control.acme_entry(add).unwrap().unwrap().1
}

/// A request to add is made from a name of `acme_names` with dns-01, placed as the preflight
/// places it, with a value of 43 base64url characters. A removal is made from the data of its
/// line alone. The update takes the apex it is given. A revision refuses the payload.
#[test]
fn a_request_comes_from_a_name_of_acme_names_or_from_its_line() {
    let (_dir, manager, live) = serving();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    assert_eq!(record.zone().as_str(), "example-test");
    assert_eq!(record.owner(), &owner());
    assert_eq!(record.value(), VALUE);
    let name = "example.test".to_owned();
    assert_eq!(record.change(), &AcmeChange::Add { name });
    let other = AcmeRecord::add(&live.load(), "other.example.test", VALUE).unwrap_err();
    assert_eq!(
        other,
        AcmeRecordError::NotAName {
            name: "other.example.test".into()
        }
    );
    let short = AcmeRecordError::Value {
        value: "short".into(),
    };
    assert_eq!(
        AcmeRecord::add(&live.load(), "example.test", "short"),
        Err(short.clone())
    );
    let gone = zone::ZoneId::new("gone-zone").unwrap();
    assert!(AcmeRecord::remove(gone, owner(), VALUE, acme_id()).is_ok());
    assert_eq!(
        AcmeRecord::remove(example_test(), owner(), "short", acme_id()),
        Err(short)
    );
    let apex = Name::from_text("test").unwrap();
    assert_eq!(record.update(&apex).unwrap().zone().name, apex);
    assert!(is_acme_id(&acme_id()));
    let command = Command {
        id: id("as-revision"),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::AcmeRecord(record),
    };
    assert!(
        manager
            .zones()
            .submit_update(command.clone(), UnixSeconds::new(200))
            .is_err()
    );
    assert!(manager.submit(command, UnixSeconds::new(200)).is_err());
    assert!(txt(&live).is_empty(), "nothing went in");
}

/// Each cause of a record that is not made reads as the words of its refusal. A name with no
/// place keeps the cause of the placement, behind the quoted name. Breaks: swap two arms of
/// the checks, or take the quoted name out of the words of a placement.
#[test]
fn a_record_that_is_not_made_names_its_cause_in_words() {
    let (_dir, manager, live) = serving();
    let not_a_name = AcmeRecord::add(&live.load(), "other.example.test", VALUE).unwrap_err();
    assert_eq!(
        not_a_name.to_string(),
        "\"other.example.test\" is not a name of acme_names"
    );
    let short = AcmeRecord::add(&live.load(), "example.test", "short").unwrap_err();
    assert_eq!(
        short.to_string(),
        "\"short\" is not the value of a challenge, 43 base64url characters"
    );
    change(
        &manager,
        "two-names",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from(settings::node::FILE),
            content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                      acme_challenge = \"dns-01\"\n\
                      acme_names = [\"example.test\", \"nowhere.invalid\"]\n"
                .into(),
        },
    );
    let unplaced = AcmeRecord::add(&live.load(), "nowhere.invalid", VALUE).unwrap_err();
    assert!(
        matches!(
            &unplaced,
            AcmeRecordError::Unplaced {
                name,
                cause: settings::cross_file::Dns01Unplaced::OwnerUnanswered { .. },
            } if name == "nowhere.invalid"
        ),
        "{unplaced:?}"
    );
    assert_eq!(
        unplaced.to_string(),
        "\"nowhere.invalid\" has its record at _acme-challenge.nowhere.invalid., which is in \
         no zone of this server. Add a zone that holds it, or set another acme_challenge"
    );
    change(
        &manager,
        "no-acme",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from(settings::node::FILE),
            content: String::new(),
        },
    );
    let not_ordered = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap_err();
    assert_eq!(not_ordered, AcmeRecordError::NotOrdered);
    assert_eq!(
        not_ordered.to_string(),
        "node.toml does not order a certificate with dns-01"
    );
}

/// The problem of an order goes to each account, so where the facts of the signing are lost, the refusal of
/// its record names no key file of another zone: the bar of the lost facts comes before the reason of the
/// stop. Break: the stop answers before the bar.
#[test]
fn a_record_refused_for_the_lost_facts_names_no_key_file() {
    use crate::command::signing::lost::tests::{Keys, lose, start_with};
    let (dir, manager, live) = serving();
    drop((manager, live));
    lose(&dir);
    let (manager, live) = start_with(&dir, 200, Keys::default().damaged("covert"));
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let outcome = manager
        .zones()
        .submit_acme_record(record, acme_id(), UnixSeconds::new(210));
    let AcmeOutcome::RefusedRetry(reason) = outcome else {
        panic!("{outcome:?}");
    };
    assert!(
        reason.contains("the facts of the signing are lost"),
        "{reason}"
    );
    for word in ["covert", "keys.toml"] {
        assert!(!reason.contains(word), "{word}: {reason}");
    }
}

/// The record of a challenge goes into a zone that names no update policy, as one transaction
/// of its journal, with a lifetime of 60 seconds and the origin `acme`, and its add is held. A
/// retry with the same id is a repeat. The removal that its add proves takes it out and lets
/// the add go. A second removal finds it gone, with no transaction and the serial where it was.
#[test]
fn a_challenge_record_comes_and_goes_without_an_update_policy() {
    let (_dir, manager, live) = serving();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let add = acme_id();
    let outcome =
        manager
            .zones()
            .submit_acme_record(record.clone(), add.clone(), UnixSeconds::new(200));
    assert_eq!(outcome, AcmeOutcome::Applied);
    let set = txt(&live);
    assert_eq!((set.len(), set[0].ttl.seconds()), (1, DNS01_LIFETIME));
    let row = manager.control.get(&add).unwrap().unwrap();
    let origin = ChangeOrigin::Acme {
        zone: "example-test".into(),
    };
    assert_eq!(row.origin, origin);
    assert_eq!((row.revision, row.state), (None, CommandState::Activated));
    assert!(held(&manager, &add));
    let words = state::AcmeTxt {
        zone: "example-test".into(),
        owner: "_acme-challenge.example.test.".into(),
        value: VALUE.into(),
    };
    let holding = state::HeldAdd {
        id: add.clone(),
        state: CommandState::Activated,
        record: Some(words),
    };
    assert_eq!(manager.control.held_adds().unwrap(), [holding]);
    let again = manager
        .zones()
        .submit_acme_record(record, add.clone(), UnixSeconds::new(210));
    assert_eq!(again, AcmeOutcome::Applied, "a repeat");

    let removing = acme_id();
    let outcome = manager.zones().submit_acme_record(
        removal(VALUE, &add),
        removing.clone(),
        UnixSeconds::new(220),
    );
    assert_eq!(outcome, AcmeOutcome::Applied);
    assert!(txt(&live).is_empty());
    assert!(!held(&manager, &add));
    assert!(manager.control.held_adds().unwrap().is_empty());
    let places = |id: &CommandId| manager.control.places_of(id).unwrap().len();
    assert_eq!((places(&add), places(&removing)), (1, 1));
    let serial = |live: &settings::live::Live| {
        let snapshot = live.load();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test());
        zone.unwrap().soa().serial
    };
    let before = serial(&live);
    let second = acme_id();
    let outcome = manager.zones().submit_acme_record(
        removal(VALUE, &add),
        second.clone(),
        UnixSeconds::new(230),
    );
    assert_eq!(outcome, AcmeOutcome::Gone);
    assert_eq!((places(&second), serial(&live)), (0, before));
}

/// The add checks again under the lock: a name gone from `acme_names` since the request was
/// made is refused for good.
#[test]
fn an_add_is_held_to_its_name() {
    let (_dir, manager, live) = serving();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    change(
        &manager,
        "other-names",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from(settings::node::FILE),
            content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                      acme_challenge = \"dns-01\"\nacme_names = [\"ns.example.test\"]\n"
                .into(),
        },
    );
    let refused = acme_id();
    let outcome =
        manager
            .zones()
            .submit_acme_record(record, refused.clone(), UnixSeconds::new(200));
    let AcmeOutcome::RefusedFinal(reason) = outcome else {
        panic!("a name gone from acme_names is refused for good");
    };
    assert!(reason.contains("is not a name of acme_names"), "{reason}");
    assert!(!held(&manager, &refused), "a refused add wrote nothing");
}

/// The entry point makes the whole command, with an id of `acme:` and 128 bits in hex: an id of
/// another form is refused before its row, and so is an id that the ledger holds for another
/// record or another command, before its row and where the row comes first. A removal that no
/// applied add of the same record proves is refused for good, and lets nothing go.
#[test]
fn a_challenge_record_takes_its_own_entry_point_and_proves_itself() {
    let (_dir, manager, live) = serving();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    for forged in [
        "update:0123",
        "acme:0123",
        "acme:0123456789ABCDEF0123456789ABCDEF",
    ] {
        let outcome =
            manager
                .zones()
                .submit_acme_record(record.clone(), id(forged), UnixSeconds::new(200));
        assert!(matches!(outcome, AcmeOutcome::RefusedFinal(_)), "{forged}");
        assert_eq!(manager.control.get(&id(forged)).unwrap(), None, "{forged}");
    }
    let add = added(&manager, &live, VALUE);
    let again = AcmeRecord::add(&live.load(), "example.test", OTHER).unwrap();
    let outcome =
        manager
            .zones()
            .submit_acme_record(again.clone(), add.clone(), UnixSeconds::new(210));
    assert!(
        matches!(outcome, AcmeOutcome::RefusedFinal(_)),
        "an id used again"
    );
    assert_eq!(txt(&live).len(), 1);
    for (value, claimed) in [(OTHER, add.clone()), (VALUE, acme_id())] {
        let refused = manager.zones().submit_acme_record(
            removal(value, &claimed),
            acme_id(),
            UnixSeconds::new(220),
        );
        let AcmeOutcome::RefusedFinal(reason) = refused else {
            panic!("{value}: an unproved removal is refused for good: {refused:?}");
        };
        assert!(reason.contains("proves the removal"), "{reason}");
    }
    assert_eq!(txt(&live).len(), 1);
    assert!(held(&manager, &add));

    // An id of the form of a challenge that a change of the files holds is another command, at
    // the entry point and where the row comes first.
    let taken = acme_id();
    change(&manager, taken.as_str(), Payload::Adopt);
    let outcome =
        manager
            .zones()
            .submit_acme_record(again.clone(), taken.clone(), UnixSeconds::new(215));
    assert!(
        matches!(outcome, AcmeOutcome::RefusedFinal(_)),
        "{outcome:?}"
    );
    let command = Command {
        id: taken,
        origin: ChangeOrigin::Acme {
            zone: "example-test".into(),
        },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::AcmeRecord(again),
    };
    let raced = manager.submit_change(command, 215, Client::OF_THE_SERVER, &|| 215);
    assert!(
        matches!(raced, Err(UpdateFailed::Refused { .. })),
        "{raced:?}"
    );
}

/// A zone that is frozen or turned off refuses a change for now, and a removal keeps its add
/// held until the thaw lets it in. A zone that is gone refuses a removal for good, and its add goes with it.
#[test]
fn a_change_is_refused_for_now_or_for_good() {
    let (_dir, manager, live) = serving();
    let add = added(&manager, &live, VALUE);
    let origin = ChangeOrigin::Filesystem;
    manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze"),
            (
                origin,
                tadoru_core::rights::Authority::Server,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    let record = AcmeRecord::add(&live.load(), "example.test", OTHER).unwrap();
    for record in [record, removal(VALUE, &add)] {
        let tried = acme_id();
        for at in [310, 320] {
            let outcome = manager.zones().submit_acme_record(
                record.clone(),
                tried.clone(),
                UnixSeconds::new(at),
            );
            let AcmeOutcome::RefusedRetry(reason) = outcome else {
                panic!("{at}: a frozen zone refuses for now: {outcome:?}");
            };
            // The zone, the reason and the way out.
            for words in [
                "zone example-test is frozen",
                "Thaw it with tadoru zone thaw example-test, and the next order puts the \
                 record in",
            ] {
                assert!(reason.contains(words), "{words}: {reason}");
            }
        }
    }
    assert!(held(&manager, &add));
    // The thaw lets the removal in.
    let origin = ChangeOrigin::Filesystem;
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw"),
            (
                origin,
                tadoru_core::rights::Authority::Server,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(330),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    let outcome =
        manager
            .zones()
            .submit_acme_record(removal(VALUE, &add), acme_id(), UnixSeconds::new(340));
    assert_eq!(outcome, AcmeOutcome::Applied);
    assert!(!held(&manager, &add));

    let (_dir, manager, live) = serving();
    let add = added(&manager, &live, VALUE);
    let off = "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nenabled = false\n";
    let zone_toml = "zones/example-test/zone.toml";
    let replace = Payload::ReplaceFile {
        path: std::path::PathBuf::from(zone_toml),
        content: off.into(),
    };
    change(&manager, "turn-off", replace);
    let outcome =
        manager
            .zones()
            .submit_acme_record(removal(VALUE, &add), acme_id(), UnixSeconds::new(310));
    let AcmeOutcome::RefusedRetry(reason) = outcome else {
        panic!("a zone turned off refuses for now: {outcome:?}");
    };
    assert!(reason.contains("turned off"), "{reason}");
    assert!(held(&manager, &add));

    let delete = |path: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(path),
    };
    let gone = Payload::Batch(vec![
        delete(zone_toml),
        delete("zones/example-test/records.zone"),
    ]);
    change(&manager, "delete-zone", gone);
    let outcome =
        manager
            .zones()
            .submit_acme_record(removal(VALUE, &add), acme_id(), UnixSeconds::new(320));
    let AcmeOutcome::RefusedFinal(reason) = outcome else {
        panic!("a zone that is gone refuses for good: {outcome:?}");
    };
    assert!(reason.contains("not one this server holds"), "{reason}");
    assert!(!held(&manager, &add));
}

/// An add whose outcome the ledger does not take is served, and the ledger takes its place
/// alone. Its row waits for the recovery, so it is unsettled rather than applied, and a retry of
/// its id is unsettled too.
#[cfg(debug_assertions)]
#[test]
fn an_add_that_the_ledger_did_not_finish_is_unsettled() {
    let (_dir, manager, live) = serving();
    manager
        .control
        .lock_for_tests()
        .execute_batch(
            "CREATE TRIGGER no_journal_places BEFORE INSERT ON journal_places \
             BEGIN SELECT RAISE(ABORT, 'no journal_places'); END;",
        )
        .unwrap();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let add = acme_id();
    for at in [200, 210] {
        let outcome =
            manager
                .zones()
                .submit_acme_record(record.clone(), add.clone(), UnixSeconds::new(at));
        assert!(
            matches!(outcome, AcmeOutcome::Unsettled(_)),
            "{at}: {outcome:?}"
        );
    }
    assert_eq!(txt(&live).len(), 1);
    let row = manager.control.get(&add).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);
}

/// The removal of an add that applied while the ledger took its place alone waits: the add is at
/// `received`, so the removal is unsettled, writes no row, and the record and its hold stay.
/// A repeat of the add answers from its row, whatever its name places now: unsettled while it
/// waits, and refused for good for an id of another command.
#[cfg(debug_assertions)]
#[test]
fn a_removal_waits_for_an_add_that_has_no_outcome_yet() {
    let (_dir, manager, live) = serving();
    manager
        .control
        .lock_for_tests()
        .execute_batch(
            "CREATE TRIGGER no_journal_places BEFORE INSERT ON journal_places \
             BEGIN SELECT RAISE(ABORT, 'no journal_places'); END;",
        )
        .unwrap();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let add = acme_id();
    let outcome = manager
        .zones()
        .submit_acme_record(record, add.clone(), UnixSeconds::new(200));
    assert!(matches!(outcome, AcmeOutcome::Unsettled(_)), "{outcome:?}");
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TRIGGER no_journal_places")
        .unwrap();
    let removing = acme_id();
    let outcome = manager.zones().submit_acme_record(
        removal(VALUE, &add),
        removing.clone(),
        UnixSeconds::new(210),
    );
    let AcmeOutcome::Unsettled(reason) = outcome else {
        panic!("a removal of an add with no outcome waits: {outcome:?}");
    };
    assert!(reason.contains("has no outcome yet"), "{reason}");
    assert_eq!(manager.control.get(&removing).unwrap(), None, "no row");
    assert_eq!(txt(&live).len(), 1);
    assert!(held(&manager, &add));
    let applied = added(&manager, &live, OTHER);

    change(
        &manager,
        "other-names",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from(settings::node::FILE),
            content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                      acme_challenge = \"dns-01\"\nacme_names = [\"ns.example.test\"]\n"
                .into(),
        },
    );
    let owner_text = "_acme-challenge.example.test.";
    let repeat = manager
        .zones()
        .answer_acme_repeat(&add, "example-test", owner_text, VALUE);
    assert!(
        matches!(repeat, Some(AcmeOutcome::Unsettled(_))),
        "{repeat:?}"
    );
    assert_eq!(
        manager
            .zones()
            .answer_acme_repeat(&acme_id(), "example-test", owner_text, VALUE),
        None
    );
    assert_eq!(
        manager
            .zones()
            .answer_acme_repeat(&applied, "example-test", owner_text, OTHER),
        Some(AcmeOutcome::Applied)
    );
    let outcome = manager
        .zones()
        .answer_acme_repeat(&removing, "example-test", owner_text, VALUE);
    assert_eq!(outcome, None, "the waiting removal wrote no row");
    let taken = acme_id();
    change(&manager, taken.as_str(), Payload::Adopt);
    let outcome = manager
        .zones()
        .answer_acme_repeat(&taken, "example-test", owner_text, VALUE);
    assert!(
        matches!(outcome, Some(AcmeOutcome::RefusedFinal(_))),
        "{outcome:?}"
    );
}

/// A repeat of an add answers from its row only for the same record: an id of an applied add
/// asked for another value is refused for good. A failed row whose reason is missing, or does
/// not read, is unsettled.
#[cfg(debug_assertions)]
#[test]
fn a_repeat_answers_for_its_own_record_alone() {
    let (_dir, manager, live) = serving();
    let add = added(&manager, &live, VALUE);
    let owner = "_acme-challenge.example.test.";
    let outcome = manager
        .zones()
        .answer_acme_repeat(&add, "example-test", owner, OTHER);
    assert!(
        matches!(outcome, Some(AcmeOutcome::RefusedFinal(_))),
        "{outcome:?}"
    );
    let outcome = manager
        .zones()
        .answer_acme_repeat(&add, "other-zone", owner, VALUE);
    assert!(
        matches!(outcome, Some(AcmeOutcome::RefusedFinal(_))),
        "{outcome:?}"
    );
    assert_eq!(
        manager
            .zones()
            .answer_acme_repeat(&add, "example-test", owner, VALUE),
        Some(AcmeOutcome::Applied)
    );
    for problem in ["NULL", "'no code at all'"] {
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!(
                "UPDATE commands SET state = 'failed', problem = {problem} WHERE id = '{add}'"
            ))
            .unwrap();
        let outcome = manager
            .zones()
            .answer_acme_repeat(&add, "example-test", owner, VALUE);
        assert!(
            matches!(outcome, Some(AcmeOutcome::Unsettled(_))),
            "{problem}: {outcome:?}"
        );
    }
}

/// The add stays proved past a checkpoint, which takes its transaction into the files, and its
/// removal then applies.
#[test]
fn a_removal_is_proved_past_a_checkpoint() {
    let (_dir, manager, live) = serving();
    let add = added(&manager, &live, VALUE);
    manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert!(held(&manager, &add));
    let outcome =
        manager
            .zones()
            .submit_acme_record(removal(VALUE, &add), acme_id(), UnixSeconds::new(310));
    assert_eq!(outcome, AcmeOutcome::Applied);
    assert!(txt(&live).is_empty());
    assert!(!held(&manager, &add));
}

/// The recovery of a start finds a transaction by the id and the record together. A row whose
/// entry names another record does not take the transaction of its id, and is discarded.
#[cfg(debug_assertions)]
#[test]
fn the_recovery_finds_a_record_by_its_id_and_its_content() {
    for tampered in [false, true] {
        let (dir, manager, live) = serving();
        let add = added(&manager, &live, VALUE);
        let ledger = manager.control.lock_for_tests();
        ledger
            .execute(
                "UPDATE commands SET state = 'received', finished_at = NULL WHERE id = ?1",
                [add.as_str()],
            )
            .unwrap();
        ledger
            .execute(
                "DELETE FROM journal_places WHERE command = ?1",
                [add.as_str()],
            )
            .unwrap();
        if tampered {
            ledger
                .execute(
                    "UPDATE acme_records SET digest = zeroblob(32) WHERE command = ?1",
                    [add.as_str()],
                )
                .unwrap();
        }
        drop(ledger);
        drop(manager);
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        manager.recover(UnixSeconds::new(400)).unwrap();
        let state = manager.control.get(&add).unwrap().unwrap().state;
        let expected = match tampered {
            true => CommandState::Failed,
            false => CommandState::Activated,
        };
        assert_eq!(state, expected, "tampered: {tampered}");
        assert_eq!(
            held(&manager, &add),
            !tampered,
            "a discarded add wrote nothing"
        );
    }
}

/// A transaction that the recovery finds at the place of another command is not finished, and
/// the add stays held, because its record can stand in the journal.
#[cfg(debug_assertions)]
#[test]
fn an_add_whose_place_another_command_holds_stays_held() {
    let (dir, manager, live) = serving();
    let add = added(&manager, &live, VALUE);
    let ledger = manager.control.lock_for_tests();
    ledger
        .execute(
            "UPDATE commands SET state = 'received', finished_at = NULL WHERE id = ?1",
            [add.as_str()],
        )
        .unwrap();
    ledger
        .execute(
            "UPDATE journal_places SET command = 'acme-node' WHERE command = ?1",
            [add.as_str()],
        )
        .unwrap();
    drop(ledger);
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let recovered = manager.recover(UnixSeconds::new(400)).unwrap();
    assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
    let state = manager.control.get(&add).unwrap().unwrap().state;
    assert_eq!(state, CommandState::Failed);
    assert!(held(&manager, &add), "its record can stand");
}

/// A row of origin `acme` without its entry is a ledger that cannot be read: the start refuses
/// rather than look for its transaction by its id alone.
#[cfg(debug_assertions)]
#[test]
fn a_challenge_record_without_its_entry_refuses_the_start() {
    let (dir, manager, live) = serving();
    let add = added(&manager, &live, VALUE);
    let ledger = manager.control.lock_for_tests();
    ledger
        .execute(
            "UPDATE commands SET state = 'received', finished_at = NULL WHERE id = ?1",
            [add.as_str()],
        )
        .unwrap();
    ledger
        .execute(
            "DELETE FROM acme_records WHERE command = ?1",
            [add.as_str()],
        )
        .unwrap();
    drop(ledger);
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let refused = manager.recover(UnixSeconds::new(400)).unwrap_err();
    let said = refused.to_string();
    assert!(said.contains("no entry in acme_records"), "{said}");
    assert!(
        said.contains("Restore the state file from a backup"),
        "{said}"
    );
}

/// A removal matches the record by its data, so it takes it out after the set took another
/// lifetime. It is built at the apex that the zone has when it applies, so it takes the record
/// out after the apex of the zone moved. A checkpoint binds the files to the journal each time.
#[test]
fn a_removal_follows_the_lifetime_and_the_apex_of_the_zone() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let records = format!("{ZONE_RECORDS}_acme-challenge 300 IN TXT \"{VALUE}\"\n");
    let apex = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                ns IN A 192.0.2.1\n";
    let moved = Payload::Batch(vec![
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content:
                "name = \"test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n"
                    .into(),
        },
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: format!("{apex}_acme-challenge.example 60 IN TXT \"{VALUE}\"\n"),
        },
    ]);
    let longer = Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/example-test/records.zone"),
        content: records,
    };
    for (name, payload, ttl) in [("longer", longer, 300), ("moved", moved, 60)] {
        let (_dir, manager, live) = serving();
        let add = added(&manager, &live, VALUE);
        change(&manager, name, payload);
        manager
            .zones()
            .checkpoint(
                &example_test(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            )
            .unwrap();
        let snapshot = live.load();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test());
        let set = match zone.unwrap().look_up(&owner(), dns_proto::RecordType::TXT) {
            zone::Found::Data(set) => set.to_vec(),
            _ => Vec::new(),
        };
        assert_eq!(
            set.iter()
                .map(|held| held.ttl.seconds())
                .collect::<Vec<_>>(),
            [ttl]
        );
        drop(snapshot);
        let outcome = manager.zones().submit_acme_record(
            removal(VALUE, &add),
            acme_id(),
            UnixSeconds::new(310),
        );
        assert_eq!(outcome, AcmeOutcome::Applied, "{name}");
        let snapshot = live.load();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test());
        let found = zone.unwrap().look_up(&owner(), dns_proto::RecordType::TXT);
        assert!(!matches!(found, zone::Found::Data(_)), "{name}");
    }
}

/// A CNAME at `_acme-challenge` in the zone of the name sends the record to its target in
/// another zone of this server, because the authority follows the alias. The zone of the alias
/// keeps its alias alone. Its removal goes to where the add put it, after the alias moved. A
/// zone of the alias that is turned off places nothing, and the add is refused for good.
#[test]
fn a_cname_of_the_challenge_sends_the_record_to_its_target() {
    let alias = "_acme-challenge 300 IN CNAME _acme-challenge.challenges.example.org.\n";
    let (_dir, manager, live) = serving_with(&format!("{ZONE_RECORDS}{alias}"));
    let target_zone = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.2\n";
    let zone_toml = "name = \"challenges.example.org\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    let target_files = Payload::Batch(vec![
        file("zones/challenges-example-org/zone.toml", zone_toml),
        file("zones/challenges-example-org/records.zone", target_zone),
    ]);
    change(&manager, "challenges-zone", target_files);
    let target = Name::from_text("_acme-challenge.challenges.example.org").unwrap();
    let challenges = zone::ZoneId::new("challenges-example-org").unwrap();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    assert_eq!((record.zone(), record.owner()), (&challenges, &target));
    let add = acme_id();
    let outcome = manager
        .zones()
        .submit_acme_record(record, add.clone(), UnixSeconds::new(200));
    assert_eq!(outcome, AcmeOutcome::Applied);
    let found = |id: &zone::ZoneId, owner: &Name<'_>| {
        let snapshot = live.load();
        let zone = snapshot.zones.iter().find(|zone| zone.id() == id).unwrap();
        match zone.look_up(owner, dns_proto::RecordType::TXT) {
            zone::Found::Data(set) => Some(set.len()),
            zone::Found::Alias(_) => None,
            _ => Some(0),
        }
    };
    assert_eq!(found(&challenges, &target), Some(1));
    assert_eq!(
        found(&example_test(), &owner()),
        None,
        "the alias stays alone"
    );
    let zones = manager.control.zones_of(&add).unwrap();
    assert_eq!(zones, ["challenges-example-org"]);

    let moved = "_acme-challenge 300 IN CNAME other.challenges.example.org.\n";
    let replace = Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/example-test/records.zone"),
        content: format!("{ZONE_RECORDS}{moved}"),
    };
    change(&manager, "moved-alias", replace);
    let removal = AcmeRecord::remove(challenges.clone(), target.clone(), VALUE, add).unwrap();
    let outcome = manager
        .zones()
        .submit_acme_record(removal, acme_id(), UnixSeconds::new(210));
    assert_eq!(outcome, AcmeOutcome::Applied);
    assert_eq!(found(&challenges, &target), Some(0));

    let back = Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/example-test/records.zone"),
        content: format!("{ZONE_RECORDS}{alias}"),
    };
    change(&manager, "alias-back", back);
    let record = AcmeRecord::add(&live.load(), "example.test", OTHER).unwrap();
    let off = "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nenabled = false\n";
    let turn_off = Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/example-test/zone.toml"),
        content: off.into(),
    };
    change(&manager, "alias-off", turn_off);
    let outcome = manager
        .zones()
        .submit_acme_record(record, acme_id(), UnixSeconds::new(220));
    let AcmeOutcome::RefusedFinal(reason) = outcome else {
        panic!("a zone of the alias turned off places nothing: {outcome:?}");
    };
    assert!(reason.contains("turned off"), "{reason}");
    assert_eq!(found(&challenges, &target), Some(0));
}

/// The add and the removal of the record each move the serial of the zone by its scheme,
/// read under the lock with the time of the command.
#[test]
fn the_add_and_the_removal_move_the_serial_by_the_scheme() {
    for (scheme, added, removed) in [
        ("increment", 2, 3),
        ("unixtime", 200, 210),
        ("date", 1_970_010_100, 1_970_010_101),
    ] {
        let (_dir, manager, live) = serving();
        let zone_toml = format!(
            "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nserial = \"{scheme}\"\n"
        );
        let replace = Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: zone_toml,
        };
        change(&manager, "scheme", replace);
        let serial = || {
            let snapshot = live.load();
            let zone = snapshot
                .zones
                .iter()
                .find(|zone| zone.id() == &example_test());
            zone.unwrap().soa().serial
        };
        assert_eq!(serial(), 1, "{scheme}");
        let add = added_at(&manager, &live, VALUE, 200);
        assert_eq!(serial(), added, "{scheme}: the add");
        let outcome = manager.zones().submit_acme_record(
            removal(VALUE, &add),
            acme_id(),
            UnixSeconds::new(210),
        );
        assert_eq!(outcome, AcmeOutcome::Applied);
        assert_eq!(serial(), removed, "{scheme}: the removal");
    }
}

/// A zone that owes the result of a change of records takes no record of a challenge: the
/// order is tried again, and nothing is written.
#[cfg(debug_assertions)]
#[test]
fn a_zone_that_owes_a_result_takes_no_challenge() {
    let (_dir, manager, live) = serving();
    let owed = CommandId::new(format!("records:{}:{}", "ab".repeat(16), "cd".repeat(16))).unwrap();
    manager.owed.lock().unwrap().insert(
        Some(example_test()),
        crate::command::Owed::started(owed, crate::command::Until::LaterBuild),
    );
    let waiting = acme_id();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let outcome =
        manager
            .zones()
            .submit_acme_record(record, waiting.clone(), UnixSeconds::new(200));
    let AcmeOutcome::RefusedRetry(reason) = outcome else {
        panic!("a zone that owes a result: {outcome:?}");
    };
    assert!(reason.contains("owes the result"), "{reason}");
    assert!(manager.control.get(&waiting).unwrap().is_none(), "no row");
    // The barrier comes before the lookups of the rows: an id that the ledger holds for
    // another command, which a lookup refuses for good, meets the barrier first.
    manager
        .control
        .lock_for_tests()
        .execute(
            "INSERT INTO commands (id, revision, origin, actor, summary, state, problem, \
             generation, received_at, finished_at) \
             VALUES (?1, NULL, 'api', 'op', 'other', 'activated', NULL, NULL, 50, 50)",
            [waiting.as_str()],
        )
        .unwrap();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let outcome =
        manager
            .zones()
            .submit_acme_record(record, waiting.clone(), UnixSeconds::new(210));
    assert!(
        matches!(&outcome, AcmeOutcome::RefusedRetry(reason) if reason.contains("owes the result")),
        "{outcome:?}"
    );
    manager.owed.lock().unwrap().clear();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let outcome = manager
        .zones()
        .submit_acme_record(record, waiting, UnixSeconds::new(220));
    assert!(
        matches!(&outcome, AcmeOutcome::RefusedFinal(reason) if reason.contains("another command")),
        "{outcome:?}"
    );
}

mod held;
mod room;
