//! A change of keys beside a key file that is in doubt, in a set with no room, and in random orders.

use std::collections::BTreeSet;

use signer::KeyFileError;
use tadoru_core::SecretFault;

use super::*;
use crate::command::Renewed;
use crate::command::applying::Purpose;
use crate::command::signing::renew::NotRenewed;
use crate::command::signing::renew::hooks::BEFORE_SETTLE;
use crate::command::witness::lists::tests::logged_debug;

/// A key file of `example.test` in the middle of a rollover. Both keys sign, so its version has more
/// records.
pub(super) fn new_pair(revision: u64) -> KeyFile {
    let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
    let made = |state| StoredKey::generate(algorithm, KeyRole::Csk, state).unwrap();
    let keys = vec![made(RolloverState::Active), made(RolloverState::Incoming)];
    let apex = Name::from_text(APEX).unwrap();
    KeyFile::new(revision, &apex, algorithm.into(), KeyMode::Csk, keys).unwrap()
}

pub(super) fn is_held(server: &Server) -> bool {
    let held = server.manager.witness_lock();
    let facts = held.as_ref().unwrap().protected();
    facts.is_held(&Name::from_text(APEX).unwrap())
}

/// A record of a change that lost the new key file says not what the change was. It stays open, a line
/// of the log names it, and no file goes or moves. The other work of the server goes on. With its
/// record whole again, the change ends.
/// Breaks: such a change ends as one that is made. One that names the file in place twice does.
#[test]
fn a_change_that_names_no_new_key_file_stays_open() {
    for lost in ["NULL", "key_before"] {
        let zone = Zoned::new();
        drop(zone.start());
        hold(&zone.disk.dir, APEX);
        let server = zone.start();
        zone.keys.fail("retire", STEP, usize::MAX);
        assert!(is_open(&server.change("k")), "{lost}");
        drop(server);
        zone.keys.heal();
        let next = zone.keys.identity(NEXT).unwrap();
        zone.disk.outside(&format!(
            "CREATE TABLE kept AS SELECT key_after, retired_name FROM signing_targets;
             UPDATE signing_targets SET key_after = {lost}, retired_name = NULL"
        ));
        for _ in 0..2 {
            let mut server = None;
            let log = logged_debug(|| server = Some(zone.start()));
            let server = server.unwrap();
            assert!(log.contains("names no new key file"), "{lost}: {log}");
            assert_eq!(server.state("k"), CommandState::Received, "{lost}");
            assert!(zone.disk.is_open(), "{lost}");
            assert_eq!(zone.keys.identity(CURRENT), Some(zone.from), "{lost}");
            assert_eq!(zone.keys.identity(NEXT), Some(next), "{lost}");
            assert!(server.change("k2").is_err(), "{lost}");
            server.update("u1", 7).unwrap();
        }
        zone.disk.outside(
            "UPDATE signing_targets SET key_after = (SELECT key_after FROM kept),
                                        retired_name = (SELECT retired_name FROM kept);
             DROP TABLE kept",
        );
        let server = zone.start();
        assert_eq!(server.state("k"), CommandState::Activated, "{lost}");
        assert_eq!(zone.keys.identity(CURRENT), Some(next), "{lost}");
        zone.is_clean(lost);
    }
}

/// The same for a change with a version, whose stop came after the rename of the key file. The file in
/// place is the new one, and the record names it twice.
/// Break: only a change with no version is asked.
#[test]
fn a_signed_change_that_names_one_file_twice_stays_open() {
    let zone = Zoned::new();
    let server = zone.start();
    zone.keys.fail_the_sync();
    assert!(is_open(&server.change("k")));
    drop(server);
    zone.keys.heal();
    zone.disk.outside(
        "CREATE TABLE kept AS SELECT key_before, retired_name FROM signing_targets;
         UPDATE signing_targets SET key_before = key_after, retired_name = NULL",
    );
    let mut server = None;
    let log = logged_debug(|| server = Some(zone.start()));
    let server = server.unwrap();
    assert!(log.contains("names no new key file"), "{log}");
    assert_eq!(server.state("k"), CommandState::Received);
    assert!(zone.disk.is_open());
    server.update("u1", 7).unwrap();
    drop(server);
    zone.disk.outside(
        "UPDATE signing_targets SET key_before = (SELECT key_before FROM kept),
                                    retired_name = (SELECT retired_name FROM kept);
         DROP TABLE kept",
    );
    let server = zone.start();
    assert_eq!(server.state("k"), CommandState::Activated);
    zone.is_clean("whole again");
}

/// A prepared file that no change names goes where the key file in place is the one of the last
/// version. Beside another key file, or with another apex than the key file in place, it stays, and it
/// stays over two starts. The change is refused then.
/// Breaks: the file always stays. It goes in each case.
#[test]
fn a_prepared_file_of_nobody_goes_only_with_no_doubt() {
    let zone = Zoned::new();
    let server = zone.start();
    zone.keys.put(NEXT, octets_of(&new_file(APEX, 9)));
    let done = server.change("k").unwrap();
    assert_eq!(server.serves().ok(), done.serial);
    zone.is_clean(APEX);
    for (apex, is_replaced) in [(APEX, true), ("free.test", false)] {
        let zone = Zoned::new();
        let server = zone.start();
        let next = octets_of(&new_file(apex, 9));
        zone.keys.put(NEXT, next.clone());
        if is_replaced {
            zone.keys.put(CURRENT, octets_of(&new_file(APEX, 4)));
        }
        let refused = server.change("k").unwrap_err().to_string();
        assert!(refused.contains(NEXT), "{apex}: {refused}");
        assert!(!server.has_row("k"), "{apex}");
        drop(server);
        for _ in 0..2 {
            drop(zone.start());
            assert!(zone.keys.octets(NEXT).as_deref() == Some(&*next), "{apex}");
        }
    }
}

/// What a start finds beside the row of a change of keys with no decision, in a hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Undecided {
    /// The prepared file of the change, and nothing is wrong.
    Own,
    /// The same. The first start has lost the facts of the signing, and one key file does not say its
    /// name.
    LostFacts,
    /// The same, and it cannot be deleted at the first start.
    NotDeleted,
    /// The same. The delete does not sync, and a loss of power brings the file back.
    NotSynced,
    /// Another prepared file.
    Other,
    /// The file of the change, with which the store says that the name was last served signed.
    LastKey,
}

/// The server stops between the prepared key file and the decision, in a hold. A start deletes that
/// file and then ends the row, so the next change of the keys works. Where the delete does not work, the
/// server starts, one event names the zone, the row stays open and a change names the file. The next
/// start ends it. A file that is not certain to be in no use stays.
/// Breaks: the file waits for the end of the hold. The row ends before the file went. The start ends
/// with the error. The identity is not compared. The last key is not compared. Lost facts end the row.
/// The event has the identity of the file, or its text.
#[test]
fn a_change_with_no_decision_leaves_no_file_in_a_hold() {
    use Undecided::*;
    for left in [Own, LostFacts, NotDeleted, NotSynced, Other, LastKey] {
        let case = format!("{left:?}");
        let zone = Zoned::new();
        drop(zone.start());
        hold(&zone.disk.dir, APEX);
        let server = zone.start();
        stop_proofs(&zone.disk, None);
        server.store(state::SerialWitness::fail_next_write);
        assert!(is_open(&server.change("k")), "{case}");
        drop(server);
        let_proofs(&zone.disk);
        let own = zone.keys.octets(NEXT).unwrap();
        let made = zone.keys.identity(NEXT).unwrap();
        let hex = made.octets().map(|octet| format!("{octet:02x}")).concat();
        let fails = match left {
            LostFacts => Some("apex"),
            NotDeleted => Some("discard"),
            NotSynced => Some("sync of discard"),
            _ => None,
        };
        match left {
            Other => zone.keys.put(NEXT, octets_of(&new_file(APEX, 2))),
            LastKey => {
                zone.disk
                    .outside(&format!("UPDATE served_signed SET key = x'{hex}'"));
            }
            _ => {}
        }
        let waits = "its row waits for the next start";
        if let Some(step) = fails {
            if left == LostFacts {
                crate::command::signing::lost::tests::lose(&zone.disk.dir);
            }
            zone.keys.fail(step, STEP, usize::MAX);
            let mut found = None;
            let logs = crate::testing::informed(|| found = Some(zone.start()));
            assert_eq!(logs.matches(waits).count(), 1, "{case}: {logs}");
            assert!(logs.contains("example-test"), "{case}: {logs}");
            for private in privates_of(&own) {
                assert!(!logs.contains(&private), "{case}: {logs}");
            }
            assert!(!logs.contains(&hex), "{case}: {logs}");
            assert!(!logs.contains(&format!("{:?}", made.octets())), "{case}");
            let server = found.unwrap();
            zone.keys.heal();
            assert_eq!(server.state("k"), CommandState::Received, "{case}");
            match left {
                NotSynced => zone.keys.put(NEXT, own.clone()),
                _ => assert!(zone.keys.octets(NEXT).as_ref() == Some(&own), "{case}"),
            }
            let refused = server.change("k2").unwrap_err().to_string();
            assert!(
                refused.contains(NEXT) || left == LostFacts,
                "{case}: {refused}"
            );
            assert!(is_open(&server.change("k")), "{case}");
        }
        let stays = matches!(left, Other | LastKey).then(|| zone.keys.octets(NEXT).unwrap());
        for _ in 0..2 {
            let server = zone.start();
            assert_eq!(server.state("k"), CommandState::Failed, "{case}");
            assert!(zone.keys.octets(NEXT) == stays, "{case}");
            assert!(is_held(&server), "{case}");
            assert_eq!(zone.keys.identity(CURRENT), Some(zone.from), "{case}");
        }
        let server = zone.start();
        match &stays {
            None => assert!(server.change("k2").is_ok(), "{case}"),
            Some(_) => {
                let refused = server.change("k2").unwrap_err().to_string();
                assert!(refused.contains(NEXT), "{case}: {refused}");
            }
        }
    }
}

/// The row of a change that is decided and open does not end by its file, and neither does the row of
/// another change of the same name that names the same file. The file stays.
/// Breaks: the decision is not asked. An open change of the name is not asked.
#[test]
fn an_open_change_keeps_the_file_that_its_row_names() {
    let zone = Zoned::new();
    let server = zone.start();
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_open(&server.change("k")));
    let next = zone.keys.octets(NEXT);
    let own = KeysRow::of(&server.row("k")).unwrap();
    let origin = ChangeOrigin::Filesystem;
    let other = CommandId::new("other").unwrap();
    let recorded = server.manager.control.record_keys(
        &other,
        &origin,
        &tadoru_core::Acting::server(),
        "a test",
        &own,
        at(1),
    );
    recorded.unwrap();
    for (name, why) in [("k", "has its decision"), ("other", "another change")] {
        let logs = crate::testing::informed(|| {
            let applying = server.manager.hold_for(Purpose::Ledger).unwrap();
            let id = CommandId::new(name).unwrap();
            assert!(!applying.locked().undecided_keys_went(&id, at(2)), "{name}");
        });
        assert!(logs.contains(why), "{name}: {logs}");
        assert_eq!(server.state(name), CommandState::Received, "{name}");
        assert!(zone.keys.octets(NEXT) == next, "{name}");
    }
}

/// What stands at `keys.toml` when a walk looks at it decides on the hold: a file that can have
/// other good keys holds the zone, and one that is damaged or refused does not. In each case the
/// change fails, and the store names the key file of before.
/// Breaks: each refusal holds. A key file of another name or of a later version holds nothing.
#[test]
fn a_key_file_that_does_not_read_holds_only_where_it_can_be_good() {
    type Case = (
        &'static str,
        Option<Vec<u8>>,
        Option<(&'static str, KeyFileFault)>,
        bool,
    );
    let version = KeyFileFault::Content(KeyFileError::Version);
    let mode = KeyFileFault::Refused(SecretFault::WrongMode);
    let cases: [Case; 4] = [
        ("damaged", Some(b"no key file".to_vec()), None, false),
        (
            "another name",
            Some(octets_of(&new_file("other.test", 7))),
            None,
            true,
        ),
        (
            "a later version",
            Some(b"version = 9".to_vec()),
            Some(("read", version)),
            true,
        ),
        ("a wrong mode", None, Some(("current", mode)), false),
    ];
    for (case, stands, fault, holds) in cases {
        let zone = Zoned::new();
        let server = zone.start();
        zone.keys.fail("commit", STEP, usize::MAX);
        assert!(is_open(&server.change("k")), "{case}");
        zone.keys.heal();
        if let Some(octets) = stands {
            zone.keys.put(CURRENT, octets);
        }
        if let Some((call, fault)) = fault {
            zone.keys.fail(call, fault, usize::MAX);
        }
        server.settle();
        zone.keys.heal();
        server.settle();
        assert_eq!(server.state("k"), CommandState::Failed, "{case}");
        assert_eq!(is_held(&server), holds, "{case}");
        assert_eq!(server.serves().is_err(), holds, "{case}");
        assert_eq!(zone.served_key(), Some(zone.from), "{case}");
        assert!(!zone.disk.is_open(), "{case}");
    }
}

/// The key file is damaged after the decision, and a person puts the prepared one in its place. That
/// file reads and is not the one that signed last, so each start holds the name. No renewal and no other
/// change signs with the file. The name stays held with the file of before back, until a person ends the
/// hold. Where the prepared file is damaged too, or is not there, the start does as with each key file
/// that does not read: it holds nothing, and the zone serves its old version.
/// Breaks: the start holds no name beside such a file. A renewal does not ask for the
/// hold. A start ends the hold. A file that does not read holds the name.
#[test]
fn a_file_that_a_person_puts_in_place_is_not_taken() {
    for (case, holds) in [
        ("it reads", true),
        ("it is damaged", false),
        ("it is not there", false),
    ] {
        let zone = Zoned::new();
        let old = zone.keys.octets(CURRENT).unwrap();
        let server = zone.start();
        zone.keys.fail("commit", STEP, usize::MAX);
        assert!(is_open(&server.change("k")), "{case}");
        zone.keys.put(CURRENT, b"no key file".to_vec());
        zone.keys.heal();
        server.settle();
        assert_eq!(server.state("k"), CommandState::Failed, "{case}");
        drop(server);
        zone.keys.rename(NEXT, CURRENT);
        match case {
            "it is damaged" => zone.keys.put(CURRENT, b"no key file".to_vec()),
            // Neither is the file of before under its retired name, or the start brings that one back.
            "it is not there" => zone.keys.names().iter().for_each(|name| {
                zone.keys.take(name);
            }),
            _ => {}
        }
        let put = zone.keys.octets(CURRENT);
        let words = || -> Vec<_> {
            let rows = start_holds::holds(&zone.disk).into_iter();
            rows.map(|(apex, word, _)| (apex, word)).collect()
        };
        let expected = match holds {
            true => vec![(wire(APEX), state::HoldWord::Archive)],
            false => Vec::new(),
        };
        let is_as_held = |server: &Server| {
            let says = server.serves();
            match holds {
                true => assert_eq!(says, Err(String::from("signing-held")), "{case}"),
                false => assert_eq!(says, Ok(zone.serial), "{case}"),
            }
            assert_eq!(is_held(server), holds, "{case}");
            assert_eq!(words(), expected, "{case}");
            assert_eq!(zone.served_key(), Some(zone.from), "{case}");
        };
        for _ in 0..2 {
            let server = zone.start();
            is_as_held(&server);
            let renewed = server.renew(T0 + 12 * DAY);
            let is_refused = match case {
                "it reads" => matches!(renewed, Renewed::Refused(NotRenewed::Stopped(_))),
                "it is damaged" => matches!(renewed, Renewed::Refused(NotRenewed::Keys(_))),
                _ => matches!(renewed, Renewed::Refused(NotRenewed::NoKeys)),
            };
            assert!(is_refused, "{case}: {renewed:?}");
            // In a hold, a change that names no file puts a new one in place and makes no version, so
            // this asks for one that goes on from the file of the last version.
            let done = server.change_of("k2", "a new key", Some(zone.from));
            assert!(done.is_err(), "{case}: {done:?}");
            assert!(!server.has_row("k2"), "{case}");
            if !holds {
                assert!(server.change("k3").is_err(), "{case}");
                assert!(!server.has_row("k3"), "{case}");
            }
            is_as_held(&server);
            assert!(zone.keys.octets(CURRENT) == put, "{case}");
        }
        zone.keys.put(CURRENT, old);
        let server = zone.start();
        is_as_held(&server);
        let renewed = server.renew(T0 + 12 * DAY);
        match holds {
            true => assert!(
                matches!(renewed, Renewed::Refused(NotRenewed::Stopped(_))),
                "{case}: {renewed:?}"
            ),
            false => {
                assert!(
                    matches!(renewed, Renewed::Moved { .. }),
                    "{case}: {renewed:?}"
                );
                zone.is_clean(case);
            }
        }
    }
}

/// The version of an open change keeps its room: an update and a save of other zones that need it are
/// refused, and the change then takes it, to the last record. No room stays kept after the end, and
/// none after a change that is dropped.
/// Breaks: an open change of keys counts no record. It counts twice at its own publication.
#[test]
fn the_version_of_an_open_change_keeps_its_room() {
    let zone = Zoned::new();
    let server = zone.start();
    let reserve = server.live.record_reserve();
    let leave = |records: usize| reserve.set(zone::MAX_SET_RECORDS - records);
    zone.keys.fail("commit", STEP, usize::MAX);
    let done = server.change_by("k", ("a pair", None), &mut |base| {
        Ok(new_pair(base.revision))
    });
    assert!(is_open(&done), "{done:?}");
    let (spent, pending) = (server.spent(), reserve.pending());
    assert!(pending > 0);
    leave(spent + pending);
    assert!(server.update("u1", 7).is_err());
    let records = format!("{}more IN A 192.0.2.9\n", records_at("lab.test", 2, 8));
    let save = |name| server.save(name, replace("zones/lab-test/records.zone", &records));
    assert!(save("s1").is_err());
    zone.keys.heal();
    assert!(server.settle().is_empty());
    assert_eq!(server.state("k"), CommandState::Activated);
    assert_eq!((server.spent(), reserve.pending()), (spent + pending, 0));
    assert!(server.update("u2", 7).is_err(), "the set is full");
    leave(spent + pending + 1);
    server.update("u3", 7).unwrap();

    reserve.set(0);
    server.store(state::SerialWitness::fail_next_write);
    let dropped = server.change("k2");
    assert!(dropped.is_err() && !is_open(&dropped), "{dropped:?}");
    assert_eq!(reserve.pending(), 0);
}

/// A start has the version of an open change in its file alone. The first try after it takes the room,
/// and keeps it while the change goes no further.
/// Break: the try asks for the room and forgets the version.
#[test]
fn a_change_that_a_start_left_keeps_its_room() {
    let zone = Zoned::new();
    let server = zone.start();
    zone.keys.fail("commit", STEP, usize::MAX);
    let done = server.change_by("k", ("a pair", None), &mut |base| {
        Ok(new_pair(base.revision))
    });
    assert!(is_open(&done), "{done:?}");
    let pending = server.live.record_reserve().pending();
    assert!(pending > 0);
    drop(server);
    let server = zone.start();
    let reserve = server.live.record_reserve();
    assert!(server.settle().is_empty());
    assert_eq!(reserve.pending(), pending);
    reserve.set(zone::MAX_SET_RECORDS - server.spent() - pending);
    assert!(server.update("u1", 7).is_err());
    zone.keys.heal();
    assert!(server.settle().is_empty());
    assert_eq!(server.state("k"), CommandState::Activated);
    assert_eq!(reserve.pending(), 0);
}

/// Each private part in the text of a key file.
fn privates_of(octets: &[u8]) -> Vec<String> {
    let text = std::str::from_utf8(octets).unwrap();
    let own = text.split("private = \"").skip(1);
    own.map(|rest| String::from(rest.split('"').next().unwrap()))
        .collect()
}

/// No log, error, answer or row of the ledger has a private part of a key, whatever the end of the
/// change is.
/// Break: the row or a line of the log has the text of the key file.
#[test]
fn no_word_of_a_change_has_a_private_part() {
    let mut texts = Vec::new();
    let mut privates = Vec::new();
    let logs = crate::testing::informed(|| {
        let zone = Zoned::new();
        let server = zone.start();
        let mut make = |base: &KeyBase<'_>| {
            let file = new_file(APEX, base.revision);
            privates.extend(privates_of(&octets_of(&file)));
            texts.push(format!("{file:?}"));
            Ok(file)
        };
        let ask = ("a new key", None);
        let mut answers = vec![server.change_by("made", ask, &mut make)];
        zone.keys.fail("commit", STEP, usize::MAX);
        answers.push(server.change_by("lost", ask, &mut make));
        std::fs::remove_file(zone.disk.path(Which::Next)).unwrap();
        zone.keys.heal();
        server.settle();
        server.store(state::SerialWitness::fail_next_write);
        answers.push(server.change_by("dropped", ask, &mut make));
        answers.push(server.change_by("refused", ask, &mut |base| {
            make(base).map(|_| new_file("other.test", base.revision))
        }));
        zone.keys.fail("prepare", STEP, usize::MAX);
        answers.push(server.change_by("full", ask, &mut make));
        texts.push(format!("{answers:?}"));
        for done in answers.into_iter().filter_map(Result::err) {
            texts.push(done.to_string());
        }
        for name in ["made", "lost", "dropped", "full"] {
            texts.push(format!("{:?}", server.row(name)));
        }
    });
    assert_eq!(privates.len(), 5);
    assert!(logs.contains("a change of keys"), "{logs}");
    texts.push(logs);
    for private in &privates {
        assert!(private.len() > 30);
        for text in &texts {
            assert!(!text.contains(private.as_str()), "{text}");
        }
    }
}

/// The tags of the keys that signed the version that `server` serves. The set gives no other sight of
/// its signatures than their text.
fn tags_of(server: &Server) -> BTreeSet<u16> {
    let text = format!("{:?}", server.zone().signed().unwrap());
    let tags = text.split("key_tag: ").skip(1);
    tags.map(|rest| rest.split([',', ' ']).next().unwrap().parse().unwrap())
        .collect()
}

/// Where `zone` owes nothing, its clients have the version that the row names, signed with the key
/// that made that serial. `renewed` has the tags of each version of a renewal.
fn agrees_with_its_row(
    (zone, server): (&Zoned, &Server),
    renewed: &BTreeMap<u32, u16>,
    case: &str,
) -> bool {
    let applying = server.manager.hold_for(Purpose::Ledger).unwrap();
    let owes = applying.locked().unsettled().of(&id()).is_some();
    drop(applying);
    if owes || zone.disk.is_open() {
        return false;
    }
    let row = zone.disk.row(APEX).serial.value();
    assert_eq!(server.serves(), Ok(row), "{case}");
    let changes = (0..12).filter_map(|step| {
        let id = CommandId::new(format!("c-{step}")).unwrap();
        let row = server.manager.control.get(&id).unwrap()?;
        (row.state == CommandState::Activated).then(|| KeysRow::of(&row).unwrap())
    });
    let mut made = changes
        .filter(|made| made.serial == Some(row))
        .map(|made| made.tag);
    let tag = made.next_back().or_else(|| renewed.get(&row).copied());
    if let Some(tag) = tag {
        assert_eq!(tags_of(server), BTreeSet::from([tag]), "{case}");
    }
    tag.is_some()
}

/// The tag of the key in the key file in place.
fn tag_in_place(zone: &Zoned) -> u16 {
    let octets = zone.keys.octets(CURRENT).unwrap();
    let apex = Name::from_text(APEX).unwrap();
    let file = KeyFile::read_from(&apex, &mut octets.as_slice()).unwrap();
    file.keys()[0].key().dnskey().key_tag()
}

/// Random orders of changes, faults, renewals and restarts beside a zone that is not signed. The
/// other zone takes each update. No serial goes back, one serial has one content, and the key file in
/// place is one that a change made. Only an open change leaves none there. Where the zone owes nothing, its clients have the version of the
/// row, with the key of its serial. After the last fault each change has an end, and the store, the key
/// file and the version name one key.
/// Breaks: the change bars each writer. A failure leaves the served key. A start ends the command by
/// the journals. The settlement publishes nothing.
#[test]
fn no_order_of_faults_mixes_two_keys() {
    let mut ends = BTreeSet::new();
    let mut agreed = 0;
    for seed in 1..=8_u64 {
        let mut state = seed.wrapping_mul(0x5851_f42d_4c95_7f2d);
        let mut draw = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let zone = Zoned::new();
        let mut server = zone.start();
        let mut wall = T0;
        let mut contents = BTreeMap::new();
        let mut made = vec![zone.from];
        let mut last_row = zone.serial;
        let mut renewed = BTreeMap::from([(zone.serial, tag_in_place(&zone))]);
        let mut steps = Vec::new();
        for step in 0..12_u8 {
            let what = draw(10);
            steps.push(what);
            let case = format!("{seed}, {steps:?}");
            let name = format!("c-{step}");
            match what {
                0..=5 => {
                    match what {
                        1 => zone.keys.fail("commit", STEP, usize::MAX),
                        2 => zone.keys.fail_the_sync(),
                        3 => server.store(state::SerialWitness::fail_next_write),
                        4 => server.store(state::SerialWitness::fail_next_write_after_commit),
                        5 => BEFORE_SETTLE
                            .with(|hook| *hook.borrow_mut() = Some(Box::new(|| Some(no_name())))),
                        _ => {}
                    }
                    let done = server.change_by(&name, ("random", None), &mut |base| {
                        let file = new_file(APEX, base.revision);
                        made.push(file.identity());
                        Ok(file)
                    });
                    BEFORE_SETTLE.with(|hook| hook.borrow_mut().take());
                    ends.insert(match &done {
                        Ok(_) => "made",
                        Err(CommandError::NotSettled { .. }) => "open",
                        Err(_) => "refused",
                    });
                }
                6 => {
                    wall += 10 * DAY;
                    server.hands.wall.store(wall, Ordering::SeqCst);
                    if let Renewed::Moved { serial } = server.renew(wall) {
                        assert!(serial.value() > last_row, "{case}");
                        renewed.insert(serial.value(), tag_in_place(&zone));
                    }
                }
                7 => {
                    drop(server);
                    server = zone
                        .disk
                        .start_with(Clock::Synchronized, wall, zone.keys.clone());
                }
                8 if zone.disk.path(Which::Next).exists() => {
                    std::fs::remove_file(zone.disk.path(Which::Next)).unwrap();
                }
                _ => {
                    zone.keys.heal();
                    server.settle();
                }
            }
            let update = server.update(&format!("u-{step}"), 20 + step);
            assert!(update.is_ok(), "{case}: {update:?}");
            let row = zone.disk.row(APEX).serial.value();
            assert!(row >= last_row, "{case}");
            last_row = row;
            assert!(!is_held(&server), "{case}");
            let own = server
                .serves()
                .unwrap_or_else(|why| panic!("{case}: {why}"));
            assert!(own <= row, "{case}");
            let digest = server.zone().digest();
            assert_eq!(*contents.entry(own).or_insert(digest), digest, "{case}");
            // Between its two renames an open change leaves the old file under its retired name alone.
            match zone.keys.identity(CURRENT) {
                Some(current) => assert!(made.contains(&current), "{case}"),
                None => assert!(zone.disk.is_open(), "{case}"),
            }
            agreed += usize::from(agrees_with_its_row((&zone, &server), &renewed, &case));
        }
        zone.keys.heal();
        server.settle();
        agreed += usize::from(agrees_with_its_row(
            (&zone, &server),
            &renewed,
            &format!("{seed}, {steps:?}, healed"),
        ));
        drop(server);
        let server = zone
            .disk
            .start_with(Clock::Synchronized, wall, zone.keys.clone());
        let case = format!("{seed}, {steps:?}");
        assert!(!zone.disk.is_open(), "{case}");
        assert_eq!(zone.keys.loaded(), [CURRENT], "{case}");
        assert_eq!(zone.served_key(), zone.keys.identity(CURRENT), "{case}");
        for step in 0..12 {
            let id = CommandId::new(format!("c-{step}")).unwrap();
            let Some(row) = server.manager.control.get(&id).unwrap() else {
                continue;
            };
            let is_final = matches!(row.state, CommandState::Activated | CommandState::Failed);
            assert!(is_final, "{case}: {row:?}");
        }
        let renewed = server.renew(wall + 12 * DAY);
        assert!(
            matches!(renewed, Renewed::Moved { .. }),
            "{case}: {renewed:?}"
        );
    }
    assert_eq!(ends, BTreeSet::from(["made", "open", "refused"]));
    assert!(agreed > 24, "{agreed}");
}
