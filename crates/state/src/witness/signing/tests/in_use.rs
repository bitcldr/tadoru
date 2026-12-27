//! Since which version a key file signs, and since when a ZSK is the active one.

use super::restore::{merged, sign};
use super::*;

const FROM: [u8; 32] = [5; 32];
const TO: [u8; 32] = [6; 32];
const ZSK: [u8; 32] = [7; 32];
const ZSK2: [u8; 32] = [8; 32];

fn later(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(NOW + seconds)
}

fn fact(store: &SerialWitness) -> ServedSigned {
    let mut facts = rows(store).served_signed;
    assert_eq!(facts.len(), 1);
    facts.remove(0)
}

/// The serial and the time of the version that brought the key file.
fn brought(store: &SerialWitness) -> Option<(u32, UnixSeconds)> {
    let brought = fact(store).brought;
    brought.map(|brought| (brought.serial.value(), brought.at))
}

/// The row of a signed version of `a.test` at `serial`.
fn on(serial: u32) -> BaseRow {
    BaseRow {
        digest: Some([2; 32]),
        ..base(serial)
    }
}

/// Renew `a.test` from the serial before `serial`, with the same key file.
fn renew(store: &SerialWitness, serial: u32, key: [u8; 32], now: UnixSeconds) {
    let version = SignedServe {
        apex: apex("a.test"),
        zone_id: String::from("zone"),
        base: Some(on(serial - 1)),
        row: new_row(serial, 2),
        key,
        judged_in: BEFORE,
    };
    let served = store.serve_signed(&[version], &basis(store, BEFORE), now);
    assert_eq!(served.unwrap().len(), 1);
}

/// A change of the signed `a.test` to `serial` with the key file `key`, under the name `name`.
fn changes(store: &SerialWitness, name: &str, serial: u32, key: [u8; 32], now: UnixSeconds) {
    let target = SigningTarget {
        key_before: Some(FROM),
        key_after: Some(key),
        ..signed("a.test", Some(on(serial - 1)), serial)
    };
    store
        .decides(&decision(name, GENERATION, vec![target]), now)
        .unwrap();
}

/// Write a wait of each kind that a rollover or the DS uses, each with 500 ms proved.
fn wait_for_each(store: &SerialWitness) {
    for kind in [WaitKind::Ds, WaitKind::Signature, WaitKind::Dnskey] {
        let wait = SigningWait {
            apex: apex("a.test"),
            kind,
            restore: None,
            key_identity: Some(FROM),
            serial: Some(6),
            needed_ms: 1_000,
            proved_ms: 500,
            boot_id: [7; 16],
            boot_ms: 100,
            goal: 0,
            revision: 0,
        };
        let now = basis(store, AFTER);
        store
            .put_wait(&now, &wait, None, DsTtlSeen::default())
            .unwrap();
    }
}

/// Give `name` a goal, a fact of each kind and the mark that this node started its rollover.
pub(super) fn chosen(store: &SerialWitness, name: &str) {
    let one = apex(name)
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect::<String>();
    store
        .lock()
        .execute_batch(&format!(
            "UPDATE store SET rollover_goal = rollover_goal + 3;
             INSERT INTO signing_rollovers (apex, name, choice, goal, since)
                 SELECT x'{one}', '{name}.', 'cancel', rollover_goal - 2, 48 FROM store;
             INSERT INTO signing_facts (apex, fact, address, port, key_identity, serial, goal,
                                        number, stated_at)
                 SELECT x'{one}', 'parent', x'', 0, zeroblob(32), 6, rollover_goal - 2,
                        rollover_goal - 1, 49 FROM store
                 UNION ALL
                 SELECT x'{one}', 'server', x'c0000201', 53, zeroblob(32), 6, rollover_goal - 2,
                        rollover_goal, 49 FROM store;
             UPDATE served_signed SET started = key WHERE apex = x'{one}';"
        ))
        .unwrap();
}

/// Whether the only signed zone has all that [`chosen`] wrote.
fn is_chosen(store: &SerialWitness) -> bool {
    let rows = rows(store);
    (rows.rollovers.len(), rows.facts.len()) == (1, 2) && fact(store).started == Some(FROM)
}

/// Whether nothing of [`chosen`] is left. The counter of the goals stays.
fn is_over(store: &SerialWitness) -> bool {
    let rows = rows(store);
    let goals: i64 = (store.lock())
        .query_row("SELECT rollover_goal FROM store", [], |row| row.get(0))
        .unwrap();
    assert_eq!(goals, 3);
    rows.rollovers.is_empty() && rows.facts.is_empty() && fact(store).started.is_none()
}

fn waits(store: &SerialWitness) -> Vec<(WaitKind, u64)> {
    let waits = rows(store).waits;
    waits
        .iter()
        .map(|wait| (wait.kind, wait.proved_ms))
        .collect()
}

/// Each wait of [`wait_for_each`] as it was, in the order of its word.
const ALL: [(WaitKind, u64); 3] = [
    (WaitKind::Dnskey, 500),
    (WaitKind::Ds, 500),
    (WaitKind::Signature, 500),
];

/// A renewal and an update between two steps of a rollover move no start of a wait: the version that
/// brought the key file stays, and each wait keeps the time that it proved. The goal, the facts and the
/// mark of the start stay too.
/// Breaks: the last version is the one that brought the key file. Each version ends the waits. Each
/// version takes the mark of the start away.
#[test]
fn a_version_with_the_same_key_file_starts_no_wait_again() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    assert_eq!(brought(&store), Some((6, AT)));
    wait_for_each(&store);
    chosen(&store, "a.test");
    renew(&store, 7, FROM, later(10));
    changes(&store, "k", 8, FROM, later(20));
    store
        .settles(&command("k"), &[apex("a.test")], later(20))
        .unwrap();
    assert_eq!(at(&store, "a.test"), Some((6, 8, 2)));
    assert_eq!(brought(&store), Some((6, AT)));
    assert_eq!(waits(&store), ALL);
    assert!(is_chosen(&store));
}

/// The first version with another key file is the one that brought it, and it ends the waits that count
/// for the old one, the goal of its rollover, what a person stated for it, and that this node started it.
/// The wait for the DS ends too, because it is of the goal. The age of the ZSK stays, because a change
/// of the key file can keep that key.
/// Breaks: the version of the old key file stays. No wait ends. The goal stays. The facts stay. The mark
/// of the start stays.
#[test]
fn the_first_version_of_a_key_file_brings_it_and_ends_the_old_waits() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let zsk = |store: &SerialWitness| fact(store).zsk.map(|zsk| (zsk.key, zsk.since));
    let noted = store.note_zsk(&basis(&store, AFTER), &apex("a.test"), FROM, ZSK, later(1));
    assert!(noted.unwrap());
    wait_for_each(&store);
    chosen(&store, "a.test");
    changes(&store, "k", 7, TO, later(10));
    assert_eq!(
        (brought(&store), waits(&store)),
        (Some((6, AT)), ALL.to_vec())
    );
    assert!(is_chosen(&store));
    store
        .settles(&command("k"), &[apex("a.test")], later(20))
        .unwrap();
    let after = fact(&store);
    assert_eq!((after.key, after.since), (Some(TO), AT));
    assert_eq!(brought(&store), Some((7, later(20))));
    assert_eq!(waits(&store), []);
    assert!(is_over(&store));
    assert_eq!(zsk(&store), Some((ZSK, later(1))));
}

/// A change of keys that fails with its key file in place has no version of that file: nothing brought
/// it, and the waits of the old one are over. The repair of the zone, a version with the same key file,
/// is the one that brings it. A change that fails with the old file in place changes nothing.
/// Breaks: the old version stays the one that brought it. The waits stay. The repair sets nothing. The
/// other failure ends the waits too.
#[test]
fn a_key_file_that_no_version_has_is_brought_by_the_next_one() {
    for (alone, stood) in [
        (true, KeyStood::After),
        (false, KeyStood::After),
        (true, KeyStood::NotAfter),
        (false, KeyStood::NotAfter),
    ] {
        let (_dir, store) = store();
        sign(&store, "a.test");
        wait_for_each(&store);
        chosen(&store, "a.test");
        changes(&store, "k", 7, TO, later(10));
        let (k, is) = (command("k"), apex("a.test"));
        match alone {
            true => store
                .fail_target(&k, &is, ("p", Some(stood)), &basis(&store, AFTER), AT)
                .map(drop),
            false => store.fail_decision(&k, ("p", &[(is, stood)]), &basis(&store, BEFORE), AT),
        }
        .unwrap();
        let case = format!("{alone}, {stood:?}");
        if stood == KeyStood::NotAfter {
            assert_eq!(fact(&store).key, Some(FROM), "{case}");
            assert_eq!(brought(&store), Some((6, AT)), "{case}");
            assert_eq!(waits(&store), ALL, "{case}");
            assert!(is_chosen(&store), "{case}");
            continue;
        }
        assert_eq!(fact(&store).key, Some(TO), "{case}");
        assert_eq!(brought(&store), None, "{case}");
        assert_eq!(waits(&store), [], "{case}");
        assert!(is_over(&store), "{case}");
        renew(&store, 7, TO, later(30));
        assert_eq!(brought(&store), Some((7, later(30))), "{case}");
        renew(&store, 8, TO, later(40));
        assert_eq!(brought(&store), Some((7, later(30))), "{case}");
    }
}

/// The serial of a key file is the one of its version also where that serial is smaller as a number, as
/// after a wrap. Break: the larger number wins.
#[test]
fn no_rule_compares_two_serials() {
    let (_dir, store) = store();
    store
        .decides(
            &decision("s", GENERATION, vec![signed("a.test", None, u32::MAX)]),
            AT,
        )
        .unwrap();
    store.settles(&command("s"), &[apex("a.test")], AT).unwrap();
    assert_eq!(brought(&store), Some((u32::MAX, AT)));
    let target = SigningTarget {
        key_before: Some(FROM),
        key_after: Some(TO),
        ..signed("a.test", Some(on(u32::MAX)), 3)
    };
    store
        .decides(&decision("k", GENERATION, vec![target]), AT)
        .unwrap();
    store
        .settles(&command("k"), &[apex("a.test")], later(9))
        .unwrap();
    assert_eq!(brought(&store), Some((3, later(9))));
}

/// The active ZSK is kept with the first look that saw it. The same key keeps its time, and another
/// key, no key or a time that the clock did not reach yet takes the time of now.
/// Breaks: each look moves the time. A time in the future stays. The write is reported in each case.
#[test]
fn a_zsk_keeps_the_time_of_its_first_look() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let name = apex("a.test");
    let note = |zsk, now| {
        let wrote = store
            .note_zsk(&basis(&store, AFTER), &name, FROM, zsk, now)
            .unwrap();
        let held = fact(&store).zsk.unwrap();
        (wrote, held.key, held.since)
    };
    assert_eq!(note(ZSK, later(100)), (true, ZSK, later(100)));
    assert_eq!(note(ZSK, later(100)), (false, ZSK, later(100)));
    assert_eq!(note(ZSK, later(200)), (false, ZSK, later(100)));
    // The wall clock was ahead at the first look.
    assert_eq!(note(ZSK, later(50)), (true, ZSK, later(50)));
    assert_eq!(note(ZSK2, later(300)), (true, ZSK2, later(300)));
}

/// A look writes no ZSK while no version of the key file is served, because the old key still signs what
/// is served. A look of another key file, of an apex that is not served signed, or of a store that
/// changed is refused.
/// Breaks: the version of the key file is not asked. The key file is not asked. The basis is not asked.
#[test]
fn a_zsk_is_kept_for_the_served_key_file_alone() {
    let (_dir, store) = store();
    let name = apex("a.test");
    let stale = |basis: &SigningBasis, key| {
        let before = dump(&store.lock());
        let written = store.note_zsk(basis, &name, key, ZSK, later(5));
        assert!(
            matches!(written, Err(StoreError::SigningStale { .. })),
            "{written:?}"
        );
        assert_eq!(dump(&store.lock()), before);
    };
    stale(&basis(&store, AFTER), FROM);
    sign(&store, "a.test");
    let old = basis(&store, AFTER);
    stale(&old, TO);

    changes(&store, "k", 7, TO, AT);
    let after = basis(&store, AFTER);
    let failed = store.fail_target(
        &command("k"),
        &name,
        ("p", Some(KeyStood::After)),
        &after,
        AT,
    );
    failed.unwrap();
    assert!(!store.note_zsk(&after, &name, TO, ZSK, later(5)).unwrap());
    assert_eq!(fact(&store).zsk, None);
    renew(&store, 7, TO, later(6));
    assert!(store.note_zsk(&after, &name, TO, ZSK, later(7)).unwrap());

    let word = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::Node;
    store
        .restore_signing(&restore_of(ID, true, &word), AT)
        .unwrap();
    stale(&old, TO);
}

/// A restore forgets the version of each key file and each ZSK, with the archive or without its part,
/// and keeps that the first DS wait ended. The facts of the archive do not come in.
/// Breaks: a restore keeps the version. It keeps the ZSK. It forgets the first DS wait. The archive
/// brings its own.
#[test]
fn a_restore_forgets_the_keys_in_use() {
    for with_archive in [false, true] {
        let ((_dir, store), (_copy_dir, copy)) = (store(), store());
        for (store, names) in [(&store, &["a.test"][..]), (&copy, &["a.test", "b.test"])] {
            for name in names {
                sign(store, name);
                let now = basis(store, AFTER);
                assert!(store.note_zsk(&now, &apex(name), FROM, ZSK, AT).unwrap());
            }
        }
        store
            .lock()
            .execute_batch("UPDATE served_signed SET ds_ready = zeroblob(32), ds_ready_at = 43")
            .unwrap();
        let word = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::Node;
        match with_archive {
            false => drop(
                store
                    .restore_signing(&restore_of(ID, true, &word), AT)
                    .unwrap(),
            ),
            true => drop(merged(&store, &copy, &restore_of(ID, true, &word), AT)),
        }
        let facts = rows(&store).served_signed;
        assert_eq!(facts.len(), if with_archive { 2 } else { 1 });
        for fact in &facts {
            assert_eq!((fact.brought, fact.zsk), (None, None), "{fact:?}");
        }
        assert_eq!(facts[0].ds_ready.map(|ready| ready.key), Some([0; 32]));
        assert_eq!(facts[0].key, Some(FROM));
        assert_eq!(facts.get(1).and_then(|fact| fact.key), None);
    }
}

/// A release of a hold with the key file of before keeps the version that brought it. One with another
/// key file, or one after a restore, is the version that brings it. Break: a release is no version.
#[test]
fn a_release_brings_its_key_file() {
    for (key, restored, serial) in [(FROM, false, 6), (FROM, true, 7), (TO, false, 7)] {
        let (_dir, store) = store();
        sign(&store, "a.test");
        let hold = NewHold {
            apex: apex("a.test"),
            word: HoldWord::Node,
        };
        store.holds(&[hold], HoldCause::KeyFile, AT).unwrap();
        if restored {
            store
                .restore_signing(&restore_of(ID, true, &|_, _| HoldWord::Node), AT)
                .unwrap();
            store.holds(&[], HoldCause::LostFacts, AT).unwrap();
        }
        let name = command("r");
        let release = SigningRelease {
            serve: SignedServe {
                apex: apex("a.test"),
                zone_id: String::from("zone"),
                base: Some(on(6)),
                row: new_row(7, 2),
                key,
                judged_in: BEFORE,
            },
            source: [3; 32],
            hold: rows(&store).holds.into_iter().next(),
            served_key: ServedKey::Is(FROM),
            command: &name,
            audit: [6; 16],
        };
        let row = store.release(&release, &basis(&store, BEFORE), later(5));
        assert_eq!(row.unwrap().serial.value(), 7);
        let case = format!("{key:?}, restored: {restored}");
        assert_eq!(fact(&store).key, Some(key), "{case}");
        assert_eq!(brought(&store).unwrap().0, serial, "{case}");
    }
}

/// A version or a key with no time, a time with no version or key, and a value out of its range are
/// damage. Breaks: the time is read as absent, or it is not read where its value is absent.
#[test]
fn a_half_of_a_fact_does_not_read() {
    for damage in [
        "brought_at = NULL",
        "brought = NULL",
        "brought = -1",
        "brought = 4294967296",
        "zsk = zeroblob(31), zsk_since = 1",
        "zsk = zeroblob(32)",
        "zsk_since = 1",
        "ds_ready = zeroblob(32)",
        "ds_ready_at = 1",
    ] {
        let (dir, store) = store();
        sign(&store, "a.test");
        by_hand(&dir)
            .execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON; UPDATE served_signed SET {damage}"
            ))
            .unwrap();
        let read = store.read_all().map(drop);
        assert!(
            matches!(&read, Err(StoreError::Unreadable { table, .. }) if *table == "served_signed"),
            "{damage}: {read:?}"
        );
    }
}
