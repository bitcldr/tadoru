//! The end of a hold with the zone still signed.

use super::restore::{asks, ledger};
use super::*;
use crate::{ControlStore, OverrideWay};

const KEY: [u8; 32] = [5; 32];
const OTHER_KEY: [u8; 32] = [9; 32];
const AUDIT: [u8; 16] = [6; 16];
const LATER: UnixSeconds = UnixSeconds::new(NOW + 100);

/// What the store says of `a.test` before a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// By a start.
    Start,
    /// By the restore `ID`.
    Restore,
    /// Not held.
    No,
}

/// A store where `a.test` is served at 7 and served signed with `key` since `AT`, or not at all for
/// [`ServedKey::NotServed`].
fn place(held: Held, key: ServedKey) -> (tempfile::TempDir, SerialWitness) {
    let (dir, store) = store();
    serve(&store, "a.test", 3, 7);
    let key = match key {
        ServedKey::NotServed => None,
        ServedKey::NoKey => Some(None),
        ServedKey::Is(key) => Some(Some(key)),
    };
    if let Some(key) = key {
        by_hand(&dir)
            .execute(
                "INSERT INTO served_signed (apex, name, since, key) VALUES (?1, 'a.test.', 1, ?2)",
                rusqlite::params![apex("a.test"), key],
            )
            .unwrap();
    }
    let hold = NewHold {
        apex: apex("a.test"),
        word: HoldWord::Node,
    };
    match held {
        Held::No => {}
        Held::Start => store.holds(&[hold], HoldCause::KeyFile, AT).unwrap(),
        Held::Restore => {
            store.holds(&[hold], HoldCause::KeyFile, AT).unwrap();
            store
                .restore_signing(&restore_of(ID, true, &|_, _| HoldWord::Node), AT)
                .unwrap();
            store.holds(&[], HoldCause::LostFacts, AT).unwrap();
        }
    }
    (dir, store)
}

/// The release that fits `store`, to the serial 8 with `KEY`.
fn release_of<'a>(store: &SerialWitness, command: &'a CommandId) -> SigningRelease<'a> {
    let rows = rows(store);
    let at = apex("a.test");
    SigningRelease {
        serve: SignedServe {
            apex: at.clone(),
            zone_id: String::from("zone"),
            base: Some(base(7)),
            row: new_row(8, 2),
            key: KEY,
            judged_in: BEFORE,
        },
        source: [3; 32],
        hold: rows.holds.into_iter().find(|hold| hold.apex == at),
        served_key: match rows.served_signed.into_iter().find(|row| row.apex == at) {
            None => ServedKey::NotServed,
            Some(row) => row.key.map_or(ServedKey::NoKey, ServedKey::Is),
        },
        command,
        audit: AUDIT,
    }
}

fn releases(store: &SerialWitness, release: &SigningRelease<'_>) -> Result<WitnessRow, StoreError> {
    store.release(release, &basis(store, BEFORE), LATER)
}

fn problem<T: std::fmt::Debug>(result: Result<T, StoreError>) -> String {
    match result {
        Err(StoreError::SignedServeRefused { problem, .. }) => problem,
        other => panic!("not a refusal of a signed version: {other:?}"),
    }
}

/// A wait of `a.test` for a DS.
fn waits(dir: &tempfile::TempDir) {
    by_hand(dir)
        .execute(
            "INSERT INTO signing_waits (apex, name, kind, needed_ms, proved_ms, boot_id, boot_ms)
             VALUES (?1, 'a.test.', 'ds', 9, 8, zeroblob(16), 7)",
            [apex("a.test")],
        )
        .unwrap();
}

/// The end of the first DS wait of each apex that is served signed.
fn ready(dir: &tempfile::TempDir) -> DsReady {
    by_hand(dir)
        .execute(
            "UPDATE served_signed SET ds_ready = zeroblob(32), ds_ready_at = 43",
            [],
        )
        .unwrap();
    DsReady {
        key: [0; 32],
        at: UnixSeconds::new(43),
    }
}

/// A release moves the row, gives "served signed" its key and keeps its time, ends the hold, and
/// writes a receipt that is ended and that holds each part of the change. A renewal with the key
/// goes on after it. The waits and the end of the first DS wait go only where the key changes. With no
/// hold, another key alone is a reason.
/// Breaks: the key is left out. The hold stays. An ordinary read does not give the name of the receipt, or
/// gives it twice. The waits or the end of the first wait stay, or go with
/// the same key.
#[test]
fn a_release_ends_the_hold_and_serves_the_version() {
    let is = ServedKey::Is;
    let keys = [
        ServedKey::NotServed,
        ServedKey::NoKey,
        is(OTHER_KEY),
        is(KEY),
    ];
    for held in [Held::Start, Held::Restore, Held::No] {
        for key in keys {
            let case = format!("{held:?} {key:?}");
            let (dir, store) = place(held, key);
            waits(&dir);
            let ready = ready(&dir);
            let name = command("r");
            let release = release_of(&store, &name);
            assert_eq!(
                (release.hold.is_some(), release.served_key),
                (held != Held::No, key)
            );
            let released = releases(&store, &release);
            if held == Held::No && [ServedKey::NotServed, is(KEY)].contains(&key) {
                assert!(problem(released).contains("not held"), "{case}");
                assert_eq!(at(&store, "a.test"), Some((3, 7, 1)), "{case}");
                continue;
            }
            let row = released.unwrap();
            assert_eq!(row, store.read_all().unwrap().rows[0], "{case}");
            assert_eq!(at(&store, "a.test"), Some((3, 8, 2)), "{case}");
            let after = rows(&store);
            assert_eq!(after.holds, [], "{case}");
            let since = if key == ServedKey::NotServed {
                LATER
            } else {
                UnixSeconds::new(1)
            };
            let served = ServedSigned {
                apex: apex("a.test"),
                since,
                key: Some(KEY),
                ds_ready: (key == is(KEY)).then_some(ready),
                brought: Some(KeyBrought {
                    serial: Serial::new(8),
                    at: LATER,
                }),
                started: None,
                zsk: None,
            };
            assert_eq!(after.served_signed, [served], "{case}");
            assert_eq!(after.waits.is_empty(), key != is(KEY), "{case}");
            assert_eq!(after.open().count(), 0, "{case}");
            // Its name comes once, whether the release ended a hold or not.
            let named = EndedLine {
                command: name.clone(),
                apex: apex("a.test"),
                is_of_signing: false,
            };
            assert_eq!(after.ended, [named], "{case}");

            let receipt = store.decision(&name).unwrap().unwrap();
            let restore = (held == Held::Restore).then_some(ID);
            assert_eq!(
                receipt.head,
                DecisionHead {
                    command: name.clone(),
                    kind: DecisionKind::Release,
                    restore,
                    decided_at: LATER,
                    end: Some(DecisionEnd {
                        result: DecisionResult::Applied,
                        at: LATER,
                        problem: None,
                        made: None,
                    }),
                },
                "{case}"
            );
            let target = SigningTarget {
                ends_hold: (held != Held::No).then_some(restore),
                key_before: match key {
                    ServedKey::Is(key) => Some(key),
                    _ => None,
                },
                permission: Some(Permission::asked(AUDIT)),
                ..signed("a.test", Some(base(7)), 8)
            };
            let stored = StoredTarget {
                target,
                state: TargetState::Done,
                cleanup: Cleanup::None,
                problem: None,
            };
            assert_eq!(receipt.targets, [stored], "{case}");

            // The part reads whole at a start, and a renewal goes on.
            drop(store);
            let store = crate::state_file::testing::witness(dir.path()).unwrap();
            crate::state_file::witness_rows_read(&store.lock())
                .unwrap()
                .unwrap();
            let next = SignedServe {
                base: Some(BaseRow {
                    digest: Some([2; 32]),
                    ..base(8)
                }),
                row: new_row(9, 2),
                ..release.serve.clone()
            };
            let now = basis(&store, BEFORE);
            store.serve_signed(&[next], &now, LATER).unwrap();
            store.forget_decision(&name, &now).unwrap();
            assert_eq!(rows(&store).decisions, [], "{case}");
        }
    }
}

/// A key was ready for the parent. A person then serves the zone with another key file, and later with
/// the first one again. A cache can still hold the DNSKEY set of the other file, so the key has to wait
/// again.
/// Break: the end of the first wait stays over the change.
#[test]
fn a_key_file_that_comes_back_is_not_ready() {
    let (dir, store) = place(Held::No, ServedKey::Is(OTHER_KEY));
    ready(&dir);
    let names = [command("away"), command("back")];
    let away = release_of(&store, &names[0]);
    releases(&store, &away).unwrap();
    let mut back = release_of(&store, &names[1]);
    back.serve = SignedServe {
        base: Some(BaseRow {
            digest: Some([2; 32]),
            ..base(8)
        }),
        row: new_row(9, 3),
        key: OTHER_KEY,
        ..back.serve
    };
    releases(&store, &back).unwrap();
    let served = &rows(&store).served_signed[0];
    assert_eq!((served.key, served.ds_ready), (Some(OTHER_KEY), None));
}

/// A release with the version of the row moves no row: each value of it stays. The hold ends and the
/// receipt has the audit id.
/// Break: the row takes the time of the release.
#[test]
fn a_release_of_the_version_that_stands_moves_no_row() {
    let (_dir, store) = place(Held::Start, ServedKey::NotServed);
    let name = command("r");
    let mut release = release_of(&store, &name);
    release.serve.row = NewRow {
        digest: [1; 32],
        ..new_row(7, 1)
    };
    release.serve.zone_id = String::from("another");
    let before = store.read_all().unwrap().rows;
    assert_eq!(releases(&store, &release).unwrap(), before[0]);
    assert_eq!(store.read_all().unwrap().rows, before);
    assert_eq!(rows(&store).holds, []);
    let receipt = store.decision(&name).unwrap().unwrap();
    let permission = receipt.targets[0].target.permission.as_ref();
    assert_eq!(permission, Some(&Permission::asked(AUDIT)));
}

/// Each condition alone refuses the release, and nothing is written.
/// Breaks: each comparison left out.
#[test]
fn each_condition_alone_refuses_a_release() {
    type Change = fn(&mut SigningRelease<'_>);
    let hold = |change: fn(&mut SigningHold)| {
        let (_dir, store) = place(Held::Restore, ServedKey::Is(OTHER_KEY));
        let name = command("r");
        let mut release = release_of(&store, &name);
        change(release.hold.as_mut().unwrap());
        let before = dump(&store.lock());
        assert!(problem(releases(&store, &release)).contains("the hold of the apex"));
        assert_eq!(dump(&store.lock()), before);
        assert_eq!(at(&store, "a.test"), Some((3, 7, 1)));
    };
    hold(|hold| hold.restore = Some(ID2));
    hold(|hold| hold.restore = None);
    hold(|hold| hold.since = LATER);
    hold(|hold| hold.word = HoldWord::Archive);

    let of_release: [(&str, Change); 10] = [
        ("the hold of the apex", |r| r.hold = None),
        ("the key file of the apex", |r| {
            r.served_key = ServedKey::NoKey
        }),
        ("the key file of the apex", |r| {
            r.served_key = ServedKey::NotServed
        }),
        ("the key file of the apex", |r| {
            r.served_key = ServedKey::Is(KEY)
        }),
        ("neither the base", |r| r.serve.base = Some(base(6))),
        ("neither the base", |r| r.serve.base = None),
        ("not ahead", |r| r.serve.row.serial = Serial::new(6)),
        ("other records", |r| r.serve.row.serial = Serial::new(7)),
        ("id of the zone", |r| r.serve.zone_id.clear()),
        ("the hold of the apex", |r| {
            r.serve.apex = b"\x01A\x00".to_vec()
        }),
    ];
    for (words, change) in of_release {
        let (_dir, store) = place(Held::Start, ServedKey::Is(OTHER_KEY));
        let name = command("r");
        let mut release = release_of(&store, &name);
        change(&mut release);
        let before = dump(&store.lock());
        let refused = problem(releases(&store, &release));
        assert!(refused.contains(words), "{words}: {refused}");
        assert_eq!(dump(&store.lock()), before, "{words}");
        assert_eq!(at(&store, "a.test"), Some((3, 7, 1)), "{words}");
    }

    let of_store = [
        ("fenced", "UPDATE witness SET state = 'fenced'"),
        ("are lost", "UPDATE store SET signing_lost = 9"),
        (
            "holds a decision of this command",
            "INSERT INTO signing_decisions (command, kind, decided_at, result, ended_at)
             VALUES ('r', 'keys', 1, 'applied', 2)",
        ),
        (
            "an open decision owes",
            "INSERT INTO signing_decisions (command, kind, decided_at) VALUES ('o', 'keys', 1);
             INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold,
                 cleanup, state)
             SELECT 'o', apex, name, 'zone', 'stays', 'keep', 0, 'none', 'owed' FROM witness",
        ),
        (
            "an open decision owes",
            "INSERT INTO signing_decisions (command, kind, decided_at) VALUES ('o', 'leave', 1);
             INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold,
                 cleanup, state)
             SELECT 'o', apex, name, 'zone', 'stays', 'end', 0, 'left', 'done' FROM witness",
        ),
    ];
    for (words, change) in of_store {
        let (dir, store) = place(Held::Start, ServedKey::Is(OTHER_KEY));
        by_hand(&dir).execute_batch(change).unwrap();
        let name = command("r");
        let release = release_of(&store, &name);
        let before = dump(&store.lock());
        let refused = problem(releases(&store, &release));
        assert!(refused.contains(words), "{words}: {refused}");
        assert_eq!(dump(&store.lock()), before, "{words}");
        assert_eq!(at(&store, "a.test"), Some((3, 7, 1)), "{words}");
    }
}

/// A release that was judged in another revision, and one with the basis of another restore, of
/// another loss or of another pointer, write nothing.
/// Breaks: `judged_in` is not compared. The basis is not compared.
#[test]
fn a_release_of_another_basis_is_refused() {
    let (_dir, store) = place(Held::Start, ServedKey::NotServed);
    let name = command("r");
    let release = release_of(&store, &name);
    let now = basis(&store, BEFORE);
    let cases = [
        (
            "active revision",
            SigningBasis {
                active: AFTER,
                ..now
            },
        ),
        (
            "last restore",
            SigningBasis {
                restore: Some(ID),
                ..now
            },
        ),
        (
            "loss of the facts",
            SigningBasis {
                lost: Some(AT),
                ..now
            },
        ),
    ];
    let before = dump(&store.lock());
    for (words, basis) in cases {
        let refused = store.release(&release, &basis, LATER);
        assert!(
            matches!(refused, Err(StoreError::SigningStale { what }) if what == words),
            "{words}: {refused:?}"
        );
        assert_eq!(dump(&store.lock()), before, "{words}");
    }
    store.release(&release, &now, LATER).unwrap();
}

/// A release takes no place that a decided target has reserved, and no place past the decisions.
/// Break: the limits are not asked after the writes.
#[test]
fn a_release_holds_the_limits() {
    let (dir, store) = place(Held::Start, ServedKey::NotServed);
    by_hand(&dir)
        .execute(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             INSERT INTO signing_decisions (command, kind, decided_at, result, ended_at)
             SELECT 'd' || i, 'keys', 1, 'applied', 2 FROM n",
            [i64::try_from(MAX_DECISIONS).unwrap()],
        )
        .unwrap();
    let name = command("r");
    let release = release_of(&store, &name);
    let refused = releases(&store, &release);
    assert!(
        matches!(
            refused,
            Err(StoreError::SigningFull {
                what: "decisions",
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(rows(&store).holds.len(), 1);
    store
        .forget_decision(&command("d1"), &basis(&store, BEFORE))
        .unwrap();
    releases(&store, &release).unwrap();
}

/// A release whose caller heard of an error: after the proof of the row, the receipt says whether
/// it stands. Where it stands, the row, the hold and the key are those of the release, and a second
/// one is refused.
/// Break: the receipt goes in with a write of its own.
#[test]
fn a_receipt_says_whether_a_release_stands_after_an_unclear_commit() {
    for is_there in [true, false] {
        let (_dir, store) = place(Held::Restore, ServedKey::NoKey);
        let name = command("r");
        let release = release_of(&store, &name);
        match is_there {
            true => store.fail_next_write_after_commit(),
            false => store.fail_next_write(),
        }
        assert!(releases(&store, &release).is_err());
        let now = basis(&store, BEFORE);
        let proved = store.prove_rows(&[apex("a.test")], &now, LATER).unwrap();
        let serial = proved[0].as_ref().unwrap().serial.value();
        assert_eq!(serial, if is_there { 8 } else { 7 });
        assert_eq!(store.decision(&name).unwrap().is_some(), is_there);
        assert_eq!(rows(&store).holds.is_empty(), is_there);
        assert_eq!(releases(&store, &release).is_err(), is_there);
        assert_eq!(rows(&store).holds, []);
    }
}

/// Give a node that holds `a.test` a release, and give its ledger the audit row.
fn released(store: &SerialWitness, ledger: &ControlStore, name: &str) {
    let name_of = command(name);
    asks(ledger, name, &apex("a.test"), OverrideWay::Serve, AUDIT);
    let mut release = release_of(store, &name_of);
    let (_, serial, digest) = at(store, "a.test").unwrap();
    release.serve.base = Some(BaseRow {
        digest: Some([digest; 32]),
        ..base(serial)
    });
    release.serve.row = new_row(serial + 1, 2);
    releases(store, &release).unwrap();
}

/// The receipt of an archive comes in with its ledger, only for the audit row that asked for it. A
/// receipt of this node with the same command and a target that is done counts for nothing then.
/// Breaks: an audit row of another way, id or apex takes the receipt. The receipt of this node
/// stays as applied.
#[test]
fn a_release_of_an_archive_comes_in_for_its_audit_row() {
    let fits = ("r", "a.test", OverrideWay::Serve, AUDIT);
    for (row, comes) in [
        (Some(fits), true),
        (Some(("s", fits.1, fits.2, fits.3)), false),
        (Some((fits.0, "b.test", fits.2, fits.3)), false),
        (Some((fits.0, fits.1, OverrideWay::Leave, fits.3)), false),
        (Some((fits.0, fits.1, fits.2, [7; 16])), false),
        (None, false),
    ] {
        let (_copy_dir, copy) = place(Held::Start, ServedKey::NotServed);
        let (_ledger_dir, of_copy) = ledger();
        released(&copy, &of_copy, "r");
        let (_dir, local) = place(Held::Start, ServedKey::NotServed);
        let (_ledger_dir, of_local) = ledger();
        released(&local, &of_local, "r");
        let (_ledger_dir, archived) = ledger();
        if let Some((name, at, asked, audit)) = row {
            asks(&archived, name, &apex(at), asked, audit);
        }
        let restore = restore_of(ID, false, &|_, _| HoldWord::Node);
        local.merge(&copy, &archived, &restore, LATER).unwrap();
        let expected = match comes {
            true => DecisionResult::Applied,
            false => DecisionResult::Void,
        };
        assert_eq!(states(&local, "r").1, Some(expected), "{row:?}");
        assert_eq!(rows(&local).holds.len(), 1, "{row:?}");
        // The receipt of this node goes, and the one of the archive waits for its row.
        let now = basis(&local, BEFORE);
        let gone = local.forget_voided(&archived, &now).unwrap();
        assert_eq!(gone, usize::from(!comes), "{row:?}");
        assert_eq!(local.decision(&command("r")).unwrap().is_some(), comes);
    }
}

/// An end of signing by an override is about one zone. A decision of two zones is refused, one from an
/// archive brings in the target of its audit row alone, and with evidence for each zone it goes on.
/// Breaks: the store takes the decision of two zones. The restore brings in each target of it.
#[test]
fn an_override_ends_the_signing_of_one_zone() {
    let evidence = |name: &str| SigningTarget {
        permission: Some(Permission::shown(PermissionEvidence {
            text: String::from("no DS"),
            at: AT,
        })),
        ..leaves(name, None, None)
    };
    let of = |second| decision("l", DecisionKind::Leave, vec![evidence("a.test"), second]);
    let (dir, copy) = super::store();
    let before = dump(&copy.lock());
    let refused = refused(copy.decides(&of(leaves("b.test", None, None)), AT));
    assert!(refused.contains("about one zone"), "{refused}");
    assert_eq!(dump(&copy.lock()), before);
    copy.decides(&of(evidence("b.test")), AT).unwrap();
    // What no write of this build makes.
    by_hand(&dir)
        .execute(
            "UPDATE signing_targets SET evidence = NULL, evidence_at = NULL, audit = ?1",
            [AUDIT],
        )
        .unwrap();
    let (_ledger_dir, archived) = ledger();
    asks(&archived, "l", &apex("b.test"), OverrideWay::Leave, AUDIT);
    let (_dir, local) = super::store();
    let restore = restore_of(ID, false, &|_, _| HoldWord::Node);
    local.merge(&copy, &archived, &restore, LATER).unwrap();
    let receipt = local.decision(&command("l")).unwrap().unwrap();
    let found: Vec<_> = receipt.targets.iter().map(|of| &of.target.apex).collect();
    assert_eq!(found, [&apex("b.test")]);
}

/// Only void receipts of an end of a hold or of signing go, and only those with no row in the ledger
/// that stands. One of another basis deletes nothing.
/// Breaks: the ledger is not asked. A void generation goes too. The basis is not compared.
#[test]
fn the_receipts_that_no_row_waits_for_go() {
    let (dir, store) = place(Held::Start, ServedKey::NotServed);
    let (_ledger_dir, stands) = ledger();
    let a = apex("a.test");
    asks(&stands, "waits", &a, OverrideWay::Leave, AUDIT);
    let decisions = [
        ("applied", "release", "applied", None),
        ("failed", "leave", "failed", None),
        ("generation", "generation", "void", Some(4)),
        ("gone-leave", "leave", "void", None),
        ("gone-release", "release", "void", None),
        ("keys", "keys", "void", None),
        ("waits", "leave", "void", None),
    ];
    for (name, kind, result, revision) in decisions {
        let connection = by_hand(&dir);
        connection
            .execute(
                "INSERT INTO signing_decisions (command, kind, revision, decided_at, result,
                     ended_at) VALUES (?1, ?2, ?3, 1, ?4, 2)",
                rusqlite::params![name, kind, revision, result],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold,
                     audit, cleanup, state)
                 VALUES (?1, ?2, 'a.test.', 'zone', 'stays', 'keep', 0, ?3, 'none', 'done')",
                rusqlite::params![name, a, AUDIT],
            )
            .unwrap();
    }
    let now = basis(&store, BEFORE);
    let other = SigningBasis {
        restore: Some(ID),
        ..now
    };
    let stale = store.forget_voided(&stands, &other);
    assert!(
        matches!(stale, Err(StoreError::SigningStale { .. })),
        "{stale:?}"
    );
    assert_eq!(rows(&store).decisions.len(), 7);
    assert_eq!(store.forget_voided(&stands, &now).unwrap(), 2);
    let heads = rows(&store).decisions;
    let left: Vec<_> = heads.iter().map(|head| head.command.as_str()).collect();
    assert_eq!(left, ["applied", "failed", "generation", "keys", "waits"]);
    assert_eq!(store.forget_voided(&stands, &now).unwrap(), 0);
}

/// A node that ends a hold and then gets an archive from before that, more often than the store
/// holds decisions, never meets the limit.
/// Break: a void receipt waits for a row that no ledger has.
#[test]
fn many_restores_over_an_override_meet_no_limit() {
    let (_dir, store) = place(Held::Start, ServedKey::NotServed);
    let (_ledger_dir, archived) = ledger();
    for round in 0..MAX_DECISIONS + 100 {
        let name = command(&format!("r{round}"));
        let mut release = release_of(&store, &name);
        let (_, serial, digest) = at(&store, "a.test").unwrap();
        release.serve.base = Some(BaseRow {
            digest: Some([digest; 32]),
            ..base(serial)
        });
        release.serve.row = new_row(serial + 1, 2);
        releases(&store, &release).unwrap();
        let mut id = [0_u8; 16];
        id[..8].copy_from_slice(&u64::try_from(round).unwrap().to_le_bytes());
        let restore = restore_of(RestoreId::new(id), false, &|_, _| HoldWord::Node);
        store.restore_signing(&restore, LATER).unwrap();
        store.holds(&[], HoldCause::LostFacts, LATER).unwrap();
        let now = basis(&store, BEFORE);
        assert_eq!(store.forget_voided(&archived, &now).unwrap(), 1, "{round}");
    }
    assert_eq!(rows(&store).decisions, []);
}

/// Whether the file at `path`, relative to `src`, holds tests alone.
fn is_of_tests(path: &std::path::Path) -> bool {
    let name = path.file_name().unwrap().to_str().unwrap();
    path.components().any(|part| part.as_os_str() == "tests")
        || matches!(name, "tests.rs" | "testing.rs")
        || name.ends_with("_tests.rs")
}

/// The statements that end a hold: a release and the settle of an end of signing. No other write of
/// the crate names a delete of a hold.
/// Breaks: a third delete anywhere in the crate. A file whose path only holds the word is passed over.
#[test]
fn two_writes_end_a_hold() {
    for (path, of_tests) in [
        ("witness/signing/tests/release.rs", true),
        ("witness/tests.rs", true),
        ("state_file/testing.rs", true),
        ("control/check_tests.rs", true),
        ("latest/mod.rs", false),
        ("witness/attested.rs", false),
    ] {
        assert_eq!(is_of_tests(path.as_ref()), of_tests, "{path}");
    }
    let mut found = Vec::new();
    let root = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src"));
    let mut left = vec![root.to_path_buf()];
    while let Some(path) = left.pop() {
        if path.is_dir() {
            left.extend(
                std::fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
            continue;
        }
        let name = path.strip_prefix(root).unwrap();
        if is_of_tests(name) || path.extension().is_none_or(|end| end != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap().to_ascii_lowercase();
        let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for _ in words.matches("delete from signing_holds") {
            found.push(name.to_str().unwrap().to_owned());
        }
    }
    found.sort();
    assert_eq!(
        found,
        ["witness/signing/decide.rs", "witness/signing/release.rs"]
    );
}
