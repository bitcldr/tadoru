//! The writes of a signed version with no decision, and the proof of what a power cut leaves.

use super::*;

const KEY: [u8; 32] = [5; 32];

/// A version of `name` at `serial` over `base`, judged in the revision that runs.
fn version(name: &str, base: Option<BaseRow>, serial: u32) -> SignedServe {
    SignedServe {
        apex: apex(name),
        zone_id: String::from("zone"),
        base,
        row: new_row(serial, 2),
        key: KEY,
        judged_in: BEFORE,
    }
}

fn serves(store: &SerialWitness, versions: &[SignedServe]) -> Result<Vec<WitnessRow>, StoreError> {
    store.serve_signed(versions, &basis(store, BEFORE), AT)
}

fn problem<T: std::fmt::Debug>(result: Result<T, StoreError>) -> String {
    match result {
        Err(StoreError::SignedServeRefused { problem, .. }) => problem,
        other => panic!("not a refusal of a signed version: {other:?}"),
    }
}

/// The octets of the write-ahead log of the store in `dir`.
fn log(dir: &tempfile::TempDir) -> Vec<u8> {
    let mut name = std::ffi::OsString::from(sqlite_base::part::FILE);
    name.push("-wal");
    std::fs::read(dir.path().join(name)).unwrap_or_default()
}

/// A version moves its row and sets "served signed" with its key, for one zone with no row and for
/// one with a row. The same call again changes neither of the two, and gives the same rows.
/// Breaks: the fact is not set. A row that has the value already is refused.
#[test]
fn a_version_moves_its_row_and_sets_the_fact() {
    let (_dir, store) = store();
    serve(&store, "b.test", 3, 7);
    let versions = [
        version("a.test", None, 4),
        version("b.test", Some(base(7)), 8),
    ];
    let first = serves(&store, &versions).unwrap();
    assert_eq!(at(&store, "a.test"), Some((4, 4, 2)));
    assert_eq!(at(&store, "b.test"), Some((3, 8, 2)));
    let apexes: Vec<_> = first.iter().map(|row| row.apex.clone()).collect();
    assert_eq!(apexes, [apex("a.test"), apex("b.test")]);
    let facts = rows(&store).served_signed;
    assert_eq!(facts.len(), 2);
    assert!(facts.iter().all(|fact| fact.key == Some(KEY)));
    assert_eq!(serves(&store, &versions).unwrap(), first);
    assert_eq!(rows(&store).served_signed, facts);
}

/// Each check of a version refuses it, and nothing of the call is written, the good version before
/// it included.
/// Breaks: each check left out.
#[test]
fn each_check_of_a_version_refuses_the_whole_call() {
    let good = version("good.test", None, 1);
    let bad = |change: fn(&mut SignedServe)| {
        let mut version = version("a.test", Some(base(7)), 8);
        change(&mut version);
        version
    };
    let cases: [(&str, SignedServe); 7] = [
        ("no name", bad(|v| v.apex = b"\x01A\x00".to_vec())),
        ("id of the zone", bad(|v| v.zone_id.clear())),
        ("id of the zone", bad(|v| v.zone_id = "z".repeat(256))),
        ("neither the base", bad(|v| v.base = Some(base(6)))),
        ("neither the base", bad(|v| v.base = None)),
        ("not ahead", bad(|v| v.row.serial = Serial::new(6))),
        ("two versions", good.clone()),
    ];
    for (words, version) in cases {
        let (_dir, store) = store();
        serve(&store, "a.test", 3, 7);
        let before = dump(&store.lock());
        let refused = problem(serves(&store, &[good.clone(), version]));
        assert!(refused.contains(words), "{words}: {refused}");
        assert_eq!(at(&store, "good.test"), None, "{words}");
        assert_eq!(at(&store, "a.test"), Some((3, 7, 1)), "{words}");
        assert_eq!(dump(&store.lock()), before, "{words}");
    }
}

/// The question before a serve gives the answer of the serve, and keeps nothing.
/// Break: the question commits.
#[test]
fn the_question_before_a_serve_keeps_nothing() {
    let (_dir, store) = store();
    serve(&store, "a.test", 3, 7);
    let asks = |versions: &[SignedServe]| store.would_serve(versions, &basis(&store, BEFORE), AT);
    let good = [
        version("a.test", Some(base(7)), 8),
        version("b.test", None, 1),
    ];
    let before = dump(&store.lock());
    asks(&good).unwrap();
    let old = version("a.test", Some(base(6)), 8);
    assert!(problem(asks(&[old])).contains("neither the base"));
    assert_eq!(dump(&store.lock()), before);
    serves(&store, &good).unwrap();
}

/// A disk that takes no write gives an error of its own kind, to the write, to the question before it and
/// to the proof of a row. Where SQLite ended the whole transaction by itself, the question gives the
/// error of the write too. The store then goes on.
/// Breaks: the kind is lost. The question looks for its savepoint in a transaction that is gone.
#[test]
fn a_disk_that_takes_no_write_has_its_own_error() {
    let (dir, store) = store();
    serve(&store, "a.test", 3, 7);
    let next = [version("a.test", Some(base(7)), 8)];
    // The connection of the store makes no trigger.
    let outside = |sql: &str| {
        let connection =
            rusqlite::Connection::open(dir.path().join(sqlite_base::part::FILE)).unwrap();
        connection.execute_batch(sql).unwrap();
    };
    let asks = || store.would_serve(&next, &basis(&store, BEFORE), AT);
    let fails = |step: &str| {
        outside(&format!(
            "CREATE TRIGGER no_write BEFORE UPDATE ON witness BEGIN {step}; END"
        ));
    };
    let heals = || outside("DROP TRIGGER no_write");
    // A table of the part that takes no other row: SQLite answers a write there as on a full disk.
    outside(
        "DROP TABLE rekey_pending;
         CREATE TABLE rekey_pending (no_room INTEGER PRIMARY KEY AUTOINCREMENT, apex BLOB);
         INSERT INTO sqlite_sequence (name, seq) VALUES ('rekey_pending', 9223372036854775807);",
    );

    fails("INSERT INTO rekey_pending (apex) VALUES (x'00')");
    let proves = || store.prove_rows(&[apex("a.test")], &basis(&store, BEFORE), AT);
    for error in [
        asks().unwrap_err(),
        serves(&store, &next).map(drop).unwrap_err(),
        proves().map(drop).unwrap_err(),
    ] {
        assert!(matches!(error, StoreError::Unwritten { .. }), "{error:?}");
    }
    heals();

    fails("SELECT RAISE(ROLLBACK, 'the transaction is gone, for a test')");
    let error = asks().unwrap_err();
    assert!(matches!(error, StoreError::Failed { .. }), "{error:?}");
    let error = error.to_string();
    assert!(error.starts_with("writing a row"), "{error}");
    heals();

    assert_eq!(at(&store, "a.test"), Some((3, 7, 1)));
    asks().unwrap();
    serves(&store, &next).unwrap();
}

/// A held apex, an apex that a decision owes, and an apex with a cleanup that is left take no
/// version.
/// Breaks: the look at the hold, at the open decision, or at the cleanup alone, left out.
#[test]
fn a_held_or_owed_apex_takes_no_version() {
    let (_dir, store) = store();
    let hold = NewHold {
        apex: apex("held.test"),
        word: HoldWord::None,
    };
    store.holds(&[hold], HoldCause::KeyFile, AT).unwrap();
    let refused = problem(serves(&store, &[version("held.test", None, 1)]));
    assert!(refused.contains("is held"), "{refused}");

    let keys = decision(
        "keys",
        DecisionKind::Keys,
        vec![signed("owed.test", None, 5)],
    );
    store.decides(&keys, AT).unwrap();
    let refused = problem(serves(&store, &[version("owed.test", None, 5)]));
    assert!(refused.contains("open decision owes"), "{refused}");
    assert_eq!(at(&store, "owed.test"), None);

    // An end of signing whose row is done, and whose old key file is not retired yet.
    let version_of = version("left.test", Some(base(7)), 8);
    serve(&store, "left.test", 3, 7);
    serves(&store, &[version("left.test", Some(base(7)), 8)]).unwrap();
    let row = BaseRow {
        serial: Serial::new(8),
        digest: Some([2; 32]),
        digest_version: 1,
    };
    let name = command("leave");
    let left = apex("left.test");
    let ends = decision(
        "leave",
        GENERATION,
        vec![leaves("left.test", Some(row), None)],
    );
    store.decides(&ends, AT).unwrap();
    store
        .settles(&name, std::slice::from_ref(&left), AT)
        .unwrap();
    assert_eq!(
        states(&store, "leave").0,
        [(TargetState::Done, Cleanup::Left)]
    );
    let next = SignedServe {
        base: Some(row),
        row: new_row(9, 2),
        ..version_of
    };
    let refused = problem(serves(&store, std::slice::from_ref(&next)));
    assert!(refused.contains("open decision owes"), "{refused}");
    store.cleans(&name, &left, Some([5; 32])).unwrap();
    serves(&store, &[next]).unwrap();
}

/// A version of an apex with no row takes no place that a decided target has reserved.
/// Break: the limits are not asked after the writes.
#[test]
fn a_version_takes_no_reserved_place() {
    for is_full in [true, false] {
        let (dir, store) = store();
        super::decide::filled(&dir, MAX_WITNESS_ROWS - 1 - usize::from(!is_full));
        let keys = decision(
            "keys",
            DecisionKind::Keys,
            vec![signed("owed.test", None, 5)],
        );
        store.decides(&keys, AT).unwrap();
        let before = rows(&store).served_signed;
        let served = serves(&store, &[version("a.test", None, 1)]);
        match is_full {
            true => {
                assert!(
                    matches!(served, Err(StoreError::WitnessFull { rows: 100_001, .. })),
                    "{served:?}"
                );
                assert_eq!(at(&store, "a.test"), None);
                assert_eq!(rows(&store).served_signed, before);
            }
            false => assert_eq!(served.unwrap().len(), 1),
        }
    }
}

/// "Served signed" with another key, or with none, refuses a version: only a decision changes the
/// key. The same key goes on.
/// Breaks: the key is not compared. A fact with no key takes any key.
#[test]
fn another_key_or_a_fact_with_no_key_refuses_a_version() {
    for (key, words) in [
        (Some([9_u8; 32]), Some("another key file")),
        (None, Some("never signed")),
        (Some(KEY), None),
    ] {
        let (dir, store) = store();
        serve(&store, "a.test", 7, 7);
        by_hand(&dir)
            .execute(
                "INSERT INTO served_signed (apex, name, since, key) VALUES (?1, 'a.test', 1, ?2)",
                rusqlite::params![apex("a.test"), key],
            )
            .unwrap();
        let served = serves(&store, &[version("a.test", Some(base(7)), 8)]);
        match words {
            Some(words) => {
                let refused = problem(served);
                assert!(refused.contains(words), "{refused}");
                assert_eq!(at(&store, "a.test"), Some((7, 7, 1)));
            }
            None => {
                served.unwrap();
                assert_eq!(at(&store, "a.test"), Some((7, 8, 2)));
            }
        }
    }
}

/// A version that was judged in another revision, a basis of another restore or of another loss,
/// and lost facts: each refuses the call, and writes nothing.
/// Breaks: `judged_in` is not compared. The basis is not compared. Lost facts are passed over.
#[test]
fn a_version_of_another_basis_is_refused() {
    let (dir, store) = store();
    let one = [version("a.test", None, 1)];
    let now = basis(&store, BEFORE);
    let stale = |result: Result<Vec<WitnessRow>, StoreError>| match result {
        Err(StoreError::SigningStale { what }) => what,
        other => panic!("not stale: {other:?}"),
    };
    let moved = SigningBasis {
        active: AFTER,
        ..now
    };
    assert_eq!(
        stale(store.serve_signed(&one, &moved, AT)),
        "active revision"
    );
    let other = SigningBasis {
        restore: Some(ID),
        ..now
    };
    assert_eq!(stale(store.serve_signed(&one, &other, AT)), "last restore");
    by_hand(&dir)
        .execute("UPDATE store SET signing_lost = 9 WHERE one = 1", [])
        .unwrap();
    assert_eq!(
        stale(store.serve_signed(&one, &now, AT)),
        "loss of the facts"
    );
    let refused = problem(serves(&store, &one));
    assert!(refused.contains("are lost"), "{refused}");
    assert_eq!(at(&store, "a.test"), None);
    assert!(signed_names(&store).is_empty());
}

/// The proof gives the row of each apex, or none for an apex with no row, and it leaves each row
/// with a later time and no row that was not there. It writes to the log also where nothing else
/// changed, because the sync of that commit is the proof.
/// Breaks: an equal write counts as proof. A read counts as proof.
#[test]
fn a_proof_writes_to_the_log_for_a_row_and_for_none() {
    let (dir, store) = store();
    serve(&store, "a.test", 3, 7);
    let now = basis(&store, BEFORE);
    let time = |rows: &[Option<WitnessRow>]| rows[0].as_ref().unwrap().served_at.value();
    let mut last = i64::MIN;
    // The clock stands, and it goes back.
    for clock in [NOW, NOW, NOW, NOW - 600] {
        for apexes in [vec![apex("a.test")], vec![apex("none.test")]] {
            let before = log(&dir);
            let proved = store
                .prove_rows(&apexes, &now, UnixSeconds::new(clock))
                .unwrap();
            assert_ne!(log(&dir), before, "a commit with a page in the log");
            match apexes[0] == apex("none.test") {
                true => assert_eq!(proved, [None]),
                false => {
                    assert!(time(&proved) > last);
                    last = time(&proved);
                }
            }
        }
    }
    let proved = store
        .prove_rows(&[apex("a.test"), apex("none.test")], &now, AT)
        .unwrap();
    let all = store.read_all().unwrap().rows;
    assert_eq!(all.len(), 1);
    assert_eq!(proved, [Some(all[0].clone()), None]);
    assert_eq!(at(&store, "a.test"), Some((3, 7, 1)));
}

/// A name that is asked twice is proven once, and each place gets the row that the store holds after
/// the commit. Break: each place is proven alone.
#[test]
fn a_repeated_name_gets_the_final_row_at_each_place() {
    let (_dir, store) = store();
    serve(&store, "a.test", 3, 7);
    let asked = ["a.test", "none.test", "a.test", "none.test"].map(apex);
    let proved = store
        .prove_rows(&asked, &basis(&store, BEFORE), AT)
        .unwrap();
    let row = store.read_all().unwrap().rows.pop();
    assert!(row.is_some());
    assert_eq!(proved, [row.clone(), None, row, None]);
}

/// A write whose commit stood and whose caller heard of an error: the proof says which row stands,
/// after a commit and after none. A proof that fails says nothing, and one of another restore is
/// refused.
/// Break: the proof passes over the basis.
#[test]
fn a_proof_says_what_stands_after_an_unclear_commit() {
    for is_there in [true, false] {
        let (_dir, store) = store();
        match is_there {
            true => store.fail_next_write_after_commit(),
            false => store.fail_next_write(),
        }
        let versions = [version("a.test", None, 1)];
        assert!(serves(&store, &versions).is_err());
        let now = basis(&store, BEFORE);
        let asked = [apex("a.test")];
        store.fail_next_write();
        assert!(store.prove_rows(&asked, &now, AT).is_err());
        let proved = store.prove_rows(&asked, &now, AT).unwrap();
        assert_eq!(proved[0].is_some(), is_there);
        assert_eq!(serves(&store, &versions).unwrap().len(), 1);
        let other = SigningBasis {
            restore: Some(ID),
            ..now
        };
        assert!(matches!(
            store.prove_rows(&asked, &other, AT),
            Err(StoreError::SigningStale { .. })
        ));
    }
}
