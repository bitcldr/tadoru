use dns_proto::Serial;
use rusqlite::params;

use super::*;
use crate::witness::tests::RESTORE;
use crate::witness::tests::{EXPIRE, NOW, apex, by_hand, served, store};
use crate::witness::{
    AppliedCommand, AppliedState, FreezeHead, MAX_WITNESS_ROWS, SerialWitness, WitnessCommandKind,
    WitnessRow, WitnessState, WitnessWrite, new_command_id,
};

/// `row` with the EXPIRE `max_expire`.
fn expiring(row: WitnessRow, max_expire: Option<u32>) -> WitnessRow {
    WitnessRow { max_expire, ..row }
}

/// The row of `home.arpa` in `store`.
fn home(store: &SerialWitness) -> WitnessRow {
    store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == apex("home.arpa"))
        .unwrap()
}

/// A serve raises the largest EXPIRE where its SOA has a larger one, and never lowers it. A serve
/// at the served serial with a larger EXPIRE raises it alone, so the time and the zone of the row
/// stay. The control: each larger EXPIRE is taken.
#[test]
fn a_serve_never_lowers_the_largest_expire() {
    let (_dir, store) = store();
    let serve = |serial: u32, max_expire: u32| {
        store
            .record(&[WitnessWrite::Serve(expiring(
                served("home.arpa", 1, serial),
                Some(max_expire),
            ))])
            .unwrap();
        home(&store).max_expire
    };
    assert_eq!(serve(1, 1_000), Some(1_000));
    assert_eq!(
        serve(2, 500),
        Some(1_000),
        "a smaller EXPIRE lowers nothing"
    );
    assert_eq!(serve(3, 2_000), Some(2_000), "a larger EXPIRE raises it");
    assert_eq!(serve(4, 0), Some(2_000));

    let again = WitnessRow {
        zone_id: Some(String::from("another-id")),
        served_at: UnixSeconds::new(1_800_000_000),
        max_expire: Some(3_000),
        ..served("home.arpa", 1, 4)
    };
    store.record(&[WitnessWrite::Serve(again)]).unwrap();
    assert_eq!(
        home(&store),
        expiring(served("home.arpa", 1, 4), Some(3_000)),
        "only the EXPIRE moves at the served serial"
    );
}

/// A serve carries the EXPIRE of the SOA that it serves, and a write of a writer without it is
/// refused. The control: the same row with its EXPIRE is taken.
#[test]
fn a_serve_carries_the_expire_of_its_soa() {
    let (_dir, store) = store();
    let without = expiring(served("home.arpa", 1, 1), None);
    match store.record(&[WitnessWrite::Serve(without)]) {
        Err(StoreError::WitnessRefused { kind, problem, .. }) => {
            assert_eq!(kind, "serve");
            assert!(problem.contains("EXPIRE"), "{problem}");
        }
        other => panic!("not refused: {other:?}"),
    }
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 1, 1))])
        .unwrap();
    assert_eq!(home(&store).max_expire, Some(EXPIRE));
}

/// An import keeps the larger EXPIRE of the two rows, and lowers it nowhere. Its control: a larger
/// EXPIRE of the copy comes in, at the served serial too.
#[test]
fn an_import_keeps_the_larger_expire() {
    let (_dir, store) = store();
    store
        .record(&[WitnessWrite::Serve(expiring(
            served("home.arpa", 5, 5),
            Some(1_000),
        ))])
        .unwrap();
    let import = |serial: u32, max_expire: Option<u32>| {
        store
            .record(&[WitnessWrite::Import(expiring(
                served("home.arpa", 5, serial),
                max_expire,
            ))])
            .unwrap();
        home(&store).max_expire
    };
    assert_eq!(import(6, Some(10)), Some(1_000));
    assert_eq!(import(6, None), Some(1_000));
    assert_eq!(import(6, Some(4_000)), Some(4_000));
    assert_eq!(home(&store).serial, 6);
}

/// The tables hold each EXPIRE to the range of the field and each id of a command to 16 octets.
/// The control: the edges of the range are taken.
#[test]
fn the_tables_refuse_an_expire_out_of_range() {
    let (dir, store) = store();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 1, 1))])
        .unwrap();
    let hand = by_hand(&dir);
    let witness = |value: i64| {
        hand.execute(
            "UPDATE witness SET max_expire = ?1 WHERE apex = ?2",
            params![value, apex("home.arpa")],
        )
    };
    let quarantine = |value: i64, command: &[u8]| {
        hand.execute(
            "INSERT OR REPLACE INTO quarantine (apex, name, until, max_expire, command)
             VALUES (?1, 'home.arpa.', 10, ?2, ?3)",
            params![apex("home.arpa"), value, command],
        )
    };
    let refused = |result: rusqlite::Result<usize>| {
        matches!(
            result,
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::ConstraintViolation
        )
    };
    for out in [-1, 1 << 32] {
        assert!(refused(witness(out)), "{out}");
        assert!(refused(quarantine(out, &[1; 16])), "{out}");
    }
    assert!(refused(quarantine(10, &[1; 15])));
    for edge in [0, i64::from(u32::MAX)] {
        witness(edge).unwrap();
        quarantine(edge, &[1; 16]).unwrap();
    }
    assert_eq!(home(&store).max_expire, Some(u32::MAX));
}

/// The quarantine rows read with the witness rows, in the order of the wire apex, an apex with no
/// witness row included. A quarantine row whose apex is no lowercased name fails the read of the
/// whole file, because it can hide the deadline of a name. The control: its lowercased form reads.
#[test]
fn the_quarantine_rows_read_with_the_witness_rows() {
    let (dir, store) = store();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 1, 1))])
        .unwrap();
    let put = |wire: &[u8], until: i64, max_expire: Option<u32>| {
        by_hand(&dir)
            .execute(
                "INSERT OR REPLACE INTO quarantine (apex, name, until, max_expire, command)
                 VALUES (?1, 'x.', ?2, ?3, ?4)",
                params![wire, until, max_expire, [7u8; 16].as_slice()],
            )
            .unwrap();
    };
    put(&apex("lab.test"), 20, None);
    put(&apex("home.arpa"), 10, Some(EXPIRE));
    let read = store.read_all().unwrap();
    assert_eq!(read.rows.len(), 1);
    assert_eq!(
        read.quarantine,
        [
            QuarantineRow {
                apex: apex("lab.test"),
                until: UnixSeconds::new(20),
                max_expire: None,
                command: [7; 16],
                old: OldSerials::EVERY,
            },
            QuarantineRow {
                apex: apex("home.arpa"),
                until: UnixSeconds::new(10),
                max_expire: Some(EXPIRE),
                command: [7; 16],
                old: OldSerials::EVERY,
            },
        ]
    );

    let mut capitals = apex("lab.test");
    capitals[1] = b'L';
    put(&capitals, 30, None);
    match store.read_all() {
        Err(StoreError::Unreadable { table, .. }) => assert_eq!(table, "quarantine"),
        other => panic!("read: {other:?}"),
    }
    by_hand(&dir)
        .execute("DELETE FROM quarantine WHERE apex = ?1", params![capitals])
        .unwrap();
    assert_eq!(store.read_all().unwrap().quarantine.len(), 2);
}

/// Write `writes` as one audited command of a fresh id at `now`, with the intent that the store
/// gives for them, settle its entry, and give its id.
fn command_at(
    store: &SerialWitness,
    writes: &[WitnessWrite],
    now: i64,
) -> Result<[u8; 16], StoreError> {
    let kind = writes
        .first()
        .and_then(WitnessWrite::command_kind)
        .unwrap_or(WitnessCommandKind::Reset);
    let file = store.file().unwrap();
    let command = AppliedCommand {
        command: new_command_id(),
        kind,
        lineage: file.lineage,
        history_lost: file.history_lost,
        fingerprint: store
            .intent_of(kind, writes, UnixSeconds::new(now))?
            .fingerprint(),
    };
    store.record_command(&command, writes, UnixSeconds::new(now))?;
    store
        .settle_applied(
            command.command,
            AppliedState::Applied,
            UnixSeconds::new(now),
        )
        .unwrap();
    Ok(command.command)
}

fn reset(name: &str) -> WitnessWrite {
    WitnessWrite::Reset { apex: apex(name) }
}

fn forget(name: &str) -> WitnessWrite {
    WitnessWrite::Forget { apex: apex(name) }
}

/// The quarantine rows of `store`.
fn quarantine(store: &SerialWitness) -> Vec<QuarantineRow> {
    store.read_all().unwrap().quarantine
}

/// `accept`, `raise` and `reset` each write the quarantine row of the apex that they change, in
/// the transaction of the row: the time of the command plus the larger of the largest EXPIRE of
/// the row and the stated EXPIRE. A reset of an apex with no zone deletes the witness row and
/// keeps the quarantine row. The control: an `accept` that changes nothing, a writer and the read
/// of an intent write no quarantine row.
#[test]
fn a_command_writes_the_quarantine_row_of_each_apex_that_it_changes() {
    let (_dir, store) = store();
    store
        .record(&[
            WitnessWrite::Serve(served("home.arpa", 5, 5)),
            WitnessWrite::Serve(served("home.arpa", 5, 6)),
            WitnessWrite::Serve(served("lab.test", 3, 3)),
        ])
        .unwrap();
    let unchanged = WitnessWrite::Accept {
        row: served("lab.test", 3, 3),
        head: FreezeHead::NotFrozen,
        stated_expire: Some(10),
    };
    store
        .intent_of(
            WitnessCommandKind::Reset,
            &[reset("home.arpa")],
            UnixSeconds::new(NOW),
        )
        .unwrap();
    command_at(&store, &[unchanged], NOW).unwrap();
    assert_eq!(
        quarantine(&store),
        [],
        "nothing changed, and no history starts"
    );

    let id = command_at(&store, &[reset("home.arpa")], NOW).unwrap();
    let held = QuarantineRow {
        apex: apex("home.arpa"),
        until: UnixSeconds::new(NOW + i64::from(EXPIRE)),
        max_expire: Some(EXPIRE),
        command: id,
        old: OldSerials::new(Serial::new(5), Serial::new(6)),
    };
    assert_eq!(quarantine(&store), std::slice::from_ref(&held));

    // A stated EXPIRE larger than the one of the row counts. A raise of a new row too.
    let accept = WitnessWrite::Accept {
        row: served("lab.test", 3, 4),
        head: FreezeHead::NotFrozen,
        stated_expire: Some(3_628_800),
    };
    let raise = WitnessWrite::Raise {
        row: expiring(
            WitnessRow {
                digest: None,
                ..served("new.test", 9, 9)
            },
            None,
        ),
        head: FreezeHead::NotFrozen,
        stated_expire: Some(60),
        stated_old: None,
    };
    let accepted = command_at(&store, &[accept], NOW).unwrap();
    let raised = command_at(&store, &[raise], NOW).unwrap();
    let read = quarantine(&store);
    assert_eq!(
        read,
        [
            QuarantineRow {
                apex: apex("lab.test"),
                until: UnixSeconds::new(NOW + 3_628_800),
                max_expire: Some(3_628_800),
                command: accepted,
                old: OldSerials::EVERY,
            },
            QuarantineRow {
                apex: apex("new.test"),
                until: UnixSeconds::new(NOW + 60),
                max_expire: Some(60),
                command: raised,
                old: OldSerials::EVERY,
            },
            held,
        ]
    );

    store
        .record(&[WitnessWrite::Serve(served("other.test", 1, 1))])
        .unwrap();
    assert_eq!(
        quarantine(&store).len(),
        3,
        "a writer writes no quarantine row"
    );
    let gone = command_at(&store, &[forget("other.test")], NOW + 1).unwrap();
    let read = store.read_all().unwrap();
    assert!(!read.rows.iter().any(|row| row.apex == apex("other.test")));
    assert!(
        read.quarantine.contains(&QuarantineRow {
            apex: apex("other.test"),
            until: UnixSeconds::new(NOW + 1 + i64::from(EXPIRE)),
            max_expire: Some(EXPIRE),
            command: gone,
            old: OldSerials::one(Serial::new(1)),
        }),
        "a reset with no zone writes the quarantine row, which outlives the witness row: {:?}",
        read.quarantine
    );
}

/// A later command never moves the deadline of an apex back, and never lowers its EXPIRE: a reset
/// at a clock that went back keeps the deadline, with the id of the command that set it, and a
/// reset of a zone made again with a smaller EXPIRE keeps the EXPIRE of the quarantine row. The
/// control: a later reset moves the deadline ahead, by the EXPIRE of the quarantine row and not by
/// the smaller one of the witness row, and its id comes with it.
#[test]
fn the_deadline_of_an_apex_never_moves_back() {
    let (_dir, store) = store();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 1, 1))])
        .unwrap();
    let set = command_at(&store, &[forget("home.arpa")], NOW).unwrap();
    let first = NOW + i64::from(EXPIRE);
    let serve = |first: u32, serial: u32| {
        store
            .record(&[WitnessWrite::Serve(expiring(
                served("home.arpa", first, serial),
                Some(100),
            ))])
            .unwrap();
    };
    serve(1, 1);
    serve(1, 2);
    command_at(&store, &[reset("home.arpa")], NOW - 5_000).unwrap();
    let read = quarantine(&store);
    assert_eq!(
        (read[0].until.value(), read[0].max_expire, read[0].command),
        (first, Some(EXPIRE), set),
        "a clock that went back"
    );

    serve(2, 3);
    let later = command_at(&store, &[reset("home.arpa")], NOW + 10).unwrap();
    let read = quarantine(&store);
    assert_eq!(
        (read[0].until.value(), read[0].max_expire, read[0].command),
        (NOW + 10 + i64::from(EXPIRE), Some(EXPIRE), later)
    );
}

/// A deadline that no row, no statement and no quarantine row sets counts 2^32 - 1 seconds, and the
/// quarantine row holds no EXPIRE: a reset of a row from before migration 3. The controls: a stated
/// EXPIRE counts, a later reset of the same row counts the EXPIRE that the quarantine row keeps
/// from that statement, and the EXPIRE of a row counts.
#[test]
fn a_deadline_with_no_expire_counts_the_largest_value() {
    let (_dir, store) = store();
    store
        .write_row_as_is(&expiring(served("home.arpa", 1, 5), None))
        .unwrap();
    command_at(&store, &[reset("home.arpa")], NOW).unwrap();
    let read = quarantine(&store);
    assert_eq!(
        (read[0].until.value(), read[0].max_expire),
        (NOW + 4_294_967_295, None)
    );

    store
        .write_row_as_is(&expiring(served("lab.test", 1, 5), None))
        .unwrap();
    let raise = WitnessWrite::Raise {
        row: expiring(
            WitnessRow {
                digest: None,
                ..served("lab.test", 1, 6)
            },
            None,
        ),
        head: FreezeHead::NotFrozen,
        stated_expire: Some(7_200),
        stated_old: None,
    };
    command_at(&store, &[raise], NOW).unwrap();
    store
        .record(&[WitnessWrite::Serve(served("new.test", 1, 1))])
        .unwrap();
    command_at(&store, &[forget("new.test")], NOW).unwrap();
    let deadline = |name: &str| {
        let row = quarantine(&store)
            .into_iter()
            .find(|row| row.apex == apex(name))
            .unwrap();
        (row.until.value(), row.max_expire)
    };
    assert_eq!(deadline("lab.test"), (NOW + 7_200, Some(7_200)));
    assert_eq!(
        deadline("new.test"),
        (NOW + i64::from(EXPIRE), Some(EXPIRE))
    );
    // The row of lab.test still holds no EXPIRE, as a raise keeps it.
    let lab = store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == apex("lab.test"))
        .unwrap();
    assert_eq!(lab.max_expire, None);
    command_at(&store, &[reset("lab.test")], NOW + 1).unwrap();
    assert_eq!(deadline("lab.test"), (NOW + 7_201, Some(7_200)));
}

/// `accept` and `raise` keep the largest EXPIRE that the row served: a write that carries another,
/// larger or smaller, is refused, the no-op `accept` included, and the row keeps its EXPIRE. The
/// controls: the stored EXPIRE is taken, and so is no EXPIRE, which keeps it. A stated EXPIRE goes
/// into the quarantine row alone.
#[test]
fn accept_and_raise_keep_the_largest_expire() {
    let (_dir, store) = store();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 5, 5))])
        .unwrap();
    let accept = |serial: u32, max_expire: Option<u32>| WitnessWrite::Accept {
        row: expiring(served("home.arpa", 5, serial), max_expire),
        head: FreezeHead::NotFrozen,
        stated_expire: Some(60),
    };
    let raise = |serial: u32, max_expire: Option<u32>| WitnessWrite::Raise {
        row: expiring(
            WitnessRow {
                digest: None,
                ..served("home.arpa", 5, serial)
            },
            max_expire,
        ),
        head: FreezeHead::NotFrozen,
        stated_expire: Some(60),
        stated_old: None,
    };
    for write in [
        accept(5, Some(u32::MAX)),
        accept(6, Some(EXPIRE + 1)),
        raise(6, Some(EXPIRE - 1)),
    ] {
        match command_at(&store, &[write], NOW) {
            Err(StoreError::WitnessRefused { problem, .. }) => {
                assert!(problem.contains("keep the largest EXPIRE"), "{problem}");
            }
            other => panic!("not refused: {other:?}"),
        }
    }
    assert_eq!(home(&store).max_expire, Some(EXPIRE));
    assert_eq!(quarantine(&store), []);

    command_at(&store, &[raise(6, Some(EXPIRE))], NOW).unwrap();
    command_at(&store, &[accept(7, None)], NOW).unwrap();
    assert_eq!(
        (home(&store).serial.value(), home(&store).max_expire),
        (7, Some(EXPIRE))
    );
    let read = quarantine(&store);
    assert_eq!(
        (read[0].until.value(), read[0].max_expire),
        (NOW + i64::from(EXPIRE), Some(EXPIRE))
    );
}

/// An `accept` or a `raise` of a row that holds no EXPIRE, with no stated EXPIRE, is refused: the
/// deadline needs one, and the fallback of 2^32 - 1 is for a reset of an older row alone. That
/// holds for a new row, and for a row from before migration 3. The control: the same writes with a
/// stated EXPIRE are taken.
#[test]
fn a_row_with_no_expire_needs_a_stated_one() {
    let (_dir, store) = store();
    store
        .write_row_as_is(&expiring(served("old.test", 1, 5), None))
        .unwrap();
    let writes = |stated_expire: Option<u32>| {
        [
            WitnessWrite::Accept {
                row: expiring(served("new.test", 9, 9), None),
                head: FreezeHead::NotFrozen,
                stated_expire,
            },
            WitnessWrite::Raise {
                row: expiring(
                    WitnessRow {
                        digest: None,
                        ..served("lab.test", 3, 3)
                    },
                    None,
                ),
                head: FreezeHead::NotFrozen,
                stated_expire,
                stated_old: None,
            },
            WitnessWrite::Raise {
                row: expiring(
                    WitnessRow {
                        digest: None,
                        ..served("old.test", 1, 6)
                    },
                    None,
                ),
                head: FreezeHead::NotFrozen,
                stated_expire,
                stated_old: None,
            },
        ]
    };
    for write in writes(None) {
        match command_at(&store, std::slice::from_ref(&write), NOW) {
            Err(StoreError::WitnessRefused { problem, .. }) => {
                assert!(problem.contains("states the largest EXPIRE"), "{problem}");
            }
            other => panic!("not refused: {other:?}"),
        }
    }
    assert_eq!(quarantine(&store), []);
    for write in writes(Some(3_600)) {
        command_at(&store, &[write], NOW).unwrap();
    }
    let read = quarantine(&store);
    assert_eq!(read.len(), 3);
    assert!(
        read.iter()
            .all(|row| row.until == UnixSeconds::new(NOW + 3_600)),
        "{read:?}"
    );
}

/// Fill the quarantine of the witness of `dir` by hand with `rows` rows of the apexes `z000001.`
/// on, each with the deadline `until`.
fn fill_quarantine(dir: &tempfile::TempDir, rows: usize, until: i64) {
    by_hand(dir)
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             INSERT INTO quarantine (apex, name, until, max_expire, command)
             SELECT CAST(x'07' || CAST(printf('z%06d', i) AS BLOB) || x'00' AS BLOB),
               printf('z%06d.', i), ?2, NULL, zeroblob(16) FROM n",
            params![i64::try_from(rows).unwrap(), until],
        )
        .unwrap();
}

/// A full quarantine refuses a command that needs a new quarantine row, at step 2 and at the read
/// of its intent before step 1, with a message that names the limit, and the witness row stays. The
/// controls: an apex whose quarantine row stands takes the command, and so does a new apex once a
/// row has passed its deadline, which neither the intent nor step 2 counts. The read of the intent
/// keeps its prune of the passed row nowhere.
#[test]
fn a_full_quarantine_refuses_a_new_quarantine_row() {
    let (dir, store) = store();
    store
        .record(&[
            WitnessWrite::Serve(served("home.arpa", 5, 5)),
            WitnessWrite::Serve(served("home.arpa", 5, 6)),
            WitnessWrite::Serve(served("z000001", 1, 1)),
            WitnessWrite::Serve(served("z000001", 1, 2)),
        ])
        .unwrap();
    fill_quarantine(&dir, MAX_QUARANTINE_ROWS, NOW + 1_000);
    for result in [
        store
            .intent_of(
                WitnessCommandKind::Reset,
                &[reset("home.arpa")],
                UnixSeconds::new(NOW),
            )
            .map(|_| [0; 16]),
        command_at(&store, &[reset("home.arpa")], NOW),
    ] {
        match result {
            Err(error @ StoreError::QuarantineFull { .. }) => {
                assert_eq!(
                    error.to_string(),
                    "the quarantine of the serial witness holds 100000 apexes, its limit, so \
                     home.arpa. cannot get the deadline of a new history, and the command writes \
                     nothing. A quarantine row of an apex that no zone served since its command \
                     goes once its deadline passes"
                );
            }
            other => panic!("not full: {other:?}"),
        }
    }
    assert_eq!(home(&store).first, 5, "the witness row stays");

    command_at(&store, &[reset("z000001")], NOW).unwrap();
    store
        .lock()
        .execute(
            "UPDATE quarantine SET until = ?1 WHERE apex = ?2",
            params![NOW, apex("z000002")],
        )
        .unwrap();
    store
        .intent_of(
            WitnessCommandKind::Reset,
            &[reset("home.arpa")],
            UnixSeconds::new(NOW),
        )
        .unwrap();
    assert_eq!(quarantine(&store).len(), MAX_QUARANTINE_ROWS, "rolled back");
    command_at(&store, &[reset("home.arpa")], NOW).unwrap();
    let read = store.read_all().unwrap();
    assert_eq!(read.quarantine.len(), MAX_QUARANTINE_ROWS);
    assert!(
        read.quarantine
            .iter()
            .any(|row| row.apex == apex("home.arpa"))
    );
    assert!(
        !read
            .quarantine
            .iter()
            .any(|row| row.apex == apex("z000002"))
    );
}

/// The prune deletes a quarantine row at or past its deadline and keeps one before it. Each
/// audited command prunes first. The control: a row before its deadline stays through both.
#[test]
fn a_row_past_its_deadline_is_pruned() {
    let (_dir, store) = store();
    let names = ["a.test", "b.test", "c.test", "d.test"];
    for name in names {
        store
            .record(&[WitnessWrite::Serve(expiring(served(name, 1, 1), Some(100)))])
            .unwrap();
        command_at(&store, &[forget(name)], NOW).unwrap();
    }
    let at = |name: &str, until: i64| {
        store
            .lock()
            .execute(
                "UPDATE quarantine SET until = ?1 WHERE apex = ?2",
                params![until, apex(name)],
            )
            .unwrap();
    };
    at("a.test", NOW - 1);
    at("b.test", NOW);
    at("c.test", NOW + 1);
    at("d.test", NOW + 10);
    assert_eq!(store.prune_quarantine(UnixSeconds::new(NOW)).unwrap(), 2);
    let left = |store: &SerialWitness| -> Vec<Vec<u8>> {
        quarantine(store).into_iter().map(|row| row.apex).collect()
    };
    assert_eq!(left(&store), [apex("c.test"), apex("d.test")]);

    store
        .record(&[WitnessWrite::Serve(served("e.test", 1, 1))])
        .unwrap();
    command_at(&store, &[reset("e.test")], NOW + 1).unwrap();
    assert_eq!(left(&store), [apex("d.test")], "the command pruned first");
}

/// A command that fails before its commit writes neither its witness rows nor its quarantine
/// rows. The control: the same command again writes both.
#[test]
fn a_failed_command_writes_neither_its_rows_nor_its_quarantine() {
    let (_dir, store) = store();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 5, 5))])
        .unwrap();
    store.fail_next_write();
    let failed = command_at(&store, &[forget("home.arpa")], NOW);
    assert!(
        matches!(&failed, Err(StoreError::Failed { problem, .. }) if problem.contains("seam")),
        "{failed:?}"
    );
    let read = store.read_all().unwrap();
    assert_eq!((read.rows.len(), read.quarantine.len()), (1, 0));
    command_at(&store, &[forget("home.arpa")], NOW).unwrap();
    let read = store.read_all().unwrap();
    assert_eq!((read.rows.len(), read.quarantine.len()), (0, 1));
}

/// The preflight of a merge counts the witness rows alone: a reset of an apex with no zone frees
/// its place for a merge at once, though its quarantine row stays. The control: the same
/// merge before the reset is refused.
#[test]
fn a_reset_with_no_zone_frees_a_place_for_a_merge() {
    if !crate::witness::tests::alone(
        "witness::quarantine::tests::a_reset_with_no_zone_frees_a_place_for_a_merge",
    ) {
        return;
    }
    let (_dir, store) = store();
    let full: Vec<WitnessWrite> = (0..MAX_WITNESS_ROWS)
        .map(|at| WitnessWrite::Serve(served(&format!("h{at}.test"), 1, 1)))
        .collect();
    store.record(&full).unwrap();
    let ledger_dir = tempfile::tempdir().unwrap();
    let ledger = crate::state_file::testing::control(ledger_dir.path()).unwrap();
    let copy_dir = tempfile::tempdir().unwrap();
    let copy = crate::state_file::testing::witness(copy_dir.path()).unwrap();
    copy.record(&[WitnessWrite::Serve(served("new.test", 1, 1))])
        .unwrap();
    match store.merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW)) {
        Err(StoreError::WitnessFull { rows, .. }) => {
            assert_eq!(rows, MAX_WITNESS_ROWS + 1);
        }
        other => panic!("not full: {other:?}"),
    }
    command_at(&store, &[forget("h8.test")], NOW).unwrap();
    store
        .merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .unwrap();
    let read = store.read_all().unwrap();
    assert_eq!(read.rows.len(), MAX_WITNESS_ROWS);
    assert_eq!(read.quarantine.len(), 1);
}

/// The prune keeps a row whose witness row stands after its deadline, also once the served serial
/// moved on: a secondary that refreshed while the served serial was behind its own still holds its
/// copy. It deletes a row past its deadline whose apex has no witness row. The controls: before the
/// deadline both stay, and a later prune keeps the first row still.
#[test]
fn the_prune_keeps_a_row_while_a_witness_row_stands() {
    let (_dir, store) = store();
    for name in ["kept.test", "gone.test"] {
        for serial in [0, 3] {
            store
                .record(&[WitnessWrite::Serve(expiring(
                    served(name, 0, serial),
                    Some(100),
                ))])
                .unwrap();
        }
    }
    command_at(&store, &[reset("kept.test")], NOW).unwrap();
    command_at(&store, &[forget("gone.test")], NOW).unwrap();
    store
        .record(&[WitnessWrite::Serve(expiring(
            served("kept.test", 3, 5),
            Some(100),
        ))])
        .unwrap();
    let left = |store: &SerialWitness| -> Vec<Vec<u8>> {
        quarantine(store).into_iter().map(|row| row.apex).collect()
    };
    assert_eq!(
        store.prune_quarantine(UnixSeconds::new(NOW + 99)).unwrap(),
        0,
        "before the deadline"
    );
    assert_eq!(left(&store).len(), 2);
    assert_eq!(
        store.prune_quarantine(UnixSeconds::new(NOW + 100)).unwrap(),
        1
    );
    assert_eq!(left(&store), [apex("kept.test")]);
    assert_eq!(
        store
            .prune_quarantine(UnixSeconds::new(NOW + 1_000_000))
            .unwrap(),
        0
    );
    assert_eq!(left(&store), [apex("kept.test")]);
}

/// A row that the prune keeps counts against the limit of the quarantine: a quarantine full of
/// rows past their deadline whose apexes hold witness rows refuses a new row.
/// The control: the same rows with no witness rows go, and the command lands.
#[test]
fn a_kept_row_counts_against_the_limit() {
    for kept in [true, false] {
        let (dir, store) = store();
        for serial in [5, 6] {
            store
                .record(&[WitnessWrite::Serve(served("home.arpa", 5, serial))])
                .unwrap();
        }
        fill_quarantine(&dir, MAX_QUARANTINE_ROWS, NOW - 1);
        // The last row waits for its deadline, so the witness, which holds home.arpa, has room
        // for the apexes of all the others.
        store
            .lock()
            .execute(
                "UPDATE quarantine SET until = ?1 WHERE apex = ?2",
                params![NOW + 1_000, apex("z100000")],
            )
            .unwrap();
        if kept {
            // By hand: the authorizer of the part takes no table of a statement of its own.
            by_hand(&dir)
                .execute(
                    "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                     INSERT INTO witness (apex, name, first, serial, digest, digest_version,
                       state, zone_id, served_at)
                     SELECT CAST(x'07' || CAST(printf('z%06d', i) AS BLOB) || x'00' AS BLOB),
                       printf('z%06d.', i), 1, 1, zeroblob(32), 1, 'served', NULL, 0 FROM n",
                    params![i64::try_from(MAX_WITNESS_ROWS - 1).unwrap()],
                )
                .unwrap();
        }
        let result = command_at(&store, &[reset("home.arpa")], NOW);
        match kept {
            true => assert!(
                matches!(result, Err(StoreError::QuarantineFull { .. })),
                "{result:?}"
            ),
            false => {
                result.unwrap();
                assert_eq!(quarantine(&store).len(), 2);
            }
        }
    }
}

/// Serve `name` at `first`, then at `serial`.
fn serve_to(store: &SerialWitness, name: &str, first: u32, serial: u32) {
    store
        .record(&[WitnessWrite::Serve(served(name, first, first))])
        .unwrap();
    if serial != first {
        store
            .record(&[WitnessWrite::Serve(served(name, first, serial))])
            .unwrap();
    }
}

/// `raise` of `name` at `serial`, with no digest.
fn raise(name: &str, first: u32, serial: u32) -> WitnessWrite {
    WitnessWrite::Raise {
        row: expiring(
            WitnessRow {
                digest: None,
                ..served(name, first, serial)
            },
            None,
        ),
        head: FreezeHead::NotFrozen,
        stated_expire: Some(60),
        stated_old: None,
    }
}

/// The old serials of the quarantine row of `name`.
fn old_of(store: &SerialWitness, name: &str) -> Option<OldSerials> {
    quarantine(store)
        .into_iter()
        .find(|row| row.apex == apex(name))
        .map(|row| row.old)
}

/// Whether `name` is in the table `uncovered`.
fn uncovered(store: &SerialWitness, name: &str) -> bool {
    store
        .lock()
        .query_row(
            "SELECT COUNT(*) FROM uncovered WHERE apex = ?1",
            params![apex(name)],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
        == 1
}

/// A reset of a covered row takes its first and its last serial with the arc that stands, the
/// shortest arc that holds both, with a zone and with none. The control: the
/// first reset, with no arc standing, writes the first and the last serial of the row alone.
#[test]
fn a_reset_of_a_covered_row_takes_its_serials_with_the_arc_that_stands() {
    let (_dir, store) = store();
    serve_to(&store, "home.arpa", 100, 200);
    command_at(&store, &[reset("home.arpa")], NOW).unwrap();
    assert_eq!(
        old_of(&store, "home.arpa"),
        Some(OldSerials::new(Serial::new(100), Serial::new(200)))
    );
    serve_to(&store, "home.arpa", 200, 300);
    command_at(&store, &[reset("home.arpa")], NOW).unwrap();
    assert_eq!(
        old_of(&store, "home.arpa"),
        Some(OldSerials::new(Serial::new(100), Serial::new(300))),
        "the second reset holds both histories"
    );
    serve_to(&store, "home.arpa", 300, 400);
    command_at(&store, &[forget("home.arpa")], NOW).unwrap();
    assert_eq!(
        old_of(&store, "home.arpa"),
        Some(OldSerials::new(Serial::new(100), Serial::new(400)))
    );
    assert!(!uncovered(&store, "home.arpa"));
}

/// A reset of a row that is not covered writes every serial: a row of the table `uncovered`, and a
/// fenced row. Each reset takes its apex out of `uncovered`. The control: the same row, covered and
/// served, writes its own serials.
#[test]
fn a_reset_of_a_row_that_is_not_covered_writes_every_serial() {
    let (_dir, store) = store();
    for name in ["kept.test", "open.test", "fenced.test"] {
        serve_to(&store, name, 10, 20);
    }
    store
        .lock()
        .execute(
            "INSERT INTO uncovered (apex) VALUES (?1)",
            params![apex("open.test")],
        )
        .unwrap();
    store
        .lock()
        .execute(
            "UPDATE witness SET state = 'fenced' WHERE apex = ?1",
            params![apex("fenced.test")],
        )
        .unwrap();
    for name in ["kept.test", "open.test", "fenced.test"] {
        command_at(&store, &[reset(name)], NOW).unwrap();
    }
    assert_eq!(
        old_of(&store, "kept.test"),
        Some(OldSerials::new(Serial::new(10), Serial::new(20)))
    );
    assert_eq!(old_of(&store, "open.test"), Some(OldSerials::EVERY));
    assert_eq!(old_of(&store, "fenced.test"), Some(OldSerials::EVERY));
    assert!(
        !uncovered(&store, "open.test"),
        "the quarantine row covers it now"
    );
    assert_eq!(
        store
            .read_all()
            .unwrap()
            .rows
            .iter()
            .find(|row| row.apex == apex("fenced.test"))
            .map(|row| row.state),
        Some(WitnessState::Served)
    );
}

/// `accept` and `raise` write every serial in place of the arc that stands, because they lift a
/// fence or a lost history. The control: the arc that stood was a short one.
/// Break: `accept` takes its arc with the one that stands, and keeps a short arc.
#[test]
fn accept_and_raise_write_every_serial() {
    let (_dir, store) = store();
    for name in ["a.test", "r.test"] {
        serve_to(&store, name, 10, 20);
        command_at(&store, &[reset(name)], NOW).unwrap();
        assert_eq!(
            old_of(&store, name),
            Some(OldSerials::new(Serial::new(10), Serial::new(20)))
        );
    }
    let accept = WitnessWrite::Accept {
        row: served("a.test", 20, 30),
        head: FreezeHead::NotFrozen,
        stated_expire: None,
    };
    command_at(&store, &[accept], NOW).unwrap();
    command_at(&store, &[raise("r.test", 20, 40)], NOW).unwrap();
    assert_eq!(old_of(&store, "a.test"), Some(OldSerials::EVERY));
    assert_eq!(old_of(&store, "r.test"), Some(OldSerials::EVERY));
}

/// `raise` of `name` at `serial`, with no digest, stating `stated_old`.
fn raise_stating(
    name: &str,
    first: u32,
    serial: u32,
    stated_old: Option<OldSerials>,
) -> WitnessWrite {
    match raise(name, first, serial) {
        WitnessWrite::Raise {
            row,
            head,
            stated_expire,
            ..
        } => WitnessWrite::Raise {
            row,
            head,
            stated_expire,
            stated_old,
        },
        other => other,
    }
}

/// A statement of `raise` writes its own arc in place of the arc that stands, which every serial
/// held, also for a new row. The control: with no statement, every serial.
/// Break: ignore the statement, and both rows hold every serial.
#[test]
fn a_statement_of_raise_writes_its_arc() {
    let (_dir, store) = store();
    serve_to(&store, "s.test", 10, 20);
    command_at(&store, &[raise("s.test", 10, 30)], NOW).unwrap();
    assert_eq!(old_of(&store, "s.test"), Some(OldSerials::EVERY));
    command_at(
        &store,
        &[raise_stating(
            "s.test",
            10,
            40,
            Some(OldSerials::new(Serial::new(15), Serial::new(40))),
        )],
        NOW,
    )
    .unwrap();
    assert_eq!(
        old_of(&store, "s.test"),
        Some(OldSerials::new(Serial::new(15), Serial::new(40)))
    );
    command_at(
        &store,
        &[raise_stating(
            "new.test",
            7,
            7,
            Some(OldSerials::new(Serial::new(1), Serial::new(5))),
        )],
        NOW,
    )
    .unwrap();
    assert_eq!(
        old_of(&store, "new.test"),
        Some(OldSerials::new(Serial::new(1), Serial::new(5)))
    );
}

/// A statement that leaves out an end of a standing arc that some serial passes is refused: that
/// arc is known, and a statement never drops a serial of it. The controls: one that holds both ends
/// lands, and over a standing arc of every serial any passable statement lands. Break: drop the
/// check of the standing arc, and the first statement lands.
#[test]
fn a_statement_holds_the_ends_of_a_known_standing_arc() {
    let (_dir, store) = store();
    serve_to(&store, "s.test", 10, 20);
    command_at(&store, &[reset("s.test")], NOW).unwrap();
    assert_eq!(
        old_of(&store, "s.test"),
        Some(OldSerials::new(Serial::new(10), Serial::new(20)))
    );
    match command_at(
        &store,
        &[raise_stating(
            "s.test",
            20,
            40,
            Some(OldSerials::new(Serial::new(15), Serial::new(40))),
        )],
        NOW,
    ) {
        Err(StoreError::WitnessRefused { problem, .. }) => {
            assert!(problem.contains("leave out an end"), "{problem}");
        }
        other => panic!("not refused: {other:?}"),
    }
    assert_eq!(
        old_of(&store, "s.test"),
        Some(OldSerials::new(Serial::new(10), Serial::new(20)))
    );
    command_at(
        &store,
        &[raise_stating(
            "s.test",
            20,
            40,
            Some(OldSerials::new(Serial::new(5), Serial::new(40))),
        )],
        NOW,
    )
    .unwrap();
    assert_eq!(
        old_of(&store, "s.test"),
        Some(OldSerials::new(Serial::new(5), Serial::new(40)))
    );

    serve_to(&store, "e.test", 10, 20);
    command_at(&store, &[raise("e.test", 10, 30)], NOW).unwrap();
    command_at(
        &store,
        &[raise_stating(
            "e.test",
            10,
            40,
            Some(OldSerials::new(Serial::new(25), Serial::new(40))),
        )],
        NOW,
    )
    .unwrap();
    assert_eq!(
        old_of(&store, "e.test"),
        Some(OldSerials::new(Serial::new(25), Serial::new(40)))
    );
}

/// A statement of `raise` that spans 2^31 - 1 steps or more is refused, because no serial is ahead
/// of it, and so is one that does not hold the last serial of the row before it.
/// Neither writes anything. The controls: 2^31 - 2 steps, and an arc that holds that serial.
#[test]
fn a_statement_of_raise_holds_the_last_serial_and_can_be_passed() {
    let (_dir, store) = store();
    serve_to(&store, "home.arpa", 10, 20);
    let refused = |stated: OldSerials| match command_at(
        &store,
        &[raise_stating("home.arpa", 10, 30, Some(stated))],
        NOW,
    ) {
        Err(StoreError::WitnessRefused { kind, problem, .. }) => {
            assert_eq!(kind, "raise");
            problem
        }
        other => panic!("{stated:?} not refused: {other:?}"),
    };
    let half = 1_u32 << 31;
    for span in [half - 1, half, u32::MAX] {
        let problem = refused(OldSerials::new(
            Serial::new(20),
            Serial::new(20_u32.wrapping_add(span)),
        ));
        assert!(problem.contains("no serial is ahead"), "{problem}");
    }
    let problem = refused(OldSerials::new(Serial::new(21), Serial::new(25)));
    assert!(problem.contains("last serial of the row"), "{problem}");
    assert_eq!(quarantine(&store), [], "nothing written");
    assert_eq!(home(&store).serial, 20);

    command_at(
        &store,
        &[raise_stating(
            "home.arpa",
            10,
            30,
            Some(OldSerials::new(
                Serial::new(20),
                Serial::new(20 + (half - 2)),
            )),
        )],
        NOW,
    )
    .unwrap();
    assert_eq!(
        old_of(&store, "home.arpa"),
        Some(OldSerials::new(
            Serial::new(20),
            Serial::new(20 + (half - 2))
        ))
    );
}
