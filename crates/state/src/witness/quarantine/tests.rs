use rusqlite::params;

use super::*;
use crate::witness::tests::{EXPIRE, apex, by_hand, served, store};
use crate::witness::{SerialWitness, WitnessRow, WitnessWrite};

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
        served_at: 1_800_000_000,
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
                until: 20,
                max_expire: None,
                command: [7; 16],
            },
            QuarantineRow {
                apex: apex("home.arpa"),
                until: 10,
                max_expire: Some(EXPIRE),
                command: [7; 16],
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
