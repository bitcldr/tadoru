use rusqlite::params;

use super::*;

const HALF: u32 = 1 << 31;

fn store() -> (tempfile::TempDir, SerialWitness) {
    let dir = tempfile::tempdir().unwrap();
    let (store, opened) = SerialWitness::open(dir.path()).unwrap();
    assert_eq!(opened, WitnessOpened::New);
    (dir, store)
}

/// The lowercased wire form of `text`, such as `home.arpa`.
fn apex(text: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in text.split('.').filter(|label| !label.is_empty()) {
        wire.push(u8::try_from(label.len()).unwrap());
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

/// A row of `name` with F `first`, W `serial`, the digest of 32 octets `digest` of version 1,
/// and `state`.
fn row(name: &str, first: u32, serial: u32, digest: u8, state: WitnessState) -> WitnessRow {
    WitnessRow {
        apex: apex(name),
        first,
        serial,
        digest: Some([digest; 32]),
        digest_version: 1,
        state,
        zone_id: Some(String::from("home-arpa")),
        served_at: 1_791_374_400,
    }
}

fn served(name: &str, first: u32, serial: u32) -> WitnessRow {
    row(name, first, serial, 1, WitnessState::Served)
}

/// A connection of its own to the file of `dir`, as a hand edit would use.
fn by_hand(dir: &tempfile::TempDir) -> Connection {
    Connection::open(dir.path().join(FILE)).unwrap()
}

/// Put `row` into the file of `dir` by hand, with the text `name` in its column of that name.
fn put(dir: &tempfile::TempDir, row: &WitnessRow, name: &str) {
    by_hand(dir)
        .execute(
            &format!("INSERT INTO witness ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"),
            params![
                row.apex,
                name,
                row.first,
                row.serial,
                row.digest.as_ref().map(<[u8; 32]>::as_slice),
                row.digest_version,
                match row.state {
                    WitnessState::Served => "served",
                    WitnessState::Fenced => "fenced",
                },
                row.zone_id,
                row.served_at,
            ],
        )
        .unwrap();
}

/// The rows of `store`, with no row past the bound.
fn rows(store: &SerialWitness) -> Vec<WitnessRow> {
    let read = store.read_all().unwrap();
    assert_eq!(read.past_bound, []);
    read.rows
}

/// A file opened again is `Existing`, and gives the same rows, each column read back, the same
/// lineage and the same time it was made, and no lost history. The control: another file is
/// `New` and gets another lineage.
#[test]
fn a_reopened_file_gives_the_same_rows_and_the_same_lineage() {
    let (dir, store) = store();
    let file = store.file().unwrap();
    assert_eq!(file.history_lost, None);
    // The order of the apex in wire form: `\x03lab` before `\x04home`.
    let written = [
        WitnessRow {
            digest: None,
            digest_version: 0,
            zone_id: None,
            ..row("lab.test", u32::MAX, 4, 1, WitnessState::Fenced)
        },
        served("home.arpa", 7, 7 + HALF - 1),
    ];
    for row in &written {
        put(&dir, row, "a name for a person");
    }
    assert_eq!(rows(&store), written);
    drop(store);

    let (again, opened) = SerialWitness::open(dir.path()).unwrap();
    assert_eq!(opened, WitnessOpened::Existing);
    assert_eq!(rows(&again), written);
    assert_eq!(again.file().unwrap(), file);
    let (_other_dir, other) = self::store();
    assert_ne!(other.file().unwrap().lineage, file.lineage);
}

/// An empty file, a database with no schema and no file at all are each a store that the open
/// makes, `New`, with its store row. The caller tells a first start from a loss by its own mark.
#[test]
fn an_empty_file_opens_as_a_new_store() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(FILE), b"").unwrap();
    let (store, opened) = SerialWitness::open(dir.path()).unwrap();
    assert_eq!(opened, WitnessOpened::New);
    assert_eq!(store.file().unwrap().history_lost, None);

    let other = tempfile::tempdir().unwrap();
    Connection::open(other.path().join(FILE))
        .unwrap()
        .execute_batch("CREATE TABLE unrelated (one INTEGER)")
        .unwrap();
    assert_eq!(
        SerialWitness::open(other.path()).unwrap().1,
        WitnessOpened::New
    );
}

/// A file that holds its schema and has lost its store row is refused: with rows of the witness,
/// with none, and with a lost history whose mark went with the row. A new store row there would
/// give the file a new lineage and clear the mark.
#[test]
fn a_file_with_its_schema_and_no_store_row_is_refused() {
    type Before = fn(&tempfile::TempDir);
    let cases: [(&str, Before); 3] = [
        ("no rows", |_| {}),
        ("rows", |dir| {
            put(dir, &served("home.arpa", 1, 1), "home.arpa.")
        }),
        ("a lost history", |dir| {
            by_hand(dir)
                .execute("UPDATE store SET history_lost = 50", [])
                .unwrap();
        }),
    ];
    for (what, before) in cases {
        let (dir, store) = store();
        before(&dir);
        drop(store);
        by_hand(&dir).execute("DELETE FROM store", []).unwrap();
        match SerialWitness::open(dir.path()) {
            Err(StoreError::Unreadable { table, problem, .. }) => {
                assert_eq!(table, "store", "{what}");
                assert!(problem.contains("no row"), "{what}: {problem}");
            }
            other => panic!("{what}: not refused: {other:?}"),
        }
    }
}

/// Two rows whose W lies 2^31 or more past their F go in the list of rows past the bound, with
/// their wire apex and both serials, and the good row between them still reads. The apex is read
/// from the key, not from the text of the column `name`. The control: one serial less reads as a
/// good row.
#[test]
fn rows_past_the_bound_read_apart_and_the_good_rows_still_read() {
    let (dir, store) = store();
    put(&dir, &served("a.test", 5, 4 + HALF), "a.test.");
    put(&dir, &served("b.test", 7, 7), "b.test.");
    put(
        &dir,
        &served("c.test", 9, 9 + HALF),
        "not the name of its apex.",
    );
    let read = store.read_all().unwrap();
    assert_eq!(
        read.rows.len(),
        2,
        "the control: a.test is inside the bound"
    );
    by_hand(&dir)
        .execute(
            "UPDATE witness SET serial = ?1 WHERE apex = ?2",
            params![i64::from(5 + HALF), apex("a.test")],
        )
        .unwrap();

    let read = store.read_all().unwrap();
    assert_eq!(read.rows, [served("b.test", 7, 7)]);
    let past = |name: &str, first: u32, serial: u32| PastBoundRow {
        apex: apex(name),
        first,
        serial,
    };
    assert_eq!(
        read.past_bound,
        [past("a.test", 5, 5 + HALF), past("c.test", 9, 9 + HALF)]
    );
}

/// A row whose apex is no lowercased name in wire form fails the read of the whole file, because
/// `HOME.arpa` would hide the row of `home.arpa`. The control: a row whose column `name` names
/// another apex reads, because the read takes the apex from the key alone.
#[test]
fn a_row_whose_apex_is_no_lowercased_name_fails_the_read() {
    let bad = [
        b"\x04HOME\x04arpa\x00".to_vec(),
        b"\x04home\x04arpa".to_vec(),
        b"\x09home\x00".to_vec(),
        b"\x00\x00".to_vec(),
    ];
    for apex in bad {
        let (dir, store) = store();
        let row = WitnessRow {
            apex: apex.clone(),
            ..served("x", 1, 1)
        };
        put(&dir, &row, "home.arpa.");
        match store.read_all() {
            Err(StoreError::Unreadable { table, id, problem }) => {
                assert_eq!((table, id), ("witness", hex(&apex)));
                assert!(problem.contains("wire form"), "{problem}");
            }
            other => panic!("{apex:?} read: {other:?}"),
        }
    }
    let (dir, store) = store();
    put(&dir, &served("home.arpa", 1, 1), "lab.test.");
    assert_eq!(rows(&store), [served("home.arpa", 1, 1)]);
}

/// The tables refuse what no row holds, and STRICT refuses a value of another type. The control:
/// a row in range goes in.
#[test]
fn the_tables_refuse_a_value_out_of_their_range() {
    let (dir, _store) = store();
    let connection = by_hand(&dir);
    let insert =
        |first: i64, serial: &dyn rusqlite::ToSql, digest: &[u8], version: i64, state: &str| {
            connection.execute(
                "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
                   zone_id, served_at) VALUES (?1, 'home.arpa.', ?2, ?3, ?4, ?5, ?6, NULL, 0)",
                params![apex("home.arpa"), first, serial, digest, version, state],
            )
        };
    // What a case breaks, then the first serial, the serial, the digest, the version, the state.
    type Case<'c> = (
        &'c str,
        i64,
        &'c dyn rusqlite::ToSql,
        &'c [u8],
        i64,
        &'c str,
    );
    let cases: [Case<'_>; 6] = [
        (
            "a serial past 32 bits",
            1,
            &(1i64 << 32),
            &[1; 32],
            1,
            "served",
        ),
        ("a first serial below 0", -1, &2i64, &[1; 32], 1, "served"),
        ("a short digest", 1, &2i64, &[1; 31], 1, "served"),
        (
            "a version past 16 bits",
            1,
            &2i64,
            &[1; 32],
            65_536,
            "served",
        ),
        ("an unknown state", 1, &2i64, &[1; 32], 1, "kept"),
        ("a serial of text", 1, &"two", &[1; 32], 1, "served"),
    ];
    for (what, first, serial, digest, version, state) in cases {
        assert!(
            insert(first, serial, digest, version, state).is_err(),
            "{what}"
        );
    }
    assert_eq!(insert(1, &2i64, &[1; 32], 65_535, "served").unwrap(), 1);

    let store_row = |one: i64, lineage: &[u8]| {
        connection.execute(
            "INSERT INTO store (one, made_at, lineage, history_lost) VALUES (?1, 0, ?2, NULL)",
            params![one, lineage],
        )
    };
    assert!(store_row(2, &[1; 16]).is_err(), "a second store row");
    connection.execute("DELETE FROM store", []).unwrap();
    assert!(store_row(1, &[1; 15]).is_err(), "a short lineage");
    assert_eq!(store_row(1, &[1; 16]).unwrap(), 1);
}
