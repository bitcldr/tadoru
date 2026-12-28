use dns_proto::Serial;
use rusqlite::params;

use super::*;

/// A restore with a fixed id that puts the ledger of the archive in place and no key file.
pub(super) const RESTORE: RestoreSigning<'static> = RestoreSigning {
    id: RestoreId::new([0xa7; 16]),
    keeps_ledger: false,
    ran: RanBefore {
        node: RanPointer::Unknown,
        archive: RanPointer::Unknown,
    },
    word: &|_, _| HoldWord::None,
    unproved: &[],
};

const HALF: u32 = 1 << 31;

pub(super) fn store() -> (tempfile::TempDir, SerialWitness) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::witness(dir.path()).unwrap();
    (dir, store)
}

/// The witness zeroes the cells and the pages that a delete frees, as each part of the state file
/// does: ON. Break: open it with the default of SQLite.
// Only a build with debug assertions records the settings of each open.
#[cfg(debug_assertions)]
#[test]
fn the_witness_zeroes_the_cells_that_it_drops() {
    use crate::open::seen::OPENED;
    OPENED.with(|opened| opened.borrow_mut().clear());
    let (_dir, _store) = store();
    let set = OPENED.with(|opened| {
        opened
            .borrow()
            .iter()
            .rev()
            .find(|(name, _, _)| name == "serials")
            .map(|(_, _, secure)| *secure)
    });
    assert_eq!(set, Some(1));
}

/// The lowercased wire form of `text`, such as `home.arpa`.
pub(super) fn apex(text: &str) -> Vec<u8> {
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
pub(super) fn row(
    name: &str,
    first: u32,
    serial: u32,
    digest: u8,
    state: WitnessState,
) -> WitnessRow {
    WitnessRow {
        spent_at: None,
        apex: apex(name),
        first: Serial::new(first),
        serial: Serial::new(serial),
        digest: Some([digest; 32]),
        digest_version: 1,
        state,
        zone_id: Some(String::from("home-arpa")),
        served_at: UnixSeconds::new(1_791_374_400),
        max_expire: Some(EXPIRE),
    }
}

/// The EXPIRE of the SOA that the rows of [`row`] serve: one week.
pub(super) const EXPIRE: u32 = 604_800;

pub(super) fn served(name: &str, first: u32, serial: u32) -> WitnessRow {
    row(name, first, serial, 1, WitnessState::Served)
}

/// A connection of its own to the file of `dir`, as a hand edit would use.
pub(super) fn by_hand(dir: &tempfile::TempDir) -> Connection {
    Connection::open(dir.path().join(sqlite_base::part::FILE)).unwrap()
}

/// Put `row` into the file of `dir` by hand, with the text `name` in its column of that name.
fn put(dir: &tempfile::TempDir, row: &WitnessRow, name: &str) {
    by_hand(dir)
        .execute(
            &format!(
                "INSERT INTO witness ({COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
            ),
            params![
                row.apex,
                name,
                row.first.value(),
                row.serial.value(),
                row.digest.as_ref().map(<[u8; 32]>::as_slice),
                row.digest_version,
                match row.state {
                    WitnessState::Served => "served",
                    WitnessState::Fenced => "fenced",
                },
                row.zone_id,
                row.served_at.value(),
                row.max_expire,
                row.spent_at.map(UnixSeconds::value),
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

/// The problem of a refused write of `kind`, or a panic naming what came instead.
pub(super) fn refusal(result: Result<(), StoreError>, kind: &str) -> String {
    match result {
        Err(StoreError::WitnessRefused {
            kind: refused,
            problem,
            ..
        }) if refused == kind => problem,
        other => panic!("not a refused {kind} write: {other:?}"),
    }
}

/// Set the mark of a lost history by hand.
fn lose_history(dir: &tempfile::TempDir) {
    by_hand(dir)
        .execute("UPDATE store SET history_lost = 50", [])
        .unwrap();
}

/// When the audited commands of these tests run, in seconds since 1970: 2026-10-28.
pub(super) const NOW: i64 = 1_793_188_800;

/// Write `writes` as one audited command of a fresh id, with the intent that the store gives for
/// them, and settle its entry `applied` where the rows landed.
pub(super) fn audited(store: &SerialWitness, writes: &[WitnessWrite]) -> Result<(), StoreError> {
    let kind = writes
        .first()
        .and_then(WitnessWrite::command_kind)
        .unwrap_or(WitnessCommandKind::Reset);
    let intent = store.intent_of(kind, writes, UnixSeconds::new(NOW))?;
    let file = store.file().unwrap();
    let command = AppliedCommand {
        command: new_command_id(),
        kind,
        lineage: file.lineage,
        history_lost: file.history_lost,
        fingerprint: intent.fingerprint(),
    };
    store.record_command(&command, writes, UnixSeconds::new(NOW))?;
    store
        .settle_applied(
            command.command,
            AppliedState::Applied,
            UnixSeconds::new(NOW),
        )
        .unwrap();
    Ok(())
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

    let again = SerialWitness::open(dir.path()).unwrap();
    assert_eq!(rows(&again), written);
    assert_eq!(again.file().unwrap(), file);
    let (_other_dir, other) = self::store();
    assert_ne!(other.file().unwrap().lineage, file.lineage);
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
/// from the key, not from the text of the column `name`. A serve over such a row fails with the
/// same apex: it never reads as an absent row. The controls: one serial less reads as a good row,
/// and a reset takes a row past the bound.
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
        first: Serial::new(first),
        serial: Serial::new(serial),
    };
    assert_eq!(
        read.past_bound,
        [past("a.test", 5, 5 + HALF), past("c.test", 9, 9 + HALF)]
    );

    let over = WitnessWrite::Serve(served("c.test", 9, 10 + HALF));
    match store.record(&[over]) {
        Err(StoreError::WitnessPastBound {
            apex: text,
            wire,
            first,
            serial,
        }) => assert_eq!(
            (text.as_str(), wire, first, serial),
            ("c.test.", apex("c.test"), 9, 9 + HALF)
        ),
        other => panic!("a serve over it is not past the bound: {other:?}"),
    }

    // The way out: a reset takes the row, and F becomes W.
    audited(
        &store,
        &[WitnessWrite::Reset {
            apex: apex("c.test"),
        }],
    )
    .unwrap();
    let read = store.read_all().unwrap();
    assert_eq!(read.past_bound, [past("a.test", 5, 5 + HALF)]);
    let reset = read
        .rows
        .iter()
        .find(|row| row.apex == apex("c.test"))
        .unwrap();
    assert_eq!(
        (reset.first.value(), reset.serial.value()),
        (9 + HALF, 9 + HALF)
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

/// A batch with one refused write writes none of its writes, a failed commit through the seam
/// writes none either, a refused batch spends the seam, and the next batch writes. The control: the batch without the refused
/// write writes each of its rows.
#[test]
fn a_batch_is_written_whole_or_not_at_all() {
    let (_dir, store) = store();
    let (a, b) = (served("a.test", 1, 3), served("b.test", 5, 5));
    let batch = [
        WitnessWrite::Serve(served("a.test", 1, 1)),
        WitnessWrite::Serve(b.clone()),
        WitnessWrite::Serve(a.clone()),
    ];
    // The third write moves a row that the first wrote, so each is checked against the batch.
    let back = WitnessWrite::Serve(served("a.test", 1, 2));
    let with_back = [batch[0].clone(), batch[1].clone(), batch[2].clone(), back];
    let problem = refusal(store.record(&with_back), "serve");
    assert!(problem.contains("not ahead"), "{problem}");
    assert_eq!(rows(&store), []);

    store.fail_next_write();
    assert!(matches!(
        store.record(&batch),
        Err(StoreError::Failed { .. })
    ));
    assert_eq!(rows(&store), []);
    // A batch that fails before its commit spends the seam too, so it fails no later batch.
    store.fail_next_write();
    refusal(store.record(&with_back), "serve");

    store.record(&batch).unwrap();
    assert_eq!(rows(&store), [a, b]);
}

/// The seam of a failed read fails the next read alone, and the rows stay on the disk: the read
/// after it gives them. The control: the read before the seam is armed gives them too.
#[test]
fn a_read_that_fails_through_the_seam_fails_once() {
    let (_dir, store) = store();
    let a = served("a.test", 3, 3);
    store.record(&[WitnessWrite::Serve(a.clone())]).unwrap();
    assert_eq!(rows(&store), std::slice::from_ref(&a));
    store.fail_next_read();
    assert!(matches!(store.read_all(), Err(StoreError::Failed { .. })));
    assert_eq!(rows(&store), [a]);
}

/// A serve that goes back, that moves F, that reaches the bound, that lifts a fence or that
/// carries no digest is refused, and the row stays as it was. The controls: a serial ahead, the
/// last serial inside the bound, and a new row each pass.
#[test]
fn a_serve_never_goes_back_moves_its_first_serial_or_passes_the_bound() {
    let (_dir, store) = store();
    let serve = |row: WitnessRow| store.record(&[WitnessWrite::Serve(row)]);
    serve(served("home.arpa", 100, 100)).unwrap();
    serve(served("home.arpa", 100, 110)).unwrap();

    let cases = [
        ("goes back", served("home.arpa", 100, 105), "not ahead"),
        ("behind F", served("home.arpa", 100, 99), "2^31"),
        ("moves F", served("home.arpa", 101, 105), "first serial"),
        ("the bound", served("home.arpa", 100, 100 + HALF), "2^31"),
        (
            "fenced",
            row("home.arpa", 100, 101, 1, WitnessState::Fenced),
            "fenced",
        ),
        (
            "no digest",
            WitnessRow {
                digest: None,
                ..served("home.arpa", 100, 101)
            },
            "digest",
        ),
        (
            "a new row at F",
            served("lab.test", 3, 4),
            "starts its history",
        ),
    ];
    for (what, row, said) in cases {
        let problem = refusal(serve(row), "serve");
        assert!(problem.contains(said), "{what}: {problem}");
    }
    assert_eq!(rows(&store), [served("home.arpa", 100, 110)]);

    serve(served("home.arpa", 100, 111)).unwrap();
    serve(served("home.arpa", 100, 100 + HALF - 1)).unwrap();
    serve(served("lab.test", 3, 3)).unwrap();
    let serials: Vec<u32> = rows(&store).iter().map(|row| row.serial.value()).collect();
    assert_eq!(serials, [3, 100 + HALF - 1]);
}

/// The witness reads the one rule of RFC 1982 in the server, `Serial::is_ahead_of`.
/// By hand at the edges: a serial equal to itself, one step across the wrap in
/// each direction, the last distance that is ahead, and 2^31 apart in each direction, which is no
/// order. Then a seeded sweep, with the edge distances from each seed, against the rule as RFC
/// 1982 section 3.2 words it, and a serve across the wrap with a serve back as its control.
/// Break: compare serials as plain numbers, and the serve across the wrap is refused; or take a
/// distance of 2^31 as ahead, and the edges fail.
#[test]
fn the_witness_reads_the_order_of_rfc_1982() {
    // RFC 1982 section 3.2: i1 < i2 where (i1 < i2 and i2 - i1 < 2^31) or (i1 > i2 and
    // i1 - i2 > 2^31). Here i1 is `old` and i2 is `new`.
    let rfc =
        |new: u32, old: u32| (old < new && new - old < HALF) || (old > new && old - new > HALF);
    let is_ahead = |new: u32, old: u32| Serial::new(new).is_ahead_of(Serial::new(old));
    let edges = [
        (7, 7, false),
        (0, u32::MAX, true),
        (u32::MAX, 0, false),
        (HALF - 1, 0, true),
        (0, HALF - 1, false),
        (HALF, 0, false),
        (0, HALF, false),
        (HALF, 1, true),
        (1, HALF, false),
        (u32::MAX, HALF, true),
        (HALF, u32::MAX, false),
    ];
    for (new, old, ahead) in edges {
        assert_eq!(is_ahead(new, old), ahead, "{new} after {old}");
        assert_eq!(rfc(new, old), ahead, "{new} after {old}, by the words");
    }
    let mut seed: u32 = 0x2545_f491;
    for _ in 0..20_000 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let old = seed;
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        for new in [seed, old, old.wrapping_add(1), old.wrapping_add(HALF - 1)]
            .into_iter()
            .chain([
                old.wrapping_add(HALF),
                old.wrapping_add(HALF + 1),
                old.wrapping_sub(1),
            ])
        {
            assert_eq!(is_ahead(new, old), rfc(new, old), "{new} after {old}");
        }
    }

    let (_dir, store) = store();
    let serve = |row: WitnessRow| store.record(&[WitnessWrite::Serve(row)]);
    serve(served("wrap.test", u32::MAX - 1, u32::MAX - 1)).unwrap();
    serve(served("wrap.test", u32::MAX - 1, u32::MAX)).unwrap();
    serve(served("wrap.test", u32::MAX - 1, 0)).unwrap();
    let problem = refusal(serve(served("wrap.test", u32::MAX - 1, u32::MAX)), "serve");
    assert!(problem.contains("not ahead"), "{problem}");
    assert_eq!(rows(&store), [served("wrap.test", u32::MAX - 1, 0)]);
}

/// At the serial served, a serve passes only with the same digest of the same version. The
/// control: the same digest and version pass, and write nothing.
#[test]
fn a_serve_at_the_served_serial_needs_the_same_digest_of_the_same_version() {
    let (_dir, store) = store();
    let serve = |row: WitnessRow| store.record(&[WitnessWrite::Serve(row)]);
    serve(served("home.arpa", 7, 7)).unwrap();
    let other = row("home.arpa", 7, 7, 2, WitnessState::Served);
    let version = WitnessRow {
        digest_version: 2,
        ..served("home.arpa", 7, 7)
    };
    for changed in [other, version] {
        let problem = refusal(serve(changed), "serve");
        assert!(problem.contains("other records"), "{problem}");
    }
    // The same digest and version pass, and change nothing: the time and the zone of the row
    // stay as the first serve wrote them.
    let again = WitnessRow {
        zone_id: Some(String::from("another-id")),
        served_at: UnixSeconds::new(1_800_000_000),
        ..served("home.arpa", 7, 7)
    };
    serve(again).unwrap();
    assert_eq!(rows(&store), [served("home.arpa", 7, 7)]);
}

/// In a store with a lost history, no serve seeds a row, and each row that an import adds or
/// changes comes in fenced. The control: the same writes in a store with its history pass, and an
/// import that changes nothing passes in the lost store.
#[test]
fn a_store_with_a_lost_history_seeds_no_row_and_fences_each_import() {
    for lost in [false, true] {
        let (dir, store) = store();
        store
            .record(&[WitnessWrite::Serve(served("home.arpa", 1, 1))])
            .unwrap();
        if lost {
            lose_history(&dir);
            assert_eq!(
                store.file().unwrap().history_lost,
                Some(UnixSeconds::new(50))
            );
        }
        let writes = [
            WitnessWrite::Serve(served("new.test", 1, 1)),
            WitnessWrite::Import(served("lab.test", 4, 9)),
            WitnessWrite::Import(served("home.arpa", 1, 2)),
        ];
        for write in writes {
            let kind = write.kind();
            let result = store.record(&[write]);
            match lost {
                false => result.unwrap(),
                true => {
                    let problem = refusal(result, kind);
                    assert!(problem.contains("history"), "{problem}");
                }
            }
        }
        let unchanged = WitnessWrite::Import(served("home.arpa", 1, if lost { 1 } else { 2 }));
        store.record(&[unchanged]).unwrap();
        if lost {
            let fenced = row("lab.test", 4, 9, 1, WitnessState::Fenced);
            store
                .record(&[WitnessWrite::Import(fenced.clone())])
                .unwrap();
            assert_eq!(rows(&store), [fenced, served("home.arpa", 1, 1)]);
        }
    }
}

/// A batch that adds a row past the limit is refused, by a serve, an import, an accept and a raise,
/// and writes nothing. The controls: a serve of an apex that has a row passes at the limit, and a reset that
/// drops a row makes a place.
#[test]
fn each_way_in_past_the_limit_is_refused() {
    if !crate::witness::tests::alone("witness::tests::each_way_in_past_the_limit_is_refused") {
        return;
    }
    let (_dir, store) = store();
    let full: Vec<WitnessWrite> = (0..MAX_WITNESS_ROWS)
        .map(|at| WitnessWrite::Serve(served(&format!("h{at}.test"), 1, 1)))
        .collect();
    store.record(&full).unwrap();

    let ways = [
        WitnessWrite::Serve(served("new.test", 1, 1)),
        WitnessWrite::Import(served("new.test", 1, 1)),
    ];
    for way in ways {
        let full = match store.record(&[way]) {
            Err(StoreError::WitnessFull { rows, limit }) => (rows, limit),
            other => panic!("not full: {other:?}"),
        };
        assert_eq!(full, (MAX_WITNESS_ROWS + 1, MAX_WITNESS_ROWS));
    }
    let audited_ways = [
        WitnessWrite::Accept {
            row: WitnessRow {
                max_expire: None,
                ..served("new.test", 1, 1)
            },
            head: FreezeHead::NotFrozen,
            stated_expire: Some(EXPIRE),
        },
        WitnessWrite::Raise {
            row: WitnessRow {
                digest: None,
                max_expire: None,
                ..served("new.test", 1, 1)
            },
            head: FreezeHead::NotFrozen,
            stated_expire: Some(EXPIRE),
            stated_old: None,
        },
    ];
    for way in audited_ways {
        match audited(&store, &[way]) {
            Err(StoreError::WitnessFull { rows, .. }) => assert_eq!(rows, MAX_WITNESS_ROWS + 1),
            other => panic!("not full: {other:?}"),
        }
    }
    store
        .record(&[WitnessWrite::Serve(served("h7.test", 1, 2))])
        .unwrap();
    // A reset of an apex with no zone deletes its witness row, and its place goes with it at once,
    // though its quarantine row stays: the two tables have limits of their own.
    audited(
        &store,
        &[WitnessWrite::Forget {
            apex: apex("h8.test"),
        }],
    )
    .unwrap();
    assert_eq!(rows(&store).len(), MAX_WITNESS_ROWS - 1);
    let read = store.read_all().unwrap();
    assert_eq!(read.quarantine.len(), 1);
    assert_eq!(read.quarantine[0].apex, apex("h8.test"));
    store
        .record(&[WitnessWrite::Serve(served("new.test", 1, 1))])
        .unwrap();
    assert_eq!(rows(&store).len(), MAX_WITNESS_ROWS);
    // The place is taken again, so the next new apex is refused.
    match store.record(&[WitnessWrite::Serve(served("h8.test", 1, 1))]) {
        Err(StoreError::WitnessFull { rows, .. }) => assert_eq!(rows, MAX_WITNESS_ROWS + 1),
        other => panic!("not full: {other:?}"),
    }
}

/// A write of an apex that is no lowercased name in wire form is refused, and the text of each
/// apex keeps its root dot. The control: the lowercased form passes, with its text as its name.
#[test]
fn an_apex_is_a_lowercased_name_in_wire_form() {
    let (dir, store) = store();
    let bad = [
        b"\x04Home\x04arpa\x00".to_vec(),
        b"\x04home\x04arpa".to_vec(),
        b"\x09home\x00".to_vec(),
        Vec::new(),
    ];
    for apex in bad {
        let write = WitnessWrite::Serve(WitnessRow {
            apex,
            ..served("home.arpa", 1, 1)
        });
        let problem = refusal(store.record(&[write]), "serve");
        assert!(problem.contains("wire form"), "{problem}");
    }
    assert_eq!(apex_text(&apex("home.arpa")).unwrap(), "home.arpa.");
    assert_eq!(apex_text(b"\x00").unwrap(), ".");
    assert_eq!(apex_text(b"\x03a.b\x00").unwrap(), "a\\.b.");
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 1, 1))])
        .unwrap();
    // The column `name` comes from the apex, so no caller can write another name beside it.
    let name: String = by_hand(&dir)
        .query_row("SELECT name FROM witness", [], |row| row.get(0))
        .unwrap();
    assert_eq!(name, "home.arpa.");
}

/// An import keeps F, never lowers W, keeps the digest and its version at the served serial and
/// never lifts a fence, and no serve lifts one either. Each control passes: an import that changes
/// nothing, and writes nothing, a W ahead that comes in fenced, and a new apex served.
#[test]
fn an_import_keeps_the_rules_of_a_restore() {
    let (_dir, store) = store();
    let import = |row: WitnessRow| store.record(&[WitnessWrite::Import(row)]);
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 10, 10))])
        .unwrap();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 10, 20))])
        .unwrap();

    let cases = [
        (served("home.arpa", 10, 15), "not ahead"),
        (served("home.arpa", 11, 25), "first serial"),
        (row("home.arpa", 10, 20, 2, WitnessState::Served), "digest"),
        (
            WitnessRow {
                digest_version: 2,
                ..served("home.arpa", 10, 20)
            },
            "digest",
        ),
        (served("home.arpa", 10, 10 + HALF), "2^31"),
    ];
    for (row, said) in cases {
        let problem = refusal(import(row), "import");
        assert!(problem.contains(said), "{problem}");
    }
    let unchanged = WitnessRow {
        zone_id: None,
        served_at: UnixSeconds::new(0),
        ..served("home.arpa", 10, 20)
    };
    import(unchanged).unwrap();
    assert_eq!(
        rows(&store)[0],
        served("home.arpa", 10, 20),
        "an import that changes nothing writes nothing"
    );
    import(row("home.arpa", 10, 30, 1, WitnessState::Fenced)).unwrap();
    let problem = refusal(import(served("home.arpa", 10, 31)), "import");
    assert!(problem.contains("fence"), "{problem}");
    let serve = store.record(&[WitnessWrite::Serve(served("home.arpa", 10, 31))]);
    let problem = refusal(serve, "serve");
    assert!(problem.contains("fenced"), "{problem}");
    import(served("lab.test", 4, 9)).unwrap();
    assert_eq!(
        rows(&store),
        [
            served("lab.test", 4, 9),
            row("home.arpa", 10, 30, 1, WitnessState::Fenced)
        ]
    );
}

/// A reset moves F to W and lifts a fence, and a reset of an apex with no zone drops its row.
/// Each refuses an apex with no row.
#[test]
fn a_reset_moves_the_first_serial_and_drops_the_row_of_an_apex_with_no_zone() {
    let (_dir, store) = store();
    let fenced = row("home.arpa", 10, 20, 1, WitnessState::Fenced);
    store.record(&[WitnessWrite::Import(fenced)]).unwrap();
    let reset = WitnessWrite::Reset {
        apex: apex("home.arpa"),
    };
    // A reset is audited, so a batch of a writer does not take it.
    let problem = refusal(store.record(std::slice::from_ref(&reset)), "reset");
    assert!(problem.contains("audited"), "{problem}");
    audited(&store, &[reset]).unwrap();
    assert_eq!(rows(&store), [served("home.arpa", 20, 20)]);

    audited(
        &store,
        &[WitnessWrite::Forget {
            apex: apex("home.arpa"),
        }],
    )
    .unwrap();
    assert_eq!(rows(&store), []);
    for write in [
        WitnessWrite::Reset {
            apex: apex("home.arpa"),
        },
        WitnessWrite::Forget {
            apex: apex("home.arpa"),
        },
    ] {
        let problem = refusal(audited(&store, &[write]), "reset");
        assert!(problem.contains("no row"), "{problem}");
    }
}

/// The readers of the witness run on any connection to the part `serials` of the state file,
/// behind the authorizer of the part, as the check of a start reads them on its own connection:
/// the store row, the schema of the build, and every row of the witness and of `uncovered`, with a
/// row past the bound apart. Break: install the authorizer of the part `record_times`.
#[test]
fn the_readers_of_the_witness_run_on_a_connection_of_the_part() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(sqlite_base::part::FILE);
    let mut connection = sqlite_base::part::make(&path).unwrap();
    sqlite_base::part::migrate_part(&connection, &path, Part::Serials, MIGRATIONS).unwrap();
    let served = row("home.arpa", 1, 7, 3, WitnessState::Served);
    let past = row("past.test", 1, 1 + HALF, 4, WitnessState::Fenced);
    let transaction = connection.transaction().unwrap();
    upsert(&transaction, &served).unwrap();
    upsert(&transaction, &past).unwrap();
    transaction
        .execute(
            "INSERT INTO uncovered (apex) VALUES (?1)",
            params![apex("home.arpa")],
        )
        .unwrap();
    transaction.commit().unwrap();
    Part::Serials.guard(&mut connection).unwrap();

    let file = read_file(&connection).unwrap().unwrap();
    assert_eq!(file.history_lost, None);
    start::schema_stands(&connection).unwrap();
    let transaction = connection.transaction().unwrap();
    let read = read_rows(&transaction).unwrap();
    transaction.commit().unwrap();
    assert_eq!(read.rows, [served]);
    assert_eq!(
        read.past_bound,
        [PastBoundRow {
            apex: past.apex,
            first: past.first,
            serial: past.serial,
        }]
    );
    assert_eq!(read.uncovered, [apex("home.arpa")]);
    assert!(read.quarantine.is_empty());
}

thread_local! {
    /// The seam of a failed rollback of a write that keeps nothing: the next rollback of the read
    /// of an intent or of the preview of a merge on this thread fails before it runs.
    pub(super) static FAIL_UNDO: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// When each batch of the witness on this thread began, right after its begin.
    static BEGAN: std::cell::RefCell<Vec<std::time::Instant>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// How long each batch of the witness on this thread holds its transaction after its begin.
    static HOLD: std::cell::Cell<std::time::Duration> =
        const { std::cell::Cell::new(std::time::Duration::ZERO) };
    /// How many batches of a prune ran on this thread.
    static PRUNED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The hook of each batch of the witness right after its begin: it notes the instant, and holds
/// the transaction for the time that the test asks.
pub(super) fn began() {
    BEGAN.with(|began| began.borrow_mut().push(std::time::Instant::now()));
    std::thread::sleep(HOLD.with(std::cell::Cell::get));
}

/// The hook of each batch of a prune that commits.
pub(super) fn pruned_a_batch() {
    PRUNED.with(|pruned| pruned.set(pruned.get() + 1));
}

/// The variable that runs a test of [`alone`] in its child process.
const ALONE: &str = "TADORU_TEST_WITNESS_ALONE";

/// Whether this run of the test `name` does its work. Every write of the witness goes through the
/// write queue of the process, which the tests of this binary share. So a test that holds the
/// queue for seconds, with a write of many thousands of rows, or that holds a place in it on
/// purpose, runs in a child process of its own, where no other test waits for it past the deadline
/// of a write. In the parent it runs the child, which must pass, and gives `false`.
pub(super) fn alone(name: &str) -> bool {
    if std::env::var_os(ALONE).is_some() {
        return true;
    }
    crate::record_times::tests::in_a_child(name, ALONE);
    false
}

/// A write of the witness behind another writer that holds its place in the write queue of the
/// process fails "in the write queue" at its deadline, and writes nothing. Once the place is free,
/// the same write lands. Break: write the witness in a transaction of its own outside the queue,
/// and the write passes at once.
#[test]
fn a_write_of_the_witness_behind_a_writer_in_the_queue_fails_at_its_deadline() {
    use crate::record_times::tests::HANG;
    use sqlite_base::write::{WRITE_WAIT, WriteQueue};

    if !alone(
        "witness::tests::a_write_of_the_witness_behind_a_writer_in_the_queue_fails_at_its_deadline",
    ) {
        return;
    }
    let (_dir, store) = store();
    let (entered, has_entered) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let mut other = Connection::open_in_memory().unwrap();
        WriteQueue::of_the_process()
            .ask()
            .write(&mut other, |_| {
                entered.send(()).unwrap();
                released.recv_timeout(HANG).unwrap();
                Ok(())
            })
            .unwrap();
    });
    has_entered.recv_timeout(HANG).unwrap();
    let write = || store.record(&[WitnessWrite::Serve(served("a.test", 1, 1))]);
    let asked = std::time::Instant::now();
    let refused = write().unwrap_err().to_string();
    let waited = asked.elapsed();
    assert!(refused.contains("in the write queue"), "{refused}");
    assert!(
        waited >= WRITE_WAIT - std::time::Duration::from_millis(100),
        "{waited:?}"
    );
    assert!(
        store.read_all().unwrap().rows.is_empty(),
        "the write wrote nothing"
    );
    release.send(()).unwrap();
    holder.join().unwrap();
    write().unwrap();
    assert_eq!(store.read_all().unwrap().rows, [served("a.test", 1, 1)]);
}

/// The writes of the zones of a whole set are long writes: a second one right after the first
/// begins only after the gap of the first, its hold. A short write of another part that asked while
/// the first held the lock passes in that gap. Two short writes go one after the other. So do the
/// two prunes, the merge and its preview, each a long write, while a settle and the hook of a row
/// as it is go as short writes. Break: run `record_long`, a prune, the merge or its preview as a
/// short write, and the second of its pair begins at once.
#[test]
fn a_write_of_the_zones_of_a_whole_set_takes_the_long_slot() {
    use sqlite_base::write::WriteQueue;
    use std::time::{Duration, Instant};

    if !alone("witness::tests::a_write_of_the_zones_of_a_whole_set_takes_the_long_slot") {
        return;
    }
    let hold = Duration::from_secs(1);
    let (_dir, store) = store();
    let write = |long: bool, serial: u32| {
        let writes = [WitnessWrite::Serve(served("a.test", 1, serial))];
        match long {
            true => store.record_long(&writes),
            false => store.record(&writes),
        }
    };
    // Two writes, the first of which holds its lock for `hold`, beside a short write of another
    // part that asks halfway through that hold: the gap from the end of the first to the begin of
    // the second, and when each of the three began.
    let pair = |long: bool, serial: u32| {
        BEGAN.with(|began| began.borrow_mut().clear());
        HOLD.with(|held| held.set(hold));
        let short = std::thread::spawn(move || {
            std::thread::sleep(hold / 2);
            let mut other = Connection::open_in_memory().unwrap();
            WriteQueue::of_the_process()
                .ask()
                .write(&mut other, |_| Ok(Instant::now()))
                .unwrap()
        });
        write(long, serial).unwrap();
        let ended = Instant::now();
        HOLD.with(|held| held.set(Duration::ZERO));
        write(long, serial + 1).unwrap();
        let passed = short.join().unwrap();
        let (first, second) = BEGAN.with(|began| (began.borrow()[0], began.borrow()[1]));
        (
            second.saturating_duration_since(ended),
            first,
            passed,
            second,
        )
    };
    let (short_gap, ..) = pair(false, 1);
    let (long_gap, first, passed, second) = pair(true, 3);
    assert!(long_gap >= hold / 2, "the long writes: {long_gap:?}");
    assert!(short_gap < hold / 2, "the short writes: {short_gap:?}");
    assert!(
        passed >= first + hold && passed < second,
        "the short write passes in the gap: {:?} after the first began, the second {:?}",
        passed.saturating_duration_since(first),
        second.saturating_duration_since(first)
    );
    assert_eq!(store.read_all().unwrap().rows, [served("a.test", 1, 4)]);

    // Each other way of a write, as a pair of two cases of its own: the first holds its lock for
    // `hold`, and the gap is from its end to the begin of the second.
    for way in [
        Way::Settle,
        Way::PruneApplied,
        Way::PruneQuarantine,
        Way::Merge,
        Way::Preview,
        Way::AsIs,
    ] {
        let (first, second) = (Case::new(way), Case::new(way));
        HOLD.with(|held| held.set(hold));
        first.write().unwrap();
        let ended = Instant::now();
        HOLD.with(|held| held.set(Duration::ZERO));
        second.write().unwrap();
        let began = BEGAN.with(|began| *began.borrow().last().unwrap());
        let gap = began.saturating_duration_since(ended);
        match way {
            Way::Settle | Way::AsIs => assert!(gap < hold / 2, "{way:?} is short: {gap:?}"),
            Way::PruneApplied | Way::PruneQuarantine | Way::Merge | Way::Preview => {
                assert!(gap >= hold / 2, "{way:?} is long: {gap:?}");
            }
        }
    }
}

/// The time of a prune far past every entry and every quarantine row of the tests.
const LATER: i64 = NOW + 10 * 365 * 86_400;

/// A way of a write of the witness other than a batch of rows, for the test of the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Settle,
    PruneApplied,
    PruneQuarantine,
    Merge,
    Preview,
    AsIs,
}

/// A witness made ready for one write of `way`, which changes its file, but for the preview, which
/// keeps nothing. Each has a copy of the lineage of the witness, with a row that the witness does
/// not hold, and a ledger of its own.
struct Case {
    way: Way,
    dir: tempfile::TempDir,
    store: SerialWitness,
    copy: (tempfile::TempDir, SerialWitness),
    ledger: (tempfile::TempDir, crate::ControlStore),
}

impl Case {
    fn new(way: Way) -> Self {
        let (dir, store) = store();
        let (copy_dir, copy) = self::store();
        by_hand(&copy_dir)
            .execute(
                "UPDATE store SET lineage = ?1",
                params![store.file().unwrap().lineage.as_slice()],
            )
            .unwrap();
        copy.record(&[WitnessWrite::Import(served("b.test", 2, 2))])
            .unwrap();
        let ledger_dir = tempfile::tempdir().unwrap();
        let ledger = crate::state_file::testing::control(ledger_dir.path()).unwrap();
        match way {
            Way::Settle => {
                let file = store.file().unwrap();
                let kind = WitnessCommandKind::Reset;
                let command = AppliedCommand {
                    command: [1; 16],
                    kind,
                    lineage: file.lineage,
                    history_lost: file.history_lost,
                    fingerprint: store
                        .intent_of(kind, &[], UnixSeconds::new(NOW))
                        .unwrap()
                        .fingerprint(),
                };
                store
                    .record_command(&command, &[], UnixSeconds::new(NOW))
                    .unwrap();
            }
            Way::PruneApplied => audited(&store, &[]).unwrap(),
            Way::PruneQuarantine => {
                store
                    .record(&[WitnessWrite::Serve(served("home.arpa", 3, 3))])
                    .unwrap();
                audited(
                    &store,
                    &[WitnessWrite::Forget {
                        apex: apex("home.arpa"),
                    }],
                )
                .unwrap();
                assert_eq!(store.read_all().unwrap().quarantine.len(), 1);
            }
            Way::Merge | Way::Preview | Way::AsIs => {}
        }
        Self {
            way,
            dir,
            store,
            copy: (copy_dir, copy),
            ledger: (ledger_dir, ledger),
        }
    }

    /// The one write of the way of the case.
    fn write(&self) -> Result<(), StoreError> {
        let now = UnixSeconds::new(NOW);
        match self.way {
            Way::Settle => self
                .store
                .settle_applied([1; 16], AppliedState::Applied, now),
            Way::PruneApplied => self.store.prune_applied(UnixSeconds::new(LATER)).map(drop),
            Way::PruneQuarantine => self
                .store
                .prune_quarantine(UnixSeconds::new(LATER))
                .map(drop),
            Way::Merge => self
                .store
                .merge(&self.copy.1, &self.ledger.1, &RESTORE, now)
                .map(drop),
            Way::Preview => self
                .store
                .preview_merge(&self.copy.1, &self.ledger.1, &RESTORE, now)
                .map(drop),
            Way::AsIs => self.store.write_row_as_is(&served("c.test", 1, 1)),
        }
    }
}

/// Every row of every table of the file of `dir`, each column as SQLite holds it.
fn everything(dir: &tempfile::TempDir) -> Vec<String> {
    let connection = by_hand(dir);
    let tables: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut rows = Vec::new();
    for table in tables {
        let mut statement = connection
            .prepare(&format!("SELECT * FROM \"{table}\" ORDER BY 1"))
            .unwrap();
        let columns = statement.column_count();
        let mut read = statement.query([]).unwrap();
        while let Some(row) = read.next().unwrap() {
            let cells: Vec<String> = (0..columns)
                .map(|column| format!("{:?}", row.get_ref(column).unwrap()))
                .collect();
            rows.push(format!("{table}: {}", cells.join(", ")));
        }
    }
    rows
}

/// A test of each write of the witness other than a batch of rows, or of the short ones together:
/// a long one waits for its deadline alone, as two of them take the long slot one after the other.
///
/// Each write of the witness other than a batch of rows, behind another writer that holds its
/// place in the write queue of the process, fails "in the write queue" at its deadline and changes
/// nothing: the settle, the two prunes, the merge, its preview and the hook of a row as it is. Once
/// the place is free, each lands, and each but the preview changes the file. Break: run any of
/// them outside the queue, and it passes at once.
mod every_write_of_the_witness_behind_a_writer_in_the_queue_fails_at_its_deadline {
    use super::Way;

    macro_rules! ways {
        ($($test:ident: $ways:expr;)*) => {
            $(
                #[test]
                fn $test() {
                    super::behind_a_held_queue(
                        concat!(module_path!(), "::", stringify!($test)),
                        &$ways,
                    );
                }
            )*
        };
    }

    ways! {
        the_short_ones: [Way::Settle, Way::AsIs];
        the_prune_of_the_applied: [Way::PruneApplied];
        the_prune_of_the_quarantine: [Way::PruneQuarantine];
        the_merge: [Way::Merge];
        the_preview_of_a_merge: [Way::Preview];
    }
}

/// The work of the test `name`, a path with the name of the crate, for `ways`.
fn behind_a_held_queue(name: &str, ways: &[Way]) {
    use crate::record_times::tests::HANG;
    use sqlite_base::write::{WRITE_WAIT, WriteQueue};

    if !alone(name.split_once("::").unwrap().1) {
        return;
    }
    let cases: Vec<(Case, Vec<String>)> = ways
        .iter()
        .map(|&way| {
            let case = Case::new(way);
            let before = everything(&case.dir);
            (case, before)
        })
        .collect();
    let (entered, has_entered) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let mut other = Connection::open_in_memory().unwrap();
        WriteQueue::of_the_process()
            .ask()
            .write(&mut other, |_| {
                entered.send(()).unwrap();
                released.recv_timeout(HANG).unwrap();
                Ok(())
            })
            .unwrap();
    });
    has_entered.recv_timeout(HANG).unwrap();
    // Each way on a thread of its own, so the short ones wait together.
    let waiting: Vec<_> = cases
        .into_iter()
        .map(|(case, before)| {
            std::thread::spawn(move || {
                let asked = std::time::Instant::now();
                let refused = case.write().unwrap_err().to_string();
                (case, before, refused, asked.elapsed())
            })
        })
        .collect();
    let mut cases = Vec::new();
    for thread in waiting {
        let (case, before, refused, waited) = thread.join().unwrap();
        assert!(
            refused.contains("in the write queue"),
            "{:?}: {refused}",
            case.way
        );
        assert!(
            waited >= WRITE_WAIT - std::time::Duration::from_millis(100),
            "{:?}: {waited:?}",
            case.way
        );
        assert_eq!(
            everything(&case.dir),
            before,
            "{:?} changed nothing",
            case.way
        );
        cases.push((case, before));
    }
    release.send(()).unwrap();
    holder.join().unwrap();
    for (case, before) in cases {
        case.write().unwrap();
        let changed = everything(&case.dir) != before;
        assert_eq!(changed, case.way != Way::Preview, "{:?}", case.way);
    }
}

/// The read of an intent commits nothing, so it leaves the seam of a write that fails after its
/// commit for the next write, which commits and then fails. Break: spend the seam on every batch,
/// and the intent spends it.
#[test]
fn a_read_of_an_intent_leaves_the_seam_after_a_commit_to_the_next_write() {
    let (_dir, store) = store();
    store.fail_next_write_after_commit();
    store
        .intent_of(WitnessCommandKind::Reset, &[], UnixSeconds::new(NOW))
        .unwrap();
    let failed = store
        .record(&[WitnessWrite::Serve(served("a.test", 1, 1))])
        .unwrap_err()
        .to_string();
    assert!(failed.contains("after its commit"), "{failed}");
    assert_eq!(
        store.read_all().unwrap().rows,
        [served("a.test", 1, 1)],
        "the write committed"
    );
    store
        .record(&[WitnessWrite::Serve(served("a.test", 1, 2))])
        .unwrap();
}

/// A prune deletes in batches of [`PRUNE_BATCH`], each a write of its own, until one deletes
/// fewer, and gives every row that went. An open entry stays. Break: stop after the first batch,
/// and rows past it stay.
#[test]
fn a_prune_deletes_in_batches_until_one_deletes_fewer() {
    if !alone("witness::tests::a_prune_deletes_in_batches_until_one_deletes_fewer") {
        return;
    }
    let (dir, store) = store();
    let settled = 2 * PRUNE_BATCH + 1;
    let lineage = store.file().unwrap().lineage;
    let hand = by_hand(&dir);
    hand.execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
         INSERT INTO applied (command, lineage, fingerprint, at, settled, settled_at)
         SELECT CAST(printf('%016d', i) AS BLOB), ?2, zeroblob(32), ?3, 'applied', ?3 FROM n",
        params![i64::try_from(settled).unwrap(), lineage.as_slice(), NOW],
    )
    .unwrap();
    hand.execute(
        "INSERT INTO applied (command, lineage, fingerprint, at, settled, settled_at)
         VALUES (zeroblob(16), ?1, zeroblob(32), ?2, 'open', NULL)",
        params![lineage.as_slice(), NOW],
    )
    .unwrap();
    drop(hand);
    PRUNED.with(|pruned| pruned.set(0));
    assert_eq!(
        store.prune_applied(UnixSeconds::new(LATER)).unwrap(),
        settled
    );
    assert_eq!(PRUNED.with(std::cell::Cell::get), 3);
    let left: i64 = by_hand(&dir)
        .query_row("SELECT count(*) FROM applied", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, 1, "the open entry stays");
    PRUNED.with(|pruned| pruned.set(0));
    assert_eq!(store.prune_applied(UnixSeconds::new(LATER)).unwrap(), 0);
    assert_eq!(PRUNED.with(std::cell::Cell::get), 1);
}
