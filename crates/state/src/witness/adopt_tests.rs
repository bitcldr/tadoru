//! The write `adopt-digest`: the load of the copy of a secondary at the serial of its row gives
//! the row the digest of the copy, where the row cannot compare one.

use super::tests::{EXPIRE, apex, audited, refusal, served, store};
use super::*;

/// The row of `name` at F 10 and W 20 that the load of a copy writes: the digest of 32 octets 9,
/// of version 2, and the EXPIRE `expire`.
fn adopted(name: &str, expire: u32) -> WitnessRow {
    WitnessRow {
        digest: Some([9; 32]),
        digest_version: 2,
        max_expire: Some(expire),
        zone_id: Some(String::from("copy-test")),
        ..served(name, 10, 20)
    }
}

/// The row of `name` as the store reads it back.
fn read(store: &SerialWitness, name: &str) -> WitnessRow {
    store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == apex(name))
        .expect("the row stands")
}

/// A row that `raise` wrote, with no digest, and a row with a digest of another version each take
/// the digest of the copy and its version, at the same F and W, with the larger EXPIRE. The
/// control: a row with a digest of the version of the write refuses it, and keeps its digest.
/// Break: the clause of the version taken out of `adopt_allows`, which then lets the control in.
#[test]
fn a_load_gives_its_digest_to_a_row_that_cannot_compare_it() {
    let (_dir, store) = store();
    let raised = WitnessRow {
        digest: None,
        ..served("raised.test", 10, 20)
    };
    let older = WitnessRow {
        digest_version: 1,
        ..served("older.test", 10, 20)
    };
    store.write_row_as_is(&raised).unwrap();
    store.write_row_as_is(&older).unwrap();
    store
        .record(&[
            WitnessWrite::AdoptDigest(adopted("raised.test", EXPIRE * 2)),
            WitnessWrite::AdoptDigest(adopted("older.test", 60)),
        ])
        .unwrap();
    for (name, expire) in [("raised.test", EXPIRE * 2), ("older.test", EXPIRE)] {
        let row = read(&store, name);
        assert_eq!((row.first.value(), row.serial.value()), (10, 20), "{name}");
        assert_eq!(
            (row.digest, row.digest_version),
            (Some([9; 32]), 2),
            "{name}"
        );
        assert_eq!(row.max_expire, Some(expire), "{name}");
        assert_eq!(row.state, WitnessState::Served, "{name}");
    }

    let same = WitnessRow {
        digest_version: 2,
        ..served("same.test", 10, 20)
    };
    store.write_row_as_is(&same).unwrap();
    let problem = refusal(
        store.record(&[WitnessWrite::AdoptDigest(adopted("same.test", EXPIRE))]),
        "adopt-digest",
    );
    assert!(problem.contains("digest of the same version"), "{problem}");
    assert_eq!(read(&store, "same.test").digest, Some([1; 32]));
}

/// An apex with no row, a fenced row, a row at another F or another W, and a write with no digest
/// or no EXPIRE or a fenced state each refuse an `adopt-digest`, and the row stays. The control:
/// the same row with the write as it should be takes it. Break: each clause of `adopt_allows`
/// taken out in turn.
#[test]
fn a_load_takes_no_digest_into_a_row_of_another_history() {
    let (_dir, store) = store();
    let raised = |name: &str, first: u32, serial: u32, state: WitnessState| WitnessRow {
        digest: None,
        state,
        ..served(name, first, serial)
    };
    store
        .write_row_as_is(&raised("fenced.test", 10, 20, WitnessState::Fenced))
        .unwrap();
    store
        .write_row_as_is(&raised("first.test", 11, 20, WitnessState::Served))
        .unwrap();
    store
        .write_row_as_is(&raised("serial.test", 10, 21, WitnessState::Served))
        .unwrap();
    store
        .write_row_as_is(&raised("good.test", 10, 20, WitnessState::Served))
        .unwrap();
    let cases = [
        (adopted("none.test", EXPIRE), "no row"),
        (adopted("fenced.test", EXPIRE), "fenced"),
        (adopted("first.test", EXPIRE), "first and the last serial"),
        (adopted("serial.test", EXPIRE), "first and the last serial"),
        (
            WitnessRow {
                digest: None,
                ..adopted("good.test", EXPIRE)
            },
            "digest and the EXPIRE",
        ),
        (
            WitnessRow {
                max_expire: None,
                ..adopted("good.test", EXPIRE)
            },
            "digest and the EXPIRE",
        ),
        (
            WitnessRow {
                state: WitnessState::Fenced,
                ..adopted("good.test", EXPIRE)
            },
            "served row",
        ),
    ];
    for (write, said) in cases {
        let name = super::apex_text(&write.apex).unwrap();
        let problem = refusal(
            store.record(&[WitnessWrite::AdoptDigest(write)]),
            "adopt-digest",
        );
        assert!(problem.contains(said), "{name}: {problem}");
    }
    assert_eq!(read(&store, "good.test").digest, None);
    assert_eq!(read(&store, "fenced.test").digest, None);
    store
        .record(&[WitnessWrite::AdoptDigest(adopted("good.test", EXPIRE))])
        .unwrap();
    assert_eq!(read(&store, "good.test").digest, Some([9; 32]));
}

/// The write keeps the mark of a spent history, as each write that keeps W does, and no audited
/// command can carry it. The control: a reset clears the mark of the same row. Break: the
/// `adopt-digest` arm given the mark of an import, or a kind of a command.
#[test]
fn a_load_keeps_the_mark_and_is_no_command() {
    let (_dir, store) = store();
    let last = 10 + (1u32 << 31) - 1;
    let marked = WitnessRow {
        digest: None,
        spent_at: Some(UnixSeconds::new(77)),
        ..served("spent.test", 10, last)
    };
    store.write_row_as_is(&marked).unwrap();
    let write = WitnessRow {
        serial: Serial::new(last),
        ..adopted("spent.test", EXPIRE)
    };
    let problem = refusal(
        audited(&store, &[WitnessWrite::AdoptDigest(write.clone())]),
        "adopt-digest",
    );
    assert!(problem.contains("no audited command"), "{problem}");
    store.record(&[WitnessWrite::AdoptDigest(write)]).unwrap();
    let row = read(&store, "spent.test");
    assert_eq!(row.spent_at, Some(UnixSeconds::new(77)));
    assert_eq!(row.digest, Some([9; 32]));
}
