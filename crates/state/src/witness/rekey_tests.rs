//! The write `rekey`: the first whole copy of a secondary under a TSIG key that did not sign the
//! copy before moves the row of its apex to its serial and its digest, behind W or at W with
//! another digest, and starts the history of the row there. Its batch writes the quarantine row
//! of the old serials.

use super::tests::{EXPIRE, apex, refusal, served, store};
use super::*;

/// The row of `name` that a rekey at `serial` writes: F and W at the serial, the digest of 32
/// octets 9, and the EXPIRE of the copy.
fn rekeyed(name: &str, serial: u32) -> WitnessRow {
    WitnessRow {
        digest: Some([9; 32]),
        max_expire: Some(EXPIRE),
        zone_id: Some(String::from("copy-test")),
        ..served(name, serial, serial)
    }
}

fn read(store: &SerialWitness, name: &str) -> WitnessRow {
    store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == apex(name))
        .expect("the row stands")
}

/// A row at W 12 takes a rekey at 10, behind it, and a row at W 10 takes a rekey at 10 with
/// another digest. Each row then holds F and W at the serial of the rekey, with its digest, and
/// keeps the larger EXPIRE. The control: a serve at 10 over W 12 is refused. Break: the rekey
/// meets the rule of a serve.
#[test]
fn a_rekey_moves_the_row_behind_or_to_another_digest() {
    let (_dir, store) = store();
    store
        .write_row_as_is(&served("behind.test", 5, 12))
        .unwrap();
    store.write_row_as_is(&served("other.test", 5, 10)).unwrap();
    let problem = refusal(
        store.record(&[WitnessWrite::Serve(WitnessRow {
            first: Serial::new(5),
            ..rekeyed("behind.test", 10)
        })]),
        "serve",
    );
    assert!(!problem.is_empty());
    store
        .record(&[
            WitnessWrite::Rekey(rekeyed("behind.test", 10)),
            WitnessWrite::Rekey(rekeyed("other.test", 10)),
        ])
        .unwrap();
    for name in ["behind.test", "other.test"] {
        let row = read(&store, name);
        assert_eq!((row.first.value(), row.serial.value()), (10, 10), "{name}");
        assert_eq!(row.digest, Some([9; 32]), "{name}");
        assert_eq!(row.state, WitnessState::Served, "{name}");
    }
}

/// A fenced row, a write whose F is not its W, and a write with no digest each refuse a rekey,
/// and the row stays. Break: each clause of `rekey_allows` taken out in turn.
#[test]
fn a_rekey_lifts_no_fence_and_starts_its_history_at_its_serial() {
    let (_dir, store) = store();
    store
        .write_row_as_is(&WitnessRow {
            state: WitnessState::Fenced,
            ..served("fenced.test", 5, 12)
        })
        .unwrap();
    store.write_row_as_is(&served("good.test", 5, 12)).unwrap();
    let cases = [
        (rekeyed("fenced.test", 10), "fenced"),
        (
            WitnessRow {
                first: Serial::new(5),
                ..rekeyed("good.test", 10)
            },
            "history of its row at its serial",
        ),
        (
            WitnessRow {
                digest: None,
                ..rekeyed("good.test", 10)
            },
            "digest and the EXPIRE",
        ),
    ];
    for (write, said) in cases {
        let problem = refusal(store.record(&[WitnessWrite::Rekey(write)]), "rekey");
        assert!(problem.contains(said), "{problem}");
    }
    assert_eq!(read(&store, "good.test").serial.value(), 12);
    assert_eq!(read(&store, "fenced.test").serial.value(), 12);
}

/// A rekey over a row from F 5 to W 12 writes, in the same batch, the quarantine row of the old
/// serials 5 to 12, until the time of the row plus the larger EXPIRE, with an id of zeros. A rekey
/// where no row stood writes none, and a serve writes none either. Break: no quarantine row.
#[test]
fn a_rekey_quarantines_the_old_serials_of_its_row() {
    let (_dir, store) = store();
    store
        .write_row_as_is(&WitnessRow {
            max_expire: Some(EXPIRE * 2),
            ..served("behind.test", 5, 12)
        })
        .unwrap();
    store
        .record(&[
            WitnessWrite::Rekey(rekeyed("behind.test", 10)),
            WitnessWrite::Rekey(rekeyed("new.test", 10)),
            WitnessWrite::Serve(served("plain.test", 3, 3)),
        ])
        .unwrap();
    let quarantine = store.read_all().unwrap().quarantine;
    assert_eq!(quarantine.len(), 1, "{quarantine:?}");
    let row = &quarantine[0];
    assert_eq!(row.apex, apex("behind.test"));
    assert_eq!(row.old, OldSerials::new(Serial::new(5), Serial::new(12)));
    let at = rekeyed("behind.test", 10).served_at.value();
    assert_eq!(row.until.value(), at + i64::from(EXPIRE * 2));
    assert_eq!(row.max_expire, Some(EXPIRE * 2));
    assert_eq!(row.command, [0; 16]);
    assert_eq!(
        store.quarantine_of(&apex("behind.test")).unwrap().as_ref(),
        Some(row)
    );
    assert_eq!(store.quarantine_of(&apex("new.test")).unwrap(), None);
}

/// A rekey whose first serial and serial equal the row but for F writes the row: the store
/// compares F too before it leaves a row as it was. Break: the store compares no F.
#[test]
fn a_rekey_that_moves_only_the_first_serial_writes_it() {
    let (_dir, store) = store();
    store
        .write_row_as_is(&WitnessRow {
            digest: Some([9; 32]),
            ..served("first.test", 5, 10)
        })
        .unwrap();
    store
        .record(&[WitnessWrite::Rekey(rekeyed("first.test", 10))])
        .unwrap();
    assert_eq!(read(&store, "first.test").first.value(), 10);
}

/// The load of a rekey marks its apex before its copy goes in place, and the batch of the rekey
/// takes the mark out with its row. A serve leaves a mark that stands. Break: the batch of the
/// rekey leaves the mark.
#[test]
fn the_batch_of_a_rekey_takes_its_mark_out() {
    let (_dir, store) = store();
    store
        .write_row_as_is(&served("behind.test", 5, 12))
        .unwrap();
    for name in ["behind.test", "other.test"] {
        store
            .record(&[WitnessWrite::RekeyPending { apex: apex(name) }])
            .unwrap();
    }
    // In the order of the apex in wire form, where a shorter first label comes first.
    assert_eq!(
        store.read_all().unwrap().rekey_pending,
        vec![apex("other.test"), apex("behind.test")]
    );
    store
        .record(&[
            WitnessWrite::Rekey(rekeyed("behind.test", 10)),
            WitnessWrite::Serve(served("other.test", 3, 3)),
        ])
        .unwrap();
    assert_eq!(
        store.read_all().unwrap().rekey_pending,
        vec![apex("other.test")]
    );
}

/// A mark that does not read, an apex that is no name in wire form as a hand edit can leave it,
/// makes the whole file not read, so no copy counts as proven. Break: the read skips such a mark.
#[test]
fn a_mark_that_does_not_read_fails_the_file() {
    let (dir, store) = store();
    super::tests::by_hand(&dir)
        .execute(
            "INSERT INTO rekey_pending (apex) VALUES (?1)",
            rusqlite::params![vec![0xff_u8, 0x01]],
        )
        .unwrap();
    let read = store.read_all();
    assert!(
        matches!(read, Err(StoreError::Unreadable { .. })),
        "{read:?}"
    );
}

/// The load of a zone that the key did not prove takes the mark out in a write of its own, and a
/// reset and a forget of the apex take it out with the row. A mark of another apex stands. Break:
/// a reset or a forget leaves the mark.
#[test]
fn a_clear_a_reset_and_a_forget_take_the_mark_out() {
    let (_dir, store) = store();
    for name in ["cleared.test", "reset.test", "forgot.test", "other.test"] {
        store.write_row_as_is(&served(name, 5, 12)).unwrap();
        store
            .record(&[WitnessWrite::RekeyPending { apex: apex(name) }])
            .unwrap();
    }
    store
        .record(&[WitnessWrite::RekeyCleared {
            apex: apex("cleared.test"),
        }])
        .unwrap();
    super::tests::audited(
        &store,
        &[WitnessWrite::Reset {
            apex: apex("reset.test"),
        }],
    )
    .unwrap();
    super::tests::audited(
        &store,
        &[WitnessWrite::Forget {
            apex: apex("forgot.test"),
        }],
    )
    .unwrap();
    assert_eq!(
        store.read_all().unwrap().rekey_pending,
        vec![apex("other.test")]
    );
}
