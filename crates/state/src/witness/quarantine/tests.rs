use super::*;
use crate::witness::tests::{EXPIRE, apex, served, store};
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
