//! The serial witness holds its rules twice: `zone::Witnessed::judge` judges a serial, and
//! `state::SerialWitness` refuses a row that breaks the table of transitions. Both read RFC 1982
//! order from `dns_proto::Serial::is_ahead_of`, but each crate keeps its own copy of the bound of
//! 2^31, because `state` cannot name `zone`. `config` depends on both, so this test holds the two
//! to one answer at the edges of the circle.

#![allow(clippy::unwrap_used, clippy::expect_used)]
// The seam it uses is not in a build without debug assertions.
#![cfg(debug_assertions)]

use std::time::SystemTime;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use state::{SerialWitness, StoreError, WitnessRow, WitnessState, WitnessWrite};
use zone::{ContentDigest, Judgment, RowState, SerialScheme, Witnessed};

/// The edges: 0, 1, 2^31 - 1, 2^31, 2^31 + 1 and 2^32 - 1.
const EDGES: [u32; 6] = [0, 1, (1 << 31) - 1, 1 << 31, (1 << 31) + 1, u32::MAX];

fn row(first: u32, serial: u32) -> WitnessRow {
    WitnessRow {
        spent_at: None,
        apex: b"\x04home\x04arpa\x00".to_vec(),
        first: Serial::new(first),
        serial: Serial::new(serial),
        digest: Some([1; 32]),
        digest_version: ContentDigest::VERSION,
        state: WitnessState::Served,
        zone_id: Some(String::from("home-arpa")),
        served_at: UnixSeconds::new(0),
        max_expire: Some(604_800),
    }
}

/// Whether the store takes a serve of `serial` over its row. The seam fails the commit of a batch
/// that passed every check, so the row stays as it is for the next candidate.
fn takes(store: &SerialWitness, first: u32, serial: u32) -> bool {
    store.fail_next_write();
    match store.record(&[WitnessWrite::Serve(row(first, serial))]) {
        Err(StoreError::Failed { .. }) => true,
        Err(StoreError::WitnessRefused { .. }) => false,
        other => panic!("F {first}, serial {serial}: {other:?}"),
    }
}

/// For F at each edge, W at F plus each edge inside the bound, and C at W plus each edge and at F
/// plus each edge: the store takes a serve of C with the digest of W exactly where the judgment of
/// `zone` serves C as it is, `Same` or `Ahead`. The control: some candidates are taken and some
/// are refused.
#[test]
fn the_store_and_the_judgment_agree_at_the_edges_of_the_circle() {
    let digest = ContentDigest::new([1; 32]);
    let (mut taken, mut refused) = (0usize, 0usize);
    for first in EDGES {
        for width in EDGES.into_iter().filter(|width| *width < 1 << 31) {
            let serial = first.wrapping_add(width);
            let dir = tempfile::tempdir().unwrap();
            let (store, _) = SerialWitness::open(dir.path()).unwrap();
            let mut writes = vec![WitnessWrite::Serve(row(first, first))];
            if serial != first {
                writes.push(WitnessWrite::Serve(row(first, serial)));
            }
            store.record(&writes).unwrap();
            let witnessed = Witnessed::new(
                Serial::new(first),
                Serial::new(serial),
                Some(digest),
                ContentDigest::VERSION,
                RowState::Served,
            )
            .unwrap();
            let candidates = EDGES
                .iter()
                .flat_map(|edge| [serial.wrapping_add(*edge), first.wrapping_add(*edge)]);
            for candidate in candidates {
                let judgment = Witnessed::judge(
                    Some(&witnessed),
                    false,
                    (Serial::new(candidate), digest),
                    SerialScheme::Increment,
                    SystemTime::UNIX_EPOCH,
                );
                let serves = matches!(judgment, Judgment::Same | Judgment::Ahead);
                assert_eq!(
                    takes(&store, first, candidate),
                    serves,
                    "F {first}, W {serial}, C {candidate}: {judgment:?}"
                );
                if serves {
                    taken += 1;
                } else {
                    refused += 1;
                }
            }
        }
    }
    assert!(
        taken > 50 && refused > 50,
        "{taken} taken, {refused} refused"
    );
}

/// The store takes the mark of a spent history exactly where a journal writer finds no next
/// serial: `Witnessed::thaw_to` gives `ThawStop::Exhausted`. For F at each edge and W at
/// F plus each edge inside the bound, and at the last serial from F. The control: some rows take
/// the mark and some refuse it.
#[test]
fn the_store_marks_a_spent_history_where_the_writer_finds_it_exhausted() {
    let (mut spent, mut open) = (0usize, 0usize);
    for first in EDGES {
        let widths = EDGES
            .into_iter()
            .filter(|width| *width < 1 << 31)
            .chain([(1 << 31) - 2]);
        for width in widths {
            let serial = first.wrapping_add(width);
            let dir = tempfile::tempdir().unwrap();
            let (store, _) = SerialWitness::open(dir.path()).unwrap();
            let mut writes = vec![WitnessWrite::Serve(row(first, first))];
            if serial != first {
                writes.push(WitnessWrite::Serve(row(first, serial)));
            }
            store.record(&writes).unwrap();
            let witnessed = Witnessed::new(
                Serial::new(first),
                Serial::new(serial),
                Some(ContentDigest::new([1; 32])),
                ContentDigest::VERSION,
                RowState::Served,
            )
            .unwrap();
            let exhausted = matches!(
                witnessed.thaw_to(Serial::new(serial), Serial::new(serial.wrapping_add(1))),
                Err(zone::ThawStop::Exhausted)
            );
            store.fail_next_write();
            let spend = WitnessWrite::Spend {
                apex: row(first, serial).apex,
                at: UnixSeconds::new(1),
            };
            let takes = match store.record(&[spend]) {
                Err(StoreError::Failed { .. }) => true,
                Err(StoreError::WitnessRefused { .. }) => false,
                other => panic!("F {first}, W {serial}: {other:?}"),
            };
            assert_eq!(takes, exhausted, "F {first}, W {serial}");
            if takes {
                spent += 1;
            } else {
                open += 1;
            }
        }
    }
    assert!(spent > 0 && open > 0, "{spent} spent, {open} with room");
}
