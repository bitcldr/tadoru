//! The verdict of a copy against the row of its apex, written by hand at the edges of the circle.

use dns_proto::Serial;
use state::{WitnessRow, WitnessState};
use tadoru_core::UnixSeconds;
use zone::ContentDigest;

use super::{Verdict, verdict};

const HALF: u32 = 1 << 31;

fn row(first: u32, serial: u32, digest: Option<u8>, version: u16) -> WitnessRow {
    WitnessRow {
        spent_at: None,
        apex: b"\x04copy\x04test\x00".to_vec(),
        first: Serial::new(first),
        serial: Serial::new(serial),
        digest: digest.map(|octet| [octet; 32]),
        digest_version: version,
        state: WitnessState::Served,
        zone_id: None,
        served_at: UnixSeconds::new(0),
        max_expire: Some(604_800),
    }
}

fn of(row: Option<&WitnessRow>, serial: u32, digest: u8) -> Verdict {
    verdict(row, Serial::new(serial), ContentDigest::new([digest; 32]))
}

/// A row of this version at F 10 and W 20: its serial and digest are the same copy, another digest
/// is refused, a serial ahead inside the bound from F loads, one past it stops, and a serial
/// behind or exactly 2^31 from W is behind. Break: the order of RFC 1982 read as the order of the
/// integers, or the bound read from W in place of F.
#[test]
fn a_copy_meets_a_row_of_this_version_by_the_order_of_rfc_1982() {
    let version = ContentDigest::VERSION;
    let held = row(10, 20, Some(1), version);
    let cases = [
        (20, 1, Verdict::Same),
        (20, 2, Verdict::SameSerial),
        (21, 1, Verdict::Ahead),
        (10 + HALF - 1, 1, Verdict::Ahead),
        (10 + HALF, 1, Verdict::Bound),
        (20 + HALF - 1, 1, Verdict::Bound),
        (19, 1, Verdict::Behind),
        (10, 1, Verdict::Behind),
        (20 + HALF, 1, Verdict::Behind),
        (20 + HALF + 1, 1, Verdict::Behind),
    ];
    for (serial, digest, expected) in cases {
        assert_eq!(of(Some(&held), serial, digest), expected, "serial {serial}");
    }
    let wrapped = row(u32::MAX - 5, u32::MAX, Some(1), version);
    assert_eq!(of(Some(&wrapped), 3, 1), Verdict::Ahead);
    assert_eq!(of(Some(&wrapped), u32::MAX - 1, 1), Verdict::Behind);
    assert_eq!(of(None, 7, 1), Verdict::Ahead);
}

/// At the serial of a row with no digest, which `raise` wrote, and of a row with a digest of
/// another version, any digest of the copy is taken into the row. Away from that serial the order
/// decides as for any row. Break: a row with no digest read as another digest.
#[test]
fn a_row_that_cannot_compare_takes_the_digest_of_the_copy() {
    let raised = row(10, 20, None, ContentDigest::VERSION);
    let older = row(10, 20, Some(1), ContentDigest::VERSION.wrapping_add(1));
    for held in [&raised, &older] {
        assert_eq!(of(Some(held), 20, 1), Verdict::Adopt);
        assert_eq!(of(Some(held), 20, 7), Verdict::Adopt);
        assert_eq!(of(Some(held), 21, 7), Verdict::Ahead);
        assert_eq!(of(Some(held), 19, 7), Verdict::Behind);
    }
}

/// Whether `store` takes `write`: the seam fails the commit of a batch that passed every check,
/// so the row stays as it is for the next write.
#[cfg(debug_assertions)]
fn takes(store: &state::SerialWitness, write: state::WitnessWrite) -> bool {
    store.fail_next_write();
    match store.record(&[write]) {
        Err(state::StoreError::Failed { .. }) => true,
        Err(state::StoreError::WitnessRefused { .. }) => false,
        other => panic!("{other:?}"),
    }
}

/// The verdict of a copy and the table of transitions of the store agree at the edges of the
/// circle: for F at each edge, W at F plus each edge inside the bound, a row of this version, of
/// another version and with no digest, and C at W and at F plus each edge with two digests, the
/// store takes a serve of the copy exactly where the verdict is `Ahead` or `Same`, and the digest
/// of the copy into the row exactly where it is `Adopt`. The control: each verdict turns up.
/// Break: the bound read from W in the verdict, or the version left out of it.
#[cfg(debug_assertions)]
#[test]
fn the_store_takes_the_write_of_each_verdict_and_no_other() {
    const EDGES: [u32; 6] = [0, 1, HALF - 1, HALF, HALF + 1, u32::MAX];
    let mut seen = std::collections::BTreeSet::new();
    for first in EDGES {
        for width in EDGES.into_iter().filter(|width| *width < HALF) {
            let serial = first.wrapping_add(width);
            let kinds = [
                (Some(1), ContentDigest::VERSION),
                (None, ContentDigest::VERSION),
                (Some(1), ContentDigest::VERSION.wrapping_add(1)),
            ];
            for (digest, version) in kinds {
                let dir = tempfile::tempdir().unwrap();
                let (store, _) = state::SerialWitness::open(dir.path()).unwrap();
                let held = row(first, serial, digest, version);
                store.write_row_as_is(&held).unwrap();
                let candidates = EDGES
                    .iter()
                    .flat_map(|edge| [serial.wrapping_add(*edge), first.wrapping_add(*edge)]);
                for candidate in candidates {
                    for octet in [1u8, 2] {
                        let found = of(Some(&held), candidate, octet);
                        seen.insert(format!("{found:?}"));
                        let copy = WitnessRow {
                            serial: Serial::new(candidate),
                            digest: Some([octet; 32]),
                            digest_version: ContentDigest::VERSION,
                            ..held.clone()
                        };
                        let case = format!(
                            "F {first}, W {serial}, {digest:?} {version}, C {candidate} {octet}: {found:?}"
                        );
                        assert_eq!(
                            takes(&store, state::WitnessWrite::Serve(copy.clone())),
                            matches!(found, Verdict::Ahead | Verdict::Same),
                            "{case}"
                        );
                        assert_eq!(
                            takes(&store, state::WitnessWrite::AdoptDigest(copy)),
                            found == Verdict::Adopt,
                            "{case}"
                        );
                    }
                }
            }
        }
    }
    assert_eq!(seen.len(), 6, "{seen:?}");
}
