//! The bases of the journals, as config builds them from outside the crate: `JournalSpan` is
//! exported with a checked constructor, so a span names its zone, its base and its cut point, and
//! the admission of a record change reads the pinned commands by them. Lane
//! C found the type not exported, which left config with bases of no span.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use tadoru_core::{Revision, UnixSeconds};

use state::{
    JournalBases, JournalSpan, RecordAdmission, RecordBound, RecordClass, RecordKey, RecordLimits,
    RecordRequest,
};

/// The bases of revision 4 with one span of journal 1, of zone a-test.
fn one_span(base: u64, through: Option<u64>) -> JournalBases {
    JournalBases {
        revision: Revision::new(4),
        bases: BTreeMap::from([([1; 16], JournalSpan::new("a-test", base, through).unwrap())]),
    }
}

/// A span with no zone, and a span whose cut point is below its base, cannot be built: the first
/// counts its places for no zone, and the second pins none, so the prune of the audit could take a
/// command that a reading still needs. A cut point at the base is a span of one place. Review found
/// both open to a struct literal.
#[test]
fn a_span_that_would_pin_less_than_it_reads_is_refused() {
    assert_eq!(JournalSpan::new("", 0, None), None);
    assert_eq!(JournalSpan::new(String::new(), 3, Some(9)), None);
    assert_eq!(JournalSpan::new("a-test", 5, Some(4)), None);
    assert_eq!(JournalSpan::new("a-test", u64::MAX, Some(0)), None);
    assert!(JournalSpan::new("a-test", 5, Some(5)).is_some());
    assert!(JournalSpan::new("a-test", 5, None).is_some());
}

/// A command of a record change with its place at 5 of journal 1 pins the zone at a bound of one
/// where a span reads that place, from its base through its cut point, and not where the base is
/// past it, or the cut point before it.
#[test]
fn a_span_from_outside_the_crate_pins_what_it_reads() {
    let dir = tempfile::tempdir().unwrap();
    let store = ledger(dir.path());
    let id = format!("records:{}:{}", "01".repeat(16), "ab".repeat(16));
    // Through a connection of its own, because the hook of the store is not in every build.
    rusqlite::Connection::open(dir.path().join(state::STATE_FILE))
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO commands (id, origin, actor, summary, state, problem, received_at)
             VALUES ('{id}', 'api', 'operator', 'zone records', 'failed', 'a test', 1);
             INSERT INTO command_zones VALUES ('{id}', 'a-test');
             INSERT INTO journal_places VALUES ('{id}', x'{journal}', 5);",
            journal = "01".repeat(16),
        ))
        .unwrap();
    let most = NonZeroU64::MAX;
    let limits = RecordLimits {
        caller_journal: most,
        caller_quiet: most,
        zone_journal: most,
        server_journal: most,
        audit_rows: most,
        audit_seconds: most,
        zone_pinned: NonZeroU64::MIN,
        server_pinned: most,
    };
    let request = RecordRequest {
        key: RecordKey::new([2; 16]),
        caller: "alice",
        fingerprint: [0x11; 32],
        precondition: None,
        revision: Revision::new(4),
        zone: "a-test",
        user: "operator",
        by: &tadoru_core::Acting::server(),
        summary: "zone records",
        counts_shared_quotas: true,
        kind: state::RecordKind::Change,
    };
    let admit = |bases: &JournalBases| {
        store
            .admit_record_change(
                &request,
                RecordClass::Journal,
                &limits,
                bases,
                UnixSeconds::new(100),
            )
            .unwrap()
    };
    let pinned = RecordAdmission::Bound(RecordBound::PinnedZone);
    assert_eq!(admit(&one_span(0, None)), pinned);
    assert_eq!(admit(&one_span(5, Some(5))), pinned);
    assert_eq!(admit(&one_span(6, None)), RecordAdmission::Admitted);
    assert_eq!(admit(&one_span(0, Some(4))), RecordAdmission::Admitted);
    assert_eq!(
        admit(&JournalBases::new(Revision::new(4))),
        RecordAdmission::Admitted
    );
}

/// The ledger of the state file of `state_root`, made as a start makes it where none stands.
fn ledger(state_root: &std::path::Path) -> state::ControlStore {
    let mut opened = state::state_file::open_at_start(state_root, &mut |_| {}).unwrap();
    opened.control().unwrap()
}
