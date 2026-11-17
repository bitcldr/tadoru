//! The look at the old copy of the telemetry store after a change of place (task 17 of
//! `11-console-parity/04-logs-and-stats.md`, ADR-363): the judgement of the facts that it reads,
//! and the absolute directory that it names. The server never deletes the old copy.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use super::old_copy::{AtName, Facts, Gone, Looked, RuntimeRoot, Verdict, Watch, judge};
use super::place_file::{BootId, Cleanup, Recorded};
use super::{Place, Root, StoreId};

const BOOT: BootId = BootId::from_bytes([7; 16]);
const OTHER_BOOT: BootId = BootId::from_bytes([8; 16]);

/// Each case of the look, from its facts alone. Break: take another identity as `Left`, drop the
/// check of a place that overlaps, or end the record of a runtime root that moved.
#[test]
fn the_judgement_of_each_case() {
    let state = |any, overlaps| Facts::State { any, overlaps };
    assert_eq!(
        judge(&state(true, false)),
        Verdict::Left {
            boot_unknown: false
        }
    );
    assert_eq!(judge(&state(false, false)), Verdict::Gone(Gone::Missing));
    assert_eq!(judge(&state(true, true)), Verdict::Overlaps);
    let runtime = |root, at_name, recorded_boot, boot| Facts::Runtime {
        root,
        at_name,
        recorded: (2, 9),
        recorded_boot,
        boot,
    };
    let on = RuntimeRoot::On(2);
    let directory = |identity, empty, overlaps| AtName::Directory {
        identity,
        empty,
        overlaps,
    };
    let cases = [
        (
            runtime(on, AtName::Missing, Some(BOOT), Some(BOOT)),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(on, AtName::NotDirectory, Some(BOOT), Some(BOOT)),
            Verdict::Gone(Gone::NotDirectory),
        ),
        (
            runtime(on, directory((2, 9), false, true), Some(BOOT), Some(BOOT)),
            Verdict::Overlaps,
        ),
        (
            runtime(on, directory((2, 8), false, false), Some(BOOT), Some(BOOT)),
            Verdict::Gone(Gone::OtherIdentity),
        ),
        (
            runtime(
                on,
                directory((2, 9), false, false),
                Some(BOOT),
                Some(OTHER_BOOT),
            ),
            Verdict::Gone(Gone::Rebooted),
        ),
        (
            runtime(
                RuntimeRoot::Missing,
                AtName::Missing,
                Some(BOOT),
                Some(OTHER_BOOT),
            ),
            Verdict::Gone(Gone::Rebooted),
        ),
        (
            runtime(
                RuntimeRoot::Missing,
                AtName::Missing,
                Some(BOOT),
                Some(BOOT),
            ),
            Verdict::RootMoved { missing: true },
        ),
        (
            runtime(RuntimeRoot::On(3), AtName::Missing, Some(BOOT), Some(BOOT)),
            Verdict::RootMoved { missing: false },
        ),
        (
            runtime(RuntimeRoot::On(3), AtName::Missing, None, Some(BOOT)),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(on, directory((2, 9), true, false), Some(BOOT), Some(BOOT)),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(on, directory((2, 9), false, false), Some(BOOT), Some(BOOT)),
            Verdict::Left {
                boot_unknown: false,
            },
        ),
        (
            runtime(on, directory((2, 9), false, false), None, Some(BOOT)),
            Verdict::Left { boot_unknown: true },
        ),
        (
            runtime(on, directory((2, 9), false, false), Some(BOOT), None),
            Verdict::Left { boot_unknown: true },
        ),
    ];
    for (facts, verdict) in cases {
        assert_eq!(judge(&facts), verdict, "{facts:?}");
    }
}

/// The report names the directory as an absolute path, so it names the same directory from any
/// working directory, also for a root given as a relative path (reviews PC-X-002 and PC-A-006).
/// Break: report the path as given.
#[test]
fn the_report_names_an_absolute_directory() {
    let watch = Watch {
        state_root: PathBuf::from("no/such/state"),
        runtime_root: PathBuf::from("no/such/run"),
        recorded: Recorded {
            place: Place::new(Root::Runtime, StoreId::from_bytes([1; 16])),
            identity: (1, 1),
            boot: Some(BOOT),
            cleanup: Some(Cleanup {
                place: Place::new(Root::State, StoreId::from_bytes([1; 16])),
                identity: (1, 2),
                boot: Some(BOOT),
            }),
        },
        running: None,
    };
    match watch.look() {
        Looked::Unread { directory, .. } => {
            assert!(directory.is_absolute(), "{directory:?}");
            assert!(directory.ends_with("no/such/state"), "{directory:?}");
        }
        other => panic!("{other:?}"),
    }
}
