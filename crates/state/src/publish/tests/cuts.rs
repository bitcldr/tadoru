//! The publication cut at every act, with every failed sync or none, then a start, then a second
//! start: each run ends with one file under the name, whole, and no side file of another file
//! beside it. The space of cuts is small, so the test runs every case, not a random draw.

use super::{
    ACTS, SYNCS, asked, at_start, hooks, lock, names, publish, salvage_root, salvaged, untouched,
};
use super::{AtStart, Event, FAILED, Kind, STOPPED};
use sqlite_base::part::{FILE, MARKER, MARKER_NEW};

/// Each row of the table of the start, made by a cut of the steps, ends as the row says, and a
/// second start finds nothing to do. Break: in the recovery, move the file alone and not its side
/// files, and an old log stands beside the new file.
#[test]
fn every_cut_with_every_failed_sync_ends_with_one_whole_file_under_the_name() {
    let fails = std::iter::once(None).chain(SYNCS.into_iter().map(Some));
    let mut rows = std::collections::BTreeSet::new();
    for fail in fails {
        for stop in std::iter::once(None).chain(ACTS.into_iter().map(Some)) {
            let root = salvage_root();
            let held = lock(root.path());
            hooks::set(fail, stop);
            let published = publish(root.path(), Kind::Salvage, &held);
            let acts = hooks::acts();
            let last = acts.last().copied();
            match &published {
                Ok(_) => assert_eq!(acts, ACTS, "{fail:?} {stop:?}"),
                Err(error) => assert!(
                    asked(error, FAILED) || asked(error, STOPPED),
                    "{fail:?} {stop:?}: {error}"
                ),
            }
            let left = names(root.path());
            let row = match (
                left.contains(MARKER),
                left.contains("state.sqlite.new"),
                left.contains(FILE),
            ) {
                (false, _, _) if left.contains(MARKER_NEW) => "the marker was never placed",
                (false, true, _) => "a new file and no marker",
                (false, false, _) => "nothing to finish",
                (true, true, _) => "the marker and the new file",
                (true, false, true) => "the marker, no new file and the file",
                (true, false, false) => "the marker and nothing under the name",
            };
            rows.insert(row);

            hooks::set(None, None);
            let found = at_start(root.path(), &held)
                .unwrap_or_else(|error| panic!("{fail:?} {stop:?}: {error}"));
            let before_the_marker = last.is_none_or(|last| {
                ACTS.iter().position(|act| *act == last)
                    < ACTS.iter().position(|act| *act == Event::PlacedMarker)
            });
            match published.is_err() && before_the_marker {
                true => untouched(root.path()),
                false => salvaged(root.path()),
            }
            let again = at_start(root.path(), &held).unwrap();
            assert_eq!(
                again,
                AtStart {
                    cleared: Vec::new(),
                    finished: None
                },
                "{fail:?} {stop:?} {found:?}"
            );
        }
    }
    assert_eq!(
        rows.into_iter().collect::<Vec<_>>(),
        [
            "a new file and no marker",
            "nothing to finish",
            "the marker and the new file",
            "the marker was never placed",
            "the marker, no new file and the file",
        ],
        "each row of the start that a cut makes"
    );
}
