use zone::journal::Kind;

use super::super::fixture::{at, chain, command, file, frame, frames_with, row};
use super::super::reading::{End, Frame, Reading};
use super::{Check, Settled, check};
use crate::command::updates::command_digest;
use crate::journal::chain::Recorded;

/// Each settled row against the frames of its command in the file: an `applied` row agrees with
/// its frame at its place alone, where the chain reads the place past the base, and with no frame
/// of it otherwise; a `failed` or `unknown` row agrees with no frame of it. In a zone with no
/// chain, an `applied` row agrees, and a `failed` or `unknown` row agrees only where the file of
/// the zone holds no frame of it, which a later revision can read again (R8B-001). A file that does
/// not read says nothing, and a zone that the start cannot read stops.
#[test]
fn each_settled_row_is_checked_against_its_frames() {
    let digest = command_digest(&command());
    let mine = frame(digest, Kind::Change, 3);
    let one = [row(1, None, false)];
    let remade = [row(1, None, false), row(2, Some((1, 0)), true)];
    let read = |rows: &[Recorded<'_>], base: u64, frames: &[(u64, Frame)], end: End| {
        let journal = if rows.len() == 1 { 1 } else { 2 };
        Reading::Read {
            chain: chain(rows),
            file: file(journal, base, frames, end),
        }
    };
    let with = |last: Option<(u64, Frame)>| frames_with(last);
    let mut later = with(Some(mine));
    later.push(frame(digest, Kind::Change, 4));
    let agrees = [
        (
            "applied at its frame",
            Settled::Applied,
            read(&one, 0, &with(Some(mine)), End::Whole),
        ),
        (
            "applied, folded",
            Settled::Applied,
            read(&one, 3, &[], End::Whole),
        ),
        (
            "applied, remade",
            Settled::Applied,
            read(&remade, 0, &[], End::Whole),
        ),
        (
            "failed with no frame",
            Settled::Failed,
            read(&one, 0, &with(None), End::Whole),
        ),
        (
            "unknown with no frame",
            Settled::Unknown,
            read(&one, 0, &with(None), End::Short),
        ),
        (
            "failed in a zone with no chain and no file",
            Settled::Failed,
            Reading::NoChain { file: Ok(None) },
        ),
        (
            "failed in a zone with no chain, whose file holds no frame of it",
            Settled::Failed,
            Reading::NoChain {
                file: Ok(Some(file(1, 0, &with(None), End::Whole))),
            },
        ),
        (
            "applied in a zone with no chain",
            Settled::Applied,
            Reading::NoChain {
                file: Err("a file that does not read".into()),
            },
        ),
    ];
    for (case, settled, reading) in agrees {
        assert_eq!(
            check(&command(), settled, at(1, 3), &reading),
            Check::Agrees,
            "{case}"
        );
    }
    let stops = [
        (
            "applied with no frame",
            Settled::Applied,
            read(&one, 0, &with(None), End::Whole),
            "no frame there",
        ),
        (
            "applied at a frame of another",
            Settled::Applied,
            read(
                &one,
                0,
                &with(Some(frame([9; 16], Kind::Change, 3))),
                End::Whole,
            ),
            "of another command",
        ),
        (
            "applied at a frame of another kind",
            Settled::Applied,
            read(
                &one,
                0,
                &with(Some(frame(digest, Kind::Thaw, 3))),
                End::Whole,
            ),
            "of kind thaw",
        ),
        (
            "applied twice",
            Settled::Applied,
            read(&one, 0, &later, End::Whole),
            "at [3, 4]",
        ),
        (
            "applied, folded, with a frame of it after",
            Settled::Applied,
            read(&one, 3, &[frame(digest, Kind::Change, 4)], End::Whole),
            "at [4]",
        ),
        (
            "failed with its frame",
            Settled::Failed,
            read(&one, 0, &with(Some(mine)), End::Whole),
            "at [3]",
        ),
        (
            "unknown with its frame",
            Settled::Unknown,
            read(&one, 0, &with(Some(mine)), End::Whole),
            "at [3]",
        ),
        (
            "unknown in a zone with no chain, whose file holds its frame",
            Settled::Unknown,
            Reading::NoChain {
                file: Ok(Some(file(1, 0, &with(Some(mine)), End::Whole))),
            },
            "which a later revision can read again, holds a frame of it at [3]",
        ),
        (
            "a zone that the start cannot read",
            Settled::Applied,
            Reading::Unsure("a ledger that does not answer".into()),
            "cannot check it: a ledger that does not answer",
        ),
    ];
    for (case, settled, reading, part) in stops {
        let checked = check(&command(), settled, at(1, 3), &reading);
        assert!(
            matches!(&checked, Check::Stop(reason) if reason.contains(part) && reason.contains(command().as_str())),
            "{case}: {checked:?}"
        );
    }
    let unread = [
        (
            Settled::Applied,
            Reading::Unread {
                chain: chain(&one),
                why: "a header of another zone".into(),
                base: None,
            },
        ),
        (Settled::Applied, read(&one, 0, &with(None), End::Damaged)),
        // A frame of a settled `failed` row can be past the damage (R8AA-006 f).
        (Settled::Failed, read(&one, 0, &with(None), End::Damaged)),
        (
            Settled::Failed,
            Reading::NoChain {
                file: Err("a file that does not read".into()),
            },
        ),
        (
            Settled::Unknown,
            Reading::NoChain {
                file: Ok(Some(file(1, 0, &with(None), End::Damaged))),
            },
        ),
    ];
    for (settled, reading) in unread {
        assert!(
            matches!(
                check(&command(), settled, at(1, 3), &reading),
                Check::Unread(_)
            ),
            "{settled:?}: {reading:?}"
        );
    }
    let results = [
        state::PlacedResult::Pending,
        state::PlacedResult::Applied,
        state::PlacedResult::Failed,
        state::PlacedResult::Unknown,
    ];
    assert_eq!(
        results.map(Settled::of),
        [
            None,
            Some(Settled::Applied),
            Some(Settled::Failed),
            Some(Settled::Unknown)
        ]
    );
}
