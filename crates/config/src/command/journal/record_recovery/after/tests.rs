use tadoru_core::Revision;
use zone::journal::Kind;

use super::super::fixture::{ZONE, at, chain, command, file, frame, frames_with, row};
use super::super::reading::End;
use super::unproved;
use crate::command::journal::updates::{Head, command_digest};
use crate::generation::JournalMark;
use zone_store::journal::chain::Standing;

fn head(journal: u8, sequence: u64) -> Option<Head> {
    Some(Head::At {
        place: at(journal, sequence),
        history: [0; 32],
        revision: 1,
        header_base: 0,
    })
}

/// The replay serves a candidate at sequence 3 of journal 1 only where the chain of the revision
/// that it published reads the place through cuts alone, its head is in the current journal at or
/// past the place and past the floor, and the frame there is the one that the recovery read. A
/// remake whose own numbering reaches sequence 3 again, with a copy of the frame there, does not
/// count.
#[test]
fn the_replay_serves_a_candidate_through_cuts_alone() {
    let digest = command_digest(&command());
    let mine = frame(digest, Kind::Change, 3);
    let one = chain(&[row(1, None, false)]);
    let cut = chain(&[row(1, None, false), row(2, Some((1, 3)), false)]);
    let remade = chain(&[row(1, None, false), row(2, Some((1, 0)), true)]);
    let mark = JournalMark {
        journal: [1; 16],
        sequence: 3,
        checksum: [3; 32],
    };
    let rows = [row(1, None, false)];
    let marked = zone_store::journal::chain::chain(
        ZONE,
        Revision::new(1),
        &Standing::Marked(mark),
        &rows,
        None,
    )
    .unwrap();
    let with = |journal: u8, last: Option<(u64, super::super::reading::Frame)>| {
        file(journal, 0, &frames_with(last), End::Whole)
    };
    let other_sum = (
        3,
        super::super::reading::Frame {
            checksum: [4; 32],
            ..mine.1
        },
    );
    for (case, chain, file, head, served) in [
        ("its journal", &one, with(1, Some(mine)), head(1, 3), true),
        (
            "a cut at its place",
            &cut,
            with(2, Some(mine)),
            head(2, 3),
            true,
        ),
        (
            "a remake that reaches it again",
            &remade,
            with(2, Some(mine)),
            head(2, 3),
            false,
        ),
        ("no head", &one, with(1, Some(mine)), None, false),
        (
            "a head before it",
            &one,
            with(1, Some(mine)),
            head(1, 2),
            false,
        ),
        (
            "a head of another journal",
            &one,
            with(1, Some(mine)),
            head(9, 3),
            false,
        ),
        (
            "another checksum",
            &one,
            with(1, Some(other_sum)),
            head(1, 3),
            false,
        ),
        (
            "files that hold it",
            &marked,
            with(1, Some(mine)),
            head(1, 3),
            false,
        ),
    ] {
        let why = unproved(&command(), at(1, 3), [3; 32], chain, &file, head);
        assert_eq!(why.is_none(), served, "{case}: {why:?}");
    }
}

/// A torn row at sequence 3 of journal 1 settles only where the replay cut a short frame of its
/// zone, in its journal, right after the transaction before its place: not in another zone, not in
/// another journal, and not after another transaction.
#[test]
fn a_torn_row_settles_only_after_the_cut_of_its_frame() {
    let zone = zone::ZoneId::new(ZONE).unwrap();
    let other = zone::ZoneId::new("other-test").unwrap();
    let row = super::Recovering::new(
        state::RecordKey::new([1; 16]),
        command(),
        zone.clone(),
        (1, at(1, 3)),
        super::Waits::Torn,
    );
    for (case, torn, cut) in [
        ("its frame", vec![(zone.clone(), [1; 16], 2)], true),
        ("another zone", vec![(other, [1; 16], 2)], false),
        ("another journal", vec![(zone.clone(), [2; 16], 2)], false),
        (
            "after another transaction",
            vec![(zone.clone(), [1; 16], 1)],
            false,
        ),
        ("no cut", Vec::new(), false),
    ] {
        assert_eq!(super::cut_its_frame(&row, &torn), cut, "{case}");
    }
}
