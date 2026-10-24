use state::JournalPlace;
use tadoru_core::CommandId;
use zone::journal::Kind;

use super::super::fixture::{at, chain, command, file, frame, frames_with, other, row};
use super::super::reading::{End, FileOf, Reading};
use super::{DROPPED, Decision, NO_FRAME, OTHER_FRAME, decide};
use crate::command::updates::command_digest;
use crate::journal::chain::{Chain, Recorded};

fn no_holder(_: JournalPlace) -> Result<Option<CommandId>, String> {
    Ok(None)
}

fn stops(decision: &Decision, part: &str) -> bool {
    matches!(decision, Decision::Stop(reason) if reason.contains(part) && reason.contains(command().as_str()))
}

/// Each case of a pending row at sequence 3 of journal 1, against a journal that holds the frames
/// 1 and 2 of another command and then what the case says (ADR-095 Decision 6 step 1, ADR-170).
/// A journal that the running revision does not read keeps the row for a later build. A cut below
/// the place settles it `unknown` before a file that does not read keeps it pending (R8AA-006 g).
#[test]
fn each_reading_decides_a_pending_row() {
    let digest = command_digest(&command());
    let mine = frame(digest, Kind::Change, 3);
    let one = [row(1, None, false)];
    let read = |chain: Chain, file: FileOf| Reading::Read { chain, file };
    let current = |last, end| read(chain(&one), file(1, 0, &frames_with(last), end));
    let cases: Vec<(&str, Reading, Decision)> = vec![
        (
            "no chain",
            Reading::NoChain { file: Ok(None) },
            Decision::NotRead,
        ),
        (
            "a zone that the start cannot read",
            Reading::Unsure("a ledger that does not answer".into()),
            Decision::Pending("a ledger that does not answer".into()),
        ),
        (
            "a chain that does not reach the journal",
            read(chain(&[row(2, None, false)]), file(2, 0, &[], End::Whole)),
            Decision::NotRead,
        ),
        (
            "a cut below the place",
            read(
                chain(&[row(1, None, false), row(2, Some((1, 2)), false)]),
                file(2, 0, &frames_with(None), End::Whole),
            ),
            Decision::Unknown(DROPPED),
        ),
        (
            "a remake after the journal",
            read(
                chain(&[row(1, None, false), row(2, Some((1, 0)), true)]),
                file(2, 0, &[], End::Whole),
            ),
            Decision::Unknown(DROPPED),
        ),
        (
            "two cuts, the first below the place",
            read(
                chain(&[
                    row(1, None, false),
                    row(2, Some((1, 2)), false),
                    row(3, Some((2, 5)), false),
                ]),
                file(
                    3,
                    0,
                    &frames_with(Some(frame([8; 16], Kind::Change, 3))),
                    End::Whole,
                ),
            ),
            Decision::Unknown(DROPPED),
        ),
        (
            "a file that does not read",
            Reading::Unread {
                chain: chain(&one),
                why: "the header is damaged".into(),
                base: None,
            },
            Decision::Pending("the header is damaged".into()),
        ),
        (
            "a file that does not read, after a cut below the place",
            Reading::Unread {
                chain: chain(&[row(1, None, false), row(2, Some((1, 2)), false)]),
                why: "the header is damaged".into(),
                base: None,
            },
            Decision::Unknown(DROPPED),
        ),
        (
            "its frame",
            current(Some(mine), End::Whole),
            Decision::Candidate {
                current: [1; 16],
                checksum: [3; 32],
            },
        ),
        (
            "its frame, through a cut at the place",
            read(
                chain(&[row(1, None, false), row(2, Some((1, 3)), false)]),
                file(2, 0, &frames_with(Some(mine)), End::Damaged),
            ),
            Decision::Candidate {
                current: [2; 16],
                checksum: [3; 32],
            },
        ),
        (
            "a frame of another command",
            current(Some(frame([9; 16], Kind::Change, 3)), End::Whole),
            Decision::Failed(OTHER_FRAME),
        ),
        (
            "a frame of another command, through a cut",
            read(
                chain(&[row(1, None, false), row(2, Some((1, 4)), false)]),
                file(
                    2,
                    0,
                    &frames_with(Some(frame([9; 16], Kind::Change, 3))),
                    End::Whole,
                ),
            ),
            Decision::Failed(OTHER_FRAME),
        ),
        (
            "no frame",
            current(None, End::Whole),
            Decision::Failed(NO_FRAME),
        ),
        ("a torn frame", current(None, End::Short), Decision::Torn),
        (
            "damage after the frame before",
            current(None, End::Damaged),
            Decision::Pending("the journal is damaged after transaction 2".into()),
        ),
        (
            "a journal that ends before the frame before",
            read(chain(&one), file(1, 0, &frames_with(None)[..1], End::Whole)),
            Decision::Pending(
                "the journal ends at 1, which is not the transaction just before its place 3"
                    .into(),
            ),
        ),
    ];
    for (case, reading, expected) in cases {
        assert_eq!(
            decide(&command(), at(1, 3), None, &reading, &no_holder),
            expected,
            "{case}"
        );
    }
}

/// The cases that stop the zone and keep the row pending: a base at or past the place (ADR-170
/// point 2), in a file that reads or in one that does not (R8A-003), a frame of its command of
/// another kind, a cut that should keep the place and lacks it, and its frame at a place that the
/// ledger gives to another command, in the intended journal or in the journal of a cut. A place
/// that the ledger gives to the command itself, with no frame of it there, stops the zone, in the
/// intended journal and in the journal of a cut (R8A-004). So does a frame of the command at
/// another place, where the row would settle `failed` or `unknown` (R8AA-005). A holder that the
/// ledger cannot give keeps the row pending.
#[test]
fn a_reading_that_disagrees_stops_the_zone() {
    let digest = command_digest(&command());
    let mine = frame(digest, Kind::Change, 3);
    let one = [row(1, None, false)];
    let cut = [row(1, None, false), row(2, Some((1, 3)), false)];
    let read = |rows: &[Recorded<'_>], file: FileOf| Reading::Read {
        chain: chain(rows),
        file,
    };
    for (case, base) in [("a base at the place", 3), ("a base past it", 4)] {
        let decision = decide(
            &command(),
            at(1, 3),
            None,
            &read(&one, file(1, base, &[], End::Whole)),
            &no_holder,
        );
        assert!(
            stops(&decision, &format!("the base {base}")),
            "{case}: {decision:?}"
        );
    }
    let unread = Reading::Unread {
        chain: chain(&one),
        why: "the journal ends short".into(),
        base: Some(4),
    };
    let decision = decide(&command(), at(1, 3), None, &unread, &no_holder);
    assert!(
        stops(&decision, "the base 4 of journal 01010101") && stops(&decision, "its place 3"),
        "{decision:?}"
    );
    let decision = decide(
        &command(),
        at(1, 3),
        None,
        &read(
            &one,
            file(
                1,
                0,
                &frames_with(Some(frame(digest, Kind::Freeze, 3))),
                End::Whole,
            ),
        ),
        &no_holder,
    );
    assert!(stops(&decision, "of kind freeze"), "{decision:?}");
    let mine_held = command();
    let another = frames_with(Some(frame([9; 16], Kind::Change, 3)));
    for (case, frames) in [("no frame", frames_with(None)), ("another frame", another)] {
        let decision = decide(
            &command(),
            at(1, 3),
            Some(&mine_held),
            &read(&one, file(1, 0, &frames, End::Whole)),
            &no_holder,
        );
        assert!(
            stops(&decision, "gives its place 3 of journal 01010101"),
            "{case}: {decision:?}"
        );
    }
    let mine_in_cut = |place: JournalPlace| {
        assert_eq!(place, at(2, 3));
        Ok(Some(command()))
    };
    let decision = decide(
        &command(),
        at(1, 3),
        None,
        &read(
            &[row(1, None, false), row(2, Some((1, 4)), false)],
            file(
                2,
                0,
                &frames_with(Some(frame([9; 16], Kind::Change, 3))),
                End::Whole,
            ),
        ),
        &mine_in_cut,
    );
    assert!(stops(&decision, "gives its place 3"), "{decision:?}");
    let elsewhere = [
        frame(digest, Kind::Change, 1),
        frame([9; 16], Kind::Change, 2),
    ];
    for (case, rows) in [
        ("no frame at its place", &one[..]),
        (
            "a cut below its place",
            &[row(1, None, false), row(2, Some((1, 2)), false)][..],
        ),
    ] {
        let journal = if rows.len() == 1 { 1 } else { 2 };
        let decision = decide(
            &command(),
            at(1, 3),
            None,
            &read(rows, file(journal, 0, &elsewhere, End::Whole)),
            &no_holder,
        );
        assert!(
            stops(&decision, "a frame of it at [1]"),
            "{case}: {decision:?}"
        );
    }
    let decision = decide(
        &command(),
        at(1, 3),
        None,
        &read(&cut, file(2, 0, &frames_with(None), End::Whole)),
        &no_holder,
    );
    assert!(stops(&decision, "lacks transaction 3"), "{decision:?}");
    let held = other();
    let decision = decide(
        &command(),
        at(1, 3),
        Some(&held),
        &read(&one, file(1, 0, &frames_with(Some(mine)), End::Whole)),
        &no_holder,
    );
    assert!(
        stops(&decision, "gives that place to update:7"),
        "{decision:?}"
    );
    let decision = decide(
        &command(),
        at(1, 3),
        Some(&mine_held),
        &read(&one, file(1, 0, &frames_with(Some(mine)), End::Whole)),
        &no_holder,
    );
    assert!(
        matches!(decision, Decision::Candidate { .. }),
        "{decision:?}"
    );
    let cut_file = || file(2, 0, &frames_with(Some(mine)), End::Whole);
    let other_in_cut = |place: JournalPlace| {
        assert_eq!(place, at(2, 3));
        Ok(Some(other()))
    };
    let decision = decide(
        &command(),
        at(1, 3),
        None,
        &read(&cut, cut_file()),
        &other_in_cut,
    );
    assert!(
        stops(&decision, "gives that place to update:7"),
        "{decision:?}"
    );
    let unread = |_: JournalPlace| Err("a ledger that does not answer".to_owned());
    let decision = decide(&command(), at(1, 3), None, &read(&cut, cut_file()), &unread);
    assert_eq!(
        decision,
        Decision::Pending(
            "the ledger cannot give the holder of its place: a ledger that does not answer".into()
        )
    );
}

/// The stored answers of a start, in their bytes: `not-in-journal` and `unknown`, each `500` with
/// its title and its detail, and the problem of the command apart from the body.
#[test]
fn the_answers_of_a_start_have_their_bytes() {
    let id = command();
    let ids = id.as_str();
    let Some(state::RecordSettlement::Failed {
        status,
        problem,
        body,
    }) = super::not_in_journal(&id, NO_FRAME)
    else {
        panic!("failed")
    };
    assert_eq!((status.get(), problem.as_str()), (500, NO_FRAME));
    assert_eq!(
        String::from_utf8(body.as_bytes().to_vec()).unwrap(),
        format!(
            "{{\"type\":\"/problems/not-in-journal\",\"title\":\"The journal holds no change\",\
             \"status\":500,\"detail\":\"The start found no whole frame of this change at its \
             place in the journal\",\"rule\":\"not-in-journal\",\"command\":\"{ids}\"}}"
        )
    );
    let Some(state::RecordSettlement::Unknown { problem, body }) = super::unknown(&id, DROPPED)
    else {
        panic!("unknown")
    };
    assert_eq!(problem, DROPPED);
    assert_eq!(
        String::from_utf8(body.as_bytes().to_vec()).unwrap(),
        format!(
            "{{\"type\":\"/problems/unknown\",\"title\":\"The outcome of the change is not \
             known\",\"status\":500,\"detail\":\"Read the records before you send the change \
             again\",\"rule\":\"unknown\",\"command\":\"{ids}\"}}"
        )
    );
}
