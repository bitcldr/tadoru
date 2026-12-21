//! What the tests of the recovery of the changes of records build: commands, chains and files.

use std::collections::BTreeMap;
use tadoru_core::Revision;

use state::JournalPlace;
use tadoru_core::CommandId;
use zone::journal::Kind;

use super::reading::{End, FileOf, Frame};
use zone_store::journal::chain::{Chain, Recorded, Standing};

pub(super) const ZONE: &str = "a-test";

pub(super) fn command() -> CommandId {
    CommandId::new(format!("records:{}:{}", "1".repeat(32), "2".repeat(32))).unwrap()
}

pub(super) fn other() -> CommandId {
    CommandId::new("update:7").unwrap()
}

/// A journal of `ZONE` made under revision 1, which replaces `replaces` by a cut at its point, or
/// by a remake.
pub(super) fn row(id: u8, replaces: Option<(u8, u64)>, remake: bool) -> Recorded<'static> {
    Recorded {
        id: [id; 16],
        zone: Some(ZONE),
        base: 0,
        base_checksum: [0; 32],
        remake,
        first_revision: Some(Revision::new(1)),
        replaces: replaces.map(|(from, at)| ([from; 16], at)),
    }
}

/// The chain of `ZONE` of the journals `rows`, anchored at the first.
pub(super) fn chain(rows: &[Recorded<'_>]) -> Chain {
    zone_store::journal::chain::chain(ZONE, Revision::new(1), &Standing::Neither, rows, None)
        .unwrap()
}

/// A whole frame of the command with `digest`, of `kind`, with the checksum of its sequence.
pub(super) fn frame(digest: [u8; 16], kind: Kind, sequence: u64) -> (u64, Frame) {
    let checksum = [u8::try_from(sequence).unwrap(); 32];
    (
        sequence,
        Frame {
            digest,
            kind,
            checksum,
        },
    )
}

/// The file of journal `journal`, with the base `base`, the frames `frames` and the end `end`.
pub(super) fn file(journal: u8, base: u64, frames: &[(u64, Frame)], end: End) -> FileOf {
    let frames: BTreeMap<u64, Frame> = frames.iter().copied().collect();
    let header = zone::journal::Header {
        zone: zone::ZoneId::new(ZONE).unwrap(),
        id: zone::journal::JournalId::new([journal; 16]),
        base,
        base_checksum: [0; 32],
        replacement: None,
    };
    FileOf::new(header, frames, end)
}

/// The frames 1 and 2 of another command, and then `last` at 3.
pub(super) fn frames_with(last: Option<(u64, Frame)>) -> Vec<(u64, Frame)> {
    let mut frames = vec![
        frame([9; 16], Kind::Change, 1),
        frame([9; 16], Kind::Change, 2),
    ];
    frames.extend(last);
    frames
}

pub(super) fn at(journal: u8, sequence: u64) -> JournalPlace {
    JournalPlace {
        journal: [journal; 16],
        sequence,
    }
}
