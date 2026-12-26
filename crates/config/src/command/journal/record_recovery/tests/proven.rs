//! What a start proves of the journal of a zone that it can serve only signed. The other zone of
//! each fixture is the control.

use super::*;
use crate::command::journal::updates::{Source, command_digest};
use crate::command::signing::guard::tests::serve_signed;

/// The sequence, the checksum and the command of the last frame of `source`, where it is accepted.
pub(super) fn last_of(source: &Source) -> Option<(u64, [u8; 32], [u8; 16])> {
    match source {
        Source::Accepted { end, .. } => end
            .last
            .map(|last| (last.sequence, last.checksum, last.command)),
        _ => None,
    }
}

/// The start proves the journal of a protected zone: its id, the last frame with its command, and
/// the content of the zone with the frame in it. A frame cut short goes first. The zone beside it
/// has no proof, and a zone with no journal is said to have none.
/// Breaks: the last frame is the one before it. The digest is the one of the files. A zone with no
/// journal is not known. The short frame is a reason for no proof.
#[test]
fn a_start_proves_the_journal_of_a_protected_zone() {
    for short in [false, true] {
        let (dir, manager, live) = two_zones();
        let more = update("u2", add("b", 2));
        manager
            .zones()
            .submit_update(more, UnixSeconds::new(102))
            .unwrap();
        let serves = |live: &Live| {
            let zones = live.load().zones.clone();
            zones
                .iter()
                .find(|zone| *zone.id() == id())
                .unwrap()
                .source_digest()
        };
        let content = serves(&live);
        drop(manager);
        let held = std::fs::read(journal(&dir)).unwrap();
        if short {
            super::signed::torn(&dir, 20);
        }
        let journal_id = file_journal(&dir);
        serve_signed(&dir, "example.test");
        for start in [1, 2] {
            let (_manager, _live, replayed) = restarted_with(&dir, |_| {});
            let source = replayed.source_of(&id());
            let read = zone::journal::outline(&held).unwrap();
            let last = read.frames.last().unwrap();
            assert_eq!(last.command, command_digest(&CommandId::new("u2").unwrap()));
            assert_eq!(
                last_of(source),
                Some((2, last.checksum, last.command)),
                "{start}"
            );
            let Source::Accepted {
                journal: of,
                source: digest,
                ..
            } = source
            else {
                panic!("{source:?}");
            };
            assert_eq!((*of, *digest), (journal_id, content), "start {start}");
            assert_eq!(std::fs::read(journal(&dir)).unwrap(), held, "start {start}");
            assert_eq!(*replayed.source_of(&other_id()), Source::Unknown);
        }
    }

    let (dir, manager, _live) = serving();
    drop(manager);
    serve_signed(&dir, "example.test");
    let (_manager, _live, replayed) = restarted_with(&dir, |_| {});
    assert!(matches!(
        replayed.source_of(&id()),
        Source::NoJournal { .. }
    ));
}

/// A journal that is damaged, that is gone, or that belongs to nobody the ledger knows proves
/// nothing, and no octet of it goes.
/// Breaks: a stopped zone counts as read. A missing journal that the ledger knows counts as none.
#[test]
fn a_journal_that_does_not_read_proves_nothing() {
    for case in ["damaged", "gone"] {
        let (dir, manager, _live) = two_zones();
        drop(manager);
        let path = journal(&dir);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(&[0xff; 64]);
        match case {
            "damaged" => std::fs::write(&path, &bytes).unwrap(),
            _ => std::fs::remove_file(&path).unwrap(),
        }
        serve_signed(&dir, "example.test");
        for start in [1, 2] {
            let (_manager, _live, replayed) = restarted_with(&dir, |_| {});
            assert_eq!(
                *replayed.source_of(&id()),
                Source::Unknown,
                "{case}, {start}"
            );
            match case {
                "damaged" => assert_eq!(std::fs::read(&path).unwrap(), bytes),
                _ => assert!(!path.exists()),
            }
        }
    }
}
