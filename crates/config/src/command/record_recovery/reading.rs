//! What a start reads of the journal of a zone with rows of changes of records, once for every row
//! of the zone (ADR-095 Decision 6, step 1, as ADR-170 amends it): the chain under the running
//! revision, and the file of its current journal by sequence and by command.

use std::collections::{BTreeMap, HashMap};

use tadoru_core::CommandId;
use zone::journal::Kind;

use crate::journal::chain::Chain;

/// A whole frame of the current journal: the digest of its command, its kind and its checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Frame {
    pub(super) digest: [u8; 16],
    pub(super) kind: Kind,
    pub(super) checksum: [u8; 32],
}

/// How the reading of a journal file ends after its last whole frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    Whole,
    Short,
    Damaged,
}

/// What a start read of the file of the current journal of a zone, once for every row of it: its
/// header, each whole frame by its sequence and by the digest of its command, and how it ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileOf {
    header: zone::journal::Header,
    frames: BTreeMap<u64, Frame>,
    by_digest: HashMap<[u8; 16], Vec<u64>>,
    pub(super) end: End,
}

impl FileOf {
    /// The file that `reading` read.
    pub(super) fn of(reading: &zone::journal::Reading) -> Self {
        let frames = reading
            .transactions
            .iter()
            .map(|(transaction, checksum)| {
                let frame = Frame {
                    digest: transaction.command,
                    kind: transaction.kind,
                    checksum: *checksum,
                };
                (transaction.sequence, frame)
            })
            .collect();
        let end = match reading.end {
            zone::journal::End::Whole => End::Whole,
            zone::journal::End::Short { .. } => End::Short,
            zone::journal::End::Damaged { .. } => End::Damaged,
        };
        Self::new(reading.header.clone(), frames, end)
    }

    /// The file with the header `header`, the whole frames `frames` and the end `end`.
    pub(super) fn new(
        header: zone::journal::Header,
        frames: BTreeMap<u64, Frame>,
        end: End,
    ) -> Self {
        let mut by_digest: HashMap<[u8; 16], Vec<u64>> = HashMap::new();
        for (sequence, frame) in &frames {
            by_digest.entry(frame.digest).or_default().push(*sequence);
        }
        Self {
            header,
            frames,
            by_digest,
            end,
        }
    }

    /// The header of the file.
    // The version of a settlement reads it from task 8b1c on, and the settlement from task 8b1d.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn header(&self) -> &zone::journal::Header {
        &self.header
    }

    /// The id of the journal that the file holds.
    pub(super) fn journal(&self) -> [u8; 16] {
        self.header.id.octets()
    }

    /// The base of its header.
    pub(super) fn base(&self) -> u64 {
        self.header.base
    }

    /// The whole frame at `sequence`, where the file holds one.
    pub(super) fn frame(&self, sequence: u64) -> Option<&Frame> {
        self.frames.get(&sequence)
    }

    /// The sequence of the last whole frame, or the base where the file holds none.
    pub(super) fn last(&self) -> u64 {
        self.frames
            .keys()
            .next_back()
            .copied()
            .unwrap_or(self.header.base)
    }

    /// The sequences of the whole frames of the command with `digest`, in order.
    pub(super) fn of_digest(&self, digest: &[u8; 16]) -> &[u64] {
        self.by_digest.get(digest).map_or(&[], Vec::as_slice)
    }
}

/// What a start read of a zone with rows, under the running revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Reading {
    /// The running revision gives the zone no chain: it is not in it, it is listed with no anchor,
    /// or nothing anchors it. `file` is what the file of the zone holds, where it is a journal of
    /// the zone, `None` where no file is there, or why it does not read. No revision of this one
    /// replays it, but a later revision can bind it again (R8B-001).
    NoChain {
        file: Result<Option<FileOf>, String>,
    },
    /// The start cannot read the zone, for this reason, and a reading of a generation can serve
    /// what its journal holds: the ledger could not give the chain, or a new journal of the zone
    /// did not finish. A pending row stays pending, and a settled row stops its zone, because its
    /// check did not run (R8Q-006).
    Unsure(String),
    /// The chain, and why the file of its current journal does not read as the start reads it:
    /// it is lost, damaged, of another zone, or it does not hold the marks of the revision. `base`
    /// is the base of its header, where the header reads and names the current journal of the
    /// chain, which the rule of a base past a pending place reads first (ADR-170 point 2).
    Unread {
        chain: Chain,
        why: String,
        base: Option<u64>,
    },
    /// The chain, and the file of its current journal.
    Read { chain: Chain, file: FileOf },
}

/// The reason of the stop of a zone at a start, where the ledger and the journal disagree on the
/// change of records `command`, as `what` says.
pub(in crate::command) fn stop_reason(command: &CommandId, what: &str) -> String {
    format!(
        "the ledger and the journal disagree on the change of records {command}: {what}. The zone \
         answers SERVFAIL and takes no change until the server stops, and the next start checks \
         it again"
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
