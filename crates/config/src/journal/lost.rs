//! Whether the current journal of a zone is lost (ADR-079).
//!
//! The function reads no file and no database. Its caller gives it the chain of the zone, how the
//! file of the zone reads, and the pairs that the ledger, the marks and the heads of this process
//! know. Every reader of the marks asks it the same question: the start, `bound` and
//! `zone_states`, and later the recovery and the journal commands.

use zone::journal::Header;

use super::chain::Chain;

/// How the file of a zone reads, for the lost rule. A file that does not read for another reason
/// (it cannot be opened, it is damaged, or its header names another zone) is no `FileReading`:
/// the caller stops the zone for that reason (ADR-078) before it asks this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileReading<'a> {
    /// No file is there, and `zones/` and the directory of the zone are each a directory or absent.
    Missing,
    /// The file is shorter than a header. Where the ledger records the journal in place, this file
    /// does not read, and the caller stops the zone for that even where it is not lost.
    HeaderCutShort,
    /// The file holds a journal of the zone: its header, and the sequence of its last whole frame,
    /// or its header base where it holds no frame.
    Holds { header: &'a Header, end: u64 },
}

/// Why the current journal of a zone is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lost {
    /// A pair that counts for the current journal is past the end of its file.
    PastTheEnd { journal: [u8; 16], sequence: u64 },
    /// The file holds a journal outside the chain, or one that the chain replaced.
    OtherJournal { journal: [u8; 16] },
    /// The file is missing or its header is cut short, the ledger records the journal in place,
    /// and a waiting command names the zone or names none.
    MissingAndWaitedFor,
    /// The file is missing, and the ledger cannot be read.
    MissingWithNoLedger,
}

impl core::fmt::Display for Lost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let hex =
            |id: &[u8; 16]| -> String { id.iter().map(|octet| format!("{octet:02x}")).collect() };
        match self {
            Self::PastTheEnd { journal, sequence } => write!(
                f,
                "the journal does not reach sequence {sequence} of journal {}, which is known",
                hex(journal)
            ),
            Self::OtherJournal { journal } => write!(
                f,
                "the file holds journal {}, which is not the current journal of the zone",
                hex(journal)
            ),
            Self::MissingAndWaitedFor => f.write_str(
                "the journal is missing or its header is cut short, and a waiting command can \
                 have written to it",
            ),
            Self::MissingWithNoLedger => {
                f.write_str("the journal is missing, and the ledger cannot be read")
            }
        }
    }
}

/// What a reader knows besides the chain and the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Known {
    /// The ledger records the current journal in place.
    pub in_place: bool,
    /// A command that an earlier run left at `received` names the zone, or names no zone.
    /// `bound` gives `false`, because its own update is at `received`.
    pub waiting: bool,
}

/// Whether the current journal of `chain` is lost, and why (ADR-079).
///
/// `pairs` are the pairs of a journal id and a sequence that the reader knows: the places and the
/// highest sequences of the ledger, the marks of the running revision, and a head of this process.
/// The point of the cut that made the current journal is a pair too, and this adds it. These are
/// the pairs of ADR-079. The floor is not one: a remake holds its own header base, and the base
/// mark comes in with the marks. A pair that does not count for the current journal is no reason
/// for a stop. A missing file and a header cut short end at the floor.
///
/// The checks go in a fixed order: another journal in the file, then a pair past the end, then a
/// missing file that a waiting command can have written to. A pair is read against the end of the
/// current journal, so another journal in the file is the first reason. The order changes only
/// the reason that is given.
pub fn lost(
    chain: &Chain,
    file: FileReading<'_>,
    pairs: impl IntoIterator<Item = ([u8; 16], u64)>,
    known: Known,
) -> Option<Lost> {
    let current = chain.current();
    let end = match file {
        FileReading::Holds { header, .. } if header.id.octets() != current => {
            return Some(Lost::OtherJournal {
                journal: header.id.octets(),
            });
        }
        FileReading::Holds { end, .. } => end,
        FileReading::Missing | FileReading::HeaderCutShort => chain.floor().sequence,
    };
    let past = pairs
        .into_iter()
        .chain(chain.cut_point())
        .find(|(journal, sequence)| *sequence > end && chain.counts(*journal, *sequence));
    if let Some((journal, sequence)) = past {
        return Some(Lost::PastTheEnd { journal, sequence });
    }
    match file {
        FileReading::Missing | FileReading::HeaderCutShort if known.in_place && known.waiting => {
            Some(Lost::MissingAndWaitedFor)
        }
        _ => None,
    }
}

/// Whether the journal of a zone is lost where the ledger cannot be read, so no chain is known. A
/// missing file is, where something says that the zone had a journal (`had_one`): the running
/// revision marks or lists it, a head of this process names it, or the directory of the zone is
/// there, which only the create of a journal makes (ADR-080). Any other file is not lost by this
/// rule.
pub fn lost_without_ledger(file: FileReading<'_>, had_one: bool) -> Option<Lost> {
    (file == FileReading::Missing && had_one).then_some(Lost::MissingWithNoLedger)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::generation::JournalMark;
    use crate::journal::chain::{Recorded, Standing, chain};
    use zone::ZoneId;
    use zone::journal::{JournalId, Replacement};

    const ZONE: &str = "a-test";

    fn row(id: u8, replaces: Option<(u8, u64)>, remake: bool) -> Recorded<'static> {
        Recorded {
            id: [id; 16],
            zone: Some(ZONE),
            base: 0,
            base_checksum: [0; 32],
            remake,
            first_revision: Some(1),
            replaces: replaces.map(|(from, at)| ([from; 16], at)),
        }
    }

    fn header(id: u8, replacement: Option<Replacement>) -> Header {
        Header {
            zone: ZoneId::new(ZONE).unwrap(),
            id: JournalId::new([id; 16]),
            base: 0,
            base_checksum: [0; 32],
            replacement,
        }
    }

    fn chain_of(ledger: &[Recorded<'_>]) -> Chain {
        chain(ZONE, 1, &Standing::Neither, ledger, None).unwrap()
    }

    const QUIET: Known = Known {
        in_place: true,
        waiting: false,
    };

    /// A pair that counts and is past the end of the file makes the journal lost. A pair at the
    /// end, or one that does not count, does not.
    #[test]
    fn a_known_pair_past_the_end_makes_the_journal_lost() {
        let chain = chain_of(&[row(1, None, false)]);
        let file = header(1, None);
        let holds = |end| FileReading::Holds { header: &file, end };
        assert_eq!(lost(&chain, holds(5), [([1; 16], 5)], QUIET), None);
        assert_eq!(
            lost(&chain, holds(5), [([1; 16], 6)], QUIET),
            Some(Lost::PastTheEnd {
                journal: [1; 16],
                sequence: 6
            })
        );
        assert_eq!(
            lost(&chain, holds(5), [([7; 16], 9)], QUIET),
            None,
            "no count"
        );
    }

    /// A pair behind a remake does not count, so it is no reason for a stop, however high. A pair
    /// of the journal a cut cut counts up to the point of the cut.
    #[test]
    fn a_pair_that_does_not_count_is_no_reason_for_a_stop() {
        let remade = chain_of(&[row(1, None, false), row(2, Some((1, 0)), true)]);
        let file = header(2, None);
        let holds = FileReading::Holds {
            header: &file,
            end: 0,
        };
        assert_eq!(lost(&remade, holds, [([1; 16], 40)], QUIET), None);

        let cut = chain_of(&[row(1, None, false), row(2, Some((1, 5)), false)]);
        let holds = |end| FileReading::Holds { header: &file, end };
        assert_eq!(
            lost(&cut, holds(5), [([1; 16], 5), ([1; 16], 9)], QUIET),
            None
        );
        assert_eq!(
            lost(&cut, holds(4), [], QUIET),
            Some(Lost::PastTheEnd {
                journal: [1; 16],
                sequence: 5
            }),
            "the cut point is a pair"
        );
    }

    /// The file holds a journal that is not the current one: an older journal of the chain, or
    /// one outside it.
    #[test]
    fn a_file_of_another_journal_makes_the_journal_lost() {
        let chain = chain_of(&[row(1, None, false), row(2, Some((1, 5)), false)]);
        for id in [1, 9] {
            let file = header(id, None);
            let holds = FileReading::Holds {
                header: &file,
                end: 9,
            };
            assert_eq!(
                lost(&chain, holds, [], QUIET),
                Some(Lost::OtherJournal { journal: [id; 16] })
            );
        }
    }

    /// A missing file and a header cut short end at the floor. Each is lost where the ledger
    /// records the journal in place and a waiting command names the zone, and not otherwise.
    #[test]
    fn a_missing_file_ends_at_the_floor() {
        let mut remade = row(2, Some((1, 0)), true);
        (remade.base, remade.base_checksum) = (3, [3; 32]);
        let chain = chain_of(&[row(1, None, false), remade]);
        for file in [FileReading::Missing, FileReading::HeaderCutShort] {
            assert_eq!(lost(&chain, file, [([2; 16], 3)], QUIET), None);
            assert_eq!(
                lost(&chain, file, [([2; 16], 4)], QUIET),
                Some(Lost::PastTheEnd {
                    journal: [2; 16],
                    sequence: 4
                })
            );
            let waiting = Known {
                in_place: true,
                waiting: true,
            };
            assert_eq!(
                lost(&chain, file, [], waiting),
                Some(Lost::MissingAndWaitedFor)
            );
            let not_in_place = Known {
                in_place: false,
                waiting: true,
            };
            assert_eq!(lost(&chain, file, [], not_in_place), None);
        }
        let file = header(2, None);
        let holds = FileReading::Holds {
            header: &file,
            end: 3,
        };
        let waiting = Known {
            in_place: true,
            waiting: true,
        };
        assert_eq!(
            lost(&chain, holds, [], waiting),
            None,
            "a file that is there"
        );
    }

    /// Where the ledger cannot be read, a missing file of a zone that had a journal is lost, and
    /// any other file is not.
    #[test]
    fn a_missing_file_with_no_ledger_is_lost() {
        assert_eq!(
            lost_without_ledger(FileReading::Missing, true),
            Some(Lost::MissingWithNoLedger)
        );
        assert_eq!(lost_without_ledger(FileReading::Missing, false), None);
        assert_eq!(lost_without_ledger(FileReading::HeaderCutShort, true), None);
        let file = header(1, None);
        let holds = FileReading::Holds {
            header: &file,
            end: 0,
        };
        assert_eq!(lost_without_ledger(holds, true), None);
    }

    /// A mark of the running revision is a pair like any other.
    #[test]
    fn a_mark_past_the_end_makes_the_journal_lost() {
        let base = JournalMark {
            journal: [1; 16],
            sequence: 2,
            checksum: [7; 32],
        };
        let chain = chain(
            ZONE,
            1,
            &Standing::Marked(base),
            &[row(1, None, false)],
            None,
        )
        .unwrap();
        let file = header(1, None);
        let holds = FileReading::Holds {
            header: &file,
            end: 1,
        };
        let mark = Some(Lost::PastTheEnd {
            journal: [1; 16],
            sequence: 2,
        });
        assert_eq!(
            lost(&chain, holds, [(base.journal, base.sequence)], QUIET),
            mark
        );
    }

    /// The cut point is the link into the current journal: through a cut of a cut it names the
    /// journal before the current one, and a current remake has none. A cut behind the anchor
    /// still holds the current journal to its point.
    #[test]
    fn the_cut_point_is_the_link_into_the_current_journal() {
        let twice = chain_of(&[
            row(1, None, false),
            row(2, Some((1, 5)), false),
            row(3, Some((2, 8)), false),
        ]);
        assert_eq!(twice.cut_point(), Some(([2; 16], 8)));
        let file = header(3, None);
        let holds = FileReading::Holds {
            header: &file,
            end: 6,
        };
        assert_eq!(
            lost(&twice, holds, [], QUIET),
            Some(Lost::PastTheEnd {
                journal: [2; 16],
                sequence: 8
            })
        );
        let remade = chain_of(&[row(1, None, false), row(2, Some((1, 0)), true)]);
        assert_eq!(remade.cut_point(), None);

        // The journal cut was made under revision 1 and the cut under revision 2. The zone is
        // neither marked nor listed under revision 2, so the chain is the cut journal alone.
        let older = row(1, None, false);
        let mut cut = row(2, Some((1, 5)), false);
        cut.first_revision = Some(2);
        let behind = chain(ZONE, 2, &Standing::Neither, &[older, cut], None).unwrap();
        assert_eq!(behind.journals(), [[2; 16]]);
        assert_eq!(
            lost(&behind, FileReading::Missing, [], QUIET),
            Some(Lost::PastTheEnd {
                journal: [1; 16],
                sequence: 5
            })
        );
    }

    /// Another journal in the file is the reason before a pair past the end, and a pair past the
    /// end before a waiting command.
    #[test]
    fn the_checks_go_in_a_fixed_order() {
        let chain = chain_of(&[row(1, None, false)]);
        let other = header(9, None);
        let holds = FileReading::Holds {
            header: &other,
            end: 0,
        };
        assert_eq!(
            lost(&chain, holds, [([1; 16], 4)], QUIET),
            Some(Lost::OtherJournal { journal: [9; 16] })
        );
        let waiting = Known {
            in_place: true,
            waiting: true,
        };
        assert_eq!(
            lost(&chain, FileReading::Missing, [([1; 16], 4)], waiting),
            Some(Lost::PastTheEnd {
                journal: [1; 16],
                sequence: 4
            })
        );
    }
}
