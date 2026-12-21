//! The anchor, the chain, the floor and the pairs that count for the current journal of a zone.
//!
//! The function reads no file and no database. Its caller gives it what the running revision says
//! of the zone, the journals that the ledger records, and the header of the file of the zone. Every
//! reader of the marks asks it the same question, so they all agree on which journal is current.

use std::collections::HashSet;
use tadoru_core::Revision;

use zone::journal::{Header, Replacement};

use super::JournalMark;

/// What the running revision says of a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// The revision marks the zone. This is its base mark.
    Marked(JournalMark),
    /// The revision lists the zone in `ConfigGeneration::unmarked`.
    Listed,
    /// The revision neither marks nor lists the zone.
    Neither,
}

/// One journal that the ledger records. The caller gives them in the order of recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded<'a> {
    pub id: [u8; 16],
    /// `None` for a row from before migration 5.
    pub zone: Option<&'a str>,
    pub base: u64,
    pub base_checksum: [u8; 32],
    pub remake: bool,
    /// The revision served when the journal was made, where the ledger holds it.
    pub first_revision: Option<Revision>,
    /// The journal that this one replaces, and the point of the cut, which is 0 for a remake.
    pub replaces: Option<([u8; 16], u64)>,
}

/// The journals that the header of the file names, for `ControlStore::journals_of`: its own id,
/// and the id of the journal it replaces.
/// It reads no zone. A file of another zone adds rows that `chain` then leaves out with the file.
pub fn named_by(file: Option<&Header>) -> Vec<[u8; 16]> {
    let Some(header) = file else {
        return Vec::new();
    };
    let replaced = match header.replacement {
        Some(Replacement::Cut { from, .. }) => Some(from),
        Some(Replacement::Remake { from }) => from,
        None => None,
    };
    std::iter::once(header.id)
        .chain(replaced)
        .map(|id| id.octets())
        .collect()
}

/// The journals that `ControlStore::journals_of` read, as `chain` takes them, in the same order.
pub fn recorded(journals: &[state::ZoneJournal]) -> Vec<Recorded<'_>> {
    journals
        .iter()
        .map(|journal| Recorded {
            id: journal.journal,
            zone: journal.row.zone.as_deref(),
            base: journal.row.base,
            base_checksum: journal.row.base_checksum,
            remake: journal.row.remake,
            first_revision: journal.first_revision,
            replaces: journal.replaces,
        })
        .collect()
}

/// How the current journal of a chain stands to a pair of a journal and a sequence
/// ([`Chain::behind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behind {
    /// The pair names the current journal.
    Current,
    /// The current journal replaces the journal of the pair through cuts alone, each at a point at
    /// or past the sequence. Each cut keeps the frame of the pair with its sequence, its checksum
    /// and its digest.
    Cuts,
    /// A link on the way back to the journal of the pair is a remake, or a cut below the sequence.
    /// No reading follows such a link, so the frame of the pair never comes back.
    Dropped,
    /// No link leads back from the current journal to the journal of the pair.
    Unlinked,
}

/// How a journal of the chain replaces the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Cut { at: u64 },
    Remake,
}

/// A link out of `from` and into `to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Link {
    from: [u8; 16],
    to: [u8; 16],
    step: Step,
}

/// The chain of a zone, from the journal of its anchor to its current journal. The chain always
/// holds the journal of the anchor, so it is never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    anchor: JournalMark,
    journals: Vec<[u8; 16]>,
    floor: JournalMark,
    links: Vec<Link>,
}

/// The chain of `zone` under the running revision `revision`, or `None` where the zone has no
/// anchor and keeps the rule that the start stops a zone whose files are behind its journal.
///
/// The anchor follows `standing`. A marked zone has its base mark. A zone that the revision neither
/// marks nor lists has the header base of a journal made under the revision that no link from
/// another such journal reaches. Of several, it is the journal that `file` holds, or else the last
/// one recorded. A listed zone has the header base of the last remake made under the revision.
///
/// The chain follows each link out of a journal, and visits each journal once. The floor is the
/// header base of the last remake of the chain after the journal of the anchor, or else the anchor.
/// A file of another zone is no part of the zone.
pub fn chain(
    zone: &str,
    revision: Revision,
    standing: &Standing,
    ledger: &[Recorded<'_>],
    file: Option<&Header>,
) -> Option<Chain> {
    let file = file.filter(|header| header.zone.as_str() == zone);
    let links = links(zone, ledger, file);
    let of_zone = |row: &&Recorded<'_>| match row.zone {
        Some(other) => other == zone,
        None => file.is_some_and(|header| header.id.octets() == row.id),
    };
    let made_now = |row: &&Recorded<'_>| of_zone(row) && row.first_revision == Some(revision);
    let point = |row: &Recorded<'_>| JournalMark {
        journal: row.id,
        sequence: row.base,
        checksum: row.base_checksum,
    };
    let anchor = match standing {
        Standing::Marked(base) => *base,
        Standing::Listed => point(ledger.iter().filter(made_now).rfind(|row| row.remake)?),
        Standing::Neither => {
            let made: Vec<&Recorded<'_>> = ledger.iter().filter(made_now).collect();
            let reached = |id: [u8; 16]| {
                links
                    .iter()
                    .any(|link| link.to == id && made.iter().any(|row| row.id == link.from))
            };
            let roots: Vec<&Recorded<'_>> = made
                .iter()
                .copied()
                .filter(|row| !reached(row.id))
                .collect();
            let held = roots
                .iter()
                .find(|row| file.is_some_and(|header| header.id.octets() == row.id));
            point(held.or(roots.last())?)
        }
    };

    // The header base of a remake: the ledger keeps it up to date, and a header that the ledger
    // does not record gives its own.
    let base_of = |id: [u8; 16]| {
        let recorded = ledger
            .iter()
            .find(|row| row.id == id)
            .map(|row| (row.base, row.base_checksum));
        let held = file
            .filter(|header| header.id.octets() == id)
            .map(|header| (header.base, header.base_checksum));
        let (sequence, checksum) = recorded.or(held).unwrap_or((0, [0; 32]));
        JournalMark {
            journal: id,
            sequence,
            checksum,
        }
    };
    let mut journals = vec![anchor.journal];
    let mut floor = anchor;
    let mut seen: HashSet<[u8; 16]> = HashSet::from([anchor.journal]);
    let mut current = anchor.journal;
    while let Some(link) = links.iter().find(|link| link.from == current) {
        if !seen.insert(link.to) {
            break;
        }
        if link.step == Step::Remake {
            floor = base_of(link.to);
        }
        journals.push(link.to);
        current = link.to;
    }
    Some(Chain {
        anchor,
        journals,
        floor,
        links,
    })
}

/// The links of `zone`. Each link of the ledger counts where neither of its journals belongs to
/// another zone. The link of the header of `file` counts where the ledger records no link out of
/// the journal it names and no link into the journal of the file, where neither journal belongs to
/// another zone, and where it closes no circle with the links of the ledger.
fn links(zone: &str, ledger: &[Recorded<'_>], file: Option<&Header>) -> Vec<Link> {
    let other_zone = |id: [u8; 16]| {
        ledger
            .iter()
            .any(|row| row.id == id && row.zone.is_some_and(|other| other != zone))
    };
    let recorded: Vec<Link> = ledger
        .iter()
        .filter_map(|row| {
            let (from, at) = row.replaces?;
            let step = match row.remake {
                true => Step::Remake,
                false => Step::Cut { at },
            };
            Some(Link {
                from,
                to: row.id,
                step,
            })
        })
        .collect();
    let mut links: Vec<Link> = recorded
        .iter()
        .copied()
        .filter(|link| !other_zone(link.from) && !other_zone(link.to))
        .collect();
    let header_link = file.and_then(|header| {
        let (from, step) = match header.replacement? {
            Replacement::Cut { at, from } => (from.octets(), Step::Cut { at }),
            Replacement::Remake { from } => (from?.octets(), Step::Remake),
        };
        Some(Link {
            from,
            to: header.id.octets(),
            step,
        })
    });
    if let Some(link) = header_link {
        let out_of_from = recorded.iter().any(|known| known.from == link.from);
        let into_to = recorded.iter().any(|known| known.to == link.to);
        // Where the ledger's links out of the journal of the file reach the journal it names, the
        // header link would close a circle.
        let mut ahead = link.to;
        let mut seen: HashSet<[u8; 16]> = HashSet::from([ahead]);
        let mut circle = false;
        while let Some(next) = recorded.iter().find(|known| known.from == ahead) {
            if next.to == link.from {
                circle = true;
                break;
            }
            if !seen.insert(next.to) {
                break;
            }
            ahead = next.to;
        }
        if !out_of_from && !into_to && !circle && !other_zone(link.from) && !other_zone(link.to) {
            links.push(link);
        }
    }
    links
}

impl Chain {
    /// The point that the files of the running revision hold.
    pub fn anchor(&self) -> JournalMark {
        self.anchor
    }

    /// The journals of the chain, in order. The first is the journal of the anchor, and the last
    /// is the current journal.
    pub fn journals(&self) -> &[[u8; 16]] {
        &self.journals
    }

    /// The point that the current journal starts from over the files.
    pub fn floor(&self) -> JournalMark {
        self.floor
    }

    /// The current journal of the zone: the last of the chain.
    pub fn current(&self) -> [u8; 16] {
        self.journals.last().copied().unwrap_or(self.anchor.journal)
    }

    /// The pair of the cut that made the current journal: the journal it cut and the point, or
    /// `None` where the current journal is no cut.
    pub fn cut_point(&self) -> Option<([u8; 16], u64)> {
        let current = self.current();
        self.links
            .iter()
            .find(|link| link.to == current)
            .and_then(|link| match link.step {
                Step::Cut { at } => Some((link.from, at)),
                Step::Remake => None,
            })
    }

    /// The journals that a reading of the zone reads, with the last sequence of each: the current
    /// journal to its end (`None`), then each journal that it replaces through cuts alone, back
    /// along the links, through its cut point, as [`Chain::counts`] walks them. A journal behind a
    /// remake is read by nothing, so the walk stops there.
    pub fn read_through(&self) -> Vec<([u8; 16], Option<u64>)> {
        let mut at = self.current();
        let mut read = vec![(at, None)];
        let mut seen: HashSet<[u8; 16]> = HashSet::from([at]);
        while let Some(link) = self.links.iter().find(|link| link.to == at) {
            let Step::Cut { at: point } = link.step else {
                break;
            };
            if !seen.insert(link.from) {
                break;
            }
            read.push((link.from, Some(point)));
            at = link.from;
        }
        read
    }

    /// Whether a pair of a journal id and a sequence counts for the current journal. It counts
    /// where it names the current journal. It also counts where it names a journal that the
    /// current journal replaces through cuts alone, at or below each cut point, inside the chain
    /// or behind the journal of the anchor. A pair behind a remake never counts.
    pub fn counts(&self, journal: [u8; 16], sequence: u64) -> bool {
        matches!(
            self.behind(journal, sequence),
            Behind::Current | Behind::Cuts
        )
    }

    /// How the current journal stands to a pair of a journal id and a sequence, back along the
    /// links from the current journal, inside the chain or behind the journal of the anchor.
    /// Each link on the way counts, not the last alone.
    pub fn behind(&self, journal: [u8; 16], sequence: u64) -> Behind {
        let mut at = self.current();
        if at == journal {
            return Behind::Current;
        }
        let mut seen: HashSet<[u8; 16]> = HashSet::from([at]);
        let mut dropped = false;
        while let Some(link) = self.links.iter().find(|link| link.to == at) {
            match link.step {
                Step::Cut { at: point } if sequence <= point => {}
                _ => dropped = true,
            }
            if !seen.insert(link.from) {
                break;
            }
            at = link.from;
            if at == journal {
                return match dropped {
                    true => Behind::Dropped,
                    false => Behind::Cuts,
                };
            }
        }
        Behind::Unlinked
    }

    /// Whether the current journal holds `mark`: the pair of the mark counts, and the journal has
    /// the same sequence and checksum as its header base (`base`) or as a frame (`frame`).
    pub fn holds(
        &self,
        mark: &JournalMark,
        base: (u64, [u8; 32]),
        frame: impl Fn(u64) -> Option<[u8; 32]>,
    ) -> bool {
        self.counts(mark.journal, mark.sequence)
            && ((mark.sequence, mark.checksum) == base
                || frame(mark.sequence) == Some(mark.checksum))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use zone::ZoneId;
    use zone::journal::JournalId;

    const ZONE: &str = "a-test";

    /// A journal of `ZONE` made under `revision`. A cut keeps the base 0 of the journal it cuts.
    fn row(id: u8, revision: u64, replaces: Option<(u8, u64)>, remake: bool) -> Recorded<'static> {
        Recorded {
            id: [id; 16],
            zone: Some(ZONE),
            base: 0,
            base_checksum: [0; 32],
            remake,
            first_revision: Some(Revision::new(revision)),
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

    fn cut(from: u8, at: u64) -> Option<Replacement> {
        Some(Replacement::Cut {
            at,
            from: JournalId::new([from; 16]),
        })
    }

    fn mark(id: u8, sequence: u64) -> JournalMark {
        JournalMark {
            journal: [id; 16],
            sequence,
            checksum: [7; 32],
        }
    }

    fn base(id: u8) -> JournalMark {
        JournalMark {
            journal: [id; 16],
            sequence: 0,
            checksum: [0; 32],
        }
    }

    fn ids(chain: &Chain) -> Vec<u8> {
        chain.journals().iter().map(|id| id[0]).collect()
    }

    fn chain_of(ledger: &[Recorded<'_>], standing: &Standing, file: Option<&Header>) -> Chain {
        super::chain(ZONE, Revision::new(1), standing, ledger, file).unwrap()
    }

    /// A cut keeps the numbering of the journal it cuts: a pair of that journal counts up to the
    /// point, through a cut of a cut too, and the floor stays the anchor.
    #[test]
    fn a_cut_keeps_the_numbering_of_the_journal_it_cuts() {
        let ledger = [row(1, 1, None, false), row(2, 1, Some((1, 5)), false)];
        let chain = chain_of(&ledger, &Standing::Neither, None);
        assert_eq!(ids(&chain), [1, 2]);
        assert_eq!((chain.anchor(), chain.floor()), (base(1), base(1)));
        assert!(chain.counts([2; 16], 9) && chain.counts([1; 16], 5));
        assert!(!chain.counts([1; 16], 6));

        let ledger = [
            ledger[0].clone(),
            ledger[1].clone(),
            row(3, 1, Some((2, 7)), false),
        ];
        let chain = chain_of(&ledger, &Standing::Neither, None);
        assert_eq!(ids(&chain), [1, 2, 3]);
        assert!(chain.counts([2; 16], 7) && chain.counts([1; 16], 5));
        assert!(!chain.counts([2; 16], 8) && !chain.counts([1; 16], 6));
        assert_eq!(chain.floor(), base(1));
    }

    /// Each link back to a journal counts, not the last alone: a pair of a journal that two cuts
    /// replace is kept where both points are at or past its sequence, and dropped where either is
    /// below it or a remake comes between. A journal that no link reaches is unlinked.
    #[test]
    fn each_link_back_to_a_journal_counts() {
        let ledger = [
            row(1, 1, None, false),
            row(2, 1, Some((1, 5)), false),
            row(3, 1, Some((2, 7)), false),
        ];
        let chain = chain_of(&ledger, &Standing::Neither, None);
        assert_eq!(chain.behind([3; 16], 100), Behind::Current);
        assert_eq!(chain.behind([2; 16], 7), Behind::Cuts);
        assert_eq!(chain.behind([2; 16], 8), Behind::Dropped);
        assert_eq!(chain.behind([1; 16], 5), Behind::Cuts);
        // The first cut, at 5, is below 6, though the last, at 7, is not.
        assert_eq!(chain.behind([1; 16], 6), Behind::Dropped);
        assert_eq!(chain.behind([9; 16], 1), Behind::Unlinked);
        let remade = [
            row(1, 1, None, false),
            row(2, 1, Some((1, 0)), true),
            row(3, 1, Some((2, 4)), false),
        ];
        let chain = chain_of(&remade, &Standing::Neither, None);
        assert_eq!(chain.behind([2; 16], 4), Behind::Cuts);
        assert_eq!(chain.behind([1; 16], 0), Behind::Dropped);
    }

    /// A remake keeps no frame: the floor moves to its header base, which the ledger keeps, and no
    /// pair behind it counts, with a cut after it or not.
    #[test]
    fn a_remake_moves_the_floor_and_drops_the_pairs_behind_it() {
        let mut pruned = row(2, 1, Some((1, 0)), true);
        (pruned.base, pruned.base_checksum) = (4, [4; 32]);
        let remade = [row(1, 1, None, false), pruned];
        let chain = chain_of(&remade, &Standing::Neither, None);
        assert_eq!(ids(&chain), [1, 2]);
        let floor = JournalMark {
            journal: [2; 16],
            sequence: 4,
            checksum: [4; 32],
        };
        assert_eq!(chain.floor(), floor);
        assert!(!chain.counts([1; 16], 0) && chain.counts([2; 16], 5));

        // A cut of the remake keeps its base, 4.
        let mut cut_of_remake = row(3, 1, Some((2, 6)), false);
        (cut_of_remake.base, cut_of_remake.base_checksum) = (4, [4; 32]);
        let after = [remade[0].clone(), remade[1].clone(), cut_of_remake];
        let chain = chain_of(&after, &Standing::Neither, None);
        assert_eq!((ids(&chain), chain.floor()), (vec![1, 2, 3], floor));
        assert!(chain.counts([2; 16], 6) && !chain.counts([1; 16], 1));

        let before = [
            row(1, 1, None, false),
            row(2, 1, Some((1, 5)), false),
            row(3, 1, Some((2, 0)), true),
        ];
        let chain = chain_of(&before, &Standing::Neither, None);
        assert_eq!((ids(&chain), chain.floor()), (vec![1, 2, 3], base(3)));
        assert!(!chain.counts([2; 16], 1) && !chain.counts([1; 16], 1));
    }

    /// A mark of an older generation anchors the chain at the journal it names, whatever revision
    /// made the journals after it. A listed zone anchors at its last remake made under the
    /// revision, and has no anchor without one.
    #[test]
    fn the_anchor_follows_the_standing_of_the_zone() {
        let ledger = [row(1, 1, None, false), row(2, 3, Some((1, 5)), false)];
        let marked = Standing::Marked(mark(1, 4));
        let chain = super::chain(ZONE, Revision::new(9), &marked, &ledger, None).unwrap();
        assert_eq!((ids(&chain), chain.anchor()), (vec![1, 2], mark(1, 4)));
        assert_eq!(chain.floor(), mark(1, 4));
        let unknown = Standing::Marked(mark(8, 1));
        assert_eq!(ids(&chain_of(&ledger, &unknown, None)), [8]);

        assert!(super::chain(ZONE, Revision::new(9), &Standing::Neither, &ledger, None).is_none());
        assert!(super::chain(ZONE, Revision::new(3), &Standing::Listed, &ledger, None).is_none());
        let listed = [
            ledger[0].clone(),
            row(4, 3, Some((2, 0)), true),
            row(5, 3, None, true),
        ];
        let chain = super::chain(ZONE, Revision::new(3), &Standing::Listed, &listed, None).unwrap();
        assert_eq!(ids(&chain), [5]);
    }

    /// A journal reached only from a journal of an older revision is a root of its own revision.
    #[test]
    fn a_link_from_an_older_revision_leaves_a_root() {
        let ledger = [row(1, 1, None, false), row(2, 2, Some((1, 5)), false)];
        let chain =
            super::chain(ZONE, Revision::new(2), &Standing::Neither, &ledger, None).unwrap();
        assert_eq!(ids(&chain), [2]);
        assert!(
            chain.counts([1; 16], 5),
            "a pair behind the anchor counts through a cut"
        );
    }

    /// Two journals made under one revision with no link between them: the one the file holds
    /// wins, or else the last one recorded. A file of another zone chooses nothing.
    #[test]
    fn of_two_roots_the_file_or_the_last_recorded_wins() {
        let ledger = [row(1, 1, None, false), row(2, 1, None, false)];
        assert_eq!(ids(&chain_of(&ledger, &Standing::Neither, None)), [2]);
        let file = header(1, None);
        assert_eq!(
            ids(&chain_of(&ledger, &Standing::Neither, Some(&file))),
            [1]
        );
        let mut stranger = header(1, None);
        stranger.zone = ZoneId::new("b-test").unwrap();
        assert_eq!(
            ids(&chain_of(&ledger, &Standing::Neither, Some(&stranger))),
            [2]
        );
    }

    /// A header link counts only where the ledger records no link out of the journal it names
    /// and no link into the journal of the file, and where it closes no circle.
    #[test]
    fn a_header_link_counts_only_where_the_ledger_has_none() {
        let alone = [row(1, 1, None, false)];
        let file = header(3, cut(1, 5));
        let chain = chain_of(&alone, &Standing::Neither, Some(&file));
        assert_eq!(ids(&chain), [1, 3]);
        assert!(chain.counts([1; 16], 5) && !chain.counts([1; 16], 6));

        // A link out of 1 in the ledger: the header link does not count, so 3 is a root of its
        // own and the file chooses it.
        let ledger = [
            row(1, 1, None, false),
            row(2, 1, Some((1, 5)), false),
            row(3, 1, None, false),
        ];
        let chain = chain_of(&ledger, &Standing::Neither, Some(&file));
        assert_eq!(ids(&chain), [3]);
        assert!(!chain.counts([1; 16], 1));

        // A link into 3 in the ledger: the header link would be a second link in.
        let into = [
            row(1, 1, None, false),
            row(2, 1, None, false),
            row(3, 1, Some((1, 5)), false),
        ];
        let second = header(3, cut(2, 7));
        let chain = chain_of(&into, &Standing::Marked(mark(2, 3)), Some(&second));
        assert_eq!(ids(&chain), [2]);
        assert!(chain.counts([2; 16], 3) && !chain.counts([1; 16], 3));

        // A header that would close a circle with the ledger's link out of 1.
        let ledger = [row(1, 1, None, false), row(2, 1, Some((1, 5)), false)];
        let circle = header(1, cut(2, 0));
        let chain = chain_of(&ledger, &Standing::Neither, Some(&circle));
        assert_eq!(ids(&chain), [1, 2]);
    }

    /// A header remake moves the floor to the header base of the journal of the file.
    #[test]
    fn a_header_remake_moves_the_floor() {
        let from = Some(JournalId::new([1; 16]));
        let mut file = header(3, Some(Replacement::Remake { from }));
        (file.base, file.base_checksum) = (2, [2; 32]);
        let chain = chain_of(&[row(1, 1, None, false)], &Standing::Neither, Some(&file));
        assert_eq!(ids(&chain), [1, 3]);
        let floor = JournalMark {
            journal: [3; 16],
            sequence: 2,
            checksum: [2; 32],
        };
        assert_eq!(chain.floor(), floor);
        assert!(!chain.counts([1; 16], 0));
    }

    /// The walk stops at a journal of another zone, whether the ledger or a header links to it,
    /// or links from it.
    #[test]
    fn the_walk_stops_at_a_journal_of_another_zone() {
        let mut stranger = row(2, 1, Some((1, 5)), false);
        stranger.zone = Some("b-test");
        let ledger = [row(1, 1, None, false), stranger];
        assert_eq!(ids(&chain_of(&ledger, &Standing::Neither, None)), [1]);

        let mut file = header(3, cut(1, 5));
        file.zone = ZoneId::new("b-test").unwrap();
        assert_eq!(
            ids(&chain_of(&ledger[..1], &Standing::Neither, Some(&file))),
            [1]
        );

        let mut foreign = row(9, 1, None, false);
        foreign.zone = Some("b-test");
        let with_foreign = [row(1, 1, None, false), foreign];
        let from_foreign = header(3, cut(9, 5));
        let chain = chain_of(
            &with_foreign,
            &Standing::Marked(mark(9, 1)),
            Some(&from_foreign),
        );
        assert_eq!(ids(&chain), [9]);
        let into_foreign = header(9, cut(1, 5));
        let chain = chain_of(&with_foreign[..1], &Standing::Neither, Some(&into_foreign));
        assert_eq!(ids(&chain), [1, 9]);
        let chain = chain_of(&with_foreign, &Standing::Neither, Some(&into_foreign));
        assert_eq!(ids(&chain), [1]);
    }

    /// A row from before migration 5 names no zone. It belongs to the zone where the file holds
    /// it, and to no zone otherwise.
    #[test]
    fn a_row_with_no_zone_belongs_where_the_file_holds_it() {
        let mut old = row(1, 1, None, false);
        old.zone = None;
        let alone = [old];
        assert!(super::chain(ZONE, Revision::new(1), &Standing::Neither, &alone, None).is_none());
        let file = header(1, None);
        assert_eq!(ids(&chain_of(&alone, &Standing::Neither, Some(&file))), [1]);
    }

    /// Rows that the ledger refuses, a circle of links, end the walk and the count all the same.
    #[test]
    fn a_circle_of_links_ends_the_walk() {
        // On a thread with a time limit, so a walk that does not end fails the test rather than
        // hanging it.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let ledger = [
                row(1, 1, Some((2, 5)), false),
                row(2, 1, Some((1, 5)), false),
            ];
            let chain = chain_of(&ledger, &Standing::Marked(mark(1, 1)), None);
            let counted = chain.counts([3; 16], 1);
            // The check of a header link for a circle ends on the circle of the ledger too.
            let file = header(1, cut(9, 0));
            let with_file = chain_of(&ledger, &Standing::Marked(mark(1, 1)), Some(&file));
            let _ = sender.send((ids(&chain), counted, ids(&with_file)));
        });
        // The walk takes microseconds. Two seconds bounds a walk that does not end before it
        // grows the memory of the test process too far.
        let (walked, counted, with_file) =
            match receiver.recv_timeout(std::time::Duration::from_secs(2)) {
                Ok(answer) => answer,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    panic!("the walk of a circle did not end")
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("the thread of the walk panicked before it answered")
                }
            };
        assert_eq!(walked, [1, 2]);
        assert!(!counted);
        assert_eq!(with_file, [1, 2]);
    }

    /// The floor of a remake comes from the ledger, which the prune keeps up to date, before the
    /// header of the file.
    #[test]
    fn the_floor_of_a_remake_comes_from_the_ledger_before_the_file() {
        let mut remade = row(3, 1, Some((1, 0)), true);
        (remade.base, remade.base_checksum) = (4, [4; 32]);
        let ledger = [row(1, 1, None, false), remade];
        let from = Some(JournalId::new([1; 16]));
        let mut file = header(3, Some(Replacement::Remake { from }));
        (file.base, file.base_checksum) = (6, [6; 32]);
        let chain = chain_of(&ledger, &Standing::Neither, Some(&file));
        assert_eq!(chain.floor().sequence, 4);
    }

    /// The ledger's link out of a journal blocks a header link out of it, even where that link
    /// goes into a journal of another zone.
    #[test]
    fn a_header_link_from_a_journal_cut_in_another_zone_does_not_count() {
        let mut other = row(2, 1, Some((1, 5)), false);
        other.zone = Some("b-test");
        let file = header(3, cut(1, 5));
        let chain = chain_of(&[other], &Standing::Marked(mark(1, 1)), Some(&file));
        assert_eq!(ids(&chain), [1]);
    }

    /// The ledger of a state file that `state_root` holds, made as a start makes it.
    fn ledger(state_root: &std::path::Path) -> state::ControlStore {
        let mut opened = state::state_file::open_at_start(state_root, &mut |_| {}).unwrap();
        opened.control().unwrap()
    }

    /// The rows that the ledger records, read back through `journals_of`, give the chain that
    /// the same journals give by hand.
    #[test]
    fn the_ledger_gives_the_chain_its_journals() {
        let dir = tempfile::tempdir().unwrap();
        let store = ledger(dir.path());
        store
            .record_journal([1; 16], ZONE, 2, [2; 32], Revision::new(1))
            .unwrap();
        let cut = state::Replacement::Cut {
            from: [1; 16],
            at: 5,
        };
        store
            .record_replacement(
                [2; 16],
                ZONE,
                2,
                [2; 32],
                Revision::new(1),
                cut,
                state::FreezeRead::Unread,
            )
            .unwrap();
        let remake = state::Replacement::Remake {
            from: Some([2; 16]),
        };
        store
            .record_replacement(
                [3; 16],
                ZONE,
                0,
                [0; 32],
                Revision::new(1),
                remake,
                state::FreezeRead::Unread,
            )
            .unwrap();
        store
            .record_journal([9; 16], "b-test", 0, [0; 32], Revision::new(1))
            .unwrap();
        let journals = store.journals_of(ZONE, &[]).unwrap();
        let ledger = recorded(&journals);
        let chain = chain_of(&ledger, &Standing::Neither, None);
        assert_eq!(ids(&chain), [1, 2, 3]);
        let anchor = JournalMark {
            journal: [1; 16],
            sequence: 2,
            checksum: [2; 32],
        };
        assert_eq!((chain.anchor(), chain.floor()), (anchor, base(3)));
        assert!(!chain.counts([1; 16], 5));
    }

    /// A journal of another zone that only the header of the file names comes from the ledger
    /// too, so the chain read through `journals_of` is the chain of every row.
    #[test]
    fn the_ledger_gives_the_journals_that_the_header_names() {
        let dir = tempfile::tempdir().unwrap();
        let store = ledger(dir.path());
        store
            .record_journal([1; 16], ZONE, 0, [0; 32], Revision::new(1))
            .unwrap();
        store
            .record_journal([9; 16], "b-test", 0, [0; 32], Revision::new(1))
            .unwrap();
        let mut foreign = row(9, 1, None, false);
        foreign.zone = Some("b-test");
        let every = [row(1, 1, None, false), foreign];
        for (file, standing) in [
            (header(3, cut(9, 5)), Standing::Marked(mark(9, 1))),
            (header(9, cut(1, 5)), Standing::Neither),
        ] {
            let journals = store.journals_of(ZONE, &named_by(Some(&file))).unwrap();
            let read = chain_of(&recorded(&journals), &standing, Some(&file));
            let by_hand = chain_of(&every, &standing, Some(&file));
            assert_eq!(ids(&read), ids(&by_hand));
        }
    }

    /// A journal holds a mark whose pair counts, where its header base or a frame has the same
    /// sequence and checksum.
    #[test]
    fn a_journal_holds_a_mark_whose_pair_counts() {
        let ledger = [row(1, 1, None, false), row(2, 1, Some((1, 5)), false)];
        let chain = chain_of(&ledger, &Standing::Neither, None);
        let frame = |sequence: u64| (sequence <= 9).then_some([7; 32]);
        assert!(chain.holds(&mark(1, 4), (0, [0; 32]), frame));
        assert!(chain.holds(&mark(2, 9), (0, [0; 32]), frame));
        assert!(
            !chain.holds(&mark(1, 6), (0, [0; 32]), frame),
            "past the cut"
        );
        assert!(
            !chain.holds(&mark(2, 10), (0, [0; 32]), frame),
            "past the end"
        );
        assert!(chain.holds(&base(2), (0, [0; 32]), |_| None));
    }
}

/// A property test of `chain` over random histories. A history is a line of journals of one zone,
/// each a cut or a remake of the one before, all made under one revision, and the zone is marked,
/// listed or neither. The model knows the anchor, the current journal, the floor and which pairs
/// count. Noise that must change nothing comes around it: journals of another zone, a link that
/// only the header of the file holds, and a header that the ledger contradicts.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod property {
    use super::*;
    use zone::ZoneId;
    use zone::journal::JournalId;

    const ZONE: &str = "a-test";

    /// A journal of the history: its id, its base, and how it replaces the one before.
    #[derive(Debug, Clone, Copy)]
    struct Made {
        id: [u8; 16],
        base: u64,
        step: Option<Step>,
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, bound: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % bound
        }
    }

    fn id(number: u64) -> [u8; 16] {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&(number + 1).to_be_bytes());
        id
    }

    fn checksum(base: u64) -> [u8; 32] {
        let mut checksum = [0; 32];
        checksum[..8].copy_from_slice(&base.to_be_bytes());
        checksum
    }

    /// A line of 1 to 8 journals. A cut keeps the base of the journal it cuts, at a point not
    /// below it. A remake starts at 0, or at a base that a prune moved.
    fn history(random: &mut Random, first: u64) -> Vec<Made> {
        let mut line = vec![Made {
            id: id(first),
            base: random.below(3),
            step: None,
        }];
        for number in 1..=random.below(8) {
            let before = line[line.len() - 1];
            let made = match random.below(2) {
                0 => Made {
                    id: id(first + number),
                    base: before.base,
                    step: Some(Step::Cut {
                        at: before.base + random.below(10),
                    }),
                },
                _ => Made {
                    id: id(first + number),
                    base: random.below(2) * random.below(5),
                    step: Some(Step::Remake),
                },
            };
            line.push(made);
        }
        line
    }

    fn recorded(made: &Made, line: &[Made], zone: &'static str) -> Recorded<'static> {
        let before = line.iter().position(|other| other.id == made.id).unwrap();
        let replaces = made.step.map(|step| {
            let from = line[before - 1].id;
            match step {
                Step::Cut { at } => (from, at),
                Step::Remake => (from, 0),
            }
        });
        Recorded {
            id: made.id,
            zone: Some(zone),
            base: made.base,
            base_checksum: checksum(made.base),
            remake: made.step == Some(Step::Remake),
            first_revision: Some(Revision::new(1)),
            replaces,
        }
    }

    fn header(made: &Made, line: &[Made]) -> Header {
        let before = line.iter().position(|other| other.id == made.id).unwrap();
        let from = |at: usize| JournalId::new(line[at].id);
        Header {
            zone: ZoneId::new(ZONE).unwrap(),
            id: JournalId::new(made.id),
            base: made.base,
            base_checksum: checksum(made.base),
            replacement: made.step.map(|step| match step {
                Step::Cut { at } => Replacement::Cut {
                    at,
                    from: from(before - 1),
                },
                Step::Remake => Replacement::Remake {
                    from: Some(from(before - 1)),
                },
            }),
        }
    }

    /// Whether the pair counts for the last journal of `line`, read from the line itself.
    fn counts(line: &[Made], journal: [u8; 16], sequence: u64) -> bool {
        for at in (0..line.len()).rev() {
            if line[at].id == journal {
                return true;
            }
            match line[at].step {
                Some(Step::Cut { at: point }) if sequence <= point => {}
                _ => return false,
            }
        }
        false
    }

    #[test]
    fn the_chain_follows_the_history_whatever_comes_around_it() {
        let mut random = Random(0x0c4a_1e5e_ed00_0001);
        for round in 0..3_000 {
            let line = history(&mut random, 0);
            let mut ledger: Vec<Recorded<'static>> = line
                .iter()
                .map(|made| recorded(made, &line, ZONE))
                .collect();

            // Journals of another zone, with a link between them, recorded among the others.
            let stranger = history(&mut random, 100);
            for made in &stranger {
                let at = usize::try_from(random.below(ledger.len() as u64 + 1)).unwrap();
                ledger.insert(at, recorded(made, &stranger, "b-test"));
            }

            let last = line[line.len() - 1];
            let mut file = None;
            match random.below(4) {
                // The file holds the current journal, and its header carries the same link.
                0 => file = Some(header(&last, &line)),
                // Only the header holds the last link: the ledger has no row of the current
                // journal.
                1 if line.len() > 1 => {
                    ledger.retain(|row| row.id != last.id);
                    file = Some(header(&last, &line));
                }
                // A header that the ledger contradicts: the ledger records a link out of the
                // current journal, into a journal of another zone, and the file holds a journal
                // that names the current one. The link of the ledger does not count for the zone,
                // but it still keeps the header link out.
                2 => {
                    let first = ledger
                        .iter_mut()
                        .find(|row| row.id == stranger[0].id)
                        .unwrap();
                    first.replaces = Some((last.id, last.base));
                    file = Some(Header {
                        zone: ZoneId::new(ZONE).unwrap(),
                        id: JournalId::new(id(50)),
                        base: last.base,
                        base_checksum: checksum(last.base),
                        replacement: Some(Replacement::Cut {
                            at: last.base,
                            from: JournalId::new(last.id),
                        }),
                    });
                }
                _ => {}
            }

            // The anchor: a mark on a journal of the line, the first journal of a zone that the
            // revision neither marks nor lists, or the last remake that the ledger records for a
            // listed zone, which has no anchor without one.
            let base_of = |made: &Made| JournalMark {
                journal: made.id,
                sequence: made.base,
                checksum: checksum(made.base),
            };
            let (standing, start, anchor) = match random.below(3) {
                0 => {
                    let start = usize::try_from(random.below(line.len() as u64)).unwrap();
                    let mark = JournalMark {
                        journal: line[start].id,
                        sequence: line[start].base + random.below(3),
                        checksum: [9; 32],
                    };
                    (Standing::Marked(mark), start, mark)
                }
                1 => (Standing::Neither, 0, base_of(&line[0])),
                _ => {
                    let remade = line.iter().rposition(|made| {
                        made.step == Some(Step::Remake)
                            && ledger.iter().any(|row| row.id == made.id)
                    });
                    let Some(start) = remade else {
                        let none = super::chain(
                            ZONE,
                            Revision::new(1),
                            &Standing::Listed,
                            &ledger,
                            file.as_ref(),
                        );
                        assert_eq!(none, None, "round {round}: {line:?}");
                        continue;
                    };
                    (Standing::Listed, start, base_of(&line[start]))
                }
            };
            let chain =
                super::chain(ZONE, Revision::new(1), &standing, &ledger, file.as_ref()).unwrap();
            assert_eq!(chain.anchor(), anchor, "round {round}: {line:?}");

            let expected: Vec<[u8; 16]> = line[start..].iter().map(|made| made.id).collect();
            assert_eq!(chain.journals(), expected, "round {round}: {line:?}");
            let floor = line[start + 1..]
                .iter()
                .rfind(|made| made.step == Some(Step::Remake))
                .map(|made| JournalMark {
                    journal: made.id,
                    sequence: made.base,
                    checksum: checksum(made.base),
                })
                .unwrap_or(anchor);
            assert_eq!(chain.floor(), floor, "round {round}: {line:?}");
            for _ in 0..8 {
                let journal = match random.below(3) {
                    0 => stranger[0].id,
                    _ => line[usize::try_from(random.below(line.len() as u64)).unwrap()].id,
                };
                let sequence = random.below(14);
                assert_eq!(
                    chain.counts(journal, sequence),
                    counts(&line, journal, sequence),
                    "round {round}: ({journal:?}, {sequence}) in {line:?}"
                );
            }
        }
    }
}
