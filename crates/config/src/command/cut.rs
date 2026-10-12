//! `tadoru zone journal cut` (ADR-079) runs with the server stopped. This module decides whether a
//! zone takes a cut of its current journal. It also decides the point, and what the cut names.

use tadoru_core::CommandId;

use super::remake::{JournalCommandError, Prepared, Work, hex};
use super::{CommandError, ConfigManager};
use crate::generation::ZoneMarks;
use crate::journal::FILE;
use crate::journal::chain::Chain;

/// A cut of the current journal of a zone, decided before any of its steps (ADR-079).
#[derive(Debug, PartialEq, Eq)]
pub struct Cut {
    /// The zone.
    pub zone: zone::ZoneId,
    /// The running revision, which the cut records as its first.
    pub revision: u64,
    /// The current journal, which the cut replaces. Its link goes out of this journal.
    pub from: [u8; 16],
    /// The point. The cut keeps the frames of `from` up to this sequence.
    pub at: u64,
    /// The header base of `from`, which the cut keeps, so it keeps the numbering of `from`.
    pub base: u64,
    /// The checksum of the header base of `from`.
    pub base_checksum: [u8; 32],
    /// The commands at `received` with no revision that name the zone or name none. The cut
    /// decides none of them.
    pub waiting: Vec<CommandId>,
    /// The count of known transactions past the point, which the cut drops.
    pub gone: u64,
}

/// What [`ConfigManager::decide_cut`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum CutDecision {
    /// A cut that an earlier run left was finished, `journal` is in place with the point `at`,
    /// and nothing is left.
    Finished { journal: [u8; 16], at: u64 },
    /// The cut to make.
    Cut(Cut),
}

impl ConfigManager {
    /// Decide a cut of the current journal of zone `id` at the point `at`, with the server stopped
    /// and its root claimed (ADR-079).
    ///
    /// Where `at` is `None`, the point is the last good frame of the file. A good frame is a whole
    /// frame before the first bad one. A bad frame is past the floor and does not replay onto the
    /// files. A frame with the sequence of a mark that counts and another checksum is bad too. So
    /// is a mark that counts below the header base, which the file does not hold. Where no frame is
    /// bad, the point is the last whole frame. That is the frame before the damage, or the last
    /// frame of a journal that ends short.
    ///
    /// It reads the zone through [`ConfigManager::prepare_journal_command`]. That finishes what an
    /// earlier writer left, and refuses what every journal command refuses. The finish can put in
    /// place a cut that the start does not stop. Then this answers [`CutDecision::Finished`] with
    /// the point of that cut.
    ///
    /// These refusals name the remake:
    ///
    /// - a zone with no anchor, a missing file, and a file whose header does not read
    /// - a file that holds a journal other than the current one
    /// - a header base or checksum that the ledger does not keep, because the ledger refuses such
    ///   a cut
    /// - a file that does not hold the floor, a bad frame at or below the floor, and a point below
    ///   the floor, which the files hold already
    ///
    /// It refuses a point past the last good frame, and names the frame that ends the good ones. A
    /// journal that the ledger records with no zone takes the zone of the header of its file. Where
    /// that zone is another, the cut is refused, and the file of the zone must be put back.
    ///
    /// It refuses a zone that the start does not stop for its journal, as the remake does. The cut
    /// takes a damaged journal or one that ends short (ADR-079). So it drops no answered
    /// transaction of a journal that replays. That refusal does not name the remake, because the
    /// remake refuses the zone too.
    ///
    /// The count of transactions gone is the highest known pair that counts for the current
    /// journal, less the point. The pairs are those of the lost rule, with the last whole frame of
    /// the file.
    ///
    /// A read of the ledger that fails inside the reading of the start answers
    /// [`JournalCommandError::Unreadable`]. So does a write of that reading that fails. Where the
    /// start does not stop the zone, that reading writes what the start writes before the refusal.
    /// It cuts a torn append, and moves a header cut short of a journal not in place aside. A
    /// reading that stops the zone writes nothing to the file. The decision then reads the file
    /// again, and a file that cannot be read then is unreadable too.
    pub fn decide_cut(
        &self,
        id: &zone::ZoneId,
        at: Option<u64>,
    ) -> Result<CutDecision, JournalCommandError> {
        let refused = |problem: String| {
            Err(JournalCommandError::Refused(format!(
                "{problem}. `tadoru zone journal remake {id}` makes the journal again"
            )))
        };
        let read = match self.prepare_journal_command(id, Work::Cut)? {
            Prepared::Finished(journal) => {
                let Some(state::Replacement::Cut { at, .. }) = self.control.replacement(journal)?
                else {
                    return Err(JournalCommandError::Unfinished(format!(
                        "journal {} that was put in place is no cut",
                        hex(&journal)
                    )));
                };
                return Ok(CutDecision::Finished { journal, at });
            }
            Prepared::Read(read) => read,
        };
        let Some((chain, journals)) = &read.anchored else {
            return refused(format!(
                "zone {id} has no anchor, so nothing says which frames its files hold"
            ));
        };
        // The cut takes a damaged journal, or one that ends short (ADR-079), so it drops no
        // answered transaction of a journal that replays. The remake refuses that zone too, so
        // this refusal does not name it.
        match self.read_of_start(&read) {
            Err(super::updates::Stop::Failed(reason)) => {
                return Err(JournalCommandError::Unreadable(reason));
            }
            Ok(one) => {
                let reason = one.at_files.map_or_else(String::new, |reason| {
                    format!(". The start serves its files: {reason}")
                });
                return Err(JournalCommandError::Refused(format!(
                    "zone {id} has an anchor, and the start does not stop it for its \
                     journal{reason}"
                )));
            }
            Err(super::updates::Stop::Journal(_)) => {}
        }
        let path = read.zones_dir.join(id.as_str()).join(FILE);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return refused(format!(
                    "zone {id} has no journal file, so no frame is left"
                ));
            }
            Err(error) => {
                return Err(JournalCommandError::Unreadable(format!(
                    "the journal of zone {id} cannot be read: {error}"
                )));
            }
        };
        let reading = match zone::journal::read(&bytes) {
            Ok(reading) => reading,
            Err(error) => {
                return refused(format!("the journal of zone {id} does not read: {error}"));
            }
        };
        let header = &reading.header;
        let current = chain.current();
        if header.zone != *id {
            // A row from before migration 5 names no zone, and the header of the file gives it.
            let no_zone = header.id.octets() == current
                && journals
                    .iter()
                    .any(|journal| journal.journal == current && journal.row.zone.is_none());
            if no_zone {
                // The remake refuses this state too, so this refusal does not name it.
                return Err(JournalCommandError::Refused(format!(
                    "the ledger records journal {} with no zone, and a file of zone {} stands in \
                     place of the journal of zone {id}. The journal file of zone {id} must be put \
                     back",
                    hex(&current),
                    header.zone
                )));
            }
            return refused(format!(
                "the file of zone {id} holds a journal of zone {}",
                header.zone
            ));
        }
        if header.id.octets() != current {
            return refused(format!(
                "the file of zone {id} holds journal {}, and the current journal is {}",
                hex(&header.id.octets()),
                hex(&current)
            ));
        }
        // The ledger refuses a cut that does not keep the header base of its row.
        if let Some(row) = journals.iter().find(|journal| journal.journal == current)
            && (row.row.base, row.row.base_checksum) != (header.base, header.base_checksum)
        {
            let held = if row.row.base == header.base {
                format!("{} with another checksum", header.base)
            } else {
                header.base.to_string()
            };
            return refused(format!(
                "the ledger keeps base {} for journal {}, and its file holds base {held}",
                row.row.base,
                hex(&current)
            ));
        }
        let last = reading
            .transactions
            .last()
            .map_or(header.base, |(transaction, _)| transaction.sequence);
        let floor = chain.floor();
        let frame = |sequence: u64| {
            reading
                .transactions
                .iter()
                .find(|(transaction, _)| transaction.sequence == sequence)
                .map(|(_, checksum)| *checksum)
        };
        if !chain.holds(&floor, (header.base, header.base_checksum), frame) {
            return refused(format!(
                "the whole frames of zone {id} do not hold transaction {}, which its files start \
                 from",
                floor.sequence
            ));
        }
        let bad = first_bad(
            chain,
            read.marks.as_ref(),
            &read.served,
            &reading,
            floor.sequence,
        );
        if let Some((sequence, why)) = &bad
            && *sequence <= floor.sequence
        {
            return refused(format!(
                "transaction {sequence} of zone {id} {why}, and its files start from \
                 transaction {}",
                floor.sequence
            ));
        }
        let good = bad
            .as_ref()
            .map_or(last, |(sequence, _)| sequence.saturating_sub(1));
        let at = at.unwrap_or(good);
        if at > good {
            let why = match &bad {
                Some((sequence, why)) => format!("transaction {sequence} {why}"),
                None if reading.transactions.is_empty() => {
                    format!("it holds no whole frame past its base {}", header.base)
                }
                None => format!("it holds whole frames up to transaction {last}"),
            };
            return Err(JournalCommandError::Refused(format!(
                "the journal of zone {id} takes no cut at {at}: {why}"
            )));
        }
        if at < floor.sequence {
            return refused(format!(
                "the point {at} is below the floor of zone {id}, transaction {}, which its files \
                 hold already",
                floor.sequence
            ));
        }
        // The pairs that the lost rule reads, and the last whole frame, which the cut drops too
        // where the point is below it.
        let known = self
            .known_pairs(id, chain, journals, read.marks.as_ref())
            .map_err(CommandError::from)?
            .into_iter()
            .chain(chain.cut_point())
            .chain([(current, last)])
            .filter(|(journal, sequence)| chain.counts(*journal, *sequence))
            .map(|(_, sequence)| sequence)
            .max()
            .unwrap_or(at);
        Ok(CutDecision::Cut(Cut {
            zone: id.clone(),
            revision: read.revision,
            from: current,
            at,
            base: header.base,
            base_checksum: header.base_checksum,
            waiting: self.waiting_for(id, &read)?,
            gone: known.saturating_sub(at),
        }))
    }
}

/// The first transaction of `reading` that a cut must not keep, and why, or `None` where every
/// whole frame is good. Each of these is bad:
///
/// - a mark of the revision that counts, below the header base, which the file does not hold
/// - a frame, or the header base, with the sequence of a mark that counts and another checksum
/// - a frame past `floor` that does not replay onto `served`, the zone of the running revision,
///   which is at the floor
fn first_bad(
    chain: &Chain,
    marks: Option<&ZoneMarks>,
    served: &zone::Zone,
    reading: &zone::journal::Reading,
    floor: u64,
) -> Option<(u64, String)> {
    let differs = |sequence: u64, checksum: [u8; 32]| {
        marks
            .into_iter()
            .flat_map(|marks| [&marks.base, &marks.head])
            .any(|mark| {
                mark.sequence == sequence
                    && mark.checksum != checksum
                    && chain.counts(mark.journal, mark.sequence)
            })
    };
    let other_mark = || "differs from a mark of the running revision".to_string();
    let header = &reading.header;
    let below = marks
        .into_iter()
        .flat_map(|marks| [&marks.base, &marks.head])
        .filter(|mark| mark.sequence < header.base && chain.counts(mark.journal, mark.sequence))
        .map(|mark| mark.sequence)
        .min();
    if let Some(sequence) = below {
        return Some((
            sequence,
            format!(
                "is a mark of the running revision below the base {} of the file",
                header.base
            ),
        ));
    }
    if differs(header.base, header.base_checksum) {
        return Some((header.base, other_mark()));
    }
    let mut replayed = served.clone();
    for (transaction, checksum) in &reading.transactions {
        if differs(transaction.sequence, *checksum) {
            return Some((transaction.sequence, other_mark()));
        }
        if transaction.sequence > floor {
            match replayed.replay(transaction) {
                Ok(next) => replayed = next,
                Err(error) => {
                    return Some((transaction.sequence, format!("does not replay: {error}")));
                }
            }
        }
    }
    None
}
