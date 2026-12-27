//! The appends to an open journal: each one gives the place of its transactions and the digest of
//! the journal after them.

use dns_proto::Serial;
use state::JournalPlace;
use zone::journal::Transaction;

use super::{Append, AppendStage, OpenJournal, command_digest, history_step, journal_digest};
use crate::command::Command;

/// The append of a journal as it failed: a write or a sync that failed names its stage, and
/// any other error of the disk counts as a write.
fn append_error(error: zone_store::journal::JournalFileError) -> Append {
    match &error {
        zone_store::journal::JournalFileError::Append { stage, .. } => Append::Io {
            stage: *stage,
            reason: error.to_string(),
        },
        zone_store::journal::JournalFileError::Io { .. } => Append::Io {
            stage: AppendStage::Write,
            reason: error.to_string(),
        },
        _ => Append::Refused(error.to_string()),
    }
}

impl OpenJournal {
    /// Append the freeze of the zone at `serial` as the next transaction, made by `command` at
    /// `now`, synced, and give its place in the journal and the digest of the journal after it. With
    /// `cuts`, an error cuts the file back, and without it only [`Self::retract`] says that the
    /// freeze is not there.
    pub(in crate::command) fn append_freeze(
        &mut self,
        command: &tadoru_core::CommandId,
        serial: Serial,
        now: i64,
        cuts: bool,
    ) -> Result<(JournalPlace, [u8; 32]), Append> {
        let sequence = self.journal.sequence().checked_add(1).ok_or_else(|| {
            Append::Refused("the journal is at the highest sequence there is".to_string())
        })?;
        let transaction = Transaction::freeze(
            sequence,
            serial,
            u64::try_from(now).unwrap_or(0),
            command_digest(command),
        );
        let group = (self.journal)
            .encode(std::slice::from_ref(&transaction))
            .map_err(append_error)?;
        let checksums = match cuts {
            true => self.journal.append_encoded(group),
            false => self.journal.append_signed(group),
        };
        for checksum in checksums.map_err(append_error)? {
            self.history = history_step(self.history, sequence, &checksum);
        }
        Ok((
            JournalPlace {
                journal: self.id,
                sequence,
            },
            self.history,
        ))
    }

    /// Append the change as one transaction, synced, and give its place in the journal and the
    /// digest of the journal after it.
    pub(super) fn append_change(
        &mut self,
        command: &Command,
        serial_before: Serial,
        serial_after: Serial,
        now: i64,
        change: &zone::Change,
    ) -> Result<(JournalPlace, [u8; 32]), Append> {
        let sequence = self.journal.sequence().checked_add(1).ok_or_else(|| {
            Append::Refused("the journal is at the highest sequence there is".to_string())
        })?;
        let intended = JournalPlace {
            journal: self.id,
            sequence,
        };
        let digest = journal_digest(command);
        self.append_change_at(intended, digest, (serial_before, serial_after), now, change)
    }

    /// The change transactions of `steps` as the next transactions of this journal, made by the
    /// command whose digest is `digest` at `now`, each checked and encoded, with nothing written. A
    /// refusal here comes before the row of the witness.
    pub(in crate::command) fn encode_steps(
        &self,
        digest: [u8; 16],
        steps: &[zone::MoveStep],
        now: i64,
    ) -> Result<(Vec<Transaction>, zone_store::journal::Encoded), Append> {
        let mut sequence = self.journal.sequence();
        let mut transactions = Vec::with_capacity(steps.len());
        for step in steps {
            sequence = sequence.checked_add(1).ok_or_else(|| {
                Append::Refused("the journal is at the highest sequence there is".to_string())
            })?;
            transactions.push(
                Transaction::change(
                    sequence,
                    (step.before, step.after),
                    u64::try_from(now).unwrap_or(0),
                    digest,
                    &step.change,
                )
                .map_err(|error| Append::Refused(error.to_string()))?,
            );
        }
        let encoded = self
            .journal
            .encode(&transactions)
            .map_err(|error| Append::Refused(error.to_string()))?;
        Ok((transactions, encoded))
    }

    /// Append `transactions`, which [`OpenJournal::encode_steps`] encoded as `encoded`, in one
    /// write and one sync, and give the place of each and the digest of the journal after the
    /// last.
    pub(in crate::command) fn append_steps(
        &mut self,
        transactions: &[Transaction],
        encoded: zone_store::journal::Encoded,
    ) -> Result<(Vec<JournalPlace>, [u8; 32]), Append> {
        let checksums = self.journal.append_encoded(encoded).map_err(append_error)?;
        Ok(self.took(transactions, &checksums))
    }

    /// The id of the journal.
    pub(in crate::command) fn id(&self) -> [u8; 16] {
        self.id
    }

    /// [`OpenJournal::append_steps`] for one step of a signed zone, where an error leaves the file as
    /// it is ([`Journal::append_signed`]).
    pub(in crate::command) fn append_signed(
        &mut self,
        transactions: &[Transaction],
        encoded: zone_store::journal::Encoded,
    ) -> Result<(JournalPlace, [u8; 32]), Append> {
        let checksums = self.journal.append_signed(encoded).map_err(append_error)?;
        let (places, history) = self.took(transactions, &checksums);
        let last = places.last().copied();
        let last = last.ok_or_else(|| Append::Refused(String::from("nothing was appended")))?;
        Ok((last, history))
    }

    /// Where the file ends, for a later [`OpenJournal::retract`].
    pub(in crate::command) fn end(&self) -> zone_store::journal::Before {
        self.journal.before()
    }

    /// [`zone_store::journal::Journal::retract`]. It is the last use of this journal: the digest and
    /// the size that it holds are not taken back.
    pub(in crate::command) fn retract(
        &mut self,
        before: &zone_store::journal::Before,
    ) -> Result<(), zone_store::journal::JournalFileError> {
        self.journal.retract(before)
    }

    /// Keep that the journal has `transactions` now, with their `checksums`.
    fn took(
        &mut self,
        transactions: &[Transaction],
        checksums: &[[u8; 32]],
    ) -> (Vec<JournalPlace>, [u8; 32]) {
        self.appended = transactions.to_vec();
        let mut places = Vec::with_capacity(transactions.len());
        for (transaction, checksum) in transactions.iter().zip(checksums) {
            self.history = history_step(self.history, transaction.sequence, checksum);
            self.after.append(transaction);
            places.push(JournalPlace {
                journal: self.id,
                sequence: transaction.sequence,
            });
        }
        (places, self.history)
    }

    /// Append the change at the place `intended`, as the transaction of the command whose digest is
    /// `digest`, synced, and give that place and the digest of the journal after it. A place that
    /// is not the next of this journal is refused before anything is written, so the append never
    /// lands where its row does not say (step 15).
    pub(in crate::command) fn append_change_at(
        &mut self,
        intended: JournalPlace,
        digest: [u8; 16],
        serials: (Serial, Serial),
        now: i64,
        change: &zone::Change,
    ) -> Result<(JournalPlace, [u8; 32]), Append> {
        let sequence = intended.sequence;
        if intended.journal != self.id || self.journal.sequence().checked_add(1) != Some(sequence) {
            return Err(Append::Refused(format!(
                "the journal is at sequence {} of another place than the one that the change \
                 names",
                self.journal.sequence()
            )));
        }
        let transaction = Transaction::change(
            sequence,
            serials,
            u64::try_from(now).unwrap_or(0),
            digest,
            change,
        )
        // A time that the frame would drop is refused before anything is written.
        .map_err(|error| Append::Refused(error.to_string()))?;
        let checksum = self.journal.append(&transaction).map_err(append_error)?;
        self.history = history_step(self.history, sequence, &checksum);
        self.after.append(&transaction);
        self.appended = vec![transaction];
        Ok((
            JournalPlace {
                journal: self.id,
                sequence,
            },
            self.history,
        ))
    }
}
