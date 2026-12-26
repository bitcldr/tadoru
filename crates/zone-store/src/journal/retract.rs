//! The proof that a frame is not on the disk.
//!
//! A cut back to the last whole transaction is not enough after a sync that failed. The page cache
//! then holds the short file and the disk can hold the long one, and a later sync has nothing left
//! to write. A power cut brings the frame back, after the server said that it is not there. So
//! [`Journal::retract`] gives the file another length first, and the sync after it must write the
//! length.

use std::fs::File;

use zone::journal::{Outline, Summary};

use super::{Journal, JournalFileError, Tail, hooks, io};

/// Where a journal stands before an append, or as a start read it ([`Journal::before`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Before {
    /// The id of the journal.
    journal: [u8; 16],
    /// The octets of the header and the whole transactions.
    end: u64,
    /// The sequence of the last whole transaction, or the base of the header.
    sequence: u64,
}

impl Before {
    /// Where the journal that `reading` read stands after its transaction `sequence`, or at the base
    /// of its header. `None` where it holds neither.
    pub fn at(reading: &Outline, sequence: u64) -> Option<Self> {
        let mut header = Vec::new();
        reading.header.write(&mut header);
        let to = match sequence == reading.header.base {
            true => 0,
            false => {
                let place = |frame: &Summary| frame.sequence == sequence;
                reading.frames.iter().position(place)? + 1
            }
        };
        let frames = reading.frames.iter().take(to).map(|frame| frame.length);
        Some(Self {
            journal: reading.header.id.octets(),
            end: super::offset(header.len()) + frames.sum::<u64>(),
            sequence,
        })
    }

    /// The octets of the header and of the transactions up to this place.
    pub fn end(&self) -> u64 {
        self.end
    }
}

/// The two calls to the disk that a proof makes. A test puts a disk that forgets in its place.
trait Lengths {
    fn set_length(&self, length: u64) -> std::io::Result<()>;
    fn sync(&self) -> std::io::Result<()>;
}

impl Lengths for File {
    fn set_length(&self, length: u64) -> std::io::Result<()> {
        hooks::retract_fails()?;
        self.set_len(length)
    }

    fn sync(&self) -> std::io::Result<()> {
        hooks::retract_fails()?;
        self.sync_all()
    }
}

/// Make the file end at `end` on the disk. The first length is another one than `end`, also where
/// the cache has `end` already, so the length is written again. No data is written, so a full disk
/// does not stop it. A power cut between the two leaves one octet after `end`, which a start reads
/// as a short frame.
fn end_at(file: &impl Lengths, end: u64) -> std::io::Result<()> {
    let longer = end.checked_add(1).ok_or(std::io::ErrorKind::InvalidInput)?;
    file.set_length(longer)?;
    file.set_length(end)?;
    file.sync()
}

impl Journal {
    /// Where the journal stands now, for a later [`Journal::retract`].
    ///
    /// The journal does not know which of its frames were answered. So the caller, which is one
    /// applier under its lock, takes this right before the append, and drops it with the answer.
    pub fn before(&self) -> Before {
        Before {
            journal: self.id,
            end: self.end,
            sequence: self.sequence,
        }
    }

    /// Take back every frame after `before`. `Ok` proves only that none of them is on the disk. The
    /// journal then stands as `before` says, and takes an append again, also after one that failed.
    /// It proves nothing of the octets up to `before`: where their own sync failed, the cache can
    /// hold them as written, and this sync does not write them again.
    ///
    /// It takes the octets of a short frame too, so a start calls it only where it can cut that
    /// frame. It also takes a whole frame that was answered after `before`, so the caller gives no
    /// `before` that is older than the last answer.
    ///
    /// # Errors
    ///
    /// Where one of its calls fails, nothing is proven. The journal then takes no append until a
    /// next try with the same `before`, which makes every call again. A damaged frame is never
    /// taken. A `before` of another journal, or past the end of this one, changes nothing.
    pub fn retract(&mut self, before: &Before) -> Result<(), JournalFileError> {
        const DOING: &str = "take back what follows the last transaction";
        if self.tail == Tail::Damaged {
            return Err(JournalFileError::Tail {
                path: self.path.clone(),
                tail: self.tail,
            });
        }
        if before.journal != self.id || before.end > self.end {
            let source = std::io::Error::from(std::io::ErrorKind::InvalidInput);
            return Err(io(&self.path, DOING, source));
        }
        // The length is not known until all the calls work, so no append goes in before that.
        self.tail = Tail::Unknown;
        end_at(&self.file, before.end).map_err(|source| io(&self.path, DOING, source))?;
        self.tail = Tail::None;
        self.end = before.end;
        self.sequence = before.sequence;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
