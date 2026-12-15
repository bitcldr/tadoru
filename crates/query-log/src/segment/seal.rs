//! The seal of the open segment: its trailer parts, which hold the sorted names of its rows and
//! the index of its frames, and the footer of 32 bytes that names the first part.
//!
//! The frames come first: the seal syncs each frame that no sync covered before it writes a byte of
//! the trailer, so a trailer never names a frame that its own sync can lose. Then it writes the
//! parts and the footer in one write, syncs, cuts the room that `fallocate` gave past the footer,
//! and syncs again. The trailer is checked whole before a byte of it is written.

use super::open::{OpenSegment, SegmentError};
use super::{Place, Rule};
use crate::bands::BANDS;
use crate::frame::{
    self, Body, FOOTER_BYTES, Footer, IndexEntry, MAX_PARTS, NAME_BLOOM_BYTES, Trailer, TrailerPart,
};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::segment::seal";

/// The most bytes of a trailer part before zstd, by the bounds below: well under the bound of an
/// unpacked body, so the encoded part always fits.
const PART_BYTES: usize = 4 << 20;

/// An upper bound of the bytes of one entry of the index in a trailer part: its kind, eleven
/// varints of at most ten bytes, its two blooms and its bands of at most two bytes each.
const ENTRY_BYTES: usize = 1 + 11 * 10 + NAME_BLOOM_BYTES + frame::BLOOM_BYTES + BANDS * 2;

/// An upper bound of the bytes of a name in a trailer part, past the bytes of the name: its length.
const NAME_OVERHEAD: usize = 10;

/// A segment sealed: its place, its number and its index.
#[derive(Debug)]
pub struct Sealed {
    pub place: Place,
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub number: u64,
    pub entries: Vec<IndexEntry>,
    /// The bytes of the file.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub size: u64,
    /// Its trailer marks a range before it that no entry covers, which can be input.
    pub damaged: bool,
}

impl OpenSegment {
    /// Seal the segment by `rule`: append the trailer parts and the footer, sync, cut the room that
    /// `fallocate` gave past the footer, and sync again. The trailer is checked whole before a
    /// byte of it is written.
    ///
    /// # Errors
    ///
    /// A trailer that does not hold, or the write, sync or cut that failed. The file then holds no
    /// footer that reads, or its room, and the next start reads it by its frames.
    pub fn seal(self, rule: Rule) -> Result<Sealed, SegmentError> {
        self.seal_or_back(rule).map_err(|(_, error)| error)
    }

    /// [`Self::seal`], where a refusal for room of the trailer gives the segment back, live, with
    /// nothing written: the trailer is checked against the account before its first byte.
    ///
    /// # Errors
    ///
    /// As [`Self::seal`], with the segment where the account refused the trailer.
    pub fn seal_or_back(mut self, rule: Rule) -> Result<Sealed, (Option<Box<Self>>, SegmentError)> {
        self.live().map_err(|error| (None, error))?;
        // The frames first, so the trailer never names a frame that its own sync can lose.
        if self.durable_end < self.written_end {
            self.sync().map_err(|error| (None, error))?;
        }
        let path = self.place.path();
        let names = self.names.sorted();
        let name_count = names.len();
        let damaged = !tiles(&self.entries, self.written_end);
        let bytes = trailer(
            &path,
            &self.entries,
            &names,
            self.next_frame,
            (self.written_end, damaged),
        )
        .map_err(|error| (None, error))?;
        drop(names);
        // The room of the trailer before its first byte: a refusal gives the segment back live.
        if let Err(error) = self.file.fits(self.written_end, bytes.len() as u64) {
            return Err((Some(Box::new(self)), error.into()));
        }
        let size = self.written_end + bytes.len() as u64;
        let sealed = self
            .file
            .write_at(self.written_end, &bytes)
            .and_then(|()| self.file.sync_data())
            .and_then(|()| self.file.cut(size))
            .and_then(|()| self.file.sync_data());
        if let Err(error) = sealed {
            self.broken = true;
            return Err((None, error.into()));
        }
        tracing::debug!(
            target: TARGET,
            segment = %path,
            number = self.number,
            rule = ?rule,
            frames = self.entries.len(),
            names = name_count,
            "a segment sealed"
        );
        Ok(Sealed {
            place: self.place,
            number: self.number,
            entries: self.entries,
            size,
            damaged,
        })
    }
}

/// The trailer parts and the footer of a segment whose frames are `entries` and whose names are
/// `names`, in their order, with the parts numbered from `first_number`. `at` gives the place of
/// the first part, and whether the footer marks the bytes before it as damaged. The parts are
/// joined and checked before they are given.
pub(crate) fn trailer(
    path: &str,
    entries: &[IndexEntry],
    names: &[&str],
    first_number: u32,
    at: (u64, bool),
) -> Result<Vec<u8>, SegmentError> {
    let (offset, damaged) = at;
    let refused = |refusal| SegmentError::Trailer {
        path: path.to_owned(),
        refusal,
    };
    let mut parts: Vec<TrailerPart<'_>> = Vec::new();
    let mut part = TrailerPart {
        first_name: 0,
        names: Vec::new(),
        entries: Vec::new(),
    };
    let mut held = 0;
    for entry in entries {
        if held + ENTRY_BYTES > PART_BYTES {
            let next = TrailerPart {
                first_name: 0,
                names: Vec::new(),
                entries: Vec::new(),
            };
            parts.push(std::mem::replace(&mut part, next));
            held = 0;
        }
        held += ENTRY_BYTES;
        part.entries.push(entry.clone());
    }
    for (place, name) in names.iter().enumerate() {
        if held + name.len() + NAME_OVERHEAD > PART_BYTES {
            let next = TrailerPart {
                first_name: place as u32,
                names: Vec::new(),
                entries: Vec::new(),
            };
            parts.push(std::mem::replace(&mut part, next));
            held = 0;
        }
        held += name.len() + NAME_OVERHEAD;
        part.names.push(name);
    }
    parts.push(part);
    let count = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    if count > MAX_PARTS {
        return Err(refused(frame::Refusal::Rows(count)));
    }
    let footer = Footer {
        offset,
        parts: count,
        damaged,
    };
    Trailer::join(&footer, parts.clone()).map_err(refused)?;
    let mut bytes = Vec::new();
    for (n, part) in parts.into_iter().enumerate() {
        let number = first_number
            .checked_add(n as u32)
            .ok_or_else(|| refused(frame::Refusal::Rows(first_number)))?;
        bytes.extend_from_slice(&frame::write(number, &Body::TrailerPart(part))?);
    }
    bytes.extend_from_slice(&footer.encode());
    debug_assert!(bytes.len() >= FOOTER_BYTES);
    Ok(bytes)
}

/// Whether the frames of `entries` cover the bytes of the file up to `end`, one after the other
/// from the first byte. A range that no entry covers, as damaged bytes that a start kept in the
/// file, can be input of any number, so the trailer marks it.
pub(crate) fn tiles(entries: &[IndexEntry], end: u64) -> bool {
    let mut at = 0;
    for entry in entries {
        if entry.offset != at {
            return false;
        }
        at = entry.offset.saturating_add(u64::from(entry.length));
    }
    at == end
}
