//! The index of a sealed segment from its trailer, as a read loads it into the cache: one part in
//! memory at a time. The entries and the names of each part go into the index and its dictionary
//! once the part is checked, and the bounds of the whole trailer hold while it loads.
//!
//! The checks are those of a trailer as a start reads it: the parts follow each other up to the
//! footer, the names rise across them within their bounds, the frames of the index rise, stay
//! apart and stay before the trailer, the ids of their rows rise, and the first entry is the head.

use crate::frame::{
    self, Before, Body, Envelope, FIXED_BYTES, FOOTER_BYTES, Footer, IndexEntry, Kind, MAX_ENTRIES,
    MAX_FRAME, MAX_NAME_BYTES, MAX_NAMES, Read,
};
use crate::index::{Dictionary, Loaded};
use crate::segment::{First, Reading, SegmentError};

/// The entries of the index and the dictionary of the names that `footer` names in the file of
/// `reading`, whose head is `head`. `None` where the trailer does not read, does not hold
/// together, or is of a later version.
pub(super) fn sealed_index(
    reading: &Reading,
    footer: Footer,
    head: First,
) -> Result<Option<Loaded>, SegmentError> {
    let Some(end) = reading.size().checked_sub(FOOTER_BYTES as u64) else {
        return Ok(None);
    };
    let mut entries: Vec<IndexEntry> = Vec::new();
    let mut dictionary = Dictionary::default();
    let mut at = footer.offset;
    let mut number: Option<u32> = None;
    let mut first_part: Option<u32> = None;
    let (mut names, mut name_bytes) = (0usize, 0usize);
    let mut last_id: Option<u64> = None;
    let mut unpacked = Vec::new();
    for _ in 0..footer.parts {
        if at.saturating_add(FIXED_BYTES as u64) > end {
            return Ok(None);
        }
        let fixed = reading.read(at, FIXED_BYTES)?;
        let Ok(envelope) = Envelope::parse(&fixed) else {
            return Ok(None);
        };
        let len = envelope.frame_len();
        if len > MAX_FRAME || at.saturating_add(len as u64) > end {
            return Ok(None);
        }
        let bytes = reading.read(at, len)?;
        let before = Before {
            number,
            last_id: None,
        };
        let part = match frame::read(&bytes, 0, before, &mut unpacked) {
            Ok(Read::Valid {
                header,
                body: Body::TrailerPart(part),
            }) => {
                number = Some(header.number);
                first_part.get_or_insert(header.number);
                part
            }
            _ => return Ok(None),
        };
        if part.first_name as usize != names {
            return Ok(None);
        }
        let last_name = dictionary.len().checked_sub(1).map(|at| dictionary.get(at));
        if let (Some(last), Some(first)) = (last_name, part.names.first())
            && last >= *first
        {
            return Ok(None);
        }
        names += part.names.len();
        name_bytes += part.names.iter().map(|name| name.len()).sum::<usize>();
        if names > MAX_NAMES
            || name_bytes > MAX_NAME_BYTES
            || entries.len() + part.entries.len() > MAX_ENTRIES
        {
            return Ok(None);
        }
        part.names.iter().for_each(|name| dictionary.push(name));
        for entry in part.entries {
            if let Some(last) = entries.last()
                && (last.number >= entry.number
                    || last.offset + u64::from(last.length) > entry.offset)
            {
                return Ok(None);
            }
            if entry.kind == Kind::Rows {
                if last_id.is_some_and(|last| last >= entry.first_id) {
                    return Ok(None);
                }
                last_id = Some(entry.last_id);
            }
            entries.push(entry);
        }
        at += len as u64;
    }
    if at != end
        || entries
            .last()
            .is_some_and(|last| last.offset + u64::from(last.length) > footer.offset)
    {
        return Ok(None);
    }
    let parts_follow = match (entries.last(), first_part) {
        (Some(last), Some(part)) => part > last.number,
        _ => false,
    };
    let head_first = match (entries.first(), head) {
        (Some(entry), First::Head(_, length)) => {
            entry.kind == Kind::Head
                && entry.number == 0
                && entry.offset == 0
                && u64::from(entry.length) == length
        }
        (Some(entry), First::Nothing) => entry.kind == Kind::Head && entry.offset == 0,
        _ => false,
    };
    Ok((parts_follow && head_first).then_some(Loaded {
        entries,
        names: Some(dictionary),
        file: None,
    }))
}
