//! The clear of a segment for step 4 of a redaction: the bytes of the segment written again with
//! the fields of the columns of the job out of each row at or below the line, and with the keys of
//! the purged columns out of its hourly lists.
//!
//! Each valid frame keeps its number. A frame that the clear does not change keeps its bytes. The
//! index entries, their blooms, their counts and the names of the trailer come again from the
//! frames that are written, so no bloom and no name of the trailer keeps a cleared value. A frame
//! that does not read and a torn tail are left out, and the footer marks no damage.

use std::collections::BTreeSet;

use crate::Column;
use crate::frame::{
    self, After, Before, Body, Budget, HeadBound, HourlyLists, IndexEntry, Kind, State,
};
use crate::rollup::OwnedLists;
use crate::segment::{clear_column, entry, trailer};

/// A segment written again: its bytes with their trailer, its index, and the rows that it cleared
/// in each column.
pub(in crate::flow) struct Cleared {
    pub(in crate::flow) bytes: Vec<u8>,
    pub(in crate::flow) entries: Vec<IndexEntry>,
    pub(in crate::flow) opened_at: i64,
    /// The bound of its head, which the file written again keeps, as it copies the head.
    pub(in crate::flow) bound: HeadBound,
    pub(in crate::flow) name_rows: u64,
    pub(in crate::flow) client_rows: u64,
}

/// Why a segment was not written again.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::flow) enum Refused {
    /// Its head names another store or another number: the segment of the walk is gone, and
    /// another one took its path.
    Other,
    /// It holds a frame of a later version: this build passes it over, and a later step deletes
    /// it.
    Later,
    /// No build can read it in full, for this reason: it holds no head, its first valid frame is
    /// no head, or it holds frames past the budget of its scan. Its rows can hold values that no
    /// build can clear, so step 4 deletes it.
    Damaged(String),
    /// A frame of it or its trailer cannot be written again, for this reason. No try changes it.
    Failed(String),
}

/// The segment `number` of the store `store`, whose file at `path` holds `bytes`, written again:
/// each row with an id at or below `line` loses the fields of `columns`, and each hourly lists
/// frame loses the keys of `purge`.
///
/// # Errors
///
/// [`Refused::Other`] where the head of the file names another store or number.
/// [`Refused::Later`] where it holds a frame of a later version. [`Refused::Damaged`] where it
/// holds no head, where its first valid frame is no head, or where it holds frames past the budget
/// of its scan. [`Refused::Failed`] where a frame or the trailer cannot be written.
pub(in crate::flow) fn clear_segment(
    path: &str,
    bytes: &[u8],
    of: ([u8; 16], u64),
    line: u64,
    columns: &[Column],
    purge: &[Column],
) -> Result<Cleared, Refused> {
    let failed = |why: String| Refused::Failed(format!("{path}: {why}"));
    let damaged = |why: &str| Refused::Damaged(format!("{path}: {why}"));
    let mut cleared = Cleared {
        bytes: Vec::new(),
        entries: Vec::new(),
        opened_at: 0,
        bound: HeadBound::Unknown,
        name_rows: 0,
        client_rows: 0,
    };
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut budget = Budget::of_file(bytes);
    let mut before = Before::default();
    let mut next_frame = 0u32;
    let mut headed = false;
    let mut at = 0;
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        match frame::state(bytes, at, before, &mut unpacked, &mut budget) {
            State::Valid { header, body } => {
                let len = header.frame_len();
                before.number = Some(header.number);
                if header.kind == Kind::Rows {
                    before.last_id = Some(header.last_id);
                }
                if header.kind != Kind::TrailerPart {
                    if !headed {
                        let Body::Head(head) = &body else {
                            return Err(damaged("its first valid frame is no head"));
                        };
                        if (head.store, head.segment) != of {
                            return Err(Refused::Other);
                        }
                        cleared.opened_at = head.opened_at;
                        cleared.bound = head.bound;
                        headed = true;
                    }
                    let written = again(&body, header.number, line, columns, purge, &mut cleared)
                        .map_err(|error| failed(error.to_string()))?;
                    let written = written.unwrap_or_else(|| bytes[at..at + len].to_vec());
                    add(
                        &written,
                        cleared.bytes.len() as u64,
                        &mut cleared,
                        &mut names,
                    )
                    .map_err(failed)?;
                    cleared.bytes.extend_from_slice(&written);
                    next_frame = header.number.saturating_add(1);
                }
                at += len;
            }
            State::Unsupported(_) => return Err(Refused::Later),
            State::Corrupt {
                after: After::Frame(next),
                ..
            } => at = next,
            State::Corrupt {
                after: After::Unknown,
                ..
            } => {
                return Err(damaged("it holds frames past the budget of its scan"));
            }
            State::TornTail
            | State::Corrupt {
                after: After::Nothing,
                ..
            } => break,
        }
    }
    if !headed {
        return Err(damaged("it holds no head"));
    }
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let end = cleared.bytes.len() as u64;
    let parts = trailer(path, &cleared.entries, &names, next_frame, (end, false))
        .map_err(|error| failed(error.to_string()))?;
    cleared.bytes.extend_from_slice(&parts);
    Ok(cleared)
}

/// The frame of `body` at `number` written again where the clear changes it, else none. The rows
/// that it clears count in `cleared`.
fn again(
    body: &Body<'_>,
    number: u32,
    line: u64,
    columns: &[Column],
    purge: &[Column],
    cleared: &mut Cleared,
) -> Result<Option<Vec<u8>>, frame::Unwritable> {
    match body {
        Body::Rows(rows) => {
            let mut changed = false;
            let mut out = rows.clone();
            for row in out.iter_mut().filter(|row| row.id <= line) {
                for column in columns {
                    if clear_column(row, *column) {
                        changed = true;
                        match column {
                            Column::Name => cleared.name_rows += 1,
                            Column::Client => cleared.client_rows += 1,
                        }
                    }
                }
            }
            if !changed {
                return Ok(None);
            }
            frame::write(number, &Body::Rows(out)).map(Some)
        }
        Body::HourlyLists(lists) if !purge.is_empty() => {
            let mut owned = OwnedLists::of(&lists.lists);
            for column in purge {
                owned.purge(*column);
            }
            let body = Body::HourlyLists(Box::new(HourlyLists {
                hour: lists.hour,
                lists: owned.view(),
            }));
            frame::write(number, &body).map(Some)
        }
        _ => Ok(None),
    }
}

/// Add the entry of the frame `written`, at `offset` of the new file, and the names of its rows.
fn add(
    written: &[u8],
    offset: u64,
    cleared: &mut Cleared,
    names: &mut BTreeSet<String>,
) -> Result<(), String> {
    let mut unpacked = Vec::new();
    let Ok(frame::Read::Valid { header, body }) =
        frame::read(written, 0, Before::default(), &mut unpacked)
    else {
        return Err("a frame written again does not read".to_owned());
    };
    if let Body::Rows(rows) = &body {
        names.extend(rows.iter().filter_map(|row| row.name).map(str::to_owned));
    }
    cleared.entries.push(entry(offset, &header, &body));
    Ok(())
}
