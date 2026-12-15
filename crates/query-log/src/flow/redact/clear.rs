//! The clear of a segment for step 4 of a redaction: the bytes of the segment written again with
//! the fields of the columns of the job out of each row at or below the line, and with the keys of
//! the purged columns out of its hourly lists.
//!
//! Each valid frame keeps its number. A frame that the clear does not change keeps its bytes. The
//! index entries, their blooms, their counts and the names of the trailer come again from the
//! frames that are written, so no bloom and no name of the trailer keeps a cleared value. A frame
//! that does not read and a torn tail are left out, and the footer marks no damage.
//!
//! A segment whose cleared frames one trailer cannot hold is written as parts, each within the
//! bounds of a trailer. The first part keeps the number, the place and the head of the segment.
//! It holds the head, the frames from the first, next-fit, while it fits, and each frame whose
//! place a reader names past them: each hourly lists frame, which a seal names by its position,
//! and each gap of a lost segment, which a start finds by its segment. Each part past it takes the
//! next frames, next-fit, so the ids of the parts do not overlap. A part past the first holds a head
//! of its own number, and a run frame where the run in effect at its first frame is not one in 1,
//! so each of its rows keeps its weight. Each frame of each part keeps its number.

use std::collections::BTreeSet;

use crate::Column;
use crate::OneIn;
use crate::frame::{
    self, After, Before, Body, Budget, GapCause, Head, HeadBound, HourlyLists, IndexEntry, Kind,
    MAX_ENTRIES, MAX_NAME_BYTES, MAX_NAMES, Run, State,
};
use crate::rollup::OwnedLists;
use crate::segment::{clear_column, entry, trailer};

/// A segment written again: the first part, with its bytes with their trailer, its index, and the
/// rows that the whole segment cleared in each column, and the parts past it, which take numbers
/// of their own.
pub(in crate::flow) struct Cleared {
    pub(in crate::flow) bytes: Vec<u8>,
    pub(in crate::flow) entries: Vec<IndexEntry>,
    pub(in crate::flow) opened_at: i64,
    /// The bound of its head, which the file written again keeps, as it copies the head.
    pub(in crate::flow) bound: HeadBound,
    pub(in crate::flow) name_rows: u64,
    pub(in crate::flow) client_rows: u64,
    /// The parts past the first, in their order. None where one trailer holds the segment.
    pub(in crate::flow) rest: Vec<Rest>,
    /// The hourly lists frames that the first part had no room for, which went into a later part:
    /// a seal names them at a place where they are no longer.
    pub(in crate::flow) moved_lists: usize,
    /// The number after the largest number of a frame of the segment: the first number of the
    /// parts of each trailer.
    pub(in crate::flow) next_frame: u32,
    /// The least and the largest id of its rows, where it holds a row.
    pub(in crate::flow) ids: Option<(u64, u64)>,
}

/// A part past the first of a segment that one trailer cannot hold: its frames, cleared, each with
/// its number, before the head and the trailer that its number gives it.
pub(in crate::flow) struct Rest {
    frames: Vec<Kept>,
    /// The run in effect at its first frame, where it is not one in 1.
    run: Option<Run>,
}

/// A part past the first, written with its number: its bytes with their trailer, and its index.
pub(in crate::flow) struct Part {
    pub(in crate::flow) bytes: Vec<u8>,
    pub(in crate::flow) entries: Vec<IndexEntry>,
}

/// One valid frame of the segment, cleared, with what its part needs to know of it.
struct Kept {
    number: u32,
    bytes: Vec<u8>,
    /// The names of its rows.
    names: Vec<String>,
    /// A reader names its place: an hourly lists frame, or a gap of a lost segment.
    pinned: Pin,
    /// The run of a run frame.
    run: Option<Run>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pin {
    No,
    Lists,
    Lost,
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
    /// So do the gaps of lost segments and the head that alone pass the bound of a trailer, as
    /// each gap of a lost segment stays in the first part.
    Failed(String),
}

/// The bounds of a trailer that a part fills: its entries, and its names with their bytes.
#[derive(Default)]
struct Fill {
    entries: usize,
    names: BTreeSet<String>,
    bytes: usize,
}

impl Fill {
    /// Whether the part takes `kept` too, within the bounds of a trailer, leaving `room` entries.
    fn takes(&self, kept: &Kept, room: usize) -> bool {
        let fresh: BTreeSet<&String> = kept
            .names
            .iter()
            .filter(|name| !self.names.contains(*name))
            .collect();
        let bytes: usize = fresh.iter().map(|name| name.len()).sum();
        self.entries + 1 + room <= MAX_ENTRIES
            && self.names.len() + fresh.len() <= MAX_NAMES
            && self.bytes + bytes <= MAX_NAME_BYTES
    }

    fn add(&mut self, kept: &Kept) {
        self.entries += 1;
        for name in &kept.names {
            if self.names.insert(name.clone()) {
                self.bytes += name.len();
            }
        }
    }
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
/// of its scan. [`Refused::Failed`] where a frame or the trailer cannot be written, or where its
/// head and its gaps of lost segments alone pass the bound of a trailer.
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
        rest: Vec::new(),
        moved_lists: 0,
        next_frame: 0,
        ids: None,
    };
    let mut frames: Vec<Kept> = Vec::new();
    let mut budget = Budget::of_file(bytes);
    let mut before = Before::default();
    let mut headed = false;
    let mut trailer_from: Option<u32> = None;
    let mut at = 0;
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        match frame::state(bytes, at, before, &mut unpacked, &mut budget) {
            State::Valid { header, body } => {
                let len = header.frame_len();
                before.number = Some(header.number);
                if header.kind == Kind::Rows {
                    before.last_id = Some(header.last_id);
                    cleared.ids = Some(
                        cleared
                            .ids
                            .map_or((header.first_id, header.last_id), |(least, most)| {
                                (least.min(header.first_id), most.max(header.last_id))
                            }),
                    );
                }
                if header.kind == Kind::TrailerPart {
                    // A trailer takes numbers past every frame that the segment held, also those
                    // that an earlier clear moved to a part: its first number stays a bound.
                    trailer_from = Some(
                        trailer_from.map_or(header.number, |from: u32| from.min(header.number)),
                    );
                } else {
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
                    frames.push(kept(header.number, written).map_err(failed)?);
                    cleared.next_frame = header.number.saturating_add(1);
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
    cleared.next_frame = cleared.next_frame.max(trailer_from.unwrap_or(0));
    let (first, rest) = partition(frames, &mut cleared).map_err(failed)?;
    let (bytes, entries) = written(path, &first, cleared.next_frame).map_err(failed)?;
    cleared.bytes = bytes;
    cleared.entries = entries;
    cleared.rest = rest;
    Ok(cleared)
}

impl Cleared {
    /// The parts past the first, each with its number from `numbers`, in their order: a head of
    /// the store `store` and of its number, the run of its first frame, its frames, and its
    /// trailer.
    ///
    /// # Errors
    ///
    /// Why a part cannot be written. No try changes it.
    pub(in crate::flow) fn parts(
        &self,
        path: &str,
        store: [u8; 16],
        numbers: impl IntoIterator<Item = u64>,
    ) -> Result<Vec<Part>, String> {
        self.rest
            .iter()
            .zip(numbers)
            .map(|(rest, number)| {
                let head = Body::Head(Head {
                    store,
                    segment: number,
                    opened_at: self.opened_at,
                    bound: HeadBound::Unknown,
                });
                let mut frames = vec![kept(0, frame::write(0, &head).map_err(|e| e.to_string())?)?];
                if let Some(run) = rest.run {
                    let bytes = frame::write(1, &Body::Run(run)).map_err(|e| e.to_string())?;
                    frames.push(kept(1, bytes)?);
                }
                for frame in &rest.frames {
                    frames.push(Kept {
                        number: frame.number,
                        bytes: frame.bytes.clone(),
                        names: frame.names.clone(),
                        pinned: frame.pinned,
                        run: frame.run,
                    });
                }
                let (bytes, entries) = written(path, &frames, self.next_frame)?;
                Ok(Part { bytes, entries })
            })
            .collect()
    }
}

/// The frames of a segment split into its first part and the parts past it, by the bounds of a
/// trailer. The first part holds the head, the frames from the first, next-fit, and each pinned
/// frame. Where its pinned frames leave it no room, the hourly lists past that room go into the
/// later parts, and `cleared` counts them. The first part in the order of its numbers.
fn partition(frames: Vec<Kept>, cleared: &mut Cleared) -> Result<(Vec<Kept>, Vec<Rest>), String> {
    let mut whole = Fill::default();
    if frames.iter().all(|kept| {
        let fits = whole.takes(kept, 0);
        whole.add(kept);
        fits
    }) {
        return Ok((frames, Vec::new()));
    }
    let lost = frames
        .iter()
        .filter(|kept| kept.pinned == Pin::Lost)
        .count();
    if 1 + lost >= MAX_ENTRIES {
        return Err(format!(
            "its head and its {lost} gaps of lost segments alone pass the bound of a trailer"
        ));
    }
    // The hourly lists that the first part keeps: in their order, with room for one more frame.
    let mut room = MAX_ENTRIES - 1 - lost - 1;
    let mut frames = frames;
    for kept in frames.iter_mut().filter(|kept| kept.pinned == Pin::Lists) {
        match room {
            0 => {
                kept.pinned = Pin::No;
                cleared.moved_lists += 1;
            }
            _ => room -= 1,
        }
    }
    let pinned = frames.iter().filter(|kept| kept.pinned != Pin::No).count();
    // The last run frame before the frame that the walk is at: its run is in effect there.
    let mut current: Option<Run> = None;
    let mut first: Vec<Kept> = Vec::new();
    let mut fill = Fill::default();
    let mut parts: Vec<Rest> = Vec::new();
    let mut part: Option<(Fill, Rest)> = None;
    let mut filling_first = true;
    let mut frames = frames.into_iter();
    // The head.
    if let Some(head) = frames.next() {
        fill.add(&head);
        first.push(head);
    }
    let mut pinned_held = Vec::new();
    for kept in frames {
        if kept.pinned != Pin::No {
            pinned_held.push(kept);
            continue;
        }
        if filling_first && fill.takes(&kept, pinned) {
            fill.add(&kept);
            current = kept.run.or(current);
            first.push(kept);
            continue;
        }
        filling_first = false;
        let fits = part.as_ref().is_some_and(|(fill, _)| fill.takes(&kept, 0));
        if !fits {
            if let Some((_, rest)) = part.take() {
                parts.push(rest);
            }
            let run = current.filter(|run| run.one_in != OneIn::EVERY);
            let mut fill = Fill {
                entries: 1 + usize::from(run.is_some()),
                ..Fill::default()
            };
            if !fill.takes(&kept, 0) {
                return Err("a frame passes the bound of a trailer alone".to_owned());
            }
            fill.add(&kept);
            current = kept.run.or(current);
            part = Some((
                fill,
                Rest {
                    frames: vec![kept],
                    run,
                },
            ));
            continue;
        }
        if let Some((fill, rest)) = part.as_mut() {
            fill.add(&kept);
            current = kept.run.or(current);
            rest.frames.push(kept);
        }
    }
    if let Some((_, rest)) = part.take() {
        parts.push(rest);
    }
    first.extend(pinned_held);
    first.sort_by_key(|kept| kept.number);
    Ok((first, parts))
}

/// The bytes of a part, `frames` one after the other in their order, with a trailer whose parts
/// take numbers from `next_frame`, and its index.
fn written(
    path: &str,
    frames: &[Kept],
    next_frame: u32,
) -> Result<(Vec<u8>, Vec<IndexEntry>), String> {
    let mut bytes = Vec::new();
    let mut entries = Vec::new();
    let mut names: BTreeSet<&str> = BTreeSet::new();
    for kept in frames {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, body }) =
            frame::read(&kept.bytes, 0, Before::default(), &mut unpacked)
        else {
            return Err("a frame written again does not read".to_owned());
        };
        entries.push(entry(bytes.len() as u64, &header, &body));
        names.extend(kept.names.iter().map(String::as_str));
        bytes.extend_from_slice(&kept.bytes);
    }
    let names: Vec<&str> = names.into_iter().collect();
    let end = bytes.len() as u64;
    let parts =
        trailer(path, &entries, &names, next_frame, (end, false)).map_err(|e| e.to_string())?;
    bytes.extend_from_slice(&parts);
    Ok((bytes, entries))
}

/// The frame `written` at `number`, with the names of its rows, its pin and its run.
fn kept(number: u32, written: Vec<u8>) -> Result<Kept, String> {
    let mut unpacked = Vec::new();
    let Ok(frame::Read::Valid { body, .. }) =
        frame::read(&written, 0, Before::default(), &mut unpacked)
    else {
        return Err("a frame written again does not read".to_owned());
    };
    let names = match &body {
        Body::Rows(rows) => rows
            .iter()
            .filter_map(|row| row.name)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let pinned = match &body {
        Body::HourlyLists(_) => Pin::Lists,
        Body::Gap(gap) if gap.cause == GapCause::Lost => Pin::Lost,
        _ => Pin::No,
    };
    let run = match &body {
        Body::Run(run) => Some(*run),
        _ => None,
    };
    drop(body);
    Ok(Kept {
        number,
        bytes: written,
        names,
        pinned,
        run,
    })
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
