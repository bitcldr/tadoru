//! The walk of a newer read, from an `after` cursor: the rows past an id, in the order of the
//! ids. The ranges of the ids of two sealed segments never overlap, but a segment can hold older
//! ids than one of a lower number: a redaction writes a segment that one trailer cannot hold as
//! parts, and the parts past the first take numbers past the open segment of that time. So the
//! walk reads the sealed segments in the order of their first ids, then the frames of the open
//! segment and the chunks, each frame of a segment in its order. Each row that it reads is
//! certified.
//!
//! The edge of the walk, the id that its next page starts after, never passes a row that the
//! snapshot can still give: a frame on the disk moves it at most to the synced id, and a chunk at
//! most to the ceiling.

use super::owned::Owned;
use super::rank::Rank;
use super::walk::{Fault, FrameRef, Walk};
use super::{Busy, ReadError};
use crate::cursor::{Logged, Page};
use crate::frame::Row;

impl<C> Walk<'_, C> {
    /// The page of the rows past `after`, up to `limit`, in the order of the page.
    pub(super) fn newer(mut self, after: i64, limit: usize) -> Result<Page, Fault> {
        let newest = self.ceiling;
        // A cursor past every id that the log gave is of another log: the read starts again.
        // Below it, the cursor holds, also where the last id of the log fell since.
        let after = u64::try_from(after)
            .ok()
            .filter(|after| *after <= self.issued)
            .unwrap_or(0);
        let (mut given, edge) = self.past(after, limit)?;
        // A bound that ended the walk before it gave a row or moved its edge: the page is busy,
        // so the caller waits before it asks again, in place of a page that says nothing.
        if given.is_empty() && edge == Some(after) {
            return Err(Fault::Read(ReadError::Busy(Busy::NoProgress)));
        }
        let next = match edge {
            Some(edge) => edge,
            None if given.len() > limit => {
                given.truncate(limit);
                given.last().map_or(after, |row| row.id)
            }
            None => newest,
        };
        let next = next.max(after);
        let order = self.ask.order;
        given.sort_by_key(|row| {
            std::cmp::Reverse(Rank::of(order, row.elapsed_us, row.at, row.id as i64))
        });
        Ok(Page {
            rows: given
                .into_iter()
                .map(|row| Logged {
                    id: row.id as i64,
                    row: row.stored(),
                })
                .collect(),
            before: None,
            after: next as i64,
            caught_up: next >= newest,
            limit,
            dropped_in_range: 0,
            unreadable: self.unreadable,
        })
    }

    /// Up to `limit + 1` rows past `after`, in the order of the ids, and the edge of the walk
    /// where a bound ended it.
    fn past(&mut self, after: u64, limit: usize) -> Result<(Vec<Owned>, Option<u64>), Fault> {
        let synced = self.published().synced;
        let mut given = Vec::new();
        let mut edge = after;
        // The sealed segments past `after`, in the order of their first ids, each copied out of
        // the copy only while it is read. The copy stays in the order of the numbers, which
        // `place_of` searches.
        let mut by_id: Vec<usize> = (0..self.copied.segments.len()).collect();
        by_id.sort_by_key(|at| {
            let segment = &self.copied.segments[*at];
            (segment.first_id, segment.number)
        });
        for at in by_id {
            if self.copied.segments[at].last_id <= after {
                continue;
            }
            let segment = self.copied.segments[at].clone();
            // The rows of a segment that the filters pass over, or of its frames that they pass
            // over, hold no row of the page: the edge moves past them, up to the synced id. The
            // time of the page is checked before each segment, so the filters that pass many
            // segments over end the page at the edge of the last one that they checked.
            let past = synced.map(|synced| segment.last_id.min(synced));
            let checked = match self.segment_holds(&segment) {
                Err(Fault::Interrupted) => return Ok((given, Some(edge))),
                other => other?,
            };
            if !checked {
                edge = edge.max(past.unwrap_or(edge));
                continue;
            }
            let frames = match self.frames_of(&segment) {
                // A walk of frames, or a check of the filters, that the time of the page ended
                // ends the page at its edge.
                Err(Fault::Interrupted) => return Ok((given, Some(edge))),
                other => other?,
            };
            let Some(kept) = frames else {
                continue;
            };
            let frames: Vec<FrameRef> = kept
                .entries()
                .map(|entry| FrameRef::of(segment.number, kept.index.file(), entry))
                .collect();
            if let Some(edge) =
                self.frames_past(&frames, after, limit, synced, &mut given, &mut edge)?
            {
                return Ok((given, edge));
            }
            edge = edge.max(past.unwrap_or(edge));
        }
        let frames: Vec<FrameRef> = self
            .open_frames()
            .into_iter()
            .map(|(frame, _)| frame)
            .collect();
        if let Some(edge) =
            self.frames_past(&frames, after, limit, synced, &mut given, &mut edge)?
        {
            return Ok((given, edge));
        }
        // Every row up to the synced id is in a frame that the walk read or passed over.
        edge = edge.max(synced.unwrap_or(edge));
        let ranked = |row: &Row<'_>| (row.id > after).then_some(Rank::of_id(row.id));
        for chunk in self.chunks() {
            if chunk.last_id <= after {
                continue;
            }
            if self.bound_reached() {
                return Ok((given, Some(edge)));
            }
            let rows = self.decode_chunk(&chunk, &ranked);
            given.extend(rows.into_iter().map(|(_, row)| row));
            edge = edge.max(chunk.last_id.min(self.ceiling));
            if given.len() > limit {
                return Ok((given, None));
            }
        }
        Ok((given, None))
    }

    /// The rows past `after` of `frames`, frames on the disk, into `given`, with the edge moved
    /// past each frame that the walk read, up to `synced`. `Some` where the walk ends here: with
    /// its edge where a bound ended it, or `None` where it found a row past its page.
    fn frames_past(
        &mut self,
        frames: &[FrameRef],
        after: u64,
        limit: usize,
        synced: Option<u64>,
        given: &mut Vec<Owned>,
        edge: &mut u64,
    ) -> Result<Option<Option<u64>>, Fault> {
        let (from, to) = (self.ask.from, self.ask.to);
        let Some(synced) = synced else {
            return Ok(None);
        };
        let ranked = |row: &Row<'_>| (row.id > after).then_some(Rank::of_id(row.id));
        for frame in frames
            .iter()
            .filter(|frame| frame.last_id > after && frame.first_id <= synced)
        {
            let past = frame.last_id.min(synced);
            if frame.max_at < from || frame.min_at > to {
                *edge = (*edge).max(past);
                continue;
            }
            if self.bound_reached() {
                return Ok(Some(Some(*edge)));
            }
            if let Some(rows) = self.decode(frame, &ranked)? {
                given.extend(rows.into_iter().map(|(_, row)| row));
            }
            *edge = (*edge).max(past);
            if given.len() > limit {
                return Ok(Some(None));
            }
        }
        Ok(None)
    }
}
