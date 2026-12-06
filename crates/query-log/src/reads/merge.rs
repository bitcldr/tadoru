//! The walk of a page in the order of time, newest or oldest first: the merge of the frames and the
//! chunks of rows that wait, with its certified prefix and its cursor.
//!
//! Each item of the heap is a segment, a frame or a chunk, ranked by the first place in the walk
//! that one of its rows can hold: `(max_at, last_id)` newest first, `(min_at, first_id)` oldest
//! first, and no further than the cursor and the range allow. A segment is opened into its frames
//! only when it comes to the top. A frame or a chunk decodes at the top, and its rows are sorted.
//! A row is given only where its rank passes the rank of every item left: no frame that the walk
//! did not decode can hold a row before it.
//!
//! At most [`Bounds::frames`] sources are decoded at once. A further decode puts the decoded source
//! whose next row comes last back into the heap, ranked at that row, and decodes it again when it
//! comes to the top. The rank of the top item falls at each decode, so the walk ends.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use super::owned::Owned;
use super::walk::{ChunkRef, Fault, FrameRef, Walk, place, rank};
use super::{Bounds, Busy, ReadError};
use crate::frame::Row;
use crate::page::{Cursor, Direction, Logged, Page, Position};

/// What an item of the heap is.
#[derive(Debug, Clone, Copy)]
enum Source {
    /// A segment of the copy, by its place in it.
    Segment(usize),
    Frame(FrameRef),
    Chunk(ChunkRef),
}

#[derive(Debug)]
struct Item {
    rank: u128,
    source: Source,
    /// For a source put back: only its rows at this rank or after it are left.
    below: Option<u128>,
}

// The entries of frames that a page holds stay within 2 MiB.
const _: () = assert!(super::READ_ENTRIES * std::mem::size_of::<Item>() <= 2 << 20);

impl PartialEq for Item {
    fn eq(&self, other: &Self) -> bool {
        self.rank == other.rank
    }
}

impl Eq for Item {}

impl PartialOrd for Item {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Item {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank.cmp(&other.rank)
    }
}

/// A decoded source: its rows left, sorted by rank, the next one last.
struct Decoded {
    rows: Vec<(u128, Owned)>,
    source: Source,
}

impl Decoded {
    fn next(&self) -> u128 {
        self.rows.last().map_or(0, |(rank, _)| *rank)
    }
}

/// How a walk ended.
enum Reached {
    /// It found one row past the page.
    Full,
    /// It gave every row.
    End,
    /// A bound ended it.
    Bound,
}

/// What a merge gave: its rows in their order, how it ended, and the first rank left where a
/// bound ended it.
struct Merged {
    given: Vec<(u128, Owned)>,
    reached: Reached,
    left: Option<u128>,
}

/// The ranges of a source: its least and its largest `at` and id.
struct Corners {
    first_id: u64,
    last_id: u64,
    min_at: i64,
    max_at: i64,
}

impl Corners {
    const fn of_frame(frame: &FrameRef) -> Self {
        Self {
            first_id: frame.first_id,
            last_id: frame.last_id,
            min_at: frame.min_at,
            max_at: frame.max_at,
        }
    }
}

/// What every item of one walk is held to.
struct Limits {
    way: Direction,
    /// The last rank that a row of the walk can have.
    cap: u128,
    from: i64,
    to: i64,
    ceiling: u64,
    synced: Option<u64>,
}

impl Limits {
    /// The rank of an item of `corners`, where it can hold a row of the walk.
    fn rank(&self, corners: &Corners, on_disk: bool) -> Option<u128> {
        let low = rank(self.way, corners.min_at, corners.first_id as i64);
        let high = rank(self.way, corners.max_at, corners.last_id as i64);
        let synced = !on_disk || self.synced.is_some_and(|synced| corners.first_id <= synced);
        let holds = low.min(high) <= self.cap
            && corners.max_at >= self.from
            && corners.min_at <= self.to
            && corners.first_id <= self.ceiling
            && synced;
        holds.then(|| low.max(high).min(self.cap))
    }
}

impl<C> Walk<'_, C> {
    /// The page of a walk newest or oldest first, from `Newest` or a `Before` cursor.
    pub(super) fn older(mut self, limit: usize) -> Result<Page, Fault> {
        let order = self.ask.order;
        let way = order.direction;
        let newest = self.ceiling;
        // A cursor past every id that the log gave is of another log: the walk starts again.
        // Below it, the cursor keeps its ceiling, also where the last id of the log fell since.
        let start = match self.ask.cursor {
            Cursor::Before(position) if position.ceiling <= self.issued as i64 => Position {
                value: position.at,
                ..position
            },
            _ => {
                let end = match way {
                    Direction::Descending => i64::MAX,
                    Direction::Ascending => i64::MIN,
                };
                Position {
                    order,
                    value: end,
                    at: end,
                    id: end,
                    ceiling: newest as i64,
                }
            }
        };
        self.ceiling = u64::try_from(start.ceiling).unwrap_or(0);
        let edge = match way {
            Direction::Descending => rank(way, self.ask.to, self.ceiling as i64),
            Direction::Ascending => rank(way, self.ask.from, 0),
        };
        let cap = rank(way, start.at, start.id)
            .checked_sub(1)
            .map(|cap| cap.min(edge));
        let Merged {
            given,
            reached,
            left,
        } = match cap {
            Some(cap) => self.merge(cap, limit)?,
            None => Merged {
                given: Vec::new(),
                reached: Reached::End,
                left: None,
            },
        };
        let at_row = |rank| {
            let (at, id) = place(way, rank);
            Position {
                value: at,
                at,
                id,
                ..start
            }
        };
        let before = match (reached, given.last()) {
            (Reached::Full, Some((rank, _))) | (Reached::Bound, Some((rank, _))) => {
                Some(at_row(*rank))
            }
            (Reached::Bound, None) => {
                let left = left.unwrap_or(0);
                let (at, _) = place(way, left);
                let id = match way {
                    Direction::Descending => self.ceiling as i64 + 1,
                    Direction::Ascending => 0,
                };
                if rank(way, at, id) >= rank(way, start.at, start.id) {
                    return Err(Fault::Read(ReadError::Busy(Busy::NoProgress)));
                }
                Some(Position {
                    value: at,
                    at,
                    id,
                    ..start
                })
            }
            _ => None,
        };
        Ok(Page {
            rows: given
                .into_iter()
                .map(|(_, row)| Logged {
                    id: row.id as i64,
                    row: row.stored(),
                })
                .collect(),
            before,
            after: start.ceiling,
            caught_up: start.ceiling >= newest as i64,
            limit,
            dropped_in_range: 0,
            unreadable: self.unreadable,
        })
    }

    /// The rows of the walk up to `limit`, whose ranks are at most `cap`.
    fn merge(&mut self, cap: u128, limit: usize) -> Result<Merged, Fault> {
        let limits = Limits {
            way: self.ask.order.direction,
            cap,
            from: self.ask.from,
            to: self.ask.to,
            ceiling: self.ceiling,
            synced: self.published().synced,
        };
        let Bounds {
            frames: decoded_most,
            entries: entries_most,
            ..
        } = self.bounds;
        let open_frames = self.open_frames();
        let chunks = self.chunks();
        // The most items that the heap holds at once: the segments, the open frames and the
        // chunks, and the frames of the segments that it opened. A first segment opens whatever
        // `entries_most` says, and the next ones only within it. Its allocation is made once.
        let room = self.copied.segments.len()
            + chunks.len()
            + entries_most.max(open_frames.len() + crate::frame::MAX_ENTRIES);
        let mut heap = BinaryHeap::with_capacity(room);
        let allotted = heap.capacity();
        for (at, segment) in self.copied.segments.iter().enumerate() {
            let corners = Corners {
                first_id: segment.first_id,
                last_id: segment.last_id,
                min_at: segment.min_at,
                max_at: segment.max_at,
            };
            if let Some(rank) = limits.rank(&corners, true) {
                heap.push(Item {
                    rank,
                    source: Source::Segment(at),
                    below: None,
                });
            }
        }
        let mut frames_held = 0;
        for frame in open_frames {
            if let Some(rank) = limits.rank(&Corners::of_frame(&frame), true) {
                frames_held += 1;
                heap.push(Item {
                    rank,
                    source: Source::Frame(frame),
                    below: None,
                });
            }
        }
        for chunk in chunks {
            let corners = Corners {
                first_id: chunk.first_id,
                last_id: chunk.last_id,
                min_at: chunk.min_at,
                max_at: chunk.max_at,
            };
            if let Some(rank) = limits.rank(&corners, false) {
                heap.push(Item {
                    rank,
                    source: Source::Chunk(chunk),
                    below: None,
                });
            }
        }
        let mut decoded: Vec<Decoded> = Vec::new();
        let mut given = Vec::new();
        let mut expanded = false;
        let reached = 'walk: loop {
            // Each row that passes every item left is certified.
            while let Some(best) = (0..decoded.len()).max_by_key(|at| decoded[*at].next()) {
                let next = decoded[best].next();
                if heap.peek().is_some_and(|top: &Item| top.rank >= next) {
                    break;
                }
                if let Some(row) = decoded[best].rows.pop() {
                    given.push(row);
                }
                if decoded[best].rows.is_empty() {
                    decoded.swap_remove(best);
                }
                if given.len() > limit {
                    break 'walk Reached::Full;
                }
            }
            let Some(top) = heap.pop() else {
                break Reached::End;
            };
            if self.bound_reached() {
                heap.push(top);
                break Reached::Bound;
            }
            let source = top.source;
            match source {
                Source::Segment(at) => {
                    let segment = self.copied.segments[at].clone();
                    let frames = match self.frames_of(&segment) {
                        Err(Fault::Interrupted) => {
                            heap.push(top);
                            break Reached::Bound;
                        }
                        other => other?,
                    };
                    let Some(frames) = frames else {
                        continue;
                    };
                    if expanded && frames_held + frames.len() > entries_most {
                        heap.push(top);
                        break Reached::Bound;
                    }
                    expanded = true;
                    for frame in frames {
                        if let Some(rank) = limits.rank(&Corners::of_frame(&frame), true) {
                            frames_held += 1;
                            heap.push(Item {
                                rank,
                                source: Source::Frame(frame),
                                below: None,
                            });
                        }
                    }
                }
                Source::Frame(_) | Source::Chunk(_) => {
                    if matches!(source, Source::Frame(_)) {
                        frames_held -= 1;
                    }
                    if decoded.len() >= decoded_most
                        && let Some(last) = (0..decoded.len()).min_by_key(|at| decoded[*at].next())
                    {
                        let back = decoded.swap_remove(last);
                        let next = back.next();
                        if matches!(back.source, Source::Frame(_)) {
                            frames_held += 1;
                        }
                        heap.push(Item {
                            rank: next,
                            source: back.source,
                            below: Some(next),
                        });
                    }
                    let below = top.below;
                    let ranked = |row: &Row<'_>| {
                        let placed = rank(limits.way, row.at, row.id as i64);
                        (placed <= limits.cap && below.is_none_or(|below| placed <= below))
                            .then_some(placed)
                    };
                    let rows = match source {
                        Source::Frame(frame) => match self.decode(&frame, &ranked)? {
                            Some(rows) => rows,
                            None => continue,
                        },
                        Source::Chunk(chunk) => self.decode_chunk(&chunk, &ranked),
                        Source::Segment(_) => continue,
                    };
                    if !rows.is_empty() {
                        decoded.push(Decoded { rows, source });
                    }
                }
            }
        };
        debug_assert_eq!(
            heap.capacity(),
            allotted,
            "the heap kept its one allocation"
        );
        let left = match reached {
            Reached::Bound => {
                let decoded = decoded.iter().map(Decoded::next).max();
                heap.peek().map(|top| top.rank).max(decoded)
            }
            Reached::Full | Reached::End => None,
        };
        if let Reached::Full = reached {
            given.truncate(limit);
        }
        Ok(Merged {
            given,
            reached,
            left,
        })
    }
}
