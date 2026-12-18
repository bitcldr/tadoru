//! The walk of a page in its order, by time or by time taken, either way: the merge of the frames
//! and the chunks of rows that wait, with its certified prefix and its cursor.
//!
//! Each item of the heap is a segment, a frame or a chunk, ranked by the first key in the walk
//! that one of its rows can hold: `(max_at, last_id)` newest first, `(min_at, first_id)` oldest
//! first, the time taken before them in the sort by time taken, and no further than the cursor and
//! the range allow ([`Limits::rank`]). A segment or a frame that the filters pass over is not an
//! item: it holds no row of the page. A segment is opened into its frames only when it comes to
//! the top. A frame or a chunk decodes at the top, and its rows are sorted.
//! A row is given only where its rank passes the rank of every item left: no frame that the walk
//! did not decode can hold a row before it.
//!
//! At most [`Bounds::frames`] sources are decoded at once. A further decode puts the decoded source
//! whose next row comes last back into the heap, ranked at that row, and decodes it again when it
//! comes to the top. The rank of the top item falls at each decode, so the walk ends.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use super::owned::Owned;
use super::rank::{Corners, Limits, Rank, place_in};
use super::walk::{ChunkRef, Fault, FrameRef, Walk};
use super::{Bounds, Busy, ReadError};
use crate::cursor::{Cursor, Direction, Logged, Page, Position, Sort};
use crate::frame::{IndexEntry, Row};
use crate::index::SegmentEntry;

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
    rank: Rank,
    source: Source,
    /// Whether it is a source put back: only its rows at its rank or after it are left.
    put_back: bool,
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
    rows: Vec<(Rank, Owned)>,
    source: Source,
}

impl Decoded {
    fn next(&self) -> Rank {
        self.rows.last().map_or(Rank::MIN, |(rank, _)| *rank)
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
    given: Vec<(Rank, Owned)>,
    reached: Reached,
    left: Option<Rank>,
}

/// The ranges of a frame of the index, with its bands.
const fn of_entry(entry: &IndexEntry) -> Corners<'_> {
    Corners {
        first_id: entry.first_id,
        last_id: entry.last_id,
        min_at: entry.min_at,
        max_at: entry.max_at,
        min_elapsed_us: entry.min_elapsed_us,
        max_elapsed_us: entry.max_elapsed_us,
        bands: Some(&entry.bands),
    }
}

/// The ranges of a segment of the copy.
const fn of_segment(segment: &SegmentEntry) -> Corners<'static> {
    Corners {
        first_id: segment.first_id,
        last_id: segment.last_id,
        min_at: segment.min_at,
        max_at: segment.max_at,
        min_elapsed_us: segment.min_elapsed_us,
        max_elapsed_us: segment.max_elapsed_us,
        bands: None,
    }
}

/// The ranges of a chunk of rows that wait.
const fn of_chunk(chunk: &ChunkRef) -> Corners<'static> {
    Corners {
        first_id: chunk.first_id,
        last_id: chunk.last_id,
        min_at: chunk.min_at,
        max_at: chunk.max_at,
        min_elapsed_us: chunk.min_elapsed_us,
        max_elapsed_us: chunk.max_elapsed_us,
        bands: None,
    }
}

impl<C> Walk<'_, C> {
    /// The page of a walk in the order of the page, from `Newest` or a `Before` cursor.
    pub(super) fn older(mut self, limit: usize) -> Result<Page, Fault> {
        let order = self.ask.order;
        let way = order.direction;
        let newest = self.ceiling;
        // A cursor past every id that the log gave is of another log: the walk starts again.
        // Below it, the cursor keeps its ceiling, also where the last id of the log fell since.
        let start = match self.ask.cursor {
            Cursor::Before(position) if position.ceiling <= self.issued as i64 => Position {
                value: match order.sort {
                    Sort::Time => position.at,
                    Sort::Duration => position.value,
                },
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
            Direction::Descending => place_in(way, self.ask.to, self.ceiling as i64),
            Direction::Ascending => place_in(way, self.ask.from, 0),
        };
        let cap = Rank::after_cursor(order, start.value, start.at, start.id);
        let Merged {
            given,
            reached,
            left,
        } = match cap {
            Some(cap) => self.merge(cap, edge, limit)?,
            None => Merged {
                given: Vec::new(),
                reached: Reached::End,
                left: None,
            },
        };
        let at_row = |rank: Rank| {
            let (value, at, id) = rank.key(order);
            Position {
                value,
                at,
                id,
                ..start
            }
        };
        let before = match (reached, given.last()) {
            (Reached::Full, Some((rank, _))) | (Reached::Bound, Some((rank, _))) => {
                Some(at_row(*rank))
            }
            // Rows of one time taken can lie in many frames, and each of them must decode before
            // such a row certifies: a page of the time taken with no row keeps its cursor.
            (Reached::Bound, None) if order.sort == Sort::Duration => {
                return Err(Fault::Read(ReadError::Busy(Busy::NoProgress)));
            }
            (Reached::Bound, None) => {
                let (_, at, _) = left.unwrap_or(Rank::MIN).key(order);
                let id = match way {
                    Direction::Descending => self.ceiling as i64 + 1,
                    Direction::Ascending => 0,
                };
                if place_in(way, at, id) >= place_in(way, start.at, start.id) {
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

    /// The rows of the walk up to `limit`, whose ranks are at most `cap` and whose places are at
    /// most `edge`.
    fn merge(&mut self, cap: Rank, edge: u128, limit: usize) -> Result<Merged, Fault> {
        let filter = self.ask.filter;
        let limits = Limits {
            order: self.ask.order,
            cap,
            edge,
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
            if let Some(rank) = limits
                .rank(&of_segment(segment), true)
                .filter(|_| filter.segment_holds(segment))
            {
                heap.push(Item {
                    rank,
                    source: Source::Segment(at),
                    put_back: false,
                });
            }
        }
        let mut frames_held = 0;
        for (frame, entry) in open_frames {
            if let Some(rank) = limits.rank(&of_entry(entry), true) {
                frames_held += 1;
                heap.push(Item {
                    rank,
                    source: Source::Frame(frame),
                    put_back: false,
                });
            }
        }
        for chunk in chunks {
            if let Some(rank) = limits.rank(&of_chunk(&chunk), false) {
                heap.push(Item {
                    rank,
                    source: Source::Chunk(chunk),
                    put_back: false,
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
                    let Some(kept) = frames else {
                        continue;
                    };
                    if expanded && frames_held + kept.frames.len() > entries_most {
                        heap.push(top);
                        break Reached::Bound;
                    }
                    expanded = true;
                    for entry in kept.entries() {
                        if let Some(rank) = limits.rank(&of_entry(entry), true) {
                            frames_held += 1;
                            heap.push(Item {
                                rank,
                                source: Source::Frame(FrameRef::of(
                                    segment.number,
                                    kept.index.file(),
                                    entry,
                                )),
                                put_back: false,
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
                            put_back: true,
                        });
                    }
                    let below = top.put_back.then_some(top.rank);
                    let ranked = |row: &Row<'_>| {
                        let placed = Rank::of(limits.order, row.elapsed_us, row.at, row.id as i64);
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
