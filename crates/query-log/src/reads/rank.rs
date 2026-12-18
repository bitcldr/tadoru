//! The rank of a row and of an item of the heap of a page: its place in the order of the page, a
//! larger rank first, so one heap serves the four orders.
//!
//! A rank is the time taken and then the place `(at, id)`: the whole key of the sort by time
//! taken. The time sort leaves the time taken at 0. Oldest first and fastest first invert every
//! bit, so the largest rank is still the first one of the walk.
//!
//! The rank of an item is the first key in the walk that one of its rows can hold, no further
//! than the cap of the page. For the sort by time taken, the bands of a frame tighten it: a row of
//! a band holds a time inside the edges of that band, so the highest band with a row at or below
//! the time of the cap bounds the time of the rows that the frame can still give.

use crate::bands::{BANDS, EDGES_US, band_of};
use crate::cursor::{Direction, Order, Sort};

/// A place in the walk of a page: a larger rank comes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Rank {
    /// The time taken, inverted for the fastest first. 0 for the time sort newest first, and its
    /// inverse oldest first.
    pub(super) value: u32,
    /// `(at, id)`, inverted for the oldest first.
    pub(super) place: u128,
}

impl Rank {
    pub(super) const MIN: Self = Self { value: 0, place: 0 };

    pub(super) const MAX: Self = Self {
        value: u32::MAX,
        place: u128::MAX,
    };

    /// The rank of a row of `elapsed_us` at `(at, id)` in `order`.
    pub(super) const fn of(order: Order, elapsed_us: u32, at: i64, id: i64) -> Self {
        let value = match order.sort {
            Sort::Time => 0,
            Sort::Duration => elapsed_us,
        };
        Self {
            value: Self::value_in(order.direction, value),
            place: place_in(order.direction, at, id),
        }
    }

    /// The rank of the id `id` alone, for the walk of the ids of a newer read.
    pub(super) const fn of_id(id: u64) -> Self {
        Self {
            value: 0,
            place: id as u128,
        }
    }

    /// The time taken `value` as the rank of `way` holds it.
    const fn value_in(way: Direction, value: u32) -> u32 {
        match way {
            Direction::Descending => value,
            Direction::Ascending => !value,
        }
    }

    /// The key of the rank in `order`: the time taken (`at` for the time sort), `at` and `id`.
    pub(super) const fn key(self, order: Order) -> (i64, i64, i64) {
        let (at, id) = place_of(order.direction, self.place);
        let value = match order.sort {
            Sort::Time => at,
            Sort::Duration => Self::value_in(order.direction, self.value) as i64,
        };
        (value, at, id)
    }

    /// The rank just after this one in the walk: the largest rank below it.
    pub(super) const fn before(self) -> Option<Self> {
        match (self.place.checked_sub(1), self.value.checked_sub(1)) {
            (Some(place), _) => Some(Self {
                value: self.value,
                place,
            }),
            (None, Some(value)) => Some(Self {
                value,
                place: u128::MAX,
            }),
            (None, None) => None,
        }
    }

    /// The last rank that a row of a page from the cursor `(value, at, id)` in `order` can hold:
    /// the rank just after the cursor. A time taken of the cursor below 0 or above the time that
    /// a row can hold reads as before or after every row. `None` where no row can follow it.
    pub(super) fn after_cursor(order: Order, value: i64, at: i64, id: i64) -> Option<Self> {
        let value = match order.sort {
            // The time sort keeps one value of the time taken, so its cap never carries into it.
            Sort::Time => {
                return place_in(order.direction, at, id)
                    .checked_sub(1)
                    .map(|place| Self {
                        value: Self::value_in(order.direction, 0),
                        place,
                    });
            }
            Sort::Duration => match (u32::try_from(value), order.direction) {
                (Ok(value), _) => value,
                // Slowest first, a cursor slower than every row: every row follows it.
                (Err(_), Direction::Descending) if value > 0 => return Some(Self::MAX),
                (Err(_), Direction::Ascending) if value < 0 => return Some(Self::MAX),
                (Err(_), _) => return None,
            },
        };
        Self {
            value: Self::value_in(order.direction, value),
            place: place_in(order.direction, at, id),
        }
        .before()
    }
}

/// The ranges of an item of the heap: its least and its largest `at`, id and time taken, and
/// the rows of each band of time where it is a frame.
#[derive(Debug, Clone, Copy)]
pub(super) struct Corners<'b> {
    pub(super) first_id: u64,
    pub(super) last_id: u64,
    pub(super) min_at: i64,
    pub(super) max_at: i64,
    pub(super) min_elapsed_us: u32,
    pub(super) max_elapsed_us: u32,
    pub(super) bands: Option<&'b [u32; BANDS]>,
}

/// What every item of one page is held to.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub(super) order: Order,
    /// The last rank that a row of the page can have.
    pub(super) cap: Rank,
    /// The last place that a row of the range and under the ceiling can have.
    pub(super) edge: u128,
    pub(super) from: i64,
    pub(super) to: i64,
    pub(super) ceiling: u64,
    pub(super) synced: Option<u64>,
}

impl Limits {
    /// The rank of an item of `corners`, the first key in the walk that one of its rows can hold
    /// within the cap of the page. `None` where it can hold no row of the page. An item read from
    /// the disk holds no row of the page before the first sync.
    pub(super) fn rank(&self, corners: &Corners<'_>, on_disk: bool) -> Option<Rank> {
        let way = self.order.direction;
        let synced = !on_disk || self.synced.is_some_and(|synced| corners.first_id <= synced);
        let holds = corners.max_at >= self.from
            && corners.min_at <= self.to
            && corners.first_id <= self.ceiling
            && synced;
        if !holds {
            return None;
        }
        let one = place_in(way, corners.min_at, corners.first_id as i64);
        let other = place_in(way, corners.max_at, corners.last_id as i64);
        let (low, high) = (one.min(other), other.max(one).min(self.edge));
        let value = match self.order.sort {
            Sort::Time => self.cap.value,
            Sort::Duration => self.top_value(corners)?,
        };
        let lowest = Rank {
            value: match self.order.sort {
                Sort::Time => self.cap.value,
                Sort::Duration => Rank::value_in(
                    way,
                    match way {
                        Direction::Descending => corners.min_elapsed_us,
                        Direction::Ascending => corners.max_elapsed_us,
                    },
                ),
            },
            place: low,
        };
        if lowest > self.cap || low > self.edge {
            return None;
        }
        // The place of the cap bounds the rows at the time of the cap alone.
        let place = match value == self.cap.value {
            true => high.min(self.cap.place),
            false => high,
        };
        Some(Rank { value, place })
    }

    /// The first time taken in the walk that a row of `corners` can hold within the time of the
    /// cap, as a value of a rank. A frame tightens it by its bands. `None` where no row can.
    fn top_value(&self, corners: &Corners<'_>) -> Option<u32> {
        let (least, most) = (corners.min_elapsed_us, corners.max_elapsed_us);
        match self.order.direction {
            Direction::Descending => {
                let top = most.min(self.cap.value);
                let top = match corners.bands {
                    None => top,
                    Some(bands) => {
                        let at = band_of(top.into());
                        let band = (0..=at).rev().find(|band| bands[*band] > 0)?;
                        match band == at {
                            true => top,
                            // A row of a lower band is below its upper edge.
                            false => top.min(edge(band).saturating_sub(1)),
                        }
                    }
                };
                (top >= least).then_some(top)
            }
            Direction::Ascending => {
                let bottom = least.max(!self.cap.value);
                let bottom = match corners.bands {
                    None => bottom,
                    Some(bands) => {
                        let at = band_of(bottom.into());
                        let band = (at..BANDS).find(|band| bands[*band] > 0)?;
                        match band == at {
                            true => bottom,
                            // A row of a higher band is at its lower edge or above it.
                            false => bottom.max(edge(band - 1)),
                        }
                    }
                };
                (bottom <= most).then_some(!bottom)
            }
        }
    }
}

/// The upper edge of the band `band`, below the last one, in microseconds.
fn edge(band: usize) -> u32 {
    EDGES_US
        .get(band)
        .and_then(|edge| u32::try_from(*edge).ok())
        .unwrap_or(u32::MAX)
}

/// The place `(at, id)` as a rank of `way` holds it.
pub(super) const fn place_in(way: Direction, at: i64, id: i64) -> u128 {
    let bits = ((((at as u64) ^ (1 << 63)) as u128) << 64) | (((id as u64) ^ (1 << 63)) as u128);
    match way {
        Direction::Descending => bits,
        Direction::Ascending => !bits,
    }
}

/// The place `(at, id)` of a place of a rank of `way`.
pub(super) const fn place_of(way: Direction, place: u128) -> (i64, i64) {
    let bits = match way {
        Direction::Descending => place,
        Direction::Ascending => !place,
    };
    (
        (((bits >> 64) as u64) ^ (1 << 63)) as i64,
        ((bits as u64) ^ (1 << 63)) as i64,
    )
}
