//! The ranks of the walk (`rank.rs`): the rank of a frame is never past a row of it within the
//! cap, its bands pass over frames and tighten ranks, and the ranks of the cursors and of the keys
//! hold at their edges.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::rank::{Corners, Limits, Rank, place_in};
use super::testing::row;
use crate::bands::EDGES_US;
use crate::cursor::{Direction, Order, Sort};
use crate::frame::{self, Before, Body, IndexEntry, Read, Row};
use crate::segment::entry;

const ORDERS: [Order; 4] = [
    Order {
        sort: Sort::Duration,
        direction: Direction::Descending,
    },
    Order {
        sort: Sort::Duration,
        direction: Direction::Ascending,
    },
    Order {
        sort: Sort::Time,
        direction: Direction::Descending,
    },
    Order {
        sort: Sort::Time,
        direction: Direction::Ascending,
    },
];

/// Times taken at each edge of the bands and on both sides of it, and the ends of the time taken.
fn times() -> Vec<u32> {
    let mut times = vec![0, u32::MAX];
    for edge in EDGES_US {
        let edge = u32::try_from(edge).unwrap();
        times.extend([edge - 1, edge, edge + 1]);
    }
    times
}

/// The entry of a frame of `rows`, as the writer makes it.
fn entry_of(rows: &[Row<'_>]) -> IndexEntry {
    let bytes = frame::write(1, &Body::Rows(rows.to_vec())).unwrap();
    let mut unpacked = Vec::new();
    let Ok(Read::Valid { header, body }) = frame::read(&bytes, 0, Before::default(), &mut unpacked)
    else {
        panic!("a frame that write gave reads");
    };
    entry(0, &header, &body)
}

fn limits(order: Order, cap: Rank) -> Limits {
    Limits {
        order,
        cap,
        edge: u128::MAX,
        from: i64::MIN,
        to: i64::MAX,
        ceiling: u64::MAX,
        synced: Some(u64::MAX),
    }
}

/// A rank in `order` near a row of `rows`, or of a time of the edges.
fn cap_near(rng: &mut StdRng, order: Order, rows: &[Row<'_>], times: &[u32]) -> Rank {
    let row = &rows[rng.random_range(0..rows.len())];
    let elapsed = match rng.random_ratio(1, 2) {
        true => row.elapsed_us,
        false => times[rng.random_range(0..times.len())],
    };
    let at = row.at + rng.random_range(-2..=2);
    let id = row.id as i64 + rng.random_range(-1..=1);
    Rank::of(order, elapsed, at, id)
}

/// Frames of rows whose times taken sit at each edge of the bands and on both sides of it, each
/// edge alone and then at random, under caps near their rows in the four orders: every row at or before the cap has a rank at or after it, and
/// a frame passed over holds no such row. A control holds that frames are passed over and that
/// the bands tighten a rank below the time of the cap. Breaks: take the lower edge of a lower band as the
/// top time of its rows; search the bands from the band below the time of the cap.
#[test]
fn the_rank_of_a_frame_is_never_past_a_row_of_it_within_the_cap() {
    let mut rng = StdRng::seed_from_u64(0x7261_6e6b);
    let times = times();
    let mut counts = (0, 0);
    // Each edge alone first: rows on both sides of it and at it, under a cap at each of the three
    // times, in the four orders.
    for edge in times[2..].chunks(3) {
        for order in ORDERS {
            for skip in 0..3 {
                let rows: Vec<Row<'static>> = (0..3)
                    .filter(|n| *n != skip)
                    .zip(10..)
                    .map(|(n, id)| Row {
                        elapsed_us: edge[n],
                        ..row(id, 5, 1)
                    })
                    .collect();
                for cap in edge {
                    for (at, id) in [(5, 9), (5, 10), (5, 11), (5, 12), (6, 0)] {
                        let cap = Rank::of(order, *cap, at, id);
                        check(order, &rows, cap, &mut counts);
                    }
                }
            }
        }
    }
    for case in 0..8000 {
        let order = ORDERS[case % 4];
        let count = rng.random_range(1..6);
        let first = rng.random_range(1..1000);
        let rows: Vec<Row<'static>> = (0..count)
            .map(|n| Row {
                elapsed_us: times[rng.random_range(0..times.len())],
                ..row(first + n, rng.random_range(0..4), 1)
            })
            .collect();
        let cap = cap_near(&mut rng, order, &rows, &times);
        check(order, &rows, cap, &mut counts);
    }
    let (passed, tightened) = counts;
    assert!(passed > 100 && tightened > 100, "{passed} {tightened}");
}

/// The rank of the frame of `rows` under `cap` in `order`: never past a row within the cap, and a
/// frame passed over holds none. Counts the frames passed over and the ranks that the bands
/// tightened into `counts`.
fn check(order: Order, rows: &[Row<'_>], cap: Rank, counts: &mut (usize, usize)) {
    let entry = entry_of(rows);
    let corners = Corners {
        first_id: entry.first_id,
        last_id: entry.last_id,
        min_at: entry.min_at,
        max_at: entry.max_at,
        min_elapsed_us: entry.min_elapsed_us,
        max_elapsed_us: entry.max_elapsed_us,
        bands: Some(&entry.bands),
    };
    let limits = limits(order, cap);
    let ranked = limits.rank(&corners, true);
    let unbanded = limits.rank(
        &Corners {
            bands: None,
            ..corners
        },
        true,
    );
    let within: Vec<Rank> = rows
        .iter()
        .map(|row| Rank::of(order, row.elapsed_us, row.at, row.id as i64))
        .filter(|rank| *rank <= cap)
        .collect();
    match ranked {
        None => {
            assert!(
                within.is_empty(),
                "{order:?}: a frame with {within:?} passed over"
            );
            counts.0 += 1;
        }
        Some(rank) => {
            assert!(rank <= cap, "{order:?}: past the cap");
            for row in &within {
                assert!(*row <= rank, "{order:?}: {row:?} past {rank:?}");
            }
            counts.1 += usize::from(unbanded.is_some_and(|wide| wide > rank));
        }
    }
}

/// A rank goes back to its key in each order, the rank before one carries from its place to its
/// time taken, and a cursor with a time taken outside the times of a row reads as before or after
/// every row. Breaks: let `before` give `None` at a place of 0; read a cursor below 0 as the time 0.
#[test]
fn the_ranks_of_the_keys_and_the_cursors_hold_at_their_edges() {
    for order in ORDERS {
        for elapsed in times() {
            for (at, id) in [
                (i64::MIN, 1),
                (-1, 7),
                (0, 0),
                (1_796_256_000_000, i64::MAX),
            ] {
                let (value, back_at, back_id) = Rank::of(order, elapsed, at, id).key(order);
                assert_eq!((back_at, back_id), (at, id));
                let expected = match order.sort {
                    Sort::Time => at,
                    Sort::Duration => i64::from(elapsed),
                };
                assert_eq!(value, expected, "{order:?}");
            }
        }
    }
    let carried = Rank { value: 5, place: 0 };
    assert_eq!(
        carried.before(),
        Some(Rank {
            value: 4,
            place: u128::MAX
        })
    );
    assert_eq!(Rank::MIN.before(), None);
    let slowest = ORDERS[0];
    let fastest = ORDERS[1];
    assert_eq!(Rank::after_cursor(slowest, -1, 0, 1), None);
    assert_eq!(Rank::after_cursor(fastest, -1, 0, 1), Some(Rank::MAX));
    let past = i64::from(u32::MAX) + 1;
    assert_eq!(Rank::after_cursor(slowest, past, 0, 1), Some(Rank::MAX));
    assert_eq!(Rank::after_cursor(fastest, past, 0, 1), None);
    // At the time of a row, the rank after the cursor is the rank of the row before it.
    let cursor = Rank::of(slowest, 0, 5, 1);
    assert_eq!(Rank::after_cursor(slowest, 0, 5, 1), cursor.before());
    let row = Rank::of(slowest, 0, 5, 0);
    assert!(Rank::after_cursor(slowest, 0, 5, 1).unwrap() >= row);
    // The time sort keeps one time taken: its cap never carries into it.
    let newest = ORDERS[2];
    assert_eq!(
        Rank::after_cursor(newest, 0, i64::MIN, i64::MIN),
        None,
        "nothing is older than the oldest place"
    );
    assert_eq!(place_in(Direction::Descending, i64::MIN, i64::MIN), 0);
}
