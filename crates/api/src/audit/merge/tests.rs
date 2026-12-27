//! The merge against a plain one, over random ledgers whose clocks jump.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::convert::Infallible;

use super::{BadCursor, LEDGERS, Page, Places, Read, Scope, Work, cursor_of, cursor_text, page};

/// A row of a test: its ledger, its place and its time.
type Row = (usize, i64, i64);

/// Each ledger as times in the order of the writes, and whether the caller can view the row.
type Ledgers = [Vec<(i64, bool)>; LEDGERS];

const MANY: Work = Work {
    rows: 1_000,
    reads: 20_000,
    chunk: 256,
};

fn read_of(
    ledgers: &Ledgers,
) -> impl Fn(usize, i64, usize) -> Result<Vec<Read<Row>>, Infallible> + '_ {
    |ledger, below, most| {
        let rows = ledgers[ledger].iter().enumerate().rev();
        Ok(rows
            .map(|(index, row)| (row, index as i64 + 1))
            .filter(|(_, place)| *place < below)
            .take(most)
            .map(|((at, seen), place)| Read {
                place,
                at: *at,
                row: seen.then_some((ledger, place, *at)),
            })
            .collect())
    }
}

fn one(ledgers: &Ledgers, from: Places, work: Work) -> Page<Row> {
    page(from, work, read_of(ledgers), |_| true, || true).unwrap()
}

/// All pages from the top.
fn all(ledgers: &Ledgers, work: Work) -> Vec<Row> {
    let (mut from, mut rows) = (Places::TOP, Vec::new());
    for _ in 0..10_000 {
        let page = one(ledgers, from, work);
        rows.extend(page.rows);
        match page.next {
            Some(next) => from = next,
            None => return rows,
        }
    }
    panic!("the pages do not end");
}

/// The rule in plain words: of the five last rows that can be seen, take the newest, and of two that
/// are as new, the one of the first ledger.
fn plain(ledgers: &Ledgers) -> Vec<Row> {
    let mut left: Vec<Vec<Row>> = ledgers
        .iter()
        .enumerate()
        .map(|(ledger, rows)| {
            let rows = rows.iter().zip(1_i64..).filter(|((_, seen), _)| *seen);
            rows.map(|((at, _), place)| (ledger, place, *at)).collect()
        })
        .collect();
    let mut rows = Vec::new();
    loop {
        let mut best: Option<usize> = None;
        for ledger in 0..LEDGERS {
            let Some(head) = left[ledger].last() else {
                continue;
            };
            if best.is_none_or(|best| head.2 > left[best].last().unwrap().2) {
                best = Some(ledger);
            }
        }
        let Some(best) = best else { return rows };
        rows.push(left[best].pop().unwrap());
    }
}

/// Numbers from a fixed seed, so a failure comes again.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }

    /// Five ledgers of up to 40 rows, with few times, so many are equal, and one hidden row in five.
    fn ledgers(&mut self) -> Ledgers {
        std::array::from_fn(|_| {
            let rows = self.below(40);
            let mut row = |_| (self.below(12) as i64, self.below(5) > 0);
            (0..rows).map(&mut row).collect()
        })
    }
}

/// All pages together are the plain merge: each row once, and each ledger in the order of its writes,
/// for each size of a page and each bound of the work. Break: keep the place of a row that was read and
/// not taken, or sort by the time.
#[test]
fn the_pages_are_the_plain_merge() {
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    for round in 0..500 {
        let ledgers = numbers.ledgers();
        let work = Work {
            rows: 1 + numbers.below(8) as usize,
            reads: 1 + numbers.below(30) as usize,
            chunk: 1 + numbers.below(9) as usize,
        };
        assert_eq!(all(&ledgers, work), plain(&ledgers), "{round}: {work:?}");
    }
}

/// A row that comes between two pages is in no later page, also in a ledger that was empty. Break: leave
/// a ledger that gave no row at the top.
#[test]
fn a_later_row_moves_no_page() {
    let mut numbers = Numbers(0x2545_f491_4f6c_dd1d);
    for round in 0..500 {
        let mut before = numbers.ledgers();
        before[round % LEDGERS].clear();
        let work = Work {
            rows: 1 + numbers.below(8) as usize,
            ..MANY
        };
        let mut after = before.clone();
        for ledger in &mut after {
            ledger.push((100, true));
        }
        let first = one(&before, Places::TOP, work);
        let (mut found, mut next) = (first.rows, first.next);
        while let Some(from) = next {
            let page = one(&after, from, work);
            found.extend(page.rows);
            next = page.next;
        }
        assert_eq!(found, plain(&before), "{round}");
    }
}

/// A row that the caller cannot view changes nothing in the pages but where the work ends. Break: let it
/// be a head.
#[test]
fn a_hidden_row_moves_no_other_row() {
    let hidden: Ledgers = [
        vec![(100, true), (10, false)],
        vec![(50, true)],
        vec![],
        vec![(1, false)],
        vec![(200, false)],
    ];
    let mut without = hidden.clone();
    for ledger in &mut without {
        ledger.retain(|(_, seen)| *seen);
    }
    let times = |ledgers: &Ledgers| -> Vec<(usize, i64)> {
        let page = one(ledgers, Places::TOP, MANY);
        assert!(page.next.is_none());
        page.rows
            .iter()
            .map(|(ledger, _, at)| (*ledger, *at))
            .collect()
    };
    assert_eq!(times(&hidden), [(0, 100), (1, 50)]);
    assert_eq!(times(&hidden), times(&without));
}

/// Rows that the request does not ask for end a page at the bound of the work, and the next pages come
/// to the end. At the bound itself, the end is known. Break: count the rows of the page alone.
#[test]
fn a_page_ends_at_the_bound_of_its_work() {
    for (count, whole) in [(999, true), (1_000, false), (1_001, false)] {
        let ledgers: Ledgers = [vec![(5, true); count], vec![], vec![], vec![], vec![]];
        let work = Work {
            rows: 10,
            reads: 1_000,
            chunk: 256,
        };
        let mut reads = 0;
        let read = read_of(&ledgers);
        let first = page(
            Places::TOP,
            work,
            |ledger, below, most| {
                let rows = read(ledger, below, most)?;
                reads += rows.len();
                Ok::<_, Infallible>(rows)
            },
            |_| false,
            || true,
        )
        .unwrap();
        // One row of each ledger more, which fixes where the page starts.
        let most = 1_000 + LEDGERS;
        assert!(first.rows.is_empty() && reads <= most, "{count}: {reads}");
        assert_eq!(first.next.is_none(), whole, "{count}");
        if let Some(next) = first.next {
            assert_eq!(one(&ledgers, next, work).rows.len(), count - 1_000);
        }
    }
}

/// Where the work of the first page ends inside hidden rows of the first ledger, its cursor still reads,
/// and the next pages come to the row of the last ledger. Break: fix the start of a ledger by its first
/// read alone.
#[test]
fn a_first_page_of_hidden_rows_gives_a_cursor_that_reads() {
    let ledgers: Ledgers = [
        vec![(5, false); 40],
        vec![],
        vec![(5, true)],
        vec![],
        vec![(4, true)],
    ];
    let scope = Scope { run: 7, asked: 9 };
    let work = Work {
        rows: 10,
        reads: 16,
        chunk: 8,
    };
    let (mut from, mut found) = (Places::TOP, Vec::new());
    loop {
        let page = one(&ledgers, from, work);
        found.extend(page.rows);
        let Some(next) = page.next else { break };
        from = cursor_of(&cursor_text(scope, next), scope).unwrap();
    }
    assert_eq!(found, [(2, 1, 5), (4, 1, 4)]);
}

/// With no time left, a page ends after the first read of each ledger, with a place to go on from.
/// Break: look at the time only between two rows.
#[test]
fn a_page_ends_when_its_time_is_over() {
    let ledgers: Ledgers = [vec![(5, true); 600], vec![], vec![], vec![], vec![]];
    let first = page(Places::TOP, MANY, read_of(&ledgers), |_| true, || false).unwrap();
    assert_eq!(first.rows.len(), 256);
    assert_eq!(first.next, Some(Places([345, 1, 1, 1, 1])));
}

/// A cursor of another run and one of another request are told apart. Break: compare one of the two.
#[test]
fn a_cursor_belongs_to_one_run_and_one_request() {
    let scope = Scope { run: 7, asked: 9 };
    let text = cursor_text(scope, Places([1; LEDGERS]));
    let far = Places([1, 2, 3, 4, i64::MAX - 1]);
    assert_eq!(cursor_of(&cursor_text(scope, far), scope), Ok(far));
    assert_eq!(
        cursor_of(&text, Scope { run: 8, ..scope }),
        Err(BadCursor::Old)
    );
    // The build before had four ledgers.
    assert_eq!(cursor_of("v1.8.9.1.1.1.1", scope), Err(BadCursor::Old));
    assert_eq!(
        cursor_of(&text, Scope { asked: 8, ..scope }),
        Err(BadCursor::Other)
    );
    for bad in [
        "",
        "v1",
        "v2.7.9.1.1.1.1.1",
        "v1.7.9.1.1.1.1",
        "v1.7.9.1.1.1.1.0",
        "v1.7.9.1.1.1.1.-1",
    ] {
        assert_eq!(cursor_of(bad, scope), Err(BadCursor::Unread), "{bad}");
    }
}
