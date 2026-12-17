//! The text form of the cursor of `GET /api/queries`, and the words of its order.
//!
//! A cursor is a version and then parts with dots between them. The walk newest first, the order
//! of every page before the sort, writes `v1.at.id.ceiling` for `before`, so a cursor that a
//! console held before the sort reads as it did. Every other order writes
//! `v2.sort.order.value.at.id.ceiling`, with the words of its parameters and the value of the
//! column of the sort. `after` is `v1.id` in every order: it names a place in `id`, which is the
//! same in every order. A cursor is opaque to a caller, which sends back what the server wrote.
//! The ceiling of the older walk travels inside `before`, so the server keeps no state between
//! two reads.

use axum::http::StatusCode;
use query_log::{Cursor, Position};
use query_log::{Direction, Order, Sort};

use crate::problem::Problem;

/// The version of `after`, and of `before` in the walk newest first.
const FIRST: &str = "v1";
/// The version of `before` in every other order.
const SORTED: &str = "v2";

/// A word of `sort`: the column that the rows are sorted by.
// The words of the schema. The handler reads the text with `sort_of`, and
// `the_words_are_enums_of_the_schema` holds the two lists together.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum QuerySort {
    Time,
    Duration,
}

/// A word of `order`: which way the rows run.
// Held to `DIRECTIONS` as `QuerySort` is to `SORTS`.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum QueryOrder {
    Desc,
    Asc,
}

/// Each sort, in the order of its schema.
const SORTS: [Sort; 2] = [Sort::Time, Sort::Duration];
/// Each direction, in the order of its schema.
const DIRECTIONS: [Direction; 2] = [Direction::Descending, Direction::Ascending];

/// The word of `sort` for a sort.
pub(super) const fn sort_word(sort: Sort) -> &'static str {
    match sort {
        Sort::Time => "time",
        Sort::Duration => "duration",
    }
}

/// The word of `order` for a direction.
pub(super) const fn direction_word(direction: Direction) -> &'static str {
    match direction {
        Direction::Descending => "desc",
        Direction::Ascending => "asc",
    }
}

fn sort_of(word: &str) -> Option<Sort> {
    SORTS.into_iter().find(|sort| sort_word(*sort) == word)
}

fn direction_of(word: &str) -> Option<Direction> {
    DIRECTIONS
        .into_iter()
        .find(|direction| direction_word(*direction) == word)
}

/// The order of one request, from `sort` and `order`, or the 400 of the first that does not read.
/// Newest first where both are left out.
pub(super) fn order_of(sort: Option<&str>, order: Option<&str>) -> Result<Order, Problem> {
    let sort = match sort {
        None => Sort::Time,
        Some(text) => sort_of(text)
            .ok_or_else(|| unknown_word("sort", text, &SORTS.map(sort_word).join(", ")))?,
    };
    let direction = match order {
        None => Direction::Descending,
        Some(text) => direction_of(text).ok_or_else(|| {
            unknown_word("order", text, &DIRECTIONS.map(direction_word).join(", "))
        })?,
    };
    Ok(Order { sort, direction })
}

fn unknown_word(parameter: &str, text: &str, takes: &str) -> Problem {
    Problem::bad_request(format!(
        "{parameter}: {text:?} cannot be read. It takes one of {takes}"
    ))
}

// The map of the rows of the old store, which the shape tests compare with the bodies of the
// log of segments.
#[cfg(test)]
/// The text of a `before` cursor.
pub(super) fn before_text(position: Position) -> String {
    let Position {
        order,
        value,
        at,
        id,
        ceiling,
    } = position;
    if order == Order::NEWEST_FIRST {
        return format!("{FIRST}.{at}.{id}.{ceiling}");
    }
    // A time sort reads `at` alone, so its value is `at` again, and a cursor has one spelling.
    let value = match order.sort {
        Sort::Time => at,
        Sort::Duration => value,
    };
    format!(
        "{SORTED}.{}.{}.{value}.{at}.{id}.{ceiling}",
        sort_word(order.sort),
        direction_word(order.direction)
    )
}

// The map of the rows of the old store, which the shape tests compare with the bodies of the
// log of segments.
#[cfg(test)]
/// The text of an `after` cursor.
pub(super) fn after_text(id: i64) -> String {
    format!("{FIRST}.{id}")
}

/// The cursor of one request in `order`, from its two parameters, or the 400 that they answer.
///
/// A `before` of another order is refused, because its place means nothing in this one. `state`
/// refuses it too, so a cursor is never walked in an order that it was not made in.
pub(super) fn cursor_of(
    before: Option<&str>,
    after: Option<&str>,
    order: Order,
) -> Result<Cursor, Problem> {
    match (before, after) {
        (None, None) => Ok(Cursor::Newest),
        (Some(_), Some(_)) => Err(Problem::bad_request(
            "send before or after, not both: before walks on in the order of the rows, and \
             after reads the rows written since",
        )),
        (Some(text), None) => match position(text) {
            Some(position) if position.order == order => Ok(Cursor::Before(position)),
            Some(position) => Err(another_order(text, position.order, order)),
            None => Err(bad_cursor("before", text)),
        },
        (None, Some(text)) => match text.split_once('.') {
            Some((FIRST, rest)) => match numbers(rest).as_deref() {
                Some(&[id]) => Ok(Cursor::After(id)),
                _ => Err(bad_cursor("after", text)),
            },
            _ => Err(bad_cursor("after", text)),
        },
    }
}

/// The position of a `before` text, or `None` where the text is not one that this build writes.
fn position(text: &str) -> Option<Position> {
    let (version, rest) = text.split_once('.')?;
    match version {
        FIRST => match numbers(rest)?.as_slice() {
            &[at, id, ceiling] => Some(Position::newest_first(at, id, ceiling)),
            _ => None,
        },
        SORTED => {
            let (sort, rest) = rest.split_once('.')?;
            let (direction, rest) = rest.split_once('.')?;
            let order = Order {
                sort: sort_of(sort)?,
                direction: direction_of(direction)?,
            };
            let &[value, at, id, ceiling] = numbers(rest)?.as_slice() else {
                return None;
            };
            // Newest first is written as `v1`, and a time sort repeats `at`: one spelling each.
            let one_spelling =
                order != Order::NEWEST_FIRST && (order.sort == Sort::Duration || value == at);
            one_spelling.then_some(Position {
                order,
                value,
                at,
                id,
                ceiling,
            })
        }
        _ => None,
    }
}

/// The numbers of a cursor, separated by dots, or `None` where one does not read.
///
/// Each number reads back as the text that this build writes for it, so `+1`, `01` and `-0` do
/// not read, and one cursor has one spelling.
fn numbers(text: &str) -> Option<Vec<i64>> {
    text.split('.')
        .map(|part| {
            let number = part.parse::<i64>().ok()?;
            (number.to_string() == part).then_some(number)
        })
        .collect()
}

/// The 400 of a cursor that does not read.
fn bad_cursor(parameter: &str, text: &str) -> Problem {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "bad-cursor",
        "The cursor cannot be read",
        format!(
            "{parameter}: {text:?} is not a cursor of this server. Send back the {parameter} of \
             an answer as it came, or leave it out to read the newest rows"
        ),
    )
}

/// The 400 of a `before` that reads, but in another order than the request asks for.
fn another_order(text: &str, cursor: Order, asked: Order) -> Problem {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "bad-cursor",
        "The cursor cannot be read",
        format!(
            "before: {text:?} is a cursor of another sort: it walks sort={} and order={}, and \
             this request asks for sort={} and order={}. Start again without it, or send it with \
             the sort and order that it came with",
            sort_word(cursor.sort),
            direction_word(cursor.direction),
            sort_word(asked.sort),
            direction_word(asked.direction),
        ),
    )
}

/// The 400 of a position that `state` refused, with what it says.
pub(super) fn refused(problem: &str) -> Problem {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "bad-cursor",
        "The cursor cannot be read",
        format!("before: {problem}"),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The cursor of a request newest first, the order of every request before the sort.
    fn newest(before: Option<&str>, after: Option<&str>) -> Result<Cursor, Problem> {
        cursor_of(before, after, Order::NEWEST_FIRST)
    }

    /// Every order: each sort in each direction.
    fn orders() -> impl Iterator<Item = Order> {
        SORTS.into_iter().flat_map(|sort| {
            DIRECTIONS
                .into_iter()
                .map(move |direction| Order { sort, direction })
        })
    }

    const SLOWEST_FIRST: Order = Order {
        sort: Sort::Duration,
        direction: Direction::Descending,
    };

    /// The words read to their order, both left out read as newest first, and a word that does
    /// not read is refused by name with the words it takes. Break: a default of another order,
    /// or `Desc` read as ascending.
    #[test]
    fn sort_and_order_read_their_words() {
        assert_eq!(order_of(None, None).unwrap(), Order::NEWEST_FIRST);
        assert_eq!(
            order_of(Some("time"), Some("desc")).unwrap(),
            Order::NEWEST_FIRST
        );
        assert_eq!(order_of(Some("duration"), None).unwrap(), SLOWEST_FIRST);
        assert_eq!(
            order_of(None, Some("asc")).unwrap(),
            Order {
                sort: Sort::Time,
                direction: Direction::Ascending
            }
        );
        for (sort, order, says) in [
            (
                Some("took"),
                None,
                "sort: \"took\" cannot be read. It takes one of time, duration",
            ),
            (Some("Duration"), None, "sort: \"Duration\""),
            (Some(""), None, "sort: \"\""),
            (Some("name"), None, "sort: \"name\""),
            (
                None,
                Some("descending"),
                "order: \"descending\" cannot be read. It takes one of desc, asc",
            ),
            (None, Some("ASC"), "order: \"ASC\""),
        ] {
            let problem = order_of(sort, order).unwrap_err();
            assert_eq!(problem.kind, "/problems/bad-request", "{says}");
            assert!(problem.detail.starts_with(says), "{}", problem.detail);
        }
    }

    /// The words of each schema are the words that the handler reads, in the same order.
    #[test]
    fn the_words_are_enums_of_the_schema() {
        use utoipa::PartialSchema as _;
        let words = |schema| serde_json::to_value(schema).unwrap()["enum"].clone();
        assert_eq!(
            words(QuerySort::schema()),
            serde_json::json!(SORTS.map(sort_word))
        );
        assert_eq!(
            words(QueryOrder::schema()),
            serde_json::json!(DIRECTIONS.map(direction_word))
        );
    }

    /// Newest first keeps the `v1` text of every cursor before the sort. Every other order writes
    /// `v2` with its words, and reads back under that order only. Break: a `v2` for newest first,
    /// or a cursor that reads under an order it was not made in.
    #[test]
    fn a_cursor_of_a_sort_names_its_order() {
        let slowest = Position {
            order: SLOWEST_FIRST,
            value: 14_213,
            at: 1_789_137_428_125,
            id: 42,
            ceiling: 99,
        };
        let text = "v2.duration.desc.14213.1789137428125.42.99";
        assert_eq!(before_text(slowest), text);
        assert_eq!(
            cursor_of(Some(text), None, SLOWEST_FIRST).unwrap(),
            Cursor::Before(slowest)
        );
        // A time sort writes `at` again as its value, whatever the position held there.
        let oldest = Order {
            sort: Sort::Time,
            direction: Direction::Ascending,
        };
        let position = Position {
            order: oldest,
            value: 7,
            ..slowest
        };
        assert_eq!(
            before_text(position),
            "v2.time.asc.1789137428125.1789137428125.42.99"
        );
        // The text of each order reads under that order and is refused, as of another sort,
        // under each of the three others.
        for made in orders() {
            let text = before_text(Position {
                order: made,
                ..slowest
            });
            assert_eq!(
                text.starts_with("v1."),
                made == Order::NEWEST_FIRST,
                "{text}"
            );
            for asked in orders() {
                match cursor_of(Some(&text), None, asked) {
                    Ok(Cursor::Before(read)) => {
                        assert_eq!(asked, made, "{text}");
                        assert_eq!(before_text(read), text);
                    }
                    Ok(other) => panic!("{text:?} read as {other:?}"),
                    Err(problem) => {
                        assert_ne!(asked, made, "{text}");
                        assert_eq!(problem.kind, "/problems/bad-cursor", "{text}");
                        assert!(
                            problem.detail.contains("of another sort"),
                            "{}",
                            problem.detail
                        );
                    }
                }
            }
        }
        // `after` is the same text in every order.
        for order in orders() {
            assert_eq!(
                cursor_of(None, Some("v1.99"), order).unwrap(),
                Cursor::After(99)
            );
        }
    }

    /// A `v2` text that this build does not write is bad-cursor under every order, never another
    /// sort.
    #[test]
    fn a_sorted_cursor_that_is_not_one_is_bad_cursor() {
        for text in [
            "v2",
            "v2.",
            "v2.duration",
            "v2.duration.desc",
            "v2.duration.desc.1.2.3",
            "v2.duration.desc.1.2.3.4.5",
            "v2.duration.desc.1.2..4",
            "v2.duration.desc.+1.2.3.4",
            "v2.duration.desc.01.2.3.4",
            "v2.duration.desc.1.2.3.99999999999999999999",
            "v2.duration.desc.1.2.3.4.",
            "v2.Duration.desc.1.2.3.4",
            "v2.duration.DESC.1.2.3.4",
            "v2.took.desc.1.2.3.4",
            "v2.duration.up.1.2.3.4",
            "v2.desc.duration.1.2.3.4",
            "v2.time.desc.2.2.3.4",
            "v2.time.asc.1.2.3.4",
            "v3.duration.desc.1.2.3.4",
            "v1.duration.desc.1.2.3.4",
            "v2.duration.desc.1.2.3",
        ] {
            for order in orders() {
                let problem = cursor_of(Some(text), None, order).unwrap_err();
                assert_eq!(problem.kind, "/problems/bad-cursor", "{text:?}");
                assert!(problem.detail.contains("is not a cursor"), "{text:?}");
            }
            // Nor is it an `after`.
            assert!(
                cursor_of(None, Some(text), SLOWEST_FIRST).is_err(),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_cursor_reads_back_as_the_server_wrote_it() {
        assert_eq!(
            before_text(Position::newest_first(1_789_137_428_125, 42, 99)),
            "v1.1789137428125.42.99"
        );
        assert_eq!(after_text(99), "v1.99");
        assert_eq!(
            newest(Some("v1.1789137428125.42.99"), None).unwrap(),
            Cursor::Before(Position::newest_first(1_789_137_428_125, 42, 99))
        );
        assert_eq!(newest(None, Some("v1.99")).unwrap(), Cursor::After(99));
        assert_eq!(newest(None, None).unwrap(), Cursor::Newest);
        // A moment before the epoch is a number too.
        assert_eq!(
            newest(Some("v1.-5.1.1"), None).unwrap(),
            Cursor::Before(Position::newest_first(-5, 1, 1))
        );
    }

    #[test]
    fn text_that_is_not_a_cursor_is_bad_cursor() {
        for text in [
            "",
            "v1",
            "v1.",
            "v2.1.2.3",
            "1.2.3",
            "v1.1.2",
            "v1.1.2.3.4",
            "v1.1..3",
            "v1.a.2.3",
            "v1.+1.2.3",
            "v1.01.2.3",
            "v1.-0.2.3",
            "v1.1.2.3.",
            "V1.1.2.3",
            "v1.99999999999999999999.1.1",
        ] {
            let problem = newest(Some(text), None).unwrap_err();
            assert_eq!(problem.kind, "/problems/bad-cursor", "{text:?}");
            assert_eq!(problem.status, 400, "{text:?}");
            assert!(problem.detail.starts_with("before: "), "{text:?}");
        }
        // The text of a `before` is not an `after`, and the other way round.
        let problem = newest(None, Some("v1.1.2.3")).unwrap_err();
        assert_eq!(problem.kind, "/problems/bad-cursor");
        assert!(problem.detail.starts_with("after: "));
        let problem = newest(Some("v1.3"), None).unwrap_err();
        assert_eq!(problem.kind, "/problems/bad-cursor");
    }

    #[test]
    fn both_cursors_are_refused_by_name() {
        let problem = newest(Some("v1.1.2.3"), Some("v1.3")).unwrap_err();
        assert_eq!(problem.kind, "/problems/bad-request");
        assert_eq!(problem.status, 400);
        assert!(problem.detail.contains("before or after, not both"));
    }

    /// A small generator of the property tests, seeded so a failure repeats: xorshift64*, as the
    /// property test of the cursor in `state` uses.
    struct Seeded(u64);

    impl Seeded {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, bound: u64) -> usize {
            usize::try_from(self.next() % bound).unwrap()
        }

        /// Any `i64`, with the edges and small numbers more often than chance gives them.
        fn number(&mut self) -> i64 {
            match self.below(4) {
                0 => [i64::MIN, i64::MAX, 0, -1, 1][self.below(5)],
                1 => i64::try_from(self.below(2000)).unwrap() - 1000,
                _ => self.next().cast_signed(),
            }
        }

        /// A text to read: one in four is near a cursor, and the rest is made of pieces.
        fn text(&mut self) -> String {
            match self.below(4) {
                0 => self.near_cursor(),
                _ => self.pieces(),
            }
        }

        /// Any order: each sort in each direction.
        fn order(&mut self) -> Order {
            Order {
                sort: SORTS[self.below(2)],
                direction: DIRECTIONS[self.below(2)],
            }
        }

        /// A cursor as the server writes it, `v1` of one or three numbers or `v2` of an order,
        /// and then one time in two a change: a character put in, taken out or swapped, or a
        /// piece added at the end.
        fn near_cursor(&mut self) -> String {
            let mut text = match self.below(3) {
                0 => format!("v1.{}", self.number()),
                1 => format!("v1.{}.{}.{}", self.number(), self.number(), self.number()),
                _ => {
                    let order = self.order();
                    let at = self.number();
                    // A time sort repeats `at`, and one time in four it does not.
                    let value = match (order.sort, self.below(4)) {
                        (Sort::Time, 0) | (Sort::Duration, _) => self.number(),
                        (Sort::Time, _) => at,
                    };
                    format!(
                        "v2.{}.{}.{value}.{at}.{}.{}",
                        sort_word(order.sort),
                        direction_word(order.direction),
                        self.number(),
                        self.number()
                    )
                }
            };
            if self.below(2) == 0 {
                let mut chars: Vec<char> = text.chars().collect();
                let at = self.below(u64::try_from(chars.len()).unwrap() + 1);
                let put = ['.', '-', '+', '0', '9', 'x', 'é'][self.below(7)];
                match self.below(4) {
                    0 => chars.insert(at, put),
                    1 if at < chars.len() => {
                        chars.remove(at);
                    }
                    2 if at < chars.len() => chars[at] = put,
                    _ => chars.extend(self.pieces().chars()),
                }
                text = chars.into_iter().collect();
            }
            text
        }

        /// Text from pieces that a cursor holds and pieces that it never holds.
        fn pieces(&mut self) -> String {
            const PIECES: [&str; 20] = [
                "v1",
                "time",
                "duration",
                "desc",
                "asc",
                "v1.",
                ".",
                "..",
                "-",
                "+",
                "0",
                "7",
                "42",
                "9223372036854775807",
                "9223372036854775808",
                "-9223372036854775808",
                "v2",
                " ",
                "é",
                "\u{1f600}",
            ];
            // Up to 4096 pieces, so some texts run to many kilobytes.
            let pieces = if self.below(8) == 0 {
                self.below(4096)
            } else {
                self.below(12)
            };
            (0..pieces)
                .map(|_| match self.below(5) {
                    0 => char::from_u32(u32::try_from(self.below(0x11_0000)).unwrap())
                        .unwrap_or('\u{fffd}')
                        .to_string(),
                    _ => PIECES[self.below(20)].to_string(),
                })
                .collect()
        }
    }

    /// Any text in either parameter, under any order, answers a cursor or a 400, and never
    /// panics. A text that reads is one that the server writes, so it reads to one cursor only,
    /// and under one order only.
    #[test]
    fn any_text_answers_a_cursor_or_a_refusal() {
        let (mut befores, mut sorted, mut afters) = (0, 0, 0);
        for seed in 1..=4096_u64 {
            let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let text = random.text();
            let mut read_in = 0;
            for order in orders() {
                match cursor_of(Some(&text), None, order) {
                    Ok(Cursor::Before(position)) => {
                        befores += 1;
                        read_in += 1;
                        if order != Order::NEWEST_FIRST {
                            sorted += 1;
                        }
                        assert_eq!(position.order, order, "{text:?}");
                        assert_eq!(before_text(position), text);
                    }
                    Ok(other) => panic!("{text:?} read as {other:?}"),
                    Err(problem) => assert_eq!(problem.kind, "/problems/bad-cursor", "{text:?}"),
                }
            }
            assert!(read_in <= 1, "{text:?} read in {read_in} orders");
            match newest(None, Some(&text)) {
                Ok(Cursor::After(id)) => {
                    afters += 1;
                    assert_eq!(after_text(id), text);
                }
                Ok(other) => panic!("{text:?} read as {other:?}"),
                Err(problem) => assert_eq!(problem.kind, "/problems/bad-cursor", "{text:?}"),
            }
        }
        // Some texts are cursors of each kind, so the arms that read one run too.
        assert!(befores > 0, "no text read as a before");
        assert!(sorted > 0, "no text read as a before of a sort");
        assert!(afters > 0, "no text read as an after");
    }

    /// Every cursor that the server writes, in every order, reads back to the same value.
    #[test]
    fn every_cursor_the_server_writes_reads_back() {
        for seed in 1..=4096_u64 {
            let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let order = random.order();
            let at = random.number();
            let position = Position {
                order,
                // State reads a time sort's value from `at`, and so does the text.
                value: match order.sort {
                    Sort::Time => at,
                    Sort::Duration => random.number(),
                },
                at,
                id: random.number(),
                ceiling: random.number(),
            };
            assert_eq!(
                cursor_of(Some(&before_text(position)), None, order).unwrap(),
                Cursor::Before(position)
            );
            let id = random.number();
            assert_eq!(
                newest(None, Some(&after_text(id))).unwrap(),
                Cursor::After(id)
            );
        }
    }
}
