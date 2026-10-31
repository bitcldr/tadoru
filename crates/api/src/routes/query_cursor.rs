//! The text form of the cursor of `GET /api/queries` (`docs/10-web-console/06-query-log.md`, "The
//! cursor").
//!
//! A cursor is `v1.` and then decimal numbers with dots between them: `v1.at.id.ceiling` for
//! `before`, and `v1.id` for `after`. It is opaque to a caller, which sends back what the server
//! wrote. The ceiling of the older walk travels inside `before`, so the server keeps no state
//! between two reads.

use axum::http::StatusCode;
use state::{Cursor, Position};

use crate::problem::Problem;

/// The version that each cursor of this build starts with.
const VERSION: &str = "v1";

/// The text of a `before` cursor.
pub(super) fn before_text(position: Position) -> String {
    format!(
        "{VERSION}.{}.{}.{}",
        position.at, position.id, position.ceiling
    )
}

/// The text of an `after` cursor.
pub(super) fn after_text(id: i64) -> String {
    format!("{VERSION}.{id}")
}

/// The cursor of one request, from its two parameters, or the 400 that they answer.
pub(super) fn cursor_of(before: Option<&str>, after: Option<&str>) -> Result<Cursor, Problem> {
    match (before, after) {
        (None, None) => Ok(Cursor::Newest),
        (Some(_), Some(_)) => Err(Problem::bad_request(
            "send before or after, not both: before walks to older rows, and after reads the \
             rows written since",
        )),
        (Some(text), None) => match numbers(text).as_deref() {
            Some(&[at, id, ceiling]) => Ok(Cursor::Before(Position { at, id, ceiling })),
            _ => Err(bad_cursor("before", text)),
        },
        (None, Some(text)) => match numbers(text).as_deref() {
            Some(&[id]) => Ok(Cursor::After(id)),
            _ => Err(bad_cursor("after", text)),
        },
    }
}

/// The numbers of a cursor of this version, or `None` where the text is not one.
///
/// Each number reads back as the text that this build writes for it, so `+1`, `01` and `-0` do
/// not read, and one cursor has one spelling.
fn numbers(text: &str) -> Option<Vec<i64>> {
    let rest = text.strip_prefix(VERSION)?.strip_prefix('.')?;
    rest.split('.')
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_reads_back_as_the_server_wrote_it() {
        assert_eq!(
            before_text(Position {
                at: 1_789_137_428_125,
                id: 42,
                ceiling: 99
            }),
            "v1.1789137428125.42.99"
        );
        assert_eq!(after_text(99), "v1.99");
        assert_eq!(
            cursor_of(Some("v1.1789137428125.42.99"), None).unwrap(),
            Cursor::Before(Position {
                at: 1_789_137_428_125,
                id: 42,
                ceiling: 99
            })
        );
        assert_eq!(cursor_of(None, Some("v1.99")).unwrap(), Cursor::After(99));
        assert_eq!(cursor_of(None, None).unwrap(), Cursor::Newest);
        // A moment before the epoch is a number too.
        assert_eq!(
            cursor_of(Some("v1.-5.1.1"), None).unwrap(),
            Cursor::Before(Position {
                at: -5,
                id: 1,
                ceiling: 1
            })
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
            let problem = cursor_of(Some(text), None).unwrap_err();
            assert_eq!(problem.kind, "/problems/bad-cursor", "{text:?}");
            assert_eq!(problem.status, 400, "{text:?}");
            assert!(problem.detail.starts_with("before: "), "{text:?}");
        }
        // The text of a `before` is not an `after`, and the other way round.
        let problem = cursor_of(None, Some("v1.1.2.3")).unwrap_err();
        assert_eq!(problem.kind, "/problems/bad-cursor");
        assert!(problem.detail.starts_with("after: "));
        let problem = cursor_of(Some("v1.3"), None).unwrap_err();
        assert_eq!(problem.kind, "/problems/bad-cursor");
    }

    #[test]
    fn both_cursors_are_refused_by_name() {
        let problem = cursor_of(Some("v1.1.2.3"), Some("v1.3")).unwrap_err();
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

        /// A cursor of one or three numbers, as the server writes them, and then one time in two
        /// a change: a character put in, taken out or swapped, or a piece added at the end.
        fn near_cursor(&mut self) -> String {
            let count = if self.below(2) == 0 { 1 } else { 3 };
            let numbers: Vec<String> = (0..count).map(|_| self.number().to_string()).collect();
            let mut text = format!("v1.{}", numbers.join("."));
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
            const PIECES: [&str; 16] = [
                "v1",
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
                    _ => PIECES[self.below(16)].to_string(),
                })
                .collect()
        }
    }

    /// Any text in either parameter answers a cursor or a 400, and never panics. A text that
    /// reads is one that the server writes, so it reads to one cursor only.
    #[test]
    fn any_text_answers_a_cursor_or_a_refusal() {
        let (mut befores, mut afters) = (0, 0);
        for seed in 1..=4096_u64 {
            let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let text = random.text();
            match cursor_of(Some(&text), None) {
                Ok(Cursor::Before(position)) => {
                    befores += 1;
                    assert_eq!(before_text(position), text);
                }
                Ok(other) => panic!("{text:?} read as {other:?}"),
                Err(problem) => assert_eq!(problem.kind, "/problems/bad-cursor", "{text:?}"),
            }
            match cursor_of(None, Some(&text)) {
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
        assert!(afters > 0, "no text read as an after");
    }

    /// Every cursor that the server writes reads back to the same value.
    #[test]
    fn every_cursor_the_server_writes_reads_back() {
        for seed in 1..=4096_u64 {
            let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let position = Position {
                at: random.number(),
                id: random.number(),
                ceiling: random.number(),
            };
            assert_eq!(
                cursor_of(Some(&before_text(position)), None).unwrap(),
                Cursor::Before(position)
            );
            let id = random.number();
            assert_eq!(
                cursor_of(None, Some(&after_text(id))).unwrap(),
                Cursor::After(id)
            );
        }
    }
}
