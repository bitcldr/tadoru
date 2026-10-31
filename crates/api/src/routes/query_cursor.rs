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
}
