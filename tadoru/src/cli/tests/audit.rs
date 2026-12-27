//! Tests of `tadoru audit`: the pages, the line of an entry and the time.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{Answer, AuditArgs, line_of, print, seconds_of};

fn answer(status: u16, body: &str) -> Answer {
    Answer {
        status,
        tag: None,
        retry_after: None,
        body: body.to_owned(),
    }
}

fn args(actor: Option<&str>, json: bool) -> AuditArgs {
    AuditArgs {
        since: 100,
        actor: actor.map(str::to_owned),
        json,
    }
}

/// The command follows each cursor to the end, also past a page with no entry, and keeps its filters.
/// Break: stop at an empty page, or send the cursor alone.
#[test]
fn each_page_is_asked_with_the_same_filters() {
    let pages = [
        r#"{"rows": [{"at": 1000, "action": "one"}], "next": "v1.a+b"}"#,
        r#"{"rows": [], "next": "v1.c"}"#,
        r#"{"rows": [{"at": 900, "action": "two"}]}"#,
    ];
    let mut asked = Vec::new();
    let mut out = Vec::new();
    let mut ask = |route: &str| {
        asked.push(route.to_owned());
        Ok(answer(200, pages[asked.len() - 1]))
    };
    print(&args(Some("a b&c"), true), 1_050, &mut ask, &mut out).unwrap();
    let base = "/api/audit?limit=500&from=950&actor=a%20b%26c";
    assert_eq!(
        asked,
        [
            base.to_owned(),
            format!("{base}&before=v1.a%2Bb"),
            format!("{base}&before=v1.c")
        ]
    );
    let out = String::from_utf8(out).unwrap();
    assert_eq!(out.lines().count(), 2, "{out}");
    assert!(out.lines().all(|line| line.starts_with('{')), "{out}");
}

/// A refusal ends the command with the words of the server.
#[test]
fn a_refusal_is_said() {
    let body = r#"{"title": "The page is old", "detail": "start again"}"#;
    let mut ask = |_: &str| Ok(answer(400, body));
    let refused = print(&args(None, false), 0, &mut ask, &mut Vec::new()).unwrap_err();
    assert!(refused.contains("start again"), "{refused}");
}

/// A closed pipe, as `head` leaves it, is no error and asks for no more pages.
#[test]
fn a_closed_pipe_ends_it() {
    struct Closed;
    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut pages = 0;
    let mut ask = |_: &str| {
        pages += 1;
        Ok(answer(200, r#"{"rows": [{"at": 1}], "next": "more"}"#))
    };
    print(&args(None, false), 0, &mut ask, &mut Closed).unwrap();
    assert_eq!(pages, 1);
}

/// The line of an entry, with no control character of a name on the terminal.
#[test]
fn an_entry_is_one_line() {
    let row = serde_json::json!({
        "at": 0, "actor_name": "al\u{1b}[2Jice", "client": "192.0.2.7", "how": "session",
        "action": "cache-flush", "object": "all", "outcome": "failed", "problem": "no\ndisk"
    });
    assert_eq!(
        line_of(&row),
        "1970-01-01 00:00:00 UTC  al\\x1b[2Jice from 192.0.2.7 (session)  cache-flush all  \
         [failed: no\\x0adisk]"
    );
    let row = serde_json::json!({
        "at": 0, "actor_name": "olga", "action": "change", "revision": 43,
        "detail": "set max_retries to 4", "outcome": "done"
    });
    assert_eq!(
        line_of(&row),
        "1970-01-01 00:00:00 UTC  olga  change revision 43: set max_retries to 4"
    );
}

#[test]
fn a_time_is_read_or_refused() {
    assert_eq!(seconds_of("7d"), Ok(604_800));
    assert_eq!(seconds_of("12h"), Ok(43_200));
    for text in [
        "",
        "7",
        "d",
        "+7d",
        "1.5h",
        "7w",
        "7é",
        "99999999999999999999d",
    ] {
        seconds_of(text).unwrap_err();
    }
}

/// The lines of the audit in the log hold what an admin alone reads, so the page of the logs, which an
/// operator reads, leaves out their target.
#[test]
fn the_page_of_the_logs_has_no_line_of_the_audit() {
    assert!(!crate::logging::of_the_server("audit"));
}
