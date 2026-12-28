//! Tests of `tadoru zone change`: the body that the options make, and the
//! key, the version, the retries and the words of a run against a server on the socket.

use super::*;
use crate::cli::zone_change as change;
use crate::cli::zone_command::zone_server;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// No wait between tries, and the run's own cap on what the server may ask for.
const QUICK: change::Waits = change::Waits {
    floor: std::time::Duration::ZERO,
    cap: std::time::Duration::from_secs(10),
};

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|word| (*word).to_owned()).collect()
}

fn id() -> zone::ZoneId {
    zone::ZoneId::new("lab").unwrap()
}

/// The page that the read of the version gets.
fn page() -> String {
    http(
        "200 OK",
        "Content-Type: application/json\r\nETag: \"v1abc\"\r\n",
        r#"{"zone":"lab","version":"v1abc","records":[],"next":1}"#,
    )
}

/// The answer to `edits()` where two lines act and one was in effect already.
fn landed() -> String {
    http(
        "200 OK",
        "Content-Type: application/json\r\nETag: \"v2def\"\r\n",
        r#"{"command":"records:aa:bb","result":"applied","serial":8,"version":"v2def",
            "outcomes":{"add":["applied","in_effect"],"remove":[],"set_ttl":["applied"],
            "turn_off":[],"turn_on":[]}}"#,
    )
}

/// A problem of the record route, with its type and rule as the server writes them.
fn refusal(status: &str, rule: &str, extra: serde_json::Value, headers: &str) -> String {
    let mut body = serde_json::json!({
        "type": format!("/problems/{rule}"), "title": "t", "detail": "the words of the server",
        "rule": rule,
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    http(
        status,
        &format!("Content-Type: application/problem+json\r\n{headers}"),
        &body.to_string(),
    )
}

fn edits() -> change::Edits {
    change::Edits::from_options(change::Options {
        add: words(&["a.lab.test. IN A 192.0.2.1", "b.lab.test. IN A 192.0.2.2"]),
        ttl: words(&["www.lab.test.", "A", "600"]),
        ..change::Options::default()
    })
    .unwrap()
}

/// What a run gave: the requests, the lines or the error, and the notes about tries.
struct Ran {
    seen: Arc<std::sync::Mutex<Vec<String>>>,
    result: Result<Vec<String>, String>,
    notes: Vec<String>,
}

impl Ran {
    /// The requests that were posts.
    fn posts(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.starts_with("POST "))
            .cloned()
            .collect()
    }

    /// The error of the run.
    fn error(&self) -> String {
        self.result.clone().expect_err("the run failed")
    }

    /// Everything that the run said, so no text of the key can hide in it.
    fn said(&self) -> String {
        let lines = self.result.clone().unwrap_or_else(|error| vec![error]);
        format!("{lines:?} {:?}", self.notes)
    }
}

/// Run `edits()` against a fake server whose read answers `page()` and whose `n`th post answers
/// `post(n)`.
fn go(post: impl Fn(usize) -> String + Send + 'static) -> Ran {
    go_with(|_| page(), post)
}

fn go_with(
    read: impl Fn(usize) -> String + Send + 'static,
    post: impl Fn(usize) -> String + Send + 'static,
) -> Ran {
    let dir = tempfile::tempdir().unwrap();
    let reads = AtomicUsize::new(0);
    let posts = AtomicUsize::new(0);
    let seen = fake_server_of(dir.path(), move |request| {
        match request.starts_with("GET ") {
            true => read(reads.fetch_add(1, Ordering::SeqCst)),
            false => post(posts.fetch_add(1, Ordering::SeqCst)),
        }
    });
    let server = zone_server(&fake_roots(dir.path()), "change").unwrap();
    let mut notes = Vec::new();
    let result = change::run(&server, &id(), &edits(), QUICK, &mut |note| {
        notes.push(note.to_owned());
    });
    Ran {
        seen,
        result,
        notes,
    }
}

/// The options of a run that only sets lifetimes.
fn lifetimes(ttl: Vec<String>) -> change::Options {
    change::Options {
        ttl,
        ..change::Options::default()
    }
}

fn body_of(request: &str) -> &str {
    request.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

/// Each option goes to its list of the body, repeats keep their order, and a list with no line is
/// left out. `--ttl` takes three words each time.
#[test]
fn the_options_make_the_body_of_the_route() {
    let edits = change::Edits::from_options(change::Options {
        add: words(&["a. IN A 192.0.2.1", "b. IN A 192.0.2.2"]),
        remove: words(&["c. 300 IN A 192.0.2.3"]),
        turn_off: words(&["d. IN A 192.0.2.4"]),
        turn_on: words(&["e. IN A 192.0.2.5"]),
        ttl: words(&["f.", "A", "60", "g.", "TYPE65280", "0"]),
        ..change::Options::default()
    })
    .unwrap();
    let body: serde_json::Value = serde_json::from_str(&edits.body()).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "add": ["a. IN A 192.0.2.1", "b. IN A 192.0.2.2"],
            "remove": ["c. 300 IN A 192.0.2.3"],
            "turn_off": ["d. IN A 192.0.2.4"],
            "turn_on": ["e. IN A 192.0.2.5"],
            "set_ttl": [
                {"owner": "f.", "type": "A", "ttl": 60},
                {"owner": "g.", "type": "TYPE65280", "ttl": 0}
            ]
        })
    );
    let only = change::Edits::from_options(change::Options {
        turn_off: words(&["d. IN A 192.0.2.4"]),
        ..change::Options::default()
    })
    .unwrap();
    assert_eq!(only.body(), r#"{"turn_off":["d. IN A 192.0.2.4"]}"#);
}

/// A run with no edit, and a lifetime out of range or no number, end before any request. The
/// largest lifetime passes.
#[test]
fn a_run_with_no_edit_or_a_bad_lifetime_is_refused() {
    let none = change::Edits::from_options(change::Options::default());
    assert!(none.unwrap_err().contains("nothing to change"));
    for bad in ["2147483648", "-1", "ten", ""] {
        let ttl = words(&["a.", "A", bad]);
        let said = change::Edits::from_options(lifetimes(ttl));
        assert!(said.unwrap_err().contains("from 0 to 2147483647"), "{bad}");
    }
    let ttl = words(&["a.", "A", "2147483647"]);
    let top = change::Edits::from_options(lifetimes(ttl)).unwrap();
    assert!(top.body().contains("2147483647"));
}

/// A run reads the version with `limit=1`, sends the change with that tag as `If-Match` and a key
/// of its own, and says what each line did. The key is in nothing the run said.
#[test]
fn a_change_goes_against_the_version_it_read_under_a_key() {
    let ran = go(|_| landed());
    let requests = ran.seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(requests[0].starts_with("GET http://localhost/api/zones/lab/records?limit=1 "));
    assert!(requests[1].starts_with("POST http://localhost/api/zones/lab/records "));
    assert_eq!(
        header_of(&requests[1], "if-match").as_deref(),
        Some("\"v1abc\"")
    );
    let key = header_of(&requests[1], "idempotency-key").unwrap();
    assert!(key.starts_with("zone-change-") && key.len() == 44, "{key}");
    assert_eq!(body_of(&requests[1]), edits().body());
    assert_eq!(
        ran.result.clone().unwrap(),
        [
            "zone lab: 2 lines acted, 1 in effect already. The serial is 8",
            "in effect already: --add b.lab.test. IN A 192.0.2.2"
        ]
    );
    assert!(!ran.said().contains(&key));
}

/// A new run makes a new key. One key for two different changes would be a `422 key-reused`.
#[test]
fn each_run_makes_a_key_of_its_own() {
    let keys: Vec<_> = (0..2)
        .map(|_| header_of(&go(|_| landed()).posts()[0], "idempotency-key").unwrap())
        .collect();
    assert_ne!(keys[0], keys[1]);
}

/// A 503, a lost answer and a 500 that no row keeps are sent again with the same key, body and
/// `If-Match`. The answer of the fourth try is the answer of the run.
#[test]
fn a_retry_sends_the_same_key_and_the_same_version() {
    let ran = go(|n| match n {
        0 => refusal(
            "503 Service Unavailable",
            "unsettled",
            serde_json::json!({}),
            "",
        ),
        // No answer at all: the connection closes.
        1 => String::new(),
        2 => refusal(
            "500 Internal Server Error",
            "internal",
            serde_json::json!({}),
            "",
        ),
        _ => landed(),
    });
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    let posts = ran.posts();
    assert_eq!(posts.len(), 4, "{posts:?}");
    for post in &posts {
        assert_eq!(
            header_of(post, "idempotency-key"),
            header_of(&posts[0], "idempotency-key")
        );
        assert_eq!(header_of(post, "if-match").as_deref(), Some("\"v1abc\""));
        assert_eq!(body_of(post), edits().body());
    }
    assert_eq!(ran.notes.len(), 3);
}

/// Which answers end a run at the first try, and which go on. The control is the 503, which tries
/// four times.
#[test]
fn only_the_answers_that_ask_for_it_are_sent_again() {
    let none = serde_json::json!({});
    for (status, rule, tries) in [
        ("404 Not Found", "not-held", 1),
        ("409 Conflict", "version-moved", 1),
        ("422 Unprocessable Entity", "absent", 1),
        ("429 Too Many Requests", "over-quota", 1),
        ("500 Internal Server Error", "unknown", 1),
        ("500 Internal Server Error", "append-refused", 1),
        ("500 Internal Server Error", "internal", 4),
        ("500 Internal Server Error", "row-unread", 4),
        ("500 Internal Server Error", "start-refused", 4),
        ("503 Service Unavailable", "unsettled", 4),
    ] {
        let body = none.clone();
        let ran = go(move |_| refusal(status, rule, body.clone(), ""));
        assert_eq!(ran.posts().len(), tries, "{status} {rule}");
    }
}

/// A 500 never says that nothing landed: a stored `unknown` says the outcome is not known, and an
/// `internal` can come after the change landed. A refusal after a lost try says the same, because a
/// refusal of the guard before the lookup of the key proves nothing about the lost try. The control
/// is a 409 after no lost try, which says that nothing landed.
#[test]
fn a_500_or_a_refusal_after_a_lost_try_never_says_nothing_landed() {
    let none = serde_json::json!({});
    for rule in ["unknown", "internal"] {
        let body = none.clone();
        let ran = go(move |_| refusal("500 Internal Server Error", rule, body.clone(), ""));
        let error = ran.error();
        assert!(error.contains("can have landed"), "{rule}: {error}");
        assert!(error.contains("tadoru zone records lab"), "{rule}: {error}");
        assert!(!error.contains("nothing of this run landed"), "{error}");
    }
    let body = none.clone();
    let ran = go(move |n| match n {
        0 => String::new(),
        _ => refusal("408 Request Timeout", "body-too-slow", body.clone(), ""),
    });
    let error = ran.error();
    assert!(error.contains("can have landed"), "{error}");
    let ran = go(move |_| refusal("409 Conflict", "version-moved", none.clone(), ""));
    assert!(ran.error().contains("nothing of this run landed"));
}

/// A run in which every try is a 503 that keeps nothing says that the server kept nothing. A run
/// in which every answer is lost, or a 503 names this run's own change, says that the change can
/// have landed. The note about a new try comes only where a try follows, so four tries make three
/// notes. No text of the key is in the error or in the notes.
#[test]
fn the_end_of_the_tries_says_what_may_have_landed_and_shows_no_key() {
    let kept = go(|_| {
        refusal(
            "503 Service Unavailable",
            "audit-full",
            serde_json::json!({}),
            "",
        )
    });
    let error = kept.error();
    assert!(error.contains("kept nothing of this run"), "{error}");
    assert!(!error.contains("can have landed"), "{error}");
    assert_eq!(kept.notes.len(), 3, "{:?}", kept.notes);

    for ran in [
        go(|_| String::new()),
        go(|_| {
            refusal(
                "503 Service Unavailable",
                "still-writing",
                serde_json::json!({}),
                "",
            )
        }),
    ] {
        let error = ran.error();
        assert!(error.contains("can have landed"), "{error}");
        assert!(error.contains("in 4 tries"), "{error}");
        assert_eq!(ran.notes.len(), 3, "{:?}", ran.notes);
        let key = header_of(&ran.posts()[0], "idempotency-key").unwrap();
        assert!(!ran.said().contains(&key), "{key} in {}", ran.said());
    }
}

/// A 503 with no type, one of a read of the ledger that did not end and one of a change that has not settled
/// do not say that nothing landed, at the end of the tries and before a refusal. A 503 that says so keeps
/// the words of a run that the server kept nothing of.
/// Break: only `still-writing` and `recovery-owed` count as open.
#[test]
fn a_503_that_does_not_say_it_wrote_nothing_can_have_landed() {
    const BUSY: &str = "503 Service Unavailable";
    let none = serde_json::json!({});
    let of = |kind: &str| match kind {
        "" => http(BUSY, "", ""),
        kind => refusal(BUSY, kind, serde_json::json!({}), ""),
    };
    for kind in ["", "ledger-unread", "unsettled", "a-later-word"] {
        let answer = of(kind);
        let error = go(move |_| answer.clone()).error();
        assert!(error.contains("can have landed"), "{kind}: {error}");
        assert!(!error.contains("kept nothing"), "{kind}: {error}");
        let (answer, body) = (of(kind), none.clone());
        let error = go(move |n| match n {
            0 => answer.clone(),
            _ => refusal("409 Conflict", "version-moved", body.clone(), ""),
        })
        .error();
        assert!(error.contains("can have landed"), "{kind}: {error}");
        assert!(
            !error.contains("nothing of this run landed"),
            "{kind}: {error}"
        );
    }
    assert!(
        go(|_| http(BUSY, "", ""))
            .error()
            .contains("answered 503 and gave no reason")
    );
    for kind in [
        "accounts-busy",
        "audit-full",
        "busy",
        "configuration-moving",
        "ids-taken",
        "out-of-time",
        "stopping",
        "too-many-changes",
        "unavailable",
    ] {
        let answer = of(kind);
        let error = go(move |_| answer.clone()).error();
        assert!(
            error.contains("kept nothing of this run"),
            "{kind}: {error}"
        );
        assert!(!error.contains("can have landed"), "{kind}: {error}");
    }
}

/// The wait comes from `Retry-After`. A whole number of seconds that is more than the cap stops
/// the run at once and prints the wait; a number inside the cap, and a date that this does not
/// read, go on to the next try.
#[test]
fn a_long_retry_after_stops_the_run_and_a_short_one_goes_on() {
    let none = serde_json::json!({});
    let ran = go(|_| {
        refusal(
            "503 Service Unavailable",
            "audit-full",
            serde_json::json!({}),
            "Retry-After: 60\r\n",
        )
    });
    let error = ran.error();
    assert_eq!(ran.posts().len(), 1);
    assert!(error.contains("asks for 60 seconds"), "{error}");
    assert!(error.contains("Run this again after that time"), "{error}");

    let body = none.clone();
    let ran = go(move |n| match n {
        0 => refusal(
            "503 Service Unavailable",
            "busy",
            body.clone(),
            "Retry-After: 0\r\n",
        ),
        _ => landed(),
    });
    assert!(ran.result.is_ok());
    assert_eq!(ran.posts().len(), 2);

    // The long wait on the last try shows, though the budget is spent.
    let ran = go(|n| match n {
        0..=2 => refusal("503 Service Unavailable", "busy", serde_json::json!({}), ""),
        _ => refusal(
            "503 Service Unavailable",
            "busy",
            serde_json::json!({}),
            "Retry-After: 60\r\n",
        ),
    });
    assert_eq!(ran.posts().len(), 4);
    assert!(
        ran.error().contains("asks for 60 seconds"),
        "{}",
        ran.error()
    );

    let ran = go(move |_| {
        refusal(
            "503 Service Unavailable",
            "busy",
            none.clone(),
            "Retry-After: Wed, 21 Oct 2026 07:28:00 GMT\r\n",
        )
    });
    assert_eq!(ran.posts().len(), 4);
}

/// The read of the version is sent again after a 503, and a read that never settles ends the run
/// with no change sent and the words that nothing was changed.
#[test]
fn the_read_of_the_version_is_tried_again() {
    let none = serde_json::json!({});
    let body = none.clone();
    let ran = go_with(
        move |n| match n {
            0 => refusal("503 Service Unavailable", "unavailable", body.clone(), ""),
            _ => page(),
        },
        |_| landed(),
    );
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    let ran = go_with(
        move |_| refusal("503 Service Unavailable", "unavailable", none.clone(), ""),
        |_| landed(),
    );
    assert!(ran.error().contains("Nothing was changed"));
    assert!(ran.posts().is_empty());
}

/// A 200 that this build cannot read in full is no success: a result that is neither `applied`
/// nor `unchanged`, a list with fewer outcomes than lines, and a result that the outcomes contradict.
#[test]
fn an_answer_that_does_not_read_in_full_is_no_success() {
    let answer = |body: &str| crate::socket::Answer {
        status: 200,
        tag: None,
        retry_after: None,
        body: body.to_owned(),
    };
    let body = |result: &str, outcome: &str| {
        format!(
            r#"{{"result":"{result}","serial":8,"outcomes":{{"add":["{outcome}","{outcome}"],
            "remove":[],"set_ttl":["{outcome}"],"turn_off":[],"turn_on":[]}}}}"#
        )
    };
    assert!(change::changed(&answer(&body("applied", "applied")), &edits(), &id()).is_ok());
    let said = change::changed(&answer(&body("unchanged", "in_effect")), &edits(), &id()).unwrap();
    assert!(
        said[0].contains("every line is in effect already"),
        "{said:?}"
    );
    let short = body("applied", "applied")
        .replace(r#""add":["applied","applied"]"#, r#""add":["applied"]"#);
    for bad in [
        body("partial", "applied"),
        short,
        // A result that the outcomes contradict, both ways.
        body("unchanged", "applied"),
        body("applied", "in_effect"),
    ] {
        let error = change::changed(&answer(&bad), &edits(), &id()).unwrap_err();
        assert!(
            error.contains("cannot say whether the change landed"),
            "{error}"
        );
    }
}

/// The words of a refusal as the server writes it: the rule, the option and the number of the
/// line, and a note that fits. A list that this build does not know shows as sent. A 422 with no
/// line asks for no correction of a line, and a 429 names its wait.
#[test]
fn a_refusal_says_what_moved_or_which_line() {
    let said = |status: u16, rule: &str, extra: serde_json::Value, retry_after: Option<u64>| {
        let mut body = serde_json::json!({
            "type": format!("/problems/{rule}"), "detail": "the words", "rule": rule,
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let answer = crate::socket::Answer {
            status,
            tag: None,
            retry_after,
            body: body.to_string(),
        };
        change::change_refused(&answer, &id(), false)
    };
    assert_eq!(
        said(409, "version-moved", serde_json::json!({}), None),
        "the running server answers 409: the words (rule version-moved). The records of zone \
         lab moved after this read them, and nothing of this run landed. Run it again, which \
         reads them again"
    );
    let line = serde_json::json!({"list": "turn_off", "index": 1, "excerpt": "x. IN A 192.0.2.7"});
    assert_eq!(
        said(422, "absent", line, None),
        "the running server answers 422: the words. It is line 2 of --off: x. IN A 192.0.2.7 \
         (rule absent). Nothing changed. Correct the line, then run it again"
    );
    let unknown = serde_json::json!({"list": "swap", "index": 0});
    assert!(said(422, "absent", unknown, None).contains("line 1 of swap list"),);
    assert!(
        said(422, "kind", serde_json::json!({}), None).ends_with("(rule kind). Nothing changed")
    );
    assert!(
        said(429, "over-quota", serde_json::json!({}), Some(30))
            .ends_with("Run it again in 30 seconds")
    );
}

/// A read that the server refuses ends the run before any change.
#[test]
fn a_zone_the_server_does_not_hold_is_not_changed() {
    let ran = go_with(
        |_| refusal("404 Not Found", "not-held", serde_json::json!({}), ""),
        |_| landed(),
    );
    assert!(ran.error().contains("404"), "{:?}", ran.result);
    assert!(ran.posts().is_empty());
}
