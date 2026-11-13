//! Tests of `tadoru zone import --merge` (11.01 task 26b): the arguments, the refusal with the
//! server stopped, the request of a run against a server on the socket, the words of a refusal at
//! a line of the file, and the report of the counts.

use super::*;
use crate::cli::zone_change as change;
use crate::cli::zone_merge as merge;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// No wait between tries.
const QUICK: change::Waits = change::Waits {
    floor: std::time::Duration::ZERO,
    cap: std::time::Duration::from_secs(10),
};

const FILE: &str = "$TTL 300\nwww IN A 192.0.2.10\nmail IN MX 10 mx.example.com.\n";

fn id() -> zone::ZoneId {
    zone::ZoneId::new("lab").unwrap()
}

fn answer(status: u16, body: &str) -> crate::socket::Answer {
    crate::socket::Answer {
        status,
        tag: None,
        retry_after: None,
        body: body.to_owned(),
    }
}

/// `--merge` takes no `--name` and no `--replace`, and `--replace-sets` goes with `--merge`
/// alone.
#[test]
fn the_arguments_of_a_merge_parse() {
    use clap::Parser as _;
    let parses = |words: &[&str]| {
        crate::Args::try_parse_from(
            ["tadoru", "zone", "import", "lab"]
                .into_iter()
                .chain(words.iter().copied()),
        )
        .is_ok()
    };
    assert!(parses(&["--merge", "lab.zone"]));
    assert!(parses(&["--merge", "--replace-sets", "lab.zone"]));
    assert!(parses(&["--merge", "-"]));
    assert!(!parses(&["--merge", "--name", "lab.test", "lab.zone"]));
    assert!(!parses(&["--merge", "--replace", "lab.zone"]));
    assert!(!parses(&["--replace-sets", "lab.zone"]), "no --merge");
    assert!(
        !parses(&["--replace", "--replace-sets", "lab.zone"]),
        "--replace-sets is no part of --replace"
    );
    assert!(
        !parses(&["lab.zone"]),
        "neither --name, --replace nor --merge"
    );
    assert!(!parses(&["--merge"]), "no file");
    // `--replace-sets` alone asks for `--merge`, not for `--name` (review ZC26-A-001).
    let error = crate::Args::try_parse_from([
        "tadoru",
        "zone",
        "import",
        "lab",
        "--replace-sets",
        "lab.zone",
    ])
    .unwrap_err()
    .to_string();
    assert!(error.contains("--merge"), "{error}");
    assert!(!error.contains("--name"), "{error}");
}

/// With no server, a merge is refused before it reads the file: the file here is not there, and
/// the refusal names the server, not the file.
#[test]
fn a_merge_with_the_server_stopped_is_refused_before_the_read() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such.zone");
    let said = merge::zone_merge(
        &fake_roots(dir.path()),
        "lab",
        false,
        &missing.to_string_lossy(),
    )
    .unwrap_err();
    assert!(said.starts_with("no server is answering on"), "{said}");
    assert!(said.contains("only the running server writes"), "{said}");
    assert!(said.contains("--replace"), "{said}");
    assert!(!said.contains("no-such.zone"), "{said}");
}

/// A file past 1 MiB is refused with the server running, before any request.
#[test]
fn a_file_past_the_bound_is_refused_before_any_request() {
    let dir = tempfile::tempdir().unwrap();
    let posts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&posts);
    let _seen = fake_server_of(dir.path(), move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        http("404 Not Found", "", "")
    });
    let large = dir.path().join("large.zone");
    let bound = usize::try_from(merge::MAX_MERGE_BYTES).unwrap();
    std::fs::write(&large, vec![b';'; bound + 1]).unwrap();
    let said = merge::zone_merge(
        &fake_roots(dir.path()),
        "lab",
        false,
        &large.to_string_lossy(),
    )
    .unwrap_err();
    assert!(said.contains("is more than 1048576 bytes"), "{said}");
    assert_eq!(posts.load(Ordering::SeqCst), 0);
    let exact = dir.path().join("exact.zone");
    std::fs::write(&exact, vec![b';'; bound]).unwrap();
    let said = merge::zone_merge(
        &fake_roots(dir.path()),
        "lab",
        false,
        &exact.to_string_lossy(),
    )
    .unwrap_err();
    assert!(!said.contains("bytes"), "a file at the bound goes: {said}");
    assert!(posts.load(Ordering::SeqCst) > 0);
}

/// A run reads the version, sends the text of the file to the merge route with that tag as
/// `If-Match`, `replace` as asked and a key of its own, and sends the same key, text and version
/// again after a 503. The counts come back, and the key is in none of the words.
#[test]
fn a_merge_goes_against_the_version_it_read_under_a_key() {
    for replace_sets in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let posts = AtomicUsize::new(0);
        let seen = fake_server_of(dir.path(), move |request| {
            if request.starts_with("GET ") {
                return http(
                    "200 OK",
                    "Content-Type: application/json\r\nETag: \"v1abc\"\r\n",
                    r#"{"zone":"lab","version":"v1abc","records":[],"next":1}"#,
                );
            }
            match posts.fetch_add(1, Ordering::SeqCst) {
                0 => http(
                    "503 Service Unavailable",
                    "Content-Type: application/problem+json\r\n",
                    r#"{"type":"/problems/unavailable","detail":"busy"}"#,
                ),
                _ => http(
                    "200 OK",
                    "Content-Type: application/json\r\nETag: \"v2def\"\r\n",
                    r#"{"command":"records:aa:bb","result":"applied","version":"v2def",
                        "serial":9,"added":2,"removed":1,"in_effect":0,"skipped":0}"#,
                ),
            }
        });
        let server = zone_server(&fake_roots(dir.path()), "import").unwrap();
        let mut notes = Vec::new();
        let lines = merge::run(
            &server,
            &id(),
            FILE,
            replace_sets,
            "lab.zone",
            QUICK,
            &mut |note| notes.push(note.to_owned()),
        )
        .unwrap();
        assert_eq!(
            lines,
            ["zone lab: 2 added, 1 removed, 0 in effect already, 0 skipped. The serial is 9"]
        );
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert!(requests[0].starts_with("GET http://localhost/api/zones/lab/records?limit=1 "));
        let route =
            format!("POST http://localhost/api/zones/lab/records/import?replace={replace_sets} ");
        let key = header_of(&requests[1], "idempotency-key").unwrap();
        assert!(key.starts_with("zone-merge-"), "{key}");
        for post in &requests[1..] {
            assert!(post.starts_with(&route), "{post}");
            assert_eq!(header_of(post, "if-match").as_deref(), Some("\"v1abc\""));
            assert_eq!(
                header_of(post, "idempotency-key").as_deref(),
                Some(&key[..])
            );
            assert_eq!(
                post.split_once("\r\n\r\n").map(|(_, body)| body),
                Some(FILE)
            );
        }
        let said = format!("{lines:?} {notes:?}");
        assert!(!said.contains(&key), "{said}");
        assert_eq!(notes.len(), 1, "{notes:?}");
    }
}

/// The report of the counts: an applied merge, and an unchanged one. An answer that does not read
/// in full is no success.
#[test]
fn the_counts_of_a_merge_are_read() {
    let unchanged = r#"{"result":"unchanged","serial":7,"added":0,"removed":0,"in_effect":5,
        "skipped":1}"#;
    assert_eq!(
        merge::merged(&answer(200, unchanged), &id(), "lab.zone").unwrap(),
        ["zone lab: every record of lab.zone is in effect already, 1 skipped. The serial stays 7"]
    );
    let applied = r#"{"result":"applied","serial":8,"added":1,"removed":0,"in_effect":5,
        "skipped":1}"#;
    assert_eq!(
        merge::merged(&answer(200, applied), &id(), "lab.zone").unwrap(),
        ["zone lab: 1 added, 0 removed, 5 in effect already, 1 skipped. The serial is 8"]
    );
    for bad in [
        applied.replace("applied", "partial"),
        applied.replace(r#""added":1,"#, ""),
        applied.replace(r#""serial":8"#, r#""serial":"8""#),
        String::from("not json"),
    ] {
        let error = merge::merged(&answer(200, &bad), &id(), "lab.zone").unwrap_err();
        assert!(
            error.contains("cannot say whether the merge landed"),
            "{error}"
        );
    }
}

/// A refusal at a record of the file names the line of the file and its excerpt, and one at a
/// line of a change still names its option.
#[test]
fn a_refusal_names_the_line_of_the_file() {
    let body = serde_json::json!({
        "type": "/problems/cname-beside-data", "detail": "the words", "rule": "cname-beside-data",
        "list": "file", "line": 3, "excerpt": "www IN CNAME web.example.com.",
    })
    .to_string();
    assert_eq!(
        change::refused(&answer(422, &body), &id(), false, Some("lab.zone")),
        "the running server answers 422: the words. It is line 3 of lab.zone: www IN CNAME \
         web.example.com. (rule cname-beside-data). Nothing changed. Correct the line, then run \
         it again"
    );
    let moved = r#"{"type":"/problems/version-moved","detail":"moved"}"#;
    assert!(
        change::refused(&answer(409, moved), &id(), false, Some("lab.zone"))
            .contains("nothing of this run landed")
    );
}

/// A merge from standard input names it as standard input in every line, the counts and a refusal
/// at a line of the file alike, and never as `-` (review ZC26-A-002).
#[test]
fn standard_input_is_named_as_such() {
    let dir = tempfile::tempdir().unwrap();
    let posts = AtomicUsize::new(0);
    let _seen = fake_server_of(dir.path(), move |request| {
        if request.starts_with("GET ") {
            return http(
                "200 OK",
                "Content-Type: application/json\r\nETag: \"v1abc\"\r\n",
                r#"{"zone":"lab","version":"v1abc","records":[],"next":1}"#,
            );
        }
        match posts.fetch_add(1, Ordering::SeqCst) {
            0 => http(
                "200 OK",
                "Content-Type: application/json\r\nETag: \"v1abc\"\r\n",
                r#"{"command":"records:aa:bb","result":"unchanged","version":"v1abc",
                    "serial":9,"added":0,"removed":0,"in_effect":2,"skipped":0}"#,
            ),
            _ => http(
                "422 Unprocessable Entity",
                "Content-Type: application/problem+json\r\n",
                r#"{"type":"/problems/aname","detail":"the words","rule":"aname",
                    "list":"file","line":3,"excerpt":"www IN ANAME lb.example.net."}"#,
            ),
        }
    });
    let server = zone_server(&fake_roots(dir.path()), "import").unwrap();
    let go = || merge::run(&server, &id(), FILE, false, "-", QUICK, &mut |_| {});
    let lines = go().unwrap();
    assert_eq!(
        lines,
        [
            "zone lab: every record of standard input is in effect already, 0 skipped. The serial stays 9"
        ]
    );
    let error = go().unwrap_err();
    assert!(
        error.contains("It is line 3 of standard input: www IN ANAME"),
        "{error}"
    );
    assert!(!format!("{lines:?} {error}").contains(" of -"), "{error}");
}
