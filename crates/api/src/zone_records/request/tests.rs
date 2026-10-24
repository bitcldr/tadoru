use axum::http::{HeaderMap, HeaderValue};

use super::*;

fn headers(lines: &[(&str, &[u8])]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in lines {
        headers.append(
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(value).unwrap(),
        );
    }
    headers
}

fn refused_400(problem: RecordProblem, words: &str) {
    assert_eq!(
        (problem.status, problem.kind.as_str()),
        (400, "/problems/bad-request")
    );
    assert!(problem.detail.contains(words), "{}", problem.detail);
    assert_eq!(problem.rule, None);
}

/// A request needs one `Idempotency-Key` of 1 to 255 octets of visible ASCII, taken as sent:
/// no key, two keys, an octet outside visible ASCII and 256 octets are each a `400` that quotes no
/// key.
#[test]
fn a_key_is_one_field_line_of_1_to_255_octets() {
    for sent in ["k", "\"quoted\"", "with a space", &"k".repeat(255)] {
        let key = key_of(&headers(&[("idempotency-key", sent.as_bytes())])).unwrap();
        assert_eq!(key.as_str(), sent);
    }
    let long = "k".repeat(256);
    for (lines, words) in [
        (vec![], "needs an Idempotency-Key"),
        (
            vec![("idempotency-key", &b"a"[..]), ("idempotency-key", b"b")],
            "more than one",
        ),
        (
            vec![("idempotency-key", &b"k\x80"[..])],
            "outside visible ASCII",
        ),
        (
            vec![("idempotency-key", long.as_bytes())],
            "holds 256 octets",
        ),
    ] {
        let problem = key_of(&headers(&lines)).expect_err(words);
        assert!(!problem.detail.contains("kkkk"), "the key is not quoted");
        refused_400(problem, words);
    }
}

/// `If-Match` is optional. `*` holds for whatever is current, an empty field is the empty list,
/// and a list of tags over two field lines reads. An octet outside visible ASCII, a joined form past
/// 1,024 octets, and a field that is no list of tags are each a `400`.
#[test]
fn if_match_reads_as_a_list_of_tags() {
    let version = "0f".repeat(16);
    let tag = format!("\"{version}\"");
    assert_eq!(precondition_of(&HeaderMap::new()).unwrap(), None);
    let any = precondition_of(&headers(&[("if-match", b"*")]))
        .unwrap()
        .unwrap();
    assert!(any.is_any());
    let empty = precondition_of(&headers(&[("if-match", b"")]))
        .unwrap()
        .unwrap();
    assert!(empty.is_empty_list() && !empty.holds(&version));
    assert_eq!(empty.as_str(), ",");
    let two = headers(&[("if-match", b"\"other\""), ("if-match", tag.as_bytes())]);
    let listed = precondition_of(&two).unwrap().unwrap();
    assert!(listed.holds(&version));
    let long = format!("\"{}\"", "a".repeat(1023));
    for (value, words) in [
        (&b"\"\xc3\xa9\""[..], "outside visible ASCII"),
        (long.as_bytes(), "holds 1025 octets"),
        (b"\"a\" \"b\"", "has to be * or a list of entity tags"),
        (b"*, \"a\"", "has to be * or a list of entity tags"),
    ] {
        refused_400(
            precondition_of(&headers(&[("if-match", value)])).expect_err(words),
            words,
        );
    }
}

/// A caller of the socket and an admin count against their own quotas alone, and an operator
/// against the zone and the server too. The caller id is the account id, or the uid of the peer.
#[test]
fn the_scope_and_the_id_of_a_caller() {
    let caller = |role, how| auth::Caller {
        id: String::from("acct-7"),
        name: String::from("alice"),
        role,
        how,
    };
    for (role, how, scope) in [
        (Role::Operator, auth::How::Token, QuotaScope::Shared),
        (Role::Operator, auth::How::Session, QuotaScope::Shared),
        (Role::Admin, auth::How::Token, QuotaScope::CallerOnly),
        (Role::Admin, auth::How::Session, QuotaScope::CallerOnly),
        (Role::Operator, auth::How::Local, QuotaScope::CallerOnly),
    ] {
        assert_eq!(scope_of(&caller(role, how)), scope, "{role:?} {how:?}");
    }
    let id = caller_of(&caller(Role::Operator, auth::How::Token)).unwrap();
    assert_eq!(id.as_str(), "acct-7");
    let no_id = auth::Caller {
        id: String::new(),
        ..caller(Role::Operator, auth::How::Token)
    };
    assert_eq!(caller_of(&no_id).unwrap_err().status, 500);
}

/// A detail past 1,024 octets is cut at the last character boundary at or before octet 1,024, and
/// a shorter one stays whole (review of task 10, R10BA-006).
#[test]
fn a_long_detail_is_cut_on_a_character_boundary() {
    // One octet, then characters of two octets: octet 1,024 falls inside a character.
    let long = format!("a{}", "\u{e9}".repeat(1000));
    let cut = RecordProblem::bad_request(long.clone()).detail;
    assert_eq!(cut.len(), 1023);
    assert!(long.starts_with(&cut));
    let even = "b".repeat(1500);
    assert_eq!(RecordProblem::bad_request(even).detail.len(), 1024);
    let short = "\u{e9}".repeat(512);
    assert_eq!(RecordProblem::bad_request(short.clone()).detail, short);
}

/// A problem goes out as `application/problem+json` with its members and its `Retry-After`, and
/// leaves out the members it has none of.
#[test]
fn a_problem_goes_out_with_its_members() {
    let problem = RecordProblem::unreadable("the line holds no record")
        .with_line("remove", 2, String::from("x"))
        .with_rule();
    assert_eq!(problem.rule.as_deref(), Some("unreadable-body"));
    let answer = axum::response::IntoResponse::into_response(RecordProblem {
        retry_after: Some(60),
        ..problem
    });
    assert_eq!(answer.status(), 400);
    assert_eq!(
        answer.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    assert_eq!(answer.headers().get(header::RETRY_AFTER).unwrap(), "60");
    let bare = serde_json::to_value(RecordProblem::bad_request("no")).unwrap();
    assert_eq!(
        bare,
        serde_json::json!({"type": "/problems/bad-request", "title": "The request cannot be read",
            "status": 400, "detail": "no"})
    );
}

fn operator() -> auth::Caller {
    auth::Caller {
        id: String::from("acct-7"),
        name: String::from("alice"),
        role: Role::Operator,
        how: auth::How::Token,
    }
}

/// The headers of a JSON request with the key `k1`.
fn json() -> HeaderMap {
    headers(&[
        ("idempotency-key", b"k1"),
        ("content-type", b"application/json"),
    ])
}

fn sent(body: &str) -> Result<RecordSubmission, RecordProblem> {
    read(
        zone::ZoneId::new("example-test").unwrap(),
        &json(),
        body.as_bytes(),
        &operator(),
    )
}

fn refused(body: &str) -> RecordProblem {
    sent(body).expect_err(body)
}

/// A request of each list reads into its submission: the zone, the lines in the order sent with
/// their text, the lifetime of an add where it states one, the audit name and the scope.
#[test]
fn a_request_reads_into_its_submission() {
    let submission = sent(
        r#"{"add": ["www.example.test. 300 IN A 192.0.2.10", "api.example.test. A 192.0.2.11"],
            "remove": ["old.example.test. IN A 192.0.2.9"], "turn_off": [],
            "turn_on": ["t.example.test. A 192.0.2.7"],
            "set_ttl": [{"owner": "api.example.test.", "type": "a", "ttl": 600}]}"#,
    )
    .unwrap();
    let lists = submission.change().edit().lists();
    assert_eq!(submission.change().zone().as_str(), "example-test");
    assert_eq!(
        lists
            .add
            .iter()
            .map(|sent| sent.item.lifetime)
            .collect::<Vec<_>>(),
        [Ttl::new(300), None]
    );
    assert_eq!(lists.add[1].text, "api.example.test. A 192.0.2.11");
    assert_eq!(
        (
            lists.remove.len(),
            lists.turn_off.len(),
            lists.turn_on.len()
        ),
        (1, 0, 1)
    );
    assert_eq!(lists.set_ttl[0].rtype, RecordType::A);
    assert_eq!(lists.set_ttl[0].ttl, Ttl::new(600).unwrap());
    assert_eq!(submission.user(), "alice");
    assert_eq!(submission.scope(), QuotaScope::Shared);
}

/// A body of another form is refused before its lines: a type that is not JSON is a `415`, and
/// JSON that does not read, an unknown field, `null` for a list and no line at all are each a
/// `400`. So is a `set_ttl` item with no lifetime or one past its bound.
#[test]
fn each_body_of_another_form_is_refused() {
    let typed = |kind: Option<&[u8]>| {
        let mut lines: Vec<(&str, &[u8])> = vec![("idempotency-key", b"k1")];
        if let Some(kind) = kind {
            lines.push(("content-type", kind));
        }
        read(
            zone::ZoneId::new("example-test").unwrap(),
            &headers(&lines),
            br#"{"add": ["a.example.test. A 192.0.2.1"]}"#,
            &operator(),
        )
        .unwrap_err()
    };
    for kind in [None, Some(&b"text/plain"[..])] {
        assert_eq!(typed(kind).status, 415);
    }
    for (body, words) in [
        ("not json", "expected"),
        (r#"{"other": []}"#, "unknown field"),
        (r#"{"add": null}"#, "invalid type"),
        (r#"{"add": "a.example.test. A 192.0.2.1"}"#, "invalid type"),
        ("{}", "names no line"),
        (
            r#"{"set_ttl": [{"owner": "a.example.test.", "type": "A"}]}"#,
            "missing field",
        ),
        (
            r#"{"set_ttl": [{"owner": "a.", "type": "A", "ttl": 1.5}]}"#,
            "invalid type",
        ),
        (
            r#"{"set_ttl": [{"owner": "a.", "type": "A", "ttl": -1}]}"#,
            "invalid value",
        ),
    ] {
        let problem = refused(body);
        assert_eq!(
            (problem.status, problem.kind.as_str()),
            (400, "/problems/unreadable-body"),
            "{body}"
        );
        assert!(problem.detail.contains(words), "{body}: {}", problem.detail);
        assert_eq!(problem.list, None, "{body}");
    }
}
