use axum::http::{HeaderMap, HeaderValue};
use tadoru_core::Role;

use super::*;
use crate::zone_records::RecordList;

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
/// 1,024 octets, and a field that is no list of tags are each a `400`. A `*` beside another
/// element, empty or not, is no list of tags.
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
        (b"*,", "has to be * or a list of entity tags"),
        (b", *", "has to be * or a list of entity tags"),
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
        read: std::time::Instant::now(),
        id: String::from("acct-7"),
        name: String::from("alice"),
        role,
        rights: tadoru_core::rights::Rights::of_role(role),
        how,
        acting: tadoru_core::Acting::server(),
        proved: None,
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

/// A detail past 1,024 octets is cut at the last character boundary at or before octet 1,024, and a
/// shorter one stays whole.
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

/// The word that `list` writes in the JSON of a problem.
fn word(list: Option<RecordList>) -> Option<String> {
    list.map(|list| {
        serde_json::to_value(list)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    })
}

/// Every list of the route writes the word of the body that holds it, which `zone::EditList` names
/// too: the five lists of fingerprint `v3`.
#[test]
fn a_list_writes_the_word_of_its_body() {
    let lists = [
        (EditList::Add, "add"),
        (EditList::Remove, "remove"),
        (EditList::TurnOff, "turn_off"),
        (EditList::TurnOn, "turn_on"),
        (EditList::SetTtl, "set_ttl"),
        (EditList::Replace, "replace"),
        (EditList::Notes, "notes"),
    ];
    assert_eq!(lists.map(|(list, _)| list), EditList::ALL);
    for (list, literal) in lists {
        assert_eq!(word(Some(RecordList::of(list))).as_deref(), Some(literal));
        assert_eq!(list.label(), literal);
    }
    // Each word that the schema lists reads back to the list whose label it is.
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let listed = document["components"]["schemas"]["RecordList"]["enum"]
        .as_array()
        .unwrap()
        .clone();
    // The seven lists of a request, and `file` for a line of the zone file of a merge.
    assert_eq!(listed.len(), EditList::ALL.len() + 1);
    assert_eq!(word(Some(RecordList::File)).as_deref(), Some("file"));
    for written in listed {
        let written = written.as_str().unwrap();
        if written == "file" {
            continue;
        }
        let list = EditList::ALL
            .into_iter()
            .find(|list| list.label() == written)
            .unwrap_or_else(|| panic!("no list is {written}"));
        assert_eq!(word(Some(RecordList::of(list))).as_deref(), Some(written));
    }
}

/// A problem goes out as `application/problem+json` with its members and its `Retry-After`, and
/// leaves out the members it has none of.
#[test]
fn a_problem_goes_out_with_its_members() {
    let problem = RecordProblem::unreadable("the line holds no record")
        .with_line(EditList::Remove, 2, String::from("x"))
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
        read: std::time::Instant::now(),
        id: String::from("acct-7"),
        name: String::from("alice"),
        role: Role::Operator,
        rights: tadoru_core::rights::Rights::of_role(Role::Operator),
        how: auth::How::Token,
        acting: tadoru_core::Acting::server(),
        proved: None,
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
    let config::command::record_change::RecordWork::Lines(edit) = submission.change().work() else {
        panic!("a change of lines")
    };
    let lists = edit.lists();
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

/// A line or an item of another form is a `400` that names its list, its index and its text, and
/// the first in the order of the lists answers.
#[test]
fn a_line_of_another_form_names_its_line() {
    for (body, list, index, text, words) in [
        (
            r#"{"add": ["a.example.test. A 192.0.2.1", "b A 192.0.2.2"]}"#,
            "add",
            1,
            "b A 192.0.2.2",
            "absolute",
        ),
        (
            r#"{"remove": ["a.example.test. A 192.0.2.1 ; a note"], "set_ttl": [{"owner": "x", "type": "A", "ttl": 1}]}"#,
            "remove",
            0,
            "a.example.test. A 192.0.2.1 ; a note",
            "comment",
        ),
        (
            r#"{"set_ttl": [{"owner": "x.example.test.", "type": "FOO", "ttl": 60}]}"#,
            "set_ttl",
            0,
            "x.example.test. FOO 60",
            "is not a record type",
        ),
        (
            r#"{"set_ttl": [{"owner": "x.example.test.", "type": "A", "ttl": 2147483648}]}"#,
            "set_ttl",
            0,
            "x.example.test. A 2147483648",
            "is not a lifetime",
        ),
        (
            r#"{"set_ttl": [{"owner": "x", "type": "A", "ttl": 60}]}"#,
            "set_ttl",
            0,
            "x A 60",
            "absolute",
        ),
    ] {
        let problem = refused(body);
        assert_eq!(
            (problem.status, problem.rule.as_deref()),
            (400, None),
            "{body}"
        );
        assert_eq!(word(problem.list).as_deref(), Some(list), "{body}");
        assert_eq!(problem.index, Some(index), "{body}");
        assert_eq!(problem.excerpt.as_deref(), Some(text), "{body}");
        assert!(problem.detail.contains(words), "{body}: {}", problem.detail);
    }
}

/// The excerpt of a long line is cut at the last character boundary at or before octet 200, and a
/// line with a NUL is quoted with it, which the JSON of the answer escapes.
#[test]
fn the_excerpt_of_a_line_is_cut_and_escaped() {
    let long = format!("www TXT \"{}\"", "é".repeat(150));
    let problem = refused(&serde_json::json!({ "add": [long] }).to_string());
    let excerpt = problem.excerpt.clone().unwrap();
    assert_eq!(excerpt.len(), 199, "9 octets and 95 characters of two");
    assert!(long.starts_with(&excerpt));
    let nul = "n.example.test. TXT \"a\u{0}b\"";
    let problem = refused(&serde_json::json!({ "add": [nul] }).to_string());
    assert_eq!(
        (problem.status, problem.excerpt.as_deref()),
        (400, Some(nul))
    );
    assert!(
        serde_json::to_string(&problem)
            .unwrap()
            .contains(r"a\u0000b")
    );
}

/// A `set_ttl` item of 100 KiB of text, which the JSON reader quotes in its error, is a `400` whose
/// detail is 1,024 octets at most.
#[test]
fn a_long_string_of_the_wrong_type_keeps_the_detail_short() {
    let text = "x".repeat(100 * 1024);
    let problem = refused(&serde_json::json!({ "set_ttl": [text] }).to_string());
    assert_eq!(problem.status, 400);
    assert!(problem.detail.len() <= 1024, "{}", problem.detail.len());
    assert!(
        problem.detail.contains("xxx"),
        "the detail quotes the start"
    );
}

/// More than 1,000 lines and items together are a `413`, in one list or across lists, and a list
/// of many more is bounded as it reads.
#[test]
fn more_than_1000_lines_are_too_many() {
    let line = |at: usize| format!("h{at}.example.test. A 192.0.2.1");
    let in_one: Vec<String> = (0..1001).map(line).collect();
    let across = serde_json::json!({
        "add": (0..600).map(line).collect::<Vec<_>>(),
        "remove": (600..1001).map(line).collect::<Vec<_>>(),
    });
    for body in [
        serde_json::json!({ "add": in_one }).to_string(),
        across.to_string(),
        serde_json::json!({ "add": vec!["x"; 50_000] }).to_string(),
    ] {
        let problem = refused(&body);
        assert_eq!(
            (problem.status, problem.kind.as_str()),
            (413, "/problems/too-many-lines")
        );
    }
    let at_most: Vec<String> = (0..1000).map(line).collect();
    assert!(sent(&serde_json::json!({ "add": at_most }).to_string()).is_ok());
}

/// An ANAME line, an ANAME `set_ttl` item and a line of a type that a signer makes are a `422`
/// with their rule and their line, after every line reads, so a line of another form answers
/// first. The rules of the request alone are `422` too, with the line that `zone::Edit::new` names.
#[test]
fn a_line_that_no_change_takes_is_its_rule() {
    for (body, rule, list, index) in [
        (
            r#"{"turn_on": ["x.example.test. ANAME lb.example.net."]}"#,
            "aname",
            "turn_on",
            0,
        ),
        (
            r#"{"set_ttl": [{"owner": "x.example.test.", "type": "aname", "ttl": 60}]}"#,
            "aname",
            "set_ttl",
            0,
        ),
        (
            r#"{"add": ["a.example.test. A 192.0.2.1", "x.example.test. TYPE46 \\# 0"]}"#,
            "signer-type",
            "add",
            1,
        ),
        (
            r#"{"add": ["a.example.test. A 192.0.2.1", "a.example.test. A 192.0.2.1"]}"#,
            "named-twice",
            "add",
            1,
        ),
        (
            r#"{"add": ["example.test. SOA ns.example.test. h.example.test. 1 2 3 4 5"]}"#,
            "soa",
            "add",
            0,
        ),
    ] {
        let problem = refused(body);
        assert_eq!(
            (
                problem.status,
                problem.rule.as_deref(),
                problem.kind.clone()
            ),
            (422, Some(rule), format!("/problems/{rule}")),
            "{body}"
        );
        assert_eq!(
            (word(problem.list).as_deref(), problem.index),
            (Some(list), Some(index)),
            "{body}"
        );
        assert_eq!(Some(problem.title.as_str()), title(rule), "{body}");
    }
    let first = refused(
        r#"{"add": ["x.example.test. ANAME lb.example.net."], "set_ttl": [{"owner": "x", "type": "A", "ttl": 1}]}"#,
    );
    assert_eq!(
        (first.status, word(first.list).as_deref()),
        (400, Some("set_ttl"))
    );
}

/// No body and no header makes the reader panic, and each refusal is one of the closed set of
/// statuses and types: thousands of mutations of a request with lines of every kind, each with its
/// key, its type and its `If-Match` missing, sent twice, or of octets of any kind.
#[test]
fn no_body_or_header_makes_the_reader_panic() {
    let closed = [
        "/problems/bad-request",
        "/problems/unreadable-body",
        "/problems/wrong-content-type",
        "/problems/too-many-lines",
        "/problems/named-twice",
        "/problems/two-lifetimes",
        "/problems/soa",
        "/problems/aname",
        "/problems/signer-type",
        "/problems/replaces-itself",
        "/problems/comment-form",
        "/problems/expiry-time",
    ];
    let body = br#"{"add": ["w.example.test. 300 IN A 192.0.2.1", "c.example.test. CNAME t.example.test."], "remove": ["o.example.test. MX 10 m.example.test."], "turn_off": ["x.example.test. TXT \"a;b\""], "turn_on": ["y.example.test. ANAME z.example.net."], "set_ttl": [{"owner": "w.example.test.", "type": "A", "ttl": 60}], "replace": [{"owner": "w.example.test.", "type": "A"}], "notes": [{"record": "w.example.test. IN A 192.0.2.1", "comment": "the w", "expires_at": 1796083200}, {"record": "c.example.test. CNAME t.example.test.", "comment": null}]}"#.to_vec();
    let alphabet: &[u8] = b"\"\\[]{},:; ()@$.\x00\xc3\xa9aA0 \t\n";
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(seed >> 33).unwrap()
    };
    for _ in 0..20_000 {
        let mut bytes = body.clone();
        for _ in 0..(1 + next() % 3) {
            let at = next() % bytes.len();
            let with = alphabet[next() % alphabet.len()];
            match next() % 3 {
                0 => bytes[at] = with,
                1 => bytes.insert(at, with),
                _ => {
                    bytes.remove(at);
                }
            }
        }
        // Each of the three headers is missing, sent once or twice, or holds octets of the
        // alphabet, octets outside visible ASCII among them.
        let mut sent = HeaderMap::new();
        for (name, usual) in [
            (
                header::HeaderName::from_static("idempotency-key"),
                &b"k1"[..],
            ),
            (header::CONTENT_TYPE, &b"application/json"[..]),
            (header::IF_MATCH, &b"*"[..]),
        ] {
            let lines = match next() % 6 {
                0 => vec![],
                1 => vec![usual.to_vec(), usual.to_vec()],
                2 | 3 => vec![usual.to_vec()],
                _ => vec![
                    (0..next() % 8)
                        .map(|_| alphabet[next() % alphabet.len()])
                        .collect(),
                ],
            };
            for line in lines {
                if let Ok(value) = HeaderValue::from_bytes(&line) {
                    sent.append(name.clone(), value);
                }
            }
        }
        let zone = zone::ZoneId::new("example-test").unwrap();
        if let Err(problem) = read(zone, &sent, &bytes, &operator()) {
            assert!(
                [400, 413, 415, 422].contains(&problem.status),
                "{problem:?}"
            );
            assert!(closed.contains(&problem.kind.as_str()), "{problem:?}");
        }
    }
}

/// `replace` and `notes` read into their lists: the owner and the type of a replace item, and the
/// record of a note with its lifetime dropped, and for each field of a note absent as a keep,
/// `null` as a clear and a value as a set.
#[test]
fn replace_and_notes_read_into_their_lists() {
    let submission = sent(
        r#"{"add": ["www.example.test. 300 IN A 192.0.2.10"],
            "replace": [{"owner": "WWW.example.test.", "type": "a"}],
            "notes": [{"record": "www.example.test. 300 IN A 192.0.2.10", "comment": "the web"},
                      {"record": "old.example.test. IN A 192.0.2.9", "comment": null,
                       "expires_at": 1796083200},
                      {"record": "api.example.test. A 192.0.2.11", "expires_at": null}]}"#,
    )
    .unwrap();
    let config::command::record_change::RecordWork::Lines(edit) = submission.change().work() else {
        panic!("a change of lines")
    };
    let lists = edit.lists();
    assert_eq!(lists.replace.len(), 1);
    assert_eq!(lists.replace[0].rtype, RecordType::A);
    assert_eq!(lists.replace[0].owner.to_string(), "WWW.example.test.");
    let fields: Vec<(zone::NoteField<String>, zone::NoteField<u64>)> = lists
        .notes
        .iter()
        .map(|note| (note.comment.clone(), note.expires_at.clone()))
        .collect();
    assert_eq!(
        fields,
        [
            (
                zone::NoteField::Set(String::from("the web")),
                zone::NoteField::Keep
            ),
            (zone::NoteField::Clear, zone::NoteField::Set(1_796_083_200)),
            (zone::NoteField::Keep, zone::NoteField::Clear),
        ]
    );
}

/// The fingerprint of a note is the same with and without the lifetime on its record, and a body
/// that leaves `replace` and `notes` out has the fingerprint of one that sends them empty: the
/// fingerprint `v3` of a request of today.
#[test]
fn a_note_names_its_record_by_its_identity() {
    let print = |body: &str| sent(body).unwrap().change().fingerprint();
    assert_eq!(
        print(
            r#"{"notes": [{"record": "www.example.test. 300 IN A 192.0.2.10", "comment": "a"}]}"#
        ),
        print(r#"{"notes": [{"record": "www.example.test. IN A 192.0.2.10", "comment": "a"}]}"#),
    );
    let today = r#"{"add": ["www.example.test. 300 IN A 192.0.2.10"]}"#;
    assert_eq!(
        print(today),
        print(r#"{"add": ["www.example.test. 300 IN A 192.0.2.10"], "replace": [], "notes": []}"#),
    );
    assert_ne!(
        print(today),
        print(
            r#"{"add": ["www.example.test. 300 IN A 192.0.2.10"], "notes": [{"record": "www.example.test. IN A 192.0.2.10"}]}"#
        ),
        "a note of no field is still a line of v4"
    );
}

/// An item of `replace` or `notes` of another form is a `400` at its list and its index, with an
/// excerpt that quotes the owner and the type, or the record, and never the comment. Such an item
/// answers before an ANAME that came earlier, as a line of another form does.
#[test]
fn an_item_of_another_form_names_its_index() {
    for (body, list, index, text, words) in [
        (
            r#"{"notes": [{"record": "a.example.test. A 192.0.2.1"}, {"record": "b.example.test. A 192.0.2.2", "comment": 7}]}"#,
            "notes",
            1,
            "b.example.test. A 192.0.2.2",
            "invalid type",
        ),
        (
            r#"{"notes": [{"record": "a.example.test. A 192.0.2.1"}, {"record": "b.example.test. A 192.0.2.2", "expires_at": "soon"}]}"#,
            "notes",
            1,
            "b.example.test. A 192.0.2.2",
            "invalid type",
        ),
        (
            r#"{"notes": [{"record": "a.example.test. A 192.0.2.1"}, {"record": "b.example.test. A 192.0.2.2", "expires_at": -1}]}"#,
            "notes",
            1,
            "b.example.test. A 192.0.2.2",
            "invalid value",
        ),
        (
            r#"{"notes": [{"record": "a.example.test. A 192.0.2.1"}, {"record": "b.example.test. A 192.0.2.2", "comment": "a secret", "colour": 1}]}"#,
            "notes",
            1,
            "b.example.test. A 192.0.2.2",
            "unknown field",
        ),
        (
            r#"{"notes": [{"record": "x.example.test. ANAME lb.example.net."}, {"record": "b A 192.0.2.2", "comment": "a secret"}]}"#,
            "notes",
            1,
            "b A 192.0.2.2",
            "absolute",
        ),
        (
            r#"{"replace": [{"owner": "a.example.test.", "type": "A"}, {"owner": "b.example.test.", "type": "FOO"}]}"#,
            "replace",
            1,
            "b.example.test. FOO",
            "is not a record type",
        ),
        (
            r#"{"replace": [{"owner": "a.example.test.", "type": "A"}, {"owner": "b", "type": "A"}]}"#,
            "replace",
            1,
            "b A",
            "absolute",
        ),
        (
            r#"{"replace": [{"owner": "a.example.test.", "type": "A"}, {"owner": "b.example.test."}]}"#,
            "replace",
            1,
            "b.example.test.",
            "missing field",
        ),
        // A key sent twice is refused, as in every other object of the body, and never read as the
        // last of the two.
        (
            r#"{"notes": [{"record": "a.example.test. A 192.0.2.1"}, {"record": "b.example.test. A 192.0.2.2", "comment": "one", "comment": "two"}]}"#,
            "notes",
            1,
            "b.example.test. A 192.0.2.2",
            "duplicate field `comment`",
        ),
        (
            r#"{"replace": [{"owner": "a.example.test.", "type": "A"}, {"owner": "b.example.test.", "type": "A", "type": "AAAA"}]}"#,
            "replace",
            1,
            "b.example.test. A",
            "duplicate field `type`",
        ),
        (
            r#"{"notes": [{"record": "a.example.test. A 192.0.2.1", "record": "b.example.test. A 192.0.2.2"}]}"#,
            "notes",
            0,
            "a.example.test. A 192.0.2.1",
            "duplicate field `record`",
        ),
        (
            r#"{"replace": ["a.example.test. A"]}"#,
            "replace",
            0,
            "",
            "invalid type",
        ),
    ] {
        let problem = refused(body);
        assert_eq!(
            (problem.status, problem.rule.as_deref()),
            (400, None),
            "{body}"
        );
        assert_eq!(word(problem.list).as_deref(), Some(list), "{body}");
        assert_eq!(problem.index, Some(index), "{body}");
        assert_eq!(problem.excerpt.as_deref(), Some(text), "{body}");
        assert!(problem.detail.contains(words), "{body}: {}", problem.detail);
        assert!(
            !serde_json::to_string(&problem).unwrap().contains("secret"),
            "{body}"
        );
    }
}

/// A replace item of the type ANAME, a note of an ANAME record and a note of a type that a signer
/// makes are a `422` with their rule at their index. The rules of the request alone hold in the two
/// lists too: `soa`, `signer-type`, `named-twice`, `comment-form` and an expiry time past the range
/// of a mark, `expiry-time`, with the title written out.
#[test]
fn an_item_that_no_change_takes_is_its_rule() {
    for (body, rule, list, index) in [
        (
            r#"{"replace": [{"owner": "a.example.test.", "type": "A"}, {"owner": "x.example.test.", "type": "ANAME"}]}"#,
            "aname",
            "replace",
            1,
        ),
        (
            r#"{"notes": [{"record": "x.example.test. ANAME lb.example.net."}]}"#,
            "aname",
            "notes",
            0,
        ),
        (
            r#"{"notes": [{"record": "x.example.test. TYPE46 \\# 0"}]}"#,
            "signer-type",
            "notes",
            0,
        ),
        (
            r#"{"replace": [{"owner": "example.test.", "type": "SOA"}]}"#,
            "soa",
            "replace",
            0,
        ),
        (
            r#"{"replace": [{"owner": "x.example.test.", "type": "RRSIG"}]}"#,
            "signer-type",
            "replace",
            0,
        ),
        (
            r#"{"replace": [{"owner": "x.example.test.", "type": "A"}, {"owner": "X.example.test.", "type": "a"}]}"#,
            "named-twice",
            "replace",
            1,
        ),
        (
            r#"{"notes": [{"record": "a.example.test. A 192.0.2.1", "comment": " padded"}]}"#,
            "comment-form",
            "notes",
            0,
        ),
        (
            r#"{"notes": [{"record": "a.example.test. A 192.0.2.1", "expires_at": 253402300800}]}"#,
            "expiry-time",
            "notes",
            0,
        ),
    ] {
        let problem = refused(body);
        assert_eq!(
            (
                problem.status,
                problem.rule.as_deref(),
                problem.kind.clone()
            ),
            (422, Some(rule), format!("/problems/{rule}")),
            "{body}"
        );
        assert_eq!(
            (word(problem.list).as_deref(), problem.index),
            (Some(list), Some(index)),
            "{body}"
        );
        assert_eq!(Some(problem.title.as_str()), title(rule), "{body}");
    }
    let time = refused(
        r#"{"notes": [{"record": "a.example.test. A 192.0.2.1", "expires_at": 253402300800}]}"#,
    );
    assert_eq!(time.title, "The expiry time is outside the allowed range");
    assert_eq!(
        time.excerpt.as_deref(),
        Some("a.example.test. IN A 192.0.2.1 comment=keep expires_at=253402300800")
    );
    // A note that no change takes quotes the record as sent with the states of its fields, as every
    // other `422` of a note does, and never its comment.
    for (body, expected) in [
        (
            r#"{"notes": [{"record": "x.example.test. ANAME lb.example.net.", "comment": "a secret"}]}"#,
            "x.example.test. ANAME lb.example.net. comment=set expires_at=keep",
        ),
        (
            r#"{"notes": [{"record": "x.example.test. TYPE46 \\# 0", "comment": null, "expires_at": 7}]}"#,
            "x.example.test. TYPE46 \\# 0 comment=clear expires_at=7",
        ),
    ] {
        let problem = refused(body);
        assert_eq!(problem.excerpt.as_deref(), Some(expected), "{body}");
        assert!(!serde_json::to_string(&problem).unwrap().contains("secret"));
    }
}

/// The 1,000 lines and items count all seven lists: 1,000 across them read, and one more is a
/// `413`.
#[test]
fn the_items_of_replace_and_notes_count_toward_1000() {
    let line = |at: usize| format!("h{at}.example.test. A 192.0.2.1");
    let body = |notes: usize| {
        serde_json::json!({
            "add": (0..400).map(line).collect::<Vec<_>>(),
            "replace": (0..300).map(|at| serde_json::json!({"owner": format!("r{at}.example.test."), "type": "A"})).collect::<Vec<_>>(),
            "notes": (0..notes).map(|at| serde_json::json!({"record": line(at), "comment": "n"})).collect::<Vec<_>>(),
        })
        .to_string()
    };
    assert!(sent(&body(300)).is_ok());
    let problem = refused(&body(301));
    assert_eq!(
        (problem.status, problem.kind.as_str()),
        (413, "/problems/too-many-lines")
    );
    // A request of notes alone is counted and named by the same words.
    let notes = serde_json::json!({
        "notes": (0..1001).map(|at| serde_json::json!({"record": line(at)})).collect::<Vec<_>>(),
    });
    let problem = refused(&notes.to_string());
    assert_eq!(problem.status, 413);
    assert_eq!(
        problem.detail,
        "the request holds 1001 lines and items of all seven lists or more, and a request holds \
         1000 at most. Send the change in more requests"
    );
}
