//! Tests of the reader of JSON that copies nothing: the answers as the routes write them, and each
//! answer that it refuses before any value is read.

use super::*;

/// An answer as the routes write it reads into slices of it, with each escape left in.
/// Break: a string with its escape decoded.
#[test]
fn an_answer_reads_as_slices() {
    let body = br#" {"keys":[{"name":"a\\\"b","n":-1.5e+3,"t":true,"used_by":[]}],"fault":null} "#;
    let answer = object(body).unwrap();
    let keys = answer.member("keys").unwrap().array().unwrap();
    assert_eq!(keys[0].member("name"), Some(&Json::String(r#"a\\\"b"#)));
    assert_eq!(keys[0].member("n"), Some(&Json::Scalar("-1.5e+3")));
    assert_eq!(keys[0].member("t"), Some(&Json::Scalar("true")));
    assert_eq!(keys[0].member("used_by"), Some(&Json::Array(Vec::new())));
    assert_eq!(answer.member("fault"), Some(&Json::Scalar("null")));
    assert_eq!(answer.member("other"), None);
    assert_eq!(object(b"{}"), Some(Json::Object(Vec::new())));
}

/// An escape is refused in every string that is not the value of a member: a member name, with
/// or without a colon after it, and an element of an array. In a value, only `\\` and `\"` pass.
/// Breaks: `string` that takes an escape in a member name; one that takes any escape.
#[test]
fn an_escape_outside_a_member_value_is_refused() {
    let secret = "c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3I=";
    assert!(object(format!(r#"{{"keys":[],"fault":null,"{secret}":1}}"#).as_bytes()).is_some());
    for body in [
        format!(r#"{{"keys":[],"fault":null,"{secret}\\":1}}"#),
        format!(r#"{{"keys":[],"fault":null,"{secret}\"x":1}}"#),
        format!(r#"{{"keys":[],"fault":null,"{secret}\\"x}}"#),
        format!(r#"{{"keys":[],"fault":null,"{secret}\\"}}"#),
        String::from("{\"keys\":[],\"fault\":null,\"a\\\\\" \n\t\r :1}"),
        String::from(r#"{"keys":["a\\b"],"fault":null}"#),
        String::from(r#"{"keys":[["a\"b"]],"fault":null}"#),
        String::from(r#"{"a":"\n"}"#),
        String::from(r#"{"a":"\u0041"}"#),
        String::from(r#"{"a":"\/"}"#),
        String::from(r#"{"a":"\"}"#),
        String::from("{\"a\":\"\u{1}\"}"),
    ] {
        assert_eq!(object(body.as_bytes()), None, "{body}");
    }
    assert!(object(br#"{"a":"\\ and \""}"#).is_some());
}

/// Each answer that is not one object by RFC 8259 is refused: another value at the top, text
/// after it, a member twice, a number out of the grammar, a value that nests too deep, too many
/// values, bytes that are not UTF-8. Breaks: a member twice taken; the depth not counted.
#[test]
fn an_answer_that_is_not_one_object_is_refused() {
    let deep = format!("{{\"a\":{}1{}}}", "[".repeat(7), "]".repeat(7));
    let shallow = format!("{{\"a\":{}1{}}}", "[".repeat(6), "]".repeat(6));
    assert!(object(shallow.as_bytes()).is_some());
    // The object and the array are two values, so `fewer` holds `VALUES` values, and `many` two
    // more.
    let many = format!("{{\"a\":[{}]}}", vec!["1"; super::VALUES].join(","));
    let fewer = format!("{{\"a\":[{}]}}", vec!["1"; super::VALUES - 2].join(","));
    assert!(object(fewer.as_bytes()).is_some());
    for body in [
        String::from(r#""c2VjcmV0""#),
        String::from("[1]"),
        String::from("1"),
        String::from(r#"{"a":1} x"#),
        String::from(r#"{"a":1}{}"#),
        String::from(r#"{"a":1,"a":2}"#),
        String::from(r#"{"a":01}"#),
        String::from(r#"{"a":1.}"#),
        String::from(r#"{"a":+1}"#),
        String::from(r#"{"a":1e}"#),
        String::from(r#"{"a":nul}"#),
        String::from(r#"{"a":1,}"#),
        String::from(r#"{"a":[1,]}"#),
        String::from(r#"{"a" 1}"#),
        String::from(r#"{a:1}"#),
        String::from(r#"{"a":"b}"#),
        String::from("{"),
        String::new(),
        deep,
        many,
    ] {
        assert_eq!(object(body.as_bytes()), None, "{body}");
    }
    assert_eq!(object(b"{\"a\":\"\xff\"}"), None);
}

/// An object takes at most 64 members, so one of many members is refused at once, before the
/// check of a member twice takes its time over them. Break: no cap on the members.
#[test]
fn an_object_of_many_members_is_refused_at_once() {
    let members = |count: usize| {
        let listed = (0..count)
            .map(|index| format!(r#""m{index}":1"#))
            .collect::<Vec<_>>()
            .join(",");
        format!("{{{listed}}}")
    };
    assert!(object(members(64).as_bytes()).is_some());
    assert_eq!(object(members(65).as_bytes()), None);
    let many = members(99_990);
    let began = std::time::Instant::now();
    assert_eq!(object(many.as_bytes()), None);
    assert!(
        began.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    // Many members spread over objects of 64 still read, within the count of values.
    let spread = format!("{{\"a\":[{}]}}", vec![members(64); 1_000].join(","));
    assert!(object(spread.as_bytes()).is_some());
}
