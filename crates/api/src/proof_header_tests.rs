use super::*;

fn encoded(json: &str) -> String {
    URL_SAFE_NO_PAD.encode(json)
}

fn headers(values: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("cookie", HeaderValue::from_static("a=b"));
    for value in values {
        headers.append(NAME, HeaderValue::from_str(value).unwrap());
    }
    headers
}

/// Every value goes, also where the route refuses the header, and nothing else goes. Break: the header is read
/// and not taken out.
#[test]
fn the_header_leaves_the_request() {
    let good = encoded(r#"{"password":"hunter2-words"}"#);
    let good = good.as_str();
    for values in [&[][..], &[good], &[good, "other"], &["no base64!"]] {
        for takes in [false, true] {
            let mut headers = headers(values);
            let _ = take_out(&mut headers).read(takes);
            assert!(!headers.contains_key(NAME), "{values:?}");
            assert_eq!(headers.len(), 1, "{values:?}");
        }
    }
}

/// The object of a proof reads once. Everything else is one 400 with fixed words, and on a route that takes no
/// header each value is one 422. Break: the words of the parser go into the answer.
#[test]
fn a_value_that_is_no_proof_gets_fixed_words() {
    let good = encoded(r#"{"password":"hunter2-words","code":"123 456"}"#);
    let shown = take_out(&mut headers(&[&good]))
        .read(true)
        .unwrap()
        .unwrap();
    assert!(!format!("{shown:?}").contains("hunter2"));
    assert!(shown.clone().take().is_some());
    assert!(shown.take().is_none());

    let long = encoded(&format!(r#"{{"password":"{}"}}"#, "h".repeat(LONGEST)));
    let padded = format!("{}=", encoded(r#"{"password":"hunter2-word"}"#));
    let standard = base64::engine::general_purpose::STANDARD_NO_PAD
        .encode("{\"password\":\"hunter2 \u{3fff}?>\"}");
    assert!(standard.contains(['+', '/']), "{standard}");
    let bad = [
        vec![good.as_str(), good.as_str()],
        vec![&long],
        vec![&padded],
        vec![&standard],
        vec![""],
        vec![r#"{"password":"hunter2"}"#],
    ];
    let texts = [
        r#""hunter2""#,
        r#"{"password":7}"#,
        r#"{"code":"hunter2"}"#,
        r#"{"password":"a","hunter2":1}"#,
        r#"{"password":"a","password":"hunter2"}"#,
        r#"{"password":"hunter2"} more"#,
        "hunter2",
    ]
    .map(encoded);
    let bad = bad
        .into_iter()
        .chain(texts.iter().map(|text| vec![text.as_str()]));
    let mut answers = Vec::new();
    for values in bad {
        let refused = take_out(&mut headers(&values)).read(true).unwrap_err();
        answers.push(format!("{refused:?}"));
        let refused = take_out(&mut headers(&values)).read(false).unwrap_err();
        assert!(
            format!("{refused:?}").contains("proof-not-taken"),
            "{values:?}"
        );
    }
    answers.dedup();
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert!(answers[0].contains("bad-request"), "{answers:?}");
    assert!(!answers[0].contains("hunter2"), "{answers:?}");
}

/// The longest value is read, and one more octet is not.
#[test]
fn the_bound_is_of_the_encoded_value() {
    let of = |length: usize| {
        let empty = r#"{"password":""}"#.len();
        encoded(&format!(
            r#"{{"password":"{}"}}"#,
            "a".repeat(length - empty)
        ))
    };
    let longest = of(LONGEST / 4 * 3);
    assert_eq!(longest.len(), LONGEST);
    assert!(read(longest.as_bytes()).is_ok());
    assert!(read(of(LONGEST / 4 * 3 + 1).as_bytes()).is_err());
}
