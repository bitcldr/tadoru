//! What the head of an answer means, with no network.

use std::cell::Cell;

use hyper::header::HeaderValue;

use super::*;

const WALL: u64 = 1_700_000_000;

/// The reason of a head of `code` with `headers`, and how often it read the wall clock.
fn reason(code: u16, headers: &[(&str, &[u8])]) -> (Result<(), Reason>, usize) {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.append(
            hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(value).unwrap(),
        );
    }
    let reads = Cell::new(0);
    let wall = || {
        reads.set(reads.get() + 1);
        UNIX_EPOCH + Duration::from_secs(WALL)
    };
    let status = StatusCode::from_u16(code).unwrap();
    let result = head(status, &map, &wall).map_err(|failure| failure.reason());
    (result, reads.get())
}

const JSON: (&str, &[u8]) = ("content-type", b"application/json; charset=utf-8");

fn limit(seconds: Option<u64>) -> Result<(), Reason> {
    Err(Reason::Limit {
        named: seconds.map(Duration::from_secs),
    })
}

#[test]
fn each_status_has_its_reason() {
    assert_eq!(reason(200, &[JSON]), (Ok(()), 0));
    for code in [300, 301, 302, 303, 304, 307, 308, 404] {
        assert_eq!(reason(code, &[JSON]).0, Err(Reason::Unavailable), "{code}");
    }
    for code in [201, 204, 206, 400, 401, 403, 410, 451, 500, 502, 503] {
        assert_eq!(reason(code, &[JSON]), (Err(Reason::Status), 0), "{code}");
    }
    assert_eq!(reason(429, &[]), (limit(None), 1));
    assert_eq!(
        reason(403, &[("x-ratelimit-remaining", b"0")]),
        (limit(None), 1)
    );
    assert_eq!(
        reason(403, &[("x-ratelimit-remaining", b" 0 ")]).0,
        limit(None)
    );
    assert_eq!(
        reason(403, &[("x-ratelimit-remaining", b"1")]).0,
        Err(Reason::Status)
    );
    // A reset alone does not make a 403 a limit.
    assert_eq!(
        reason(403, &[("x-ratelimit-reset", b"1700000600")]).0,
        Err(Reason::Status)
    );
    // A `Retry-After` makes it one, even where it does not read.
    assert_eq!(reason(403, &[("retry-after", b"soon")]).0, limit(None));
    assert_eq!(reason(403, &[("retry-after", b"\xff")]).0, limit(None));
}

#[test]
fn the_named_wait_reads_retry_after_first_then_the_reset() {
    let reset: (&str, &[u8]) = ("x-ratelimit-reset", b"1700000600");
    let remaining: (&str, &[u8]) = ("x-ratelimit-remaining", b"0");
    assert_eq!(
        reason(429, &[("retry-after", b"120")]),
        (limit(Some(120)), 1)
    );
    let date = b"Tue, 14 Nov 2023 22:18:20 GMT";
    assert_eq!(reason(429, &[("retry-after", date)]).0, limit(Some(300)));
    // Both valid: `Retry-After` wins.
    assert_eq!(
        reason(403, &[remaining, ("retry-after", b"120"), reset]).0,
        limit(Some(120))
    );
    // A malformed `Retry-After`: the reset.
    assert_eq!(
        reason(403, &[("retry-after", b"-5"), reset]),
        (limit(Some(600)), 1)
    );
    assert_eq!(reason(403, &[remaining, reset]).0, limit(Some(600)));
    // Neither reads.
    assert_eq!(
        reason(
            429,
            &[("retry-after", b"x"), ("x-ratelimit-reset", b"+600")]
        )
        .0,
        limit(None)
    );
    // A reset in the past is no wait, and one past the bound of a number is the longest wait.
    assert_eq!(
        reason(429, &[("x-ratelimit-reset", b"1600000000")]).0,
        limit(Some(0))
    );
    let far = reason(429, &[("x-ratelimit-reset", b"99999999999999999999999")]).0;
    assert_eq!(far, limit(Some(u64::MAX - WALL)));
    // A value that is not visible ASCII is absent.
    assert_eq!(reason(429, &[("retry-after", b"12\xff")]).0, limit(None));
}

#[test]
fn a_200_is_read_only_as_json_with_no_encoding_and_no_length_past_the_bound() {
    for media in [
        &b"application/json"[..],
        b"Application/JSON",
        b"application/vnd.github+json",
        b"application/json ; charset=utf-8",
    ] {
        assert_eq!(
            reason(200, &[("content-type", media)]).0,
            Ok(()),
            "{media:?}"
        );
    }
    for media in [
        &b"text/html"[..],
        b"application/+json",
        b"text/json",
        b"application/jsonx",
        b"\xe9",
    ] {
        assert_eq!(
            reason(200, &[("content-type", media)]).0,
            Err(Reason::Body),
            "{media:?}"
        );
    }
    assert_eq!(reason(200, &[]).0, Err(Reason::Body));
    assert_eq!(
        reason(200, &[JSON, ("content-encoding", b"identity")]).0,
        Ok(())
    );
    assert_eq!(
        reason(200, &[JSON, ("content-encoding", b"gzip")]).0,
        Err(Reason::Body)
    );
    assert_eq!(
        reason(200, &[JSON, ("content-encoding", b"\xff")]).0,
        Err(Reason::Body)
    );
    assert_eq!(
        reason(200, &[JSON, ("content-length", b"4194304")]).0,
        Ok(())
    );
    assert_eq!(
        reason(200, &[JSON, ("content-length", b"4194305")]).0,
        Err(Reason::Body)
    );
    // Every value of a list and every field (reviews UF-001 and UF-002).
    let length = |value: &'static [u8]| ("content-length", value);
    assert_eq!(
        reason(200, &[JSON, length(b"5000000, 5000000")]).0,
        Err(Reason::Body)
    );
    assert_eq!(
        reason(200, &[JSON, length(b"100"), length(b"5000000")]).0,
        Err(Reason::Body)
    );
    assert_eq!(reason(200, &[JSON, length(b"100, 100")]).0, Ok(()));
    assert_eq!(
        reason(200, &[JSON, length(b"99999999999999999999999")]).0,
        Err(Reason::Body)
    );
    let coding = |value: &'static [u8]| ("content-encoding", value);
    assert_eq!(
        reason(200, &[JSON, coding(b"identity"), coding(b"gzip")]).0,
        Err(Reason::Body)
    );
    assert_eq!(
        reason(200, &[JSON, coding(b"identity, gzip")]).0,
        Err(Reason::Body)
    );
    assert_eq!(
        reason(200, &[JSON, coding(b"identity"), coding(b"IDENTITY")]).0,
        Ok(())
    );
}

#[test]
fn a_message_holds_no_value_of_a_header() {
    let mut map = HeaderMap::new();
    map.insert(
        "location",
        HeaderValue::from_static("https://marker.invalid/"),
    );
    map.insert("retry-after", HeaderValue::from_static("marker"));
    map.insert("content-type", HeaderValue::from_static("text/marker"));
    let wall = || UNIX_EPOCH;
    for code in [200, 301, 403, 429, 500] {
        let failure = head(StatusCode::from_u16(code).unwrap(), &map, &wall).unwrap_err();
        assert!(!failure.to_string().contains("marker"), "{failure}");
    }
}

#[test]
fn each_reason_has_its_word() {
    let words: Vec<&str> = [
        Reason::Connect,
        Reason::Proxy,
        Reason::Tls,
        Reason::Timeout,
        Reason::Unavailable,
        Reason::Limit { named: None },
        Reason::Status,
        Reason::Body,
    ]
    .iter()
    .map(Reason::name)
    .collect();
    assert_eq!(
        words,
        [
            "connect",
            "proxy",
            "tls",
            "timeout",
            "unavailable",
            "limit",
            "status",
            "body"
        ]
    );
}
