//! Fuzz the reader of a DNS over HTTPS request.
//!
//! The request is what a client controls: the method, the URI, every header and the body. The
//! first octet chooses the rules and the method, and the rest is the request as text: the target
//! of the request line, header lines until an empty one, and the body. Two more bits of the first
//! octet pad the body with zeros to 65535 or 65536 octets, so both sides of the limit are reached
//! within the 4096 octets that libFuzzer gives an input by default. What this target holds the
//! reader to:
//!
//! - It answers for any request, and never panics.
//! - A proxy listener refuses a peer it does not trust before anything else.
//! - An accepted message is between one DNS header and 65535 octets.
//! - A client is named exactly where the peer is trusted.
//! - An accepted GET carries one string per message: the decoded message encodes back to exactly
//!   the `dns` value it came from, so a padded value or one with stray trailing bits never passes.

#![no_main]

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use libfuzzer_sys::fuzz_target;
use server::https::request::{LARGEST, Refusal, Rules, read};

fuzz_target!(|data: &[u8]| {
    let Some((&control, rest)) = data.split_first() else {
        return;
    };
    let trusted = control & 1 != 0;
    let proxy_only = control & 2 != 0;
    let method = match (control >> 2) & 3 {
        0 => Method::GET,
        1 => Method::POST,
        2 => Method::PUT,
        _ => Method::HEAD,
    };

    // The target of the request, the header lines, an empty line, and the body.
    let mut lines = rest.split(|octet| *octet == b'\n');
    let Some(target) = lines.next() else {
        return;
    };
    let Ok(uri) = Uri::try_from(target) else {
        return;
    };
    let mut headers = HeaderMap::new();
    let mut consumed = target.len() + 1;
    for line in lines.by_ref() {
        consumed += line.len() + 1;
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|octet| *octet == b':') else {
            continue;
        };
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(&line[..colon]),
            HeaderValue::from_bytes(&line[colon + 1..]),
        ) else {
            continue;
        };
        headers.append(name, value);
    }
    let mut body = rest.get(consumed.min(rest.len())..).unwrap_or(&[]).to_vec();
    if control & 16 != 0 {
        body.resize(LARGEST + usize::from(control & 32 != 0), 0);
    }

    let client_header = HeaderName::from_static("x-forwarded-for");
    let rules = Rules {
        path: "/dns-query",
        client_header: &client_header,
        trusted,
        proxy_only,
    };
    let outcome = read(&method, &uri, &headers, &body, &rules);

    if proxy_only && !trusted {
        assert_eq!(outcome, Err(Refusal::Untrusted), "an untrusted peer on a proxy listener");
    }
    let Ok(query) = outcome else {
        return;
    };
    assert!(
        (12..=LARGEST).contains(&query.message.len()),
        "a message of {} octets",
        query.message.len()
    );
    assert_eq!(query.client.is_some(), trusted, "a client exactly where the peer is trusted");
    if method == Method::POST {
        assert_eq!(query.message, body, "a POST carries its body");
    }
    if method == Method::GET {
        let value = uri
            .query()
            .unwrap_or("")
            .split('&')
            .find_map(|pair| pair.strip_prefix("dns="))
            .expect("an accepted GET has a dns value");
        assert_eq!(encoded(&query.message), value, "one string per message");
    }
});

/// Base64url without padding (RFC 4648 section 5), written here rather than taken from the code
/// under test.
fn encoded(octets: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in octets.chunks(3) {
        let bits = u32::from(chunk[0]) << 16
            | u32::from(*chunk.get(1).unwrap_or(&0)) << 8
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for index in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((bits >> (18 - 6 * index)) & 63) as usize]));
        }
    }
    out
}
