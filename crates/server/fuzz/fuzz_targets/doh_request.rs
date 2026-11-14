//! Fuzz the reader of a DNS over HTTPS request.
//!
//! The request is what a client controls: the method, the URI, every header and the body. The
//! first octet chooses the rules and the method, and the rest is the request as text: the target
//! of the request line, header lines until an empty one, and the body. Two more bits of the first
//! octet pad the body with zeros to 65535 or 65536 octets, so both sides of the limit are reached
//! within the 4096 octets that libFuzzer gives an input by default. Bit 6 turns the help page on.
//! What this target holds the reader to:
//!
//! - It answers for any request, and never panics.
//! - A proxy listener refuses a peer it does not trust before anything else.
//! - An accepted message is between one DNS header and 65535 octets.
//! - A client is named exactly where the peer is trusted.
//! - An accepted GET carries one string per message: the decoded message encodes back to exactly
//!   the `dns` value it came from, so a padded value or one with stray trailing bits never passes.
//! - The help page changes no other answer: the reader with the page gives the answer of the
//!   reader without it, or the page.
//! - It gives the page exactly where a second reader, written here, says so: a GET that passes
//!   the checks of trust, path, method and client, with no variable that decodes to `dns`, whose
//!   `Accept` gives the representation of the page a weight above zero and at least that of a DNS
//!   message (`11-console-parity/07-web-service.md`, "The help page of DoH").

#![no_main]

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use libfuzzer_sys::fuzz_target;
use server::https::help::{Door, Page, Site};
use server::https::request::{LARGEST, Refusal, Rules, Wanted, read};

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
    let help = control & 64 != 0;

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
    let site = Site {
        name: Some("dns.example.net"),
        path: "/dns-query",
        tls_ports: &[853],
        quic_ports: &[],
    };
    let page = Page::new(&site, Door::Direct(443));
    let off = Rules {
        path: "/dns-query",
        client_header: &client_header,
        trusted,
        proxy_only,
        help: None,
    };
    let on = Rules {
        help: help.then_some(&page),
        ..off.clone()
    };
    let without = read(&method, &uri, &headers, &body, &off);
    let with = read(&method, &uri, &headers, &body, &on);

    // The page, exactly where the second reader says so.
    let passed = !matches!(
        without,
        Err(Refusal::Untrusted | Refusal::NotFound | Refusal::Method | Refusal::NoClient)
    );
    let due = help
        && method == Method::GET
        && passed
        && !names_dns(uri.query().unwrap_or(""))
        && prefers_html(&headers);
    let paged = matches!(with, Ok(Wanted::Page(_)));
    assert_eq!(paged, due, "the page, by the second reader");
    match &with {
        Ok(Wanted::Page(got)) => {
            assert!(std::ptr::eq(*got, &page), "the page of the rules");
            assert!(
                matches!(without, Err(Refusal::NotAcceptable | Refusal::BadParameter)),
                "a page where the reader with no page says {without:?}"
            );
        }
        _ => assert_eq!(with, without, "the page changed another answer"),
    }

    if proxy_only && !trusted {
        assert_eq!(without, Err(Refusal::Untrusted), "an untrusted peer on a proxy listener");
    }
    let query = match without {
        Ok(Wanted::Query(query)) => query,
        Ok(Wanted::Page(_)) => panic!("a page with no page in the rules"),
        Err(_) => return,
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

/// Whether a name of the query, decoded once, is `dns`: the second reader. It decodes each name
/// whole into a buffer, where the code under test compares octet by octet.
fn names_dns(query: &str) -> bool {
    query.split('&').any(|pair| {
        let name = match pair.find('=') {
            Some(at) => &pair[..at],
            None => pair,
        };
        let octets = name.as_bytes();
        let mut decoded = Vec::new();
        let mut at = 0;
        while at < octets.len() {
            let hex = octets
                .get(at + 1..at + 3)
                .and_then(|two| std::str::from_utf8(two).ok())
                .filter(|two| two.bytes().all(|octet| octet.is_ascii_hexdigit()))
                .and_then(|two| u8::from_str_radix(two, 16).ok());
            match (octets[at], hex) {
                (b'%', Some(octet)) => {
                    decoded.push(octet);
                    at += 3;
                }
                (octet, _) => {
                    decoded.push(octet);
                    at += 1;
                }
            }
        }
        decoded == b"dns"
    })
}

/// `text` cut at each `separator` that no open quote holds: the second reader. A backslash in a
/// quote takes the next character with it.
fn cut(text: &str, separator: char) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut quoted = false;
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        if quoted && character == '\\' {
            parts.last_mut().unwrap().push(character);
            if let Some(next) = characters.next() {
                parts.last_mut().unwrap().push(next);
            }
            continue;
        }
        if character == '"' {
            quoted = !quoted;
        }
        if character == separator && !quoted {
            parts.push(String::new());
            continue;
        }
        parts.last_mut().unwrap().push(character);
    }
    parts
}

/// A weight of RFC 9110 section 12.4.2, in thousandths: the second reader.
fn thousandths(text: &str) -> Option<u32> {
    let text = text.trim();
    let mut characters = text.chars();
    let whole = characters.next()?;
    let rest: String = characters.collect();
    let decimals = match rest.as_str() {
        "" => "",
        dotted => dotted.strip_prefix('.')?,
    };
    if decimals.len() > 3 || !decimals.chars().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let padded = format!("{decimals:0<3}");
    let fraction: u32 = padded.parse().ok()?;
    match (whole, fraction) {
        ('0', _) => Some(fraction),
        ('1', 0) => Some(1000),
        _ => None,
    }
}

/// Whether `Accept` asks for the page, whose type is `text/html; charset=utf-8`, at a weight
/// above zero and at least that of `application/dns-message`, with `*/*` for neither: the second
/// reader. A range of the page counts only where each of its parameters but `q` is the charset of
/// the page. Of the ranges of one kind, the first counts, and the most specific kind decides.
fn prefers_html(headers: &HeaderMap) -> bool {
    // Rank and weight of the best range seen of each side: (rank, weight), higher rank wins.
    let mut html: Option<(u8, u32)> = None;
    let mut message: Option<(u8, u32)> = None;
    let keep = |best: &mut Option<(u8, u32)>, rank: u8, weight: u32| {
        if best.is_none_or(|(held, _)| rank > held) {
            *best = Some((rank, weight));
        }
    };
    for field in headers.get_all(http::header::ACCEPT) {
        let Ok(field) = field.to_str() else {
            continue;
        };
        'entries: for entry in cut(field, ',') {
            let pieces = cut(&entry, ';');
            let range = pieces[0].trim().to_ascii_lowercase();
            let mut weight = None;
            let mut of_the_page = true;
            let mut named = false;
            for piece in &pieces[1..] {
                let piece = piece.trim();
                if piece.is_empty() {
                    continue;
                }
                let Some((name, value)) = piece.split_once('=') else {
                    of_the_page = false;
                    continue;
                };
                if name.trim().eq_ignore_ascii_case("q") {
                    if weight.is_none() {
                        match thousandths(value) {
                            Some(read) => weight = Some(read),
                            None => continue 'entries,
                        }
                    }
                    continue;
                }
                named = true;
                let charset = unquoted(value.trim());
                if !(name.trim().eq_ignore_ascii_case("charset")
                    && charset.is_some_and(|charset| charset.eq_ignore_ascii_case("utf-8")))
                {
                    of_the_page = false;
                }
            }
            let weight = weight.unwrap_or(1000);
            match range.as_str() {
                "application/dns-message" => keep(&mut message, 2, weight),
                "application/*" => keep(&mut message, 1, weight),
                _ => {}
            }
            if of_the_page {
                match (range.as_str(), named) {
                    ("text/html", true) => keep(&mut html, 3, weight),
                    ("text/html", false) => keep(&mut html, 2, weight),
                    ("text/*", true) => keep(&mut html, 1, weight),
                    ("text/*", false) => keep(&mut html, 0, weight),
                    _ => {}
                }
            }
        }
    }
    let html = html.map_or(0, |(_, weight)| weight);
    let message = message.map_or(0, |(_, weight)| weight);
    html > 0 && html >= message
}

/// A parameter value as RFC 9110 section 5.6.4 reads it: a token as it is, or a quoted string
/// with its quotes taken off and each quoted pair decoded. `None` for a quoted string that does
/// not end where the value ends. The second reader: it builds the value, where the code under test
/// compares as it reads.
fn unquoted(value: &str) -> Option<String> {
    let Some(inside) = value.strip_prefix('"') else {
        return Some(value.to_owned());
    };
    let mut out = String::new();
    let mut characters = inside.chars();
    loop {
        match characters.next()? {
            '"' => return characters.next().is_none().then_some(out),
            '\\' => out.push(characters.next()?),
            other => out.push(other),
        }
    }
}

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
