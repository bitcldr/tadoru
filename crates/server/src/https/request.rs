//! Reading one DNS over HTTPS request: the checks in their order, and the query they let through.
//!
//! A pure function. It takes what hyper read, the method, the URI, the headers and the body, and it
//! answers a query or the status that refuses the request. It does no IO, so a fuzz target reaches
//! it, and every row of the table in "Reading a request" of `docs/08-encrypted-transports/02-doh.md`
//! is one test.

use std::net::IpAddr;

use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, Method, StatusCode, Uri};

/// The media type of a DNS message in HTTP (RFC 8484 section 6).
pub const MEDIA_TYPE: &str = "application/dns-message";

/// The largest DNS message, which is also the largest body this reads (RFC 8484 section 6).
pub const LARGEST: usize = 65_535;

/// What a request needs to be judged, besides itself.
#[derive(Debug, Clone)]
pub struct Rules<'a> {
    /// The URL path of every HTTP listener, `http_path`.
    pub path: &'a str,
    /// The header a trusted proxy names the client in, `http_client_header`.
    pub client_header: &'a HeaderName,
    /// Whether the peer that sent the request is a trusted proxy: a peer in `http_trust`, or one
    /// on `doh.sock`.
    pub trusted: bool,
    /// Whether the listener serves a proxy alone, which `http_listen` and `doh.sock` do. Such a
    /// listener refuses a peer that is not trusted.
    pub proxy_only: bool,
}

/// A request that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The DNS message, at least a header long and at most [`LARGEST`] octets.
    pub message: Vec<u8>,
    /// The client a trusted proxy named, or `None` where the peer is the client.
    pub client: Option<IpAddr>,
}

/// Why a request is refused, one variant per row of the table, in its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A listener for a proxy, and a peer that is not one.
    Untrusted,
    /// Another path than `http_path`.
    NotFound,
    /// Another method than GET and POST. The answer carries `Allow: GET, POST`.
    Method,
    /// A trusted peer that names no client, or a value that is not one address.
    NoClient,
    /// An `Accept` header that allows no DNS message.
    NotAcceptable,
    /// A POST whose body is not a DNS message by its `Content-Type`.
    MediaType,
    /// A message longer than [`LARGEST`].
    TooLarge,
    /// A GET without exactly one `dns` parameter, or one that is not strict base64url.
    BadParameter,
    /// A message shorter than one DNS header.
    TooShort,
}

impl Refusal {
    /// The HTTP status of the refusal.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::Untrusted => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Method => StatusCode::METHOD_NOT_ALLOWED,
            Self::NoClient | Self::BadParameter | Self::TooShort => StatusCode::BAD_REQUEST,
            Self::NotAcceptable => StatusCode::NOT_ACCEPTABLE,
            Self::MediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }
}

/// Judge one request in the order of the table, and answer the query it carries.
///
/// The body of a GET is not read. The caller reads a POST body under [`LARGEST`] and a deadline,
/// and a longer one reaches this as one octet too many, which is refused here.
pub fn read(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    rules: &Rules<'_>,
) -> Result<Query, Refusal> {
    if rules.proxy_only && !rules.trusted {
        return Err(Refusal::Untrusted);
    }
    if uri.path() != rules.path {
        return Err(Refusal::NotFound);
    }
    let post = match *method {
        Method::GET => false,
        Method::POST => true,
        _ => return Err(Refusal::Method),
    };
    let client = match rules.trusted {
        true => Some(named_client(headers, rules.client_header).ok_or(Refusal::NoClient)?),
        false => None,
    };
    if !accepts(headers) {
        return Err(Refusal::NotAcceptable);
    }
    let message = match post {
        true => {
            if !is_dns_message(headers) {
                return Err(Refusal::MediaType);
            }
            if body.len() > LARGEST {
                return Err(Refusal::TooLarge);
            }
            body.to_vec()
        }
        false => {
            let value = dns_parameter(uri.query().unwrap_or("")).ok_or(Refusal::BadParameter)?;
            let message = base64url(value).ok_or(Refusal::BadParameter)?;
            if message.len() > LARGEST {
                return Err(Refusal::TooLarge);
            }
            message
        }
    };
    if message.len() < 12 {
        return Err(Refusal::TooShort);
    }
    Ok(Query { message, client })
}

/// The client a proxy named: the last entry of the last field of `name`.
///
/// A proxy appends the address it saw, so the last entry is the one this proxy wrote. The earlier
/// entries came from the client, who can write anything. One address alone counts: an entry with
/// a port, a name or brackets does not. Neither does the IPv4-compatible form `::192.0.2.1`,
/// which no proxy writes, apart from `::` and `::1`, which read the same in either form.
fn named_client(headers: &HeaderMap, name: &HeaderName) -> Option<IpAddr> {
    let field = headers.get_all(name).iter().next_back()?;
    let entry = field.to_str().ok()?.rsplit(',').next()?.trim();
    let address: IpAddr = entry.parse().ok()?;
    // The mapped form is the IPv4 address, so only the compatible form is left to refuse after
    // it. The rule is `dns-proto`'s, which the PROXY reader reads too.
    if dns_proto::ip_net::embeds_ipv4_address(address.to_canonical()) {
        return None;
    }
    Some(address)
}

/// Whether `Accept` is absent or allows a DNS message (RFC 9110 section 12.5.1).
///
/// The most specific range that matches decides: the type itself, then `application/*`, then
/// `*/*`. It allows the type where its weight is above zero, so `application/dns-message;q=0`
/// refuses the type even beside `*/*`. An entry whose weight is not an RFC weight matches nothing.
/// Commas and semicolons inside a quoted value do not split, so a quoted value cannot smuggle a
/// range in.
fn accepts(headers: &HeaderMap) -> bool {
    let mut fields = headers.get_all(ACCEPT).iter().peekable();
    if fields.peek().is_none() {
        return true;
    }
    // The weight of the most specific matching range: 3 for the type, 2 for `application/*`,
    // 1 for `*/*`. Where one specificity appears twice, the first counts.
    let mut decided: Option<(u8, bool)> = None;
    for field in fields {
        let Ok(field) = field.to_str() else {
            continue;
        };
        for entry in split_outside_quotes(field, ',') {
            let mut parts = split_outside_quotes(entry, ';').into_iter();
            let range = parts.next().unwrap_or("").trim();
            let specificity = if range.eq_ignore_ascii_case(MEDIA_TYPE) {
                3
            } else if range.eq_ignore_ascii_case("application/*") {
                2
            } else if range == "*/*" {
                1
            } else {
                continue;
            };
            let Some(allowed) = weight_allows(parts) else {
                continue;
            };
            if decided.is_none_or(|(held, _)| specificity > held) {
                decided = Some((specificity, allowed));
            }
        }
    }
    decided.is_some_and(|(_, allowed)| allowed)
}

/// Whether the parameters of one range give it a weight above zero. `None` where the `q`
/// parameter is not a weight as RFC 9110 section 12.4.2 writes one: `0` to `1`, with at most
/// three decimals. With no `q`, the weight is one.
fn weight_allows<'a>(parameters: impl Iterator<Item = &'a str>) -> Option<bool> {
    for parameter in parameters {
        let Some((name, value)) = parameter.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("q") {
            continue;
        }
        let value = value.trim();
        let (whole, decimals) = value.split_once('.').unwrap_or((value, ""));
        let valid = decimals.len() <= 3
            && decimals.bytes().all(|digit| digit.is_ascii_digit())
            && match whole {
                "0" => true,
                "1" => decimals.bytes().all(|digit| digit == b'0'),
                _ => false,
            };
        if !valid {
            return None;
        }
        return Some(whole == "1" || decimals.bytes().any(|digit| digit != b'0'));
    }
    Some(true)
}

/// `text` split at `separator` where the separator stands outside a quoted string. A backslash
/// inside quotes escapes the next character, as RFC 9110 section 5.6.4 writes a quoted pair.
fn split_outside_quotes(text: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (index, character) in text.char_indices() {
        match character {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            c if c == separator && !quoted => {
                parts.push(&text[start..index]);
                start = index + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// Whether `Content-Type` names a DNS message. Parameters after the type are allowed.
fn is_dns_message(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(MEDIA_TYPE))
}

/// The value of the one `dns` parameter of a query string, or `None` where there is none or more
/// than one. Other parameters are ignored, because a client adds one to defeat a cache.
fn dns_parameter(query: &str) -> Option<&str> {
    // A name with no `=` is a parameter as well, so `dns` alone counts toward the one, and it has
    // no value.
    let mut found = query
        .split('&')
        .filter(|pair| pair.split_once('=').map_or(*pair, |(name, _)| name) == "dns");
    let only = found.next()?;
    if found.next().is_some() {
        return None;
    }
    only.split_once('=').map(|(_, value)| value)
}

/// Strict base64url without padding (RFC 4648 section 5, RFC 8484 section 4.1).
///
/// It refuses a padding character, a character outside the alphabet, a length no encoding has,
/// and trailing bits that are not zero. The last rule makes each message one string, so an HTTP
/// cache never holds two keys for one query.
fn base64url(text: &str) -> Option<Vec<u8>> {
    let value = |octet: u8| -> Option<u32> {
        let sextet = match octet {
            b'A'..=b'Z' => octet - b'A',
            b'a'..=b'z' => octet - b'a' + 26,
            b'0'..=b'9' => octet - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        Some(u32::from(sextet))
    };
    let octets = text.as_bytes();
    if octets.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(octets.len() / 4 * 3 + 2);
    for chunk in octets.chunks(4) {
        let mut bits = 0u32;
        for octet in chunk {
            bits = (bits << 6) | value(*octet)?;
        }
        match chunk.len() {
            4 => out.extend_from_slice(&bits.to_be_bytes()[1..]),
            3 => {
                if bits & 0b11 != 0 {
                    return None;
                }
                out.extend_from_slice(&(bits >> 2).to_be_bytes()[2..]);
            }
            2 => {
                if bits & 0b1111 != 0 {
                    return None;
                }
                out.push((bits >> 4) as u8);
            }
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use http::HeaderValue;

    /// A query for `example.test A`, written by hand.
    fn message() -> Vec<u8> {
        let mut out = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        out.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
        out
    }

    /// The same, as RFC 4648 section 5 writes it without padding, by a reference that is not the
    /// decoder under test.
    fn encoded(octets: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in octets.chunks(3) {
            let padded = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let bits = u32::from_be_bytes([0, padded[0], padded[1], padded[2]]);
            for index in 0..=chunk.len() {
                out.push(char::from(
                    ALPHABET[((bits >> (18 - 6 * index)) & 63) as usize],
                ));
            }
        }
        out
    }

    fn header() -> HeaderName {
        HeaderName::from_static("x-forwarded-for")
    }

    fn rules(header: &HeaderName, trusted: bool, proxy_only: bool) -> Rules<'_> {
        Rules {
            path: "/dns-query",
            client_header: header,
            trusted,
            proxy_only,
        }
    }

    fn get(query: &str) -> (Method, Uri) {
        (Method::GET, format!("/dns-query?{query}").parse().unwrap())
    }

    fn post() -> (Method, Uri, HeaderMap) {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        (Method::POST, Uri::from_static("/dns-query"), headers)
    }

    /// A GET and a POST from a client carry the same message, and name no client.
    #[test]
    fn a_get_and_a_post_carry_the_same_message() {
        let name = header();
        let open = rules(&name, false, false);
        let (method, uri) = get(&format!("dns={}", encoded(&message())));
        let by_get = read(&method, &uri, &HeaderMap::new(), &[], &open).unwrap();
        let (method, uri, headers) = post();
        let by_post = read(&method, &uri, &headers, &message(), &open).unwrap();
        assert_eq!(by_get, by_post);
        assert_eq!(by_get.message, message());
        assert_eq!(by_get.client, None);
    }

    /// Row 1: a listener for a proxy refuses a peer that is not one, before anything else.
    #[test]
    fn a_proxy_listener_refuses_a_peer_it_does_not_trust() {
        let name = header();
        let (method, uri) = (Method::DELETE, Uri::from_static("/elsewhere"));
        let refused = read(
            &method,
            &uri,
            &HeaderMap::new(),
            &[],
            &rules(&name, false, true),
        );
        assert_eq!(refused, Err(Refusal::Untrusted));
        assert_eq!(Refusal::Untrusted.status(), StatusCode::FORBIDDEN);
    }

    /// Row 2: another path is 404, and the query string is not part of the path.
    #[test]
    fn another_path_is_not_found() {
        let name = header();
        let uri = Uri::from_static("/dns-query/");
        let refused = read(
            &Method::GET,
            &uri,
            &HeaderMap::new(),
            &[],
            &rules(&name, false, false),
        );
        assert_eq!(refused, Err(Refusal::NotFound));
        assert_eq!(Refusal::NotFound.status(), StatusCode::NOT_FOUND);
    }

    /// Row 3: a method other than GET and POST is 405.
    #[test]
    fn another_method_is_not_allowed() {
        let name = header();
        for method in [Method::HEAD, Method::PUT, Method::OPTIONS] {
            let refused = read(
                &method,
                &Uri::from_static("/dns-query"),
                &HeaderMap::new(),
                &[],
                &rules(&name, false, false),
            );
            assert_eq!(refused, Err(Refusal::Method), "{method}");
        }
        assert_eq!(Refusal::Method.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    /// Row 4: a trusted peer names the client in the last entry of the last field. With no field,
    /// or an entry that is not one address, it is 400. A peer that is not trusted is the client,
    /// whatever its header says.
    #[test]
    fn a_trusted_peer_names_the_client_in_one_address() {
        let name = header();
        let (method, uri, mut headers) = post();
        headers.append(&name, HeaderValue::from_static("203.0.113.9, 198.51.100.1"));
        headers.append(&name, HeaderValue::from_static("192.0.2.7, 198.51.100.7"));
        let trusted = rules(&name, true, true);
        let read_as = |headers: &HeaderMap| read(&method, &uri, headers, &message(), &trusted);
        assert_eq!(
            read_as(&headers).unwrap().client,
            Some("198.51.100.7".parse().unwrap()),
            "the last entry of the last field"
        );
        let untrusted = read(
            &method,
            &uri,
            &headers,
            &message(),
            &rules(&name, false, false),
        );
        assert_eq!(
            untrusted.unwrap().client,
            None,
            "an untrusted peer is the client"
        );

        let one = |value: &'static str| {
            let mut headers = post().2;
            headers.insert(&name, HeaderValue::from_static(value));
            read_as(&headers)
        };
        assert_eq!(read_as(&post().2), Err(Refusal::NoClient), "no field");
        for bad in [
            "",
            "client.lan",
            "198.51.100.7:4000",
            "[2001:db8::1]",
            "::192.0.2.1",
            "1, ",
        ] {
            assert_eq!(one(bad), Err(Refusal::NoClient), "{bad:?}");
        }
        for good in [
            "2001:db8::1",
            "::",
            "::1",
            "::ffff:198.51.100.7",
            " 198.51.100.7 ",
        ] {
            assert!(one(good).is_ok(), "{good:?}");
        }
        assert_eq!(Refusal::NoClient.status(), StatusCode::BAD_REQUEST);
    }

    /// Row 5: an `Accept` that allows no DNS message is 406. A wildcard allows one, and a weight of
    /// zero takes the entry back.
    #[test]
    fn an_accept_without_the_media_type_is_not_acceptable() {
        let name = header();
        let open = rules(&name, false, false);
        let with = |accept: &'static str| {
            let (method, uri, mut headers) = post();
            headers.insert(ACCEPT, HeaderValue::from_static(accept));
            read(&method, &uri, &headers, &message(), &open)
        };
        for good in [
            "application/dns-message",
            "Application/DNS-Message",
            "application/*",
            "*/*",
            "text/html, application/dns-message;q=0.5",
        ] {
            assert!(with(good).is_ok(), "{good}");
        }
        for bad in [
            "text/html",
            "application/json",
            "application/dns-message;q=0",
            "*/*; q=0.0",
            // The most specific range decides, so a zero on the type beats a wildcard.
            "application/dns-message;q=0, */*;q=1",
            "application/dns-message;q=0.000, application/*",
            // A weight that is not one matches nothing.
            "application/dns-message;q=NaN",
            "application/dns-message;q=2",
            "application/dns-message;q=0.0001",
            // A quoted value does not split, so it cannot carry a range in.
            r#"text/plain;foo="x, application/dns-message""#,
        ] {
            assert_eq!(with(bad), Err(Refusal::NotAcceptable), "{bad}");
        }
        for good in [
            "application/dns-message;q=0.001",
            "application/dns-message;q=1.000, */*;q=0",
            r#"text/plain;foo="x, y", application/dns-message"#,
        ] {
            assert!(with(good).is_ok(), "{good}");
        }
        assert_eq!(Refusal::NotAcceptable.status(), StatusCode::NOT_ACCEPTABLE);
    }

    /// Row 6: a POST without the media type is 415, and a parameter after it is fine.
    #[test]
    fn a_post_of_another_media_type_is_unsupported() {
        let name = header();
        let open = rules(&name, false, false);
        let with = |kind: Option<&'static str>| {
            let mut headers = HeaderMap::new();
            if let Some(kind) = kind {
                headers.insert(CONTENT_TYPE, HeaderValue::from_static(kind));
            }
            read(
                &Method::POST,
                &Uri::from_static("/dns-query"),
                &headers,
                &message(),
                &open,
            )
        };
        assert_eq!(with(None), Err(Refusal::MediaType));
        assert_eq!(with(Some("application/json")), Err(Refusal::MediaType));
        assert!(with(Some("application/dns-message; charset=binary")).is_ok());
        assert_eq!(
            Refusal::MediaType.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
    }

    /// Row 7: a body of 65535 octets passes, and one octet more is 413.
    #[test]
    fn a_body_past_the_largest_message_is_too_large() {
        let name = header();
        let open = rules(&name, false, false);
        let (method, uri, headers) = post();
        let mut body = message();
        body.resize(LARGEST, 0);
        assert!(read(&method, &uri, &headers, &body, &open).is_ok());
        body.push(0);
        assert_eq!(
            read(&method, &uri, &headers, &body, &open),
            Err(Refusal::TooLarge)
        );
        assert_eq!(Refusal::TooLarge.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// Row 8: a GET needs exactly one `dns` parameter of strict base64url. Other parameters are
    /// ignored.
    #[test]
    fn a_get_needs_one_dns_parameter_of_strict_base64url() {
        let name = header();
        let open = rules(&name, false, false);
        let ask = |query: &str| {
            let (method, uri) = get(query);
            read(&method, &uri, &HeaderMap::new(), &[], &open)
        };
        let good = encoded(&message());
        assert!(ask(&format!("ct=x&dns={good}&nocache=1")).is_ok());
        assert_eq!(ask("ct=x"), Err(Refusal::BadParameter), "no dns");
        assert_eq!(
            ask(&format!("dns={good}&dns={good}")),
            Err(Refusal::BadParameter),
            "two"
        );
        assert_eq!(
            ask(&format!("dns={good}&dns")),
            Err(Refusal::BadParameter),
            "a bare second"
        );
        assert_eq!(ask("dns"), Err(Refusal::BadParameter), "no value");
        assert!(
            ask(&format!("dnsx=1&dns={good}")).is_ok(),
            "another name that starts the same"
        );
        assert_eq!(
            ask(&format!("dns={good}=")),
            Err(Refusal::BadParameter),
            "padding"
        );
        assert_eq!(
            ask(&format!("dns={good}%2B")),
            Err(Refusal::BadParameter),
            "outside"
        );
        assert_eq!(Refusal::BadParameter.status(), StatusCode::BAD_REQUEST);
    }

    /// The decoder refuses padding, a stray character, a length no encoding has, and trailing
    /// bits that are not zero, so each message has one string. It agrees with the reference on
    /// every length up to three blocks.
    #[test]
    fn the_decoder_is_strict() {
        for length in 0..=9 {
            let octets: Vec<u8> = (0..length).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(
                base64url(&encoded(&octets)),
                Some(octets),
                "{length} octets"
            );
        }
        assert_eq!(base64url("AA"), Some(vec![0]));
        assert_eq!(
            base64url("AB"),
            None,
            "trailing bits of a two-character block"
        );
        assert_eq!(
            base64url("AAB"),
            None,
            "trailing bits of a three-character block"
        );
        assert_eq!(base64url("AA=="), None, "padding");
        assert_eq!(base64url("A"), None, "a length no encoding has");
        assert_eq!(base64url("AA+/"), None, "the other alphabet");
        assert_eq!(base64url("-_-_"), Some(vec![0xfb, 0xff, 0xbf]));
    }

    /// Row 9: a message shorter than one DNS header is 400, by POST and by GET.
    #[test]
    fn a_message_shorter_than_a_header_is_refused() {
        let name = header();
        let open = rules(&name, false, false);
        let (method, uri, headers) = post();
        assert_eq!(
            read(&method, &uri, &headers, &[0; 11], &open),
            Err(Refusal::TooShort)
        );
        let (method, uri) = get(&format!("dns={}", encoded(&[0; 11])));
        assert_eq!(
            read(&method, &uri, &HeaderMap::new(), &[], &open),
            Err(Refusal::TooShort)
        );
        assert_eq!(Refusal::TooShort.status(), StatusCode::BAD_REQUEST);
    }

    /// The order of the table: a request that breaks rows 2 and 3 gets the refusal of row 2.
    #[test]
    fn the_first_failing_row_answers() {
        let name = header();
        let refused = read(
            &Method::PUT,
            &Uri::from_static("/other"),
            &HeaderMap::new(),
            &[],
            &rules(&name, false, false),
        );
        assert_eq!(refused, Err(Refusal::NotFound));
    }
}
