//! Reading one DNS over HTTPS request: the checks in their order, and the query or the help page
//! they let through.
//!
//! A pure function. It takes what hyper read, the method, the URI, the headers and the body, and it
//! answers a query, the help page of the door, or the status that refuses the request. It does no IO, so a fuzz target reaches
//! it, and every row of the table in "Reading a request" of `docs/08-encrypted-transports/02-doh.md`
//! is one test.

use std::net::IpAddr;

use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, Method, StatusCode, Uri};

use super::help::Page;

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
    /// The help page of the door that took the request, or `None` where `http_help_page` is off.
    /// With `None`, every answer is the one of a reader with no page.
    pub help: Option<&'a Page>,
}

/// A request that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The DNS message, at least a header long and at most [`LARGEST`] octets.
    pub message: Vec<u8>,
    /// The client a trusted proxy named, or `None` where the peer is the client.
    pub client: Option<IpAddr>,
}

/// What a request that passed the checks asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wanted<'a> {
    /// A DNS query, for the pipeline.
    Query(Query),
    /// The help page, for a browser: a `GET` with no variable `dns`, whose `Accept` prefers HTML
    /// (`11-console-parity/07-web-service.md`, "The help page of DoH").
    Page(&'a Page),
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

/// Judge one request in the order of the table, and answer what it asks for.
///
/// The body of a GET is not read. The caller reads a POST body under [`LARGEST`] and a deadline,
/// and a longer one reaches this as one octet too many, which is refused here.
///
/// The help page comes after the checks of trust, path, method and client, and right before the
/// check of `Accept`. A `GET` gets it where no variable of its query decodes to `dns`, and where
/// its `Accept` prefers HTML ([`Weights::prefers_html`]). Every other request gets the answer of a
/// reader with no page.
pub fn read<'a>(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    rules: &Rules<'a>,
) -> Result<Wanted<'a>, Refusal> {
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
    let query = uri.query().unwrap_or("");
    let weights = Weights::of(headers);
    if let Some(page) = rules.help
        && !post
        && !names_dns(query)
        && weights.prefers_html()
    {
        return Ok(Wanted::Page(page));
    }
    if !weights.accepts() {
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
            let value = dns_parameter(query).ok_or(Refusal::BadParameter)?;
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
    Ok(Wanted::Query(Query { message, client }))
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

/// What every `Accept` field of a request says of the two answers this reader gives: a DNS
/// message, and the help page, whose representation is `text/html; charset=utf-8`. One scan reads
/// both (RFC 9110 section 12.5.1).
///
/// Each slot holds the weight, in thousandths, of the first range of its kind, so the most
/// specific kind that appears decides, and where one kind appears twice, the first counts. An
/// entry whose weight is not an RFC weight matches nothing. Commas and semicolons inside a quoted
/// value do not split, so a quoted value cannot smuggle a range in. A field that is not visible
/// ASCII is skipped.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Weights {
    /// Whether the request has an `Accept` field at all.
    present: bool,
    /// A DNS message, by `*/*`, `application/*` and the type, least specific first. Parameters
    /// of a range are not read, as before the page.
    message: [Option<u16>; 3],
    /// The page, by `text/*`, `text/*` with parameters that the page has, `text/html`, and
    /// `text/html` with parameters that the page has, least specific first. A range with a
    /// parameter that the page does not have matches nothing, so `text/html;level=1` does not
    /// choose a page with no level.
    html: [Option<u16>; 4],
}

impl Weights {
    fn of(headers: &HeaderMap) -> Self {
        let mut weights = Self::default();
        for field in headers.get_all(ACCEPT) {
            weights.present = true;
            let Ok(field) = field.to_str() else {
                continue;
            };
            for entry in split_outside_quotes(field, ',') {
                weights.read(entry);
            }
        }
        weights
    }

    /// Take one media range with its parameters.
    fn read(&mut self, entry: &str) {
        let mut parts = split_outside_quotes(entry, ';');
        let range = parts.next().unwrap_or("").trim();
        let mut weight = None;
        // Whether every parameter but the weight is one that the page has.
        let mut page_parameters = Some(false);
        for parameter in parts {
            let parameter = parameter.trim();
            if parameter.is_empty() {
                continue;
            }
            let Some((name, value)) = parameter.split_once('=') else {
                page_parameters = None;
                continue;
            };
            let name = name.trim();
            if name.eq_ignore_ascii_case("q") {
                if weight.is_none() {
                    // An entry whose weight is not a weight matches nothing.
                    let Some(quality) = quality(value) else {
                        return;
                    };
                    weight = Some(quality);
                }
                continue;
            }
            page_parameters = match page_parameters {
                Some(_)
                    if name.eq_ignore_ascii_case("charset") && is_utf8_charset(value.trim()) =>
                {
                    Some(true)
                }
                _ => None,
            };
        }
        let weight = weight.unwrap_or(1000);
        let message = if range.eq_ignore_ascii_case(MEDIA_TYPE) {
            Some(2)
        } else if range.eq_ignore_ascii_case("application/*") {
            Some(1)
        } else if range == "*/*" {
            Some(0)
        } else {
            None
        };
        if let Some(slot) = message {
            self.message[slot].get_or_insert(weight);
        }
        let html = match page_parameters {
            None => None,
            Some(false) if range.eq_ignore_ascii_case("text/*") => Some(0),
            Some(true) if range.eq_ignore_ascii_case("text/*") => Some(1),
            Some(false) if range.eq_ignore_ascii_case("text/html") => Some(2),
            Some(true) if range.eq_ignore_ascii_case("text/html") => Some(3),
            Some(_) => None,
        };
        if let Some(slot) = html {
            self.html[slot].get_or_insert(weight);
        }
    }

    /// Whether `Accept` is absent or allows a DNS message: the most specific range of the type,
    /// `application/*` and `*/*` has a weight above zero. So `application/dns-message;q=0`
    /// refuses the type even beside `*/*`.
    fn accepts(&self) -> bool {
        !self.present || most_specific(&self.message).is_some_and(|weight| weight > 0)
    }

    /// Whether `Accept` asks for the page before a DNS message: `text/html` has a weight above
    /// zero, and at least that of `application/dns-message`. `*/*` counts for neither, so a client
    /// that names no type, such as curl, gets the answer of today. With no `Accept`, no page.
    fn prefers_html(&self) -> bool {
        let html = most_specific(&self.html).unwrap_or(0);
        let message = most_specific(&self.message[1..]).unwrap_or(0);
        html > 0 && html >= message
    }
}

/// Whether a parameter value is `utf-8`, in any case, as a token or as a quoted string whose
/// quoted pairs are decoded first (RFC 9110 section 5.6.4), so `"utf\-8"` is `utf-8`. A quoted
/// string that does not close where the value ends is no value of the page.
fn is_utf8_charset(value: &str) -> bool {
    let Some(quoted) = value.strip_prefix('"') else {
        return value.eq_ignore_ascii_case("utf-8");
    };
    let mut expected = "utf-8".bytes();
    let mut octets = quoted.bytes();
    while let Some(octet) = octets.next() {
        let octet = match octet {
            // The closing quote must end the value, and every octet of `utf-8` must be read.
            b'"' => return octets.next().is_none() && expected.next().is_none(),
            b'\\' => match octets.next() {
                Some(escaped) => escaped,
                None => return false,
            },
            other => other,
        };
        if expected.next() != Some(octet.to_ascii_lowercase()) {
            return false;
        }
    }
    false
}

/// The weight of the most specific slot that holds one, of slots least specific first.
fn most_specific(slots: &[Option<u16>]) -> Option<u16> {
    slots.iter().rev().find_map(|slot| *slot)
}

/// A weight as RFC 9110 section 12.4.2 writes one, in thousandths: `0` to `1`, with at most three
/// decimals. `None` for any other text.
fn quality(value: &str) -> Option<u16> {
    let value = value.trim();
    let (whole, decimals) = value.split_once('.').unwrap_or((value, ""));
    if decimals.len() > 3 || !decimals.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let thousandths = decimals
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0_u16, |sum, digit| sum * 10 + u16::from(digit - b'0'));
    match whole {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

/// Whether a variable of the query is named `dns` once its name is percent-decoded, so that any
/// spelling of the variable of RFC 8484 section 4.1 keeps the DoH path: `dn%73` and `%64%6E%73`
/// are `dns`, and `dN%73` and `%64NS` are not. A `%` that two hex digits do not follow stays as it is. The name is
/// the text before the first `=` of a pair, or the whole pair.
fn names_dns(query: &str) -> bool {
    query.split('&').any(|pair| {
        let name = pair
            .split_once('=')
            .map_or(pair, |(name, _)| name)
            .as_bytes();
        let mut decoded = Decoded { rest: name };
        decoded.next() == Some(b'd')
            && decoded.next() == Some(b'n')
            && decoded.next() == Some(b's')
            && decoded.next().is_none()
    })
}

/// The octets of a percent-encoded text, decoded once.
struct Decoded<'a> {
    rest: &'a [u8],
}

impl Iterator for Decoded<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let (&first, rest) = self.rest.split_first()?;
        let hex = |octet: u8| char::from(octet).to_digit(16);
        if first == b'%'
            && let Some((Some(high), Some(low))) =
                rest.get(..2).map(|two| (hex(two[0]), hex(two[1])))
        {
            self.rest = &rest[2..];
            // Two hex digits make one octet, so the sum fits.
            return u8::try_from(high * 16 + low).ok();
        }
        self.rest = rest;
        Some(first)
    }
}

/// The parts of `text` between the `separator`s that stand outside a quoted string. A backslash
/// inside quotes escapes the next character, as RFC 9110 section 5.6.4 writes a quoted pair. A
/// quote that never closes runs to the end. It allocates nothing, and reads each character once.
fn split_outside_quotes(text: &str, separator: char) -> impl Iterator<Item = &str> {
    let mut rest = Some(text);
    std::iter::from_fn(move || {
        let current = rest?;
        let (mut quoted, mut escaped) = (false, false);
        for (index, character) in current.char_indices() {
            match character {
                _ if escaped => escaped = false,
                '\\' if quoted => escaped = true,
                '"' => quoted = !quoted,
                c if c == separator && !quoted => {
                    rest = Some(&current[index + c.len_utf8()..]);
                    return Some(&current[..index]);
                }
                _ => {}
            }
        }
        rest = None;
        Some(current)
    })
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
            help: None,
        }
    }

    /// The query of an answer that is one.
    fn query(wanted: Result<Wanted<'_>, Refusal>) -> Result<Query, Refusal> {
        wanted.map(|wanted| match wanted {
            Wanted::Query(query) => query,
            Wanted::Page(page) => panic!("a page where a query was due: {page:?}"),
        })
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
        let by_get = query(read(&method, &uri, &HeaderMap::new(), &[], &open)).unwrap();
        let (method, uri, headers) = post();
        let by_post = query(read(&method, &uri, &headers, &message(), &open)).unwrap();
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
        let read_as =
            |headers: &HeaderMap| query(read(&method, &uri, headers, &message(), &trusted));
        assert_eq!(
            read_as(&headers).unwrap().client,
            Some("198.51.100.7".parse().unwrap()),
            "the last entry of the last field"
        );
        let untrusted = query(read(
            &method,
            &uri,
            &headers,
            &message(),
            &rules(&name, false, false),
        ));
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

    /// The `Accept` of the three browsers, the same for each.
    const BROWSER: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

    fn page() -> Page {
        let site = super::super::help::Site {
            name: Some("dns.example.net"),
            path: "/dns-query",
            tls_ports: &[],
            quic_ports: &[],
        };
        Page::new(&site, super::super::help::Door::Direct(443))
    }

    /// A request with these `Accept` fields, to the path or elsewhere, by a method, with a body.
    fn ask<'a>(
        method: Method,
        target: &str,
        accept: &[&str],
        body: &[u8],
        rules: &Rules<'a>,
    ) -> Result<Wanted<'a>, Refusal> {
        let mut headers = HeaderMap::new();
        for field in accept {
            headers.append(ACCEPT, HeaderValue::from_str(field).unwrap());
        }
        if method == Method::POST {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        }
        read(&method, &target.parse().unwrap(), &headers, body, rules)
    }

    /// A GET with no `dns` whose `Accept` prefers HTML gets the page that the rules hold, by a
    /// browser, by `text/*`, by equal weights, by the charset of the page, and by a second field.
    /// A name that only starts like `dns`, or decodes to something else, is no `dns`. Break: a
    /// reader that ignores `Accept`, or one that reads `*/*` as HTML.
    #[test]
    fn a_browser_get_with_no_dns_gets_the_page() {
        let name = header();
        let page = page();
        let on = Rules {
            help: Some(&page),
            ..rules(&name, false, false)
        };
        for accept in [
            &[BROWSER][..],
            &["text/*"],
            &["text/html, application/dns-message"],
            &["text/html;q=0.5, application/*;q=0.4"],
            &["text/html;charset=utf-8;q=0.2, text/html;q=0, application/dns-message;q=0.1"],
            &["text/html;charset=\"UTF-8\""],
            &["application/dns-message;q=0.1", "text/html"],
            &["text/html;level=1;q=0, text/html"],
            &[r#"text/html;charset="utf\-8""#],
            &[r#"text/html;charset="UTF-8";q=0.1, text/html;q=0"#],
            &["text/*;charset=utf-8;q=1, text/*;q=0"],
            &["text/*;q=0, text/*;charset=utf-8"],
        ] {
            match ask(Method::GET, "/dns-query", accept, &[], &on) {
                Ok(Wanted::Page(got)) => assert!(std::ptr::eq(got, &page), "{accept:?}"),
                other => panic!("{accept:?}: {other:?}"),
            }
        }
        for target in [
            "/dns-query?",
            "/dns-query?x=1",
            "/dns-query?dnsx=1",
            "/dns-query?xdns=1",
            "/dns-query?dn%7=1",
            "/dns-query?dn%2573=1",
            "/dns-query?DNS=AA",
            "/dns-query?d%4Es=AA",
        ] {
            assert!(
                matches!(
                    ask(Method::GET, target, &[BROWSER], &[], &on),
                    Ok(Wanted::Page(_))
                ),
                "{target}"
            );
        }
    }

    /// Where `Accept` does not prefer HTML, the page changes nothing: the answer is the one of a
    /// reader with no page. Break: `*/*` read as HTML, a weight of zero read as one, or a range
    /// with a parameter that the page lacks read as the page.
    #[test]
    fn an_accept_that_does_not_prefer_html_keeps_the_answer_of_today() {
        let name = header();
        let page = page();
        let off = rules(&name, false, false);
        let on = Rules {
            help: Some(&page),
            ..off.clone()
        };
        for (accept, refusal) in [
            (&["*/*"][..], Refusal::BadParameter),
            (&[], Refusal::BadParameter),
            (&["text/html;q=0"], Refusal::NotAcceptable),
            (
                &["text/html;q=0.5, application/dns-message"],
                Refusal::BadParameter,
            ),
            (
                &["text/*;q=0.3, application/*;q=0.4"],
                Refusal::BadParameter,
            ),
            (
                &["text/html;level=1;q=1,text/html;q=0,application/dns-message;q=0"],
                Refusal::NotAcceptable,
            ),
            (&["text/html;level=1"], Refusal::NotAcceptable),
            (&["text/html;charset=latin1"], Refusal::NotAcceptable),
            (&["text/html;q=0.5;foo"], Refusal::NotAcceptable),
            // A quoted pair is decoded before the match, so this range forbids the page and,
            // more specific than the bare type, decides (RFC 9110 section 5.6.4).
            (
                &[r#"text/html;charset="utf\-8";q=0,text/html;q=1"#],
                Refusal::NotAcceptable,
            ),
            (&[r#"text/html;charset="utf-8\""#], Refusal::NotAcceptable),
            (&[r#"text/html;charset="utf-8"x"#], Refusal::NotAcceptable),
            // A wildcard with the parameters of the page is more specific than a bare one, in
            // either order of the two.
            (
                &["text/*;q=1,text/*;charset=utf-8;q=0"],
                Refusal::NotAcceptable,
            ),
            (
                &["text/*;charset=utf-8;q=0,text/*;q=1"],
                Refusal::NotAcceptable,
            ),
            (&["text/html;q=2"], Refusal::NotAcceptable),
            (&["text/plain, application/json"], Refusal::NotAcceptable),
        ] {
            let today = ask(Method::GET, "/dns-query", accept, &[], &off);
            assert_eq!(today, Err(refusal), "{accept:?}, with no page");
            assert_eq!(
                ask(Method::GET, "/dns-query", accept, &[], &on),
                Err(refusal),
                "{accept:?}"
            );
        }
    }

    /// A variable that decodes to `dns`, however it is spelled, valued or repeated, keeps the DoH
    /// path and its answer of today, with a browser `Accept`. Break: `names_dns` that reads the
    /// raw name alone, or the first pair alone.
    #[test]
    fn a_dns_variable_in_any_spelling_keeps_the_doh_path() {
        let name = header();
        let page = page();
        let off = rules(&name, false, false);
        let on = Rules {
            help: Some(&page),
            ..off.clone()
        };
        let good = encoded(&message());
        for (target, accept, answer) in [
            (
                "/dns-query?dns=A".to_owned(),
                BROWSER,
                Err(Refusal::BadParameter),
            ),
            (
                "/dns-query?dns=AAA".to_owned(),
                BROWSER,
                Err(Refusal::TooShort),
            ),
            (
                "/dns-query?dns=".to_owned(),
                BROWSER,
                Err(Refusal::TooShort),
            ),
            (
                "/dns-query?dns=x&dns=y".to_owned(),
                BROWSER,
                Err(Refusal::BadParameter),
            ),
            (
                "/dns-query?dns".to_owned(),
                BROWSER,
                Err(Refusal::BadParameter),
            ),
            (
                "/dns-query?x=1&dn%73=AA".to_owned(),
                BROWSER,
                Err(Refusal::BadParameter),
            ),
            (
                "/dns-query?%64%6e%73=AA".to_owned(),
                BROWSER,
                Err(Refusal::BadParameter),
            ),
            (
                "/dns-query?%64%6E%73".to_owned(),
                BROWSER,
                Err(Refusal::BadParameter),
            ),
            (
                "/dns-query?d%6Es=AA".to_owned(),
                BROWSER,
                Err(Refusal::BadParameter),
            ),
            (
                "/dns-query?dn%73=AA".to_owned(),
                "application/json",
                Err(Refusal::NotAcceptable),
            ),
            (
                format!("/dns-query?ct=x&dns={good}"),
                BROWSER,
                Ok(Wanted::Query(Query {
                    message: message(),
                    client: None,
                })),
            ),
        ] {
            assert_eq!(
                ask(Method::GET, &target, &[accept], &[], &off),
                answer,
                "{target} off"
            );
            assert_eq!(
                ask(Method::GET, &target, &[accept], &[], &on),
                answer,
                "{target}"
            );
        }
    }

    /// The checks of trust, path, method and client come before the page and keep their answers,
    /// and a POST never gets the page, with any query. Break: the page moved before any of them.
    #[test]
    fn the_checks_of_trust_path_and_method_keep_their_answers() {
        let name = header();
        let page = page();
        let with = |trusted: bool, proxy_only: bool| Rules {
            help: Some(&page),
            ..rules(&name, trusted, proxy_only)
        };
        let accept = &[BROWSER][..];
        assert_eq!(
            ask(Method::GET, "/dns-query", accept, &[], &with(false, true)),
            Err(Refusal::Untrusted)
        );
        for target in ["/other", "/dns-query/", "/DNS-QUERY"] {
            assert_eq!(
                ask(Method::GET, target, accept, &[], &with(false, false)),
                Err(Refusal::NotFound),
                "{target}"
            );
        }
        for method in [Method::HEAD, Method::PUT, Method::OPTIONS] {
            assert_eq!(
                ask(
                    method.clone(),
                    "/dns-query",
                    accept,
                    &[],
                    &with(false, false)
                ),
                Err(Refusal::Method),
                "{method}"
            );
        }
        assert_eq!(
            ask(Method::GET, "/dns-query", accept, &[], &with(true, true)),
            Err(Refusal::NoClient),
            "a trusted proxy that names no client"
        );
        for target in ["/dns-query", "/dns-query?x=1"] {
            assert_eq!(
                query(ask(
                    Method::POST,
                    target,
                    accept,
                    &message(),
                    &with(false, false)
                )),
                Ok(Query {
                    message: message(),
                    client: None,
                }),
                "{target}"
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(BROWSER));
        assert_eq!(
            read(
                &Method::POST,
                &Uri::from_static("/dns-query"),
                &headers,
                &message(),
                &with(false, false),
            ),
            Err(Refusal::MediaType),
            "a POST with no Content-Type"
        );
        // A trusted proxy that names its client gets the page, as a client does.
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(BROWSER));
        headers.insert(&name, HeaderValue::from_static("192.0.2.7"));
        assert!(matches!(
            read(
                &Method::GET,
                &Uri::from_static("/dns-query"),
                &headers,
                &[],
                &with(true, true),
            ),
            Ok(Wanted::Page(_))
        ));
    }

    /// The reader of `Accept` stays right on many fields, on a long field, on separators inside
    /// quotes and an escaped quote, and on a quote that never closes, which runs to the end of its
    /// field. Break: a split that ignores quotes, or one that reads the first field alone.
    #[test]
    fn the_reader_of_accept_holds_on_hard_fields() {
        let name = header();
        let page = page();
        let on = Rules {
            help: Some(&page),
            ..rules(&name, false, false)
        };
        let many: Vec<&str> = std::iter::repeat_n("text/plain", 1000)
            .chain(["text/html"])
            .collect();
        assert!(matches!(
            ask(Method::GET, "/dns-query", &many, &[], &on),
            Ok(Wanted::Page(_))
        ));
        let long = format!("{}text/html", "text/plain;q=0.5, ".repeat(1000));
        assert!(long.len() > 16 * 1024);
        assert!(matches!(
            ask(Method::GET, "/dns-query", &[&long], &[], &on),
            Ok(Wanted::Page(_))
        ));
        for hidden in [
            r#"text/plain;x="a, text/html""#,
            r#"text/plain;x="a\", text/html""#,
            r#"text/plain;x="a, text/html"#,
            r#"text/plain;x="a;q=0", text/plain"#,
        ] {
            assert_eq!(
                ask(Method::GET, "/dns-query", &[hidden], &[], &on),
                Err(Refusal::NotAcceptable),
                "{hidden}"
            );
        }
        // The quote that never closes ends with its field, so the next field is read.
        assert!(matches!(
            ask(
                Method::GET,
                "/dns-query",
                &[r#"text/plain;x="a"#, "text/html"],
                &[],
                &on
            ),
            Ok(Wanted::Page(_))
        ));
    }

    /// A weight in thousandths, as RFC 9110 section 12.4.2 writes one.
    #[test]
    fn a_weight_reads_in_thousandths() {
        for (text, weight) in [
            ("0", Some(0)),
            ("0.5", Some(500)),
            ("0.05", Some(50)),
            ("0.001", Some(1)),
            ("1", Some(1000)),
            ("1.", Some(1000)),
            ("1.000", Some(1000)),
            (" 0.25 ", Some(250)),
            ("1.001", None),
            ("0.0001", None),
            ("2", None),
            ("", None),
            ("0.5a", None),
            ("-0", None),
        ] {
            assert_eq!(quality(text), weight, "{text:?}");
        }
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
