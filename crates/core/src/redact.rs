//! How text that can hold a credential, such as a URL, shows in an error or a log line. A URL shows
//! its scheme and its host alone, such as `https://lists.example` (decision 478,
//! `11-console-parity/04-logs-and-stats.md`, task 8s).
//!
//! A URL can carry a credential in its userinfo, its path or its query, plain or percent-encoded,
//! and a refused URL has passed no check that rules one out. So a refusal or a failure names the
//! setting or the source, and shows the URL through [`shown`], which keeps the parts that only
//! name a place and drops the rest.
//!
//! It lives here because every crate that shows a URL to a person needs the one rule: `config` for
//! the settings that hold a URL, `acme` for the authority, `blocklist-sources` for a source, and
//! `api` for the target of the DNS client.

/// The scheme and the host of `text`, with its port where one reads, such as
/// `https://lists.example` or `https://[2001:db8::1]:8443`. A scheme is letters, digits, `+`, `-`
/// and `.`, from a letter. A host is letters, digits, `-` and `.`, or an IPv6 address in square
/// brackets, shown in its standard form. Where a part does not read so, the answer is the words
/// "a URL that does not read".
/// The userinfo, the path, the query and the fragment never come back.
#[must_use]
pub fn shown(text: &str) -> String {
    shown_parts(text.trim()).unwrap_or_else(|| String::from("a URL that does not read"))
}

/// [`shown`] of an entry that a list of addresses can follow after a space or a `(`, such as an
/// entry of `forwarders`: `tls://dns.example (192.0.2.1)` is `tls://dns.example`.
///
/// The userinfo is dropped before the list is cut off, because a user or a password can hold a `(`
/// or a space too: the authority runs to the first `/`, `?` or `#`, its place starts after its last
/// `@`, and the place ends at its first space or `(` (review CC-A-001). So
/// `https://admin:12(34@dns.example/dns-query` is `https://dns.example`.
#[must_use]
pub fn shown_entry(text: &str) -> String {
    let text = text.trim();
    let Some((scheme, rest)) = text.split_once("://") else {
        return shown(text);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let place = authority
        .rsplit_once('@')
        .map_or(authority, |(_, place)| place);
    let place = place
        .split(|c: char| c.is_whitespace() || c == '(')
        .next()
        .unwrap_or_default();
    shown(&format!("{scheme}://{place}"))
}

fn shown_parts(text: &str) -> Option<String> {
    let (scheme, rest) = text.split_once("://")?;
    let mut letters = scheme.chars();
    let first = letters.next()?;
    if !first.is_ascii_alphabetic()
        || !letters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // The userinfo ends at the last `@`, and only the place after it is shown.
    let place = authority
        .rsplit_once('@')
        .map_or(authority, |(_, place)| place);
    let (host, port) = match place.strip_prefix('[') {
        Some(literal) => {
            let (inner, after) = literal.split_once(']')?;
            // An IPv6 address alone, as the standard library reads one (review LS1-004).
            let address: std::net::Ipv6Addr = inner.parse().ok()?;
            (format!("[{address}]"), port_of(after)?)
        }
        None => {
            let (host, after) = match place.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (place, None),
            };
            if host.is_empty()
                || !host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
            {
                return None;
            }
            let port = match after {
                None => None,
                Some(port) => Some(digits_of(port)?),
            };
            (host.to_ascii_lowercase(), port)
        }
    };
    let scheme = scheme.to_ascii_lowercase();
    Some(match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

/// The port after an IPv6 literal: nothing, or `:` and digits.
fn port_of(after: &str) -> Option<Option<u16>> {
    match after.strip_prefix(':') {
        None if after.is_empty() => Some(None),
        None => None,
        Some(port) => digits_of(port).map(Some),
    }
}

fn digits_of(port: &str) -> Option<u16> {
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|octet| octet.is_ascii_digit()) {
        return None;
    }
    port.parse().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Each part that can carry a credential is dropped, plain or percent-encoded, and the place
    /// stays. Breaks: the path kept; the userinfo kept.
    #[test]
    fn a_url_shows_its_scheme_and_its_host_alone() {
        let cases = [
            ("https://lists.example/list.txt", "https://lists.example"),
            ("ftp://user:hunter2@example.test/list", "ftp://example.test"),
            (
                "https://example.test/list?token=hunter2",
                "https://example.test",
            ),
            ("https://example.test/hunter2/list", "https://example.test"),
            (
                "https://us%65r:hunter%32@example.test/",
                "https://example.test",
            ),
            ("https://example.test/%68unter2#x", "https://example.test"),
            ("HTTPS://Lists.Example:8443/x", "https://lists.example:8443"),
            (
                "https://[2001:db8::1]:8443/x?y",
                "https://[2001:db8::1]:8443",
            ),
            ("tls://user:hunter2@192.0.2.1", "tls://192.0.2.1"),
            ("https://[::ffff:192.0.2.1]/x", "https://[::ffff:192.0.2.1]"),
            ("https://[2001:DB8::1]/x", "https://[2001:db8::1]"),
            ("  https://example.test  ", "https://example.test"),
        ];
        for (text, shown_as) in cases {
            assert_eq!(shown(text), shown_as, "{text}");
        }
    }

    /// An entry shows the place of its authority, with the userinfo dropped before the list of
    /// addresses is cut off, so a `(` or a space in a user or a password shows neither (review
    /// CC-A-001). Break: cut at the last `(` before the userinfo is dropped.
    #[test]
    fn an_entry_shows_its_place_before_its_list_of_addresses() {
        let cases = [
            ("tls://dns.example (192.0.2.1)", "tls://dns.example"),
            ("tls://dns.example(192.0.2.1)", "tls://dns.example"),
            (
                "https://dns.example/q(v1) (192.0.2.1)",
                "https://dns.example",
            ),
            (
                "https://admin:hunter2(@dns.example/dns-query",
                "https://dns.example",
            ),
            (
                "https://ad(min:hun ter2@dns.example:8443/q (192.0.2.1)",
                "https://dns.example:8443",
            ),
            (
                "quic://[2001:db8::1]:853 (2001:db8::1)",
                "quic://[2001:db8::1]:853",
            ),
            (
                "tls://dns.example:x (192.0.2.1)",
                "a URL that does not read",
            ),
            ("dns.example", "a URL that does not read"),
        ];
        for (text, shown_as) in cases {
            assert_eq!(shown_entry(text), shown_as, "{text}");
        }
    }

    /// A URL whose scheme or host does not read shows no part of itself. Break: a host shown as it
    /// is, whatever it holds.
    #[test]
    fn a_url_that_does_not_read_shows_nothing_of_itself() {
        for text in [
            "hunter2",
            "://example.test",
            "1https://example.test",
            "https://hunter2 spaced/x",
            "https://exa%6Dple.test/x",
            "https://example.test:hunter2/x",
            "https://example.test:99999",
            "https://[hunter2]/x",
            "https://[deadbeef]/x",
            "https://[::::]/x",
            "https://[1.2.3.4]/x",
            "https://[::1%25hunter2]/x",
            "https://[2001:db8::1]hunter2",
            "https:///x",
            "",
        ] {
            assert_eq!(shown(text), "a URL that does not read", "{text}");
        }
    }
}
