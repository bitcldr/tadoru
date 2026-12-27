//! The addresses, the issuer and the client of a provider.

use super::{HttpsUrl, Issuer, UrlProblem, are_scopes, is_client_id};
use crate::PeerName;

/// Each line is a verdict, the text of an issuer, and the address of its metadata or the reason of
/// the refusal. Breaks: take a query; take off two `/`; add the rest to the text with its `/`.
#[test]
fn the_issuers_of_the_table_read_as_it_says() {
    let table = include_str!("../../tests/fixtures/issuers.tsv");
    let mut verdicts = (0, 0);
    for line in table.lines().filter(|line| !line.starts_with('#')) {
        let [verdict, text, rest] = line.split('\t').collect::<Vec<_>>()[..] else {
            panic!("{line}");
        };
        let read = Issuer::parse(text);
        match verdict {
            "accepted" => {
                let issuer = read.map_err(|problem| (text, problem)).unwrap();
                assert_eq!(issuer.as_str(), text);
                let address = issuer.metadata_url();
                assert_eq!(address.as_str(), rest);
                assert_eq!(
                    HttpsUrl::parse(rest),
                    Ok(address),
                    "each part fits the text"
                );
                verdicts.0 += 1;
            }
            "refused" => {
                assert_eq!(format!("{:?}", read.unwrap_err()), rest, "{text}");
                verdicts.1 += 1;
            }
            other => panic!("{other}"),
        }
    }
    assert!(verdicts.0 >= 8 && verdicts.1 >= 20, "{verdicts:?}");
}

#[test]
fn an_address_has_a_bound() {
    let address = |length: usize| {
        let start = "https://id.example/";
        format!("{start}{}", "a".repeat(length - start.len()))
    };
    assert!(HttpsUrl::parse(&address(2048)).is_ok());
    assert_eq!(HttpsUrl::parse(&address(2049)), Err(UrlProblem::TooLong));
    assert_eq!(Issuer::parse(&address(2049)), Err(UrlProblem::TooLong));
}

/// A browser changes each of these before it sends the request, and this server does not. A tab and
/// the ends of a line cannot stand in the table of the issuers.
#[test]
fn an_address_that_a_browser_changes_is_refused() {
    for path in [
        ".",
        "..",
        "./a",
        "../a",
        "a/.",
        "a/..",
        "a/./b",
        "a/../b",
        "%2e",
        "%2E",
        "a/%2e%2E/b",
        ".%2e",
        "%2E./b",
        "a/..?b",
        "a//../b",
    ] {
        assert_eq!(
            HttpsUrl::parse(&format!("https://id.example/{path}")),
            Err(UrlProblem::DotSegment),
            "{path}"
        );
    }
    for path in [
        "...",
        "%2e%2e%2e",
        "a.",
        ".a",
        "a..b",
        "%252e",
        "?a=/../b",
        "a?/./",
    ] {
        let text = format!("https://id.example/{path}");
        assert!(HttpsUrl::parse(&text).is_ok(), "{path}");
    }
    for (rest, problem) in [
        ("/a\\..\\b", UrlProblem::Character),
        ("/a\tb", UrlProblem::Character),
        ("/.\t./b", UrlProblem::Character),
        ("/a\nb", UrlProblem::Character),
        ("/a\rb", UrlProblem::Character),
        ("/a#b", UrlProblem::Fragment),
        ("/#/../b", UrlProblem::Fragment),
        ("./a", UrlProblem::Host),
        (".:443/a", UrlProblem::Host),
        (".", UrlProblem::Host),
    ] {
        let text = format!("https://id.example{rest}");
        assert_eq!(HttpsUrl::parse(&text), Err(problem), "{text:?}");
    }
}

/// The path and the query are those of RFC 3986, so each reader splits them alike. Breaks: a raw
/// backtick; a `%` with no two digits after it; the rules of the path alone.
#[test]
fn a_path_and_a_query_hold_the_characters_of_their_grammar() {
    let read = |rest: &str| HttpsUrl::parse(&format!("https://id.example/{rest}")).err();
    for good in ["a-._~!$&'()*+,;=:@/%C3%a9", "?a-._~!$&'()*+,;=:@/?%C3%a9"] {
        assert_eq!(read(good), None, "{good}");
    }
    for bad in ["`", "{", "}", "|", "^", "[", "]"] {
        assert_eq!(read(bad), Some(UrlProblem::Character), "{bad}");
        assert_eq!(
            read(&format!("?{bad}")),
            Some(UrlProblem::Character),
            "?{bad}"
        );
    }
    for bad in ["%", "%4", "%4/", "%g0", "%0g", "a%", "?%", "?a=%2", "?%zz"] {
        assert_eq!(read(bad), Some(UrlProblem::Escape), "{bad}");
    }
}

/// The parts that a request needs.
#[test]
fn an_address_gives_its_parts() {
    for (text, peer, port, target) in [
        ("https://id.example", "id.example", 443, "/"),
        ("https://id.example?a=b", "id.example", 443, "/?a=b"),
        (
            "https://ID.example:8443/a/?b=/c",
            "id.example",
            8443,
            "/a/?b=/c",
        ),
        ("https://192.0.2.1:1/a", "192.0.2.1", 1, "/a"),
        ("https://[2001:db8::1]/a", "2001:db8::1", 443, "/a"),
        ("https://[2001:db8::1]:65535", "2001:db8::1", 65535, "/"),
    ] {
        let url = HttpsUrl::parse(text).unwrap();
        assert_eq!(url.peer(), &PeerName::parse(peer).unwrap(), "{text}");
        assert_eq!(
            (url.port(), url.target().as_str()),
            (port, target),
            "{text}"
        );
    }
}

/// Breaks: an IPv6 address with no brackets; no port.
#[test]
fn the_header_host_has_the_brackets_and_the_port() {
    for (text, authority) in [
        ("https://ID.example/a", "id.example"),
        ("https://id.example:443", "id.example"),
        ("https://id.example:8443?a", "id.example:8443"),
        ("https://192.0.2.1:1/a", "192.0.2.1:1"),
        ("https://[2001:db8::1]/a", "[2001:db8::1]"),
        ("https://[::1]:8443/token", "[::1]:8443"),
    ] {
        assert_eq!(HttpsUrl::parse(text).unwrap().authority(), authority);
    }
}

/// The origin is what a browser writes. Break: the part in dots that the standard library writes.
#[test]
fn the_origin_is_that_of_a_browser() {
    for (address, origin) in [
        ("https://Id.Example:443/a?b", "https://id.example"),
        ("https://id.example:8443", "https://id.example:8443"),
        ("https://[2001:DB8:0:0::1]/", "https://[2001:db8::1]"),
        ("https://[::ffff:192.0.2.1]", "https://[::ffff:c000:201]"),
        (
            "https://[::ffff:0.0.0.1]:5343/",
            "https://[::ffff:0:1]:5343",
        ),
        ("https://[::1]:5343", "https://[::1]:5343"),
    ] {
        assert_eq!(HttpsUrl::parse(address).unwrap().origin(), origin);
    }
}

/// The bounds of a client, from both sides. Breaks: one more; a character outside of the grammar; no
/// `openid`.
#[test]
fn a_client_has_an_id_and_scopes_in_their_bounds() {
    for good in ["a", "a b:%+", &"a".repeat(1024)] {
        assert!(is_client_id(good));
    }
    for bad in ["", "a\n", "\u{e9}", &"a".repeat(1025)] {
        assert!(!is_client_id(bad));
    }
    let with = |more: Vec<String>| {
        let mut scopes = vec!["openid".to_owned()];
        scopes.extend(more);
        are_scopes(&scopes)
    };
    assert!(with(vec!["s".repeat(256); 31]));
    assert!(!with(vec!["s".to_owned(); 32]));
    for bad in ["", "a b", "a\"", "a\\", "\u{e9}", &"s".repeat(257)] {
        assert!(!with(vec![bad.to_owned()]), "{bad:?}");
    }
    assert!(!are_scopes(&["profile".to_owned()]));
}
