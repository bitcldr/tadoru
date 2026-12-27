//! The reader of the metadata, and the addresses in them.

use serde_json::{Value, json};
use tadoru_core::PeerName;

use super::fixtures::{ISSUER, METADATA, issuer, with, without};
use crate::{
    ANSWER_MAX, Field, HttpsUrl, Issuer, JsonProblem, Listed, Metadata, MetadataProblem, UrlProblem,
};

fn good() -> Value {
    serde_json::from_str(METADATA).unwrap()
}

fn read(document: &Value) -> Result<Metadata, MetadataProblem> {
    Metadata::read(document.to_string().as_bytes(), &issuer())
}

fn problem(changes: Value) -> Option<MetadataProblem> {
    read(&with(good(), changes)).err()
}

#[test]
fn the_metadata_of_a_provider_read() {
    let small = read(&good()).unwrap();
    assert_eq!(small.issuer().as_str(), ISSUER);
    assert_eq!(
        small.authorization_endpoint().as_str(),
        "https://id.example/authorize"
    );
    assert_eq!(small.token_endpoint().as_str(), "https://id.example/token");
    assert_eq!(small.jwks_uri().as_str(), "https://id.example/keys");
    assert_eq!(small.userinfo_endpoint(), None);
    assert!(!small.sends_iss());
    assert_eq!(small.pkce(), Listed::NotSaid);

    let full = read(&with(
        good(),
        json!({
            "authorization_endpoint": "https://login.example:8443/a?tenant=1",
            "userinfo_endpoint": "https://api.example/me",
            "authorization_response_iss_parameter_supported": true,
            "code_challenge_methods_supported": ["plain", "S256"],
            "id_token_signing_alg_values_supported": ["HS256", "PS256", "ES256"],
        }),
    ))
    .unwrap();
    // An endpoint can be on another host, and keeps its query.
    let start = full.authorization_endpoint();
    assert_eq!(start.peer(), &PeerName::parse("login.example").unwrap());
    assert_eq!(
        (start.port(), start.target()),
        (8443, "/a?tenant=1".to_owned())
    );
    assert_eq!(
        full.userinfo_endpoint().unwrap().as_str(),
        "https://api.example/me"
    );
    assert!(full.sends_iss());
    assert_eq!(full.pkce(), Listed::Yes);
    let plain = json!({"code_challenge_methods_supported": ["plain"]});
    assert_eq!(read(&with(good(), plain)).unwrap().pkce(), Listed::No);
}

/// Break: compare with the `/` at the end taken off.
#[test]
fn the_metadata_name_the_issuer_that_was_asked() {
    for other in [
        "https://id.example/o/tadoru",
        "https://id.example/o/tadoru//",
        "https://id.example/o/Tadoru/",
        "https://other.example/",
    ] {
        assert_eq!(
            problem(json!({"issuer": other})),
            Some(MetadataProblem::AnotherIssuer)
        );
    }
    // The other way: the issuer is set with no `/`, and the provider names itself with one.
    let bare = Issuer::parse("https://id.example/o/tadoru").unwrap();
    let read = |document: Value| Metadata::read(document.to_string().as_bytes(), &bare).err();
    assert_eq!(read(good()), Some(MetadataProblem::AnotherIssuer));
    assert_eq!(
        read(with(
            good(),
            json!({"issuer": "https://id.example/o/tadoru"})
        )),
        None
    );
}

/// Each endpoint is checked by itself. Break: leave one of them out.
#[test]
fn each_endpoint_has_to_be_an_https_address() {
    let userinfo = json!({"userinfo_endpoint": "https://id.example/me"});
    let good = with(good(), userinfo);
    for field in [
        Field::AuthorizationEndpoint,
        Field::TokenEndpoint,
        Field::JwksUri,
        Field::UserinfoEndpoint,
    ] {
        for (text, problem) in [
            ("http://id.example/x", UrlProblem::NotHttps),
            ("https://user@id.example/x", UrlProblem::User),
            ("https://id.example/x#y", UrlProblem::Fragment),
            ("https://id.example/x\r\nHost: y", UrlProblem::Character),
        ] {
            let document = with(good.clone(), json!({(field.name()): text}));
            assert_eq!(
                read(&document).err(),
                Some(MetadataProblem::Address(field, problem)),
                "{field:?} {text}"
            );
        }
        let document = with(good.clone(), json!({(field.name()): null}));
        assert_eq!(
            read(&document).err(),
            Some(MetadataProblem::WrongForm(field))
        );
        let expected = match field {
            Field::UserinfoEndpoint => None,
            field => Some(MetadataProblem::Missing(field)),
        };
        assert_eq!(read(&without(good.clone(), field.name())).err(), expected);
    }
    assert_eq!(
        read(&without(good, "issuer")).err(),
        Some(MetadataProblem::Missing(Field::Issuer))
    );
}

#[test]
fn a_member_of_another_form_is_refused() {
    for field in [
        Field::Issuer,
        Field::SigningAlgorithms,
        Field::CodeChallengeMethods,
        Field::ClientAuthMethods,
        Field::SendsIss,
    ] {
        for form in [json!(1), json!(null), json!([1])] {
            assert_eq!(
                problem(json!({(field.name()): form})),
                Some(MetadataProblem::WrongForm(field)),
                "{field:?} {form}"
            );
        }
    }
}

/// A provider that signs with a shared secret alone gets a text of its own, before a login fails.
#[test]
fn a_provider_has_to_sign_with_an_algorithm_of_ours() {
    let listed = |words: Value| problem(json!({"id_token_signing_alg_values_supported": words}));
    assert_eq!(listed(json!(["HS256", "RS256"])), None);
    assert_eq!(
        listed(json!(["HS256"])),
        Some(MetadataProblem::SharedSecretAlone)
    );
    assert_eq!(
        listed(json!(["none", "HS512"])),
        Some(MetadataProblem::SharedSecretAlone)
    );
    for ours in ["RS256", "ES256", "EdDSA", "Ed25519"] {
        assert_eq!(listed(json!([ours])), None, "{ours}");
    }
    for other in ["Ed448", "ESP256"] {
        assert_eq!(
            listed(json!([other])),
            Some(MetadataProblem::NoAlgorithm),
            "{other}"
        );
    }
    assert_eq!(listed(json!(["RS512"])), Some(MetadataProblem::NoAlgorithm));
    assert_eq!(listed(json!([])), Some(MetadataProblem::NoAlgorithm));
}

#[test]
fn the_document_has_bounds() {
    let read = |body: &str| Metadata::read(body.as_bytes(), &issuer()).err();
    let padded = |length: usize| format!("{METADATA}{}", " ".repeat(length - METADATA.len()));
    assert_eq!(read(&padded(ANSWER_MAX)), None);
    assert_eq!(
        read(&padded(ANSWER_MAX + 1)),
        Some(MetadataProblem::TooLong)
    );
    let deep = |lists: usize| {
        let nested = format!("{}{}", "[".repeat(lists), "]".repeat(lists));
        read(&METADATA.replacen('{', &format!(r#"{{"deep":{nested},"#), 1))
    };
    assert_eq!(deep(31), None);
    assert_eq!(deep(32), Some(MetadataProblem::Json(JsonProblem::TooDeep)));
    let twice = METADATA.replacen('{', r#"{"issuer":"https://other.example/","#, 1);
    assert_eq!(
        read(&twice),
        Some(MetadataProblem::Json(JsonProblem::Repeated))
    );
    assert_eq!(
        read("<html>"),
        Some(MetadataProblem::Json(JsonProblem::Syntax))
    );
    assert_eq!(read("[]"), Some(MetadataProblem::NotObject));
}

/// The table is a file, so that a test of the settings can hold its own rule to the same lines.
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
