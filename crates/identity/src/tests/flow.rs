//! The address for the browser, and the check of what the browser brings back.

use serde_json::json;
use tadoru_core::{Secret, UnixSeconds};

use super::fixtures::{CLIENT, ISSUER, NOW, grant, provider, registration_parts, start};
use crate::form::{body, encode, members};
use crate::{
    CallbackProblem, ClientAuth, EndpointsDigest, FlowProblem, HttpsUrl, Issuer, Listed, Mark,
    Purpose, RedirectUri, Registration, RegistrationParts,
};

const CONFIRMATION: Purpose = Purpose::Confirmation {
    started_at: UnixSeconds::new(NOW),
};

/// The members of the query of `address`, decoded.
fn query(address: &str) -> Vec<(String, String)> {
    let (_, query) = address.split_once('?').unwrap();
    members(query)
        .unwrap()
        .into_iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

fn value(address: &str, name: &str) -> Option<String> {
    let mut found = query(address).into_iter().filter(|(sent, _)| sent == name);
    let first = found.next().map(|(_, value)| value);
    assert!(found.next().is_none(), "{name} is there twice in {address}");
    first
}

fn refused(change: impl FnOnce(&mut RegistrationParts)) -> Option<FlowProblem> {
    let mut parts = registration_parts();
    change(&mut parts);
    Registration::new(parts).err()
}

/// RFC 6749 appendix B prints the text and its encoding. Breaks: `%20` for a blank; the characters of
/// the text in place of its octets.
#[test]
fn a_form_is_encoded_as_the_rfc_prints_it() {
    assert_eq!(*encode(" %&+£€"), "+%25%26%2B%C2%A3%E2%82%AC");
    assert_eq!(*encode("azAZ09*-._"), "azAZ09*-._");
    assert_eq!(*encode("~/:@="), "%7E%2F%3A%40%3D");
    let sent = [("a b", "1&2=3"), ("é", "%+#")];
    let text = body(&sent);
    assert_eq!(*text, "a+b=1%262%3D3&%C3%A9=%25%2B%23");
    let read = members(&text).unwrap();
    let read: Vec<_> = read.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    assert_eq!(read, sent);
    for cut in ["a=%", "a=%4", "a=%4g", "a=%+1", "%ff=1"] {
        assert!(members(cut).is_none(), "{cut}");
    }
}

/// The first request, in full. Break: leave one member out.
#[test]
fn the_browser_gets_the_whole_request() {
    let provider = provider(registration_parts(), json!({})).unwrap();
    let address = provider.address(&start(&provider, Purpose::Login)).unwrap();
    // The challenge is the one that RFC 7636 appendix B prints for this verifier.
    assert_eq!(
        address,
        "https://id.example/authorize?response_type=code&client_id=tadoru\
         &redirect_uri=https%3A%2F%2Fdns1.lan%3A5343%2Fapi%2Fsession%2Foidc%2Fcallback\
         &scope=openid+profile&state=state-1&nonce=n-0S6_WzA2Mj\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
    );
    let fresh = provider.address(&start(&provider, CONFIRMATION)).unwrap();
    assert_eq!(fresh, format!("{address}&max_age=0"));
}

/// Break: join a value with no encoding.
#[test]
fn each_value_comes_back_from_the_address() {
    let mut parts = registration_parts();
    parts.client_id = "a&b=c#d%2B+e f".to_owned();
    parts.scopes = vec!["openid".to_owned(), "a&b=#%+".to_owned()];
    let provider = provider(parts, json!({})).unwrap();
    let mut start = start(&provider, Purpose::Login);
    start.state = Secret::new("s&t=a#t%e+");
    let address = provider.address(&start).unwrap();
    assert_eq!(value(&address, "client_id").unwrap(), "a&b=c#d%2B+e f");
    assert_eq!(value(&address, "scope").unwrap(), "openid a&b=#%+");
    assert_eq!(value(&address, "state").unwrap(), "s&t=a#t%e+");
    assert!(!address.contains('#'));
}

/// Break: put the query of the endpoint away.
#[test]
fn the_query_of_the_endpoint_stays() {
    for (endpoint, start_of) in [
        (
            "https://a.example/x?tenant=1",
            "https://a.example/x?tenant=1&response_type=code&",
        ),
        (
            "https://a.example/x?tenant=1&",
            "https://a.example/x?tenant=1&response_type=code&",
        ),
        (
            "https://a.example/x?",
            "https://a.example/x?response_type=code&",
        ),
        ("https://a.example", "https://a.example?response_type=code&"),
    ] {
        let endpoint = json!({"authorization_endpoint": endpoint});
        let provider = provider(registration_parts(), endpoint).unwrap();
        let address = provider.address(&start(&provider, Purpose::Login)).unwrap();
        assert!(address.starts_with(start_of), "{address}");
    }
}

/// Each name that this server writes, and each that changes how the answer comes back, however it is
/// written. Breaks: compare the text and not the decoded name; leave one name out of the list.
#[test]
fn an_endpoint_with_a_parameter_of_this_server_is_refused() {
    let provider_at = |query: &str| {
        let endpoint = format!("https://a.example/x?{query}");
        provider(
            registration_parts(),
            json!({"authorization_endpoint": endpoint}),
        )
        .err()
    };
    let good = provider(registration_parts(), json!({})).unwrap();
    let written = query(&good.address(&start(&good, CONFIRMATION)).unwrap());
    assert_eq!(written.len(), 9);
    let mut names: Vec<_> = written.into_iter().map(|(name, _)| name).collect();
    names.extend(["response_mode", "request", "request_uri"].map(str::to_owned));
    for name in names {
        let coded = format!("%{:02x}{}", name.as_bytes()[0], &name[1..]);
        for query in [format!("{name}=x"), format!("a=1&{coded}=x"), name.clone()] {
            assert_eq!(
                provider_at(&query),
                Some(FlowProblem::EndpointQuery),
                "{query}"
            );
        }
    }
    assert_eq!(provider_at("a=%zz"), Some(FlowProblem::EndpointQuery));
    assert_eq!(provider_at("states=1&prompt=login"), None);
}

/// The setting `client_auth` still decides. Break: read one list for the other.
#[test]
fn a_provider_must_not_leave_s256_out_of_its_list() {
    let with_pkce = |methods| {
        let methods = json!({"code_challenge_methods_supported": methods});
        provider(registration_parts(), methods).err()
    };
    assert_eq!(with_pkce(json!(["plain"])), Some(FlowProblem::NoS256));
    assert_eq!(with_pkce(json!([])), Some(FlowProblem::NoS256));
    assert_eq!(with_pkce(json!(["plain", "S256"])), None);

    let post = json!({"token_endpoint_auth_methods_supported": ["client_secret_post"]});
    let post = provider(registration_parts(), post).unwrap();
    let listed = |way| post.metadata().client_auth(way);
    assert_eq!(listed(ClientAuth::Basic), Listed::No);
    assert_eq!(listed(ClientAuth::Post), Listed::Yes);
    let silent = provider(registration_parts(), json!({})).unwrap();
    let said = silent.metadata().client_auth(ClientAuth::Basic);
    assert_eq!(said, Listed::NotSaid);
}

/// The bounds, at the limit and one past it.
#[test]
fn the_settings_have_bounds() {
    let id = |text: String| refused(|parts| parts.client_id = text);
    assert_eq!(id("a".repeat(1024)), None);
    for bad in [
        String::new(),
        "a".repeat(1025),
        "é".to_owned(),
        "a\n".to_owned(),
    ] {
        assert_eq!(id(bad), Some(FlowProblem::ClientId));
    }
    let secret = |text: String| refused(|parts| parts.client_secret = Secret::new(text));
    assert_eq!(secret("a".repeat(4096)), None);
    for bad in [String::new(), "a".repeat(4097)] {
        assert_eq!(secret(bad), Some(FlowProblem::ClientSecret));
    }
    let scopes = |scopes: Vec<String>| refused(|parts| parts.scopes = scopes);
    let openid = |more: &str| vec!["openid".to_owned(), more.to_owned()];
    assert_eq!(scopes(openid(&"a".repeat(256))), None);
    assert_eq!(scopes(vec!["openid".to_owned(); 32]), None);
    let long = "a".repeat(257);
    for bad in ["", "a b", "a\"", "a\\", "a\u{7f}", "é", long.as_str()] {
        assert_eq!(scopes(openid(bad)), Some(FlowProblem::Scopes), "{bad}");
    }
    assert_eq!(
        scopes(vec!["profile".to_owned()]),
        Some(FlowProblem::Scopes)
    );
    assert_eq!(
        scopes(vec!["openid".to_owned(); 33]),
        Some(FlowProblem::Scopes)
    );

    // Each scope is within its bound, and all of them together are too long for the address.
    let mut parts = registration_parts();
    parts.scopes = vec!["openid".to_owned()];
    parts.scopes.extend(vec!["%".repeat(256); 31]);
    let provider = provider(parts, json!({})).unwrap();
    let address = provider.address(&start(&provider, Purpose::Login));
    assert_eq!(address, Err(FlowProblem::TooLong));
}

#[test]
fn the_callback_is_on_the_host_of_the_console() {
    let of = |text: &str| RedirectUri::of(&HttpsUrl::parse(text).unwrap());
    for (console, callback) in [
        (
            "https://dns1.lan",
            "https://dns1.lan/api/session/oidc/callback",
        ),
        (
            "https://dns1.lan:5343/",
            "https://dns1.lan:5343/api/session/oidc/callback",
        ),
        (
            "https://[fd00::1]:5343",
            "https://[fd00::1]:5343/api/session/oidc/callback",
        ),
    ] {
        assert_eq!(of(console).unwrap().as_str(), callback);
    }
    for bad in [
        "https://dns1.lan/x",
        "https://dns1.lan?a",
        "https://dns1.lan//",
    ] {
        assert_eq!(of(bad), Err(FlowProblem::ConsoleAddress), "{bad}");
    }
}

/// A start of other settings makes no address and no grant. Break: leave one field out of the
/// comparison.
#[test]
fn a_login_stays_with_the_settings_that_it_began_with() {
    let good = provider(registration_parts(), json!({})).unwrap();
    let other: [fn(&mut RegistrationParts); 3] = [
        |parts| parts.mark = Mark::new([2; 16]),
        |parts| parts.client_id = "other".to_owned(),
        |parts| {
            let console = HttpsUrl::parse("https://dns2.lan").unwrap();
            parts.redirect_uri = RedirectUri::of(&console).unwrap();
        },
    ];
    let mut starts: Vec<_> = other
        .into_iter()
        .map(|change| {
            let mut parts = registration_parts();
            change(&mut parts);
            start(&provider(parts, json!({})).unwrap(), Purpose::Login)
        })
        .collect();
    let mut moved = start(&good, Purpose::Login);
    moved.issuer = Issuer::parse("https://other.example").unwrap();
    starts.push(moved);
    for start in starts {
        assert_eq!(good.address(&start), Err(FlowProblem::OtherSettings));
        let grant = good.check_callback(start, "code=code-1&state=state-1");
        assert_eq!(grant.err(), Some(CallbackProblem::OtherSettings));
    }
    // The settings of one issuer with the metadata of another.
    let mut parts = registration_parts();
    parts.issuer = Issuer::parse("https://other.example").unwrap();
    assert_eq!(
        provider(parts, json!({})).err(),
        Some(FlowProblem::AnotherIssuer)
    );
}

/// The provider changes while the browser is away, and the settings stay. The start goes through the
/// form that a caller stores. Breaks: leave one of the three out of the digest; make the digest again
/// from the new metadata.
#[test]
fn a_login_does_not_go_on_at_a_provider_that_changed() {
    let full = json!({
        "authorization_endpoint": "https://id.example/authorize", "token_endpoint": "https://id.example/token",
        "authorization_response_iss_parameter_supported": true,
    });
    let old = provider(registration_parts(), full.clone()).unwrap();
    let mut begun = start(&old, Purpose::Login);
    begun.endpoints = EndpointsDigest::new(begun.endpoints.octets());
    let answer = format!("code=code-1&state=state-1&iss={}", *encode(ISSUER));
    for change in [
        json!({"authorization_endpoint": "https://id.example/authorize2"}),
        json!({"token_endpoint": "https://other.example/token"}),
        json!({"authorization_response_iss_parameter_supported": false}),
    ] {
        let new = provider(
            registration_parts(),
            super::fixtures::with(full.clone(), change),
        )
        .unwrap();
        assert_eq!(new.address(&begun), Err(FlowProblem::OtherEndpoints));
        let grant = new.check_callback(begun.clone(), &answer);
        assert_eq!(grant.err(), Some(CallbackProblem::OtherEndpoints));
    }
    // What the login does not rely on can change.
    let keys = json!({"jwks_uri": "https://id.example/keys2"});
    let same = provider(registration_parts(), super::fixtures::with(full, keys)).unwrap();
    assert!(same.check_callback(begun, &answer).is_ok());
}

fn callback(says_iss: bool, answer: &str) -> Option<CallbackProblem> {
    let says = json!({"authorization_response_iss_parameter_supported": says_iss});
    let provider = provider(registration_parts(), says).unwrap();
    let start = start(&provider, Purpose::Login);
    provider.check_callback(start, answer).err()
}

/// Breaks: take the first of two; look at the error before the state; let a missing `iss` pass.
#[test]
fn the_answer_of_the_browser_belongs_to_the_login() {
    use CallbackProblem as Is;
    let iss = encode(ISSUER);
    let good = format!("code=code-1&state=state-1&iss={}&session_state=x", *iss);
    assert_eq!(callback(true, &good), None);
    assert_eq!(callback(false, &good), None);
    assert_eq!(callback(false, "code=code-1&state=state-1"), None);
    for (says, answer, problem) in [
        (true, "code=code-1&state=state-1", Is::NoIssuer),
        (true, "error=access_denied&state=state-1", Is::NoIssuer),
        (
            false,
            "code=code-1&state=state-1&iss=https%3A%2F%2Fid.example%2Fo%2Ftadoru",
            Is::Issuer,
        ),
        (false, "code=code-1&state=state-1&iss=", Is::Issuer),
        (
            false,
            "error=x&state=state-1&iss=https%3A%2F%2Fother.example",
            Is::Issuer,
        ),
        (false, "code=code-1", Is::State),
        (false, "code=code-1&state=", Is::State),
        (false, "code=code-1&state=state-2", Is::State),
        (false, "code=code-1&state=State-1", Is::State),
        (false, "error=access_denied&state=state-2", Is::State),
        (
            false,
            "code=code-1&state=state-1&state=state-1",
            Is::Repeated,
        ),
        (false, "code=code-1&code=code-1&state=state-1", Is::Repeated),
        (
            false,
            "code=code-1&%63ode=code-2&state=state-1",
            Is::Repeated,
        ),
        (false, "error=a&error=b&state=state-1", Is::Repeated),
        (false, "code=code-1&state=state-1&iss=a&iss=b", Is::Repeated),
        (false, "error=access_denied&state=state-1", Is::AccessDenied),
        (
            false,
            "error=login_required&state=state-1&code=code-1",
            Is::Refused,
        ),
        (false, "state=state-1", Is::Code),
        (false, "code=&state=state-1", Is::Code),
        (false, "code=a%0Ab&state=state-1", Is::Code),
        (false, "code=%C3%A9&state=state-1", Is::Code),
        (false, "code=%zz&state=state-1", Is::Query),
        (false, "", Is::State),
    ] {
        assert_eq!(callback(says, answer), Some(problem), "{answer}");
    }
    let long = |length| format!("state=state-1&code={}", "c".repeat(length));
    assert_eq!(callback(false, &long(4096)), None);
    assert_eq!(callback(false, &long(4097)), Some(Is::Code));
    assert_eq!(callback(false, &long(16 * 1024)), Some(Is::Query));
}

/// Break: compare the two texts where both are empty.
#[test]
fn a_login_with_no_state_fits_no_answer() {
    let provider = provider(registration_parts(), json!({})).unwrap();
    let mut empty = start(&provider, Purpose::Login);
    empty.state = Secret::new("");
    assert_eq!(provider.address(&empty), Err(FlowProblem::NoState));
    let grant = provider.check_callback(empty, "code=code-1&state=");
    assert_eq!(grant.err(), Some(CallbackProblem::State));
    let mut empty = start(&provider, Purpose::Login);
    empty.nonce = Secret::new("");
    assert_eq!(provider.address(&empty), Err(FlowProblem::NoState));
}

/// Break: derive `Debug` for the settings.
#[test]
fn nothing_of_a_login_prints_its_secrets() {
    let mut parts = registration_parts();
    parts.client_id = "MARKED".to_owned();
    parts.client_secret = Secret::new("MARKED");
    parts.scopes.push("MARKED".to_owned());
    let registration = Registration::new(parts).unwrap();
    let mut parts = registration_parts();
    parts.client_secret = Secret::new("MARKED");
    let provider = provider(parts, json!({})).unwrap();
    let mut start = start(&provider, Purpose::Login);
    start.state = Secret::new("MARKED");
    start.nonce = Secret::new("MARKED");
    let verifier = format!("{:?}", start.verifier);
    let shown = format!("{start:?}");
    let grant = provider
        .check_callback(start, "state=MARKED&code=MARKED")
        .unwrap();
    for text in [
        format!("{registration:?}"),
        format!("{provider:?}"),
        format!("{grant:?}"),
        verifier,
        shown,
    ] {
        assert!(
            !text.contains("MARKED") && !text.contains("dBjftJeZ"),
            "{text}"
        );
    }
}

/// The address of the browser and the token request hold one text. Break: write the callback a
/// second time in one of them.
#[test]
fn the_two_redirect_uris_are_the_same_octets() {
    for console in [
        "https://dns1.lan",
        "https://dns1.lan:5343/",
        "https://[fd00::1]:5343",
        "https://DNS1.lan:443",
    ] {
        let mut parts = registration_parts();
        parts.redirect_uri = RedirectUri::of(&HttpsUrl::parse(console).unwrap()).unwrap();
        let provider = provider(parts, json!({})).unwrap();
        let address = provider.address(&start(&provider, Purpose::Login)).unwrap();
        let grant = grant(&provider, Purpose::Login);
        let (sent, _) = crate::redemption::token_request(&grant);
        let first = value(&address, "redirect_uri").unwrap();
        assert_eq!(
            value(&format!("?{}", *sent), "redirect_uri").unwrap(),
            first
        );
        assert!(first.ends_with("/api/session/oidc/callback"));
        assert_eq!(value(&address, "client_id").as_deref(), Some(CLIENT));
    }
}
