//! The token request, the answer to it, and what the userinfo endpoint adds.

use serde_json::{Value, json};
use tadoru_core::{Clock, UnixSeconds};

use super::fixtures::{
    NOW, SETTINGS, Signer, claims, grant, keys, provider, registration_parts, with, without,
};
use crate::redemption::{token_request, tokens};
use crate::{
    ClientAuth, HttpsUrl, IdToken, JsonProblem, Mark, OauthError, PersonGroups, ProviderKeys,
    Purpose, Redemption, TokenProblem, TokensProblem, UserinfoProblem,
};

const FRESH: Purpose = Purpose::Confirmation {
    started_at: UnixSeconds::new(NOW),
};

fn id_token(claims: &Value) -> String {
    Signer::Ed.token(&Signer::Ed.header().to_string(), &claims.to_string())
}

fn answer(claims: &Value) -> Value {
    json!({
        "id_token": id_token(claims), "access_token": "access-1", "token_type": "Bearer",
        "expires_in": 300, "refresh_token": "refresh-1",
    })
}

fn redemption(purpose: Purpose, claims: &Value) -> Redemption {
    let me = json!({"userinfo_endpoint": "https://id.example/me"});
    let provider = provider(registration_parts(), me).unwrap();
    let body = answer(claims).to_string();
    Redemption::read(grant(&provider, purpose), body.as_bytes()).unwrap()
}

fn jwks_uri() -> HttpsUrl {
    HttpsUrl::parse("https://id.example/keys").unwrap()
}

fn provider_keys() -> ProviderKeys {
    ProviderKeys {
        mark: SETTINGS,
        jwks_uri: jwks_uri(),
        keys: keys(),
    }
}

fn login(claims: &Value, userinfo: &Value) -> Result<IdToken, UserinfoProblem> {
    let redemption = redemption(Purpose::Login, claims);
    let now = UnixSeconds::new(NOW);
    let checked = redemption
        .login(&provider_keys(), now, Clock::Synchronized)
        .unwrap();
    checked.with_userinfo(userinfo.to_string().as_bytes())
}

/// Both texts were made by hand from RFC 6749 section 2.3.1 and RFC 4648, and not by this crate.
/// Breaks: no encoding before base64; the id and the secret in the body too.
#[test]
fn the_secret_goes_one_way_alone() {
    let code = "grant_type=authorization_code&code=code-1\
                &redirect_uri=https%3A%2F%2Fdns1.lan%3A5343%2Fapi%2Fsession%2Foidc%2Fcallback\
                &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let basic = provider(registration_parts(), json!({})).unwrap();
    let (body, header) = token_request(&grant(&basic, Purpose::Login));
    assert_eq!(*body, code);
    // base64 of `tadoru:a%25b%2Bc%3Ad+%C3%A9`.
    let expected = "Basic dGFkb3J1OmElMjViJTJCYyUzQWQrJUMzJUE5";
    assert_eq!(header.unwrap().as_str(), expected);

    let mut parts = registration_parts();
    parts.client_auth = ClientAuth::Post;
    let post = provider(parts, json!({})).unwrap();
    let (body, header) = token_request(&grant(&post, Purpose::Login));
    assert!(header.is_none());
    let expected = format!("{code}&client_id=tadoru&client_secret=a%25b%2Bc%3Ad+%C3%A9");
    assert_eq!(*body, expected);
}

/// Breaks: a default for the type; compare it with its case; keep a token that breaks a header.
#[test]
fn the_answer_has_both_tokens() {
    let read = |answer: &Value| tokens(answer.to_string().as_bytes()).err();
    let good = json!({"id_token": "a.b.c", "access_token": "x", "token_type": "Bearer"});
    let (id, access) = tokens(good.to_string().as_bytes()).unwrap();
    assert_eq!((id.expose(), access.expose()), ("a.b.c", "x"));
    for kind in ["bearer", "BEARER"] {
        assert_eq!(read(&with(good.clone(), json!({"token_type": kind}))), None);
    }
    for token in ["aZ09-._~+/", "a==", &"a".repeat(16 * 1024)] {
        assert_eq!(
            read(&with(good.clone(), json!({"access_token": token}))),
            None
        );
    }
    for token in [
        "",
        "=",
        "a=b",
        "a b",
        "a\r\nb",
        "é",
        &"a".repeat(16 * 1024 + 1),
    ] {
        let answer = with(good.clone(), json!({"access_token": token}));
        assert_eq!(read(&answer), Some(TokensProblem::AccessToken), "{token}");
    }
    for (name, problem) in [
        ("id_token", TokensProblem::NoIdToken),
        ("access_token", TokensProblem::AccessToken),
        ("token_type", TokensProblem::TokenType),
    ] {
        assert_eq!(read(&without(good.clone(), name)), Some(problem));
        assert_eq!(read(&with(good.clone(), json!({name: 1}))), Some(problem));
    }
    let mac = with(good.clone(), json!({"token_type": "mac"}));
    assert_eq!(read(&mac), Some(TokensProblem::TokenType));
    let empty = with(good.clone(), json!({"id_token": ""}));
    assert_eq!(read(&empty), Some(TokensProblem::NoIdToken));
    assert_eq!(read(&json!([])), Some(TokensProblem::NotObject));
    let twice = good.to_string().replacen('{', r#"{"id_token":"x","#, 1);
    let twice = tokens(twice.as_bytes()).err();
    assert_eq!(twice, Some(TokensProblem::Json(JsonProblem::Repeated)));
}

/// Breaks: read a login token as a confirmation; take the keys of older settings.
#[test]
fn the_tokens_are_judged_by_the_login_that_they_came_from() {
    let now = UnixSeconds::new(NOW);
    let clock = Clock::Synchronized;
    let good = provider_keys();
    let login = redemption(Purpose::Login, &claims());
    assert!(login.login(&good, now, clock).is_ok());
    let wrong = login.confirmation(&good, now, clock).err();
    assert_eq!(wrong, Some(TokenProblem::AnotherPurpose));
    let fresh = redemption(FRESH, &claims());
    assert!(fresh.confirmation(&good, now, clock).is_ok());
    let wrong = fresh.login(&good, now, clock).err();
    assert_eq!(wrong, Some(TokenProblem::AnotherPurpose));

    let older = ProviderKeys {
        mark: Mark::new([2; 16]),
        jwks_uri: jwks_uri(),
        keys: keys(),
    };
    let problem = Some(TokenProblem::KeysOfOtherSettings);
    assert_eq!(login.login(&older, now, clock).err(), problem);
    assert_eq!(fresh.confirmation(&older, now, clock).err(), problem);

    // The nonce and the time are those of the start.
    let other = redemption(Purpose::Login, &with(claims(), json!({"nonce": "other"})));
    assert!(other.login(&good, now, clock).is_err());
    let old = redemption(FRESH, &with(claims(), json!({"auth_time": NOW - 91})));
    assert!(old.confirmation(&good, now, clock).is_err());
}

/// The metadata name another address of the keys now, and the settings are the same. Newer keys help, so
/// the caller asks for them. Break: compare the settings alone.
#[test]
fn keys_from_an_older_address_check_nothing() {
    let now = UnixSeconds::new(NOW);
    let clock = Clock::Synchronized;
    let older = ProviderKeys {
        jwks_uri: HttpsUrl::parse("https://id.example/keys?v=1").unwrap(),
        ..provider_keys()
    };
    let problem = Some(TokenProblem::KeysOfAnotherAddress);
    let login = redemption(Purpose::Login, &claims());
    assert_eq!(login.login(&older, now, clock).err(), problem);
    let fresh = redemption(FRESH, &claims());
    assert_eq!(fresh.confirmation(&older, now, clock).err(), problem);
    assert!(TokenProblem::KeysOfAnotherAddress.newer_keys_help());
}

/// A provider can put anything in the name of a key. Break: derive `Debug` for the set.
#[test]
fn the_keys_do_not_print_their_names() {
    let named = super::fixtures::with(Signer::Ed.jwk(), json!({"kid": "MARKED"}));
    let keys = ProviderKeys {
        keys: super::fixtures::key_set(vec![named]),
        ..provider_keys()
    };
    let text = format!("{keys:?}");
    assert!(!text.contains("MARKED"), "{text}");
    assert!(text.contains("keys: 1"), "{text}");
}

/// A token with an unknown key is checked again, with no second code. Break: consume it.
#[test]
fn newer_keys_check_the_same_token() {
    let now = UnixSeconds::new(NOW);
    let redemption = redemption(Purpose::Login, &claims());
    let old = ProviderKeys {
        mark: SETTINGS,
        jwks_uri: jwks_uri(),
        keys: super::fixtures::key_set(vec![Signer::Rsa.jwk()]),
    };
    let problem = redemption
        .login(&old, now, Clock::Synchronized)
        .unwrap_err();
    assert!(problem.newer_keys_help());
    let checked = redemption.login(&provider_keys(), now, Clock::Synchronized);
    assert_eq!(checked.unwrap().finish().person().subject(), "248289761001");
}

/// Breaks: read the groups first; compare with no case.
#[test]
fn the_userinfo_of_another_person_adds_nothing() {
    let groups = json!({"groups": ["admins"]});
    for sub in [
        json!({"sub": "248289761002"}),
        json!({"sub": 248289761001_i64}),
        json!({"sub": null}),
        json!({}),
    ] {
        let answer = with(groups.clone(), sub);
        let problem = login(&claims(), &answer).err();
        assert_eq!(problem, Some(UserinfoProblem::AnotherPerson), "{answer}");
    }
    let letters = with(claims(), json!({"sub": "Alice"}));
    let problem = login(&letters, &json!({"sub": "alice"})).err();
    assert_eq!(problem, Some(UserinfoProblem::AnotherPerson));
    let problem = login(&claims(), &json!(["248289761001"])).err();
    assert_eq!(problem, Some(UserinfoProblem::NotObject));

    let body = json!({"sub": "x", "groups": ["admins"], "name": "Mallory"}).to_string();
    let mut person = super::fixtures::login(&claims()).unwrap().person().clone();
    let before = person.clone();
    assert!(crate::redemption::add_userinfo(&mut person, body.as_bytes(), "groups").is_err());
    assert!(person == before);
}

/// Break: the claims of userinfo win.
#[test]
fn userinfo_adds_only_what_the_id_token_does_not_say() {
    let userinfo = json!({
        "sub": "248289761001", "groups": ["home"], "name": "Alice", "preferred_username": "alice",
    });
    let bare = login(&claims(), &userinfo).unwrap();
    let sent = |name: &str| PersonGroups::Sent {
        names: vec![name.to_owned()],
        cut: false,
    };
    assert!(bare.person().groups() == &sent("home"));
    assert_eq!(bare.person().name(), Some("Alice"));
    assert_eq!(bare.person().preferred_username(), Some("alice"));

    let signed = json!({"groups": ["signed"], "name": "Signed", "preferred_username": "signed"});
    let full = login(&with(claims(), signed), &userinfo).unwrap();
    assert!(full.person().groups() == &sent("signed"));
    assert_eq!(full.person().name(), Some("Signed"));
    assert_eq!(full.person().preferred_username(), Some("signed"));

    let unreadable = login(&with(claims(), json!({"groups": 7})), &userinfo).unwrap();
    assert!(unreadable.person().groups() == &PersonGroups::Unreadable);
}

/// Break: ask although the groups are there.
#[test]
fn userinfo_is_asked_for_the_groups_alone() {
    let asks = |claims: &Value| {
        let redemption = redemption(Purpose::Login, claims);
        let now = UnixSeconds::new(NOW);
        let keys = provider_keys();
        let checked = redemption.login(&keys, now, Clock::Synchronized).unwrap();
        assert!(!format!("{redemption:?} {checked:?}").contains("access-1"));
        assert_eq!(checked.bearer().as_str(), "Bearer access-1");
        checked.asks_userinfo()
    };
    assert!(asks(&claims()));
    assert!(!asks(&with(claims(), json!({"groups": []}))));
    assert!(!asks(&with(claims(), json!({"groups": 7}))));

    let silent = provider(registration_parts(), json!({})).unwrap();
    let body = answer(&claims()).to_string();
    let redemption = Redemption::read(grant(&silent, Purpose::Login), body.as_bytes()).unwrap();
    let now = UnixSeconds::new(NOW);
    let keys = provider_keys();
    let checked = redemption.login(&keys, now, Clock::Synchronized).unwrap();
    assert!(!checked.asks_userinfo());
}

/// Each error of RFC 6749 section 5.2 has its reason, and no text of the provider is in one. Break:
/// give the text of an unknown error.
#[test]
fn a_refusal_of_the_token_endpoint_has_a_closed_reason() {
    for (word, error) in [
        ("invalid_request", OauthError::InvalidRequest),
        ("invalid_client", OauthError::InvalidClient),
        ("invalid_grant", OauthError::InvalidGrant),
        ("unauthorized_client", OauthError::UnauthorizedClient),
        ("unsupported_grant_type", OauthError::UnsupportedGrantType),
        ("invalid_scope", OauthError::InvalidScope),
        ("MARKED", OauthError::Other),
    ] {
        let body = json!({"error": word, "error_description": "MARKED"}).to_string();
        let read = OauthError::read(body.as_bytes());
        assert_eq!(read, Some(error));
        assert!(!format!("{error:?} {error}").contains("MARKED"));
    }
    for body in ["", "<html>", "[]", "{}", r#"{"error":1}"#] {
        assert_eq!(OauthError::read(body.as_bytes()), None, "{body}");
    }
}
