//! What a refusal and a good token show: nothing that the provider sent.

use std::error::Error;

use serde_json::json;

use super::fixtures::{
    METADATA, NOW, Signer, claims, confirmed, issuer, key_set, keys, login, login_with, metadata,
    with,
};
use crate::{Issuer, KeySet, Metadata, TokenProblem};

/// Text that a provider can put anywhere, and that no log line may hold.
const MARK: &str = "MARKED";

/// The `Debug`, the `Display` and the source of `error`.
fn shown(error: &dyn Error) -> String {
    assert!(error.source().is_none(), "{error:?} wraps another error");
    format!("{error:?} {error}")
}

/// Every reason is reached with the mark in the value that it is about. The sentence of a member or
/// a claim names it in the words of this server. Breaks: the error of the parser in a reason; the
/// value in a sentence.
#[test]
fn no_reason_shows_what_the_provider_sent() {
    let mut texts = Vec::new();
    for text in [
        format!("http://{MARK}"),
        format!("https://{MARK}_/"),
        format!("https://a/{MARK}?"),
        format!("https://a/{MARK}#"),
        format!("https://{MARK}@a/"),
        format!("https://a:{MARK}/"),
        format!("https://a/{MARK} "),
        format!("https://a/{}", MARK.repeat(400)),
    ] {
        texts.push(shown(&Issuer::parse(&text).unwrap_err()));
    }
    let document: serde_json::Value = serde_json::from_str(METADATA).unwrap();
    for body in [
        format!("{MARK}{{"),
        format!(r#"{{"{MARK}":1,"{MARK}":2}}"#),
        format!(r#"["{MARK}"]"#),
        with(document.clone(), json!({"issuer": MARK})).to_string(),
        with(document.clone(), json!({"issuer": [MARK]})).to_string(),
        with(document.clone(), json!({"token_endpoint": MARK})).to_string(),
        with(
            document,
            json!({"id_token_signing_alg_values_supported": [MARK]}),
        )
        .to_string(),
    ] {
        let read = Metadata::read(body.as_bytes(), &issuer());
        texts.push(shown(&read.unwrap_err()));
    }
    for body in [
        format!("{MARK}{{"),
        format!(r#"{{"{MARK}":1,"{MARK}":2}}"#),
        format!(r#"{{"keys":"{MARK}"}}"#),
    ] {
        texts.push(shown(
            &KeySet::read(&metadata(), body.as_bytes()).unwrap_err(),
        ));
    }
    let mut refused = |token: &str, set: &KeySet| {
        texts.push(shown(&login_with(token, set).unwrap_err()));
    };
    let good = claims().to_string();
    let of_header = |changes| {
        let header = with(Signer::Ed.header(), changes);
        Signer::Ed.token(&header.to_string(), &good)
    };
    refused(MARK, &keys());
    refused(&format!("{MARK}=.{MARK}.{MARK}"), &keys());
    refused(&format!("{MARK}.{MARK}.{MARK}.{MARK}.{MARK}"), &keys());
    for changes in [
        json!({"alg": MARK}),
        json!({"kid": MARK}),
        json!({"kid": [MARK]}),
        json!({"typ": MARK}),
        json!({"crit": [MARK]}),
        json!({"b64": MARK}),
    ] {
        refused(&of_header(changes), &keys());
    }
    refused(&Signer::Ed.token(&format!("{MARK}{{"), &good), &keys());
    for changes in [
        json!({"kty": MARK}),
        json!({"use": MARK}),
        json!({"crv": MARK}),
    ] {
        let named = with(with(Signer::Ed.jwk(), json!({"kid": MARK})), changes);
        refused(&of_header(json!({"kid": MARK})), &key_set(vec![named]));
    }
    for changes in [
        json!({"iss": MARK}),
        json!({"aud": MARK}),
        json!({"aud": [[MARK]]}),
        json!({"azp": MARK}),
        json!({"nonce": MARK}),
        json!({"exp": MARK}),
        json!({"sub": format!("{MARK}\n")}),
    ] {
        let payload = with(claims(), changes).to_string();
        let token = Signer::Ed.token(&Signer::Ed.header().to_string(), &payload);
        refused(&token, &keys());
    }
    refused(
        &Signer::Ed.token(&Signer::Ed.header().to_string(), MARK),
        &keys(),
    );
    assert_eq!(texts.len(), 39);
    for text in texts {
        assert!(!text.to_lowercase().contains("marked"), "{text}");
    }
}

/// A query of an endpoint can hold a value of the provider. Break: derive `Debug` for the address.
#[test]
fn the_metadata_do_not_print_a_query() {
    let document: serde_json::Value = serde_json::from_str(METADATA).unwrap();
    let query = format!("https://login.example/a?key={MARK}");
    let changes = json!({
        "authorization_endpoint": query, "token_endpoint": query, "jwks_uri": query,
        "userinfo_endpoint": query,
    });
    let body = with(document, changes).to_string();
    let metadata = Metadata::read(body.as_bytes(), &issuer()).unwrap();
    assert_eq!(metadata.token_endpoint().as_str(), query);
    let text = format!("{metadata:?}");
    assert!(!text.contains(MARK), "{text}");
    assert!(text.contains("login.example"), "{text}");
}

/// Break: derive `Debug` for the person.
#[test]
fn a_good_token_does_not_print_its_person() {
    let person = with(
        claims(),
        json!({"sub": MARK, "name": MARK, "preferred_username": MARK, "groups": [MARK]}),
    );
    let login = login(&person).unwrap();
    assert_eq!(login.person().subject(), MARK);
    let fresh = confirmed(&person, NOW).unwrap();
    for text in [
        format!("{login:?}"),
        format!("{fresh:?}"),
        format!("{:?}", login.person()),
        format!("{:?}", login.person().groups()),
    ] {
        assert!(!text.contains(MARK), "{text}");
        assert!(text.contains("names: 1"), "{text}");
    }
}

/// The two reasons with a way out say it.
#[test]
fn a_shared_secret_says_what_to_do() {
    let text = TokenProblem::SharedSecret.to_string();
    assert_eq!(
        text,
        "the token is signed with a shared secret, such as HS256. Choose a signing key for this \
         client at the provider"
    );
}
