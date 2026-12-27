//! The seeds of the six fuzz targets, written and replayed here, and the replay of their
//! regressions.

use std::path::PathBuf;

use serde_json::json;

use super::fixtures::{METADATA, NOW, Signer, claims, encode, metadata, with};
use crate::fuzzing::{
    keys_of_the_rfcs, oidc_claims, oidc_keys, oidc_metadata, oidc_token, oidc_token_answer,
    oidc_userinfo, vectors,
};
use crate::keys::KeySet;
use crate::token::verify;

type Check = fn(&[u8]) -> Result<(), String>;

const TARGETS: [(&str, Check); 6] = [
    ("oidc_metadata", oidc_metadata),
    ("oidc_keys", oidc_keys),
    ("oidc_token", oidc_token),
    ("oidc_claims", oidc_claims),
    ("oidc_token_answer", oidc_token_answer),
    ("oidc_userinfo", oidc_userinfo),
];

fn dir(kind: &str, target: &str) -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "fuzz", kind, target]
        .iter()
        .collect()
}

fn seeds(target: &str) -> Vec<(&'static str, String)> {
    let forged =
        |token: &str, signature: &str| format!("{}.{signature}", token.rsplit_once('.').unwrap().0);
    let other_claims = |token: &str| {
        let parts: Vec<&str> = token.split('.').collect();
        format!("{}.{}.{}", parts[0], encode(claims().to_string()), parts[2])
    };
    match target {
        "oidc_metadata" => {
            let document: serde_json::Value = serde_json::from_str(METADATA).unwrap();
            let full = json!({
                "userinfo_endpoint": "https://[2001:db8::1]:8443/me?a=b",
                "authorization_response_iss_parameter_supported": true,
                "code_challenge_methods_supported": ["S256"],
                "id_token_signing_alg_values_supported": ["RS256", "HS256"],
            });
            let clear = json!({"token_endpoint": "http://id.example/token"});
            vec![
                ("small", METADATA.to_owned()),
                ("full", with(document.clone(), full).to_string()),
                (
                    "an-endpoint-in-the-clear",
                    with(document, clear).to_string(),
                ),
                (
                    "an-issuer-twice",
                    METADATA.replacen('{', r#"{"issuer":"x","#, 1),
                ),
            ]
        }
        "oidc_keys" => {
            let named: Vec<_> = Signer::OF_THE_PROVIDER.map(Signer::jwk).to_vec();
            let extra = json!({"use": "sig", "alg": "EdDSA", "key_ops": ["verify"]});
            vec![
                ("rfc", keys_of_the_rfcs()),
                ("named", json!({"keys": named}).to_string()),
                (
                    "for-signatures",
                    json!({"keys": [with(Signer::Ed.jwk(), extra)]}).to_string(),
                ),
                (
                    "for-encryption",
                    json!({"keys": [with(Signer::Rsa.jwk(), json!({"use": "enc"}))]}).to_string(),
                ),
                ("no-keys", r#"{"keys":[]}"#.to_owned()),
            ]
        }
        "oidc_token" => vec![
            ("rs256", vectors::RS256.to_owned()),
            ("es256", vectors::ES256.to_owned()),
            ("es256-second-signature", vectors::ES256_AGAIN.to_owned()),
            ("eddsa", vectors::EDDSA.to_owned()),
            // Claims that nobody signed: a check that says yes to a signature fails the oracle here.
            ("rs256-of-other-claims", other_claims(vectors::RS256)),
            ("es256-of-other-claims", other_claims(vectors::ES256)),
            ("eddsa-of-other-claims", other_claims(vectors::EDDSA)),
            ("es256-of-zeros", forged(vectors::ES256, &encode([0; 64]))),
            (
                "rs256-by-es256",
                forged(vectors::RS256, vectors::ES256.rsplit_once('.').unwrap().1),
            ),
            (
                "none",
                format!("{}.{}.", encode(r#"{"alg":"none"}"#), encode("{}")),
            ),
        ],
        "oidc_token_answer" => {
            let small = json!({
                "id_token": vectors::EDDSA, "access_token": "aZ09-._~+/==", "token_type": "Bearer",
            });
            let more = json!({"token_type": "bearer", "expires_in": 300, "refresh_token": "r"});
            let broken = json!({"access_token": "a\r\nb: c"});
            vec![
                ("small", small.to_string()),
                ("full", with(small.clone(), more).to_string()),
                ("a-token-with-a-line", with(small, broken).to_string()),
                ("a-refusal", r#"{"error":"invalid_grant"}"#.to_owned()),
            ]
        }
        "oidc_userinfo" => vec![
            ("small", r#"{"sub":"alice"}"#.to_owned()),
            (
                "full",
                r#"{"sub":"alice","groups":["home"],"name":"A","preferred_username":"alice"}"#
                    .to_owned(),
            ),
            ("one-group", r#"{"sub":"alice","groups":"home"}"#.to_owned()),
            (
                "unreadable-groups",
                r#"{"sub":"alice","groups":[1]}"#.to_owned(),
            ),
            (
                "another-person",
                r#"{"sub":"bob","groups":["admins"],"preferred_username":"bob"}"#.to_owned(),
            ),
        ],
        _ => {
            let full = json!({
                "azp": "tadoru", "nbf": NOW, "groups": ["dns-admins", "home"],
                "preferred_username": "alice", "name": "Alice",
            });
            let parts =
                json!({"exp": NOW as f64 + 0.5, "iat": NOW as f64 - 0.5, "aud": ["tadoru"]});
            vec![
                ("small", claims().to_string()),
                ("full", with(claims(), full).to_string()),
                ("parts-of-a-second", with(claims(), parts).to_string()),
                (
                    "old-login",
                    with(claims(), json!({"auth_time": NOW - 91})).to_string(),
                ),
                (
                    "expired",
                    with(claims(), json!({"exp": NOW - 60})).to_string(),
                ),
            ]
        }
    }
}

/// The seeds are written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the files.
#[test]
fn the_seeds_are_written_and_hold() {
    for (target, check) in TARGETS {
        for (name, text) in seeds(target) {
            check(text.as_bytes()).unwrap_or_else(|error| panic!("{target}/{name}: {error}"));
            let path = dir("seeds", target).join(name);
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::create_dir_all(dir("seeds", target)).unwrap();
                std::fs::write(&path, &text).unwrap();
            }
            assert_eq!(
                std::fs::read(&path).ok(),
                Some(text.into_bytes()),
                "{target}/{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p identity seeds"
            );
        }
    }
}

/// The oracle of the token passes a token that the check refuses, so the check is asked too. It takes
/// each good signature, also the second one of an input, and the oracle agrees. Break: the check
/// refuses the second one.
#[test]
fn the_check_takes_each_good_signature_and_the_oracle_agrees() {
    let keys = KeySet::read(&metadata(), keys_of_the_rfcs().as_bytes()).unwrap();
    for token in [
        vectors::RS256,
        vectors::ES256,
        vectors::ES256_AGAIN,
        vectors::EDDSA,
    ] {
        assert!(verify(token, &keys).is_ok(), "{token}");
        assert_eq!(oidc_token(token.as_bytes()), Ok(()), "{token}");
    }
}

/// Every file under `regressions/` but the README holds the check of its target.
#[test]
fn every_regression_holds() {
    for (target, check) in TARGETS {
        for entry in std::fs::read_dir(dir("regressions", target)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|extension| extension == "md") {
                continue;
            }
            let read = check(&std::fs::read(&path).unwrap());
            read.unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        }
    }
}
