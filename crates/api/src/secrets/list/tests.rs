//! The rows and the words of the list. Who can read it is with the tests of the two changes.

use axum::http::StatusCode;
use tadoru_core::{Role, ServerSecret};

use super::*;
use crate::Door;
use crate::node_secrets::tests::{Proof, call, request, served};
use crate::testing::router;

const LIST: &str = "/api/secrets";

/// The list gives each row of the task, in its order, with its scope, its command and no field for
/// what does not read. Written here by hand. Break: any word of a kind, or a row left out.
#[tokio::test]
async fn the_list_shows_each_kind() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = router(state, Door::Api);
    let time = ListedState::Set {
        changed_at: Some(UnixSeconds::new(1_763_100_000)),
    };
    let states = [
        time,
        ListedState::Unset,
        ListedState::Unreadable(ListedFault::File(SecretFault::HardLink)),
        ListedState::Set { changed_at: None },
        ListedState::Unreadable(ListedFault::Missing),
        time,
        ListedState::Unreadable(ListedFault::File(SecretFault::Unsettled)),
        ListedState::Unset,
        ListedState::Unreadable(ListedFault::Unfinished),
        time,
    ];
    let rows = ListedSecret::ALL.into_iter().zip(states);
    *script.every.lock().unwrap() = rows
        .map(|(secret, state)| Listed { secret, state })
        .collect();
    let (status, _, body) = call(&router, request("GET", LIST, Proof::Token(&token), None)).await;
    assert_eq!(status, StatusCode::OK);
    let set = "tadoru secret set";
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"secrets": [
            {"name": "tls_pkcs12_password", "scope": "node", "set": true, "readable": true,
             "changed_at": 1_763_100_000, "command": format!("{set} tls_pkcs12_password")},
            {"name": "outbound_proxy_password", "scope": "node", "set": false, "readable": true,
             "command": format!("{set} outbound_proxy_password")},
            {"name": "oidc_client_secret", "scope": "cluster", "set": true, "readable": false,
             "reason": "hard_link", "command": format!("{set} oidc_client_secret")},
            {"name": "tsig_keys", "scope": "cluster", "set": true, "readable": true,
             "command": "tadoru tsig add"},
            {"name": "acme_account_key", "scope": "node", "set": true, "readable": false,
             "reason": "missing", "command": "tadoru acme rotate-account-key"},
            {"name": "acme_certificate_key", "scope": "node", "set": true, "readable": true,
             "changed_at": 1_763_100_000},
            {"name": "self_signed_key", "scope": "node", "set": true, "readable": false,
             "reason": "unsettled"},
            {"name": "transfer_identity_key", "scope": "node", "set": false, "readable": true,
             "command": "tadoru transfer identity --replace"},
            {"name": "zone_signing_keys", "scope": "cluster", "set": true, "readable": false,
             "reason": "unfinished"},
            {"name": "setup_token", "scope": "node", "set": true, "readable": true,
             "changed_at": 1_763_100_000},
        ]})
    );
}

/// The word of a fault is the same in the list of a client and in the type that the command prints,
/// and each kind has the name that it serializes to. Break: a word of one of the two.
#[test]
fn the_words_of_the_type_are_the_words_of_the_answer() {
    use SecretFault as F;
    let faults = [
        F::Link,
        F::HardLink,
        F::NotAFile,
        F::WrongOwner,
        F::WrongMode,
        F::Empty,
        F::TooLarge,
        F::NotUtf8,
        F::BadCharacter,
        F::Unread,
        F::DirectoryLink,
        F::DirectoryNotADirectory,
        F::DirectoryWrongOwner,
        F::DirectoryWrongMode,
        F::DirectoryUnread,
        F::Unsettled,
    ];
    let every = faults.into_iter().map(ListedFault::File);
    for fault in every.chain([ListedFault::Missing, ListedFault::Unfinished]) {
        let word = serde_json::to_value(ListedReason::from(fault)).unwrap();
        assert_eq!(word, fault.word());
    }
    for secret in ListedSecret::ALL {
        assert_eq!(serde_json::to_value(secret).unwrap(), secret.name());
    }
    let named = ListedSecret::ALL.map(ListedSecret::name);
    for secret in ServerSecret::all() {
        assert!(named.contains(&secret.name()), "{secret}");
    }
}
