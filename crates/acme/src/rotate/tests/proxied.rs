//! The rotation through the proxy (`11-console-parity/08-outbound-proxy.md`, task 9): each request
//! takes the route of its own host, and a refusal of the proxy at each step leaves the key files as
//! the rotation of today leaves them after any failure on the way.
//!
//! The directory names `newAccount`, `newNonce` and `keyChange` on three hosts of their own, so the
//! fake proxy can refuse one step alone.

use tadoru_core::ProxyKind;

use super::*;
use crate::testing::{FakeProxy, Lookups, proxied_way};

const HOSTS: [&str; 4] = ["ca.invalid", "acct.invalid", "nonce.invalid", "key.invalid"];

/// The directory of three resources on three hosts.
fn index_on_hosts(authority: &Authority) -> Canned {
    let mut index = canned(
        200,
        json!({
            "newNonce": authority.url_on("nonce.invalid", "/nonce"),
            "newAccount": authority.url_on("acct.invalid", "/account"),
            "keyChange": authority.url_on("key.invalid", "/key-change"),
        }),
    );
    index.headers.clear();
    index
}

/// What the store holds for the directory: `key.pem` and `key.next.pem`.
fn keys(store: &Store, directory: &str) -> (Vec<u8>, Option<Vec<u8>>) {
    (
        store.account(directory).unwrap().unwrap().key,
        store.next_account_key(directory).unwrap(),
    )
}

/// A whole rotation through the proxy: the directory, the nonce and the key change are each a
/// tunnel to its own host as a name, and nothing is looked up.
#[tokio::test]
async fn a_rotation_goes_through_the_proxy_by_each_host() {
    let authority = Authority::named("ca.invalid", Vec::new()).await;
    *authority.answers.lock().unwrap() = vec![
        index_on_hosts(&authority),
        canned(200, json!(null)),
        canned(200, json!(null)),
    ];
    let proxy = FakeProxy::to(ProxyKind::Socks5, &authority, &HOSTS).await;
    let lookups = Lookups::new(&[]);
    let dir = tempfile::tempdir().unwrap();
    let (store, old) = account(&authority, dir.path());
    let directory = authority.url("/dir");
    let client = authority.client_through(proxied_way(&proxy, &[]), &lookups);
    let rotated = rotate(&client, &store, &directory).await.unwrap();
    assert!(matches!(rotated, Rotated::Rotated { .. }), "{rotated:?}");
    let port = authority.port();
    assert_eq!(
        proxy.tunnels(),
        [
            format!("ca.invalid:{port}"),
            format!("nonce.invalid:{port}"),
            format!("key.invalid:{port}"),
        ]
    );
    assert!(lookups.asked().is_empty());
    let (key, next) = keys(&store, &directory);
    assert_ne!(key, old);
    assert_eq!(next, None);
}

/// A refusal of the proxy at each step. The directory, and the account lookup of a lost record,
/// come before any new key, so both files stay as they were. The nonce of the key change and the
/// key change come after `key.next.pem` holds the new key, so it stays for the next run, and
/// `key.pem` keeps the old one. No step went direct: nothing was looked up.
#[tokio::test]
async fn a_refusal_at_each_step_leaves_the_key_files_as_any_failure_does() {
    for (refused, lost_record) in [
        ("ca.invalid", false),
        ("acct.invalid", true),
        ("nonce.invalid", false),
        ("key.invalid", false),
    ] {
        let authority = Authority::named("ca.invalid", Vec::new()).await;
        *authority.answers.lock().unwrap() = vec![
            index_on_hosts(&authority),
            canned(200, json!(null)),
            canned(200, json!(null)),
        ];
        let proxy = FakeProxy::to(ProxyKind::Http, &authority, &HOSTS).await;
        proxy.refuse(refused);
        let lookups = Lookups::new(&[]);
        let dir = tempfile::tempdir().unwrap();
        let directory = authority.url("/dir");
        let (store, old) = match lost_record {
            false => account(&authority, dir.path()),
            true => {
                let store = Store::new(dir.path());
                let (_, pkcs8) = AccountKey::generate().unwrap();
                store.save_account_key(&directory, &pkcs8).unwrap();
                (store, pkcs8)
            }
        };
        let client = authority.client_through(proxied_way(&proxy, &[]), &lookups);
        let outcome = rotate(&client, &store, &directory).await;
        let Err(RotateError::Client(error @ ClientError::Proxy(_))) = &outcome else {
            panic!("{refused}: {outcome:?}");
        };
        assert!(error.never_sent(), "{refused}");
        let (key, next) = keys(&store, &directory);
        assert_eq!(key, old, "{refused}");
        let made = matches!(refused, "nonce.invalid" | "key.invalid");
        assert_eq!(next.is_some(), made, "{refused}");
        if let Some(next) = next {
            assert_ne!(next, old, "{refused}");
        }
        assert!(lookups.asked().is_empty(), "{refused}");
        assert!(
            authority
                .seen()
                .iter()
                .all(|seen| seen.path != "/key-change"),
            "{refused}"
        );
    }
}

/// A left `key.next.pem`: a refusal of its account lookup leaves both files. Through the proxy, a
/// recovery that the authority confirms adopts it, and one that the authority does not know
/// deletes it and rotates again.
#[tokio::test]
async fn a_left_rotation_recovers_through_the_proxy() {
    for case in ["refused", "adopted", "discarded"] {
        let authority = Authority::named("ca.invalid", Vec::new()).await;
        let found = match case {
            "adopted" => canned(200, json!({ "status": "valid" }))
                .with("location", &authority.url("/acct/1")),
            _ => canned(
                400,
                json!({ "type": ACCOUNT_DOES_NOT_EXIST, "detail": "no account" }),
            ),
        };
        *authority.answers.lock().unwrap() = vec![
            index_on_hosts(&authority),
            canned(200, json!(null)),
            found,
            canned(200, json!(null)),
            canned(200, json!(null)),
        ];
        let proxy = FakeProxy::to(ProxyKind::Socks5, &authority, &HOSTS).await;
        if case == "refused" {
            proxy.refuse("acct.invalid");
        }
        let lookups = Lookups::new(&[]);
        let dir = tempfile::tempdir().unwrap();
        let (store, old) = account(&authority, dir.path());
        let directory = authority.url("/dir");
        let (_, left) = AccountKey::generate().unwrap();
        store.save_next_account_key(&directory, &left).unwrap();
        let client = authority.client_through(proxied_way(&proxy, &[]), &lookups);
        let outcome = rotate(&client, &store, &directory).await;
        let (key, next) = keys(&store, &directory);
        match case {
            "refused" => {
                assert!(
                    matches!(outcome, Err(RotateError::Client(ClientError::Proxy(_)))),
                    "{outcome:?}"
                );
                assert_eq!((key, next), (old, Some(left)));
            }
            "adopted" => {
                assert!(
                    matches!(outcome, Ok(Rotated::Finished { .. })),
                    "{outcome:?}"
                );
                assert_eq!((key, next), (left, None));
                assert!(
                    proxy
                        .tunnels()
                        .iter()
                        .all(|tunnel| !tunnel.starts_with("key."))
                );
            }
            _ => {
                assert!(
                    matches!(outcome, Ok(Rotated::Rotated { .. })),
                    "{outcome:?}"
                );
                assert_ne!(key, left);
                assert_ne!(key, old);
                assert_eq!(next, None);
                assert!(
                    proxy
                        .tunnels()
                        .iter()
                        .any(|tunnel| tunnel.starts_with("key."))
                );
            }
        }
        assert!(lookups.asked().is_empty(), "{case}");
    }
}
