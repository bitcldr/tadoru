//! The rotation of the account key through `keyChange` (RFC 8555 section 7.3.5), which
//! `tadoru acme rotate-account-key` runs while the server is stopped
//! (`08-encrypted-transports/06-acme.md`).
//!
//! The new key goes to `key.next.pem` before the authority is asked. So a key that the authority
//! takes is always on the disk. A rotation that stops in the middle leaves that file, and the next
//! rotation asks the authority which of the two keys holds the account before it starts again.

use serde::Deserialize;
use serde_json::json;

use crate::client::{Client, ClientError};
use crate::jws::{AccountKey, JwsError, Signer};
use crate::order::{
    ACCOUNT_DOES_NOT_EXIST, Answer, BAD_NONCE, BAD_NONCE_RETRIES, Method, Problem, Request,
    problem_of,
};
use crate::store::{AccountRecord, Store, StoreError};

/// How a rotation ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rotated {
    /// The authority took the new key for this account.
    Rotated { account: String },
    /// A rotation that stopped in the middle had already reached the authority. Its key is now the
    /// account key, and no new key was made.
    Finished { account: String },
}

/// Why a rotation did not happen.
#[derive(Debug, thiserror::Error)]
pub enum RotateError {
    #[error(
        "this server has no account at {directory} yet. The first order makes one, and there is \
         no key to rotate before it"
    )]
    NoAccount { directory: String },
    #[error("the authority could not be reached: {0}")]
    Client(#[from] ClientError),
    /// The step and a category, never the text of the authority (task 8s, kind K4).
    #[error("{0}")]
    Problem(Problem),
    #[error(
        "the authority answered {status} to the key change, so it may hold either key. The new \
         key stays in key.next.pem. Run this again before the server starts: it asks the \
         authority whether it holds the new key"
    )]
    Unknown { status: u16 },
    #[error("the store failed: {0}")]
    Store(#[from] StoreError),
    #[error("a key could not be made or read: {0}")]
    Key(#[from] JwsError),
    #[error("the authority sent an answer that does not read: {0}")]
    Answer(String),
}

/// The three resources of the directory that a rotation needs.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    new_nonce: String,
    new_account: String,
    key_change: String,
}

/// Replace the account key of `directory` with a new one.
pub async fn rotate(
    client: &Client,
    store: &Store,
    directory: &str,
) -> Result<Rotated, RotateError> {
    let no_account = || RotateError::NoAccount {
        directory: directory.to_owned(),
    };
    let stored = store.account(directory)?.ok_or_else(no_account)?;
    let old = AccountKey::from_pkcs8(&stored.key)?;
    let index = index(client, directory).await?;
    // A key whose record was lost asks the authority for its account, as an order does.
    let known = match stored.record {
        Some(record) => Some(record.account),
        None => find_account(client, &index, &old).await?,
    };

    if let Some(next) = store.next_account_key(directory)? {
        let next_key = AccountKey::from_pkcs8(&next)?;
        let found = find_account(client, &index, &next_key).await?;
        match (found, &known) {
            // The authority took the new key for this account, or the old key holds nothing and
            // the new one is all that is left of the account.
            (Some(found), Some(known)) if found == *known => {
                store.adopt_next_account_key(directory)?;
                return Ok(Rotated::Finished { account: found });
            }
            (Some(found), None) => {
                store.adopt_next_account_key(directory)?;
                save_record(store, directory, &found)?;
                return Ok(Rotated::Finished { account: found });
            }
            // The authority does not know the key, so the last rotation never reached it.
            _ => store.discard_next_account_key(directory)?,
        }
    }
    let account = known.ok_or_else(no_account)?;
    if !stored_record_names(store, directory, &account)? {
        save_record(store, directory, &account)?;
    }

    let (new, pkcs8) = AccountKey::generate()?;
    store.save_next_account_key(directory, &pkcs8)?;
    let payload = json!({ "account": account, "oldKey": old.jwk_value()? }).to_string();
    let inner = new.sign_key_change(&index.key_change, payload.as_bytes())?;
    // A failure on the way leaves the new key for the next run, because the request may have
    // reached the authority.
    let answer = post(
        client,
        &index,
        &old,
        Signer::Kid(&account),
        &index.key_change,
        inner.as_bytes(),
    )
    .await?;
    match answer.status {
        // RFC 8555 section 7.3.5 answers a completed change with 200.
        200 => {
            store.adopt_next_account_key(directory)?;
            Ok(Rotated::Rotated { account })
        }
        // A refusal of the authority: the change did not happen.
        400..=499 => {
            store.discard_next_account_key(directory)?;
            Err(RotateError::Problem(problem_of("keyChange", &answer)))
        }
        // Any other answer says nothing sure about whether the change happened.
        status => Err(RotateError::Unknown { status }),
    }
}

/// Whether `account.toml` of `directory` names `account`.
fn stored_record_names(store: &Store, directory: &str, account: &str) -> Result<bool, RotateError> {
    Ok(store
        .account(directory)?
        .and_then(|stored| stored.record)
        .is_some_and(|record| record.account == account))
}

/// Write the record of an account that the authority named, where the record was lost.
fn save_record(store: &Store, directory: &str, account: &str) -> Result<(), RotateError> {
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    store.save_account(&AccountRecord {
        directory: directory.to_owned(),
        account: account.to_owned(),
        created,
    })?;
    Ok(())
}

/// The directory of the authority.
async fn index(client: &Client, directory: &str) -> Result<Index, RotateError> {
    let answer = client
        .send(&Request {
            method: Method::Get,
            url: directory.to_owned(),
            body: None,
        })
        .await?;
    if answer.status != 200 {
        return Err(RotateError::Problem(problem_of("directory", &answer)));
    }
    serde_json::from_slice(&answer.body)
        .map_err(|error| RotateError::Answer(format!("the directory: {error}")))
}

/// The account URL that `key` holds at the authority, or `None` where it holds none
/// (`onlyReturnExisting`, RFC 8555 section 7.3.1).
async fn find_account(
    client: &Client,
    index: &Index,
    key: &AccountKey,
) -> Result<Option<String>, RotateError> {
    let payload = json!({ "onlyReturnExisting": true }).to_string();
    let answer = post(
        client,
        index,
        key,
        Signer::Jwk,
        &index.new_account,
        payload.as_bytes(),
    )
    .await?;
    if (200..300).contains(&answer.status) {
        return answer
            .location
            .map(Some)
            .ok_or_else(|| RotateError::Answer(String::from("an account with no Location")));
    }
    let problem = problem_of("account", &answer);
    if problem.is(ACCOUNT_DOES_NOT_EXIST) {
        return Ok(None);
    }
    Err(RotateError::Problem(problem))
}

/// Sign `payload` with `key` for `url`, with a fresh nonce, and send it. A `badNonce` answer sends
/// it again with the nonce of that answer, three times at most (RFC 8555 section 6.5).
async fn post(
    client: &Client,
    index: &Index,
    key: &AccountKey,
    signer: Signer<'_>,
    url: &str,
    payload: &[u8],
) -> Result<Answer, RotateError> {
    let mut nonce = fresh_nonce(client, index).await?;
    let mut retries = 0;
    loop {
        let body = key.sign(url, &nonce, signer, payload)?;
        let answer = client
            .send(&Request {
                method: Method::Post,
                url: url.to_owned(),
                body: Some(body),
            })
            .await?;
        let bad_nonce =
            !(200..300).contains(&answer.status) && problem_of("nonce", &answer).is(BAD_NONCE);
        match (bad_nonce, answer.nonce.clone()) {
            (true, Some(next)) if retries < BAD_NONCE_RETRIES => {
                retries += 1;
                nonce = next;
            }
            _ => return Ok(answer),
        }
    }
}

/// A new nonce from `newNonce` (RFC 8555 section 7.2).
async fn fresh_nonce(client: &Client, index: &Index) -> Result<String, RotateError> {
    let answer = client
        .send(&Request {
            method: Method::Head,
            url: index.new_nonce.clone(),
            body: None,
        })
        .await?;
    answer
        .nonce
        .ok_or_else(|| RotateError::Answer(String::from("newNonce sent no Replay-Nonce")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::store::AccountRecord;
    use crate::testing::{Authority, Canned, Seen, canned, decode};
    use serde_json::Value;

    mod proxied;

    /// An authority with a directory of the three resources, and a store that holds an account of
    /// it. Returns the store, its directory, and the PKCS #8 of the old key.
    fn account(authority: &Authority, dir: &std::path::Path) -> (Store, Vec<u8>) {
        let store = Store::new(dir);
        let (_, pkcs8) = AccountKey::generate().unwrap();
        let directory = authority.url("/dir");
        store.save_account_key(&directory, &pkcs8).unwrap();
        store
            .save_account(&AccountRecord {
                directory,
                account: authority.url("/acct/1"),
                created: 0,
            })
            .unwrap();
        (store, pkcs8)
    }

    fn index(authority: &Authority) -> Canned {
        let mut index = canned(
            200,
            json!({
                "newNonce": authority.url("/nonce"),
                "newAccount": authority.url("/account"),
                "keyChange": authority.url("/key-change"),
            }),
        );
        index.headers.clear();
        index
    }

    /// The protected header and the payload of a flattened JWS.
    fn parts(jws: &[u8]) -> (Value, Vec<u8>) {
        let body: Value = serde_json::from_slice(jws).unwrap();
        let protected = decode(body["protected"].as_str().unwrap());
        (
            serde_json::from_slice(&protected).unwrap(),
            decode(body["payload"].as_str().unwrap()),
        )
    }

    /// Whether `jws` carries a valid ES256 signature of the key whose JWK is `jwk`.
    fn signed_by(jws: &[u8], jwk: &Value) -> bool {
        let body: Value = serde_json::from_slice(jws).unwrap();
        let mut point = vec![0x04];
        point.extend(decode(jwk["x"].as_str().unwrap()));
        point.extend(decode(jwk["y"].as_str().unwrap()));
        let input = format!(
            "{}.{}",
            body["protected"].as_str().unwrap(),
            body["payload"].as_str().unwrap()
        );
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, point)
            .verify(
                input.as_bytes(),
                &decode(body["signature"].as_str().unwrap()),
            )
            .is_ok()
    }

    fn key_change(authority: &Authority) -> Seen {
        authority
            .seen()
            .into_iter()
            .find(|seen| seen.path == "/key-change")
            .expect("a key change was sent")
    }

    /// A rotation sends the key change of RFC 8555 section 7.3.5: an outer JWS by the old key with
    /// `kid`, and an inner JWS by the new key with `jwk` and no nonce, whose payload names the
    /// account and the old key. Once the authority takes it, `key.pem` holds the new key.
    #[tokio::test]
    async fn a_rotation_sends_the_key_change_and_keeps_the_new_key() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = vec![
            index(&authority),
            canned(200, json!(null)),
            canned(200, json!(null)),
        ];
        let dir = tempfile::tempdir().unwrap();
        let (store, old_pkcs8) = account(&authority, dir.path());
        let directory = authority.url("/dir");
        let rotated = rotate(&authority.client(), &store, &directory)
            .await
            .unwrap();
        assert_eq!(
            rotated,
            Rotated::Rotated {
                account: authority.url("/acct/1")
            }
        );

        let old = AccountKey::from_pkcs8(&old_pkcs8).unwrap();
        let sent = key_change(&authority);
        let (outer, inner_body) = parts(&sent.body);
        assert_eq!(outer["kid"], authority.url("/acct/1"));
        assert_eq!(outer["url"], authority.url("/key-change"));
        assert!(outer["nonce"].is_string());
        assert!(signed_by(&sent.body, &old.jwk_value().unwrap()));
        let (inner, payload) = parts(&inner_body);
        assert_eq!(inner["url"], authority.url("/key-change"));
        assert!(
            inner.get("nonce").is_none(),
            "the inner JWS carries a nonce"
        );
        assert!(inner.get("kid").is_none());
        assert!(signed_by(&inner_body, &inner["jwk"]));
        let payload: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["account"], authority.url("/acct/1"));
        assert_eq!(payload["oldKey"], old.jwk_value().unwrap());

        let stored = store.account(&directory).unwrap().unwrap();
        let new = AccountKey::from_pkcs8(&stored.key).unwrap();
        assert_eq!(new.jwk_value().unwrap(), inner["jwk"]);
        assert_eq!(store.next_account_key(&directory).unwrap(), None);
    }

    /// A key change the authority refuses keeps the old key and deletes the new one.
    #[tokio::test]
    async fn a_refused_key_change_keeps_the_old_key() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = vec![
            index(&authority),
            canned(200, json!(null)),
            canned(
                409,
                json!({ "type": "urn:ietf:params:acme:error:malformed", "detail": "in use" }),
            ),
        ];
        let dir = tempfile::tempdir().unwrap();
        let (store, old_pkcs8) = account(&authority, dir.path());
        let directory = authority.url("/dir");
        let refused = rotate(&authority.client(), &store, &directory).await;
        let Err(RotateError::Problem(problem)) = refused else {
            panic!("the refusal was lost: {refused:?}");
        };
        assert_eq!(problem.kind(), Some("urn:ietf:params:acme:error:malformed"));
        assert_eq!(store.account(&directory).unwrap().unwrap().key, old_pkcs8);
        assert_eq!(store.next_account_key(&directory).unwrap(), None);
    }

    /// A server error leaves it open whether the authority took the key, so the new key stays in
    /// `key.next.pem`, and `key.pem` keeps the old one.
    #[tokio::test]
    async fn a_server_error_keeps_the_new_key_for_the_next_run() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = vec![index(&authority), canned(200, json!(null))];
        let dir = tempfile::tempdir().unwrap();
        let (store, old_pkcs8) = account(&authority, dir.path());
        let directory = authority.url("/dir");
        let unknown = rotate(&authority.client(), &store, &directory).await;
        assert!(
            matches!(unknown, Err(RotateError::Unknown { status: 500 })),
            "{unknown:?}"
        );
        assert_eq!(store.account(&directory).unwrap().unwrap().key, old_pkcs8);
        assert!(store.next_account_key(&directory).unwrap().is_some());
    }

    /// A left `key.next.pem` that the authority holds the account with becomes the account key,
    /// and no new key change is sent. One it does not hold is deleted, and the rotation starts
    /// again with a new key.
    #[tokio::test]
    async fn a_left_rotation_finishes_or_starts_again() {
        for holds in [true, false] {
            let authority = Authority::start(Vec::new()).await;
            let dir = tempfile::tempdir().unwrap();
            let (store, old_pkcs8) = account(&authority, dir.path());
            let directory = authority.url("/dir");
            let (_, next) = AccountKey::generate().unwrap();
            store.save_next_account_key(&directory, &next).unwrap();
            let found = if holds {
                canned(200, json!({ "status": "valid" }))
                    .with("location", &authority.url("/acct/1"))
            } else {
                canned(
                    400,
                    json!({ "type": ACCOUNT_DOES_NOT_EXIST, "detail": "no account" }),
                )
            };
            *authority.answers.lock().unwrap() = vec![
                index(&authority),
                canned(200, json!(null)),
                found,
                canned(200, json!(null)),
                canned(200, json!(null)),
            ];
            let outcome = rotate(&authority.client(), &store, &directory)
                .await
                .unwrap();
            let key = store.account(&directory).unwrap().unwrap().key;
            if holds {
                assert!(matches!(outcome, Rotated::Finished { .. }), "{outcome:?}");
                assert_eq!(key, next);
                assert!(
                    authority
                        .seen()
                        .iter()
                        .all(|seen| seen.path != "/key-change"),
                    "a finished rotation sent another key change"
                );
            } else {
                assert!(matches!(outcome, Rotated::Rotated { .. }), "{outcome:?}");
                assert_ne!(key, next);
                assert_ne!(key, old_pkcs8);
            }
            assert_eq!(store.next_account_key(&directory).unwrap(), None);
        }
    }

    /// A directory with no key has nothing to rotate, and the authority is not asked. A key
    /// without its record asks the authority for its account: where the authority knows none,
    /// there is nothing to rotate either.
    #[tokio::test]
    async fn no_account_is_refused() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let directory = authority.url("/dir");
        let refused = rotate(&authority.client(), &store, &directory).await;
        assert!(
            matches!(refused, Err(RotateError::NoAccount { .. })),
            "{refused:?}"
        );
        assert!(authority.seen().is_empty(), "a store with no key asked");

        let (_, pkcs8) = AccountKey::generate().unwrap();
        store.save_account_key(&directory, &pkcs8).unwrap();
        *authority.answers.lock().unwrap() = vec![
            index(&authority),
            canned(200, json!(null)),
            canned(
                400,
                json!({ "type": ACCOUNT_DOES_NOT_EXIST, "detail": "none" }),
            ),
        ];
        let refused = rotate(&authority.client(), &store, &directory).await;
        assert!(
            matches!(refused, Err(RotateError::NoAccount { .. })),
            "{refused:?}"
        );
    }

    /// A key whose record was lost finds its account with `onlyReturnExisting`, writes the record
    /// again, and rotates.
    #[tokio::test]
    async fn a_lost_record_is_found_again_and_rotated() {
        let authority = Authority::start(Vec::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let directory = authority.url("/dir");
        let (_, pkcs8) = AccountKey::generate().unwrap();
        store.save_account_key(&directory, &pkcs8).unwrap();
        *authority.answers.lock().unwrap() = vec![
            index(&authority),
            canned(200, json!(null)),
            canned(200, json!({ "status": "valid" })).with("location", &authority.url("/acct/1")),
            canned(200, json!(null)),
            canned(200, json!(null)),
        ];
        let rotated = rotate(&authority.client(), &store, &directory)
            .await
            .unwrap();
        assert_eq!(
            rotated,
            Rotated::Rotated {
                account: authority.url("/acct/1")
            }
        );
        let stored = store.account(&directory).unwrap().unwrap();
        assert_eq!(stored.record.unwrap().account, authority.url("/acct/1"));
        assert_ne!(stored.key, pkcs8);
    }

    /// Only 200 completes a key change. A 202 leaves it open, so the new key stays and the old one
    /// keeps signing.
    #[tokio::test]
    async fn an_answer_other_than_200_keeps_both_keys() {
        let authority = Authority::start(Vec::new()).await;
        *authority.answers.lock().unwrap() = vec![
            index(&authority),
            canned(200, json!(null)),
            canned(202, json!(null)),
        ];
        let dir = tempfile::tempdir().unwrap();
        let (store, old_pkcs8) = account(&authority, dir.path());
        let directory = authority.url("/dir");
        let unknown = rotate(&authority.client(), &store, &directory).await;
        assert!(
            matches!(unknown, Err(RotateError::Unknown { status: 202 })),
            "{unknown:?}"
        );
        assert_eq!(store.account(&directory).unwrap().unwrap().key, old_pkcs8);
        assert!(store.next_account_key(&directory).unwrap().is_some());
    }
}
