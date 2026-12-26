//! Who gave a change, how and from where, in the rows that a request writes: the row of a command in
//! the ledger, and the row of an account in its history.

use tadoru_core::{UnixSeconds, WayIn};

use super::client_keys::{log_in_through, trust_the_test_peer};
use super::*;

const PASSWORD: &str = "a long enough passphrase";
const PEER: &str = "192.0.2.9";

/// The headers of a session that `answer` started: its cookie and its forgery token, and the public
/// identifier of the session.
fn session_of(
    headers: &axum::http::HeaderMap,
    body: &serde_json::Value,
) -> (Vec<(&'static str, String)>, String) {
    let set = headers[header::SET_COOKIE].to_str().unwrap();
    let cookie = set.split(';').next().unwrap().to_string();
    let id = cookie.split_once('=').unwrap().1.split_once('.').unwrap().0;
    let id = id.to_string();
    let csrf = body["csrf"].as_str().unwrap().to_string();
    (vec![("cookie", cookie), ("x-csrf-token", csrf)], id)
}

fn sent(method: &str, uri: &str, headers: &[(&str, String)], body: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

/// A change of a setting, whose command is the newest of the ledger.
async fn given_of(
    router: &Router,
    manager: &config::ConfigManager,
    headers: &[(&str, String)],
    retries: u8,
) -> state::Given {
    let body = format!("{{\"max_retries\":{retries}}}");
    given_by(
        router,
        manager,
        sent("PATCH", "/api/server", headers, &body),
    )
    .await
}

async fn given_by(
    router: &Router,
    manager: &config::ConfigManager,
    request: Request<Body>,
) -> state::Given {
    let (status, body) = call(router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let newest = manager.audit(UnixSeconds::new(0), 1).unwrap().remove(0);
    let control = state::state_file::testing::control(&manager.roots().state.path).unwrap();
    control.given(&newest.id).unwrap().unwrap()
}

fn facts(
    (id, name): (&str, &str),
    how: WayIn,
    credential: Option<&str>,
    client: Option<&str>,
) -> state::Given {
    state::Given {
        id: Some(id.to_string()),
        name: Some(name.to_string()),
        how: Some(how),
        credential: credential.map(ToString::to_string),
        client: client.map(|client| client.parse().unwrap()),
    }
}

/// A command of a session holds the account, the public identifier of the session and the client: the
/// peer where nothing trusts it, whatever it sends in the header of a proxy, and the client that a proxy
/// of `api_trust` names. No secret of the session is in the row. Break: take the address from the header
/// alone, or from the peer alone.
#[tokio::test]
async fn a_command_of_a_session_holds_the_session_and_the_client() {
    let (_dir, state, manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = auth.account_named("alice").unwrap().unwrap().id;
    let login = log_in_through("198.51.100.1", "alice", PASSWORD);
    let (_, headers, body) = answered(&router, login).await;
    let (mut headers, session) = session_of(&headers, &body);
    let from = |action: &str| {
        let row = auth.session_acts(1).unwrap().remove(0);
        assert_eq!((row.action.as_str(), &row.actor), (action, &id));
        row.client.map(|client| client.to_string())
    };
    assert_eq!(from("login").as_deref(), Some(PEER));
    headers.push(("x-forwarded-for", "198.51.100.7".to_string()));

    let untrusted = given_of(&router, &manager, &headers, 3).await;
    assert_eq!(
        untrusted,
        facts((&id, "alice"), WayIn::Session, Some(&session), Some(PEER))
    );
    trust_the_test_peer(&manager);
    let trusted = given_of(&router, &manager, &headers, 4).await;
    let client = Some("198.51.100.7");
    assert_eq!(
        trusted,
        facts((&id, "alice"), WayIn::Session, Some(&session), client)
    );
    let (status, _) = call(&router, sent("DELETE", "/api/session", &headers, "")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(from("logout").as_deref(), client);
}

/// The credential that won names the row: a token beside a session cookie is a token, and a token on
/// the socket is a token too, with no address. With no credential, the socket gives the user of the
/// kernel. Break: take the way from the door, or the session where both came.
#[tokio::test]
async fn the_credential_that_won_names_the_row() {
    let (_dir, state, manager, token) = crate::testing::served_as(Role::Admin);
    let auth = std::sync::Arc::clone(&state.auth);
    let row = auth.tokens().unwrap().remove(0);
    let id = row.account.clone().unwrap();
    let name = auth.account(&id).unwrap().unwrap().name;
    let api = crate::testing::router(state.clone(), crate::Door::Api);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let bearer = ("authorization", format!("Bearer {token}"));
    let cookie = ("cookie", String::from("__Host-tadoru_session=other.secret"));

    let both = given_of(&api, &manager, &[bearer.clone(), cookie], 3).await;
    assert_eq!(
        both,
        facts((&id, &name), WayIn::Token, Some(&row.id), Some(PEER))
    );
    let on_socket = given_of(&socket, &manager, &[bearer], 4).await;
    assert_eq!(
        on_socket,
        facts((&id, &name), WayIn::Token, Some(&row.id), None)
    );

    let mut request = sent("PATCH", "/api/server", &[], r#"{"max_retries":5}"#);
    let uid = 998;
    request
        .extensions_mut()
        .insert(crate::Local { uid, pid: None });
    let kernel = given_by(&socket, &manager, request).await;
    assert_eq!(
        kernel,
        facts(("uid:998", "uid:998"), WayIn::Socket, None, None)
    );
}

/// The history of the accounts holds the facts of who asked and never those of what was made: the row of
/// the first administrator names the setup token and the client, and the row of a new account names the
/// session of the person who made it. Break: leave the address out of the setup.
#[tokio::test]
async fn the_history_of_the_accounts_holds_who_asked() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let setup = tadoru_core::Presented::parse(token.expose()).unwrap().id;
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let peer = Some(PEER.parse().unwrap());
    let first = auth.account_changes(1).unwrap().remove(0);
    assert_eq!((first.how, first.client), (Some(WayIn::Token), peer));
    assert_eq!(first.credential.as_deref(), Some(setup.as_str()));

    let login = log_in_through("198.51.100.1", "alice", PASSWORD);
    let (_, headers, body) = answered(&router, login).await;
    let (headers, session) = session_of(&headers, &body);
    let bob = r#"{"name":"bob","role":"viewer"}"#;
    let (status, body) = call(&router, sent("POST", "/api/accounts", &headers, bob)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let made = auth.account_changes(1).unwrap().remove(0);
    assert_eq!((made.how, made.client), (Some(WayIn::Session), peer));
    assert_eq!(made.credential, Some(session));
}
