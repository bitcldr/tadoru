//! The routes of `/api/accounts`: who can log in, with which role, the history of those changes,
//! and the password of an account.

use crate::guard::Needs;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Serialize;
use tadoru_core::{Role, UnixSeconds};

use super::code::{self, Judge, Takes, Whence};
use super::first_admin::Refusal;
use super::login::{
    Changed, busy_hashing, factor_refused, factor_unread, factor_unread_again, hooks,
    waiting_to_hash,
};
use super::proof::{self, Proof, WithCode};
use super::{AccountChangeAction, AccountRole, Held, PASSWORD_LENGTH, RevisionPage, now_seconds};
use crate::guard::Charge;
use crate::problem::Problem;
use crate::setup as setup_token;
use crate::{ApiState, auth};

/// Who has an account, and what each of them is allowed to do.
///
/// Role: `admin`, because who exists is not part of what a reader reads.
#[utoipa::path(
    get,
    path = "/api/accounts",
    tag = "accounts",
    responses(
        (status = 200, body = Vec<AccountRow>, description = "The accounts, by name", example = json!([{"id": "b470dfe3a6d01b92", "name": "alice", "role": "admin", "can_log_in": true, "created_at": 1789137404, "updated_at": 1789137404}, {"id": "7de6046c6554b95c", "name": "bob", "role": "operator", "display": "Bob Smith", "can_log_in": false, "created_at": 1789137404, "updated_at": 1789137404}])),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn read_accounts(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    // Never a verifier. The rows carry who exists and what they may do, and nothing
    // that proves an identity: no endpoint reads a verifier out.
    if let Err(problem) = auth::reader(&state, &headers, client, Needs::Admin, now_seconds).await {
        return problem.into_response();
    }

    match auth::read(&state, |store| store.accounts_with_factors()).await {
        Ok(Ok(accounts)) => {
            let rows = accounts.iter().map(|(account, since)| AccountRow {
                second_factor_since: *since,
                ..AccountRow::from(account)
            });
            Json(rows.collect::<Vec<_>>()).into_response()
        }
        Ok(Err(error)) => Problem::storage("The accounts could not be read", error).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Make an account.
///
/// The role `admin` and a first password need your own password again, as `proof`. An API token can make an
/// account of another role with no password.
///
/// Role: `admin`.
#[utoipa::path(
    post,
    path = "/api/accounts",
    tag = "accounts",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = NewAccount, example = json!({"name": "bob", "role": "operator", "display": "Bob Smith", "password": "bob long passphrase", "proof": {"password": "a long enough passphrase"}})),
    responses(
        (status = 201, body = AccountRow, description = "The account now exists", example = json!({"id": "7de6046c6554b95c", "name": "bob", "role": "operator", "display": "Bob Smith", "can_log_in": true, "created_at": 1789137404, "updated_at": 1789137404})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran, and nothing was written. Or: The password in `proof` is not the one of your account, which counts as a failed login, with `setting` set to `proof`. Or: your account changed during the request, and nothing was written. Or: the password is right, and the account has a second factor: `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`), with `setting` set to `proof`"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change who exists, also where the right went while the request ran, or a session cookie without its forgery token. Or: the change needs the proof of a person and none came, or an API token asked (`proof-needed`)"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "That name is taken"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name, a role or a first password the server cannot use. Or: a `code` that is no code (`invalid-code`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json` (`wrong-content-type`)"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or not an object"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. Or: a read of the accounts did not end within 3 seconds (`accounts-busy`). Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait. Or: the account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
    ),
)]
pub(super) async fn create_account(
    State(state): State<ApiState>,
    headers: HeaderMap,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    // Optional, so the caller is authenticated before the body is read. A stranger
    // told that their content type is wrong has learned that the endpoint exists and
    // that nothing checked who they are first.
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> axum::response::Response {
    // Changing who exists is more than changing a setting, so it takes the role that
    // says so. An operator can point this server somewhere else; only an
    // administrator can decide who is allowed to.
    let caller =
        match auth::writer(&state, &headers, whence.client, Needs::Admin, now_seconds).await {
            Ok(caller) => caller,
            Err(problem) => return problem.into_response(),
        };
    // Read after the caller is known, and refused with a problem document that says
    // which part of the body is wrong. It used to be an optional extractor, so every
    // reason read as "this needs a JSON body". Found by review.
    let asked: NewAccount = match crate::problem::secret_json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    let name = asked.name.trim().to_string();
    if let Err(error) = tadoru_core::check_name(&name) {
        return Problem::invalid_account(error.to_string()).into_response();
    }
    let Some(role) = Role::from_label(&asked.role) else {
        return Problem::invalid_account(format!(
            "{:?} is not a role. It is one of {}",
            asked.role,
            Role::labels()
        ))
        .into_response();
    };
    if let Some(display) = asked.display.as_deref()
        && let Err(error) = tadoru_core::check_display(display)
    {
        return Problem::invalid_account(error.to_string()).into_response();
    }

    if let Some(password) = &asked.password
        && password.expose().chars().count() < PASSWORD_LENGTH
    {
        return weak_password().into_response();
    }
    let mut shown = match proof::shown(&state, &caller, whence, charge.clone(), asked.proof).await {
        Ok(shown) => shown,
        Err(problem) => return problem.into_response(),
    };
    let proved = shown.proved.take();
    // The write refuses this too. Here it comes before the hash, which is slow.
    if asked.password.is_some() && proved.is_none() {
        return shown
            .refused(&state, &caller, state::Unproved::Needed)
            .into_response();
    }
    let password = asked.password;
    let permit = match &password {
        None => None,
        Some(_) => match waiting_to_hash(&state).await {
            Some(permit) => Some(permit),
            None => return busy_hashing().into_response(),
        },
    };

    // Off the request thread, like every write to this store. A write takes the
    // database's write lock and waits for another writer up to
    // `state::open::BUSY_TIMEOUT`, and the command line is a second writer now.
    // A wait that long on a worker thread is a worker thread nobody else can
    // use. Found by review.
    // One task writes, settles the try and says so, also where the request ends first.
    let work = async move {
        let auth = std::sync::Arc::clone(&state.auth);
        let made = {
            let name = name.clone();
            let display = asked.display.clone();
            let (by, asker) = (actor(&caller), caller.asker());
            let held = Held::of(charge);
            tokio::task::spawn_blocking(move || {
                let _held = held.begin();
                let verifier = password
                    .map(|password| tadoru_core::hash_password(&password))
                    .transpose()
                    .map_err(|error| Refusal::Hashing(error.to_string()))?;
                drop(permit);
                let clock = || UnixSeconds::new(now_seconds());
                let vouch = proof::vouch(proved.as_ref(), asker.as_ref(), &clock);
                let made = auth.create_account(
                    &name,
                    role,
                    display.as_deref(),
                    verifier.as_deref(),
                    vouch,
                    &by,
                    clock(),
                );
                Ok::<_, Refusal>(made)
            })
            .await
        };
        match made {
            Ok(Ok(Ok(Ok(account)))) => {
                shown.succeeded();
                tracing::info!(target: "api::routes", by = %caller.name, user = %name, role = %role.label(), "an account was made");
                (StatusCode::CREATED, Json(AccountRow::from(&account))).into_response()
            }
            Ok(Ok(Ok(Err(unproved)))) => shown.refused(&state, &caller, unproved).into_response(),
            Ok(Err(refusal)) => refusal.into_problem().into_response(),
            // A name another account holds arrives as a refusal from the store, which
            // `Problem::store` answers as a conflict. This used to match on the text of the
            // SQLite error here, and that branch is unreachable now. Found by review.
            Ok(Ok(Err(error))) => {
                Problem::store("The account could not be made", &error).into_response()
            }
            Err(error) => Problem::storage(
                "The account could not be made",
                crate::problem::ended(&error),
            )
            .into_response(),
        }
    };
    match proof::ended(auth::to_its_end(work).await) {
        Ok(answer) => answer,
        Err(problem) => problem.into_response(),
    }
}

/// Change an account: its role, its name, the name shown for it, or whether it is on.
///
/// To make somebody an administrator needs your own password again, as `proof`. So does turning on an account
/// that is an administrator then, by its own role or by a group. An API token does neither.
///
/// Role: `admin`.
#[utoipa::path(
    patch,
    path = "/api/accounts/{account}",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "The account's identifier, which a rename does not move", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = ChangeAccount, example = json!({"role": "viewer", "display": "Bob"})),
    responses(
        (status = 200, body = ChangedAccount, description = "The account as it is now", example = json!({"id": "7de6046c6554b95c", "name": "bob", "role": "viewer", "display": "Bob", "can_log_in": true, "created_at": 1789137404, "updated_at": 1789137416})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran, and nothing was written. Or: The password in `proof` is not the one of your account, which counts as a failed login, with `setting` set to `proof`. Or: your account changed during the request, and nothing was written. Or: the password is right, and the account has a second factor: `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`), with `setting` set to `proof`"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change who exists, also where the right went while the request ran, or a session cookie without its forgery token. Or: the change needs the proof of a person and none came, or an API token asked (`proof-needed`)"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The new name is taken, or this is the last administrator"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name or a role the server cannot use. Or: a `code` that is no code (`invalid-code`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json` (`wrong-content-type`)"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or not an object"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait. Or: the account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`). Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works"),
    ),
)]
pub(super) async fn patch_account(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> axum::response::Response {
    let caller =
        match auth::writer(&state, &headers, whence.client, Needs::Admin, now_seconds).await {
            Ok(caller) => caller,
            Err(problem) => return problem.into_response(),
        };
    let asked: ChangeAccount = match crate::problem::secret_json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    // Every field checked before anything is written, and then one call that writes
    // all of them. A field at a time left a `PATCH` half applied when a later field
    // was refused. Found by review.
    let mut change = state::Change {
        disabled: asked.disabled,
        ..state::Change::default()
    };
    if let Some(label) = &asked.role {
        let Some(role) = Role::from_label(label) else {
            return Problem::invalid_account(format!(
                "{label:?} is not a role. It is one of {}",
                Role::labels()
            ))
            .into_response();
        };
        change.role = Some(role);
    }
    if let Some(display) = &asked.display {
        if let Err(error) = tadoru_core::check_display(display) {
            return Problem::invalid_account(error.to_string()).into_response();
        }
        change.display = Some((!display.is_empty()).then(|| display.clone()));
    }
    if let Some(renamed) = &asked.name {
        let renamed = renamed.trim();
        if let Err(error) = tadoru_core::check_name(renamed) {
            return Problem::invalid_account(error.to_string()).into_response();
        }
        change.name = Some(renamed.to_string());
    }

    let account = match found(&state, &id).await {
        Ok(account) => account,
        Err(problem) => return problem.into_response(),
    };
    let mut shown = match proof::shown(&state, &caller, whence, charge.clone(), asked.proof).await {
        Ok(shown) => shown,
        Err(problem) => return problem.into_response(),
    };
    let proved = shown.proved.take();
    // One task writes, settles the try and says so, also where the request ends first.
    let work = async move {
        let auth = std::sync::Arc::clone(&state.auth);
        let root = state.config.roots().state.path.clone();
        let changed = {
            let id = account.id.clone();
            let (by, asker) = (actor(&caller), caller.asker());
            let held = Held::of(charge);
            tokio::task::spawn_blocking(move || {
                let _held = held.begin();
                let clock = || UnixSeconds::new(now_seconds());
                let vouch = proof::vouch(proved.as_ref(), asker.as_ref(), &clock);
                let changed = auth.change_account(&id, &change, vouch, &by, clock());
                if matches!(changed, Ok(state::Changed::Applied { .. })) {
                    settle_setup_token(&root, &auth);
                }
                changed
            })
            .await
        };
        match changed {
            // The account the store read inside the transaction that changed it, rather
            // than a second read afterwards. The second read answered 404 for a change
            // that had happened, whenever somebody removed the account in between, and it
            // could answer with another request's state. Found by review.
            Ok(Ok(state::Changed::Applied {
                account: changed,
                switched,
            })) => {
                shown.succeeded();
                tracing::info!(target: "api::routes", by = %caller.name, user = %changed.name, "an account changed");
                let (sessions_ended, tokens_again, resting) = match switched {
                    Some(state::Switched::Off { sessions }) => (Some(sessions), None, 0),
                    Some(state::Switched::On { tokens, resting }) => (None, Some(tokens), resting),
                    None => (None, None, 0),
                };
                Json(ChangedAccount {
                    account: AccountRow::from(&changed),
                    sessions_ended,
                    tokens_again,
                    tokens_resting: Some(resting).filter(|resting| *resting > 0),
                })
                .into_response()
            }
            Ok(Ok(state::Changed::Unproved(unproved))) => {
                shown.refused(&state, &caller, unproved).into_response()
            }
            Ok(Ok(state::Changed::Missing)) => no_such_account(&account.name).into_response(),
            Ok(Ok(state::Changed::LastAdministrator)) => {
                last_administrator(&account.name).into_response()
            }
            Ok(Ok(state::Changed::NameTaken)) => name_taken().into_response(),
            Ok(Err(error)) => {
                Problem::store("The account could not be changed", &error).into_response()
            }
            Err(error) => Problem::storage(
                "The account could not be changed",
                crate::problem::ended(&error),
            )
            .into_response(),
        }
    };
    match proof::ended(auth::to_its_end(work).await) {
        Ok(answer) => answer,
        Err(problem) => problem.into_response(),
    }
}

/// Remove an account, and everything that proves it.
///
/// Role: `admin`.
#[utoipa::path(
    delete,
    path = "/api/accounts/{account}",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "The account's identifier, which a rename does not move", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 204, description = "The account, its tokens and its sessions are gone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran, and nothing was written"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change who exists, also where the right went while the request ran, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The last administrator who can log in"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn delete_account(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller = match auth::writer(&state, &headers, client, Needs::Admin, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let account = match found(&state, &id).await {
        Ok(account) => account,
        Err(problem) => return problem.into_response(),
    };

    // One transaction: the guard, the delete, and the audit row. The verifier, the
    // tokens and the sessions go with the row by the cascade. The earlier design
    // removed a name from a configuration file and a credential from the store in two
    // writes that could not share a transaction, and a failure between them left a
    // credential that came back to life when the name was reused.
    let now = UnixSeconds::new(now_seconds());
    let auth = std::sync::Arc::clone(&state.auth);
    let root = state.config.roots().state.path.clone();
    let removed = {
        let id = account.id.clone();
        let (by, asker) = (actor(&caller), caller.asker());
        tokio::task::spawn_blocking(move || {
            let clock = || UnixSeconds::new(now_seconds());
            let vouch = proof::vouch(None, asker.as_ref(), &clock);
            let removed = auth.remove_account(&id, vouch, &by, now);
            if matches!(removed, Ok(state::Removed::Applied(_))) {
                settle_setup_token(&root, &auth);
            }
            removed
        })
        .await
    };
    match removed {
        Ok(Ok(state::Removed::Applied(_))) => {
            tracing::info!(target: "api::routes", by = %caller.name, user = %account.name, "an account was removed");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(state::Removed::Missing)) => no_such_account(&account.name).into_response(),
        Ok(Ok(state::Removed::LastAdministrator)) => {
            last_administrator(&account.name).into_response()
        }
        Ok(Ok(state::Removed::Unproved(unproved))) => {
            proof::went(&state, &caller, unproved).into_response()
        }
        Ok(Err(error)) => {
            Problem::store("The account could not be removed", &error).into_response()
        }
        Err(error) => Problem::storage(
            "The account could not be removed",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// End one session, off the request thread.
///
/// A write, so it waits for another writer like every other write to this store.
/// The answer is the store's, and a blocking task that did not run is a
/// failure to end the session rather than a session that ended.
pub(super) async fn forgetting(
    state: &ApiState,
    id: &str,
    client: Option<std::net::IpAddr>,
) -> Result<bool, state::StoreError> {
    let auth = std::sync::Arc::clone(&state.auth);
    let id = id.to_string();
    let now = tadoru_core::UnixSeconds::new(now_seconds());
    match tokio::task::spawn_blocking(move || auth.forget_session(&id, client, now)).await {
        Ok(answer) => answer,
        Err(error) => Err(state::StoreError::Failed {
            operation: "ending a session",
            problem: crate::problem::ended(&error).to_string(),
        }),
    }
}

/// What was done to the accounts, and by whom.
///
/// Role: `admin`.
#[utoipa::path(
    get,
    path = "/api/accounts/history",
    tag = "accounts",
    params(AccountHistoryPage),
    responses(
        (status = 200, body = Vec<AccountChangeRow>, description = "One page of the changes, newest first, in the order of the writes. An empty array is the end of the history", example = json!([{"seq": 42, "at": 1789137416, "actor": "b470dfe3a6d01b92", "actor_name": "alice", "action": "password", "account": "7de6046c6554b95c", "name": "bob"}, {"seq": 41, "at": 1789137404, "actor": "b470dfe3a6d01b92", "actor_name": "alice", "action": "create", "account": "7de6046c6554b95c", "name": "bob", "detail": "operator"}])),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`before` is not a `seq`, or `limit` is not a number from 1 to 1000"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn account_history(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<
        axum::extract::Query<AccountHistoryPage>,
        axum::extract::rejection::QueryRejection,
    >,
) -> axum::response::Response {
    // An account is not configuration, so its history is not in the revisions.
    // It is here instead, beside the object it describes.
    if let Err(problem) = auth::reader(&state, &headers, client, Needs::Admin, now_seconds).await {
        return problem.into_response();
    }

    // A page that does not read is a problem document too, and it comes after the credentials,
    // as it does for `GET /api/revisions`.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "the page is asked with `before`, a seq, and `limit`, a number, each once",
        )
        .into_response();
    };
    let (before, limit) = match asked.read() {
        Ok(page) => page,
        Err(problem) => return problem.into_response(),
    };

    match auth::read(&state, move |store| {
        store.account_changes_page(before, limit)
    })
    .await
    {
        Ok(Ok(changes)) => Json(
            changes
                .iter()
                .map(|(seq, change)| AccountChangeRow::new(*seq, change))
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Ok(Err(error)) => {
            Problem::storage("The account history could not be read", error).into_response()
        }
        Err(problem) => problem.into_response(),
    }
}

/// What `GET /api/accounts/history` asks for: one page of the history.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AccountHistoryPage {
    /// List the changes with a smaller `seq` than this one. The next page takes the smallest `seq`
    /// of the page before. Absent, the page starts at the newest change.
    #[param(value_type = Option<u64>, example = 38)]
    pub before: Option<String>,
    /// The most rows the page holds, from 1 to 1000, and 200 by default.
    #[param(value_type = Option<u32>, example = 200)]
    pub limit: Option<String>,
}

impl AccountHistoryPage {
    /// The page as numbers, or the problem that a parameter which does not read answers. The
    /// rules are those of [`RevisionPage`].
    fn read(&self) -> Result<(Option<u64>, usize), Problem> {
        let before = match self.before.as_deref() {
            None => None,
            Some(text) => Some(
                text.parse::<u64>()
                    .map_err(|_| Problem::bad_request(format!("before: {text:?} is not a seq")))?,
            ),
        };
        let limit = match self.limit.as_deref() {
            None => RevisionPage::DEFAULT,
            Some(text) => text
                .parse::<usize>()
                .map_err(|_| Problem::bad_request(format!("limit: {text:?} is not a number")))?,
        };
        if !(1..=RevisionPage::MOST).contains(&limit) {
            return Err(Problem::bad_request(format!(
                "limit: {limit} is outside 1 to {}",
                RevisionPage::MOST
            )));
        }
        Ok((before, limit))
    }
}

/// The account a request names, by identifier.
///
/// The identifier and not the name. A name moves: a rename plus a name that comes back
/// means a request written against the old name reaches whoever holds it now, and a
/// client that read a list and then acted on a row would act on a different account.
/// The identifier never moves and is never reused. Found by review.
async fn found(state: &ApiState, id: &str) -> Result<state::Account, Problem> {
    let asked = id.to_string();
    match auth::read(state, move |store| store.account(&asked)).await? {
        Ok(Some(account)) => Ok(account),
        Ok(None) => Err(Problem::not_found(format!(
            "no account has the identifier {id}"
        ))),
        Err(error) => Err(Problem::store("The account could not be read", &error)),
    }
}

/// Who the audit row says made the change.
pub(super) fn actor(caller: &auth::Caller) -> tadoru_core::Acting {
    caller.acting.clone()
}

/// The answer for a change to an account the store refused.
///
/// One function per outcome rather than one per operation. Each operation has its own
/// outcome type now, so what is shared is the wording for a refusal and not a
/// list of everything that can go wrong. Found by review.
fn no_such_account(name: &str) -> Problem {
    Problem::not_found(format!("{name} has no account"))
}

fn last_administrator(name: &str) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "last-administrator",
        "That is the last administrator who can log in",
        format!(
            "{name} is the only account that can change who exists and has a \
             password. Give somebody else that role and a password first"
        ),
    )
}

fn name_taken() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "name-taken",
        "That name is taken",
        String::from("another account already has it"),
    )
}

fn weak_password() -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "weak-password",
        "That password is too short",
        format!("it has to be at least {PASSWORD_LENGTH} characters"),
    )
}

fn not_the_password_being_replaced() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "That is not the password being replaced",
        "changing your own password needs the current one",
    )
}

/// Write a setup token when nobody who can administer can log in any more.
///
/// After an account change rather than only at a start and a configuration change. An
/// account change is now the way a server loses its last administrator, so this is
/// where the way back in has to be written. Found by review.
///
/// On the blocking thread of the change, after it committed, so the answer comes after it and a
/// client that goes away while the change runs does not skip it. It never fails
/// the change.
fn settle_setup_token(state_root: &std::path::Path, auth: &state::AuthStore) {
    setup_token::after_a_change(state_root, auth, UnixSeconds::new(now_seconds()));
}

/// An account after a change, with what the change did to the ways in to it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ChangedAccount {
    #[serde(flatten)]
    pub account: AccountRow,
    /// How many sessions ended, where this change turned the account off.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub sessions_ended: Option<usize>,
    /// How many API tokens of the account did not end, where this change turned the account on. They work again, but
    /// for those of `tokens_resting`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub tokens_again: Option<usize>,
    /// How many of `tokens_again` do not work yet, because the account has no password and no login of its person at
    /// the login provider counts now. They work after a new login there. Absent where none waits.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub tokens_resting: Option<usize>,
}

/// One account, as a read answers it. Never a verifier.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AccountRow {
    /// Immutable. What a change is recorded against, and what a rename does not
    /// move.
    pub id: String,
    /// What somebody types to log in: lower case letters, digits, and `-` `_` `.`.
    pub name: String,
    /// `admin`, `operator`, `viewer` or `limited`.
    pub role: AccountRole,
    /// The name to show a person instead of the login name. Absent for an account
    /// without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    /// Whether this account has a password. An account can exist without one.
    pub can_log_in: bool,
    /// Since when the account is off, in seconds since the Unix epoch. Absent for an account that is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, nullable = false)]
    pub disabled_at: Option<UnixSeconds>,
    /// Since when the second factor of the account is on, in seconds since the Unix epoch. Only the list of the
    /// accounts has it. It is absent there where no factor is on, also where a new one waits for its first code.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, nullable = false)]
    pub second_factor_since: Option<UnixSeconds>,
    /// When the account was made, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub created_at: UnixSeconds,
    /// When it last changed, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub updated_at: UnixSeconds,
}

impl From<&state::Account> for AccountRow {
    fn from(account: &state::Account) -> Self {
        Self {
            id: account.id.clone(),
            name: account.name.clone(),
            role: AccountRole::from(account.role),
            display: account.display.clone(),
            can_log_in: account.has_password(),
            disabled_at: account.disabled_at,
            second_factor_since: None,
            created_at: account.created_at,
            updated_at: account.updated_at,
        }
    }
}

/// One account change, as a read answers it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AccountChangeRow {
    /// The place of the change in the order of the writes: it grows with each change and does
    /// not move. The next page takes the smallest `seq` of a page as `before`.
    #[schema(example = 42)]
    pub seq: u64,
    /// When it happened, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// Who did it, by identifier, or `setup` or `cli` for the ones nobody was logged
    /// in for.
    pub actor: String,
    /// The name that actor had at the time, so a reader recognises who it was without
    /// looking up a row that can be gone.
    // Here as well as the identifier because the store records both, and the first
    // version of this answer dropped this one. Found by review.
    pub actor_name: String,
    /// What was done: `create`, `rename`, `role`, `display`, `password`, `disable` or `enable` for an account
    /// that went off or on, `totp-on` where a second factor of the account came on, `totp-off` where one was taken away, `recovery-codes` for new recovery codes, `delete`, `token` or `revoke-token`, and `right` for one right of the account. For a group of accounts:
    /// `group-create`, `group-rename`, `group-role`, `group-delete`, `group-right`, and `member-add` and
    /// `member-remove` for an account that came into a group or went. `group-map` and `group-unmap` for a group of a
    /// login provider that gives this group from now on or no longer, and `link-add` and `link-remove` for an account
    /// that got a link to a login provider or lost one. `provider-groups` for a login that changed the groups that the
    /// provider gives. `unknown` for a change that this
    /// build cannot name, which a newer build wrote.
    pub action: AccountChangeAction,
    /// Which account it was done to, by identifier, or which group for an action of a group.
    pub account: String,
    /// The name that the account or the group had at the time.
    pub name: String,
    /// What changed, in a few words: the new role, the new name, or a token's label.
    /// Never a secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AccountChangeRow {
    fn new(seq: u64, change: &state::AccountChange) -> Self {
        Self {
            seq,
            at: change.at,
            actor: change.actor.clone(),
            actor_name: change.actor_name.clone(),
            action: AccountChangeAction::from(change.action),
            account: change.account.clone(),
            name: change.name.clone(),
            detail: change.detail.clone(),
        }
    }
}

/// An account to make.
// Its `Debug` shows no password.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct NewAccount {
    /// The name to log in with: lower case letters, digits, and `-` `_` `.`, at most
    /// 64 characters. Refused otherwise, so that one person cannot become two accounts.
    pub name: String,
    /// `admin`, `operator`, `viewer` or `limited`. Required: there is no safe one to assume.
    pub role: String,
    /// The name to show a person instead of the login name. At most 128 characters and
    /// no control characters.
    #[serde(default)]
    pub display: Option<String>,
    /// The first password of the new account, at least 12 characters. Without one nobody can log in to the
    /// account until an administrator sets a password.
    #[serde(default, deserialize_with = "crate::secret_decode::optional_secret")]
    #[schema(value_type = Option<String>, nullable = false)]
    pub password: Option<tadoru_core::Secret>,
    /// Needed for the role `admin`, and for a first password. A proof that comes is checked in any case.
    #[serde(default)]
    #[schema(nullable = false)]
    pub proof: Option<Proof>,
}

/// What to change about an account. Anything left out is left alone.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ChangeAccount {
    /// A new name: lower case letters, digits, and `-` `_` `.`, at most 64 characters.
    /// The tokens and the sessions stay, because they hang off the identifier rather
    /// than the name.
    #[serde(default)]
    pub name: Option<String>,
    /// A new role: `admin`, `operator`, `viewer` or `limited`.
    #[serde(default)]
    pub role: Option<String>,
    /// The name to show, at most 128 characters and no control characters. An empty
    /// string clears it.
    #[serde(default)]
    pub display: Option<String>,
    /// `true` turns the account off: its sessions end, nobody logs in to it, and its API tokens rest.
    /// `false` turns it on again, and its tokens work again.
    #[serde(default)]
    #[schema(nullable = false)]
    pub disabled: Option<bool>,
    /// Needed for a role that becomes `admin`, and to turn on an account that is an administrator then, by
    /// its own role or by a group. A proof that comes is checked in any case.
    #[serde(default)]
    #[schema(nullable = false)]
    pub proof: Option<Proof>,
}

/// What a password change is asked for.
// Its `Debug` shows neither password, and no code.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct NewPassword {
    /// The new password, at least 12 characters.
    #[serde(deserialize_with = "crate::secret_decode::secret")]
    #[schema(value_type = String)]
    pub password: tadoru_core::Secret,
    /// The password being replaced. Required for your own password, and ignored for
    /// an administrator setting somebody else's.
    // No `default`: a body written as a list names each place, so a list that stops before this one is refused.
    #[schema(value_type = Option<String>)]
    pub current: Option<crate::secret_decode::SecretText>,
    /// The code of the second factor, beside `current`, where your account has one: the six digits that the app on
    /// your phone shows, or a recovery code. An account with no second factor ignores it.
    /// For the password of another account, the code is in `proof`.
    #[serde(default, deserialize_with = "crate::secret_decode::optional_secret")]
    #[schema(value_type = Option<String>, nullable = false, example = "123 456")]
    pub code: Option<tadoru_core::Secret>,
    /// Needed for the password of another account. Refused with your own, because `current` is the proof there.
    #[serde(default)]
    #[schema(nullable = false)]
    pub proof: Option<Proof>,
}

/// What a password change did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PasswordSet {
    /// How many API tokens of the account ended with the old password. A new password ends every
    /// one, as it ends every session of the account, so a script that used one needs a new token.
    pub tokens_ended: usize,
}

impl std::fmt::Debug for NewAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAccount")
            .field("name", &self.name)
            .field("role", &self.role)
            .field("display", &self.display)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("proof", &self.proof)
            .finish()
    }
}

impl std::fmt::Debug for NewPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewPassword")
            .field("password", &"<redacted>")
            .field("current", &self.current.as_ref().map(|_| "<redacted>"))
            .field("code", &self.code.as_ref().map(|_| "<redacted>"))
            .field("proof", &self.proof)
            .finish()
    }
}

/// Set your own password. An administrator can set anybody's.
///
/// This is what makes an account somebody added able to log in. Changing your own takes
/// the password being replaced, always, so a borrowed session cannot lock its owner out.
/// An administrator who sets somebody else's shows the own password as `proof`, because the new
/// password lets them log in as that person. An API token cannot do that.
///
/// A new password ends every session and every API token of the account, in the change itself,
/// and the answer says how many tokens ended. A password changed after a leak has to end every
/// way in that the old one opened.
///
/// Role: your own, whatever your role, or anybody's with `admin`.
#[utoipa::path(
    put,
    path = "/api/accounts/{account}/password",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "Whose password, by the account's identifier", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = NewPassword, example = json!({"password": "bob long passphrase", "proof": {"password": "a long enough passphrase"}})),
    responses(
        (status = 200, body = PasswordSet, description = "The password is changed, and the sessions and the API tokens of that account are over", example = json!({"tokens_ended": 2})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or the current password is wrong. Or: your account changed while the password was set, and no password was set. Or: The password in `proof` is not the one of your account, which counts as a failed login, with `setting` set to `proof`. Or: your account changed during the request, and nothing was written. Or: the password is right, and the account has a second factor: the body or `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`), with `setting` set to `code` or `proof`"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "Somebody else's password, without the role for it, or a session cookie without its forgery token. Or: the change needs the proof of a person and none came, or an API token asked (`proof-needed`)"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A password too short to be one. Or: `proof` came with a change of your own password, where `current` is the proof (`proof-not-taken`, with `setting` set to `proof`). Or: a `code` that is no code (`invalid-code`)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`). Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait. Or: the account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
    ),
)]
pub(super) async fn set_password(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    whence: Whence,
    headers: HeaderMap,
    charge: Option<axum::Extension<Arc<Charge>>>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> axum::response::Response {
    let caller = match auth::writer(&state, &headers, whence.client, Needs::Own, now_seconds).await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let asked: NewPassword = match crate::problem::secret_json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let code = match code::read(asked.code, "code") {
        Ok(code) => code,
        Err(problem) => return problem.into_response(),
    };
    let account = match found(&state, &id).await {
        Ok(account) => account,
        Err(problem) => return problem.into_response(),
    };
    // By identifier, not by name: the caller's name could have been changed to
    // somebody else's old one, and the identifier is what does not move.
    let own = account.id == caller.id;
    if !own && !caller.administers() {
        caller.refused(&state, "the password of another account");
        return Problem::forbidden(format!(
            "{} is not an admin, and setting somebody else's password needs one",
            caller.name
        ))
        .into_response();
    }
    // The current password is the proof of a change of the own one. So one request checks one password, and takes
    // one place in the counts.
    if own && asked.proof.is_some() {
        return proof::not_beside_current().into_response();
    }
    if asked.password.expose().chars().count() < PASSWORD_LENGTH {
        return weak_password().into_response();
    }

    let mut shown = match proof::shown(&state, &caller, whence, charge.clone(), asked.proof).await {
        Ok(shown) => shown,
        Err(problem) => return problem.into_response(),
    };
    let proved = shown.proved.take();
    // The write refuses this too. Here it comes before the hash, which is slow.
    if !own && proved.is_none() {
        return shown
            .refused(&state, &caller, state::Unproved::Needed)
            .into_response();
    }

    // Guessing the current password is guessing a password, so a change of one's own password
    // reserves an attempt: a wrong current password counts, and a change that lands clears the
    // count, as a login does. It checks before the wait and reserves after it, as a login does.
    let keys = crate::auth::Key::of(
        crate::auth::Class::Login,
        whence.client.0,
        &format!("account {}", caller.id),
    );
    if own && let Err(problem) = state.attempts.check(&keys) {
        return problem.into_response();
    }
    // Read before the hash and through the places of the reads, as a login does.
    let unread = if own {
        let owner = account.id.clone();
        let read = auth::read(&state, move |store| {
            Ok::<_, state::StoreError>(factor_unread(store, &owner))
        });
        match read.await {
            Ok(unread) => unread.unwrap_or(true),
            Err(problem) => return problem.into_response(),
        }
    } else {
        false
    };

    let auth = std::sync::Arc::clone(&state.auth);
    let judge = Judge::new(&state, code);
    let secret = asked.password;
    let current = asked
        .current
        .map(|crate::secret_decode::SecretText(current)| current);
    let target = account.clone();
    let (by, asker) = (actor(&caller), caller.asker());
    let credential = caller.credential();
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let attempt = if own {
        match state.attempts.allow(&keys) {
            Ok(attempt) => Some(attempt),
            Err(problem) => return problem.into_response(),
        }
    } else {
        None
    };
    // One task checks, judges, writes, settles the try and says so, also where the request ends first.
    let work = async move {
        let held = Held::of(charge);
        let changed = async {
            // Changing your own password needs the one being replaced, always. Otherwise
            // a borrowed session, or a token somebody left in a script, is enough to lock
            // its owner out of their own account.
            //
            // An account with no verifier cannot reach this: nothing can authenticate as
            // it, so its first password is an administrator's to set.
            let mut counted = None;
            let mut hashing = permit;
            let checked = if own {
                // One that is off is changed by an administrator alone.
                let usable = target.verifier.is_some() && target.disabled_at.is_none();
                let (Some(credential), Some(current), true) = (credential, current, usable) else {
                    return Ok((Changed::NoCurrent, None));
                };
                let (store, of) = (Arc::clone(&auth), target.clone());
                let checked = tokio::task::spawn_blocking(move || {
                    let checked = state::PasswordChecked::by_password(credential, &of, &current);
                    (checked, factor_unread_again(&store, &of.id), hashing)
                });
                let (checked, late, permit) = checked.await.map_err(not_changed)?;
                hashing = permit;
                // A verifier this build cannot read is damage and not a wrong password, the
                // same as it is at login. Answering "that is not the password being replaced"
                // for it sends somebody to check a password that was never the problem.
                // Found by review.
                let checked = checked
                    .map_err(|problem| Refusal::Damaged(problem.to_string()).into_problem())?;
                let Some(checked) = checked else {
                    return Ok((Changed::WrongCurrent, None));
                };
                match proof::with_code(checked, unread || late, judge, &state, &target).await? {
                    WithCode::Right(checked, code) => {
                        counted = code;
                        Some(checked)
                    }
                    WithCode::Refused(why) => return Ok((Changed::Code(why), None)),
                    WithCode::Unread => return Ok((Changed::FactorUnread, None)),
                }
            } else {
                None
            };
            let written = tokio::task::spawn_blocking(move || {
                let _permit = hashing;
                let _held = held.begin();
                hooks::hashes_a_new_password(&target.id);
                let verifier = tadoru_core::hash_password(&secret)
                    .map_err(|error| Refusal::Hashing(error.to_string()))?;

                // One transaction: the verifier, the sessions and the audit row. What the check
                // of the current password stood on goes with it, so a change made while this was hashing
                // is not overwritten by a decision taken before that change, and a caller whose session or token
                // ended by then changes nothing. Both found by review.
                let clock = || UnixSeconds::new(now_seconds());
                let stood = checked
                    .as_deref()
                    .map(|checked| state::Stood::Checked(checked, &clock));
                let replaced = auth.set_password(
                    &target.id,
                    &verifier,
                    stood,
                    proof::vouch(proved.as_ref(), asker.as_ref(), &clock),
                    &by,
                    clock(),
                )?;
                Ok::<_, Refusal>((replaced, verifier))
            });
            let written = written.await.map_err(not_changed)?;
            let (replaced, verifier) = written.map_err(Refusal::into_problem)?;
            let changed = match (replaced, counted) {
                (state::Replaced::CodeUsed, Some(code)) => Changed::Code(code.used_before()),
                (replaced, code) => {
                    if let (state::Replaced::Applied { .. }, Some(code)) = (&replaced, code) {
                        code.done();
                    }
                    Changed::Stored(replaced)
                }
            };
            Ok::<_, Problem>((changed, Some(verifier)))
        };
        // The new verifier, which a change of one's own password proved from the address of its client.
        let (changed, new_verifier) = match changed.await {
            Ok(done) => done,
            Err(problem) => return problem.into_response(),
        };

        match changed {
            Changed::Stored(state::Replaced::Applied { tokens_ended }) => {
                if let Some(attempt) = attempt {
                    attempt.succeeded();
                }
                shown.succeeded();
                // A change of one's own password proves the new password from this address, as a login
                // does, so the address keeps logging in past the count of the account with it.
                if own && let Some(verifier) = new_verifier.as_deref() {
                    state
                        .attempts
                        .account_succeeded(&account.id, verifier, whence.client.0);
                }
                tracing::info!(target: "api::routes", by = %caller.name, user = %account.name, tokens_ended, "a password was set");
                Json(PasswordSet { tokens_ended }).into_response()
            }
            Changed::Stored(state::Replaced::Missing) => {
                no_such_account(&account.name).into_response()
            }
            Changed::Stored(state::Replaced::Unproved(unproved)) => {
                shown.refused(&state, &caller, unproved).into_response()
            }
            // The current password was right, so nothing was guessed and nothing counts.
            Changed::Stored(state::Replaced::Moved) => Problem::new(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "Your account changed while the password was set",
                "no password was set. Log in again and set it again",
            )
            .into_response(),
            Changed::NoCurrent => {
                if let Some(attempt) = attempt {
                    attempt.failed();
                }
                not_the_password_being_replaced().into_response()
            }
            // The current password was right. The answer names the field of the code, so the session stays.
            Changed::Code(why) => {
                // Only a change of the own password judges a code here, and it reserves an attempt.
                let Some(attempt) = attempt else {
                    return not_the_password_being_replaced().into_response();
                };
                why.answer(
                    &state,
                    attempt,
                    (&account.id, &account.name),
                    whence,
                    (Some("code"), Takes::Either),
                )
                .into_response()
            }
            // A guess at the password, which the count of the account reads as a failed login. A factor that is on
            // gets the same answer and the same count, so neither says that the password was right.
            refused @ (Changed::WrongCurrent
            | Changed::FactorUnread
            | Changed::Stored(state::Replaced::FactorOn | state::Replaced::CodeUsed)) => {
                if !matches!(refused, Changed::WrongCurrent) {
                    factor_refused(&account.name);
                }
                if let Some(attempt) = attempt {
                    attempt.failed();
                }
                let guessed = (account.id.as_str(), account.name.as_str());
                crate::auth::login_failed(&state, Some(guessed));
                not_the_password_being_replaced().into_response()
            }
        }
    };
    match proof::ended(auth::to_its_end(work).await) {
        Ok(answer) => answer,
        Err(problem) => problem.into_response(),
    }
}

/// The answer to a task of a new password that did not end by itself.
fn not_changed(error: tokio::task::JoinError) -> Problem {
    Problem::storage(
        "The password could not be changed",
        crate::problem::ended(&error),
    )
}

#[cfg(test)]
#[path = "accounts_tests.rs"]
mod tests;
