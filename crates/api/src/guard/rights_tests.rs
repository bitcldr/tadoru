//! What each route needs, held to what it needed when an account had a role and nothing else, and
//! each handler held to its row through the router.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use state::{Grants, GroupMade, Holder, MemberAdded, RightsSet};
use tadoru_core::rights::{Level, Rights, Section, Touched, Word};
use tadoru_core::{Role, UnixSeconds};
use tower::ServiceExt as _;

use super::*;
use crate::ApiState;

/// What a route needed before the rights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Old {
    Open,
    /// Every account passed, whatever its role.
    Viewer,
    Operator,
    Admin,
    Own,
}

type Row = (
    &'static str,
    &'static str,
    Old,
    Option<(Section, Level)>,
    bool,
);

/// Every operation, written out by hand: what it needed before, the right that it needs now, and
/// whether the word of the kernel on the socket counts for it, which did not change. No right stands
/// beside a row that is open, of the own account, or of an admin.
#[rustfmt::skip]
const TABLE: &[Row] = &[
    ("GET", "/api/health", Old::Open, None, false),
    ("GET", "/api/openapi.json", Old::Open, None, false),
    ("GET", "/api/setup", Old::Open, None, false),
    ("POST", "/api/setup", Old::Open, None, false),
    ("POST", "/api/session", Old::Open, None, false),
    ("GET", "/api/server", Old::Viewer, Some((Section::Resolver, Level::View)), true),
    ("GET", "/api/node", Old::Viewer, Some((Section::Node, Level::View)), true),
    ("GET", "/api/blocking", Old::Viewer, Some((Section::Blocking, Level::View)), true),
    ("GET", "/api/sign-in-settings", Old::Admin, None, false),
    ("GET", "/api/sign-in-settings/groups", Old::Admin, None, false),
    ("GET", "/api/revisions", Old::Viewer, Some((Section::History, Level::View)), true),
    ("GET", "/api/audit", Old::Viewer, Some((Section::History, Level::View)), true),
    ("GET", "/api/audit/{ledger}/{row}", Old::Viewer, Some((Section::History, Level::View)), true),
    ("GET", "/api/revisions/{revision}/difference", Old::Viewer, Some((Section::History, Level::View)), true),
    ("GET", "/api/revisions/{revision}/changes", Old::Viewer, Some((Section::History, Level::View)), true),
    ("GET", "/api/blocking/catalog", Old::Viewer, Some((Section::Blocking, Level::View)), false),
    ("GET", "/api/forwarders/catalog", Old::Viewer, Some((Section::Resolver, Level::View)), false),
    ("GET", "/api/blocking/sources", Old::Viewer, Some((Section::Blocking, Level::View)), true),
    ("GET", "/api/blocking/sources/{id}/list", Old::Viewer, Some((Section::Blocking, Level::View)), false),
    ("GET", "/api/blocking/state", Old::Viewer, Some((Section::Blocking, Level::View)), true),
    ("GET", "/api/blocking/search", Old::Viewer, Some((Section::Blocking, Level::View)), false),
    ("GET", "/api/blocking/export", Old::Viewer, Some((Section::Blocking, Level::View)), false),
    ("GET", "/api/cache", Old::Viewer, Some((Section::Cache, Level::View)), true),
    ("GET", "/api/cache/names", Old::Viewer, Some((Section::Cache, Level::View)), false),
    ("GET", "/api/zones", Old::Viewer, Some((Section::Zones, Level::View)), true),
    ("GET", "/api/zones/{id}", Old::Viewer, Some((Section::Zones, Level::View)), true),
    ("GET", "/api/zones/{id}/records", Old::Viewer, Some((Section::Zones, Level::View)), true),
    ("GET", "/api/zones/{id}/export", Old::Viewer, Some((Section::Zones, Level::View)), true),
    ("GET", "/api/zones/{id}/signing", Old::Viewer, Some((Section::Zones, Level::View)), true),
    ("GET", "/api/clients", Old::Viewer, Some((Section::Clients, Level::View)), true),
    ("GET", "/api/queries", Old::Viewer, Some((Section::Queries, Level::View)), false),
    ("GET", "/api/stats/hourly", Old::Viewer, Some((Section::Queries, Level::View)), false),
    ("GET", "/api/stats/top", Old::Viewer, Some((Section::Queries, Level::View)), false),
    ("GET", "/api/stats/top-blocked", Old::Viewer, Some((Section::Queries, Level::View)), false),
    ("GET", "/api/stats/latency", Old::Viewer, Some((Section::Queries, Level::View)), false),
    ("GET", "/api/stats/upstreams", Old::Viewer, Some((Section::Queries, Level::View)), false),
    ("GET", "/api/logs", Old::Operator, Some((Section::Logs, Level::View)), false),
    ("GET", "/api/debug-report", Old::Operator, Some((Section::Logs, Level::View)), true),
    ("GET", "/api/info", Old::Viewer, Some((Section::Node, Level::View)), false),
    ("GET", "/api/session", Old::Own, None, false),
    ("GET", "/api/tokens", Old::Own, None, false),
    ("GET", "/api/sessions", Old::Own, None, false),
    ("GET", "/api/accounts", Old::Admin, None, false),
    ("GET", "/api/accounts/history", Old::Admin, None, false),
    ("GET", "/api/accounts/{account}/rights", Old::Own, None, false),
    ("GET", "/api/account-groups", Old::Admin, None, false),
    ("PATCH", "/api/server", Old::Operator, Some((Section::Resolver, Level::Modify)), true),
    ("PUT", "/api/server", Old::Operator, Some((Section::Resolver, Level::Modify)), true),
    ("PATCH", "/api/node", Old::Operator, Some((Section::Node, Level::Modify)), true),
    ("PUT", "/api/node", Old::Operator, Some((Section::Node, Level::Modify)), true),
    ("PATCH", "/api/sign-in-settings", Old::Admin, None, false),
    ("PUT", "/api/sign-in-settings/groups", Old::Admin, None, false),
    ("PATCH", "/api/blocking", Old::Operator, Some((Section::Blocking, Level::Modify)), true),
    ("PUT", "/api/blocking", Old::Operator, Some((Section::Blocking, Level::Modify)), true),
    ("PATCH", "/api/clients", Old::Operator, Some((Section::Clients, Level::Modify)), true),
    ("PUT", "/api/clients", Old::Operator, Some((Section::Clients, Level::Modify)), true),
    ("POST", "/api/server/check", Old::Operator, Some((Section::Resolver, Level::Modify)), true),
    ("POST", "/api/node/check", Old::Operator, Some((Section::Node, Level::Modify)), true),
    ("POST", "/api/blocking/check", Old::Operator, Some((Section::Blocking, Level::Modify)), true),
    ("POST", "/api/clients/check", Old::Operator, Some((Section::Clients, Level::Modify)), true),
    ("POST", "/api/revisions/{revision}/rollback", Old::Operator, Some((Section::History, Level::Modify)), true),
    ("POST", "/api/blocking/sources/{id}/refresh", Old::Operator, Some((Section::Blocking, Level::Modify)), true),
    ("POST", "/api/blocking/sources/{id}/accept", Old::Operator, Some((Section::Blocking, Level::Modify)), true),
    ("POST", "/api/blocking/refresh", Old::Operator, Some((Section::Blocking, Level::Modify)), false),
    ("PUT", "/api/blocking/state", Old::Operator, Some((Section::Blocking, Level::Modify)), true),
    ("PUT", "/api/blocking/sources/{id}/list", Old::Operator, Some((Section::Blocking, Level::Modify)), false),
    ("POST", "/api/blocking/import", Old::Operator, Some((Section::Blocking, Level::Modify)), true),
    ("DELETE", "/api/blocking/sources/{id}/list", Old::Operator, Some((Section::Blocking, Level::Modify)), false),
    ("POST", "/api/cache/flush", Old::Operator, Some((Section::Cache, Level::Modify)), true),
    ("POST", "/api/zones", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("PATCH", "/api/zones/{id}", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/check", Old::Operator, Some((Section::Zones, Level::Modify)), false),
    ("DELETE", "/api/zones/{id}", Old::Operator, Some((Section::Zones, Level::Delete)), true),
    ("PUT", "/api/zones/{id}/import", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/records", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/records/import", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("PUT", "/api/zones/{id}/signing", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/signing/rollover", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/signing/rollover/finish", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/signing/rollover/cancel", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/signing/rollover/confirm", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/signing/keys/import", Old::Admin, None, true),
    ("POST", "/api/zones/{id}/freeze", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/thaw", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/checkpoint", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/convert", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/convert/check", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/refresh", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zones/{id}/catalog/release", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zone-clock/resume", Old::Operator, Some((Section::Zones, Level::Modify)), true),
    ("POST", "/api/zone-signing/override/check", Old::Admin, None, true),
    ("POST", "/api/zone-signing/override", Old::Admin, None, true),
    ("POST", "/api/queries/redact", Old::Operator, Some((Section::Queries, Level::Delete)), false),
    ("POST", "/api/dns-client", Old::Operator, Some((Section::DnsClient, Level::Modify)), false),
    ("GET", "/api/node/secrets", Old::Operator, Some((Section::Node, Level::Modify)), true),
    ("PUT", "/api/node/secrets/{name}", Old::Admin, None, true),
    ("DELETE", "/api/node/secrets/{name}", Old::Admin, None, true),
    ("PUT", "/api/node/pkcs12", Old::Admin, None, true),
    ("GET", "/api/secrets", Old::Admin, None, true),
    ("PUT", "/api/secrets/{name}", Old::Admin, None, true),
    ("DELETE", "/api/secrets/{name}", Old::Admin, None, true),
    ("GET", "/api/tsig-keys", Old::Operator, Some((Section::Node, Level::Modify)), true),
    ("POST", "/api/tsig-keys", Old::Admin, None, true),
    ("DELETE", "/api/tsig-keys/{name}", Old::Admin, None, true),
    ("GET", "/api/node/transfer-identity", Old::Operator, Some((Section::Node, Level::Modify)), true),
    ("POST", "/api/node/transfer-identity", Old::Admin, None, true),
    ("POST", "/api/accounts", Old::Admin, None, false),
    ("PATCH", "/api/accounts/{account}", Old::Admin, None, false),
    ("DELETE", "/api/accounts/{account}", Old::Admin, None, false),
    ("POST", "/api/account-groups", Old::Admin, None, false),
    ("PATCH", "/api/account-groups/{group}", Old::Admin, None, false),
    ("DELETE", "/api/account-groups/{group}", Old::Admin, None, false),
    ("PUT", "/api/account-groups/{group}/members/{account}", Old::Admin, None, false),
    ("DELETE", "/api/account-groups/{group}/members/{account}", Old::Admin, None, false),
    ("PUT", "/api/account-groups/{group}/rights", Old::Admin, None, false),
    ("PUT", "/api/accounts/{account}/rights", Old::Admin, None, false),
    ("PUT", "/api/accounts/{account}/password", Old::Own, None, false),
    ("DELETE", "/api/session", Old::Own, None, false),
    ("DELETE", "/api/sessions/{id}", Old::Own, None, false),
    (
        "DELETE",
        "/api/accounts/{account}/sessions",
        Old::Own,
        None,
        false,
    ),
    ("POST", "/api/tokens", Old::Own, None, false),
    (
        "POST",
        "/api/accounts/{account}/tokens",
        Old::Admin,
        None,
        false,
    ),
    (
        "POST",
        "/api/accounts/{account}/recovery-codes",
        Old::Own,
        None,
        false,
    ),
    (
        "POST",
        "/api/accounts/{account}/totp",
        Old::Own,
        None,
        false,
    ),
    (
        "PUT",
        "/api/accounts/{account}/totp",
        Old::Own,
        None,
        false,
    ),
    (
        "DELETE",
        "/api/accounts/{account}/totp",
        Old::Own,
        None,
        false,
    ),
    ("DELETE", "/api/tokens/{token}", Old::Own, None, false),
];

/// The routes that name one zone and change its settings, or make another kind of zone of it. A right on
/// that zone does not cover them.
const SETTINGS_OF_A_ZONE: [(&str, &str); 10] = [
    ("PATCH", "/api/zones/{id}"),
    ("POST", "/api/zones/{id}/check"),
    ("POST", "/api/zones/{id}/convert"),
    ("POST", "/api/zones/{id}/convert/check"),
    ("POST", "/api/zones/{id}/catalog/release"),
    ("PUT", "/api/zones/{id}/signing"),
    ("POST", "/api/zones/{id}/signing/rollover"),
    ("POST", "/api/zones/{id}/signing/rollover/finish"),
    ("POST", "/api/zones/{id}/signing/rollover/cancel"),
    ("POST", "/api/zones/{id}/signing/rollover/confirm"),
];

/// The right on a section that opens a route for every object of it.
fn on_the_section(need: Needs) -> Option<(Section, Level)> {
    match need {
        Needs::Right(section, level) => Some((section, level)),
        Needs::Zones => Some((Section::Zones, Level::View)),
        Needs::Zone(level) | Needs::OfZone(level) => Some((Section::Zones, level)),
        Needs::Open | Needs::Own | Needs::Admin => None,
    }
}

fn need_of(row: &Row) -> Needs {
    match (row.2, row.3) {
        (_, Some((Section::Zones, Level::View))) if row.1 == "/api/zones" => Needs::Zones,
        (_, Some((Section::Zones, level))) if row.1.starts_with("/api/zones/{id}") => {
            match SETTINGS_OF_A_ZONE.contains(&(row.0, row.1)) {
                true => Needs::OfZone(level),
                false => Needs::Zone(level),
            }
        }
        (_, Some((section, level))) => Needs::Right(section, level),
        (Old::Open, None) => Needs::Open,
        (Old::Own, None) => Needs::Own,
        (Old::Admin, None) => Needs::Admin,
        (old, None) => panic!("{} {}: {old:?} without a right", row.0, row.1),
    }
}

/// The table of the server is the one written out here, each row with its right.
/// Break: give the read of the cache the right of the node, which each old role has too, or take the
/// socket from a row.
#[test]
fn each_route_needs_the_right_of_the_table() {
    let mine: Vec<_> = TABLE
        .iter()
        .map(|row| (String::from(row.0), row.1, need_of(row), row.4))
        .collect();
    let theirs: Vec<_> = ROUTES
        .iter()
        .map(|route| {
            (
                route.method.to_string(),
                route.path,
                route.needs,
                route.socket.counts(),
            )
        })
        .collect();
    assert_eq!(mine, theirs);
}

/// Nobody gained or lost a route: for each row and each of the three old roles, the rule of before and
/// the rule of now give one answer. The word of the kernel, which had each row of an operator with
/// the socket, has the right of each of them. Break: give the viewer the logs, or
/// take the queries from it.
#[test]
fn no_old_role_gained_or_lost_a_route() {
    for row in TABLE {
        for role in [Role::Admin, Role::Operator, Role::Viewer] {
            let before = match row.2 {
                Old::Open | Old::Own | Old::Viewer => true,
                Old::Operator => role != Role::Viewer,
                Old::Admin => role == Role::Admin,
            };
            let rights = Rights::of_role(role);
            let need = need_of(row);
            let now = match on_the_section(need) {
                Some((section, level)) => rights.allows(&Touched::Section(section, level)),
                None => {
                    need != Needs::Admin || rights.allows(&Touched::AdminOnly { needs: Word::Role })
                }
            };
            assert_eq!(now, before, "{} {} for {role:?}", row.0, row.1);
        }
        if let (true, Some((section, level))) = (row.4, row.3) {
            let operator = Rights::of_role(Role::Operator);
            assert!(
                operator.allows(&Touched::Section(section, level)),
                "{row:?}"
            );
        }
    }
}

fn by() -> tadoru_core::Acting {
    tadoru_core::Acting::cli("test", "test")
}

const NOW: UnixSeconds = UnixSeconds::new(100);

/// A server whose caller is a `limited` account, its token, and its identifier.
fn limited() -> (tempfile::TempDir, ApiState, String, String) {
    let (dir, state, _manager, token) = crate::testing::served_as(Role::Limited);
    let mut accounts = state.auth.accounts().unwrap();
    accounts.retain(|account| account.role == Role::Limited);
    assert_eq!(accounts.len(), 1);
    let id = accounts.remove(0).id;
    (dir, state, token, id)
}

fn give(state: &ApiState, holder: Holder<'_>, old: &Grants, new: &Grants) {
    let set = state
        .auth
        .set_own_rights(holder, new, old, state::Vouch::Host, &by(), NOW)
        .unwrap();
    assert!(matches!(set, RightsSet::Applied { .. }), "{set:?}");
}

fn on_section(section: Section, level: Level) -> Grants {
    Grants::new([(section, level)], []).unwrap()
}

/// A group of the account `id` with `role` and `grants`.
fn group_of(state: &ApiState, id: &str, role: Role, grants: &Grants) -> String {
    let made = state
        .auth
        .create_account_group("dns", role, state::Vouch::Host, &by(), NOW)
        .unwrap();
    let GroupMade::Applied(group) = made else {
        panic!("{made:?}");
    };
    give(state, Holder::Group(&group.id), &Grants::default(), grants);
    let added = state
        .auth
        .add_group_member(&group.id, id, state::Vouch::Host, &by(), NOW)
        .unwrap();
    assert_eq!(added, MemberAdded::Applied);
    group.id
}

/// A request for `route` with an example of each part of its path.
fn request(route: &Route, method: &Method, token: &str) -> Request<Body> {
    let path = route
        .path
        .replace("{revision}", "1")
        .replace("{account}", "0000000000000000")
        .replace("{token}", "0000000000000000")
        .replace("{name}", "example")
        .replace("{id}", "example");
    let mut request = Request::builder()
        .method(method.clone())
        .uri(path)
        .header("authorization", format!("Bearer {token}"));
    if route.body > 0 {
        request = request.header("content-type", "application/json");
    }
    let body = if route.body > 0 { "{}" } else { "" };
    request.body(Body::from(body)).unwrap()
}

async fn answer(router: &axum::Router, request: Request<Body>) -> (StatusCode, String) {
    let answer = router.clone().oneshot(request).await.unwrap();
    let status = answer.status();
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// Send each protected route as the holder of `token`, and hold the answer to `allowed`: a refusal is
/// the 403 of the guard before the handler runs, and a caller who passes passes twice, the guard and
/// then the handler, each time for the need of the row.
async fn walk(router: &axum::Router, token: &str, who: &str, allowed: impl Fn(Needs) -> bool) {
    for route in ROUTES.iter().filter(|route| !route.socket_alone) {
        if route.needs == Needs::Open {
            continue;
        }
        crate::auth::hooks::forget();
        let (status, body) = answer(router, request(route, &route.method, token)).await;
        let passed = crate::auth::hooks::since();
        let what = format!("{who}: {} {}: {status} {body}", route.method, route.path);
        if !allowed(route.needs) {
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}");
            assert!(body.contains(&route.needs.missing()), "{what}");
            assert_eq!(passed, [], "{what}");
            continue;
        }
        assert_ne!(status, StatusCode::UNAUTHORIZED, "{what}");
        assert!(!body.contains("two different rights"), "{what}");
        // The read of the session takes a session cookie alone, and a token is 400 there.
        if (route.method.as_str(), route.path) == ("GET", "/api/session") {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{what}");
            continue;
        }
        // A row that takes a session alone refuses each token at the guard, after the need.
        if route.session_alone {
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}");
            assert!(body.contains("proof-needed"), "{what}");
            assert_eq!(passed, [route.needs], "{what}");
            continue;
        }
        assert_eq!(passed, [route.needs, route.needs], "{what}");
    }
}

/// Each account with the role `limited` and exactly one right passes the routes of that right and of
/// the levels below it, and its own account, and no other route: for each right that exists. The
/// right counts at the next request, with no new token. Break: take the need of one handler for
/// another, or keep the rights of a caller.
#[tokio::test]
async fn one_right_opens_its_routes_and_no_other() {
    let (_dir, state, token, id) = limited();
    let router = crate::testing::router(state.clone(), Door::Api);
    let own = |need: Needs| need == Needs::Own;
    walk(&router, &token, "no right", own).await;
    let mut held = Grants::default();
    for section in Section::ALL.iter().copied() {
        for level in section.levels().iter().copied() {
            let next = on_section(section, level);
            give(&state, Holder::Account(&id), &held, &next);
            held = next;
            let who = format!("{} {}", section.label(), level.label());
            walk(&router, &token, &who, |need| match on_the_section(need) {
                Some((on, asked)) => on == section && asked <= level,
                None => own(need),
            })
            .await;
        }
    }
    give(&state, Holder::Account(&id), &held, &Grants::default());
    walk(&router, &token, "taken away", own).await;
}

/// Each role passes the routes of its table, and an account that is an admin by a group alone
/// passes all of them. Break: ask the role of the account in the guard or in `has`.
#[tokio::test]
async fn each_role_and_an_admin_by_a_group_pass_their_routes() {
    for role in [Role::Viewer, Role::Operator, Role::Admin] {
        let (_dir, state, _manager, token) = crate::testing::served_as(role);
        let router = crate::testing::router(state, Door::Api);
        let rights = Rights::of_role(role);
        walk(&router, &token, role.label(), |need| {
            match on_the_section(need) {
                Some((section, level)) => rights.allows(&Touched::Section(section, level)),
                None => need != Needs::Admin || role == Role::Admin,
            }
        })
        .await;
    }
    let (_dir, state, token, id) = limited();
    group_of(&state, &id, Role::Admin, &Grants::default());
    let router = crate::testing::router(state, Door::Api);
    walk(&router, &token, "an admin by a group", |_| true).await;
}

/// What a handler decides after its check follows the rights and not the role. An account that is an
/// admin by a group alone sees and ends the token of another account, sets the password of another
/// account, reads the addresses of a list that failed, counts against its own quotas alone, and gives a
/// list a grant. One with each right of each section and no admin does none of that, and each refusal
/// is in the log. Break: ask the role in one of these places.
#[tokio::test]
async fn an_admin_by_a_group_is_an_admin_in_each_handler() {
    use crate::routes::Sees;
    use crate::zone_records::request::scope_of;

    let every = || {
        let each = |section: &Section| (*section, *section.levels().last().unwrap());
        Grants::new(Section::ALL.iter().map(each), []).unwrap()
    };
    for (role, grants, admin) in [
        (Role::Admin, Grants::default(), true),
        (Role::Limited, every(), false),
    ] {
        let (_dir, state, token, id) = limited();
        group_of(&state, &id, role, &grants);
        let other = state
            .auth
            .create_account(
                "other",
                Role::Viewer,
                None,
                None,
                state::Vouch::Host,
                &by(),
                NOW,
            )
            .unwrap()
            .unwrap();
        let theirs = state::Token {
            id: String::from("0123456789abcdef"),
            verifier: String::from("hashed"),
            kind: state::TokenKind::Api,
            label: None,
            account: Some(other.id.clone()),
            created_at: NOW,
            expires_at: None,
            spent_at: None,
        };
        state
            .auth
            .put_token(&theirs, &tadoru_core::Acting::cli("test", "test"), NOW)
            .unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        let client = Client(None, None, false);
        let now = crate::routes::now_seconds;
        let caller = crate::auth::reader(&state, &headers, client, Needs::Own, now)
            .await
            .unwrap();
        assert_eq!(caller.role, Role::Limited);
        assert_eq!(Sees::of(&caller) == Sees::Full, admin);
        let own = scope_of(&caller) == config::command::record_change::QuotaScope::CallerOnly;
        assert_eq!(own, admin);

        let router = crate::testing::router(state, Door::Api);
        let (kept, guard) = crate::testing::capture();
        let ask = |method: &str, path: String, body: &'static str| {
            let kind = match path == "/api/blocking" {
                true => "text/plain",
                false => "application/json",
            };
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", kind)
                .body(Body::from(body))
                .unwrap();
            answer(&router, request)
        };
        let (_, listed) = ask("GET", "/api/tokens".into(), "").await;
        assert_eq!(listed.contains(&theirs.id), admin, "{listed}");
        let refused = |status: StatusCode| status == StatusCode::FORBIDDEN;
        // Before the password, which ends the tokens of that account.
        let end = format!("/api/tokens/{}", theirs.id);
        let (status, body) = ask("DELETE", end, "").await;
        assert_eq!(
            (refused(status), status.is_success()),
            (!admin, admin),
            "{body}"
        );
        let password = format!("/api/accounts/{}/password", other.id);
        let (status, body) = ask("PUT", password, r#"{"password":"a long enough one"}"#).await;
        // An admin lacks no right here, and a token is no person.
        assert!(refused(status), "{status} {body}");
        assert_eq!(body.contains("proof-needed"), admin, "{body}");
        let grant =
            "[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\nprivate = true\n";
        let (status, body) = ask("PUT", "/api/blocking".into(), grant).await;
        assert_eq!(body.contains("needs-admin"), !admin, "{status} {body}");
        assert_eq!(
            (refused(status), status.is_success()),
            (!admin, admin),
            "{status} {body}"
        );
        drop(guard);
        let text = kept.text();
        let refusals: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("lacks a right"))
            .collect();
        assert_eq!(refusals.len(), if admin { 0 } else { 3 }, "{text}");
        let said = refusals.concat();
        assert!(
            !said.contains("house") && !said.contains(&theirs.id),
            "{said}"
        );
    }
}

/// The word of the kernel passes each row that takes the socket, the six of an admin too, and its
/// handler checks the need of the row. Every other protected row is 401 for it. Break: take the word
/// before the need is compared, or on one more row.
#[tokio::test]
async fn the_word_of_the_kernel_passes_its_rows_and_no_other() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, Door::Socket);
    for route in ROUTES.iter().filter(|route| route.needs != Needs::Open) {
        let mut ask = request(route, &route.method, "");
        ask.headers_mut().remove("authorization");
        ask.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        crate::auth::hooks::forget();
        let (status, body) = answer(&router, ask).await;
        let passed = crate::auth::hooks::since();
        let what = format!("{} {}: {status} {body}", route.method, route.path);
        if route.socket.counts() {
            assert_ne!(status, StatusCode::UNAUTHORIZED, "{what}");
            assert_eq!(passed, [route.needs], "{what}");
        } else {
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}");
            assert_eq!(passed, [], "{what}");
        }
    }
}

/// A session cookie passes the read of the session twice, the guard and the handler, for the own
/// account. The walk sends a token, which that read does not take. Break: prove the session with no
/// comparison of the need.
#[tokio::test]
async fn the_read_of_the_session_checks_its_row() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let (presented, whole) = tadoru_core::Presented::generate();
    let now = crate::routes::now_seconds();
    let row = state::Session {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        account: tester.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: UnixSeconds::new(now),
        expires_at: UnixSeconds::new(now + 600),
    };
    assert!(
        state
            .auth
            .start_session(
                &row,
                &state.auth.account(&row.account).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done()
    );
    let router = crate::testing::router(state, Door::Api);
    let cookie = format!("{}={}", crate::auth::cookie_name(Door::Api), whole.expose());
    let read = Request::builder()
        .uri("/api/session")
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    crate::auth::hooks::forget();
    let (status, body) = answer(&router, read).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(crate::auth::hooks::since(), [Needs::Own, Needs::Own]);
}

/// The word of the kernel for a change of an admin is refused where the row of the route needs
/// something else, and leaves no mark. Break: leave out the comparison.
#[test]
fn the_word_of_the_kernel_is_held_to_the_row() {
    let of = |needs| crate::auth::kernel_for_admin(Client(None, Some(needs), false));
    crate::auth::hooks::forget();
    for other in [Needs::Own, Needs::Open, Needs::modify(Section::Node)] {
        assert_eq!(of(other).unwrap_err().status, 500, "{other:?}");
    }
    assert_eq!(crate::auth::hooks::since(), []);
    assert!(of(Needs::Admin).is_ok());
    assert_eq!(crate::auth::hooks::since(), [Needs::Admin]);
}

/// `HEAD` needs what `GET` needs.
#[tokio::test]
async fn head_needs_the_right_of_get() {
    let (_dir, state, token, id) = limited();
    let router = crate::testing::router(state.clone(), Door::Api);
    let route = row(&Method::GET, "/api/server").unwrap();
    let ask = || request(route, &Method::HEAD, &token);
    assert_eq!(answer(&router, ask()).await.0, StatusCode::FORBIDDEN);
    let resolver = on_section(Section::Resolver, Level::View);
    give(&state, Holder::Account(&id), &Grants::default(), &resolver);
    assert_eq!(answer(&router, ask()).await.0, StatusCode::OK);
}

/// The body of a change of a setting, which runs a function when the server first reads it.
struct Late(Option<Box<dyn FnOnce() + Send>>);

impl hyper::body::Body for Late {
    type Data = hyper::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(self.0.take().map(|run| {
            run();
            let text = br#"{"max_retries":4}"#;
            Ok(hyper::body::Frame::data(hyper::body::Bytes::from_static(
                text,
            )))
        }))
    }
}

/// A right that goes while the body of a change arrives, after the guard let the request in: the
/// handler reads the rights again and refuses, and nothing is written. Break: hand the rights of the
/// guard on to the handler.
#[tokio::test]
async fn a_right_that_goes_behind_the_guard_counts() {
    let (_dir, state, manager, token) = crate::testing::served_as(Role::Limited);
    let account = state.auth.accounts().unwrap();
    let id = account
        .into_iter()
        .find(|account| account.role == Role::Limited)
        .unwrap()
        .id;
    let resolver = on_section(Section::Resolver, Level::Modify);
    give(&state, Holder::Account(&id), &Grants::default(), &resolver);
    let router = crate::testing::router(state.clone(), Door::Api);
    let before = manager.generations().current().unwrap();
    let taken = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = std::sync::Arc::clone(&taken);
    let body = Body::new(Late(Some(Box::new(move || {
        // The guard answered by now, because it reads no body.
        let old = on_section(Section::Resolver, Level::Modify);
        give(&state, Holder::Account(&id), &old, &Grants::default());
        seen.store(true, std::sync::atomic::Ordering::SeqCst);
    }))));
    let change = Request::builder()
        .method("PATCH")
        .uri("/api/server")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    let (status, body) = answer(&router, change).await;
    assert!(
        taken.load(std::sync::atomic::Ordering::SeqCst),
        "the body was never read"
    );
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(manager.generations().current().unwrap(), before);
}

/// Where the rights do not read, the account gets 500 on each route, with none of the words of the
/// store, and none of the rights that do read. Another account works. Break: give the words of the
/// store, or the rights of the rows that read.
#[cfg(debug_assertions)]
#[tokio::test]
async fn rights_that_do_not_read_refuse_and_say_nothing() {
    let (_dir, state, token, id) = limited();
    let resolver = on_section(Section::Resolver, Level::View);
    give(&state, Holder::Account(&id), &Grants::default(), &resolver);
    let group = group_of(&state, &id, Role::Viewer, &Grants::default());
    let router = crate::testing::router(state.clone(), Door::Api);
    let route = row(&Method::GET, "/api/server").unwrap();
    let ask = || request(route, &Method::GET, &token);
    assert_eq!(answer(&router, ask()).await.0, StatusCode::OK);
    state::testing::unknown_role_of_a_group(state.auth.path(), "a-role-of-tomorrow").unwrap();
    let (kept, guard) = crate::testing::capture();
    let (status, body) = answer(&router, ask()).await;
    for _ in 0..20 {
        answer(&router, ask()).await;
    }
    drop(guard);
    assert_eq!(
        kept.text().matches("do not read").count(),
        1,
        "{}",
        kept.text()
    );
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    for hidden in ["a-role-of-tomorrow", group.as_str(), "account_groups"] {
        assert!(!body.contains(hidden), "{body}");
    }
    // An operator reads the log, so it has the place of the row and not its text.
    let text = kept.text();
    assert!(
        text.contains(&group) && !text.contains("a-role-of-tomorrow"),
        "{text}"
    );
}

/// A handler that asks for another right than its row is refused, also for a caller with both.
/// Break: take the need of the handler alone.
#[tokio::test]
async fn a_handler_that_asks_for_another_right_is_refused() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    let view = Needs::view(Section::Zones);
    let modify = Needs::modify(Section::Zones);
    for (row, wanted) in [(Some(view), Some(500)), (Some(modify), None), (None, None)] {
        let client = Client(None, row, false);
        let asked =
            crate::auth::reader(&state, &headers, client, modify, crate::routes::now_seconds);
        assert_eq!(
            asked.await.err().map(|problem| problem.status),
            wanted,
            "{row:?}"
        );
    }
}

/// The report of health names the listeners and the lists, so it goes to an account that can read
/// this machine: each old role, and a limited account with that right. A limited account without it
/// learns that the server lives, as everybody does. Break: give the report to each credential.
#[tokio::test]
async fn the_health_report_needs_the_right_to_read_the_node() {
    let health = |token: &str| {
        Request::builder()
            .uri("/api/health")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    for role in [Role::Viewer, Role::Operator, Role::Admin] {
        let (_dir, state, _manager, token) = crate::testing::served_as(role);
        let router = crate::testing::router(state, Door::Api);
        let (status, body) = answer(&router, health(&token)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("\"revision\""), "{role:?}: {body}");
    }
    let (_dir, state, token, id) = limited();
    let router = crate::testing::router(state.clone(), Door::Api);
    let lives = (StatusCode::OK, String::from(r#"{"live":true}"#));
    assert_eq!(answer(&router, health(&token)).await, lives);
    let zones = on_section(Section::Zones, Level::Delete);
    give(&state, Holder::Account(&id), &Grants::default(), &zones);
    assert_eq!(answer(&router, health(&token)).await, lives);
    give(
        &state,
        Holder::Account(&id),
        &zones,
        &on_section(Section::Node, Level::View),
    );
    let (_, body) = answer(&router, health(&token)).await;
    assert!(body.contains("\"revision\""), "{body}");
}

/// A refusal leaves a line with the account and what it lacked, one a minute for each such pair, and
/// the next line counts the ones left out. Break: a line for each request.
#[tokio::test]
async fn a_refusal_is_one_line_with_the_account_and_the_right() {
    let (_dir, state, token, id) = limited();
    let router = crate::testing::router(state, Door::Api);
    let (kept, guard) = crate::testing::capture();
    for path in [
        "/api/server",
        "/api/server",
        "/api/server?secret=hunter2",
        "/api/node",
    ] {
        let ask = Request::builder()
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(answer(&router, ask).await.0, StatusCode::FORBIDDEN);
    }
    drop(guard);
    let text = kept.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("lacks a right"))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines.iter().all(|line| line.contains(&id)), "{text}");
    assert!(lines[0].contains("`view` on `resolver`"), "{text}");
    assert!(lines[1].contains("`view` on `node`"), "{text}");
    assert!(lines[1].contains("left_out=2"), "{text}");
    assert!(
        !text.contains("hunter2") && !text.contains(&token),
        "{text}"
    );
}

/// The applier judges a change on the word of its caller. A rollback that needs more than the right on
/// the history is a 403 that names a part of the server and never a zone. The log names the zone. An
/// operator cannot change a setting of an admin. Break: hand on the word of the kernel, or write the
/// zone in the answer.
#[tokio::test]
async fn a_change_is_judged_on_the_word_of_its_caller() {
    let (_dir, state, token, id) = limited();
    let manager = Arc::clone(&state.config);
    let now = UnixSeconds::new(200);
    let create = |path: &str, content: &str| config::Payload::CreateFile {
        path: path.into(),
        content: content.into(),
    };
    let submit = |name: &str, payload| {
        let id = config::CommandId::new(name).unwrap();
        let by = crate::auth::Caller::local(crate::Local {
            uid: 998,
            pid: None,
        });
        let made = manager.submit(by.command(id, None, payload), now).unwrap();
        made.revision.value()
    };
    let first = submit("note", create("note.txt", "a note\n"));
    let zone = config::Payload::Batch(vec![
        create(
            "zones/hid/zone.toml",
            "name = \"hidden.test\"\nkind = \"primary\"\n",
        ),
        create(
            "zones/hid/records.zone",
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n",
        ),
    ]);
    let second = submit("zone", zone);
    let rows = || manager.audit(UnixSeconds::new(0), 100).unwrap().len();
    let router = crate::testing::router(state.clone(), Door::Api);
    let send = |method: &str, path: &str, kind: &str, body: String| {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", kind)
            .body(Body::from(body))
            .unwrap();
        answer(&router, request)
    };
    let path = format!("/api/revisions/{first}/rollback");
    let back = || send("POST", &path, "application/json", String::new());

    let history = on_section(Section::History, Level::Modify);
    give(&state, Holder::Account(&id), &Grants::default(), &history);
    let before = rows();
    let (kept, guard) = crate::testing::capture();
    let (status, body) = back().await;
    drop(guard);
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("/problems/not-permitted"), "{body}");
    assert!(body.contains("`delete` on a zone"), "{body}");
    assert!(!body.contains("hid"), "{body}");
    let text = kept.text();
    assert!(text.contains("`delete` on the zone hidden.test"), "{text}");
    assert_eq!(rows(), before);
    assert_eq!(state.live.revision(), second);

    // An operator goes back over the zone, and not over a setting of an admin.
    group_of(&state, &id, Role::Operator, &Grants::default());
    let audit = String::from("[audit]\nkeep_days = 30\n");
    let (status, body) = send("PUT", "/api/server", "text/plain", audit.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("needs an admin"), "{body}");
    let (status, body) = send("POST", "/api/server/check", "text/plain", audit).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(rows(), before);
    let (status, body) = back().await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A caller of the API has no word of a proof by its role alone, so an admin with a token changes neither
/// `sign-in.toml` nor `console_url`: each way is a 403 that leaves the revision and the ledger alone. The socket
/// does both. Break: the word of a caller of the API is a proof.
#[tokio::test]
async fn an_admin_alone_changes_nothing_of_who_signs_in() {
    let (_dir, state, token, id) = limited();
    group_of(&state, &id, Role::Admin, &Grants::default());
    let manager = Arc::clone(&state.config);
    let file = |content: &str| {
        config::Payload::Batch(vec![config::Payload::ReplaceFile {
            path: settings::sign_in::FILE.into(),
            content: content.into(),
        }])
    };
    let submit = |name: &str, payload| {
        let id = config::CommandId::new(name).unwrap();
        let by = crate::auth::Caller::local(crate::Local {
            uid: 998,
            pid: None,
        });
        let made = manager
            .submit(by.command(id, None, payload), UnixSeconds::new(200))
            .unwrap();
        made.revision.value()
    };
    let old = submit("old", file("outside_login_days = 9\n"));
    let new = submit("new", file("outside_login_days = 8\n"));
    let rows = || manager.audit(UnixSeconds::new(0), 100).unwrap().len();
    let before = rows();
    let back = format!("/api/revisions/{old}/rollback");
    let url = "console_url = \"https://dns.example.com\"\n";
    let json = r#"{"console_url":"https://dns.example.com"}"#;
    let changes = [
        ("POST", back.as_str(), "application/json", ""),
        ("PATCH", "/api/node", "application/json", json),
        ("PUT", "/api/node", "text/plain", url),
    ];
    let api = crate::testing::router(state.clone(), Door::Api);
    let socket = crate::testing::router(state.clone(), Door::Socket);
    let asked = |(method, path, kind, body): (&str, &str, &str, &'static str)| {
        Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", kind)
            .body(Body::from(body))
            .unwrap()
    };
    for change in changes {
        let mut request = asked(change);
        let bearer = format!("Bearer {token}").parse().unwrap();
        request.headers_mut().insert("authorization", bearer);
        let (status, body) = answer(&api, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{change:?}: {body}");
        assert!(
            body.contains("/problems/proof-needed"),
            "{change:?}: {body}"
        );
        assert_eq!(rows(), before, "{change:?}");
        assert_eq!(state.live.revision(), new, "{change:?}");
    }
    for change in &changes[..2] {
        let mut request = asked(*change);
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let (status, body) = answer(&socket, request).await;
        assert_eq!(status, StatusCode::OK, "{change:?}: {body}");
    }
    assert!(state.live.revision().value() > new);
}

/// The right to change the zones is enough to make a zone and to convert one, with a key and without.
/// Break: read the name of the command of a key as a file of another part.
#[tokio::test]
async fn a_key_takes_no_other_right() {
    let (_dir, state, token, id) = limited();
    let modify = on_section(Section::Zones, Level::Modify);
    give(&state, Holder::Account(&id), &Grants::default(), &modify);
    let router = crate::testing::router(state, Door::Api);
    let send = |path: &'static str, key: Option<&'static str>, body: &'static str| {
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json");
        if let Some(key) = key {
            request = request.header("idempotency-key", key);
        }
        answer(&router, request.body(Body::from(body)).unwrap())
    };
    let learned = r#"{"kind":"stub","primaries":["192.0.2.53"]}"#;
    for (key, made, convert) in [
        (
            None,
            r#"{"id":"one-test","name":"one.test","name_server":"ns.example.net"}"#,
            "/api/zones/one-test/convert",
        ),
        (
            Some("k1"),
            r#"{"id":"two-test","name":"two.test","name_server":"ns.example.net"}"#,
            "/api/zones/two-test/convert",
        ),
    ] {
        for (path, body) in [("/api/zones", made), (convert, learned)] {
            for _ in 0..2 {
                let (status, said) = send(path, key, body).await;
                assert_ne!(status, StatusCode::FORBIDDEN, "{path} {key:?} {said}");
                if key.is_some() {
                    assert_eq!(status, StatusCode::OK, "{path} {said}");
                }
            }
        }
    }
}

/// The files of this crate, without its tests.
fn production() -> Vec<(std::path::PathBuf, String)> {
    let mut open = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    let mut found = Vec::new();
    while let Some(directory) = open.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            // A file or a directory of tests says so in its name.
            if name.ends_with("tests") || name == "testing" {
                continue;
            }
            if path.is_dir() {
                open.push(path);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                // A module of tests ends the file that holds it.
                let ends = [
                    "\nmod tests {",
                    "\npub(crate) mod tests {",
                    "\nmod testing {",
                    "\npub(crate) mod testing {",
                ]
                .iter()
                .filter_map(|start| text.find(start))
                .min()
                .unwrap_or(text.len());
                found.push((path, text[..ends].to_owned()));
            }
        }
    }
    found
}

/// One function of this crate makes the word of a command, so no request comes on the word of the
/// server, and none on the word of the kernel but one that the kernel named. Break: make a word in a
/// route.
#[test]
fn one_place_makes_the_word_of_a_command() {
    let files = production();
    assert!(files.len() > 60, "{}", files.len());
    let mut makers = Vec::new();
    for (path, text) in files {
        for line in text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
        {
            if line.contains("Authority::")
                || line.contains("Command {") && line.contains("config::")
            {
                makers.push((path.file_name().unwrap().to_owned(), line.trim().to_owned()));
            }
        }
    }
    let lines: Vec<&str> = makers.iter().map(|(_, line)| line.as_str()).collect();
    assert_eq!(
        lines,
        [
            "How::Local => config::Authority::Socket,",
            "How::Token | How::Session => config::Authority::Account {",
            ") -> config::Command {",
            "config::Command {",
        ],
        "{makers:?}"
    );
    assert!(
        makers.iter().all(|(file, _)| file == "auth.rs"),
        "{makers:?}"
    );
    // The word of a proof comes from the act that uses the proof up, and one place puts it into a command.
    for (part, place) in [
        (".spend_for_change(", "proved_change.rs"),
        (".authority = ", "routes.rs"),
    ] {
        let places: Vec<_> = production()
            .into_iter()
            .flat_map(|(path, text)| vec![path; text.matches(part).count()])
            .collect();
        assert_eq!(places.len(), 1, "{part}: {places:?}");
        assert!(places[0].ends_with(place), "{part}: {places:?}");
    }
}
