//! The routes of the groups of accounts and of the rights, through the real router with a real token.

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use state::Grants;
use tadoru_core::rights::{Level, Section};
use tadoru_core::{Role, UnixSeconds};

use super::zone_tests::{on, send, token_of};
use super::*;
use crate::ApiState;

struct Served {
    _dir: tempfile::TempDir,
    state: ApiState,
    router: axum::Router,
    admin: String,
}

fn served() -> Served {
    let (dir, state, manager, _) = crate::testing::served();
    let file = |name: &str, content: &str| config::Payload::CreateFile {
        path: format!("zones/static-zone/{name}").into(),
        content: content.into(),
    };
    let records =
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let zone = config::Command {
        id: config::CommandId::new("zone").unwrap(),
        origin: config::ChangeOrigin::Api {
            user: String::from("op"),
        },
        authority: config::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::Batch(vec![
            file("zone.toml", "name = \"static.test\"\nkind = \"primary\"\n"),
            file("records.zone", records),
        ]),
    };
    manager.submit(zone, UnixSeconds::new(1000)).unwrap();
    let router = crate::testing::router(state.clone(), Door::Api);
    let (admin, _) = token_of(&state, Role::Admin, &Grants::default());
    Served {
        _dir: dir,
        state,
        router,
        admin,
    }
}

impl Served {
    async fn ask(&self, method: Method, path: &str, body: &Value) -> (StatusCode, Value) {
        self.ask_with(&self.admin, method, path, &[], body).await
    }

    async fn ask_with(
        &self,
        token: &str,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut sent = vec![("content-type", "application/json")];
        sent.extend(headers);
        let text = match body.is_null() {
            true => String::new(),
            false => body.to_string(),
        };
        let (status, _, body) = send(&self.router, token, (&method, path), &sent, &text).await;
        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    async fn group(&self, name: &str, role: &str) -> String {
        let body = json!({"name": name, "role": role});
        let (status, group) = self.ask(Method::POST, "/api/account-groups", &body).await;
        assert_eq!(status, StatusCode::CREATED, "{group}");
        group["id"].as_str().unwrap().to_owned()
    }

    async fn groups(&self) -> Value {
        let (status, groups) = self
            .ask(Method::GET, "/api/account-groups", &Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{groups}");
        groups
    }

    /// The action and the detail of each row of the history after `seen` of them, the oldest first.
    async fn history(&self, seen: usize) -> Vec<(String, String)> {
        let path = "/api/accounts/history?limit=1000";
        let (status, page) = self.ask(Method::GET, path, &Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let rows = page["changes"].as_array().or(page.as_array()).unwrap();
        let word = |row: &Value, key: &str| row[key].as_str().unwrap_or("").to_owned();
        let mut rows: Vec<(i64, (String, String))> = rows
            .iter()
            .map(|row| {
                (
                    row["seq"].as_i64().unwrap(),
                    (word(row, "action"), word(row, "detail")),
                )
            })
            .collect();
        rows.sort_by_key(|(seq, _)| *seq);
        rows.into_iter().skip(seen).map(|(_, row)| row).collect()
    }
}

fn kind(problem: &Value) -> &str {
    problem["type"].as_str().unwrap_or("")
}

/// The life of a group: it is made, renamed, gets rights and a member, whose next request has them, and
/// goes with all of it. The history names each step. Break: leave the rights of a group out of a request,
/// or a row out of the history.
#[tokio::test]
async fn a_group_gives_its_members_what_it_has() {
    let served = served();
    let (ada, ada_id) = token_of(&served.state, Role::Limited, &Grants::default());
    let seen = served.history(0).await.len();
    let id = served.group("dns-team", "limited").await;
    let group = format!("/api/account-groups/{id}");
    let member = format!("{group}/members/{ada_id}");
    let blocking = async || {
        let read = served.ask_with(&ada, Method::GET, "/api/blocking", &[], &Value::Null);
        read.await.0
    };
    assert_eq!(blocking().await, StatusCode::FORBIDDEN);
    let rights = json!({
        "sections": [{"section": "blocking", "level": "view"}],
        "zones": [{"zone": "Static.TEST", "level": "modify"}],
    });
    let (status, set) = served
        .ask(Method::PUT, &format!("{group}/rights"), &rights)
        .await;
    assert_eq!(status, StatusCode::OK, "{set}");
    assert_eq!(
        set["rights"]["zones"],
        json!([{"zone": "static.test.", "level": "modify"}])
    );
    for _ in 0..2 {
        let (status, body) = served.ask(Method::PUT, &member, &Value::Null).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }
    assert_eq!(blocking().await, StatusCode::OK);
    let (_, zones) = served
        .ask_with(&ada, Method::GET, "/api/zones", &[], &Value::Null)
        .await;
    assert_eq!(zones.as_array().unwrap().len(), 1, "{zones}");

    let change = json!({"name": "names", "role": "viewer"});
    let (status, whole) = served.ask(Method::PATCH, &group, &change).await;
    assert_eq!(status, StatusCode::OK, "{whole}");
    assert_eq!(whole["members"][0]["id"], ada_id.as_str(), "{whole}");
    assert_eq!(whole["tag"], set["tag"], "{whole}");
    assert_eq!(served.groups().await, json!([whole]));
    let (status, _) = served
        .ask_with(&ada, Method::GET, "/api/node", &[], &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "the role of the group");

    for wanted in [StatusCode::NO_CONTENT, StatusCode::NOT_FOUND] {
        assert_eq!(
            served.ask(Method::DELETE, &member, &Value::Null).await.0,
            wanted
        );
    }
    assert_eq!(blocking().await, StatusCode::FORBIDDEN);
    assert_eq!(
        served.ask(Method::PUT, &member, &Value::Null).await.0,
        StatusCode::NO_CONTENT
    );
    for wanted in [StatusCode::NO_CONTENT, StatusCode::NOT_FOUND] {
        assert_eq!(
            served.ask(Method::DELETE, &group, &Value::Null).await.0,
            wanted
        );
    }
    assert_eq!(blocking().await, StatusCode::FORBIDDEN);
    let words: Vec<String> = served
        .history(seen)
        .await
        .into_iter()
        .map(|row| row.0)
        .collect();
    assert_eq!(
        words,
        [
            "group-create",
            "group-right",
            "group-right",
            "member-add",
            "group-role",
            "group-rename",
            "member-remove",
            "member-add",
            "group-delete",
        ]
    );
}

/// Each refusal of the routes, with its type, and nothing of it in the store. Break: any of them.
#[tokio::test]
async fn each_refusal_changes_nothing() {
    let served = served();
    let (_, ada) = token_of(&served.state, Role::Limited, &Grants::default());
    let id = served.group("one", "limited").await;
    served.group("two", "limited").await;
    let seen = served.history(0).await.len();
    let before = served.groups().await;
    let groups = String::from("/api/account-groups");
    let one = format!("{groups}/{id}");
    let set = format!("{one}/rights");
    let absent = "0000000000000000";
    let section = |section: &str, level: &str| json!({"section": section, "level": level});
    let zone = |zone: &str| json!({"zone": zone, "level": "view"});
    let rights = |sections: Value, zones: Value| json!({"sections": sections, "zones": zones});
    let many: Vec<Value> = (0..1001).map(|n| zone(&format!("z{n}.lan"))).collect();
    for (method, path, body, status, wanted, place) in [
        (
            Method::POST,
            groups.clone(),
            json!({"name": "one", "role": "limited"}),
            409,
            "name-taken",
            None,
        ),
        (
            Method::POST,
            groups.clone(),
            json!({"name": "One Two", "role": "limited"}),
            422,
            "invalid-group",
            Some("name"),
        ),
        (
            Method::POST,
            groups.clone(),
            json!({"name": "three", "role": "warden"}),
            422,
            "invalid-group",
            Some("role"),
        ),
        (
            Method::POST,
            groups.clone(),
            json!({"name": "three", "role": "limited", "x": 1}),
            422,
            "unreadable-body",
            None,
        ),
        (
            Method::PATCH,
            one.clone(),
            json!({"name": "two"}),
            409,
            "name-taken",
            None,
        ),
        (
            Method::PATCH,
            format!("{groups}/{absent}"),
            json!({"name": "x"}),
            404,
            "not-found",
            None,
        ),
        (
            Method::PUT,
            format!("{one}/members/{absent}"),
            Value::Null,
            404,
            "not-found",
            None,
        ),
        (
            Method::PUT,
            format!("{groups}/{absent}/members/{ada}"),
            Value::Null,
            404,
            "not-found",
            None,
        ),
        (
            Method::PUT,
            format!("{groups}/{absent}/rights"),
            rights(json!([]), json!([])),
            404,
            "not-found",
            None,
        ),
        (
            Method::PUT,
            format!("/api/accounts/{absent}/rights"),
            rights(json!([]), json!([])),
            404,
            "not-found",
            None,
        ),
        (
            Method::PUT,
            set.clone(),
            json!({}),
            422,
            "unreadable-body",
            None,
        ),
        (
            Method::PUT,
            set.clone(),
            json!({"sections": []}),
            422,
            "unreadable-body",
            None,
        ),
        (
            Method::PUT,
            set.clone(),
            rights(
                json!([section("cache", "view"), section("logs", "modify")]),
                json!([]),
            ),
            422,
            "invalid-rights",
            Some("sections[1].level"),
        ),
        (
            Method::PUT,
            set.clone(),
            rights(
                json!([section("cache", "view"), section("cache", "modify")]),
                json!([]),
            ),
            422,
            "invalid-rights",
            Some("sections[1].section"),
        ),
        (
            Method::PUT,
            set.clone(),
            rights(json!([section("cellar", "view")]), json!([])),
            422,
            "unreadable-body",
            Some("sections[0].section"),
        ),
        (
            Method::PUT,
            set.clone(),
            rights(
                json!([]),
                json!([zone("a.lan"), zone("b.lan"), zone("A.lan.")]),
            ),
            422,
            "invalid-rights",
            Some("zones[2].zone"),
        ),
        (
            Method::PUT,
            set.clone(),
            rights(json!([]), json!([zone("a..lan")])),
            422,
            "invalid-rights",
            Some("zones[0].zone"),
        ),
        (
            Method::PUT,
            set.clone(),
            rights(json!([]), Value::Array(many)),
            422,
            "invalid-rights",
            Some("zones"),
        ),
    ] {
        let (found, problem) = served.ask(method, &path, &body).await;
        assert_eq!(found.as_u16(), status, "{path} {problem}");
        assert_eq!(
            kind(&problem),
            format!("/problems/{wanted}"),
            "{path} {problem}"
        );
        assert_eq!(problem["setting"].as_str(), place, "{path} {problem}");
    }
    assert_eq!(served.groups().await, before);
    assert_eq!(served.history(0).await.len(), seen);
}

/// A key or a name of a request does not come back whole in a refusal. Break: quote the text.
#[tokio::test]
async fn a_refusal_stays_small() {
    let served = served();
    let id = served.group("one", "limited").await;
    let long = "x".repeat(1024 * 1024);
    let path = format!("/api/account-groups/{id}/rights");
    for body in [
        json!({"sections": [], "zones": [], long.clone(): 1}),
        json!({"sections": [], "zones": [{"zone": long, "level": "view"}]}),
        json!({"sections": [], "zones": [{"zone": "a.lan", "level": long}]}),
    ] {
        let (status, problem) = served.ask(Method::PUT, &path, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            problem.to_string().len() < 1024,
            "{}",
            problem.to_string().len()
        );
    }
    let name = "x".repeat(16_000);
    let made = json!({"name": name, "role": "limited"});
    let list = "/api/account-groups";
    for (method, path) in [
        (Method::POST, list.to_owned()),
        (Method::PATCH, format!("{list}/{id}")),
    ] {
        let (status, problem) = served.ask(method, &path, &made).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(problem.to_string().len() < 1024, "{path}");
    }
    let empty = json!({"sections": [], "zones": []});
    let headers = [("if-match", name.as_str())];
    let sent = served.ask_with(&served.admin, Method::PUT, &path, &headers, &empty);
    let (status, problem) = sent.await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(problem.to_string().len() < 1024);
    // A body past the bound of the route is not read at all.
    let large = json!({"sections": [], "zones": [], "x": "x".repeat(RIGHTS_BODY)});
    let (status, _) = served.ask(Method::PUT, &path, &large).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// Of two people who save with one tag, one lands and the other hears that the rights changed. The set is
/// the whole of the first. Break: leave the tag out of the check, or mix the two sets.
#[tokio::test]
async fn two_saves_with_one_tag_do_not_mix() {
    let served = served();
    let (_, ada) = token_of(&served.state, Role::Limited, &on("old.lan", Level::View));
    let path = format!("/api/accounts/{ada}/rights");
    let tag = served.ask(Method::GET, &path, &Value::Null).await.1["own"]["tag"].clone();
    let tag = tag.as_str().unwrap().to_owned();
    let set = |zone: &str| json!({"sections": [], "zones": [{"zone": zone, "level": "view"}]});
    let put = async |matched: &str, zone: &str| {
        let headers = [("if-match", matched)];
        served
            .ask_with(&served.admin, Method::PUT, &path, &headers, &set(zone))
            .await
    };
    let (status, first) = put(&tag, "one.lan").await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_ne!(first["tag"], tag.as_str());
    let weak = format!("W/{}", first["tag"].as_str().unwrap());
    for stale in [tag.as_str(), &weak, "", "\"other\"", "\"*\""] {
        let (status, problem) = put(stale, "two.lan").await;
        assert_eq!(status, StatusCode::CONFLICT, "{stale}: {problem}");
        assert_eq!(kind(&problem), "/problems/stale-rights");
    }
    let (status, problem) = put("nothing", "two.lan").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    let own = async || served.ask(Method::GET, &path, &Value::Null).await.1["own"].clone();
    assert_eq!(own().await, first);
    let listed = format!("\"other\", {}", first["tag"].as_str().unwrap());
    assert_eq!(put(&listed, "two.lan").await.0, StatusCode::OK);
    assert_eq!(put("*", "three.lan").await.0, StatusCode::OK);
    // The tag of a group with the same rights is another one.
    let id = served.group("one", "limited").await;
    let rights = format!("/api/account-groups/{id}/rights");
    let group = served.ask(Method::PUT, &rights, &set("three.lan")).await.1;
    assert_eq!(group["rights"], own().await["rights"]);
    assert_ne!(group["tag"], own().await["tag"]);
}

/// A set comes back as it was sent, and its tag does not depend on the order or the case. The root and an
/// escaped name are names of a zone too. Break: take the last dot off.
#[tokio::test]
async fn a_set_comes_back_as_it_was_sent() {
    let served = served();
    let id = served.group("one", "limited").await;
    let path = format!("/api/account-groups/{id}/rights");
    let zone = |zone: &str, level: &str| json!({"zone": zone, "level": level});
    let one = json!({
        "sections": [{"section": "dns_client", "level": "modify"}, {"section": "zones", "level": "delete"}],
        "zones": [zone(".", "view"), zone("B.Lan", "modify"), zone("a\\.b.lan.", "delete"), zone("a.lan", "view")],
    });
    let other = json!({
        "sections": [{"section": "zones", "level": "delete"}, {"section": "dns_client", "level": "modify"}],
        "zones": [zone("A.LAN.", "view"), zone("a\\.b.lan", "delete"), zone("b.lan.", "modify"), zone(".", "view")],
    });
    let (status, first) = served.ask(Method::PUT, &path, &one).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (_, second) = served.ask(Method::PUT, &path, &other).await;
    assert_eq!(first, second);
    let (_, again) = served.ask(Method::PUT, &path, &first["rights"]).await;
    assert_eq!(first, again);
    let groups = served.groups().await;
    assert_eq!(
        (&groups[0]["rights"], &groups[0]["tag"]),
        (&first["rights"], &first["tag"])
    );
    assert_eq!(
        first["rights"]["zones"].as_array().unwrap().len(),
        4,
        "{first}"
    );
}

/// An account reads its own rights with each giver, and hears one answer for every other identifier. An
/// admin reads each account. The sum is the one that a request uses. Break: look the account up first.
#[tokio::test]
async fn an_account_reads_its_own_rights_alone() {
    let served = served();
    let (ada, ada_id) = token_of(
        &served.state,
        Role::Limited,
        &on("static.test", Level::Modify),
    );
    let (_, bob) = token_of(&served.state, Role::Viewer, &Grants::default());
    let id = served.group("team", "limited").await;
    served
        .ask(
            Method::PUT,
            &format!("/api/account-groups/{id}/members/{ada_id}"),
            &Value::Null,
        )
        .await;
    let rights = json!({"sections": [{"section": "cache", "level": "modify"}], "zones": [{"zone": "static.test", "level": "view"}]});
    served
        .ask(
            Method::PUT,
            &format!("/api/account-groups/{id}/rights"),
            &rights,
        )
        .await;
    let read = async |token: &str, id: &str| {
        let path = format!("/api/accounts/{id}/rights");
        served
            .ask_with(token, Method::GET, &path, &[], &Value::Null)
            .await
    };
    let (status, own) = read(&ada, &ada_id).await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert_eq!(
        own["effective"],
        json!({
            "admin": false,
            "sections": [{"section": "cache", "level": "modify"}],
            "zones": [{"zone": "static.test.", "level": "modify"}],
        })
    );
    assert_eq!(own["groups"][0]["name"], "team", "{own}");
    assert_eq!(own["role"], "limited");
    assert_eq!(read(&served.admin, &ada_id).await.1, own);
    let there = read(&ada, &bob).await;
    assert_eq!(there.0, StatusCode::FORBIDDEN);
    assert_eq!(there, read(&ada, "0000000000000000").await);
    assert_eq!(
        read(&served.admin, "0000000000000000").await.0,
        StatusCode::NOT_FOUND
    );
    let (_, bob) = read(&served.admin, &bob).await;
    let sections = bob["effective"]["sections"].as_array().unwrap();
    assert_eq!(sections.len(), 8, "a viewer: {bob}");
}

/// A member of a group of admins can do what an admin can, also take itself out, and then it cannot. Break:
/// keep the rights of a request for the next one.
#[tokio::test]
async fn an_admin_by_a_group_can_leave_it() {
    let served = served();
    let (ada, ada_id) = token_of(&served.state, Role::Limited, &Grants::default());
    // The host makes the group, because a route asks a person for one that makes administrators.
    let (by, now) = (tadoru_core::Acting::server(), UnixSeconds::new(1000));
    let (auth, host) = (&served.state.auth, state::Vouch::Host);
    let made = auth.create_account_group("admins", Role::Admin, host, &by, now);
    let state::GroupMade::Applied(group) = made.unwrap() else {
        panic!("the group is not made");
    };
    let id = group.id;
    let member = format!("/api/account-groups/{id}/members/{ada_id}");
    let list = async || {
        let path = "/api/account-groups";
        served
            .ask_with(&ada, Method::GET, path, &[], &Value::Null)
            .await
            .0
    };
    assert_eq!(list().await, StatusCode::FORBIDDEN);
    let added = auth.add_group_member(&id, &ada_id, host, &by, now);
    assert_eq!(added.unwrap(), state::MemberAdded::Applied);
    assert_eq!(list().await, StatusCode::OK);
    let (status, _) = served
        .ask_with(&ada, Method::DELETE, &member, &[], &Value::Null)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(list().await, StatusCode::FORBIDDEN);
}

/// The bound of the server on rights on zones answers 409, and the list of the groups still comes at it.
/// Break: leave the refusal of the store out.
#[tokio::test]
async fn the_bound_of_the_server_answers_a_conflict() {
    let served = served();
    let zones: Vec<Value> = (0..1000)
        .map(|n| json!({"zone": format!("z{n}.lan"), "level": "view"}))
        .collect();
    let most = json!({"sections": [], "zones": zones});
    for n in 0..10 {
        let id = served.group(&format!("g{n}"), "limited").await;
        let path = format!("/api/account-groups/{id}/rights");
        assert_eq!(
            served.ask(Method::PUT, &path, &most).await.0,
            StatusCode::OK
        );
    }
    let id = served.group("last", "limited").await;
    let path = format!("/api/account-groups/{id}/rights");
    let one = json!({"sections": [], "zones": [{"zone": "a.lan", "level": "view"}]});
    let (status, problem) = served.ask(Method::PUT, &path, &one).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(kind(&problem), "/problems/too-many-rights");
    assert_eq!(served.groups().await.as_array().unwrap().len(), 11);
}

/// A right of the section is the same thing in the API and in the core, each way. Break: swap two.
#[test]
fn each_section_has_its_word() {
    for section in Section::ALL {
        let word = crate::routes::RightSection::from(*section);
        assert_eq!(serde_json::to_value(word).unwrap(), section.label());
        assert_eq!(Section::from(word), *section);
    }
    for level in Level::ALL {
        let word = crate::routes::RightLevel::from(*level);
        assert_eq!(serde_json::to_value(word).unwrap(), level.label());
        assert_eq!(Level::from(word), *level);
    }
}

/// A login and a read of the session give the sum of the rights. Where they do not read, the login fails
/// with no word of the store and leaves no session. Break: make the session first, or leave the sum out.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_login_gives_the_rights_of_the_account() {
    let served = served();
    let (_, ada) = token_of(
        &served.state,
        Role::Limited,
        &on("static.test", Level::Modify),
    );
    let password = "a long enough passphrase";
    let hash = tadoru_core::hash_password(&tadoru_core::Secret::new(password)).unwrap();
    let by = tadoru_core::Acting::cli("test", "test");
    let now = UnixSeconds::new(200);
    served
        .state
        .auth
        .set_password(&ada, &hash, None, state::Vouch::Host, &by, now)
        .unwrap();
    let name = served.state.auth.account(&ada).unwrap().unwrap().name;
    let body = json!({"user": name, "password": password}).to_string();
    let log_in = async || {
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.clone()))
            .unwrap();
        let answer = tower::ServiceExt::oneshot(served.router.clone(), request)
            .await
            .unwrap();
        let (status, headers) = (answer.status(), answer.headers().clone());
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, headers, String::from_utf8(body.to_vec()).unwrap())
    };
    let (status, headers, body) = log_in().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let identity: Value = serde_json::from_str(&body).unwrap();
    let zones = json!([{"zone": "static.test.", "level": "modify"}]);
    let sum = json!({"admin": false, "sections": [], "zones": zones});
    assert_eq!(identity["rights"], sum, "{body}");
    let cookies = headers.get_all("set-cookie").iter();
    let cookie = cookies
        .map(|cookie| cookie.to_str().unwrap().split(';').next().unwrap())
        .find(|cookie| cookie.len() > 40)
        .unwrap();
    let request = axum::http::Request::builder()
        .uri("/api/session")
        .header("cookie", cookie)
        .body(axum::body::Body::empty())
        .unwrap();
    let answer = tower::ServiceExt::oneshot(served.router.clone(), request)
        .await
        .unwrap();
    let read = axum::body::to_bytes(answer.into_body(), usize::MAX)
        .await
        .unwrap();
    let read: Value = serde_json::from_slice(&read).unwrap();
    assert_eq!(read["rights"], sum, "{read}");

    let id = served.group("team", "limited").await;
    let member = format!("/api/account-groups/{id}/members/{ada}");
    served.ask(Method::PUT, &member, &Value::Null).await;
    let path = served.state.auth.path();
    state::testing::unknown_role_of_a_group(path, "warden").unwrap();
    let (status, headers, body) = log_in().await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(!body.contains("warden"), "{body}");
    assert!(headers.get("set-cookie").is_none());
    assert_eq!(
        served.state.auth.forget_every_session().unwrap(),
        1,
        "the first login alone"
    );
    // An admin reads what is wrong, to mend it.
    let path = format!("/api/accounts/{ada}/rights");
    let (status, problem) = served.ask(Method::GET, &path, &Value::Null).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert!(problem.to_string().contains("warden"), "{problem}");
}

/// A group with a role that this build does not know stops the list and takes no member. It can go, and
/// the rights of another group can change. Break: read every group for one.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_group_that_does_not_read_can_go() {
    let served = served();
    let (_, ada) = token_of(&served.state, Role::Limited, &Grants::default());
    let odd = served.group("odd", "limited").await;
    state::testing::unknown_role_of_a_group(served.state.auth.path(), "warden").unwrap();
    let good = served.group("good", "limited").await;
    let list = "/api/account-groups";
    let (status, problem) = served.ask(Method::GET, list, &Value::Null).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert!(
        problem.to_string().contains(&odd),
        "it names the group: {problem}"
    );
    let member = format!("{list}/{odd}/members/{ada}");
    // A role that does not read can be the one of an administrator, so the answer asks for the proof first.
    let (status, problem) = served.ask(Method::PUT, &member, &Value::Null).await;
    assert_eq!(
        (status, kind(&problem)),
        (StatusCode::FORBIDDEN, "/problems/proof-needed")
    );
    let proved = crate::routes::tests::person_on_tcp(&served.state.auth)
        .method(Method::PUT)
        .uri(&member)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            r#"{"proof": {"password": "a long enough passphrase"}}"#,
        ))
        .unwrap();
    let (status, _, problem) = crate::zones::tests::call(&served.router, proved).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert!(problem.contains("/problems/group-unread"), "{problem}");
    let rights = json!({"sections": [{"section": "cache", "level": "view"}], "zones": []});
    let path = format!("{list}/{good}/rights");
    assert_eq!(
        served.ask(Method::PUT, &path, &rights).await.0,
        StatusCode::OK
    );
    let path = format!("{list}/{odd}");
    assert_eq!(
        served.ask(Method::DELETE, &path, &Value::Null).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(served.groups().await.as_array().unwrap().len(), 1);
}

/// The two bounds on groups answer 409 with their type. Break: answer them as a failure of the store.
#[tokio::test]
async fn the_bounds_on_groups_answer_a_conflict() {
    let served = served();
    let (_, ada) = token_of(&served.state, Role::Limited, &Grants::default());
    let by = tadoru_core::Acting::cli("test", "test");
    let now = UnixSeconds::new(1);
    let mut ids = Vec::new();
    for n in 0..state::MAX_GROUPS {
        let name = format!("g{n}");
        let made = served.state.auth.create_account_group(
            &name,
            Role::Limited,
            state::Vouch::Host,
            &by,
            now,
        );
        let state::GroupMade::Applied(group) = made.unwrap() else {
            panic!("{n}");
        };
        ids.push(group.id);
    }
    for id in &ids[..state::MAX_GROUPS_OF_ACCOUNT] {
        served
            .state
            .auth
            .add_group_member(id, &ada, state::Vouch::Host, &by, now)
            .unwrap();
    }
    let more = json!({"name": "more", "role": "limited"});
    let made = served.ask(Method::POST, "/api/account-groups", &more).await;
    let last = &ids[state::MAX_GROUPS_OF_ACCOUNT];
    let member = format!("/api/account-groups/{last}/members/{ada}");
    let added = served.ask(Method::PUT, &member, &Value::Null).await;
    for (status, problem) in [made, added] {
        assert_eq!(status, StatusCode::CONFLICT, "{problem}");
        assert_eq!(kind(&problem), "/problems/too-many-groups");
    }
}

/// A path that is no text gets the answer of an identifier that is not there. Break: take the path bare.
#[tokio::test]
async fn a_path_that_is_no_text_names_nobody() {
    let served = served();
    let (ada, _) = token_of(&served.state, Role::Limited, &Grants::default());
    let rights = "/api/accounts/%FF/rights";
    let read = async |token: &str, path: &str| {
        served
            .ask_with(token, Method::GET, path, &[], &Value::Null)
            .await
    };
    let other = read(&ada, "/api/accounts/0000000000000000/rights").await;
    assert_eq!(read(&ada, rights).await, other);
    assert_eq!(read(&served.admin, rights).await.0, StatusCode::NOT_FOUND);
    let empty = json!({"sections": [], "zones": []});
    for (method, path, body) in [
        (Method::PUT, rights, &empty),
        (Method::PUT, "/api/account-groups/%FF/rights", &empty),
        (
            Method::PATCH,
            "/api/account-groups/%FF",
            &json!({"name": "x"}),
        ),
        (Method::DELETE, "/api/account-groups/%FF", &Value::Null),
        (
            Method::PUT,
            "/api/account-groups/%FF/members/%FF",
            &Value::Null,
        ),
        (
            Method::DELETE,
            "/api/account-groups/%FF/members/%FF",
            &Value::Null,
        ),
    ] {
        let (status, problem) = served.ask(method, path, body).await;
        assert_eq!(
            (status, kind(&problem)),
            (StatusCode::NOT_FOUND, "/problems/not-found"),
            "{path}"
        );
    }
}
