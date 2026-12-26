//! The grants that an admin alone gives: `private = true` on
//! a source, and a URL outside the catalog through the outbound proxy. A role below admin is refused
//! 403 `needs-admin` by every route that writes them, the check of a change too, and keeps every
//! other change, the sources that already run among them.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;

use super::patch_blocking_tests::{Answer, call, replaced, running, submit, text};

const PLAIN: &str = "[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\n";
const HOUSE: &str =
    "[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\nprivate = true\n";
const PROXY: &str = "outbound_proxy = \"socks5://192.0.2.1:9050\"\n";

/// A request of `path` with a body, with the bearer `token` where one is given, and as the
/// socket's own uid where `local` is set.
fn ask(
    method: &str,
    path: &str,
    kind: &str,
    body: &str,
    token: Option<&str>,
    local: bool,
) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", kind);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let mut request = request.body(Body::from(body.to_owned())).unwrap();
    if local {
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
    }
    request
}

fn put(text: &str, token: Option<&str>, local: bool) -> Request<Body> {
    ask("PUT", "/api/blocking", "text/plain", text, token, local)
}

fn refused(answer: &Answer, says: &str) {
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    assert_eq!(
        answer.json()["type"]
            .as_str()
            .map(|t| t.ends_with("needs-admin")),
        Some(true),
        "{}",
        answer.body
    );
    assert!(answer.body.contains(says), "{}", answer.body);
}

/// An operator's `PUT`, `PATCH` and check that mark a source are refused and record nothing; an
/// admin, and the socket's own uid with no credential, make the same change; an operator's token on
/// the socket is refused. Break: skip the judge of one route, or take the door for the caller.
#[tokio::test]
async fn marking_a_source_private_needs_an_admin() {
    let (_dir, state, manager, token) = crate::testing::served_as(Role::Operator);
    replaced(&manager, PLAIN);
    let before = running(&manager);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let answer = call(&router, put(HOUSE, Some(&token), false)).await;
    refused(&answer, "`house`");
    let patch = r#"{"source":[{"id":"house","url":"https://nas.example/l.txt","private":true}]}"#;
    let answer = call(
        &router,
        ask(
            "PATCH",
            "/api/blocking",
            "application/json",
            patch,
            Some(&token),
            false,
        ),
    )
    .await;
    refused(&answer, "private = true");
    let answer = call(
        &router,
        ask(
            "POST",
            "/api/blocking/check",
            "text/plain",
            HOUSE,
            Some(&token),
            false,
        ),
    )
    .await;
    refused(&answer, "`house`");
    assert_eq!(
        running(&manager),
        before,
        "a refused change made a revision"
    );
    assert_eq!(text(&manager).as_deref(), Some(PLAIN));

    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let answer = call(&socket, put(HOUSE, Some(&token), true)).await;
    refused(&answer, "`house`");
    let answer = call(&socket, put(HOUSE, None, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(text(&manager).as_deref(), Some(HOUSE));

    let (_dir, state, manager, token) = crate::testing::served_as(Role::Admin);
    replaced(&manager, PLAIN);
    let router = crate::testing::router(state, crate::Door::Api);
    let answer = call(&router, put(HOUSE, Some(&token), false)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// An operator keeps a private source: another key of it, another source, its removal and taking
/// `private` off all apply. An import of names leaves it as it is. A rollback to a revision that
/// marked it, once it was taken off, is refused. Break: refuse what runs already, or let a rollback
/// give the mark.
#[tokio::test]
async fn an_operator_keeps_what_runs_and_cannot_roll_a_grant_back() {
    let (_dir, state, manager, token) = crate::testing::served_as(Role::Operator);
    replaced(&manager, HOUSE);
    let marked = running(&manager);
    let router = crate::testing::router(state, crate::Door::Api);
    let kept = format!("{HOUSE}refresh_hours = 6\n");
    let answer = call(&router, put(&kept, Some(&token), false)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let answer = call(
        &router,
        ask(
            "POST",
            "/api/blocking/import?into=block",
            "text/plain",
            "ads.example\n",
            Some(&token),
            false,
        ),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let now = text(&manager).unwrap();
    assert!(
        now.contains("private = true") && now.contains("ads.example"),
        "{now}"
    );
    let answer = call(&router, put(PLAIN, Some(&token), false)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    let back = format!("/api/revisions/{marked}/rollback");
    let answer = call(
        &router,
        ask("POST", &back, "text/plain", "", Some(&token), false),
    )
    .await;
    refused(&answer, "`house`");
    assert_eq!(text(&manager).as_deref(), Some(PLAIN));
}

/// Through the proxy, an operator adds a URL of the catalog and not another one, and cannot route a
/// source that runs direct through the proxy by a change of `node.toml`; a source that already went
/// through the proxy stays. Break: skip the catalog, or judge `blocking.toml` alone.
#[tokio::test]
async fn a_url_outside_the_catalog_through_the_proxy_needs_an_admin() {
    let (_dir, state, manager, token) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    let other = "[[source]]\nid = \"other\"\nurl = \"https://lists.example/l.txt\"\n";
    replaced(&manager, other);
    // `node.toml` with the proxy, written by a hand edit, which an admin of the machine makes.
    submit(
        &manager,
        "write-node",
        config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("node.toml"),
            content: String::from(PROXY),
        },
    );
    let kept = format!("{other}refresh_hours = 6\n");
    let answer = call(&router, put(&kept, Some(&token), false)).await;
    assert_eq!(
        answer.status,
        StatusCode::OK,
        "a source that ran through the proxy stays: {}",
        answer.body
    );

    let added =
        format!("{kept}\n[[source]]\nid = \"new\"\nurl = \"https://elsewhere.example/l.txt\"\n");
    let answer = call(&router, put(&added, Some(&token), false)).await;
    refused(&answer, "outside the catalog");
    let catalog = settings::catalog::BLOCKLISTS[0].url();
    let listed = format!("{kept}\n[[source]]\nid = \"known\"\nurl = \"{catalog}\"\n");
    let answer = call(&router, put(&listed, Some(&token), false)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    // A source that runs direct, then a change of `node.toml` that sends it through the proxy.
    let (_dir, state, manager, token) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    replaced(&manager, other);
    let answer = call(
        &router,
        ask("PUT", "/api/node", "text/plain", PROXY, Some(&token), false),
    )
    .await;
    refused(&answer, "`other`");
    let answer = call(
        &router,
        ask(
            "POST",
            "/api/node/check",
            "text/plain",
            PROXY,
            Some(&token),
            false,
        ),
    )
    .await;
    refused(&answer, "`other`");
}

/// An operator who moves `outbound_proxy` while a catalog source goes through it is refused 403
/// `needs-admin`, with `sources` naming the source and the grant `proxy`; the same file with the same
/// proxy applies, and an admin moves it. The shape of `sources` is a list of `id`
/// and `grant`. Break: leave the proxy out of the grants, or the member out of the
/// answer.
#[tokio::test]
async fn moving_the_proxy_under_a_catalog_source_needs_an_admin() {
    let catalog = settings::catalog::BLOCKLISTS[0].url();
    let listed = format!("[[source]]\nid = \"known\"\nurl = \"{catalog}\"\n");
    let inside = "outbound_proxy = \"socks5://10.0.0.7:22\"\n";
    for role in [Role::Operator, Role::Admin] {
        let (_dir, state, manager, token) = crate::testing::served_as(role);
        let router = crate::testing::router(state, crate::Door::Api);
        replaced(&manager, &listed);
        submit(
            &manager,
            "write-node",
            config::Payload::ReplaceFile {
                path: std::path::PathBuf::from("node.toml"),
                content: String::from(PROXY),
            },
        );
        let same = call(
            &router,
            ask("PUT", "/api/node", "text/plain", PROXY, Some(&token), false),
        )
        .await;
        assert_eq!(same.status, StatusCode::OK, "{role:?}: {}", same.body);
        let moved = call(
            &router,
            ask(
                "PUT",
                "/api/node",
                "text/plain",
                inside,
                Some(&token),
                false,
            ),
        )
        .await;
        match role {
            Role::Operator => {
                refused(&moved, "another outbound proxy");
                assert_eq!(
                    moved.json()["sources"],
                    serde_json::json!([{"id": "known", "grant": "proxy"}]),
                    "{}",
                    moved.body
                );
            }
            _ => assert_eq!(moved.status, StatusCode::OK, "{}", moved.body),
        }
    }
}

/// Each grant has its word in `sources`, in the order private, proxied, proxy, and a source with
/// several grants is listed under each. No list went through the proxy before, so the first source
/// through it gives `proxy` too. Break: drop a grant from the member.
#[tokio::test]
async fn the_sources_of_a_refusal_name_each_grant() {
    let (_dir, state, manager, token) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    replaced(&manager, "");
    submit(
        &manager,
        "write-node",
        config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("node.toml"),
            content: String::from(PROXY),
        },
    );
    let both = "[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\nprivate = true\n";
    let answer = call(&router, put(both, Some(&token), false)).await;
    refused(&answer, "`house`");
    assert_eq!(
        answer.json()["sources"],
        serde_json::json!([
            {"id": "house", "grant": "private"},
            {"id": "house", "grant": "proxied"},
            {"id": "house", "grant": "proxy"}
        ]),
        "{}",
        answer.body
    );
}

/// `ask` with an `Idempotency-Key`.
fn keyed(method: &str, path: &str, body: &str, token: &str, key: &str) -> Request<Body> {
    let mut request = ask(method, path, "text/plain", body, Some(token), false);
    request
        .headers_mut()
        .insert("idempotency-key", key.parse().unwrap());
    request
}

/// An operator's keyed change of `blocking.toml` that the judge refuses is recorded like any
/// refusal: the same key and body answer `409 already-refused`, and the revisions list a failed
/// row. Where the cause of the refusal lies outside the change, a `[[regex]]` that names a group
/// that `clients.toml` does not hold, the same key still answers `already-refused` after the group
/// comes, and the change never applies. Break: return
/// the refusal of the judge before the save.
#[tokio::test]
async fn a_refused_keyed_change_of_an_operator_is_recorded() {
    let (_dir, state, manager, token) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    replaced(&manager, PLAIN);
    let zero = format!("{PLAIN}refresh_hours = 0\n");
    let first = call(
        &router,
        keyed("PUT", "/api/blocking", &zero, &token, "zero"),
    )
    .await;
    assert_eq!(
        first.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        first.body
    );
    let again = call(
        &router,
        keyed("PUT", "/api/blocking", &zero, &token, "zero"),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    assert_eq!(again.json()["type"], "/problems/already-refused");
    let rows = call(
        &router,
        ask(
            "GET",
            "/api/revisions",
            "text/plain",
            "",
            Some(&token),
            false,
        ),
    )
    .await;
    assert!(rows.body.contains("failed"), "{}", rows.body);

    let regex = format!("{PLAIN}\n[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"kids\"]\n");
    let first = call(
        &router,
        keyed("PUT", "/api/blocking", &regex, &token, "kids"),
    )
    .await;
    assert_eq!(
        first.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        first.body
    );
    submit(
        &manager,
        "write-clients",
        config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("clients.toml"),
            content: String::from("[[group]]\nname = \"kids\"\nsources = \"all\"\n"),
        },
    );
    let again = call(
        &router,
        keyed("PUT", "/api/blocking", &regex, &token, "kids"),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    assert_eq!(again.json()["type"], "/problems/already-refused");
    assert!(!text(&manager).unwrap().contains("[[regex]]"));
}

/// An operator's rollback to a revision with a non-catalog source and direct routes, from one with no
/// source and a proxy, applies: the rollback brings the routes of its revision. The control: a
/// rollback to a revision that held the source through the proxy, from one with neither, is refused
/// `needs-admin`. Break: judge the target with the routes that run.
#[tokio::test]
async fn a_rollback_is_judged_by_what_it_puts_back() {
    let (_dir, state, manager, token) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    let other = "[[source]]\nid = \"other\"\nurl = \"https://lists.example/l.txt\"\n";
    let both = |name: &str, blocking: &str, node: &str| {
        submit(
            &manager,
            name,
            config::Payload::Batch(vec![
                config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("blocking.toml"),
                    content: String::from(blocking),
                },
                config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("node.toml"),
                    content: String::from(node),
                },
            ]),
        );
        running(&manager)
    };
    let direct = both("direct", other, "");
    both("proxied", "", PROXY);
    let back = call(
        &router,
        ask(
            "POST",
            &format!("/api/revisions/{direct}/rollback"),
            "text/plain",
            "",
            Some(&token),
            false,
        ),
    )
    .await;
    assert_eq!(back.status, StatusCode::OK, "{}", back.body);

    let through = both("through", other, PROXY);
    both("neither", "", "");
    let back = call(
        &router,
        ask(
            "POST",
            &format!("/api/revisions/{through}/rollback"),
            "text/plain",
            "",
            Some(&token),
            false,
        ),
    )
    .await;
    refused(&back, "`other`");
}

/// The staged way round the proxy grant, through `PUT` and through `PATCH` of
/// `/api/node`: an operator sends the lists direct and moves the proxy while nothing goes through it,
/// which applies, and the step that sends the lists back through the moved proxy is refused
/// `needs-admin` with the grant `proxy`. Taking the proxy away applies. Break: compare the proxy
/// settings alone.
#[tokio::test]
async fn sending_the_lists_back_through_a_moved_proxy_needs_an_admin() {
    let catalog = settings::catalog::BLOCKLISTS[0].url();
    let listed = format!("[[source]]\nid = \"known\"\nurl = \"{catalog}\"\n");
    let steps_put = [
        "outbound_proxy = \"socks5://192.0.2.1:9050\"\noutbound_proxy_for = [\"acme\"]\n",
        "outbound_proxy = \"socks5://10.0.0.7:22\"\noutbound_proxy_for = [\"acme\"]\n",
        "outbound_proxy = \"socks5://10.0.0.7:22\"\noutbound_proxy_for = [\"blocklists\"]\n",
    ];
    let steps_patch = [
        r#"{"outbound_proxy_for": ["acme"]}"#,
        r#"{"outbound_proxy": "socks5://10.0.0.7:22"}"#,
        r#"{"outbound_proxy_for": ["blocklists"]}"#,
    ];
    for patch in [false, true] {
        let (_dir, state, manager, token) = crate::testing::served_as(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Api);
        replaced(&manager, &listed);
        submit(
            &manager,
            "write-node",
            config::Payload::ReplaceFile {
                path: std::path::PathBuf::from("node.toml"),
                content: String::from(PROXY),
            },
        );
        for step in 0..3 {
            let request = match patch {
                false => ask(
                    "PUT",
                    "/api/node",
                    "text/plain",
                    steps_put[step],
                    Some(&token),
                    false,
                ),
                true => ask(
                    "PATCH",
                    "/api/node",
                    "application/json",
                    steps_patch[step],
                    Some(&token),
                    false,
                ),
            };
            let answer = call(&router, request).await;
            match step {
                2 => {
                    refused(&answer, "another outbound proxy");
                    assert_eq!(
                        answer.json()["sources"],
                        serde_json::json!([{"id": "known", "grant": "proxy"}]),
                        "{}",
                        answer.body
                    );
                }
                _ => assert_eq!(
                    answer.status,
                    StatusCode::OK,
                    "patch {patch}, step {step}: {}",
                    answer.body
                ),
            }
        }
        // Taking the proxy away gives nothing.
        let away = call(
            &router,
            ask("PUT", "/api/node", "text/plain", "", Some(&token), false),
        )
        .await;
        assert_eq!(away.status, StatusCode::OK, "{}", away.body);
    }
}

/// A rollback that turns proxied fetching on, to a revision whose lists went through a proxy, from
/// one with no proxy, is refused `needs-admin` with the grant `proxy`, catalog source or not.
/// Break: judge the proxy settings without the use of the lists.
#[tokio::test]
async fn a_rollback_that_turns_the_proxy_on_needs_an_admin() {
    let catalog = settings::catalog::BLOCKLISTS[0].url();
    let listed = format!("[[source]]\nid = \"known\"\nurl = \"{catalog}\"\n");
    let (_dir, state, manager, token) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    replaced(&manager, &listed);
    submit(
        &manager,
        "write-node",
        config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("node.toml"),
            content: String::from(PROXY),
        },
    );
    let proxied = running(&manager);
    submit(
        &manager,
        "write-node-direct",
        config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("node.toml"),
            content: String::new(),
        },
    );
    let back = call(
        &router,
        ask(
            "POST",
            &format!("/api/revisions/{proxied}/rollback"),
            "text/plain",
            "",
            Some(&token),
            false,
        ),
    )
    .await;
    refused(&back, "another outbound proxy");
    assert_eq!(
        back.json()["sources"],
        serde_json::json!([{"id": "known", "grant": "proxy"}]),
        "{}",
        back.body
    );
}

/// Roll back to `revision` as the account of `token`.
#[cfg(debug_assertions)]
async fn roll_back(router: &axum::Router, revision: u64, token: &str) -> Answer {
    let path = format!("/api/revisions/{revision}/rollback");
    call(
        router,
        ask("POST", &path, "text/plain", "", Some(token), false),
    )
    .await
}

/// The files of a test, `blocking.toml` and `node.toml`, as a new revision.
#[cfg(debug_assertions)]
fn both(manager: &config::ConfigManager, name: &str, [blocking, node]: [&str; 2]) -> u64 {
    let file = |path: &str, content: &str| config::Payload::ReplaceFile {
        path: std::path::PathBuf::from(path),
        content: String::from(content),
    };
    let files = vec![file("blocking.toml", blocking), file("node.toml", node)];
    submit(manager, name, config::Payload::Batch(files));
    running(manager)
}

/// A rollback past the room of the configuration activates, and an operator still cannot bring a
/// grant back with one, from `blocking.toml` or from `node.toml`. An admin can. An operator takes
/// a rollback that gives nothing.
/// Break: the judge of the grants refuses the room, and a refusal gives nothing.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_rollback_past_the_room_gives_no_grant() {
    let long = format!("{PLAIN}refresh_hours = 6\n");
    for (case, old, new, is_grant) in [
        ("private", [HOUSE, ""], [PLAIN, ""], true),
        ("proxied", [PLAIN, PROXY], [PLAIN, ""], true),
        ("nothing", [long.as_str(), ""], [PLAIN, ""], false),
    ] {
        for role in [Role::Operator, Role::Admin] {
            let (_dir, state, manager, token) = crate::testing::served_as(role);
            let router = crate::testing::router(state, crate::Door::Api);
            let old = both(&manager, "old", old);
            let new = both(&manager, "new", new);
            config::set_room_for_tests(&manager, u64::MAX, 1);
            let answer = roll_back(&router, old, &token).await;
            if is_grant && role == Role::Operator {
                refused(&answer, "`house`");
                assert_eq!(running(&manager), new, "{case}");
                assert_eq!(text(&manager).as_deref(), Some(PLAIN), "{case}");
            } else {
                assert_eq!(answer.status, StatusCode::OK, "{case}: {}", answer.body);
                assert_eq!(running(&manager), new + 1, "{case}");
            }
        }
    }
}

/// The state of the row of the revision after `before`, in the ledger of `dir`.
#[cfg(debug_assertions)]
fn row_after(dir: &tempfile::TempDir, before: u64) -> tadoru_core::CommandState {
    let ledger = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    let next = tadoru_core::Revision::new(before + 1);
    ledger.by_revision(next).unwrap().unwrap().state
}

/// The judge of the grants refuses a change of an operator and the save passes it. The save asks
/// for the grants itself: 403, a row that says `failed`, and nothing runs, for a hand edit and for
/// a rollback.
/// Break: the save does not ask, which answers 200.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_grant_that_only_the_save_finds_is_refused() {
    let (dir, state, manager, token) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    let marked = both(&manager, "marked", [HOUSE, ""]);
    let before = both(&manager, "plain", [PLAIN, ""]);
    for (place, case) in [(0, "edit"), (1, "rollback")] {
        config::refuse_dry_judge_for_tests(&manager);
        let answer = match case {
            "edit" => call(&router, put(HOUSE, Some(&token), false)).await,
            _ => roll_back(&router, marked, &token).await,
        };
        assert_eq!(
            answer.status,
            StatusCode::FORBIDDEN,
            "{case}: {}",
            answer.body
        );
        assert_eq!(answer.json()["type"], "/problems/not-permitted", "{case}");
        assert_eq!(text(&manager).as_deref(), Some(PLAIN), "{case}");
        assert_eq!(
            row_after(&dir, before + place),
            tadoru_core::CommandState::Failed,
            "{case}"
        );
    }
}

/// A rollback of an operator that does not judge is a 422 with its reason, its row says `failed`,
/// and the same request with its key is `409 already-refused`. Nothing changes.
/// Break: the judge of the grants answers with the refusal, so no row keeps it.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_rollback_that_does_not_judge_is_recorded() {
    let (dir, state, manager, token) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    replaced(&manager, PLAIN);
    let before = running(&manager);
    let back = || {
        let path = "/api/revisions/999/rollback";
        let mut request = ask("POST", path, "text/plain", "", Some(&token), false);
        let key = axum::http::HeaderValue::from_static("back-999");
        request.headers_mut().insert("idempotency-key", key);
        request
    };
    let answer = call(&router, back()).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert_eq!(answer.json()["type"], "/problems/invalid-configuration");
    assert!(answer.body.contains("999"), "{}", answer.body);
    assert_eq!(row_after(&dir, before), tadoru_core::CommandState::Failed);
    let again = call(&router, back()).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    assert_eq!(again.json()["type"], "/problems/already-refused");
    assert_eq!(running(&manager), before);
    assert_eq!(text(&manager).as_deref(), Some(PLAIN));
}
