//! The audit through the router: who reads which row, the pages and their cursor, and one row with its
//! values.

use axum::http::{Method, StatusCode};
use serde_json::Value;
use state::{ActAction, Grants, NewAct};
use tadoru_core::rights::{Level, Section};
use tadoru_core::{Acting, UnixSeconds};

use super::zone_tests::{limited_with, send};
use super::*;
use crate::ApiState;

struct Served {
    _dir: tempfile::TempDir,
    state: ApiState,
    manager: std::sync::Arc<config::ConfigManager>,
    admin: String,
    router: axum::Router,
}

fn served() -> Served {
    let (dir, state, manager, admin) = crate::testing::served();
    let router = crate::testing::router(state.clone(), Door::Api);
    Served {
        _dir: dir,
        state,
        manager,
        admin,
        router,
    }
}

fn olga() -> Acting {
    let client = "2001:db8::7".parse().unwrap();
    Acting::session("olga-id", "olga", "olga-session", Some(client))
}

impl Served {
    fn change(&self, name: &str, at: i64, path: &str, content: &str, new: bool) -> u64 {
        let (path, content) = (path.into(), content.into());
        let command = config::Command {
            id: config::CommandId::new(name).unwrap(),
            origin: config::ChangeOrigin::Api {
                user: String::from("olga"),
            },
            authority: config::Authority::Socket,
            acting: olga(),
            revision: None,
            payload: match new {
                true => config::Payload::CreateFile { path, content },
                false => config::Payload::ReplaceFile { path, content },
            },
        };
        let made = self.manager.submit(command, UnixSeconds::new(at)).unwrap();
        made.revision.value()
    }

    fn act(&self, action: ActAction, at: i64, object: &str) {
        let by = olga();
        let act = NewAct {
            action,
            object: Some(object),
            detail: None,
            by: &by,
            now: UnixSeconds::new(at),
        };
        let id = self.manager.acts().begin(&act).unwrap().unwrap();
        let ended = self.manager.acts().end(id, Ok(None), UnixSeconds::new(at));
        ended.unwrap();
    }

    async fn ask(&self, token: &str, path: &str) -> (StatusCode, Value, String) {
        let (status, _, body) = send(&self.router, token, (&Method::GET, path), &[], "").await;
        (status, serde_json::from_str(&body).unwrap(), body)
    }

    async fn read(&self, token: &str, path: &str) -> (Value, String) {
        let (status, answer, body) = self.ask(token, path).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        (answer, body)
    }
}

fn view(sections: &[Section]) -> Grants {
    let sections = sections.iter().chain(&[Section::History]);
    Grants::new(sections.map(|section| (*section, Level::View)), []).unwrap()
}

/// The ledger and the action of each row.
fn rows(answer: &Value) -> Vec<(&str, &str)> {
    let rows = answer["rows"].as_array().unwrap().iter();
    rows.map(|row| {
        (
            row["ledger"].as_str().unwrap(),
            row["action"].as_str().unwrap(),
        )
    })
    .collect()
}

/// An admin reads the five ledgers as one list, with who did each thing and from where. An account that
/// can view the history alone gets none of the accounts, of the sessions and of the acts, and no address.
/// Break: leave a ledger out, or give a row with fewer fields where it must not be there.
#[tokio::test]
async fn an_admin_reads_all_and_a_limited_account_what_it_can_view() {
    let served = served();
    served.change("one", 1_000, "server.toml", "max_retries = 7\n", false);
    served.act(ActAction::CacheFlush, 2_000, "all");
    let (viewer, account) = limited_with(&served.state, &view(&[]));
    let guessed = served
        .state
        .auth
        .login_guessed(&account, 9, UnixSeconds::new(2_000));
    assert!(guessed.unwrap());
    let (answer, body) = served.read(&served.admin, "/api/audit?limit=1000").await;
    let all = rows(&answer);
    for one in [
        ("acts", "cache-flush"),
        ("configuration", "change"),
        ("accounts", "create"),
        ("sessions", "login-guessed"),
    ] {
        assert!(all.contains(&one), "{one:?}: {body}");
    }
    assert!(answer.get("next").is_none(), "{body}");
    let flush = answer["rows"].as_array().unwrap().iter();
    let flush = flush
        .clone()
        .find(|row| row["action"] == "cache-flush")
        .unwrap();
    assert_eq!(flush["actor"], "olga-id");
    assert_eq!(flush["credential"], "olga-session");
    assert_eq!(
        (&flush["client"], &flush["how"]),
        (&"2001:db8::7".into(), &"session".into())
    );
    assert_eq!(flush["outcome"], "done");

    let (answer, body) = served.read(&viewer, "/api/audit?limit=1000").await;
    assert!(
        rows(&answer)
            .iter()
            .all(|(ledger, _)| *ledger == "configuration"),
        "{body}"
    );
    for word in ["olga", "2001:db8::7", "cache-flush", "max_retries"] {
        assert!(!body.contains(word), "{word}: {body}");
    }
    for ledger in ["accounts", "sessions"] {
        let (status, ..) = served
            .ask(&viewer, &format!("/api/audit?ledger={ledger}"))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, ..) = served.ask(&viewer, &format!("/api/audit/{ledger}/1")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

/// The answers of a limited account are the same whether a hidden row is there or not: the list, each
/// filter, and one row by its name. Break: run a filter before the row is made for the caller.
#[tokio::test]
async fn a_hidden_row_answers_as_one_that_is_not_there() {
    let (with, without) = (served(), served());
    with.act(ActAction::TsigAdd, 2_000, "hidden-key");
    let shown = view(&[Section::Zones]);
    let (reader, _) = limited_with(&with.state, &shown);
    let (other, _) = limited_with(&without.state, &shown);
    let (admin, _) = with.read(&with.admin, "/api/audit?object=hidden-key").await;
    let name = admin["rows"][0]["row"].as_str().unwrap();
    for path in [
        String::from("/api/audit?ledger=acts"),
        String::from("/api/audit?object=hidden-key"),
        String::from("/api/audit?action=tsig-add"),
        String::from("/api/audit?actor=olga-id"),
        String::from("/api/audit?from=1999&to=2001"),
        format!("/api/audit/acts/{name}"),
    ] {
        let seen = with.ask(&reader, &path).await;
        assert_eq!(seen, without.ask(&other, &path).await, "{path}");
    }
    let (status, ..) = with
        .ask(&with.admin, &format!("/api/audit/acts/{name}"))
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// The pages of the list give each row once, and a filter gives its rows alone. Break: take the place of
/// the last row that was read.
#[tokio::test]
async fn the_pages_go_to_the_end() {
    let served = served();
    for at in 0..7 {
        served.act(ActAction::CacheFlush, 3_000 - at, "all");
        served.act(ActAction::ListRefresh, 3_000 + at, "ads");
    }
    let (whole, _) = served.read(&served.admin, "/api/audit?limit=1000").await;
    let mut found = Vec::new();
    let mut path = String::from("/api/audit?limit=3");
    loop {
        let (page, _) = served.read(&served.admin, &path).await;
        let rows = page["rows"].as_array().unwrap();
        assert!(rows.len() <= 3);
        found.extend(rows.clone());
        let Some(next) = page["next"].as_str() else {
            break;
        };
        path = format!("/api/audit?limit=3&before={next}");
    }
    assert_eq!(Value::from(found), whole["rows"]);

    let of = |filter: &str| format!("/api/audit?limit=1000&{filter}");
    for (filter, count) in [
        ("action=cache-flush", 7),
        ("object=ads", 7),
        ("actor=olga", 14),
        ("actor=olga-id", 14),
        ("actor=olg", 0),
        ("ledger=acts&from=3001&to=3002", 2),
    ] {
        let (page, body) = served.read(&served.admin, &of(filter)).await;
        assert_eq!(rows(&page).len(), count, "{filter}: {body}");
    }
}

/// A cursor holds for one run of the server, one set of filters and one account with its rights. A
/// parameter that does not read is a 400. Break: take a cursor with no look at what it was made for.
#[tokio::test]
async fn a_cursor_of_another_request_is_refused() {
    let served = served();
    for at in 0..3 {
        served.act(ActAction::CacheFlush, 3_000 + at, "all");
    }
    let (page, _) = served.read(&served.admin, "/api/audit?limit=1").await;
    let next = page["next"].as_str().unwrap();
    served
        .read(&served.admin, &format!("/api/audit?before={next}"))
        .await;
    let (reader, _) = limited_with(&served.state, &view(&[Section::Cache]));
    let mut parts: Vec<&str> = next.split('.').collect();
    parts[1] = "0000000000000001";
    let old = parts.join(".");
    for (token, query, kind) in [
        (&served.admin, format!("before={old}"), "cursor-old"),
        (
            &served.admin,
            format!("before={next}&action=login"),
            "cursor-other",
        ),
        (
            &served.admin,
            format!("before={next}&machines=true"),
            "cursor-other",
        ),
        (&reader, format!("before={next}"), "cursor-other"),
        (&served.admin, String::from("before=7"), "bad-request"),
        (&served.admin, String::from("limit=0"), "bad-request"),
        (&served.admin, String::from("limit=1001"), "bad-request"),
        (&served.admin, String::from("ledger=none"), "bad-request"),
        (&served.admin, String::from("machines=1"), "bad-request"),
        (&served.admin, String::from("from=now"), "bad-request"),
        (&served.admin, String::from("actr=olga"), "bad-request"),
    ] {
        let (status, answer, body) = served.ask(token, &format!("/api/audit?{query}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(answer["type"], format!("/problems/{kind}"), "{query}");
    }
}

/// One change with its values: all for an admin, the files that a limited account can view for that
/// account, and a zone that it cannot view by no name. Break: give the values of the ledger as they are.
#[tokio::test]
async fn the_values_are_those_that_the_caller_can_view() {
    let served = served();
    let zone = "name = \"mine.test\"\nkind = \"primary\"\n";
    let records = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                   ns IN A 192.0.2.1\n";
    let files = [
        ("zones/mine/zone.toml", zone),
        ("zones/mine/records.zone", records),
    ];
    let command = config::Command {
        id: config::CommandId::new("both").unwrap(),
        origin: config::ChangeOrigin::Api {
            user: String::from("olga"),
        },
        authority: config::Authority::Socket,
        acting: olga(),
        revision: None,
        payload: config::Payload::Batch(
            files
                .into_iter()
                .map(|(path, content)| config::Payload::CreateFile {
                    path: path.into(),
                    content: content.into(),
                })
                .chain([config::Payload::ReplaceFile {
                    path: "server.toml".into(),
                    content: String::from("max_retries = 7\n"),
                }])
                .collect(),
        ),
    };
    let made = served
        .manager
        .submit(command, UnixSeconds::new(1_000))
        .unwrap();
    let path = format!("/api/audit/configuration/r{}", made.revision.value());
    let names = |answer: &Value| -> Vec<String> {
        let files = answer["values"]["files"].as_array().unwrap().iter();
        files
            .map(|file| file["file"].as_str().unwrap().to_owned())
            .collect()
    };
    let (answer, body) = served.read(&served.admin, &path).await;
    assert_eq!(
        names(&answer),
        [
            "server.toml",
            "zones/mine/records.zone",
            "zones/mine/zone.toml"
        ],
        "{body}"
    );
    assert_eq!(
        answer["values"]["files"][0]["values"]["settings"][0]["value"]["after"],
        7
    );

    let (reader, _) = limited_with(&served.state, &view(&[Section::Resolver]));
    let (answer, body) = served.read(&reader, &path).await;
    assert_eq!(names(&answer), ["server.toml"], "{body}");
    assert_eq!(answer["hidden"], true);
    assert_eq!(answer["changed"]["files"].as_array().unwrap().len(), 1);
    assert!(answer.get("command").is_none(), "{body}");
    assert!(!body.contains("mine") && !body.contains("olga"), "{body}");
    // The id of the command finds the row, and not for an account that some of it is hidden from.
    let by_id = "/api/audit/configuration/both";
    let (status, ..) = served.ask(&reader, by_id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (answer, _) = served.read(&served.admin, by_id).await;
    assert_eq!(
        (&answer["command"], &answer["revision"]),
        (&"both".into(), &made.revision.value().into())
    );
    assert_eq!(answer["changed"]["files"].as_array().unwrap().len(), 3);

    for missing in [
        "configuration/r999",
        "configuration/none",
        "acts/999",
        "acts/x",
        "acts/-1",
    ] {
        let (status, ..) = served
            .ask(&served.admin, &format!("/api/audit/{missing}"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    }
    let (status, ..) = served.ask(&served.admin, "/api/audit/none/1").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// The socket with no credentials reads each ledger, as its users can open the state file. A request on
/// the socket with the token of an account is that account. Break: take each request of the socket as the
/// socket.
#[tokio::test]
async fn the_socket_reads_all_and_an_account_on_it_what_it_can_view() {
    let served = served();
    served.act(ActAction::CacheFlush, 2_000, "all");
    let socket = crate::testing::router(served.state.clone(), Door::Socket);
    let (viewer, _) = limited_with(&served.state, &view(&[]));
    for (token, path, expected) in [
        (None, "/api/audit?ledger=accounts", StatusCode::OK),
        (None, "/api/audit?ledger=acts", StatusCode::OK),
        (
            Some(&viewer),
            "/api/audit?ledger=accounts",
            StatusCode::FORBIDDEN,
        ),
        (Some(&viewer), "/api/audit?ledger=acts", StatusCode::OK),
    ] {
        let mut ask = axum::http::Request::builder().uri(path);
        if let Some(token) = token {
            ask = ask.header("authorization", format!("Bearer {token}"));
        }
        let mut ask = ask.body(axum::body::Body::empty()).unwrap();
        ask.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let answer = tower::ServiceExt::oneshot(socket.clone(), ask)
            .await
            .unwrap();
        assert_eq!(answer.status(), expected, "{path}, {}", token.is_some());
        if expected != StatusCode::OK {
            continue;
        }
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(rows(&body).is_empty(), token.is_some(), "{path}: {body}");
    }
}

/// An account that views the whole of a revision, and not each part of the configuration, gets the id of its
/// command where the history gives it, for the origin `api` alone, and finds the row by that id alone.
/// Break: go by `hidden`.
#[tokio::test]
async fn the_id_of_a_command_is_given_as_the_history_gives_it() {
    let served = served();
    let origins = [
        config::ChangeOrigin::Api {
            user: String::from("olga"),
        },
        config::ChangeOrigin::Filesystem,
    ];
    for (count, origin) in origins.into_iter().enumerate() {
        let command = config::Command {
            id: config::CommandId::new(format!("id-{count}")).unwrap(),
            authority: match origin {
                config::ChangeOrigin::Filesystem => config::Authority::Server,
                _ => config::Authority::Socket,
            },
            origin,
            acting: olga(),
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: "server.toml".into(),
                content: format!("max_retries = {}\n", 6 + count),
            },
        };
        served
            .manager
            .submit(command, UnixSeconds::new(1_000))
            .unwrap();
    }
    let (reader, _) = limited_with(&served.state, &view(&[Section::Resolver]));
    let (history, _) = served.read(&reader, "/api/revisions").await;
    let (audit, body) = served.read(&reader, "/api/audit").await;
    for (count, id, status) in [
        (1, "hidden", StatusCode::NOT_FOUND),
        (2, "id-0", StatusCode::OK),
    ] {
        let (row, old) = (&audit["rows"][count - 1], &history[count - 1]);
        assert_eq!(row["revision"], old["revision"], "{body}");
        assert!(row.get("hidden").is_none(), "{body}");
        assert_eq!(old["command"], id);
        assert_eq!(row["command"].as_str().unwrap_or("hidden"), id);
        let path = format!("/api/audit/configuration/id-{}", 2 - count);
        assert_eq!(served.ask(&reader, &path).await.0, status, "{path}");
    }
}

/// Each override of the signing is a row for who can view the zones, with who asked and how it ended, and
/// one with no known end says so. One row has what its person saw. For an account that views the history
/// alone it is as if there was none, and an address stays for an admin.
/// Breaks: give the rows to each account. Give an `unknown` one as failed, or as `started`. Leave out
/// what the person saw.
#[tokio::test]
async fn the_overrides_of_the_signing_are_in_the_audit() {
    use state::{NewOverride, OverrideEnd, OverrideWay};
    let (served, without) = (served(), served());
    let ledger = state::ControlStore::open(&served.manager.roots().state.path).unwrap();
    let ends = [
        ("ends", Some(OverrideEnd::Applied("the hold ended"))),
        ("fails", Some(OverrideEnd::Failed("no disk"))),
        ("lost", Some(OverrideEnd::Unknown)),
        ("open", None),
    ];
    for (at, (name, end)) in (1_u8..).zip(ends) {
        let new = NewOverride {
            audit: [at; 16],
            command: &config::CommandId::new(name).unwrap(),
            apex: b"\x01a\x04test\0",
            asked: OverrideWay::Serve,
            actor: "olga-id",
            by: &olga(),
            shown: "a.test. is held",
            said: "the risk",
        };
        let now = UnixSeconds::new(1_000 + i64::from(at));
        ledger.record_override(&new, now).unwrap();
        if let Some(end) = end {
            ledger.end_override(&new, end, now).unwrap();
        }
    }
    let (zones, _) = limited_with(&served.state, &view(&[Section::Zones]));
    let list = "/api/audit?ledger=overrides&object=a.test.&action=serve";
    for token in [&served.admin, &zones] {
        let (answer, body) = served.read(token, list).await;
        let rows = answer["rows"].as_array().unwrap().iter();
        let ends: Vec<[&str; 4]> = rows
            .map(|row| {
                ["row", "outcome", "detail", "problem"].map(|key| row[key].as_str().unwrap_or(""))
            })
            .collect();
        let expected = [
            ["open", "started", "", ""],
            ["lost", "unknown", "", ""],
            ["fails", "failed", "", "no disk"],
            ["ends", "done", "the hold ended", ""],
        ];
        assert_eq!(ends, expected, "{body}");
        let is_admin = token == &served.admin;
        assert_eq!(body.contains("2001:db8::7"), is_admin, "{body}");
        let (row, body) = served.read(token, "/api/audit/overrides/ends").await;
        assert_eq!(
            (&row["shown"], &row["said"]),
            (&"a.test. is held".into(), &"the risk".into())
        );
        assert_eq!(
            (&row["actor_name"], &row["how"]),
            (&"olga".into(), &"session".into())
        );
        assert_eq!(body.contains("olga-session"), is_admin, "{body}");
    }
    let (reader, _) = limited_with(&served.state, &view(&[]));
    let (other, _) = limited_with(&without.state, &view(&[]));
    for path in [list, "/api/audit?limit=1", "/api/audit/overrides/ends"] {
        let seen = served.ask(&reader, path).await;
        assert_eq!(seen, without.ask(&other, path).await, "{path}");
    }
    let (status, ..) = served.ask(&served.admin, "/api/audit/overrides/none").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
