//! The tests of `POST /api/zones/{id}/convert`, through the real router, on a configuration root
//! and a state root of a test. Each reads what landed back from the read of the zone and from the
//! revision that runs.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use crate::zones::tests::{call, four_zones_as, get};

/// A static stub `lab` of `lab.example`, turned on, without the rebind check.
const LAB: &str =
    "name = \"lab.example\"\nkind = \"stub\"\nenabled = true\nrebind_protection = false\n";
/// The servers of `lab`.
const LAB_SERVERS: &str =
    "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n";
/// A learned stub `corp` of `corp.example`, without the rebind check.
const CORP: &str = "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n\
                    rebind_protection = false\n";

/// A request with the token of the test server, as JSON, with these headers.
pub(super) fn send(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

/// The convert of zone `id` with `body` and these headers, its status and its body as JSON.
pub(super) async fn convert(
    router: &axum::Router,
    id: &str,
    body: &serde_json::Value,
    headers: &[(&str, &str)],
) -> (StatusCode, serde_json::Value) {
    let path = format!("/api/zones/{id}/convert");
    let (status, _, answer) = call(router, send("POST", &path, headers, &body.to_string())).await;
    let answer = serde_json::from_str(&answer).unwrap_or(serde_json::Value::String(answer));
    (status, answer)
}

/// A server of an operator with the four zones of [`four_zones_as`], and the stubs `lab` and
/// `corp`.
pub(super) fn with_stubs() -> (
    tempfile::TempDir,
    axum::Router,
    std::sync::Arc<config::ConfigManager>,
) {
    let (dir, router, manager) = four_zones_as(Role::Operator);
    add_stubs(&manager);
    (dir, router, manager)
}

/// The stubs `lab` and `corp`, in one revision.
pub(crate) fn add_stubs(manager: &config::ConfigManager) {
    let file = |path: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(path),
        content: content.to_owned(),
    };
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("two-stubs").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    file("zones/lab/zone.toml", LAB),
                    file("zones/lab/records.zone", LAB_SERVERS),
                    file("zones/corp/zone.toml", CORP),
                ]),
            },
            UnixSeconds::new(260),
        )
        .unwrap();
}

/// The revision that runs.
pub(super) fn running(manager: &config::ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

/// The read of zone `id`: its status and its row.
async fn read(router: &axum::Router, id: &str) -> (StatusCode, serde_json::Value) {
    let (status, _, body) = call(router, get(&format!("/api/zones/{id}"))).await;
    let row = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
    (status, row)
}

/// The keys of a list of an answer, as text.
fn keys(answer: &serde_json::Value, list: &str) -> Vec<String> {
    answer[list]
        .as_array()
        .unwrap_or_else(|| panic!("{list} of {answer}"))
        .iter()
        .map(|key| key.as_str().unwrap().to_owned())
        .collect()
}

/// The body of a primary of the name server `ns1.example.net`, outside every zone of the tests.
pub(super) fn primary() -> serde_json::Value {
    serde_json::json!({"kind": "primary", "name_server": "ns1.example.net"})
}

/// The body of a learned stub of `192.0.2.53`.
pub(super) fn learned() -> serde_json::Value {
    serde_json::json!({"kind": "stub", "primaries": ["192.0.2.53"]})
}

/// The body of a static stub of `apex`, whose one server `ns` inside the zone is at `192.0.2.9`.
pub(super) fn static_of(apex: &str) -> serde_json::Value {
    serde_json::json!({"kind": "stub", "servers": [{"name": format!("ns.{apex}"), "addresses": ["192.0.2.9"]}]})
}

/// `body` with the new id `to`.
pub(super) fn moved(mut body: serde_json::Value, to: &str) -> serde_json::Value {
    body["id"] = serde_json::Value::from(to);
    body
}

/// Each of the six pairs lands at its id in one revision, and answers the id, the keys that went
/// over and those that were dropped, in the order of the old file. The read then gives the new kind
/// and source. Break: an answer that takes its lists from anywhere but the record, such as empty
/// lists, fails each pair that drops or carries a key.
#[tokio::test]
async fn each_pair_converts_at_its_id_with_its_lists() {
    for (id, body, kind, source, carried, dropped) in [
        (
            "off-zone",
            static_of("off.test"),
            "stub",
            Some("static"),
            vec!["enabled"],
            vec![],
        ),
        (
            "dynamic-zone",
            learned(),
            "stub",
            Some("learned"),
            vec![],
            vec!["query_from", "update"],
        ),
        (
            "lab",
            primary(),
            "primary",
            None,
            vec!["enabled"],
            vec!["rebind_protection"],
        ),
        (
            "corp",
            primary(),
            "primary",
            None,
            vec![],
            vec!["primaries", "rebind_protection"],
        ),
        (
            "lab",
            learned(),
            "stub",
            Some("learned"),
            vec!["enabled", "rebind_protection"],
            vec![],
        ),
        (
            "corp",
            static_of("corp.example"),
            "stub",
            Some("static"),
            vec!["rebind_protection"],
            vec!["primaries"],
        ),
    ] {
        let (_dir, router, manager) = with_stubs();
        let before = running(&manager);
        let (status, answer) = convert(&router, id, &body, &[]).await;
        assert_eq!(status, StatusCode::OK, "{id} {body}: {answer}");
        assert_eq!(answer["revision"], before + 1, "{id} {body}");
        assert_eq!(answer["zone"], id, "{id} {body}");
        assert!(
            answer["command"]
                .as_str()
                .is_some_and(|command| command.starts_with("api:")),
            "{answer}"
        );
        assert_eq!(keys(&answer, "carried"), carried, "{id} {body}");
        assert_eq!(keys(&answer, "dropped"), dropped, "{id} {body}");
        let (status, row) = read(&router, id).await;
        assert_eq!(status, StatusCode::OK, "{id}: {row}");
        assert_eq!(row["kind"], kind, "{id}: {row}");
        assert_eq!(row["stub"]["source"].as_str(), source, "{id} {body}: {row}");
    }
}

/// A new id moves the zone in the same revision: the new id serves, the old one is gone, and the
/// answer names the new id. An id equal to the id of the path names no move, and no zone holds it
/// for the check of a new id. Break: the check of a new id that a zone holds, without its skip of
/// the id of the path, refuses the second request with `zone-exists`.
#[tokio::test]
async fn a_new_id_moves_the_zone_and_the_same_id_stays() {
    let (_dir, router, manager) = with_stubs();
    let (status, answer) = convert(
        &router,
        "dynamic-zone",
        &moved(learned(), "dynamic-two"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["zone"], "dynamic-two");
    assert_eq!(read(&router, "dynamic-zone").await.0, StatusCode::NOT_FOUND);
    let (status, row) = read(&router, "dynamic-two").await;
    assert_eq!(status, StatusCode::OK, "{row}");
    assert_eq!(row["name"], "dynamic.test.", "the apex stays: {row}");
    assert_eq!(row["stub"]["source"], "learned", "{row}");

    let before = running(&manager);
    let (status, answer) = convert(&router, "off-zone", &moved(learned(), "off-zone"), &[]).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["zone"], "off-zone");
    assert_eq!(answer["revision"], before + 1);
    assert_eq!(read(&router, "off-zone").await.1["kind"], "stub");
}

/// One refusal: the zone, the body, the status, the type, the `setting` and words of `detail`.
type Refusal = (
    &'static str,
    serde_json::Value,
    StatusCode,
    &'static str,
    Option<&'static str>,
    &'static str,
);

/// Each refusal that the route or the applier decides has its status, its type and its `setting`,
/// and writes nothing: no zone, each key of another kind, each empty list, both lists and neither,
/// each bound, each name that does not read, an id that is not an id, the same kind with and
/// without a new id, a frozen primary, a new id that a zone or a stub holds, a configuration that
/// does not take the new zone, the defaults with no name server, and the keys that the body does
/// not know. Too many addresses are `invalid-zone` here, with `setting` `addresses`, where
/// `POST /api/zones` answers `new-zone`. Break: the convert answering the words of
/// `POST /api/zones` with no `setting` fails each `invalid-zone`.
#[tokio::test]
async fn each_refusal_has_its_type_and_setting_and_writes_nothing() {
    let (_dir, router, manager) = with_stubs();
    let invalid = StatusCode::UNPROCESSABLE_ENTITY;
    let list =
        |count: usize| -> Vec<String> { (0..count).map(|n| format!("10.0.0.{n}")).collect() };
    let servers: Vec<serde_json::Value> = (0..9)
        .map(|n| serde_json::json!({"name": format!("ns{n}.corp.example")}))
        .collect();
    let cases: Vec<Refusal> = vec![
        (
            "no-such",
            learned(),
            StatusCode::NOT_FOUND,
            "not-found",
            None,
            "no zone no-such",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "primary", "primaries": ["10.0.0.1"]}),
            invalid,
            "invalid-zone",
            Some("primaries"),
            "the keys of a stub",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "primary", "servers": []}),
            invalid,
            "invalid-zone",
            Some("servers"),
            "the keys of a stub",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"], "name_server": "ns.x"}),
            invalid,
            "invalid-zone",
            Some("name_server"),
            "the keys of a primary",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"], "addresses": []}),
            invalid,
            "invalid-zone",
            Some("addresses"),
            "the keys of a primary",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"], "serial": "date"}),
            invalid,
            "invalid-zone",
            Some("serial"),
            "a stub moves no serial",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "primaries": []}),
            invalid,
            "invalid-zone",
            Some("primaries"),
            "its primaries hold no address",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "servers": []}),
            invalid,
            "invalid-zone",
            Some("servers"),
            "its servers hold no server",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"], "servers": [{"name": "a.example"}]}),
            invalid,
            "invalid-zone",
            Some("primaries"),
            "both primaries and servers",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub"}),
            invalid,
            "invalid-zone",
            Some("kind"),
            "no primaries and no servers",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "primaries": list(9)}),
            invalid,
            "invalid-zone",
            Some("primaries"),
            "it names 9 primaries, and a stub holds 8",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "servers": servers}),
            invalid,
            "invalid-zone",
            Some("servers"),
            "it names 9 servers, and a stub holds 8",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "servers": [{"name": "ns0.corp.example", "addresses": list(9)}]}),
            invalid,
            "invalid-zone",
            Some("servers"),
            "has 9 addresses, and a server of a stub has 8",
        ),
        (
            "lab",
            serde_json::json!({"kind": "primary", "name_server": "ns1.example.net", "addresses": list(17)}),
            invalid,
            "invalid-zone",
            Some("addresses"),
            "the request gives 17 addresses for the name server, and 16 is the most",
        ),
        (
            "lab",
            serde_json::json!({"kind": "primary", "name_server": "ns..example"}),
            invalid,
            "invalid-zone",
            Some("name_server"),
            "the name server \"ns..example\" is not a domain name",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "servers": [{"name": "dc1..corp"}]}),
            invalid,
            "invalid-zone",
            Some("servers"),
            "the server \"dc1..corp\" is not a domain name",
        ),
        (
            "static-zone",
            moved(learned(), "Bad_Id"),
            invalid,
            "invalid-zone",
            Some("id"),
            "\"Bad_Id\" is not the id of a zone",
        ),
        (
            "static-zone",
            primary(),
            invalid,
            "same-kind",
            Some("kind"),
            "zone static-zone is a primary already",
        ),
        (
            "static-zone",
            moved(primary(), "static-two"),
            invalid,
            "same-kind",
            Some("kind"),
            "a move to a new id alone is no convert",
        ),
        (
            "lab",
            static_of("lab.example"),
            invalid,
            "same-kind",
            Some("kind"),
            "zone lab is a static stub already",
        ),
        (
            "corp",
            learned(),
            invalid,
            "same-kind",
            Some("kind"),
            "zone corp is a learned stub already",
        ),
        (
            "frozen-zone",
            learned(),
            StatusCode::CONFLICT,
            "zone-frozen",
            None,
            "thaw it first with tadoru zone thaw frozen-zone, then convert it",
        ),
        (
            "static-zone",
            moved(learned(), "dynamic-zone"),
            StatusCode::CONFLICT,
            "zone-exists",
            Some("id"),
            "zone dynamic-zone exists",
        ),
        (
            "static-zone",
            moved(learned(), "lab"),
            StatusCode::CONFLICT,
            "zone-exists",
            Some("id"),
            "zone lab exists",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "primaries": ["tls://10.0.0.53"]}),
            invalid,
            "invalid-configuration",
            Some("primaries[0]"),
            "",
        ),
        (
            "lab",
            serde_json::json!({"kind": "primary"}),
            invalid,
            "new-zone",
            None,
            "the zone has no name server",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"], "name": "x.example"}),
            invalid,
            "unreadable-body",
            None,
            "unknown field `name`",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"], "dnssec": "validate"}),
            invalid,
            "unreadable-body",
            None,
            "unknown field `dnssec`",
        ),
        (
            "static-zone",
            serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"], "rebind_protection": true}),
            invalid,
            "unreadable-body",
            None,
            "unknown field `rebind_protection`",
        ),
    ];
    let before = running(&manager);
    for (id, body, status, kind, setting, words) in cases {
        let (answered, answer) = convert(&router, id, &body, &[]).await;
        assert_eq!(answered, status, "{id} {body}: {answer}");
        assert_eq!(
            answer["type"],
            format!("/problems/{kind}"),
            "{id} {body}: {answer}"
        );
        assert_eq!(answer["setting"].as_str(), setting, "{id} {body}: {answer}");
        let detail = answer["detail"].as_str().unwrap();
        assert!(detail.contains(words), "{id} {body}: {detail}");
        assert!(
            !detail.contains("thaw") || kind == "zone-frozen",
            "{detail}"
        );
        assert_eq!(running(&manager), before, "{id} {body}");
    }
}

/// The trace of a journal decides under the lock: a stub over a journal file at its id is refused
/// with `zone-journal` and the way out of a new id, and passes with a new id. A new id over a
/// journal file is refused with the way out of another id. A look that fails names that failure
/// and no other id. Break: a route that passes the trace to nobody, so the stub lands at its id.
#[tokio::test]
async fn a_trace_of_a_journal_is_in_the_way_of_its_id() {
    let (_dir, router, manager) = with_stubs();
    let zones = manager.roots().state.path.join("zones");
    let journal = |id: &str| {
        std::fs::create_dir_all(zones.join(id)).unwrap();
        std::fs::write(
            zones.join(id).join("updates.jnl"),
            b"a journal of a primary",
        )
        .unwrap();
    };
    journal("lab");
    let before = running(&manager);
    let (status, answer) = convert(&router, "lab", &primary(), &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-journal", "{answer}");
    assert_eq!(answer["setting"], "id", "{answer}");
    assert!(
        answer["detail"].as_str().unwrap().contains("Name a new id"),
        "{answer}"
    );
    assert_eq!(running(&manager), before);

    journal("taken");
    let (status, answer) = convert(&router, "static-zone", &moved(learned(), "taken"), &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-journal", "{answer}");
    assert!(
        answer["detail"]
            .as_str()
            .unwrap()
            .contains("Choose another id"),
        "{answer}"
    );

    // The directory of the journal of `corp` is a file, so the look at its journal cannot be made.
    std::fs::write(zones.join("corp"), b"a file where the directory goes").unwrap();
    let (status, answer) = convert(&router, "corp", &primary(), &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-journal", "{answer}");
    let detail = answer["detail"].as_str().unwrap();
    assert!(detail.contains("Try again"), "{detail}");
    assert!(
        !detail.contains("new id") && !detail.contains("another id"),
        "{detail}"
    );
    assert_eq!(running(&manager), before);

    let (status, answer) = convert(&router, "lab", &moved(primary(), "lab-two"), &[]).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["zone"], "lab-two");
    assert_eq!(read(&router, "lab-two").await.1["kind"], "primary");
}

/// A keyed convert sent again answers its first answer, the lists of its record and the id that
/// it moved to included, though the old id holds no zone now. A keyed refusal sent again is
/// `already-refused` with the words of the first answer, and its failed row says what it was.
/// Break: a repeat answered by the write path alone, with no lists, fails the first part.
#[tokio::test]
async fn a_keyed_repeat_answers_the_first_answer() {
    let (_dir, router, manager) = with_stubs();
    let key = [("idempotency-key", "convert-one")];
    let body = moved(learned(), "dynamic-two");
    let (status, first) = convert(&router, "dynamic-zone", &body, &key).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (status, again) = convert(&router, "dynamic-zone", &body, &key).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again, first);
    assert_eq!(keys(&again, "dropped"), ["query_from", "update"]);

    let key = [("idempotency-key", "convert-two")];
    let (status, refused) = convert(&router, "static-zone", &primary(), &key).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    let (status, again) = convert(&router, "static-zone", &primary(), &key).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["type"], "/problems/already-refused", "{again}");
    assert_eq!(again["detail"], refused["detail"]);
    let rows = manager.audit(UnixSeconds::new(0), 20).unwrap();
    let row = rows
        .iter()
        .find(|row| row.state == tadoru_core::CommandState::Failed)
        .unwrap();
    assert_eq!(row.summary, "convert zone static-zone into a primary");
}

/// Only a writer converts: a viewer is a 403, no credential off the socket is a 401, and the
/// socket proves an operator without one. Nothing lands for the first two.
#[tokio::test]
async fn a_convert_needs_a_writer() {
    let (_dir, viewer, manager) = four_zones_as(Role::Viewer);
    let before = running(&manager);
    let (status, answer) = convert(&viewer, "static-zone", &learned(), &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    let anonymous = Request::builder()
        .method("POST")
        .uri("/api/zones/static-zone/convert")
        .header("content-type", "application/json")
        .body(Body::from(learned().to_string()))
        .unwrap();
    let (status, _, answer) = call(&viewer, anonymous).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert_eq!(running(&manager), before);
    let mut socket = Request::builder()
        .method("POST")
        .uri("/api/zones/static-zone/convert")
        .header("content-type", "application/json")
        .body(Body::from(learned().to_string()))
        .unwrap();
    socket.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, _, answer) = call(&viewer, socket).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(running(&manager), before + 1);
}

/// An `If-Match` of a revision that no longer runs is the conflict of a stale revision, and
/// nothing lands.
#[tokio::test]
async fn a_stale_if_match_is_a_conflict() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let old = crate::entity_tag::tag_of_for_tests(&manager, running(&manager));
    add_stubs(&manager);
    let before = running(&manager);
    let (status, answer) = convert(
        &router,
        "static-zone",
        &learned(),
        &[("if-match", old.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/stale-revision", "{answer}");
    assert_eq!(running(&manager), before);
}

/// `PATCH` still refuses `name` and `kind` with `zone-key`, whose title says that `PATCH` does
/// not change the setting. For `kind` the words name the convert, and for `name` they keep the way
/// out of a new zone.
#[tokio::test]
async fn patch_names_the_convert_for_kind_alone() {
    let (_dir, router, _manager) = four_zones_as(Role::Operator);
    for (body, words) in [
        (
            r#"{"kind": "stub"}"#,
            "kind decides what zone static-zone is, so PATCH does not change it. Change the kind \
             with POST /api/zones/static-zone/convert",
        ),
        (
            r#"{"name": "other.test"}"#,
            "name decides what zone static-zone is, so it does not change here. Delete the zone \
             and make it again",
        ),
    ] {
        let (status, _, answer) =
            call(&router, send("PATCH", "/api/zones/static-zone", &[], body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(problem["type"], "/problems/zone-key");
        assert_eq!(problem["title"], "PATCH does not change this setting");
        assert_eq!(problem["detail"], words);
    }
}

/// The identity of a convert: the text of a whole body, and each part that tells two commands
/// apart. An empty list is not an absent one, an id equal to the id of the path is not an absent
/// one, and a valid and an invalid body under one key are two commands.
#[test]
fn the_identity_of_a_convert_holds_each_key() {
    let id = zone::ZoneId::new("corp").unwrap();
    let body =
        |json: serde_json::Value| -> super::ConvertZone { serde_json::from_value(json).unwrap() };
    let text = |json: serde_json::Value| match super::convert_identity(&id, &body(json)) {
        config::Payload::CreateFile { path, content } => {
            assert_eq!(path, std::path::PathBuf::from("zones"));
            content
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(
        text(
            serde_json::json!({"kind": "stub", "servers": [{"name": "ns.example", "addresses": ["10.0.0.1"]}],
                                "id": "corp-2"})
        ),
        "tadoru convert zone, form 1\nzone 4 corp\nkind stub\nno name_server\nno addresses\n\
         no primaries\nservers 1\nserver 10 ns.example\nserver_addresses 1\n\
         server_address 8 10.0.0.1\nno serial\nid 6 corp-2\n"
    );
    assert_eq!(
        text(
            serde_json::json!({"kind": "primary", "name_server": "ns.example", "addresses": ["fd00::1"],
                                "serial": "unixtime"})
        ),
        "tadoru convert zone, form 1\nzone 4 corp\nkind primary\nname_server 10 ns.example\n\
         addresses 1\naddress 7 fd00::1\nno primaries\nno servers\nserial 8 unixtime\nno id\n"
    );
    let distinct = [
        serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"]}),
        serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"], "servers": []}),
        serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"], "addresses": []}),
        serde_json::json!({"kind": "stub", "primaries": ["10.0.0.1"], "id": "corp"}),
        serde_json::json!({"kind": "stub", "primaries": ["10.0.0.2"]}),
        serde_json::json!({"kind": "primary", "primaries": ["10.0.0.1"]}),
    ];
    let texts: std::collections::BTreeSet<String> = distinct.iter().cloned().map(text).collect();
    assert_eq!(texts.len(), distinct.len(), "{texts:?}");
}

/// Write `damage`, an SQL value, as the record of the revision that runs, so that the record is
/// not there or does not read.
#[cfg(debug_assertions)]
pub(crate) fn damage_the_running_record(manager: &config::ConfigManager, damage: &str) {
    let ledger = state::state_file::testing::control(&manager.roots().state.path).unwrap();
    ledger
        .lock_for_tests()
        .execute(
            &format!("UPDATE commands SET generation = {damage} WHERE revision = ?1"),
            [i64::try_from(running(manager)).unwrap()],
        )
        .unwrap();
}

/// Put in place a view of `snapshot` at the revision that runs, as a view that does not hold what
/// the running files hold, so a request passes the check of the route and meets the applier.
#[cfg(debug_assertions)]
pub(crate) fn view_at_running(
    manager: &config::ConfigManager,
    view: &config::command::view::ZoneView,
) {
    let snapshot = settings::Snapshot {
        revision: tadoru_core::Revision::new(running(manager)),
        ..(*view.snapshot).clone()
    };
    config::publish_view_for_tests(
        manager,
        config::command::view::ZoneView::for_tests(
            std::sync::Arc::new(snapshot),
            view.zones().cloned().map_err(Clone::clone),
            None,
        ),
    );
}

/// The applier decides last: a zone that the view holds and the running files do not is the 404
/// of no zone, and a new id that the running files hold and the view does not is `zone-exists`
/// with `setting` `id`, each in the words of the route. Break: the refinement of the convert
/// dropped, so the applier answers `file-missing` and `file-exists`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_applier_refuses_in_the_words_of_the_route() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let view = manager.zones().zone_view().unwrap();
    add_stubs(&manager);
    view_at_running(&manager, &view);
    let (status, answer) = convert(&router, "static-zone", &moved(learned(), "lab"), &[]).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-exists", "{answer}");
    assert_eq!(answer["setting"], "id", "{answer}");
    assert!(
        answer["detail"]
            .as_str()
            .unwrap()
            .starts_with("zone lab exists"),
        "{answer}"
    );

    let view = manager.zones().zone_view().unwrap();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("gone").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    config::Payload::DeleteFile {
                        path: "zones/static-zone/zone.toml".into(),
                    },
                    config::Payload::DeleteFile {
                        path: "zones/static-zone/records.zone".into(),
                    },
                ]),
            },
            UnixSeconds::new(270),
        )
        .unwrap();
    view_at_running(&manager, &view);
    let (status, answer) = convert(&router, "static-zone", &learned(), &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    assert_eq!(answer["type"], "/problems/not-found", "{answer}");
    assert_eq!(answer["detail"], "no zone static-zone", "{answer}");
}

/// A record of the running revision that is not there, or that does not decode, is the refusal
/// of a configuration that does not read, as the applier gives it, with the way out of a rollback
/// and no thaw, and not the 500 of a store. With a key it is recorded, so the same key again is
/// `already-refused`. Nothing lands. Break: the 500 `storage` of a deletion, which a key does not
/// record.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_record_that_does_not_read_is_refused_and_recorded() {
    for (damage, words) in [("NULL", "has none"), ("x'00'", "does not read")] {
        let (_dir, router, manager) = with_stubs();
        let before = running(&manager);
        damage_the_running_record(&manager, damage);
        // The record is read right after the check of no zone, so a body that names no zone this
        // server can make meets it first.
        let invalid = serde_json::json!({"kind": "primary", "primaries": ["10.0.0.1"]});
        let (status, first) = convert(&router, "lab", &invalid, &[]).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{damage}: {first}"
        );
        assert_eq!(first["type"], "/problems/invalid-configuration", "{first}");
        assert!(
            first["file"]
                .as_str()
                .unwrap()
                .ends_with("config/zones/lab"),
            "{first}"
        );
        let key = [("idempotency-key", "damaged")];
        let (status, answer) = convert(&router, "lab", &primary(), &key).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{damage}: {answer}"
        );
        assert_eq!(
            answer["type"], "/problems/invalid-configuration",
            "{answer}"
        );
        assert_eq!(answer["setting"], "zones", "{answer}");
        let detail = answer["detail"].as_str().unwrap();
        assert!(
            detail.contains(&format!("the record of the running revision {words}"))
                && detail.contains("Roll back to a revision that verifies"),
            "{damage}: {detail}"
        );
        assert!(!detail.contains("thaw"), "{detail}");
        let (status, again) = convert(&router, "lab", &primary(), &key).await;
        assert_eq!(status, StatusCode::CONFLICT, "{damage}: {again}");
        assert_eq!(again["type"], "/problems/already-refused", "{again}");
        assert_eq!(again["detail"], answer["detail"]);
        assert_eq!(running(&manager), before);
    }
}

/// Clears the hold of a held write path when the test ends, on a failure too.
struct Release(std::sync::Arc<crate::testing::Hold>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0
            .held
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Run the runtime until `ready` holds, a bounded number of times. The clock is paused and a
/// blocking task stops it from moving by itself, so this waits on the fact and not on time.
async fn until(ready: impl Fn() -> bool) {
    for _ in 0..2000 {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(ready(), "the state never came");
}

/// The zone whose read of the lists waits at [`LISTS_GATE`]. No other test converts a zone of this
/// id, so no other read waits there.
pub(super) const GATED: &str = "gated";

/// Held by a test, the read of the lists of a convert of zone [`GATED`] waits for it, so the test
/// moves the clock while the read waits. The ledger runs with a log ahead of its writes, so no
/// other connection can keep a read of it waiting.
static LISTS_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// How many reads of the lists wait at [`LISTS_GATE`].
static LISTS_WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Wait for [`LISTS_GATE`], counted in [`LISTS_WAITING`] while it waits.
pub(super) fn lists_gate() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::atomic::Ordering::SeqCst;
    LISTS_WAITING.fetch_add(1, SeqCst);
    let gate = LISTS_GATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    LISTS_WAITING.fetch_sub(1, SeqCst);
    gate
}

/// A convert that settles a moment before the deadline of the write still answers with its lists:
/// their read from the record has a budget of its own, which starts when the change settled. The
/// write path is held until 50 milliseconds before its deadline, and the read of the lists then
/// waits while the clock moves 100 milliseconds. Break: the read bounded by the deadline of the
/// write, which passes while the read waits, so the answer is the 500 that names the revision and
/// the command.
#[tokio::test(start_paused = true)]
// The guard of the gate is held across the waits on purpose: the read of the lists waits on a
// blocking thread, and the test drops the guard before that read can end.
#[allow(clippy::await_holding_lock)]
async fn a_convert_that_settles_near_its_deadline_answers_its_lists() {
    use std::sync::atomic::Ordering::SeqCst;
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    let (_dir, state, manager, _token, _writer) =
        crate::testing::served_holding(Role::Operator, std::sync::Arc::clone(&hold));
    let router = crate::testing::router(state, crate::Door::Socket);
    let _release = Release(std::sync::Arc::clone(&hold));
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("one-zone").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
authority: tadoru_core::rights::Authority::Server,
acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    config::Payload::CreateFile {
                        path: "zones/gated/zone.toml".into(),
                        content: "name = \"home.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\"]\n".into(),
                    },
                    config::Payload::CreateFile {
                        path: "zones/gated/records.zone".into(),
                        content: "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                                  ns IN A 192.0.2.1\n"
                            .into(),
                    },
                ]),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    let entered = hold.entered.load(SeqCst);
    let gate = LISTS_GATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    hold.held.store(true, SeqCst);
    let asking = {
        let router = router.clone();
        tokio::spawn(async move { convert(&router, GATED, &learned(), &[]).await })
    };
    until(|| hold.entered.load(SeqCst) > entered).await;
    tokio::time::advance(crate::WRITE_TIMEOUT - std::time::Duration::from_millis(50)).await;
    hold.held.store(false, SeqCst);
    until(|| LISTS_WAITING.load(SeqCst) > 0).await;
    tokio::time::advance(std::time::Duration::from_millis(100)).await;
    drop(gate);
    until(|| asking.is_finished()).await;
    let (status, answer) = asking.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(keys(&answer, "dropped"), ["query_from"]);
}

/// A convert lands and answers 200 with its lists, also where the warnings of the revision that
/// runs pass the 64 KiB that the convert reads back of the answer of the write path
/// ([`exposed`]). So does its keyed repeat. Break: let the answer that the convert reads back list the warnings, which answers 500
/// "the convert landed, and its answer does not say its revision".
#[tokio::test]
async fn a_convert_answers_its_lists_past_a_large_list_of_warnings() {
    let (_dir, router, manager) = with_stubs();
    exposed(&manager);

    let key = [("idempotency-key", "convert-large")];
    let body = moved(learned(), "dynamic-two");
    let (status, first) = convert(&router, "dynamic-zone", &body, &key).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(keys(&first, "dropped"), ["query_from", "update"]);
    assert!(first.get("warnings").is_none(), "{first}");
    let (status, again) = convert(&router, "dynamic-zone", &body, &key).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again, first);
}

/// Give the node of `manager` three global listeners and 64 private ranges of `allow_recursion`:
/// 192 exposures, a list of warnings past the 64 KiB that a convert reads back of the answer of
/// the write path. It asserts that size, so a test that calls it holds its own premise.
pub(super) fn exposed(manager: &config::ConfigManager) {
    let ranges: Vec<String> = (0..64).map(|at| format!("\"10.{at}.0.0/16\"")).collect();
    let set = |setting: &str, value: String| config::Payload::Set {
        path: std::path::PathBuf::from("node.toml"),
        setting: setting.to_owned(),
        value,
    };
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("exposed").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    set(
                        "listen",
                        String::from("[\"1.2.3.4:53\", \"1.2.3.5:53\", \"1.2.3.6:53\"]"),
                    ),
                    set("allow_recursion", format!("[{}]", ranges.join(", "))),
                ]),
            },
            UnixSeconds::new(270),
        )
        .unwrap();
    let live = manager.live().expect("a live pointer");
    let listed = serde_json::to_vec(&live.warnings()).unwrap().len();
    assert!(listed > 64 * 1024, "the premise: {listed} bytes");
}
