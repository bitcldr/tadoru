//! `primary_pins` and `primary_client_certificate` of a secondary through the routes: the read of
//! a zone, `POST /api/zones`, `PATCH /api/zones/{id}` and its check, and the refusals of a value
//! of transfers over TLS of a wrong shape, which repeat no part of it in an answer, a row of the
//! ledger, the health report or a log line. Each refusal is beside its control.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::{Revision, Role, UnixSeconds};

use super::tests::{patch, post, send};
use crate::zone_secondary::tests::{Served, served_with};
use crate::zones::tests::{call, get};

/// A pin of the tests, in padded standard base64 of 32 octets.
pub(super) fn pin(fill: u8) -> String {
    dns_proto::KeyPin::new([fill; 32]).to_string()
}

/// The `zone.toml` of `corp`: a secondary over TLS with two pins, not in their order of octets,
/// and the client identity shown.
fn tls_meta() -> String {
    format!(
        "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.53\"]\n\
         primary_pins = [\"{}\", \"{}\"]\nprimary_client_certificate = true\n",
        pin(2),
        pin(1)
    )
}

/// A secondary over plain DNS.
const PLAIN: &str =
    "name = \"plain.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.54\"]\n";

/// A secondary catalog zone with `[member]` and one profile.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"192.0.2.55\"]\nmember_names = [\"partner.example\"]\n\
                       [member]\nmin_refresh = 900\n[[group]]\nname = \"slow\"\n";

/// A server whose caller is an operator, with `corp`, `plain` and `catalog`.
pub(super) fn served() -> Served {
    served_with(
        Role::Operator,
        &[
            ("corp", tls_meta().as_str()),
            ("plain", PLAIN),
            ("catalog", CATALOG),
        ],
    )
}

/// The status and the body, as JSON where it reads.
pub(super) async fn answer(router: &axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = call(router, request).await;
    let value = serde_json::from_str(&body).unwrap_or(Value::String(body));
    (status, value)
}

/// The revision that runs, and the rows of the ledger.
pub(super) fn mark(served: &Served) -> (Revision, usize) {
    let current = served.manager.generations().current().unwrap().unwrap();
    (
        current,
        served
            .manager
            .audit(UnixSeconds::new(0), 10_000)
            .unwrap()
            .len(),
    )
}

/// The `zone.toml` of the zone `id` in the config root, where it is there.
fn meta_of(served: &Served, id: &str) -> Option<String> {
    let path = served
        .manager
        .roots()
        .config
        .path
        .join("zones")
        .join(id)
        .join("zone.toml");
    std::fs::read_to_string(path).ok()
}

/// A check of the zone `id`.
fn check(id: &str, body: &str) -> Request<Body> {
    send(
        "POST",
        &format!("/api/zones/{id}/check"),
        &[("content-type", "application/json")],
        body,
    )
}

/// A `PATCH` or a JSON check of `server.toml`.
fn server(method_path: (&str, &str), body: &str) -> Request<Body> {
    send(
        method_path.0,
        method_path.1,
        &[("content-type", "application/json")],
        body,
    )
}

/// Whether `text` holds `sentinel`, as text or as the `Debug` form of its bytes.
pub(super) fn holds(text: &str, sentinel: &str) -> bool {
    let bytes = format!("{:?}", sentinel.as_bytes());
    text.contains(sentinel) || text.contains(bytes.trim_start_matches('[').trim_end_matches(']'))
}

/// No row of the ledger, no `last_failure` of the health and no line of `logs` holds `sentinel`.
pub(super) async fn nowhere(served: &Served, router: &axum::Router, logs: &str, sentinel: &str) {
    for row in served.manager.audit(UnixSeconds::new(0), 10_000).unwrap() {
        assert!(!holds(&row.summary, sentinel), "{}", row.summary);
        let problem = row.problem.unwrap_or_default();
        assert!(!holds(&problem, sentinel), "{problem}");
    }
    let (_, health) = answer(router, get("/api/health")).await;
    assert!(!holds(&health.to_string(), sentinel), "{health}");
    assert!(!holds(logs, sentinel), "{logs}");
}

/// A secondary over TLS reads its two pins in the order of the file and its flag. Control: a
/// plain secondary reads `null` and `false`. Break: the pins sorted, or the flag `false` always.
#[tokio::test]
async fn an_encrypted_secondary_reads_its_pins_and_its_flag() {
    let served = served();
    let router = served.router();
    let (status, corp) = answer(&router, get("/api/zones/corp")).await;
    assert_eq!(status, StatusCode::OK, "{corp}");
    assert_eq!(corp["secondary"]["primary_pins"], json!([pin(2), pin(1)]));
    assert_eq!(corp["secondary"]["primary_client_certificate"], json!(true));
    let (_, plain) = answer(&router, get("/api/zones/plain")).await;
    assert_eq!(plain["secondary"]["primary_pins"], Value::Null);
    assert!(
        plain["secondary"]
            .as_object()
            .unwrap()
            .contains_key("primary_pins")
    );
    assert_eq!(
        plain["secondary"]["primary_client_certificate"],
        json!(false)
    );
}

/// Where the `zone.toml` of the revision does not read, both fields still read, from the
/// encrypted primaries of the revision. Break: the fields read from the file of the zone.
#[tokio::test]
async fn the_pins_read_where_the_zone_file_does_not() {
    let served = served();
    let view = served.manager.zones().zone_view().unwrap();
    let mut snapshot = (*view.snapshot).clone();
    // A revision that the store holds no record of, so the file of the zone does not read.
    snapshot.revision = Revision::new(9_999);
    config::publish_view_for_tests(
        &served.manager,
        config::command::view::ZoneView::for_tests(
            std::sync::Arc::new(snapshot),
            Ok(view.zones().unwrap().clone()),
            Some(&view),
        ),
    );
    let (status, corp) = answer(&served.router(), get("/api/zones/corp")).await;
    assert_eq!(status, StatusCode::OK, "{corp}");
    assert!(corp["secondary"].get("bounds").is_none(), "{corp}");
    assert_eq!(corp["secondary"]["primary_pins"], json!([pin(2), pin(1)]));
    assert_eq!(corp["secondary"]["primary_client_certificate"], json!(true));
}

/// The read sent back spends no revision, also where a person laid the list of the same pins out
/// over several lines, whose text stays. Under a fresh key it spends one, and a replay of the key
/// none. Control: another pin moves the revision and writes the one-line form. Break: the pins written in another form, or a list of the same pins taken as a
/// change.
#[tokio::test]
async fn the_read_written_back_spends_no_revision_in_the_written_form() {
    let laid = format!(
        "name = \"laid.example\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.56\"]\n\
         primary_pins = [\n  \"{}\",\n  \"{}\",\n]\n",
        pin(2),
        pin(1)
    );
    let served = served_with(
        Role::Operator,
        &[("corp", tls_meta().as_str()), ("laid", laid.as_str())],
    );
    let router = served.router();
    let (_, corp) = answer(&router, get("/api/zones/corp")).await;
    let back = json!({
        "primary_pins": corp["secondary"]["primary_pins"],
        "primary_client_certificate": corp["secondary"]["primary_client_certificate"],
    })
    .to_string();
    let before = mark(&served).0;
    let (status, body) = answer(&router, patch("corp", &back, &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        mark(&served).0,
        before,
        "the read sent back spent a revision"
    );
    let pins = json!({"primary_pins": [pin(2), pin(1)]}).to_string();
    let (status, body) = answer(&router, patch("laid", &pins, &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        mark(&served).0,
        before,
        "the same pins laid out by hand spent a revision"
    );
    assert_eq!(meta_of(&served, "laid").unwrap(), laid);
    let other = json!({"primary_pins": [pin(3), pin(1)]}).to_string();
    let (status, body) = answer(&router, patch("laid", &other, &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(mark(&served).0, before);
    let written = meta_of(&served, "laid").unwrap();
    assert!(
        written.contains(&format!(
            "primary_pins = [\"{}\", \"{}\"]\n",
            pin(3),
            pin(1)
        )),
        "{written}"
    );
    // Under a fresh `Idempotency-Key` the read sent back spends a revision, as each save under a
    // key does, and a replay of the same key answers the first outcome and spends none.
    let keyed = [("idempotency-key", "tadoru-same-pins")];
    let unkeyed = mark(&served).0;
    let (status, body) = answer(&router, patch("corp", &back, &keyed)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let moved = mark(&served).0;
    assert_ne!(moved, unkeyed, "a fresh key spent no revision");
    let (status, again) = answer(&router, patch("corp", &back, &keyed)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["revision"], body["revision"], "{again}");
    assert_eq!(
        mark(&served).0,
        moved,
        "a replay of the key spent a revision"
    );
}

/// `POST /api/zones` writes both keys of a new secondary over TLS, `false` as `false`, and the
/// read shows them. Break: the pins left out of the file, or `false` dropped.
#[tokio::test]
async fn a_new_secondary_takes_the_pins_and_the_flag() {
    let served = served();
    let router = served.router();
    for (id, flag) in [("made-a", true), ("made-b", false)] {
        let body = json!({
            "id": id,
            "name": format!("{id}.example"),
            "kind": "secondary",
            "primaries": ["tls://192.0.2.53"],
            "primary_pins": [pin(4), pin(3)],
            "primary_client_certificate": flag,
        });
        let (status, made) = answer(&router, post(&body.to_string(), &[])).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        let meta = meta_of(&served, id).unwrap();
        assert!(
            meta.contains(&format!(
                "primary_pins = [\"{}\", \"{}\"]\n",
                pin(4),
                pin(3)
            )),
            "{meta}"
        );
        assert!(
            meta.contains(&format!("primary_client_certificate = {flag}\n")),
            "{meta}"
        );
        let (_, read) = answer(&router, get(&format!("/api/zones/{id}"))).await;
        assert_eq!(read["secondary"]["primary_pins"], json!([pin(4), pin(3)]));
        assert_eq!(read["secondary"]["primary_client_certificate"], json!(flag));
    }
}

/// Either key on each other kind is `422 invalid-zone` with the key in `setting`, and writes no
/// zone. The control is the secondary of the test above. Break: no check for one kind.
#[tokio::test]
async fn the_two_keys_on_another_kind_are_invalid_zone() {
    let served = served();
    let router = served.router();
    let kinds = [
        json!({"id": "k-primary", "name": "k-primary.example"}),
        json!({"id": "k-stub", "name": "k-stub.example", "kind": "stub", "primaries": ["192.0.2.53"]}),
        json!({"id": "k-catalog", "name": "k-catalog.example", "kind": "catalog"}),
        json!({"id": "k-root", "name": ".", "kind": "local_root"}),
        json!({"id": "k-consumer", "name": "k-consumer.example", "kind": "secondary_catalog", "primaries": ["192.0.2.53"], "member_names": ["a.example"]}),
    ];
    for kind in kinds {
        for (key, value) in [
            ("primary_pins", json!([pin(1)])),
            ("primary_client_certificate", json!(false)),
        ] {
            let mut body = kind.clone();
            body[key] = value;
            let (status, refused) = answer(&router, post(&body.to_string(), &[])).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{body}: {refused}"
            );
            assert_eq!(
                refused["type"],
                json!("/problems/invalid-zone"),
                "{refused}"
            );
            assert_eq!(refused["setting"], json!(key), "{refused}");
            // The body names a setting of transfers over TLS, so the words are fixed.
            assert_eq!(
                refused["detail"],
                json!(crate::pin_shape::RAW_WORDS),
                "{refused}"
            );
            assert_eq!(meta_of(&served, kind["id"].as_str().unwrap()), None);
        }
    }
}

/// A bad list of pins is refused at its place on `POST /api/zones` and on `PATCH`: a pin that does
/// not read at `[1]`, an empty list, a pin twice at `[1]`, nine pins, and pins with plain
/// primaries. Control: the same list with good pins. Break: no check of a pin twice, or the place
/// without its index.
#[tokio::test]
async fn a_bad_list_of_pins_is_refused_at_its_place() {
    let served = served();
    let router = served.router();
    let nine: Vec<String> = (1..=9).map(pin).collect();
    for (pins, place) in [
        (json!([pin(1), "nope"]), "primary_pins[1]"),
        (json!([]), "primary_pins"),
        (json!([pin(1), pin(1)]), "primary_pins[1]"),
        (json!(nine), "primary_pins"),
    ] {
        let body = json!({"id": "bad", "name": "bad.example", "kind": "secondary", "primaries": ["tls://192.0.2.53"], "primary_pins": pins});
        let (status, refused) = answer(&router, post(&body.to_string(), &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(refused["setting"], json!(place), "{pins}: {refused}");
        let (status, refused) = answer(
            &router,
            patch("corp", &json!({"primary_pins": pins}).to_string(), &[]),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(refused["setting"], json!(place), "{pins}: {refused}");
    }
    let (status, refused) = answer(
        &router,
        patch("plain", &json!({"primary_pins": [pin(1)]}).to_string(), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["setting"], json!("primary_pins"), "{refused}");
    let body = json!({"id": "plain-pins", "name": "plain-pins.example", "kind": "secondary", "primaries": ["192.0.2.53"], "primary_pins": [pin(1)]});
    let (status, refused) = answer(&router, post(&body.to_string(), &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["setting"], json!("primary_pins"), "{refused}");
    let (status, body) = answer(
        &router,
        patch(
            "corp",
            &json!({"primary_pins": [pin(5), pin(6)]}).to_string(),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A pin of the text of a sentinel is refused at its place on `POST /api/zones`, on `PATCH`, on the
/// check, and in `client_certificate` of a rule, and no answer, row of the ledger, health report
/// or log line holds the sentinel. Break: `{text:?}` back in the words of a pin, or the value of
/// `primary_pins` in the summary of a row.
#[tokio::test]
async fn a_pin_that_does_not_read_is_not_repeated() {
    const S: &str = "tadoru-sentinel-pin-7f3a";
    let served = served();
    let router = served.router();
    let (logs, _logging) = crate::testing::capture();
    let new = json!({"id": "sent", "name": "sent.example", "kind": "secondary", "primaries": ["tls://192.0.2.53"], "primary_pins": [S]});
    let pins = json!({"primary_pins": [S]}).to_string();
    let rule = json!({"transfer.allow": [{"client_certificate": [S]}]}).to_string();
    for (request, place) in [
        (post(&new.to_string(), &[]), "primary_pins[0]"),
        (patch("corp", &pins, &[]), "primary_pins[0]"),
        (check("corp", &pins), "primary_pins[0]"),
        (
            patch("corp", &rule, &[]),
            "transfer.allow[0].client_certificate[0]",
        ),
    ] {
        let (status, refused) = answer(&router, request).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(refused["setting"], json!(place), "{refused}");
        assert!(!holds(&refused.to_string(), S), "{refused}");
    }
    let rows = served.manager.audit(UnixSeconds::new(0), 10_000).unwrap();
    assert!(
        rows.iter().filter(|row| row.problem.is_some()).count() >= 2,
        "{rows:?}"
    );
    nowhere(&served, &router, &logs.text(), S).await;
}

/// A sentinel in each wrong shape of a setting of transfers over TLS, on each route that takes
/// one, is refused `422 invalid-configuration` at its canonical place before any record: no
/// revision, no row, and the sentinel in no answer, row, health or log. The keys in other
/// spellings are refused the same. Controls: `client_certificate` sent as `null` in a rule writes
/// no key, and the server read sent back spends no revision. Break: no walk in
/// `settings_payload`, serde reading the fields of `NewZone`, the key matched as text, the named
/// list settings walked alone, or `null` refused.
#[tokio::test]
async fn a_wrong_shape_is_refused_with_fixed_words() {
    const S: &str = "tadoru-sentinel-shape-5c1e";
    let served = served();
    let router = served.router();
    let (logs, _logging) = crate::testing::capture();
    let zone_cases = [
        (json!({"primary_pins": S}), "primary_pins"),
        (json!({"primary_pins": [1, S]}), "primary_pins[0]"),
        (json!({"'primary_pins'": [S, 1]}), "primary_pins[1]"),
        (
            json!({"primary_client_certificate": S}),
            "primary_client_certificate",
        ),
        (
            json!({"\"primary_client_certificate\"": S}),
            "primary_client_certificate",
        ),
        (json!({"transfer.allow": S}), "transfer.allow"),
        (json!({"'transfer'.allow": [S]}), "transfer.allow[0]"),
        (
            json!({"transfer.allow": [{"client_certificate": S}]}),
            "transfer.allow[0].client_certificate",
        ),
    ];
    let catalog_cases = [
        (
            json!({"member": {"transfer": {"allow": [{"client_certificate": S}]}}}),
            "member.transfer.allow[0].client_certificate",
        ),
        (
            json!({"group": [{"name": "slow", "transfer": {"allow": [{"client_certificate": S}]}}]}),
            "group[0].transfer.allow[0].client_certificate",
        ),
        (json!({"member": {"transfer": S}}), "member.transfer"),
    ];
    let server_cases = [
        (json!({"zones.transfer.allow": S}), "zones.transfer.allow"),
        (
            json!({"zones.transfer.allow": [{"client_certificate": S}]}),
            "zones.transfer.allow[0].client_certificate",
        ),
    ];
    let before = mark(&served);
    let mut requests: Vec<(Request<Body>, String)> = Vec::new();
    for (body, place) in zone_cases {
        requests.push((patch("corp", &body.to_string(), &[]), place.to_owned()));
        requests.push((check("corp", &body.to_string()), place.to_owned()));
    }
    for (body, place) in catalog_cases {
        requests.push((patch("catalog", &body.to_string(), &[]), place.to_owned()));
        requests.push((check("catalog", &body.to_string()), place.to_owned()));
    }
    for (body, place) in server_cases {
        requests.push((
            server(("PATCH", "/api/server"), &body.to_string()),
            place.to_owned(),
        ));
        requests.push((
            server(("POST", "/api/server/check"), &body.to_string()),
            place.to_owned(),
        ));
    }
    for (key, value, place) in [
        ("primary_pins", json!(S), "primary_pins"),
        ("primary_pins", json!([S, 1]), "primary_pins[1]"),
        (
            "primary_client_certificate",
            json!(S),
            "primary_client_certificate",
        ),
    ] {
        let mut body = json!({"id": "shape", "name": "shape.example", "kind": "secondary", "primaries": ["tls://192.0.2.53"]});
        body[key] = value;
        requests.push((post(&body.to_string(), &[]), place.to_owned()));
    }
    for (request, place) in requests {
        let (status, refused) = answer(&router, request).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{place}: {refused}"
        );
        assert_eq!(
            refused["type"],
            json!("/problems/invalid-configuration"),
            "{refused}"
        );
        assert_eq!(refused["setting"], json!(place), "{refused}");
        assert!(!holds(&refused.to_string(), S), "{refused}");
    }
    assert_eq!(
        mark(&served),
        before,
        "a wrong shape spent a revision or a row"
    );
    nowhere(&served, &router, &logs.text(), S).await;
    // `null` is an omission: a rule of the server with `client_certificate` sent as `null` writes
    // no key, and the read of the server sent back spends no revision.
    let rules =
        json!({"zones.transfer.allow": [{"from": ["10.0.0.0/8"], "client_certificate": null}]});
    let (status, body) = answer(
        &router,
        server(("PATCH", "/api/server"), &rules.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text =
        std::fs::read_to_string(served.manager.roots().config.path.join("server.toml")).unwrap();
    let written: toml::Table = toml::from_str(&text).unwrap();
    assert_eq!(
        written["zones"]["transfer"]["allow"][0]
            .as_table()
            .map(|rule| rule.len()),
        Some(1),
        "{text}"
    );
    let (status, body) = answer(
        &router,
        server(("POST", "/api/server/check"), &rules.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The order of the walk and the refusals that repeat a member, on `PATCH /api/server`, its JSON
/// check, `PATCH /api/zones/{id}` and its check. (i) A wrong shape beside a member named twice is
/// the 422 of the walk. (ii) A key of a rule named twice, also in a copy that the parse drops, is
/// 400 with fixed words. (iii) A key of a rule whose value the body cannot carry is 400 at the
/// place of the entry alone. (iv) A key of a rule with a value that the body carries is 422 at the
/// rule. No answer, row, health or log holds a sentinel. Controls: a member twice in `forward`
/// keeps its name, and `transfer` of `zone.toml` and `zones.transfer` keep the status and the type
/// of their refusal. Break: the walk after the check of a member twice (i fails), the words of
/// today for a member twice (ii fails), or the place of `tables_as_toml` with the key (iii fails).
#[tokio::test]
async fn the_refusals_that_repeat_a_member_have_fixed_words() {
    const D: &str = "tadoru-sentinel-dup-2b7d";
    const K: &str = "tadoru-sentinel-key-9a4f";
    let served = served();
    let router = served.router();
    let (logs, _logging) = crate::testing::capture();
    let server_routes = [("PATCH", "/api/server"), ("POST", "/api/server/check")];
    let zone_request = |method: &str, body: &str| match method {
        "PATCH" => patch("corp", body, &[]),
        _ => check("corp", body),
    };
    let catalog_request = |method: &str, body: &str| match method {
        "PATCH" => patch("catalog", body, &[]),
        _ => check("catalog", body),
    };
    let mut cases: Vec<(Request<Body>, u16, Option<&str>)> = Vec::new();
    for route in server_routes {
        let method = route.0;
        cases.push((
            server(
                route,
                &format!(r#"{{"zones.transfer.allow": "{K}", "x": 1, "x": 2}}"#),
            ),
            422,
            Some("zones.transfer.allow"),
        ));
        cases.push((
            server(
                route,
                &format!(r#"{{"zones.transfer.allow": [{{"{D}": 1, "{D}": 2}}]}}"#),
            ),
            400,
            None,
        ));
        cases.push((
            server(
                route,
                &format!(r#"{{"zones.transfer.allow": [{{"{K}": {{"a": 1}}}}]}}"#),
            ),
            400,
            None,
        ));
        cases.push((
            server(
                route,
                &format!(r#"{{"zones.transfer.allow": [{{"{K}": [null]}}]}}"#),
            ),
            400,
            None,
        ));
        cases.push((
            server(
                route,
                &format!(r#"{{"zones.transfer.allow": [{{"{K}": 1}}]}}"#),
            ),
            422,
            Some("zones.transfer.allow[0]"),
        ));
        cases.push((
            zone_request(
                method,
                &format!(r#"{{"transfer.allow": [{{"{K}": {{"a": 1}}}}]}}"#),
            ),
            400,
            None,
        ));
        cases.push((
            catalog_request(
                method,
                &format!(r#"{{"member": {{"transfer": "{K}", "x": 1, "x": 2}}}}"#),
            ),
            422,
            Some("member.transfer"),
        ));
        cases.push((
            catalog_request(
                method,
                &format!(r#"{{"member": {{"transfer": {{"allow": [{{"{D}": 1, "{D}": 2}}]}}}}}}"#),
            ),
            400,
            None,
        ));
        cases.push((
            catalog_request(
                method,
                &format!(
                    r#"{{"group": [{{"name": "slow", "transfer": {{"allow": [{{"{D}": 1, "{D}": 2}}]}}}}]}}"#
                ),
            ),
            400,
            None,
        ));
    }
    let before = mark(&served).0;
    for (request, status, setting) in cases {
        let (got, refused) = answer(&router, request).await;
        assert_eq!(got.as_u16(), status, "{refused}");
        assert_eq!(refused["setting"].as_str(), setting, "{refused}");
        assert!(
            !holds(&refused.to_string(), D) && !holds(&refused.to_string(), K),
            "{refused}"
        );
    }
    assert_eq!(mark(&served).0, before);
    let logs = logs.text();
    nowhere(&served, &router, &logs, D).await;
    nowhere(&served, &router, &logs, K).await;
    // The scope: a member twice outside the settings of transfers keeps its name.
    let forward = r#"{"forward": [{"tadoru-control-x": 1, "tadoru-control-x": 2}]}"#;
    let (status, refused) = answer(&router, server(("PATCH", "/api/server"), forward)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("tadoru-control-x"),
        "{refused}"
    );
    // A table that holds a list of tables keeps the status and the type of its refusal.
    for (request, kind) in [
        (
            patch("corp", r#"{"transfer": {"allow": []}}"#, &[]),
            "/problems/bad-request",
        ),
        (
            server(
                ("PATCH", "/api/server"),
                r#"{"zones.transfer": {"allow": []}}"#,
            ),
            "/problems/bad-request",
        ),
    ] {
        let (status, refused) = answer(&router, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["type"], json!(kind), "{refused}");
        assert_eq!(
            refused["detail"],
            json!(crate::pin_shape::RAW_WORDS),
            "{refused}"
        );
    }
}

/// A pin of text that would close the string and add a key is refused at its place, and no
/// `zone.toml` is written. Control: good pins write a file that names `kind = "secondary"` once.
/// Break: the line built with `format!` of the raw text.
#[tokio::test]
async fn a_pin_cannot_add_a_key_to_the_file() {
    let served = served();
    let router = served.router();
    let body = json!({"id": "inject", "name": "inject.example", "kind": "secondary", "primaries": ["tls://192.0.2.53"], "primary_pins": ["a\"\nkind = \"primary"]});
    let (status, refused) = answer(&router, post(&body.to_string(), &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["setting"], json!("primary_pins[0]"), "{refused}");
    assert_eq!(meta_of(&served, "inject"), None);
    let body = json!({"id": "inject", "name": "inject.example", "kind": "secondary", "primaries": ["tls://192.0.2.53"], "primary_pins": [pin(7)]});
    let (status, made) = answer(&router, post(&body.to_string(), &[])).await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let meta = meta_of(&served, "inject").unwrap();
    assert_eq!(meta.matches("kind = ").count(), 1, "{meta}");
    assert!(meta.contains("kind = \"secondary\""), "{meta}");
}

/// Under one `Idempotency-Key`, a body with pins after one without, the same pins in another order,
/// and `false` after `true`, are each another command: a conflict. The same body twice gets its
/// first answer. Break: the pins or the flag left out of form 7.
#[tokio::test]
async fn the_identity_of_a_new_zone_counts_the_two_keys() {
    let served = served();
    let router = served.router();
    let body = |pins: Value, flag: Option<bool>| {
        let mut body = json!({"id": "keyed", "name": "keyed.example", "kind": "secondary", "primaries": ["tls://192.0.2.53"]});
        if !pins.is_null() {
            body["primary_pins"] = pins;
        }
        if let Some(flag) = flag {
            body["primary_client_certificate"] = json!(flag);
        }
        body.to_string()
    };
    let pairs = [
        (body(Value::Null, None), body(json!([pin(1), pin(2)]), None)),
        (
            body(json!([pin(1), pin(2)]), None),
            body(json!([pin(2), pin(1)]), None),
        ),
        (body(Value::Null, None), body(Value::Null, Some(true))),
        (
            body(Value::Null, Some(false)),
            body(Value::Null, Some(true)),
        ),
    ];
    for (at, (first, second)) in pairs.iter().enumerate() {
        let key = format!("tadoru-key-{at}");
        let keyed = [("idempotency-key", key.as_str())];
        let (status, made) = answer(&router, post(first, &keyed)).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        let (again_status, again) = answer(&router, post(first, &keyed)).await;
        assert_eq!((again_status, &again), (status, &made));
        let (status, refused) = answer(&router, post(second, &keyed)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{at}: {refused}");
        let (status, gone) = answer(&router, send("DELETE", "/api/zones/keyed", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{gone}");
    }
}

/// A table of form 7: two bodies that differ in a pin, the order of the pins or the flag give two
/// texts. `null` and a key left out give one text, the text of before. Break: as above.
#[test]
fn form_seven_tells_each_body_apart() {
    let text = |pins: Option<Value>, flag: Option<Value>| -> String {
        let asked = super::NewZone {
            id: String::from("corp"),
            name: String::from("corp.example"),
            kind: super::NewZoneKind::Secondary,
            primaries: Some(vec![String::from("tls://192.0.2.53")]),
            primary_pins: pins,
            primary_client_certificate: flag,
            ..super::NewZone::default()
        };
        match super::new_zone_identity(&asked) {
            config::Payload::CreateFile { content, .. } => content,
            other => panic!("{other:?}"),
        }
    };
    let before = text(None, None);
    assert!(before.starts_with("tadoru new zone, form 3\n"), "{before}");
    let mut seen = std::collections::BTreeSet::new();
    for a in 0..5u8 {
        for b in 0..5u8 {
            seen.insert(text(Some(json!([pin(a), pin(b)])), None));
        }
    }
    assert_eq!(seen.len(), 25, "each pair and order is its own text");
    for flag in [true, false] {
        assert!(seen.insert(text(None, Some(json!(flag)))));
        assert!(seen.insert(text(Some(json!([pin(1)])), Some(json!(flag)))));
    }
    assert!(!seen.contains(&before));
    let seven = text(Some(json!([pin(1)])), Some(json!(false)));
    assert!(seven.starts_with("tadoru new zone, form 7\n"), "{seven}");
    assert!(
        seven.ends_with(&format!(
            "no serial\nno zonemd\nno member_names\nno max_members\nno member_of\nno \
             member_label\nno member_groups\nprimary_pins 1\nprimary_pin 44 {}\n\
             primary_client_certificate false\n",
            pin(1)
        )),
        "{seven}"
    );
}

/// `PATCH /api/zones/{id}` takes the keys one revision at a time, `null` takes each out, `false` on
/// plain primaries is refused, and `primaries` and `primary_pins` together are one revision.
#[tokio::test]
async fn the_patch_takes_the_three_keys_of_a_secondary() {
    let served = served();
    let router = served.router();
    let step = |body: Value| patch("plain", &body.to_string(), &[]);
    let (status, body) = answer(&router, step(json!({"primary_client_certificate": false}))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    // Each change is one command, and so one row and one revision.
    for body in [
        json!({"primaries": ["tls://192.0.2.54"], "primary_pins": [pin(1)]}),
        json!({"primary_client_certificate": true}),
    ] {
        let before = mark(&served);
        let (status, applied) = answer(&router, step(body)).await;
        assert_eq!(status, StatusCode::OK, "{applied}");
        let after = mark(&served);
        assert_eq!((after.0 > before.0, after.1), (true, before.1 + 1));
    }
    let (_, read) = answer(&router, get("/api/zones/plain")).await;
    assert_eq!(read["secondary"]["primary_pins"], json!([pin(1)]));
    assert_eq!(read["secondary"]["primary_client_certificate"], json!(true));
    let (status, body) = answer(&router, step(json!({"primary_client_certificate": null}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        !meta_of(&served, "plain")
            .unwrap()
            .contains("primary_client_certificate")
    );
}

/// The OpenAPI document requires both fields of the read, `primary_pins` nullable, and gives both
/// keys of `NewZone` as optional, an array of strings and a boolean. Break: `primary_pins` skipped
/// where it is `null`, or the schema of `NewZone` a free value.
#[test]
fn the_document_names_the_two_keys() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    let row = &schemas["SecondaryRow"];
    let required = row["required"].as_array().unwrap();
    for key in ["primary_pins", "primary_client_certificate"] {
        assert!(required.contains(&json!(key)), "{row}");
    }
    assert_eq!(
        row["properties"]["primary_client_certificate"]["type"],
        json!("boolean")
    );
    assert!(
        row["properties"]["primary_pins"]
            .to_string()
            .contains("null"),
        "{row}"
    );
    let new = &schemas["NewZone"];
    assert!(
        !new["required"]
            .as_array()
            .unwrap()
            .contains(&json!("primary_pins"))
    );
    assert!(
        new["properties"]["primary_pins"]
            .to_string()
            .contains("\"string\""),
        "{new}"
    );
    assert!(
        new["properties"]["primary_client_certificate"]
            .to_string()
            .contains("boolean"),
        "{new}"
    );
}

/// A whole `server.toml` sent as text with a wrong shape of a rule is refused with the fixed words
/// of the decoder, its failed row names the file alone, and neither the row nor the health holds
/// the sentinel. The text form of the check gives the same answer, with no row. So do an entry of
/// `from` and a name of `key` of a rule that the rule cannot hold. Control: the same file with good
/// pins. Break: no fixed words in `unparsable`, or the words of the reader of client lists.
#[tokio::test]
async fn a_whole_file_and_the_text_check_record_no_xot_text() {
    const S: &str = "tadoru-sentinel-t49";
    let served = served();
    let router = served.router();
    let text = |pins: &str| format!("[[zones.transfer.allow]]\nclient_certificate = {pins}\n");
    let wrong = text(&format!("\"{S}\""));
    let plain = [("content-type", "text/plain; charset=utf-8")];
    let rows = mark(&served).1;
    let (status, checked) =
        answer(&router, send("POST", "/api/server/check", &plain, &wrong)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{checked}");
    assert_eq!(mark(&served).1, rows, "the check recorded a row");
    let (status, refused) = answer(&router, send("PUT", "/api/server", &plain, &wrong)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    for answer in [&checked, &refused] {
        assert_eq!(
            answer["detail"],
            json!(settings::xot_input::WORDS),
            "{answer}"
        );
        assert_eq!(
            answer["setting"],
            json!("zones.transfer.allow[0].client_certificate")
        );
    }
    let row = served.manager.last_failure().unwrap().unwrap();
    assert_eq!(row.summary, "replace server.toml");
    nowhere(&served, &router, "", S).await;
    // An entry of `from` that is no network and a name of `key` that does not read, each refused
    // at its place, with no part of it in the answer, the row or the health.
    for (rule, place) in [
        (
            format!("from = [\"{S}\"]"),
            "zones.transfer.allow[0].from[0]",
        ),
        (
            format!("key = [\"{S}..x\"]"),
            "zones.transfer.allow[0].key[0]",
        ),
    ] {
        let wrong = format!("[[zones.transfer.allow]]\n{rule}\n");
        for method_path in [("POST", "/api/server/check"), ("PUT", "/api/server")] {
            let (status, refused) =
                answer(&router, send(method_path.0, method_path.1, &plain, &wrong)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
            assert_eq!(refused["setting"], json!(place), "{refused}");
            assert!(!holds(&refused.to_string(), S), "{refused}");
        }
    }
    nowhere(&served, &router, "", S).await;
    let (status, body) = answer(
        &router,
        send(
            "PUT",
            "/api/server",
            &plain,
            &text(&format!("[\"{}\"]", pin(1))),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Where the text of a body names a setting of transfers over TLS, every refusal of the API has
/// fixed words, also a refusal of a member that a parse dropped: (a) a rule in the copy of a member
/// that the parse drops, on `PATCH` of a zone and its check, (b) the same in `group`, (c) the same
/// at `zones.transfer.allow` of `PATCH /api/server` and its check, (d) (a) with the names spelt
/// with escapes, (e) other refusals beside a word of transfers, and (f) `POST /api/zones` with an
/// unknown field, and with a name that does not read under a key, whose row holds the fixed words
/// too. No answer, row, health or log holds the sentinel, and no revision is spent. Controls: a
/// member twice in `forward`, and an unknown field of a primary, keep their words. Break: the flag
/// from the parsed object (a to d fail), the map in `patch_file` alone (the checks fail), the error
/// of `new_zone` unmapped (the row of f holds the sentinel), or the setting kept whole (e fails).
#[tokio::test]
async fn a_body_that_names_xot_gets_fixed_words_in_every_refusal() {
    const S: &str = "tadoru-sentinel-raw-4e8c";
    let served = served();
    let router = served.router();
    let (logs, _logging) = crate::testing::capture();
    let rule = format!(r#"{{"client_certificate": ["{S}"], "{S}": 1, "{S}": 2}}"#);
    let member = format!(r#"{{"member": {{"transfer": {{"allow": [{rule}]}}}}, "member": {{}}}}"#);
    let group = format!(
        r#"{{"group": [{{"name": "g", "transfer": {{"allow": [{rule}]}}}}], "group": []}}"#
    );
    let escaped = format!(
        r#"{{"member": {{"tr\u0061nsfer": {{"allow": [{{"client\u005fcertificate": ["{S}"], "{S}": 1, "{S}": 2}}]}}}}, "member": {{}}}}"#
    );
    let zones = format!(r#"{{"zones.transfer.allow": [{rule}], "zones.transfer.allow": []}}"#);
    let mut requests = Vec::new();
    for body in [&member, &group, &escaped] {
        requests.push(patch("catalog", body, &[]));
        requests.push(check("catalog", body));
    }
    for route in [("PATCH", "/api/server"), ("POST", "/api/server/check")] {
        requests.push(server(route, &zones));
        requests.push(server(
            route,
            &format!(r#"{{"{S}": [null], "primary_pins": ["x"]}}"#),
        ));
        requests.push(server(
            route,
            &format!(r#"{{"zones.transfer.allow": [{{"{S}": {{"a": 1}}}}]}}"#),
        ));
    }
    let new = |extra: &str| {
        format!(
            r#"{{"id": "raw", "name": "raw.example", "kind": "secondary", "primaries": ["tls://192.0.2.53"], "primary_pins": ["{}"]{extra}}}"#,
            pin(1)
        )
    };
    requests.push(post(&new(&format!(r#", "{S}": 1"#)), &[]));
    let before = mark(&served);
    for (at, request) in requests.into_iter().enumerate() {
        let (status, refused) = answer(&router, request).await;
        assert!(status.is_client_error(), "{at}: {refused}");
        let detail = refused["detail"].as_str().unwrap();
        assert!(
            detail == crate::pin_shape::RAW_WORDS || crate::pin_shape::SENTENCES.contains(&detail),
            "{refused}"
        );
        if let Some(setting) = refused["setting"].as_str() {
            assert!(
                setting.starts_with("zones")
                    || setting.starts_with("member")
                    || setting.starts_with("group")
                    || setting.starts_with("primary_pins"),
                "{refused}"
            );
        }
        assert!(!holds(&refused.to_string(), S), "{refused}");
    }
    assert_eq!(
        mark(&served),
        before,
        "a refused body spent a revision or a row"
    );
    // A refusal of `new_zone` under a key is recorded with the fixed words.
    let named = new("").replace("raw.example", &format!("{S}.."));
    let (status, refused) = answer(
        &router,
        post(&named, &[("idempotency-key", "tadoru-raw-key")]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["setting"], json!("name"), "{refused}");
    assert_eq!(
        refused["detail"],
        json!(crate::pin_shape::RAW_WORDS),
        "{refused}"
    );
    assert_eq!(
        mark(&served).1,
        before.1 + 1,
        "the refusal under a key is recorded"
    );
    nowhere(&served, &router, &logs.text(), S).await;
    // The scope: a body that names no setting of transfers keeps the words of today.
    let forward = format!(r#"{{"forward": [{{"{S}": 1, "{S}": 2}}], "forward": []}}"#);
    let (_, refused) = answer(&router, server(("PATCH", "/api/server"), &forward)).await;
    assert!(holds(&refused.to_string(), S), "{refused}");
    let primary = format!(r#"{{"id": "p", "name": "p.example", "{S}": 1}}"#);
    let (status, refused) = answer(&router, post(&primary, &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert!(holds(&refused.to_string(), S), "{refused}");
}

/// T53 (g): a refusal of the view of the zones, `unreadable-key` or `zone-key`, of a body whose
/// text names a setting of transfers over TLS has fixed words, on `PATCH` and its check under an
/// `Idempotency-Key`: a key that does not read and names `primary_pins`, and a key inside `member`
/// beside `primary_pins`. The type stays, the `PATCH` records one row, and no answer, row, health
/// or log holds the sentinel. Control: the key inside `member` alone keeps its words. Break: no
/// map of the refusal of the view (the answers fail), or the summary of the change in its row
/// (the row of the second body fails).
#[tokio::test]
async fn a_refusal_of_the_view_has_fixed_words() {
    const S: &str = "tadoru-sentinel-view-91d2";
    let served = served();
    let router = served.router();
    let (logs, _logging) = crate::testing::capture();
    let bodies = [
        (
            format!(r#"{{"primary_pins = [\"{S}\"]": 1}}"#),
            "unreadable-key",
        ),
        (
            format!(r#"{{"member.{S}": 1, "primary_pins": ["{}"]}}"#, pin(1)),
            "zone-key",
        ),
    ];
    for (at, (body, kind)) in bodies.iter().enumerate() {
        let key = format!("tadoru-view-key-{at}");
        let before = mark(&served);
        let checked = send(
            "POST",
            "/api/zones/catalog/check",
            &[
                ("content-type", "application/json"),
                ("idempotency-key", key.as_str()),
            ],
            body,
        );
        for request in [
            checked,
            patch("catalog", body, &[("idempotency-key", &key)]),
        ] {
            let (status, refused) = answer(&router, request).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
            assert!(
                refused["type"].as_str().unwrap().ends_with(kind),
                "{refused}"
            );
            assert_eq!(
                refused["detail"],
                json!(crate::pin_shape::RAW_WORDS),
                "{refused}"
            );
            assert!(!holds(&refused.to_string(), S), "{refused}");
        }
        assert_eq!(mark(&served), (before.0, before.1 + 1), "{body}");
    }
    nowhere(&served, &router, &logs.text(), S).await;
    let alone = format!(r#"{{"member.{S}": 1}}"#);
    let (_, refused) = answer(&router, patch("catalog", &alone, &[])).await;
    assert!(holds(&refused.to_string(), S), "{refused}");
}

/// A key inside `member.transfer` is refused `zone-key` with `member.transfer` in `setting` and
/// in the words of the view, also before the fixed words of the route, and its row and its
/// summary under a key repeat no part of the rest. Control: a key inside `member` of another
/// setting keeps its name. Break: the setting shown whole in the refusal of the view.
#[tokio::test]
async fn a_key_inside_member_transfer_shows_the_setting_alone() {
    const S: &str = "tadoru-sentinel-dotted-5c0e";
    let served = served();
    let router = served.router();
    let (logs, _logging) = crate::testing::capture();
    let view = served.manager.zones().zone_view().unwrap();
    let id = zone::ZoneId::new("catalog").unwrap();
    let headers = {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        headers
    };
    let read = |body: &str| {
        let payload =
            crate::routes::settings_payload(&headers, &super::meta_path(&id), body).unwrap();
        super::refused_in_view(&view.snapshot, &id, &payload).unwrap()
    };
    for setting in [
        format!("member.transfer.{S}"),
        format!("member.'transfer'.{S}.x"),
    ] {
        let refused = read(&json!({ setting.as_str(): 1 }).to_string());
        assert!(refused.kind.ends_with("zone-key"), "{refused:?}");
        assert_eq!(
            refused.setting.as_deref(),
            Some("member.transfer"),
            "{refused:?}"
        );
        assert!(!refused.detail.contains(S), "{refused:?}");
    }
    let plain = read(&json!({ format!("member.{S}"): 1 }).to_string());
    assert!(plain.detail.contains(S), "{plain:?}");
    let body = json!({ format!("member.transfer.{S}"): 1 }).to_string();
    let (status, refused) = answer(
        &router,
        patch("catalog", &body, &[("idempotency-key", "tadoru-dotted")]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["setting"], json!("member.transfer"), "{refused}");
    nowhere(&served, &router, &logs.text(), S).await;
}

/// `PATCH /api/blocking` and its check scan the body as it came, before `gate_defaults` is
/// dropped: where that value alone names a setting of transfers over TLS, a refusal of the rest
/// has fixed words and holds no sentinel. Control: a `gate_defaults` that names none keeps the
/// words of the refusal. Break: the scan of the body after the drop.
#[tokio::test]
async fn the_scan_reads_gate_defaults_before_it_goes() {
    const S: &str = "tadoru-sentinel-gate-2b7d";
    let served = served();
    let router = served.router();
    for route in [("PATCH", "/api/blocking"), ("POST", "/api/blocking/check")] {
        let named = format!(r#"{{"gate_defaults": {{"transfer": 1}}, "{S}": [null]}}"#);
        let (status, refused) = answer(&router, server(route, &named)).await;
        assert!(status.is_client_error(), "{refused}");
        assert_eq!(
            refused["detail"],
            json!(crate::pin_shape::RAW_WORDS),
            "{refused}"
        );
        assert!(!holds(&refused.to_string(), S), "{refused}");
        let plain = format!(r#"{{"gate_defaults": {{"x": 1}}, "{S}": [null]}}"#);
        let (status, refused) = answer(&router, server(route, &plain)).await;
        assert!(status.is_client_error(), "{refused}");
        assert!(holds(&refused.to_string(), S), "{refused}");
    }
}
