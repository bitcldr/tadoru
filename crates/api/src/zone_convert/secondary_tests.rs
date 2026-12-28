//! A convert with a secondary through both routes: each pair, the `409 zone-unloaded` of a
//! secondary with no copy, the `409 zone-signed` of one with a signed copy, the `422 same-kind` of a
//! secondary to a secondary, the keys of a primary
//! on a promotion, `zonemd`, the roles, a member of a catalog zone of this server, and the `409
//! zone-kind` of each kind that takes no convert, which the old `zone.toml` of the record names
//! before any refusal of a secondary.

use std::collections::BTreeMap;
use std::sync::Mutex;
use tadoru_core::UnixSeconds;

/// The text that the read of the old `zone.toml` of a convert gives for an id, in place of the
/// record: a kind that no revision of a test can hold, such as a secondary catalog or the local
/// root, which this crate cannot turn on.
static PLANTED: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// The text planted for zone `id`, if any.
pub(crate) fn planted(id: &zone::ZoneId) -> Option<String> {
    PLANTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(id.as_str())
        .cloned()
}

/// Plant `text` as the old `zone.toml` of zone `id` for every convert after this.
fn plant(id: &str, text: &str) {
    PLANTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(id.to_owned(), text.to_owned());
}

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;

use crate::zone_secondary::tests::{PLAIN_META, Served, served_with};
use crate::zones::tests::call;

/// The status and the body, as JSON where it reads, of `request`.
async fn json_of(router: &axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = call(router, request).await;
    let value = serde_json::from_str(&body).unwrap_or(Value::String(body));
    (status, value)
}

/// `POST /api/zones/{zone}/{route}` with `body`, by the token of the test server, with the key
/// `key` where one is named.
async fn post(
    router: &axum::Router,
    zone: &str,
    route: &str,
    body: &Value,
    key: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/api/zones/{zone}/{route}"))
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json");
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    json_of(router, request.body(Body::from(body.to_string())).unwrap()).await
}

/// The row of zone `id` in `GET /api/zones`.
async fn row_of(router: &axum::Router, id: &str) -> Value {
    let request = Request::builder()
        .uri("/api/zones")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap();
    let (status, list) = json_of(router, request).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    list.as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .cloned()
        .unwrap_or(Value::Null)
}

/// A server whose caller is an operator, with the primary `plain-test` and the secondary
/// `copy-test`, which holds no copy.
fn operator() -> Served {
    served_with(Role::Operator, &[("copy-test", PLAIN_META)])
}

/// The `zone.toml` of a secondary `id` at the apex `{label}.test` with no copy, for a seam test.
fn secondary_meta(label: &str) -> String {
    format!("name = \"{label}.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n")
}

/// Each pair with a secondary converts through the route with its lists: the primary to a
/// secondary, which serves `unloaded`; the secondary to a learned and to a static stub; and a
/// secondary with a copy to a primary, at the serial of its copy. Break: the old refusal of a
/// secondary kept in the route.
#[tokio::test]
async fn each_pair_with_a_secondary_converts_through_the_route() {
    let served = operator();
    let router = served.router();
    let to_secondary = json!({"kind": "secondary", "primaries": ["192.0.2.53"]});
    let (status, answer) = post(&router, "plain-test", "convert", &to_secondary, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["zone"], "plain-test", "{answer}");
    assert_eq!(answer["carried"], json!([]), "{answer}");
    assert_eq!(answer["dropped"], json!([]), "{answer}");
    let row = row_of(&router, "plain-test").await;
    assert_eq!(row["kind"], "secondary", "{row}");
    assert_eq!(row["serving"], "unloaded", "{row}");

    let served = operator();
    let router = served.router();
    let learned = json!({"kind": "stub", "primaries": ["192.0.2.9"]});
    let (status, answer) = post(&router, "copy-test", "convert", &learned, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["carried"], json!(["primaries"]), "{answer}");
    assert_eq!(row_of(&router, "copy-test").await["kind"], "stub");

    let served = operator();
    let router = served.router();
    let servers =
        json!({"kind": "stub", "servers": [{"name": "ns.copy.test", "addresses": ["192.0.2.9"]}]});
    let (status, answer) = post(&router, "copy-test", "convert", &servers, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["dropped"], json!(["primaries"]), "{answer}");

    let served = operator();
    let router = served.router();
    served.load(7, "www.copy.test. 300 IN A 192.0.2.80\n");
    let (status, answer) = post(
        &router,
        "copy-test",
        "convert",
        &json!({"kind": "primary"}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["dropped"], json!(["primaries"]), "{answer}");
    let row = row_of(&router, "copy-test").await;
    assert_eq!(row["kind"], "primary", "{row}");
    assert_eq!(row["serial"], 7, "{row}");
}

/// A secondary with a copy that its primary signs, converted to a primary, is `409 zone-signed` on
/// the convert and on its check, with the order that turns signing off and no setting. The control:
/// a later copy with no signature is made a primary. Break: a convert that does not ask the copy.
#[tokio::test]
async fn a_secondary_with_a_signed_copy_is_409_zone_signed() {
    let served = operator();
    served.load_signed(6, zone::fixtures::CopyChain::Nsec);
    let router = served.router();
    let body = json!({"kind": "primary"});
    for route in ["convert/check", "convert"] {
        let (status, answer) = post(&router, "copy-test", route, &body, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{route}: {answer}");
        assert_eq!(answer["type"], "/problems/zone-signed", "{answer}");
        assert!(answer.get("setting").is_none_or(Value::is_null), "{answer}");
        let detail = answer["detail"].as_str().unwrap();
        let order = "So delete the DS record of the zone at the parent zone. From the moment when \
                     each server of the parent zone no longer has it, wait 7 days, or the TTL of \
                     that record and 3 days where that is longer. Do this also where the parent \
                     zone shows no DS record now and an old one went less than that time ago. Then \
                     turn signing off";
        assert!(detail.contains(order), "{detail}");
    }
    served.load(7, "");
    let (status, answer) = post(&router, "copy-test", "convert", &body, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// A secondary that holds no copy, converted to a primary, is `409 zone-unloaded` on the convert
/// and on its check, with no setting and no file; with a key the convert records it, and the same
/// key again is `already-refused`. Break: the check of a copy taken out of the route, so the
/// applier answers: the same type, with the file of the zone, which this tells apart.
#[tokio::test]
async fn a_secondary_with_no_copy_is_409_zone_unloaded() {
    let served = operator();
    let router = served.router();
    let body = json!({"kind": "primary"});
    for route in ["convert", "convert/check"] {
        let (status, answer) = post(&router, "copy-test", route, &body, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{route}: {answer}");
        assert_eq!(answer["type"], "/problems/zone-unloaded", "{answer}");
        assert!(answer.get("setting").is_none_or(Value::is_null), "{answer}");
        assert!(answer.get("file").is_none_or(Value::is_null), "{answer}");
        assert!(
            answer["detail"]
                .as_str()
                .unwrap()
                .contains("holds no copy yet"),
            "{answer}"
        );
    }
    let (status, first) = post(&router, "copy-test", "convert", &body, Some("unloaded")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{first}");
    let (status, again) = post(&router, "copy-test", "convert", &body, Some("unloaded")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["type"], "/problems/already-refused", "{again}");
}

/// A secondary converted to a secondary is `422 same-kind` with the setting `kind` on both routes,
/// with words that name the `PATCH` of its primaries. Break: the check of the same kind taken out
/// of the route, so the applier answers, with the file of the zone, which this tells apart.
#[tokio::test]
async fn a_secondary_to_a_secondary_is_422_same_kind() {
    let served = operator();
    let router = served.router();
    let body = json!({"kind": "secondary", "primaries": ["192.0.2.54"]});
    for route in ["convert", "convert/check"] {
        let (status, answer) = post(&router, "copy-test", route, &body, None).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{route}: {answer}"
        );
        assert_eq!(answer["type"], "/problems/same-kind", "{answer}");
        assert_eq!(answer["setting"], "kind", "{answer}");
        assert!(answer.get("file").is_none_or(Value::is_null), "{answer}");
        assert!(
            answer["detail"]
                .as_str()
                .unwrap()
                .contains("PATCH /api/zones/copy-test"),
            "{answer}"
        );
    }
}

/// A promotion takes no `name_server` and no `addresses`: each is `422 invalid-zone` with that key
/// in `setting`, as the records come from the copy. Break: the keys let through, which converts.
#[tokio::test]
async fn a_promotion_takes_no_name_server_and_no_addresses() {
    let served = operator();
    let router = served.router();
    served.load(7, "");
    for (key, body) in [
        (
            "name_server",
            json!({"kind": "primary", "name_server": "ns.copy.test"}),
        ),
        (
            "addresses",
            json!({"kind": "primary", "addresses": ["192.0.2.1"]}),
        ),
    ] {
        for route in ["convert", "convert/check"] {
            let (status, answer) = post(&router, "copy-test", route, &body, None).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {answer}");
            assert_eq!(answer["type"], "/problems/invalid-zone", "{answer}");
            assert_eq!(answer["setting"], key, "{answer}");
        }
    }
}

/// A primary made a secondary carries no `zonemd`: the read of the zone names `null`, so it takes
/// `zones.zonemd`. A secondary that writes `zonemd` made a static stub names it in `dropped`.
/// Breaks: `zonemd` taken over to the stub, which the revision refuses; and a `zonemd` written into
/// the new secondary.
#[tokio::test]
async fn the_zonemd_of_a_convert_through_the_route() {
    let served = served_with(
        Role::Operator,
        &[(
            "zm-test",
            "name = \"zm.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\nzonemd = \"require\"\n",
        )],
    );
    let router = served.router();
    let to_secondary = json!({"kind": "secondary", "primaries": ["192.0.2.53"]});
    let (status, answer) = post(&router, "plain-test", "convert", &to_secondary, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(
        !answer["carried"].to_string().contains("zonemd"),
        "{answer}"
    );
    let request = Request::builder()
        .uri("/api/zones/plain-test")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap();
    let (status, read) = json_of(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let secondary = read["secondary"].as_object().expect("a secondary");
    assert_eq!(secondary.get("zonemd"), Some(&Value::Null), "{read}");
    let servers =
        json!({"kind": "stub", "servers": [{"name": "ns.zm.test", "addresses": ["192.0.2.9"]}]});
    let (status, answer) = post(&router, "zm-test", "convert", &servers, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["dropped"],
        json!(["primaries", "zonemd"]),
        "{answer}"
    );
}

/// A viewer is refused a convert with a secondary with a 403, and the socket proves an operator
/// with no credential, so the same convert into a secondary is a 200 there. Break: the route open
/// to a reader.
#[tokio::test]
async fn a_viewer_is_refused_a_convert_with_a_secondary() {
    let served = served_with(Role::Viewer, &[("copy-test", PLAIN_META)]);
    let router = served.router();
    for (zone, body) in [
        (
            "plain-test",
            json!({"kind": "secondary", "primaries": ["192.0.2.53"]}),
        ),
        (
            "copy-test",
            json!({"kind": "stub", "primaries": ["192.0.2.9"]}),
        ),
    ] {
        let (status, answer) = post(&router, zone, "convert", &body, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    }
    let mut socket = Request::builder()
        .method("POST")
        .uri("/api/zones/plain-test/convert")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"kind": "secondary", "primaries": ["192.0.2.53"]}).to_string(),
        ))
        .unwrap();
    socket.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, answer) = json_of(&router, socket).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(row_of(&router, "plain-test").await["kind"], "secondary");
}

/// A secondary catalog and a member of a secondary catalog, which the old `zone.toml` of the record
/// names, are `409 zone-kind` with the setting `kind` on both routes, before the `422 same-kind` of
/// a body of a secondary and the `409 zone-unloaded` of a promotion, which a secondary with no copy
/// would get. Break: the kind of the record judged after the checks of the plan, so the answers are
/// `same-kind` and `zone-unloaded`.
#[tokio::test]
async fn a_kind_with_no_pair_is_409_zone_kind_before_same_kind_and_zone_unloaded() {
    let served = served_with(
        Role::Operator,
        &[
            ("seam-cat-test", &secondary_meta("seamcat")),
            ("seam-member-test", &secondary_meta("seammember")),
        ],
    );
    plant(
        "seam-cat-test",
        "name = \"seamcat.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"192.0.2.53\"]\n",
    );
    plant(
        "seam-member-test",
        &format!(
            "{}member_of = \"seam-cat-test\"\n",
            secondary_meta("seammember")
        ),
    );
    let router = served.router();
    for (zone, words) in [
        ("seam-cat-test", "a zone of the kind \"secondary_catalog\""),
        (
            "seam-member-test",
            "a member of the secondary catalog seam-cat-test",
        ),
    ] {
        for body in [
            json!({"kind": "secondary", "primaries": ["192.0.2.54"]}),
            json!({"kind": "primary"}),
        ] {
            for route in ["convert", "convert/check"] {
                let (status, answer) = post(&router, zone, route, &body, None).await;
                assert_eq!(
                    status,
                    StatusCode::CONFLICT,
                    "{zone} {route} {body}: {answer}"
                );
                assert_eq!(answer["type"], "/problems/zone-kind", "{answer}");
                assert_eq!(answer["setting"], "kind", "{answer}");
                assert!(
                    answer["detail"].as_str().unwrap().contains(words),
                    "{answer}"
                );
            }
        }
    }
}

/// `GET /api/zones/{id}`, which must answer 200.
async fn zone_of(router: &axum::Router, id: &str) -> Value {
    let request = Request::builder()
        .uri(format!("/api/zones/{id}"))
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap();
    let (status, zone) = json_of(router, request).await;
    assert_eq!(status, StatusCode::OK, "{zone}");
    zone
}

/// The four keys of a member of a catalog zone of this server, as the `zone.toml` of a member
/// writes them.
const MEMBER_KEYS: &str = "catalog = \"cat-test\"\ncatalog_groups = [\"red\"]\n\
                           catalog_leaving = \"old-cat\"\ncatalog_epoch = 2\n";

/// A server whose caller is an operator, with the catalog zones `cat-test` and `old-cat`, the
/// primary `plain-test` and the secondary `copy-test`, each with the four keys of a member.
fn with_members() -> Served {
    let served = served_with(
        Role::Operator,
        &[
            ("cat-test", "name = \"cat.test\"\nkind = \"catalog\"\n"),
            ("old-cat", "name = \"oldcat.test\"\nkind = \"catalog\"\n"),
            ("copy-test", &format!("{PLAIN_META}{MEMBER_KEYS}")),
        ],
    );
    served
        .manager
        .submit(
            config::Command {
                id: config::CommandId::new("member").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: "zones/plain-test/zone.toml".into(),
                    content: format!("name = \"plain.test\"\nkind = \"primary\"\n{MEMBER_KEYS}"),
                },
            },
            UnixSeconds::new(
                i64::try_from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                )
                .unwrap(),
            ),
        )
        .unwrap();
    served
}

/// One catalog zone of a start: its id and its members.
type Listed = (String, Vec<zone::catalog::Member>);

/// The members of each catalog zone, by the id of the catalog, as a start over the roots of
/// `served` reads them, with what that start serves at `id`: a secondary or another zone.
fn restarted(served: &Served, id: &str) -> (Vec<Listed>, bool) {
    let manager = config::ConfigManager::open_beside(served.manager.roots()).unwrap();
    let live = settings::Live::starting();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    let snapshot = live.load();
    let mut listed: Vec<_> = snapshot
        .catalog_members
        .iter()
        .map(|(id, catalog)| (id.as_str().to_owned(), catalog.members().to_vec()))
        .collect();
    listed.sort_by(|one, other| one.0.cmp(&other.0));
    let secondary = snapshot.secondaries.iter().any(|held| held.as_str() == id);
    (listed, secondary)
}

/// A member of a catalog zone of this server converts between a primary and a secondary on both
/// routes, with the four keys in `carried`: the check changes nothing, and after the convert the
/// read of the zone names its catalog and its keys, and the catalog lists the member with the
/// same label, groups and `coo`, also after a restart. The control: a primary member converts to a
/// stub, which drops the four keys. Breaks, each with the assert where it fails. The old refusal
/// of the keys of a member with a secondary back: the check is `409 zone-kind`. The keys taken
/// out of `goes_over`: the check fails on `carried`. The reader of a secondary that lists the
/// member at a wrong epoch, which keeps `carried` right: the catalogs after the convert fail on the
/// label. The reader of a secondary that leaves the keys out of the read of the zone: the read
/// names no catalog.
#[tokio::test]
async fn a_member_of_a_produced_catalog_converts_through_the_route() {
    let keys = json!([
        "catalog",
        "catalog_groups",
        "catalog_leaving",
        "catalog_epoch"
    ]);
    let cases = [
        (
            "plain-test",
            json!({"kind": "secondary", "primaries": ["192.0.2.53"]}),
            json!([]),
            true,
        ),
        (
            "copy-test",
            json!({"kind": "primary"}),
            json!(["primaries"]),
            false,
        ),
    ];
    for (id, body, dropped, secondary) in cases {
        let served = with_members();
        served.load(7, "www.copy.test. 300 IN A 192.0.2.80\n");
        let router = served.router();
        let catalogs = || async {
            let mut both = Vec::new();
            for catalog in ["cat-test", "old-cat"] {
                both.push(zone_of(&router, catalog).await["catalog"].clone());
            }
            both
        };
        let before = catalogs().await;
        let listed = restarted(&served, id).0;
        assert!(
            listed.iter().all(|(_, members)| members.len() == 2),
            "{listed:?}"
        );
        for route in ["convert/check", "convert"] {
            let (status, answer) = post(&router, id, route, &body, None).await;
            assert_eq!(status, StatusCode::OK, "{id} {route}: {answer}");
            assert_eq!(answer["carried"], keys, "{id} {route}: {answer}");
            assert_eq!(answer["dropped"], dropped, "{id} {route}: {answer}");
            if route == "convert/check" {
                // The check changes nothing: the zone keeps its kind.
                let was = if secondary { "primary" } else { "secondary" };
                assert_eq!(row_of(&router, id).await["kind"], was, "{id}");
            }
            assert_eq!(catalogs().await, before, "{id} {route}");
        }
        let zone = zone_of(&router, id).await;
        let kind = if secondary { "secondary" } else { "primary" };
        assert_eq!(zone["kind"], kind, "{zone}");
        assert_eq!(zone["catalog"], "cat-test", "{zone}");
        assert_eq!(zone["catalog_groups"], json!(["red"]), "{zone}");
        assert_eq!(zone["catalog_leaving"], "old-cat", "{zone}");
        assert_eq!(zone["catalog_epoch"], 2, "{zone}");
        assert_eq!(
            restarted(&served, id),
            (listed, secondary),
            "{id}: after a restart"
        );
    }
    let served = with_members();
    let router = served.router();
    let stub = json!({"kind": "stub", "primaries": ["192.0.2.9"]});
    let (status, answer) = post(&router, "plain-test", "convert/check", &stub, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["dropped"], keys, "{answer}");
}

/// A secondary member of a catalog zone of this server, with no copy, gets on both routes: `409
/// zone-kind` naming the key into a learned and into a static stub, which the route answers with no
/// file; and the answers of a secondary, now that the keys of a member pass: `422 same-kind` into a
/// secondary, `409 zone-unloaded` into a primary, and `422 invalid-zone` into a catalog zone. The
/// way out that the words name works: a `PATCH` takes the four keys out, and the stub converts.
/// Breaks: the old refusal of the keys of a member with a secondary back, so the last three are
/// `409 zone-kind`; the route judges no target a stub, so the applier refuses the stub with the
/// file of the zone.
#[tokio::test]
async fn a_secondary_member_of_a_produced_catalog_meets_the_answers_of_a_secondary() {
    let served = with_members();
    let router = served.router();
    let cases = [
        (
            json!({"kind": "stub", "primaries": ["192.0.2.9"]}),
            StatusCode::CONFLICT,
            "zone-kind",
            "holds catalog, ",
        ),
        (
            json!({"kind": "stub", "servers": [{"name": "ns.copy.test", "addresses": ["192.0.2.9"]}]}),
            StatusCode::CONFLICT,
            "zone-kind",
            "a stub holds no such key",
        ),
        (
            json!({"kind": "secondary", "primaries": ["192.0.2.9"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "same-kind",
            "a secondary zone already",
        ),
        (
            json!({"kind": "primary"}),
            StatusCode::CONFLICT,
            "zone-unloaded",
            "holds no copy yet",
        ),
        (
            json!({"kind": "catalog"}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-zone",
            "catalog",
        ),
    ];
    for (body, status, kind, words) in cases {
        for route in ["convert", "convert/check"] {
            let (got, answer) = post(&router, "copy-test", route, &body, None).await;
            assert_eq!(got, status, "{body} {route}: {answer}");
            assert_eq!(answer["type"], format!("/problems/{kind}"), "{answer}");
            assert!(
                answer["detail"].as_str().unwrap().contains(words),
                "{answer}"
            );
            if kind == "zone-kind" {
                assert_eq!(answer["setting"], "kind", "{answer}");
                assert!(answer.get("file").is_none_or(Value::is_null), "{answer}");
            }
        }
    }
    assert_eq!(row_of(&router, "copy-test").await["kind"], "secondary");
    // The way out that the words name: take the keys out with PATCH, then convert.
    let unset = json!({"catalog": null, "catalog_groups": null, "catalog_leaving": null,
                       "catalog_epoch": null});
    let request = Request::builder()
        .method("PATCH")
        .uri("/api/zones/copy-test")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json")
        .body(Body::from(unset.to_string()))
        .unwrap();
    let (status, answer) = json_of(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let stub = json!({"kind": "stub", "primaries": ["192.0.2.9"]});
    let (status, answer) = post(&router, "copy-test", "convert", &stub, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(row_of(&router, "copy-test").await["kind"], "stub");
}

/// The local root, which the set keeps outside the zones of the view, is `409 zone-kind` and not
/// the `404` of no zone, on both routes, as the old `zone.toml` of the record names it. The
/// control: an id that no record names is a 404. Break: the 404 answered before the record is
/// read.
#[tokio::test]
async fn a_local_root_is_409_zone_kind_and_not_404() {
    let served = operator();
    plant("seam-root-test", "name = \".\"\nkind = \"local_root\"\n");
    let router = served.router();
    let body = json!({"kind": "stub", "primaries": ["192.0.2.9"]});
    for route in ["convert", "convert/check"] {
        let (status, answer) = post(&router, "seam-root-test", route, &body, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{route}: {answer}");
        assert_eq!(answer["type"], "/problems/zone-kind", "{answer}");
        assert_eq!(answer["setting"], "kind", "{answer}");
        assert!(
            answer["detail"]
                .as_str()
                .unwrap()
                .contains("the local root"),
            "{answer}"
        );
        let (status, answer) = post(&router, "absent-test", route, &body, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{route}: {answer}");
    }
}
