//! The TSIG keys of `[member]` and of the profiles of a secondary catalog zone through
//! `PATCH /api/zones/{id}` and `GET /api/zones/{id}`: the read shows them in the shape that `PATCH`
//! takes, the read sent back keeps the file, and a table sent whole that leaves out a key that the
//! file holds is refused unless it names the key with `null`. A body that sends `taken_out` itself
//! is refused. The denials come first.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;

use crate::zone_secondary::tests::{Served, served_with};
use crate::zones::tests::{call, get};

/// A catalog whose `[member]` names both keys and a rule of a key, and whose profile `a` names
/// its own key, after the profile `b`.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n\
                       [member]\nmin_refresh = 900\nprimary_key = \"Member.Key\"\n\
                       notify_key = \"member.notify\"\n\
                       [[member.transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\n\
                       [[member.transfer.allow]]\nkey = [\"rule.key\"]\n\
                       [[group]]\nname = \"b\"\n\
                       [[group]]\nname = \"a\"\nprimary_key = \"a.key\"\n";

fn patch(body: &str) -> Request<Body> {
    Request::builder()
        .method("PATCH")
        .uri("/api/zones/catalog")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

async fn json_of(served: &Served, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = call(&served.router(), request).await;
    (
        status,
        serde_json::from_str(&body).unwrap_or(Value::String(body)),
    )
}

fn meta_of(served: &Served) -> String {
    let path = served
        .manager
        .roots()
        .config
        .path
        .join("zones/catalog/zone.toml");
    std::fs::read_to_string(path).unwrap()
}

fn revision(served: &Served) -> u64 {
    (served.manager.generations().current().unwrap().unwrap()).value()
}

/// The status and the answer of a `PATCH` of `body`, and whether the file and the revision stayed.
async fn sent(served: &Served, body: &Value) -> (StatusCode, Value, bool) {
    let (before, file) = (revision(served), meta_of(served));
    let (status, answer) = json_of(served, patch(&body.to_string())).await;
    let kept = revision(served) == before && meta_of(served) == file;
    (status, answer, kept)
}

/// The read shows the keys of each table, in lower case without the last dot, and the read sent
/// back as the body keeps the file byte for byte. Break: the row of a table that leaves out
/// `primary_key`, so the read sent back drops the key, or is refused.
#[tokio::test]
async fn the_read_shows_the_keys_and_sent_back_keeps_them() {
    let served = served_with(Role::Operator, &[("catalog", CATALOG)]);
    let read = json_of(&served, get("/api/zones/catalog")).await.1;
    let member = &read["catalog"]["member"];
    assert_eq!(member["primary_key"], "member.key", "{read}");
    assert_eq!(member["notify_key"], "member.notify", "{read}");
    assert_eq!(
        member["transfer"]["allow"][1]["key"][0], "rule.key",
        "{read}"
    );
    assert_eq!(
        read["catalog"]["group"][1]["primary_key"], "a.key",
        "{read}"
    );
    assert!(
        read["catalog"]["group"][0].get("primary_key").is_none(),
        "{read}"
    );
    let body = json!({"member": member, "group": read["catalog"]["group"]});
    let (status, answer, kept) = sent(&served, &body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(kept, "{}", meta_of(&served));
}

/// The denial first: the body of a client that knows only `min_refresh` sends `[member]` with that
/// alone. It is refused at `member.primary_key`, the first setting that it drops, and the file
/// stays. With both keys sent as `null`, it is refused at `member.transfer`, whose second rule
/// names a key after a rule of `from` alone. With `primary_key`, `notify_key` and `transfer` sent as
/// `null`, the change lands and takes them out. With each sent with its value, it lands and keeps
/// them. A body that sends `taken_out` itself is 400, and the file stays. Breaks: no judge of a
/// drop, a `taken_out` of the body taken as the intent, and a `transfer` protected only where each
/// of its rules names a key.
#[tokio::test]
async fn a_member_table_that_drops_a_key_is_refused() {
    let served = served_with(Role::Operator, &[("catalog", CATALOG)]);
    let (status, answer, kept) = sent(&served, &json!({"member": {"min_refresh": 600}})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["setting"], "member.primary_key", "{answer}");
    assert!(kept);
    // With both keys taken out, the `transfer` whose second rule names a key still holds it back.
    let keyed_rule =
        json!({"member": {"min_refresh": 600, "primary_key": null, "notify_key": null}});
    let (status, answer, kept) = sent(&served, &keyed_rule).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["setting"], "member.transfer", "{answer}");
    assert!(kept);
    let forged = json!({"member": {"min_refresh": 600, "taken_out": ["primary_key", "notify_key", "transfer"]}});
    let (status, answer, kept) = sent(&served, &forged).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(kept);
    let forged = json!({"group": [{"name": "b"}, {"name": "a", "taken_out": ["primary_key"]}]});
    let (status, answer, kept) = sent(&served, &forged).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(kept);

    let kept_keys = json!({"member": {
        "min_refresh": 600,
        "primary_key": "member.key",
        "notify_key": "member.notify",
        "transfer": {"allow": [{"from": ["10.0.0.0/8"]}, {"key": ["rule.key"]}]},
    }});
    let (status, answer, _) = sent(&served, &kept_keys).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = meta_of(&served);
    assert!(
        text.contains("min_refresh = 600") && text.contains("member.key"),
        "{text}"
    );

    let dropped = json!({"member": {
        "min_refresh": 300,
        "primary_key": null,
        "notify_key": null,
        "transfer": null,
    }});
    let (status, answer, _) = sent(&served, &dropped).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = meta_of(&served);
    assert!(text.contains("min_refresh = 300"), "{text}");
    for gone in ["member.key", "member.notify", "rule.key", "taken_out"] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
}

/// A profile is matched by its `name`. The list sent in another order with each key is taken. The
/// list that leaves out the key of `a` is refused at the place of `a` in the body, and the words
/// name it. With `"primary_key": null` in `a`, it lands. Break: a judge that matches the profiles by
/// their index, which passes the first list and refuses at the wrong place.
#[tokio::test]
async fn a_profile_is_matched_by_its_name() {
    let served = served_with(Role::Operator, &[("catalog", CATALOG)]);
    let reordered = json!({"group": [{"name": "a", "primary_key": "a.key"}, {"name": "b"}]});
    let (status, answer, _) = sent(&served, &reordered).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let dropped = json!({"group": [{"name": "b"}, {"name": "a"}]});
    let (status, answer, kept) = sent(&served, &dropped).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["setting"], "group[1].primary_key", "{answer}");
    assert!(
        answer["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("profile \"a\""),
        "{answer}"
    );
    assert!(kept);
    let named = json!({"group": [{"name": "b"}, {"name": "a", "primary_key": null}]});
    let (status, answer, _) = sent(&served, &named).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(!meta_of(&served).contains("a.key"), "{}", meta_of(&served));
}
