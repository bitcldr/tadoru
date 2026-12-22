//! `PATCH /api/zones/{id}` of `member` and `group` of a secondary catalog zone: the read sent back
//! as the body keeps the file byte for byte, a change of a profile lands with its rules, and a key
//! inside either table is refused.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;

use super::read_tests::CATALOG;
use crate::zone_secondary::tests::{Served, served_with};
use crate::zones::tests::{call, get};

fn patch(path: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("PATCH")
        .uri(path)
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

/// The catalog of the tests with three profiles: `slow` with a rule, `closed` with an empty
/// `[group.transfer]`, which closes the transfers of its members, and `skip`.
fn with_a_closed_profile() -> String {
    CATALOG.replace(
        "[[group]]\nname = \"slow\"\nmin_refresh = 3600\n",
        "# the slow profile\n[[group]]\nname = \"slow\"\nmin_refresh = 3600\n\
         [[group.transfer.allow]]\nfrom = [\"10.3.0.0/16\"]\n\
         # the closed profile\n[[group]]\nname = \"closed\"\n[group.transfer]\n",
    )
}

/// The read of a secondary catalog zone gives `member` and `group` in the shape that `PATCH`
/// takes, a closed profile with `{"allow": []}`: sent back unchanged as the body, they keep the
/// file byte for byte. Breaks: the read of the rules of a profile left out; an empty transfer table
/// read as no table, so the profile sent back would take the rules of `[member]`.
#[tokio::test]
async fn the_read_sent_back_keeps_the_file() {
    let catalog = with_a_closed_profile();
    let served = served_with(Role::Operator, &[("catalog", &catalog)]);
    let before = meta_of(&served);
    let read = json_of(&served, get("/api/zones/catalog")).await.1;
    assert_eq!(
        read["catalog"]["group"][1],
        json!({"name": "closed", "take": true, "transfer": {"allow": []}}),
        "{read}"
    );
    let body = json!({"member": read["catalog"]["member"], "group": read["catalog"]["group"]});
    let (status, answer) = json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{body}: {answer}");
    assert_eq!(meta_of(&served), before, "{body}");
}

/// A change of another profile from the read keeps the closed profile closed: its empty
/// `[group.transfer]` stays in the file, and the read gives `{"allow": []}` again. Break: an empty
/// transfer table read as no table.
#[tokio::test]
async fn a_change_of_another_profile_keeps_a_closed_one_closed() {
    let catalog = with_a_closed_profile();
    let served = served_with(Role::Operator, &[("catalog", &catalog)]);
    let read = json_of(&served, get("/api/zones/catalog")).await.1;
    let mut group = read["catalog"]["group"].clone();
    group[0]["min_refresh"] = json!(1800);
    let body = json!({ "group": group });
    let (status, answer) = json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = meta_of(&served);
    assert!(
        text.contains("# the closed profile\n[[group]]\nname = \"closed\"\n[group.transfer]\n"),
        "{text}"
    );
    let read = json_of(&served, get("/api/zones/catalog")).await.1;
    assert_eq!(read["catalog"]["group"][0]["min_refresh"], 1800, "{read}");
    assert_eq!(
        read["catalog"]["group"][1]["transfer"],
        json!({"allow": []}),
        "{read}"
    );
}

/// A `PATCH` of `group` that swaps the two profiles, one with a rule, lands with each rule under
/// its profile, and the read gives the new order. `member` sent as `null` takes the table and its
/// rules out. Break: the rules written after the last profile.
#[tokio::test]
async fn a_change_of_the_profiles_lands_with_its_rules() {
    let served = served_with(Role::Operator, &[("catalog", CATALOG)]);
    let body = json!({"group": [
        {"name": "skip", "take": false},
        {"name": "slow", "min_refresh": 3600, "transfer": {"allow": [{"from": ["10.3.0.0/16"]}]}},
    ]});
    let (status, answer) = json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let read = json_of(&served, get("/api/zones/catalog")).await.1;
    assert_eq!(
        read["catalog"]["group"],
        json!([
            {"name": "skip", "take": false},
            {"name": "slow", "take": true, "min_refresh": 3600,
             "transfer": {"allow": [{"from": ["10.3.0.0/16"]}]}},
        ]),
        "{read}"
    );
    assert!(
        meta_of(&served).ends_with(
            "[[group]]\nname = \"slow\"\nmin_refresh = 3600\n[[group.transfer.allow]]\n\
             from = [\"10.3.0.0/16\"]\n"
        ),
        "{}",
        meta_of(&served)
    );
    let (status, answer) =
        json_of(&served, patch("/api/zones/catalog", r#"{"member": null}"#)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = meta_of(&served);
    assert!(
        !text.contains("[member]") && !text.contains("member.transfer"),
        "{text}"
    );
    let read = json_of(&served, get("/api/zones/catalog")).await.1;
    assert_eq!(read["catalog"]["member"], json!({}));
}

/// A key inside `member` or `group`, in any spelling, is `422 zone-key` with the key in `setting`,
/// and nothing is written: a part of a table would leave the rest of it. A list of strings at a
/// key of the transfers of `member` is a wrong shape of a setting of transfers over TLS first, so
/// it is `422 invalid-configuration` at its place. Break: the refusal of a key path of more than
/// one key dropped.
#[tokio::test]
async fn a_key_inside_member_or_group_is_refused() {
    let served = served_with(Role::Operator, &[("catalog", CATALOG)]);
    let before = meta_of(&served);
    for (key, kind, setting) in [
        (
            "member.transfer.allow",
            "invalid-configuration",
            "member.transfer.allow[0]",
        ),
        (
            "member.transfer",
            "invalid-configuration",
            "member.transfer",
        ),
        ("member.query_from", "zone-key", "member.query_from"),
        (
            "\"member\".min_refresh",
            "zone-key",
            "\"member\".min_refresh",
        ),
        ("group.name", "zone-key", "group.name"),
    ] {
        let body = json!({ key: ["10.0.0.0/8"] });
        let (status, answer) =
            json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {answer}");
        assert_eq!(
            answer["type"],
            format!("/problems/{kind}"),
            "{key}: {answer}"
        );
        assert_eq!(answer["setting"], setting, "{answer}");
    }
    assert_eq!(meta_of(&served), before);
}

/// A key of another kind inside `member` or a profile is refused by the check of the revision at
/// its place, and a profile with a key of no table at the place of its entry.
#[tokio::test]
async fn a_bad_key_of_a_table_is_refused_at_its_place() {
    let served = served_with(Role::Operator, &[("catalog", CATALOG)]);
    for (body, place) in [
        (json!({"member": {"zonemd": "verify"}}), "member.zonemd"),
        (
            json!({"group": [{"name": "a"}, {"name": "b", "colour": 1}]}),
            "group[1]",
        ),
    ] {
        let (status, answer) =
            json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(answer["setting"], place, "{answer}");
    }
}

/// The catalog of the tests with `[member]` as `body`, in place of its settings and its rule.
fn with_member(body: &str) -> String {
    CATALOG.replace(
        "[member]\nmin_refresh = 900\nquery_from = [\"192.168.1.0/24\"]\n\
         [[member.transfer.allow]]\nfrom = [\"10.1.0.0/16\"]\n",
        body,
    )
}

/// `take` of `member`, `true` too, is `422 invalid-configuration` at `member.take`, at `member`
/// where the body names `transfer`, and a
/// `[member]` that closes the transfers of every member stays in the file byte for byte. Break:
/// `take = true` left out of both tables, with no refusal, which wrote an empty `[member]`.
#[tokio::test]
async fn take_of_member_is_refused_and_the_file_stays() {
    let catalog = with_member("[member]\n[member.transfer]\n");
    let served = served_with(Role::Operator, &[("catalog", &catalog)]);
    let before = meta_of(&served);
    assert!(before.contains("[member]\n[member.transfer]\n"), "{before}");
    for body in [
        json!({"member": {"take": true}}),
        json!({"member": {"take": false}}),
        json!({"member": {"take": true, "transfer": {"allow": []}}}),
    ] {
        let (status, answer) =
            json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(
            answer["type"], "/problems/invalid-configuration",
            "{answer}"
        );
        // A body that names `transfer` keeps the place by the keys of the files alone.
        let place = match body.to_string().contains("transfer") {
            true => "member",
            false => "member.take",
        };
        assert_eq!(answer["setting"], place, "{answer}");
        assert_eq!(meta_of(&served), before, "{body}");
    }
}

/// An empty `[member]`: the read sends it back as `{}`, which keeps the file byte for byte, and
/// `member` sent as `null` takes the same table out. Break: the check that keeps the file asked on
/// a `null` too.
#[tokio::test]
async fn member_null_takes_an_empty_member_out() {
    let catalog = with_member("# the member table\n[member]\n");
    let served = served_with(Role::Operator, &[("catalog", &catalog)]);
    let before = meta_of(&served);
    let read = json_of(&served, get("/api/zones/catalog")).await.1;
    assert_eq!(read["catalog"]["member"], json!({}), "{read}");
    let body = json!({"member": read["catalog"]["member"]});
    let (status, answer) = json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(meta_of(&served), before);
    let body = json!({"member": null});
    let (status, answer) = json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let after = meta_of(&served);
    assert!(!after.contains("[member]"), "{after}");
    assert!(after.contains("[[group]]\nname = \"slow\""), "{after}");
}
