//! The rules of `[member]` and of `[[group]]` of a secondary catalog zone hold no channel and no
//! client certificate in this build: their read leaves both out, so the read sent back whole is
//! taken, and a `PATCH` that names either is refused at its place.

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

fn revision(served: &Served) -> u64 {
    (served.manager.generations().current().unwrap().unwrap()).value()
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

/// The catalog of the tests, whose profile `slow` has a rule too.
fn catalog() -> String {
    CATALOG.replace(
        "[[group]]\nname = \"slow\"\nmin_refresh = 3600\n",
        "[[group]]\nname = \"slow\"\nmin_refresh = 3600\n\
         [[group.transfer.allow]]\nfrom = [\"10.3.0.0/16\"]\n",
    )
}

/// The read of a secondary catalog zone gives the rules of `member` and `group` with `from` alone,
/// with no `encrypted` and no `client_certificate`, and sent back whole it spends no revision and
/// keeps the file. Break: the rows of a profile built as the rows of a zone, with `encrypted:
/// false`, which the check of the file refuses in a profile.
#[tokio::test]
async fn the_read_of_the_profiles_sent_back_whole_spends_no_revision() {
    let served = served_with(Role::Operator, &[("catalog", &catalog())]);
    let read = json_of(&served, get("/api/zones/catalog")).await.1;
    assert_eq!(
        read["catalog"]["member"]["transfer"],
        json!({"allow": [{"from": ["10.1.0.0/16"]}]}),
        "{read}"
    );
    assert_eq!(
        read["catalog"]["group"][0]["transfer"],
        json!({"allow": [{"from": ["10.3.0.0/16"]}]}),
        "{read}"
    );
    let before = (revision(&served), meta_of(&served));
    let body = json!({"member": read["catalog"]["member"], "group": read["catalog"]["group"]});
    let (status, answer) = json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{body}: {answer}");
    assert_eq!((revision(&served), meta_of(&served)), before, "{body}");
}

/// A `PATCH` of a profile whose rule names `encrypted`, `false` included, or a pin, is 422 at the
/// place of the key, in the words of the check of the file, and spends no revision. Control: the
/// same rule without the key is taken. Break: the refusal of a profile left out.
#[tokio::test]
async fn a_patch_of_a_profile_with_a_channel_is_refused_at_its_place() {
    let served = served_with(Role::Operator, &[("catalog", &catalog())]);
    let pin = dns_proto::KeyPin::new([1; 32]).to_string();
    let words = "a rule of a member names no channel and no client certificate in this build. \
                 Write the rule in the zone.toml of the member";
    for (body, place) in [
        (
            json!({"member": {"transfer": {"allow": [{"from": ["10.1.0.0/16"], "encrypted": true}]}}}),
            "member.transfer.allow[0].encrypted",
        ),
        (
            json!({"member": {"transfer": {"allow": [{"from": ["10.1.0.0/16"], "encrypted": false}]}}}),
            "member.transfer.allow[0].encrypted",
        ),
        (
            json!({"group": [{"name": "slow", "transfer": {"allow": [{"from": ["10.3.0.0/16"]}, {"client_certificate": [pin]}]}}]}),
            "group[0].transfer.allow[1].client_certificate",
        ),
    ] {
        let before = revision(&served);
        let (status, answer) =
            json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(answer["setting"], place, "{answer}");
        assert_eq!(answer["detail"], words, "{answer}");
        assert_eq!(revision(&served), before, "{body}");
    }
    let body = json!({"member": {"transfer": {"allow": [{"from": ["10.2.0.0/16"]}]}}});
    let (status, answer) = json_of(&served, patch("/api/zones/catalog", &body.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}
