//! `PATCH /api/zones/{id}` of a member of a secondary catalog zone with the row that a read gave:
//! the `primaries` in force, sent back, spend no revision and keep the member on its catalog.

use axum::http::StatusCode;
use serde_json::{Value, json};
use tadoru_core::Role;

use super::tests::patch;
use crate::zone_secondary::tests::{Served, served_with};
use crate::zones::tests::{call, get};

/// The catalog `catalog`, whose `[member]` writes the primaries of its members.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n\
                       [member]\nprimaries = [\"10.0.0.1\", \"10.0.0.2\"]\n";

/// The member `shop`, which writes no primaries of its own.
const SHOP: &str = "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \
                    \"catalog\"\nmember_label = \"xcagvnti\"\n";

fn served() -> Served {
    served_with(Role::Operator, &[("catalog", CATALOG), ("shop", SHOP)])
}

/// The read of `id`, as JSON.
async fn read(router: &axum::Router, id: &str) -> Value {
    let (status, _, body) = call(router, get(&format!("/api/zones/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// The running revision.
fn running(served: &Served) -> u64 {
    served
        .manager
        .generations()
        .current()
        .unwrap()
        .unwrap()
        .value()
}

/// The `zone.toml` of `shop` in the running revision.
fn shop_file(served: &Served) -> String {
    let generations = served.manager.generations();
    let current = generations.current().unwrap().unwrap();
    let files = generations.files(current).unwrap();
    String::from_utf8(
        files[std::path::Path::new("zones/shop/zone.toml")]
            .0
            .clone(),
    )
    .unwrap()
}

/// A read of the member shows the primaries of `[member]`. The same list sent back with no
/// key spends no revision, and the member's file still writes no `primaries`. The control: another
/// list is a new revision. Break: the step of the echo left out, which writes the list in the
/// member's file.
#[tokio::test]
async fn a_row_of_a_member_sent_back_changes_nothing() {
    let served = served();
    let router = served.router();
    let row = read(&router, "shop").await;
    let primaries = row["secondary"]["primaries"].clone();
    assert_eq!(primaries, json!(["10.0.0.1:53", "10.0.0.2:53"]), "{row}");
    let before = running(&served);
    let body = json!({ "primaries": primaries }).to_string();
    let (status, _, answer) = call(&router, patch("shop", &body, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(running(&served), before, "{answer}");
    let file = shop_file(&served);
    assert!(!file.contains("primaries"), "{file}");
    let body = json!({ "primaries": ["10.0.0.3"] }).to_string();
    let (status, _, answer) = call(&router, patch("shop", &body, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(running(&served) > before, "{answer}");
}
