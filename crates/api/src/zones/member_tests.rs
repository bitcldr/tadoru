//! The object `replication` of a member of a secondary catalog zone: what its own `zone.toml`
//! writes, and not what it takes from its catalog, so the row sent back as a `PATCH` writes no key
//! of the catalog into the file of the member.

use axum::http::StatusCode;
use serde_json::Value;
use tadoru_core::Role;

use crate::zone_secondary::tests::served_with;
use crate::zones::tests::{call, get};

/// The catalog `catalog`, whose `[member]` writes a notify list and a transfer rule.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n\
                       [member]\nnotify = [\"192.0.2.80\"]\n\
                       [[member.transfer.allow]]\nfrom = [\"10.1.0.0/16\"]\n";

/// A member of `catalog` at `name`, with `lines` after its member keys.
fn member(name: &str, lines: &str) -> String {
    format!(
        "name = {name:?}\nkind = \"secondary\"\nmember_of = \"catalog\"\nmember_label = \
         \"xcagvnti\"\n{lines}"
    )
}

async fn replication(served: &crate::zone_secondary::tests::Served, id: &str) -> Value {
    let (status, _, body) = call(&served.router(), get(&format!("/api/zones/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let read: Value = serde_json::from_str(&body).unwrap();
    read["replication"].clone()
}

/// A member that takes `[member] notify` shows no `replication.notify`, and one that takes the
/// rules of `[member]` shows no `replication.transfer`. A member whose own file writes both shows
/// its own. Breaks: the mark of `notify` never set; the mark of `transfer` never set.
#[tokio::test]
async fn a_member_that_takes_member_notify_shows_no_replication_notify() {
    let taking = member("a.partner.example", "");
    let own = member(
        "b.partner.example",
        "notify = [\"192.0.2.81\"]\n[[transfer.allow]]\nfrom = [\"10.2.0.0/16\"]\n",
    );
    let served = served_with(
        Role::Viewer,
        &[("catalog", CATALOG), ("shop-a", &taking), ("shop-b", &own)],
    );
    let row = replication(&served, "shop-a").await;
    assert_eq!(row["notify"], Value::Null, "{row}");
    assert_eq!(row["transfer"], Value::Null, "{row}");
    let row = replication(&served, "shop-b").await;
    assert_eq!(row["notify"], serde_json::json!(["192.0.2.81:53"]), "{row}");
    assert_eq!(
        row["transfer"],
        serde_json::json!({"allow": [{"from": ["10.2.0.0/16"], "encrypted": false}]}),
        "{row}"
    );
}
