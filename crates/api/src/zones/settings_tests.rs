//! The settings of the `zone.toml` of a primary zone in `GET /api/zones/{id}`: `default_ttl`,
//! `serial_scheme` and `update`, each as the file wrote it, and the zones that carry none of them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use serde_json::{Value, json};
use tadoru_core::Role;
use tadoru_core::UnixSeconds;
use utoipa::OpenApi as _;

use super::tests::{call, four_zones_as, get};

/// Replace the file `path` of the configuration with `content`, in one revision.
fn write(manager: &config::ConfigManager, id: &str, path: &str, content: &str) {
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(id).unwrap(),
                origin: tadoru_core::ChangeOrigin::Api {
                    user: "tester".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from(path),
                    content: content.to_owned(),
                },
            },
            UnixSeconds::new(500),
        )
        .unwrap();
}

/// Give `static-zone` the `zone.toml` of a primary with the extra keys `keys`.
fn keys_of_static(manager: &config::ConfigManager, id: &str, keys: &str) {
    write(
        manager,
        id,
        "zones/static-zone/zone.toml",
        &format!("name = \"static.test\"\nkind = \"primary\"\n{keys}"),
    );
}

/// The read of one zone.
async fn row(router: &Router, zone: &str) -> Value {
    let (status, _, body) = call(router, get(&format!("/api/zones/{zone}"))).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// A file that names each key gives it in `set`, and `in_force` equals it, though `[zones]` names
/// others. Break: `in_force` read from `[zones]` alone, or `set` left null.
#[tokio::test]
async fn a_file_that_names_each_key_gives_it_in_set_and_in_force() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    write(
        &manager,
        "zones-table",
        "server.toml",
        "[zones]\ndefault_ttl = 600\nserial = \"unixtime\"\n",
    );
    keys_of_static(&manager, "keys", "default_ttl = 900\nserial = \"date\"\n");
    let read = row(&router, "static-zone").await;
    assert_eq!(read["default_ttl"], json!({"set": 900, "in_force": 900}));
    assert_eq!(
        read["serial_scheme"],
        json!({"set": "date", "in_force": "date"}),
        "{read}"
    );
}

/// A file that names none gives `set` null, and `in_force` from `[zones]`, and the built-in value
/// where `[zones]` names none. Break: a default of the code in place of `[zones]`.
#[tokio::test]
async fn a_file_that_names_none_takes_the_zones_table() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let built_in = row(&router, "static-zone").await;
    assert_eq!(
        built_in["default_ttl"],
        json!({"set": null, "in_force": 3600})
    );
    assert_eq!(
        built_in["serial_scheme"],
        json!({"set": null, "in_force": "increment"}),
        "{built_in}"
    );
    write(
        &manager,
        "zones-table",
        "server.toml",
        "[zones]\ndefault_ttl = 600\nserial = \"unixtime\"\n",
    );
    let read = row(&router, "static-zone").await;
    assert_eq!(read["default_ttl"], json!({"set": null, "in_force": 600}));
    assert_eq!(
        read["serial_scheme"],
        json!({"set": null, "in_force": "unixtime"}),
        "{read}"
    );
    // A file with no `[update]` table reads: both parts null, so it differs from a file that
    // did not read, which has no `update` at all.
    assert_eq!(
        read["update"],
        json!({"allow": null, "aging": null}),
        "{read}"
    );
}

/// `[update.aging]` with `refresh_interval` alone gives `no_refresh_interval` null, not the 7 days
/// that the checked policy fills in. Break: the interval read from the checked policy.
#[tokio::test]
async fn an_interval_that_the_file_leaves_out_is_null() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    keys_of_static(
        &manager,
        "aging",
        "[[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"static.test\"]\ntypes = [\"*\"]\n\
         [update.aging]\nrefresh_interval = \"36h\"\n",
    );
    let read = row(&router, "static-zone").await;
    assert_eq!(
        read["update"]["aging"],
        json!({"no_refresh_interval": null, "refresh_interval": "36h"}),
        "{read}"
    );
}

/// `[update.aging]` with both intervals, beside a rule, gives both as written, and the rule too.
/// The file cannot hold `[update.aging]` with no rule: `config` refuses `[update]` with no
/// `[[update.allow]]`. Break: `aging` given only where the checked policy would hold it, or the
/// rule dropped.
#[tokio::test]
async fn aging_beside_a_rule_gives_both_intervals() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    keys_of_static(
        &manager,
        "aging-both",
        "[[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"static.test\"]\ntypes = [\"*\"]\n\
         [update.aging]\nno_refresh_interval = \"2d\"\nrefresh_interval = \"3d\"\n",
    );
    let read = row(&router, "static-zone").await;
    assert_eq!(
        read["update"]["aging"],
        json!({"no_refresh_interval": "2d", "refresh_interval": "3d"}),
        "{read}"
    );
    assert_eq!(
        read["update"]["allow"].as_array().unwrap().len(),
        1,
        "{read}"
    );
}

/// A rule whose `from` is written `2001:DB8::/32` and `192.0.2.1` gives that text back, with the
/// other keys as written, and a key that the rule leaves out is absent. The file cannot write
/// `10.0.0.1/8`: `config` refuses a range with host bits. Break: the canonical forms
/// `2001:db8::/32` and `192.0.2.1/32`.
#[tokio::test]
async fn a_rule_gives_its_text_and_not_its_canonical_form() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    keys_of_static(
        &manager,
        "rules",
        "[[update.allow]]\nfrom = [\"2001:DB8::/32\", \"192.0.2.1\"]\nnames = [\"WWW.static.test\"]\n\
         types = [\"a\", \"AAAA\"]\nudp = true\n\
         [[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"static.test\"]\ntypes = [\"*\"]\n",
    );
    let read = row(&router, "static-zone").await;
    assert_eq!(
        read["update"]["allow"],
        json!([
            {"from": ["2001:DB8::/32", "192.0.2.1"], "names": ["WWW.static.test"], "types": ["a", "AAAA"],
             "udp": true},
            {"from": ["192.0.2.1"], "names": ["static.test"], "types": ["*"]},
        ]),
        "{read}"
    );
}

/// `default_ttl` and `serial` sent back in a `PATCH` as the read gave them change no file and make
/// no revision. Break: a read in another form than the write.
#[tokio::test]
async fn what_the_read_gives_goes_back_in_a_patch_unchanged() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    keys_of_static(&manager, "keys", "default_ttl = 900\nserial = \"date\"\n");
    let read = row(&router, "static-zone").await;
    let file = manager
        .roots()
        .config
        .path
        .join("zones/static-zone/zone.toml");
    let before = (
        manager.generations().current().unwrap(),
        std::fs::read_to_string(&file).unwrap(),
    );
    let body = json!({
        "default_ttl": read["default_ttl"]["set"],
        "serial": read["serial_scheme"]["set"],
    });
    let (status, _, answer) = call(
        &router,
        axum::http::Request::builder()
            .method("PATCH")
            .uri("/api/zones/static-zone")
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{answer}");
    assert_eq!(
        (
            manager.generations().current().unwrap(),
            std::fs::read_to_string(&file).unwrap()
        ),
        before,
        "{answer}"
    );
}

/// A `zone.toml` of the revision that a test damages on disk gives the row with no `update`, and
/// one error line in the log. The rest of the row answers. Break: a read that fails the whole row,
/// or one that gives no line.
#[tokio::test]
async fn a_file_that_does_not_read_gives_no_update_and_one_line() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    keys_of_static(&manager, "keys", "default_ttl = 900\n");
    let revision = manager.generations().current().unwrap().unwrap();
    let held = manager
        .generations()
        .directory(revision)
        .join("zones/static-zone/zone.toml");
    std::fs::remove_file(&held).unwrap();
    std::fs::write(&held, "name = [ damaged hunter2\n").unwrap();
    let read = row(&router, "static-zone").await;
    assert!(read.get("update").is_none(), "{read}");
    assert_eq!(read["default_ttl"]["set"], 900, "{read}");
    let logged = kept.text();
    let lines: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("the update rules of a zone were not read"))
        .collect();
    assert_eq!(lines.len(), 1, "{logged}");
    assert!(lines[0].contains("ERROR"), "{logged}");
    assert!(!logged.contains("hunter2"), "{logged}");
}

/// The schema does not mark `update` `readOnly`, because `PATCH` writes it, and not required, and
/// its parts are required and nullable. Break: `read_only` back on the field.
#[test]
fn the_schema_offers_update_to_a_write() {
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    let row = &schemas["ZoneRow"];
    let update = &row["properties"]["update"];
    assert!(update.is_object(), "{row}");
    assert!(!update.to_string().contains("readOnly"), "{update}");
    for field in ["update", "default_ttl", "serial_scheme"] {
        let required = row["required"].as_array().unwrap();
        assert!(!required.iter().any(|name| name == field), "{field}");
    }
    let table = &schemas["UpdateRow"];
    let required: Vec<&str> = table["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    assert_eq!(required, ["allow", "aging"], "{table}");
    assert!(crate::reference::nullable(&table["properties"]["allow"]));
    let aging = &schemas["UpdateAgingRow"];
    for field in ["no_refresh_interval", "refresh_interval"] {
        assert!(
            crate::reference::nullable(&aging["properties"][field]),
            "{aging}"
        );
    }
    for name in ["DefaultTtlRow", "SerialSchemeRow"] {
        assert!(
            crate::reference::nullable(&schemas[name]["properties"]["set"]),
            "{name}"
        );
    }
}

/// The list carries none of the three fields, and neither does a zone of a kind that is not a
/// primary: a catalog zone, a stub. Break: the fields on every row.
#[tokio::test]
async fn the_list_and_the_zones_that_are_not_primary_carry_none() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let files = vec![
        config::Payload::CreateFile {
            path: "zones/cat/zone.toml".into(),
            content: "name = \"catalog.invalid\"\nkind = \"catalog\"\n".into(),
        },
        config::Payload::CreateFile {
            path: "zones/corp-stub/zone.toml".into(),
            content: "name = \"corp.example\"\nkind = \"stub\"\n".into(),
        },
        config::Payload::CreateFile {
            path: "zones/corp-stub/records.zone".into(),
            content:
                "corp.example. 300 IN NS ns.corp.example.\nns.corp.example. 300 IN A 192.0.2.53\n"
                    .into(),
        },
    ];
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("others").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(600),
        )
        .unwrap();
    for zone in ["cat", "corp-stub"] {
        let read = row(&router, zone).await;
        for key in ["default_ttl", "serial_scheme", "update"] {
            assert!(read.get(key).is_none(), "{zone} has {key}: {read}");
        }
    }
    // The control: the primary of the same server has all three.
    let primary = row(&router, "static-zone").await;
    for key in ["default_ttl", "serial_scheme", "update"] {
        assert!(primary.get(key).is_some(), "{key}: {primary}");
    }
    let (status, _, body) = call(&router, get("/api/zones")).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    let list: Vec<Value> = serde_json::from_str(&body).unwrap();
    assert!(list.len() >= 6, "{body}");
    for row in list {
        for key in ["default_ttl", "serial_scheme", "update"] {
            assert!(row.get(key).is_none(), "the list has {key}: {row}");
        }
    }
}

/// A secondary zone and the local root carry none of the three fields. Break: the fields on every
/// zone of the snapshot.
#[cfg(debug_assertions)]
mod hooked {
    use super::*;
    use crate::zone_local_root::tests::harness::{RECURSE, ROOT_META, rooted};
    use crate::zone_secondary::tests::{PLAIN_META, served_with};

    #[tokio::test]
    async fn a_secondary_and_the_local_root_carry_none() {
        let served = served_with(Role::Viewer, &[("copy-test", PLAIN_META)]);
        let read = row(&served.router(), "copy-test").await;
        assert_eq!(read["kind"], "secondary", "{read}");
        for key in ["default_ttl", "serial_scheme", "update"] {
            assert!(read.get(key).is_none(), "{key}: {read}");
        }
        let control = row(&served.router(), "plain-test").await;
        assert!(control.get("update").is_some(), "{control}");
        let rooted = rooted(Role::Viewer, ROOT_META, RECURSE);
        let read = rooted.one().await;
        assert_eq!(read["kind"], "local_root", "{read}");
        for key in ["default_ttl", "serial_scheme", "update"] {
            assert!(read.get(key).is_none(), "{key}: {read}");
        }
    }
}
