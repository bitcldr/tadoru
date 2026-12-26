//! The other kinds of zone for a caller with a right on one zone: a secondary, a stub, the local root and
//! the two kinds of catalog zone. The servers of these tests are those of a debug build.

use axum::http::{Method, StatusCode};
use state::Grants;
use tadoru_core::rights::{Level, Section};
use tadoru_core::{Role, UnixSeconds};

use super::zone_tests::{limited_with, on, send, walk_hidden};
use super::*;

/// The same for the other kinds: a secondary, a stub, the local root, and the two kinds of catalog zone.
/// Break: give one of them words of its own before the question.
#[tokio::test]
async fn a_hidden_zone_of_each_kind_is_not_there() {
    let served = crate::zone_secondary::tests::served_with(
        Role::Operator,
        &[
            (
                "copy",
                "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.9\"]\n",
            ),
            (
                "stub",
                "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
            ),
            ("root", "name = \".\"\nkind = \"local_root\"\n"),
            ("made", "name = \"cat.invalid\"\nkind = \"catalog\"\n"),
            ("taken", crate::zone_consumer::read_tests::CATALOG),
        ],
    );
    let (token, _) = limited_with(&served.state, &on("plain.test", Level::Delete));
    let router = crate::testing::router(served.state.clone(), Door::Api);
    walk_hidden(&router, &token, &["copy", "stub", "root", "made", "taken"]).await;
}

/// The row of a zone names no catalog zone that the caller cannot view, and says nothing of what the
/// zone is to it. With the catalogs visible too, the row is the one that a viewer of every zone reads.
/// Break: leave out one of the fields.
#[tokio::test]
async fn a_row_names_no_hidden_catalog() {
    let (served, _) = crate::zone_consumer::read_tests::with_catalogs(Role::Operator);
    let write = |id: &str, text: String| {
        let change = config::Command {
            id: config::CommandId::new(id).unwrap(),
            origin: config::ChangeOrigin::Api {
                user: String::from("op"),
            },
            authority: config::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/plain-test/zone.toml"),
                content: text,
            },
        };
        let now = UnixSeconds::new(crate::routes::now_seconds());
        served.manager.submit(change, now).unwrap();
    };
    let router = crate::testing::router(served.state.clone(), Door::Api);
    let zone = |name: &str| (dns_proto::Name::from_text(name).unwrap(), Level::View);
    let read = async |grants: Grants| {
        let (token, _) = limited_with(&served.state, &grants);
        let one = (&Method::GET, "/api/zones/shop-a");
        let (status, _, one) = send(&router, &token, one, &[], "").await;
        assert_eq!(status, StatusCode::OK, "{one}");
        let list = (&Method::GET, "/api/zones");
        let (_, _, list) = send(&router, &token, list, &[], "").await;
        let rows: Vec<serde_json::Value> = serde_json::from_str(&list).unwrap();
        let row = rows.into_iter().find(|row| row["id"] == "shop-a").unwrap();
        (
            serde_json::from_str::<serde_json::Value>(&one).unwrap(),
            row,
        )
    };
    let own = zone("a.partner.example");
    let (one, row) = read(Grants::new([], [own.clone()]).unwrap()).await;
    for row in [&one, &row] {
        for key in [
            "catalog",
            "member_of",
            "made_by",
            "member",
            "catalog_groups",
            "catalog_epoch",
        ] {
            assert!(row.get(key).is_none(), "{key}: {row}");
        }
    }
    let both = [own, zone("cat.invalid"), zone("catalog.partner.example")];
    let seen = read(Grants::new([], both).unwrap()).await;
    let every = read(Grants::new([(Section::Zones, Level::View)], []).unwrap()).await;
    assert_eq!(seen, every);
    assert_eq!(seen.0["made_by"], "catalog");
    assert_eq!(seen.0["member_of"], "cat");
    assert!(seen.0.get("member").is_some());

    // A primary that writes each key of a catalog zone, and the id of the one that it leaves.
    let keys = "catalog = \"cat\"\ncatalog_groups = [\"g\"]\ncatalog_epoch = 3\n\
                catalog_leaving = \"cat-empty\"\n";
    write(
        "keys",
        format!("name = \"plain.test\"\nkind = \"primary\"\n{keys}"),
    );
    let plain = async |grants: Grants| {
        let (token, _) = limited_with(&served.state, &grants);
        let ask = (&Method::GET, "/api/zones/plain-test");
        let (status, _, body) = send(&router, &token, ask, &[], "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()
    };
    let every = plain(Grants::new([(Section::Zones, Level::View)], []).unwrap()).await;
    let own = plain(on("plain.test", Level::View)).await;
    for key in [
        "catalog",
        "member_of",
        "catalog_groups",
        "catalog_epoch",
        "catalog_leaving",
    ] {
        assert!(every.get(key).is_some(), "{key}: {every}");
        assert!(own.get(key).is_none(), "{key}: {own}");
    }
}

/// What a secondary catalog zone says of zones that the caller cannot view: a member that meets one of
/// them has the reason `withheld`, and so has a sync that failed, in fixed words. A viewer of every zone
/// reads the reasons, and the reasons of the catalog itself stay for everybody. Break: give the object
/// as it is.
#[tokio::test]
async fn a_catalog_tells_of_no_hidden_zone() {
    use zone::catalog::{CatalogReport, CatalogState, Label, Reason, Refused};
    let (served, reports) = crate::zone_consumer::read_tests::with_catalogs(Role::Operator);
    for state in [CatalogState::Failed, CatalogState::OverLimit] {
        let mut report = CatalogReport::new(state);
        report.reason = Some(String::from("zone hidden-one holds a DNAME"));
        let refused = |name: &str, reason| {
            let name = dns_proto::Name::from_text(name).unwrap();
            Refused::new(name, Label::new(b"aaaa").unwrap(), reason)
        };
        let hidden = zone::ZoneId::new("hidden-one").unwrap();
        report.set_refused(&[
            refused("b.test", Reason::Clash { zone: hidden }),
            refused("c.test", Reason::OutOfScope),
        ]);
        crate::zone_consumer::read_tests::store(&reports, vec![("catalog", report)]);
        let router = crate::testing::router(served.state.clone(), Door::Api);
        let read = async |grants: Grants| {
            let (token, _) = limited_with(&served.state, &grants);
            let ask = (&Method::GET, "/api/zones/catalog");
            let (status, _, body) = send(&router, &token, ask, &[], "").await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let body: serde_json::Value = serde_json::from_str(&body).unwrap();
            let catalog = &body["catalog"];
            let reasons: Vec<_> = catalog["refused"]
                .as_array()
                .unwrap()
                .iter()
                .map(|refused| refused["reason"].as_str().unwrap().to_owned())
                .collect();
            (reasons, catalog["reason"].as_str().unwrap().to_owned())
        };
        let every = Grants::new([(Section::Zones, Level::View)], []).unwrap();
        let (reasons, reason) = read(every).await;
        assert_eq!(reasons, ["clash", "out-of-scope"]);
        assert!(reason.contains("hidden-one"), "{reason}");
        let (reasons, reason) = read(on("catalog.partner.example", Level::View)).await;
        assert_eq!(reasons, ["withheld", "out-of-scope"]);
        assert!(!reason.contains("hidden-one"), "{reason}");
    }
}

/// A catalog zone in use gets another name while its deletion runs. The refusal names the zones that use
/// it, and must not go out to a caller of the old name. Break: ask once.
#[tokio::test]
async fn a_catalog_that_moves_during_its_deletion_is_not_there() {
    let (served, _) = crate::zone_consumer::read_tests::with_catalogs(Role::Operator);
    let router = crate::testing::router(served.state.clone(), Door::Api);
    let (token, _) = limited_with(&served.state, &on("cat.invalid", Level::Delete));
    let manager = std::sync::Arc::clone(&served.manager);
    let step = move || {
        let file = |id: &str, text: &str| config::Payload::ReplaceFile {
            path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
            content: text.to_owned(),
        };
        let change = config::Command {
            id: config::CommandId::new("move").unwrap(),
            origin: config::ChangeOrigin::Api {
                user: String::from("op"),
            },
            authority: config::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: file("cat", "name = \"moved.invalid\"\nkind = \"catalog\"\n"),
        };
        let now = UnixSeconds::new(crate::routes::now_seconds());
        manager.submit(change, now).unwrap();
    };
    crate::zone_consumer::BEFORE_THE_DELETE.with(|steps| steps.borrow_mut().push(Box::new(step)));
    let ask = async |id: &str| {
        let path = format!("/api/zones/{id}");
        let answer = send(&router, &token, (&Method::DELETE, &path), &[], "").await;
        (answer.0, answer.2.replace(id, "ID"))
    };
    let got = ask("cat").await;
    assert_eq!(got, ask("xxx").await);
    assert_eq!(got.0, StatusCode::NOT_FOUND);
}
