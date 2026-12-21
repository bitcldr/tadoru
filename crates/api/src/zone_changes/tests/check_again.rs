//! The tests of a change whose revision moves between its check and its landing.

use super::*;
use tadoru_core::Revision;

/// A route that checked a primary against a revision that another writer moved, so that the
/// zone is now a learned stub, checks again rather than submitting what it checked. A deletion,
/// which takes a stub too, deletes the stub by the files of the revision that runs, `zone.toml`
/// alone. A deletion that submitted the list it checked, with no revision under it, would ask
/// for the `records.zone` of the primary and fail. Review found the stub deleted or changed by
/// a check made before it. A change lands on the stub as the applier judges its files: `enabled`
/// turns the stub off and brings no `records.zone` back, and `default_ttl`, a key of a primary,
/// is a 422. These check the kind of the files that land; the try again
/// itself is held by `a_change_tries_again_where_the_revision_moved`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_change_that_lands_after_the_check_is_checked_again() {
    for (method, body) in [
        ("DELETE", ""),
        ("PATCH", r#"{"enabled": false}"#),
        ("PATCH", r#"{"default_ttl": 600}"#),
    ] {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.zones().zone_view().unwrap();
        turn_into_a_stub(&manager);
        assert!(stub_of_static(&manager));
        let revision = manager.generations().current().unwrap().unwrap();
        stale_view(&manager, &before);
        let json = [("content-type", "application/json")];
        let (status, _, answer) =
            call(&router, send(method, "/api/zones/static-zone", &json, body)).await;
        let stub = || {
            manager
                .live()
                .unwrap()
                .snapshot()
                .stubs
                .iter()
                .find(|stub| stub.id().as_str() == "static-zone")
                .cloned()
        };
        match (method, body.contains("enabled")) {
            ("DELETE", _) => {
                assert_eq!(status, StatusCode::OK, "{answer}");
                assert!(!stub_of_static(&manager));
                assert_eq!(files_of(&manager, "static-zone"), (None, None));
                let applied: serde_json::Value = serde_json::from_str(&answer).unwrap();
                assert_eq!(
                    manager.generations().current().unwrap(),
                    applied["revision"].as_u64().map(Revision::new)
                );
            }
            (_, true) => {
                assert_eq!(status, StatusCode::OK, "{body}: {answer}");
                let applied: serde_json::Value = serde_json::from_str(&answer).unwrap();
                assert_eq!(applied["revision"], revision.value() + 1, "{body}");
                assert!(!stub().unwrap().enabled(), "{body}");
                let (meta, records) = files_of(&manager, "static-zone");
                assert!(meta.unwrap().contains("enabled = false"), "{body}");
                assert_eq!(records, None, "{body}");
            }
            (_, false) => {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
                assert!(answer.contains("is a key of a primary zone"), "{answer}");
                assert_eq!(manager.generations().current().unwrap(), Some(revision));
                assert!(stub().unwrap().enabled(), "{body}");
            }
        }
    }
}

/// A request that names the newest revision in `If-Match` is still held to the view that its
/// route checked: with `Live` at the revision that turned the primary into a learned stub and
/// the view of the zones a revision behind, a change that names the newest revision checks
/// again and lands on the stub, and a deletion that names it checks again too, and deletes the
/// stub by the files of the revision that runs. Review found `If-Match` dropping the base.
#[cfg(debug_assertions)]
#[tokio::test]
async fn if_match_does_not_skip_the_revision_of_the_check() {
    for (method, body) in [("DELETE", ""), ("PATCH", r#"{"enabled": false}"#)] {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.zones().zone_view().unwrap();
        turn_into_a_stub(&manager);
        let revision = manager.generations().current().unwrap().unwrap();
        stale_view(&manager, &before);
        let newest = crate::entity_tag::tag_of_for_tests(&manager, revision.value());
        let headers = [
            ("content-type", "application/json"),
            ("if-match", newest.as_str()),
        ];
        VIEW_READS.with(|reads| reads.set(0));
        let (status, _, answer) = call(
            &router,
            send(method, "/api/zones/static-zone", &headers, body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{method}: {answer}");
        if method == "DELETE" {
            assert!(!stub_of_static(&manager));
            assert_eq!(files_of(&manager, "static-zone"), (None, None));
            continue;
        }
        assert_eq!(VIEW_READS.with(std::cell::Cell::get), 2, "a try again");
        let applied: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(applied["revision"], revision.value() + 1);
        assert!(stub_of_static(&manager));
        assert_eq!(files_of(&manager, "static-zone").1, None);
    }
}
