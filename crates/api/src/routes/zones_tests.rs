#![allow(clippy::unwrap_used, clippy::expect_used)]

use utoipa::OpenApi as _;

use super::{PATHS, ZonesDoc};

/// The paths that `ZonesDoc` documents are the paths that `PATHS` lists, and the document of the API
/// holds each of them with the same methods, whatever its modifiers add to the words. The moved routes then say in two places what they said
/// in one.
#[test]
fn the_document_of_the_zone_routes_matches_its_paths() {
    let zones = ZonesDoc::openapi();
    let whole = crate::routes::ApiDoc::openapi();
    let mut documented: Vec<&str> = zones.paths.paths.keys().map(String::as_str).collect();
    documented.sort_unstable();
    let mut listed = PATHS.to_vec();
    listed.sort_unstable();
    assert_eq!(documented, listed);
    for (path, item) in &zones.paths.paths {
        let in_whole = whole.paths.paths.get(path).expect("a path of the document");
        let methods = |item: &utoipa::openapi::path::PathItem| {
            let value = serde_json::to_value(item).unwrap();
            value
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(methods(item), methods(in_whole), "{path}");
    }
}
