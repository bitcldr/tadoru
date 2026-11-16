//! The tests of `POST /api/blocking/import`, through the router of each door.

#![allow(clippy::unwrap_used, clippy::expect_used)]

/// The title of `invalid-import` is one, for the zone import, the merge of records and this import
/// (review IR-A-001).
#[test]
fn invalid_import_has_one_title() {
    let refused = super::unimportable(&config::list_import::Refused {
        line: Some(1),
        reason: String::from("is not a name"),
    });
    assert_eq!(refused.title, crate::zone_import::INVALID_IMPORT);
    assert_eq!(refused.title, "That file is not one this import can take");
}
