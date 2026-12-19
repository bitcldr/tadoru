//! The key of the primaries in the secondaries of a set, as the refresh task reads them: the key
//! of a secondary, the key that a member writes in its own `zone.toml` beside the primaries of its
//! catalog, and none for a secondary catalog zone.

use super::*;
use crate::zone_defaults::ZoneDefaults;

/// The `zone.toml` of zone `id`, with `text`.
fn meta_file(id: &str, text: &str) -> (String, String) {
    (format!("{DIR}/{id}/{META}"), String::from(text))
}

/// The secondaries of the set of `files`, by their id, with an empty `[zones]`.
fn listed(files: &[(String, String)]) -> BTreeMap<String, SecondaryZone> {
    let mut parts = BTreeMap::new();
    for (path, text) in files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    secondaries_in(Path::new(""), &parts, &ZoneDefaults::default())
        .expect("the secondaries")
        .into_iter()
        .map(|secondary| (secondary.id().as_str().to_owned(), secondary))
        .collect()
}

/// A secondary gives the key that it names, in lower case. A member gives the key of its own
/// file beside the primaries of its catalog, never one of its catalog, and a member that names
/// none gives none. A secondary catalog zone gives none. Break: the copy keys of a secondary give
/// no key.
#[test]
fn each_secondary_gives_the_key_of_its_own_file() {
    let files = [
        meta_file(
            "corp",
            "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n\
             primary_key = \"XFR.Corp.Example.\"\n",
        ),
        meta_file(
            "catalog",
            "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
             primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n",
        ),
        meta_file(
            "shop",
            "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
             member_label = \"xcagvnti\"\nprimary_key = \"shop.partner.example\"\n",
        ),
        meta_file(
            "bare",
            "name = \"bare.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
             member_label = \"xcagvntj\"\n",
        ),
    ];
    let listed = listed(&files);
    let key = |id: &str| listed[id].primary_key().map(ToString::to_string);
    assert_eq!(key("corp").as_deref(), Some("xfr.corp.example."));
    assert_eq!(key("shop").as_deref(), Some("shop.partner.example."));
    assert_eq!(key("bare"), None);
    assert_eq!(key("catalog"), None);
    assert_eq!(
        listed["shop"]
            .primaries()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.0.0.4:53"],
        "the member takes the primaries of its catalog"
    );
}
