//! The rule of the names that the walk of the config root skips.

use std::path::Path;

use super::*;

/// Each rule by a literal name, so the lists and these cases cannot move together. The rule of
/// `bootstrap.toml` is about the first component of a path, and a name alone never meets it.
#[test]
fn why_a_path_is_skipped() {
    let cases: [(&str, Option<Skipped>); 8] = [
        (".x", Some(Skipped::Starts("."))),
        ("x~", Some(Skipped::Ends("~"))),
        ("x.tmp", Some(Skipped::Ends(".tmp"))),
        ("bootstrap.toml", Some(Skipped::Bootstrap)),
        ("bootstrap.toml/x", Some(Skipped::Bootstrap)),
        ("notes/.x", Some(Skipped::Starts("."))),
        ("zones/a/bootstrap.toml", None),
        ("server.toml", None),
    ];
    for (path, why) in cases {
        assert_eq!(skipped(Path::new(path)), why, "{path}");
    }
    for (name, skip) in [
        (".x", true),
        ("x~", true),
        ("x.tmp", true),
        ("bootstrap.toml", false),
    ] {
        assert_eq!(
            skipped_name(std::ffi::OsStr::new(name)).is_some(),
            skip,
            "{name}"
        );
    }
}

#[test]
fn what_is_ignored_and_what_is_not() {
    for name in [
        ".server.toml.swp",
        "server.toml~",
        ".#server.toml",
        ".hidden/zone.toml",
        "zones/.git/config",
        ".server.toml.123.4.tmp",
    ] {
        assert!(
            skipped(Path::new(name)).is_some(),
            "{name} should be ignored"
        );
    }
    for name in ["server.toml", "node.toml", "zones/home-arpa/zone.toml"] {
        assert!(
            skipped(Path::new(name)).is_none(),
            "{name} should not be ignored"
        );
    }
}

/// Every shape the two lists hold is skipped on its own.
///
/// Each name here carries one shape and no other, so one rule cannot pass for the other. The
/// test above cannot do that: each of its names either starts with a dot or ends with a tilde,
/// so a build that read the first ending alone still passed it. Review found that.
#[test]
fn each_leftover_name_shape_is_skipped_on_its_own() {
    for start in SKIPPED_STARTS {
        let name = format!("{start}records.zone");
        assert!(
            skipped_name(std::ffi::OsStr::new(&name)).is_some(),
            "{name} is not skipped"
        );
    }
    for end in SKIPPED_ENDS {
        let name = format!("records.zone{end}");
        assert!(
            skipped_name(std::ffi::OsStr::new(&name)).is_some(),
            "{name} is not skipped"
        );
    }
    assert!(
        skipped_name(std::ffi::OsStr::new("records.zone")).is_none(),
        "a file somebody wrote is not skipped"
    );
}
