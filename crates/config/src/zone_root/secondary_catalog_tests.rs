//! The check of one zone directory of the kind `secondary_catalog`, beside the texts that it
//! reads, which the tests of the kind in `zones` keep too.

use super::*;

const CATALOG_TEXT: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                            primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";

/// The `zone.toml` of a secondary catalog zone with `primaries` and with no `member_names`, for a
/// test of `member_names`.
const NO_NAMES: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                        primaries = [\"192.0.2.53\"]\n";

/// Test 13. `tadoru config validate` of the folder of a secondary catalog zone refuses the kind,
/// naming `kind`, with the way out of a secondary, as the write path of this build does, and names
/// a fault of its keys first. Break: the refusal of the kind taken out of the check of one zone.
#[test]
fn check_one_refuses_a_secondary_catalog_that_reads() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(DIR).join("partner");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), CATALOG_TEXT).unwrap();
    let refused = check_one(&directory).expect_err("a secondary catalog zone");
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
    assert!(
        refused.to_string().contains(
            "is \"secondary_catalog\", a kind of zone that this build reads and does not serve \
             yet. Delete the zone, or make it again as a secondary"
        ),
        "{refused}"
    );
    std::fs::write(
        directory.join(META),
        format!("{NO_NAMES}member_names = []\n"),
    )
    .unwrap();
    let refused = check_one(&directory).expect_err("a bad member_names");
    assert_eq!(
        refused.setting.as_deref(),
        Some("member_names"),
        "{refused}"
    );
}
