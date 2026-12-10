//! The readers of the zones of a config root, through held directories. A hook makes
//! each change between two steps of the read.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use super::{ZoneId, parts_in_root, parts_under};
use crate::walk::{Point, hook};

const RECORDS: &str = "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 \
                       604800 300 )\n@ IN NS ns.home.arpa.\nns IN A 192.168.1.2\n";

/// A config root with the zone `home-arpa`, and beside it a directory outside the root with
/// the files of a zone of the same names and other text.
fn tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    let zone = root.join("zones/home-arpa");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
    std::fs::write(zone.join("records.zone"), RECORDS).unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
    std::fs::write(
        outside.join("records.zone"),
        format!("; outside\n{RECORDS}"),
    )
    .unwrap();
    (dir, root, outside)
}

/// Swap the zone directory for a link to `outside` once, at `point` of the step `at`.
fn swap_at(
    dir: &Path,
    root: &Path,
    outside: &Path,
    at: PathBuf,
    point: Point,
) -> crate::walk::Hooked {
    let zone = root.join("zones/home-arpa");
    let moved = dir.join("moved");
    let outside = outside.to_path_buf();
    let mut once = true;
    hook(move |path, reached| {
        if once && reached == point && path == at {
            once = false;
            std::fs::rename(&zone, &moved).unwrap();
            symlink(&outside, &zone).unwrap();
        }
    })
}

/// The reader of the import refuses a zone directory swapped for a link, before its open or
/// after its listing, and the same tree with no swap reads the zone. The reads by path read the
/// zone outside the root, so the import compared a text nobody wrote there.
#[test]
fn the_reader_of_one_zone_refuses_a_directory_swapped_for_a_link() {
    let id = ZoneId::new("home-arpa").unwrap();
    let (_dir, root, _) = tree();
    let parts = parts_in_root(&root, &id).unwrap();
    assert_eq!(parts.records.as_deref(), Some(RECORDS));

    let zone = PathBuf::from("zones/home-arpa");
    for (at, point) in [
        (zone.clone(), Point::Directory),
        (zone.join("records.zone"), Point::File),
    ] {
        let (dir, root, outside) = tree();
        let _hooked = swap_at(dir.path(), &root, &outside, root.join(&at), point);
        let error = parts_in_root(&root, &id)
            .expect_err("the link was followed")
            .to_string();
        assert!(
            error.contains("zones/home-arpa") && error.contains("symbolic link"),
            "{point:?}: {error}"
        );
    }
}

/// The reader of every zone refuses a zone directory swapped for a link after its listing.
#[test]
fn the_reader_of_every_zone_refuses_a_directory_swapped_for_a_link() {
    let (_dir, root, _) = tree();
    assert_eq!(parts_under(&root).unwrap().len(), 1);

    let (dir, root, outside) = tree();
    let at = root.join("zones/home-arpa/records.zone");
    let _hooked = swap_at(dir.path(), &root, &outside, at, Point::File);
    let error = parts_under(&root)
        .expect_err("the link was followed")
        .to_string();
    assert!(
        error.contains("zones/home-arpa") && error.contains("symbolic link"),
        "{error}"
    );
}
