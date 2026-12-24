//! The one reader of the mark of a restore: each older form reads as the builds that wrote it read
//! it, no older mark reads as the form of a newer build, the bound holds every mark that a build
//! wrote, and a mark of a newer build refuses.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use rand::{Rng as _, SeedableRng as _};
use tadoru_core::{Revision, UnixSeconds};

use super::mark::{MOST_BYTES, TAG};
use super::{
    Entry, Manifest, Mark, PinnedRoot, UNFINISHED, fingerprint, mark_allows, marked_node_witness,
    unfinished_archive, unfinished_fingerprint,
};
use crate::control::NodeMark;

/// A manifest with one sealed entry, `secrets/zone.key`.
fn manifest() -> Manifest {
    Manifest {
        version: String::from("0.9.0"),
        revision: Revision::new(4),
        created: UnixSeconds::new(1),
        encryption: None,
        entries: vec![Entry {
            path: PathBuf::from("secrets/zone.key"),
            bytes: 1,
            blake3: String::new(),
            encrypted: true,
        }],
        telemetry_copied_at: None,
        node: None,
    }
}

/// A state root that holds `text` as its mark, pinned.
fn marked(text: &[u8]) -> (tempfile::TempDir, PinnedRoot) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(UNFINISHED), text).unwrap();
    let pinned = PinnedRoot::open(dir.path()).unwrap();
    (dir, pinned)
}

/// The mark of the first form, the text of the writer of the builds before b6285733e.
fn form_1(fp: &str, archive: &str) -> String {
    format!(
        "{fp}\nA restore of {archive} started and did not finish.\nRun the same archive again to \
         finish it. This server will not serve until it is gone.\n"
    )
}

/// The mark of the second form, the text of the writer of the builds to 2462680fd.
fn form_2(fp: &str, sealed: &str, archive: &str) -> String {
    format!(
        "{fp}\nsealed: {sealed}\nA restore of {archive} started and did not finish.\nRun the same \
         archive again to finish it, with the passphrase file of the first run where it had one. \
         This server will not serve until it is gone.\n"
    )
}

/// The mark of the third form, the text of the writer of this build.
fn form_3(fp: &str, sealed: &str, node: &str, archive: &str) -> String {
    format!(
        "{fp}\nsealed: {sealed}\nnode witness: {node}\nA restore of {archive} started and did not \
         finish.\nRun the same archive again to finish it, with the passphrase file of the first \
         run where it had one. This server will not serve until it is gone.\n"
    )
}

/// Each older form gives the readers the answers that the builds of today give: the
/// fingerprint, the sealed list as `mark_allows` judges it, the node line and the hint.
#[test]
fn each_older_form_reads_as_today() {
    let manifest = manifest();
    let fp = fingerprint(&manifest);
    let key = PathBuf::from("secrets/zone.key");

    // The first form: no sealed line, no node line. Only a run that seals none finishes it.
    let (_dir, pinned) = marked(form_1(&fp, "/backups/a.tar.gz").as_bytes());
    assert_eq!(
        unfinished_fingerprint(&pinned).as_deref(),
        Some(fp.as_str())
    );
    assert_eq!(
        unfinished_archive(&pinned),
        Some(PathBuf::from("/backups/a.tar.gz"))
    );
    assert_eq!(marked_node_witness(&pinned).unwrap(), None);
    mark_allows(&pinned, &manifest, &[]).unwrap();
    let refused = mark_allows(&pinned, &manifest, std::slice::from_ref(&key)).unwrap_err();
    assert!(
        refused.to_string().contains("from an older build"),
        "{refused}"
    );

    // The second form: a sealed line that names the key, so a run that leaves it sealed finishes it.
    let (_dir, pinned) = marked(form_2(&fp, "[\"secrets/zone.key\"]", "/b/a.tar.gz").as_bytes());
    mark_allows(&pinned, &manifest, std::slice::from_ref(&key)).unwrap();
    assert_eq!(marked_node_witness(&pinned).unwrap(), None);
    assert_eq!(
        unfinished_archive(&pinned),
        Some(PathBuf::from("/b/a.tar.gz"))
    );

    // The third form: the node line, and a relative path, which gives no hint.
    let (_dir, pinned) = marked(form_3(&fp, "[]", "since 1700", "a.tar.gz").as_bytes());
    assert_eq!(
        marked_node_witness(&pinned).unwrap(),
        Some(NodeMark::Known(Some(UnixSeconds::new(1700))))
    );
    assert_eq!(unfinished_archive(&pinned), None);
    mark_allows(&pinned, &manifest, &[]).unwrap();
    let refused = mark_allows(&pinned, &manifest, std::slice::from_ref(&key)).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("passphrase file of the first run"),
        "{refused}"
    );

    // A node value that no build wrote refuses, as today.
    let (_dir, pinned) = marked(form_3(&fp, "[]", "sometime", "/a").as_bytes());
    assert!(marked_node_witness(&pinned).is_err());

    // Another archive refuses.
    let (_dir, pinned) = marked(form_3(&"0".repeat(64), "[]", "unknown", "/a").as_bytes());
    let refused = mark_allows(&pinned, &manifest, &[]).unwrap_err();
    assert!(refused.to_string().contains("another archive"), "{refused}");
}

/// A sealed line that does not parse names no file, as today: a run of the same archive that
/// opens every file goes on, and one that leaves a file sealed refuses with the words of an older
/// mark.
#[test]
fn a_sealed_line_that_does_not_parse_names_no_file() {
    let manifest = manifest();
    let fp = fingerprint(&manifest);
    let (_dir, pinned) = marked(form_3(&fp, "[\"secrets/zo", "first start", "/a").as_bytes());
    mark_allows(&pinned, &manifest, &[]).unwrap();
    let key = PathBuf::from("secrets/zone.key");
    let refused = mark_allows(&pinned, &manifest, &[key]).unwrap_err();
    assert!(
        refused.to_string().contains("from an older build"),
        "{refused}"
    );
}

/// No older mark reads as the form of a newer build, whatever its archive path holds: line 1
/// of every older form is the fingerprint, and the path never stands there.
#[test]
fn no_older_mark_reads_as_the_newer_form() {
    let manifest = manifest();
    let fp = fingerprint(&manifest);
    let mut draws = rand::rngs::StdRng::seed_from_u64(1715);
    let parts = [
        "\n",
        "\r\n",
        TAG,
        "sealed: []",
        "node witness: unknown",
        "kept list: none",
        "archive: ",
        "/x",
        "y",
    ];
    for _ in 0..1000 {
        let mut path = String::from("/");
        for _ in 0..draws.random_range(1..8) {
            path.push_str(parts[draws.random_range(0..parts.len())]);
        }
        let texts = [
            form_1(&fp, &path),
            form_2(&fp, "[]", &path),
            form_3(&fp, "[]", "unknown", &path),
        ];
        for text in texts {
            let (_dir, pinned) = marked(text.as_bytes());
            let mark = Mark::read(&pinned)
                .unwrap_or_else(|error| panic!("{text:?}: {error}"))
                .unwrap();
            assert_eq!(mark.fingerprint(), fp, "{text:?}");
            mark_allows(&pinned, &manifest, &[]).unwrap();
        }
    }
}

/// A mark of exactly the bound reads, and one byte more is an error, not a cut mark. A mark of
/// today whose sealed list is near 8 MiB reads.
#[test]
fn the_bound_holds_every_mark_and_refuses_a_longer_one() {
    let manifest = manifest();
    let fp = fingerprint(&manifest);
    let bound = usize::try_from(MOST_BYTES).unwrap();
    let mut text = form_3(&fp, "[]", "unknown", "/a").into_bytes();
    text.resize(bound, b'x');
    let (_dir, pinned) = marked(&text);
    assert_eq!(Mark::read(&pinned).unwrap().unwrap().fingerprint(), fp);
    text.push(b'x');
    let (_dir, pinned) = marked(&text);
    let refused = Mark::read(&pinned).unwrap_err();
    assert!(refused.to_string().contains("more than"), "{refused}");

    let sealed: Vec<String> = (0..170_000)
        .map(|n| format!("secrets/{n:032}.key"))
        .collect();
    let sealed = serde_json::to_string(&sealed).unwrap();
    assert!(sealed.len() > 7 * 1024 * 1024, "{}", sealed.len());
    let (_dir, pinned) = marked(form_3(&fp, &sealed, "unknown", "/a").as_bytes());
    mark_allows(&pinned, &manifest, &[]).unwrap();
}

/// A mark of the fourth form, written by hand as this build writes it, reads with its values: the
/// fingerprint after the tag, the node line, the list, and the path of the archive from its bytes.
/// The helpers of the words read it too.
#[test]
fn a_mark_of_the_fourth_form_reads_with_its_list() {
    let manifest = manifest();
    let fp = fingerprint(&manifest);
    let text = format!(
        "{TAG}{fp}\nsealed: []\nnode witness: unknown\nkept list: none\narchive: L2E=\nA restore \
         of /a started and did not finish.\n{}\n",
        super::mark::ADVICE
    );
    let (dir, pinned) = marked(text.as_bytes());
    mark_allows(&pinned, &manifest, &[]).unwrap();
    assert_eq!(
        marked_node_witness(&pinned).unwrap(),
        Some(NodeMark::Unknown)
    );
    let held = Mark::read(&pinned).unwrap().unwrap();
    assert_eq!(held.list(), Some(&super::MarkList::None));
    assert_eq!(unfinished_archive(&pinned), Some(PathBuf::from("/a")));
    assert_eq!(unfinished_fingerprint(&pinned), Some(fp));
    assert_eq!(
        std::fs::read_to_string(dir.path().join(UNFINISHED)).unwrap(),
        text,
        "the mark keeps its bytes"
    );
}

/// A mark that is no regular file is an error of the checks, and no hint for the words.
#[test]
fn a_mark_that_is_no_regular_file_does_not_read() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(UNFINISHED)).unwrap();
    let pinned = PinnedRoot::open(dir.path()).unwrap();
    assert!(Mark::read(&pinned).is_err());
    assert_eq!(unfinished_fingerprint(&pinned), None);
    assert!(!Path::new(UNFINISHED).is_absolute());
}
