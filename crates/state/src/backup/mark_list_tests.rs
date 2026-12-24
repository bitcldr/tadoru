//! The mark of the fourth form, which holds the list of the redactions of this node and the bytes
//! of the path of its archive: each list reads back byte for byte, up to the bound of the reader of
//! a list, the path keeps every byte, a path past its budget gives no hint, a mark past its bound
//! is not written, a line that does not read refuses, and the build before this one takes such a
//! mark for the mark of another archive.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use tadoru_core::{Revision, UnixSeconds};

use super::mark::{MOST_BYTES, TAG};
use super::{
    Manifest, Mark, MarkList, PinnedRoot, UNFINISHED, fingerprint, kept_list, mark_allows,
    mark_unfinished_holding, marked_node_witness,
};
use crate::control::NodeMark;

fn manifest() -> Manifest {
    Manifest {
        version: String::from("0.9.0"),
        revision: Revision::new(4),
        created: UnixSeconds::new(1),
        encryption: None,
        entries: Vec::new(),
        telemetry_copied_at: None,
        node: None,
    }
}

/// A state root and an archive file beside it, at `name` in the folder of the test.
fn a_root(name: &[u8]) -> (tempfile::TempDir, PinnedRoot, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let archive = dir.path().join(std::ffi::OsStr::from_bytes(name));
    std::fs::write(&archive, b"an archive").unwrap();
    let pinned = PinnedRoot::open(&state).unwrap();
    (dir, pinned, archive)
}

/// The mark in `pinned`, as its bytes.
fn text_of(pinned: &PinnedRoot) -> String {
    std::fs::read_to_string(pinned.path().join(UNFINISHED)).unwrap()
}

/// Each list of a mark of the fourth form reads back as it was written, with the fingerprint, the
/// sealed files, the node line and the absolute path of the archive, and the check of the same
/// archive passes.
#[test]
fn each_list_reads_back_from_the_mark() {
    let manifest = manifest();
    let lists = [
        MarkList::None,
        MarkList::GivenUp,
        MarkList::By {
            compared: fingerprint(&manifest),
            list: kept_list::encoded(&[String::from("one"), String::from("two")]),
        },
    ];
    for list in lists {
        let (_dir, pinned, archive) = a_root(b"a.tar.gz");
        let sealed = [PathBuf::from("secrets/zone.key")];
        mark_unfinished_holding(
            &pinned,
            &archive,
            (&manifest, &sealed),
            NodeMark::Known(Some(UnixSeconds::new(17))),
            &list,
        )
        .unwrap();
        assert!(text_of(&pinned).starts_with(TAG));
        let held = Mark::read(&pinned).unwrap().unwrap();
        assert_eq!(held.fingerprint(), fingerprint(&manifest));
        assert_eq!(held.list(), Some(&list));
        assert_eq!(
            held.hint(),
            Some(std::fs::canonicalize(&archive).unwrap().as_path())
        );
        assert_eq!(
            marked_node_witness(&pinned).unwrap(),
            Some(NodeMark::Known(Some(UnixSeconds::new(17))))
        );
        mark_allows(&pinned, &manifest, &sealed).unwrap();
    }
}

/// A list of exactly the bound of the reader of a list, made mostly of control bytes, moves into a
/// mark and reads back byte for byte. Its form as a JSON string would pass 64 MiB, so JSON could not
/// hold it under the bound of the mark: the mark holds it in base64.
#[test]
fn a_list_at_the_bound_of_its_reader_reads_back_byte_for_byte() {
    let manifest = manifest();
    let bound = usize::try_from(kept_list::MOST_BYTES).unwrap();
    let mut list = b"tadoru-kept-redactions-1\n".to_vec();
    list.resize(bound - 1, 0x01);
    list.push(b'\n');
    assert_eq!(list.len(), bound);
    let as_json = serde_json::to_string(std::str::from_utf8(&list).unwrap()).unwrap();
    assert!(as_json.len() > 64 * 1024 * 1024, "{}", as_json.len());
    let (_dir, pinned, archive) = a_root(b"a.tar.gz");
    let list = MarkList::By {
        compared: fingerprint(&manifest),
        list,
    };
    mark_unfinished_holding(
        &pinned,
        &archive,
        (&manifest, &[]),
        NodeMark::Unknown,
        &list,
    )
    .unwrap();
    let held = Mark::read(&pinned).unwrap().unwrap();
    assert_eq!(held.list(), Some(&list));
    let Some(MarkList::By { list, .. }) = held.list() else {
        panic!("no list");
    };
    assert!(matches!(
        kept_list::parse(list),
        Ok(kept_list::Kept::Lines(_))
    ));
}

/// A mark whose text would pass the bound of its reader is not written: the writer refuses, and no
/// mark stands.
#[test]
fn a_mark_past_its_bound_is_not_written() {
    let manifest = manifest();
    let (_dir, pinned, archive) = a_root(b"a.tar.gz");
    let list = MarkList::By {
        compared: fingerprint(&manifest),
        list: vec![b'x'; 41 * 1024 * 1024],
    };
    let refused = mark_unfinished_holding(
        &pinned,
        &archive,
        (&manifest, &[]),
        NodeMark::Unknown,
        &list,
    )
    .unwrap_err();
    assert!(refused.to_string().contains("more than"), "{refused}");
    assert!(!pinned.path().join(UNFINISHED).exists());
    const { assert!(MOST_BYTES < 54 * 1024 * 1024) };
}

/// The path of an archive whose name holds a byte that is not UTF-8 keeps every byte in the mark,
/// so its hint names the same file.
#[test]
fn a_path_that_is_not_utf_8_keeps_every_byte() {
    let manifest = manifest();
    let (_dir, pinned, archive) = a_root(b"a\xff.tar.gz");
    mark_unfinished_holding(
        &pinned,
        &archive,
        (&manifest, &[]),
        NodeMark::Unknown,
        &MarkList::None,
    )
    .unwrap();
    let held = Mark::read(&pinned).unwrap().unwrap();
    let hint = held.hint().unwrap();
    assert_eq!(
        hint.as_os_str().as_bytes(),
        std::fs::canonicalize(&archive)
            .unwrap()
            .as_os_str()
            .as_bytes()
    );
    assert_eq!(std::fs::read(hint).unwrap(), b"an archive");
}

/// An absolute path of more than 4,096 bytes is written as an absent hint, and the line for a
/// person is cut, so the mark stays within its bound and names no other file.
#[test]
fn a_path_past_its_budget_gives_no_hint() {
    let manifest = manifest();
    let (_dir, pinned, _archive) = a_root(b"a.tar.gz");
    let long = PathBuf::from(format!("{}a.tar.gz", "deep/".repeat(900)));
    mark_unfinished_holding(
        &pinned,
        &long,
        (&manifest, &[]),
        NodeMark::Unknown,
        &MarkList::None,
    )
    .unwrap();
    let text = text_of(&pinned);
    assert!(text.contains("\narchive: absent\n"), "{text}");
    let line = text
        .lines()
        .find(|line| line.starts_with("A restore of "))
        .unwrap();
    assert!(line.len() < 4096 + 64, "{}", line.len());
    assert!(line.contains("..."), "{line}");
    assert_eq!(Mark::read(&pinned).unwrap().unwrap().hint(), None);
}

/// A mark of the fourth form with a line that does not read refuses, and names why.
#[test]
fn a_mark_of_the_fourth_form_with_a_bad_line_refuses() {
    let manifest = manifest();
    let (_dir, pinned, archive) = a_root(b"a.tar.gz");
    mark_unfinished_holding(
        &pinned,
        &archive,
        (&manifest, &[]),
        NodeMark::Unknown,
        &MarkList::GivenUp,
    )
    .unwrap();
    let good = text_of(&pinned);
    for (from, to) in [
        ("sealed: []", "sealed: [x"),
        ("node witness: unknown", "witness: unknown"),
        ("kept list: given up", "kept list: by me"),
        ("archive: ", "archive: !"),
        ("A restore of ", "A run of "),
    ] {
        assert!(good.contains(from), "{from}");
        std::fs::write(pinned.path().join(UNFINISHED), good.replacen(from, to, 1)).unwrap();
        let refused = Mark::read(&pinned).unwrap_err();
        assert!(
            refused.to_string().contains("does not read"),
            "{from}: {refused}"
        );
    }
    std::fs::write(
        pinned.path().join(UNFINISHED),
        good.replacen(&fingerprint(&manifest), "f00", 1),
    )
    .unwrap();
    assert!(Mark::read(&pinned).is_err());
}

/// How the build before this one compared a mark with an archive: line 1, trimmed, against the
/// fingerprint of the manifest. A copy of that reader, kept here as text so no commit of git needs
/// to stand: the mark of the fourth form never passes it, whatever list it holds, so that build
/// refuses it as the mark of another archive, before it reads a list or writes a mark.
fn the_older_build_takes_it_for_this_archive(text: &str, manifest: &Manifest) -> bool {
    text.lines().next().unwrap_or_default().trim() == fingerprint(manifest)
}

#[test]
fn the_build_before_this_one_refuses_the_mark_of_the_fourth_form() {
    let manifest = manifest();
    for list in [MarkList::None, MarkList::GivenUp] {
        let (_dir, pinned, archive) = a_root(b"a.tar.gz");
        mark_unfinished_holding(
            &pinned,
            &archive,
            (&manifest, &[]),
            NodeMark::Unknown,
            &list,
        )
        .unwrap();
        assert!(!the_older_build_takes_it_for_this_archive(
            &text_of(&pinned),
            &manifest
        ));
    }
    let older = format!("{}\nsealed: []\n", fingerprint(&manifest));
    assert!(the_older_build_takes_it_for_this_archive(&older, &manifest));
    assert!(!Path::new(UNFINISHED).is_absolute());
}

/// A list of an older form goes where no mark stands, after a sync of the root, and stays where a
/// mark stands. A sync that fails removes nothing.
#[test]
fn a_list_with_no_mark_goes_after_a_sync_and_a_list_under_a_mark_stays() {
    let manifest = manifest();
    let (_dir, pinned, archive) = a_root(b"a.tar.gz");
    let list = kept_list::path(pinned.path());
    std::fs::write(&list, b"tadoru-kept-redactions-1\nleft\n").unwrap();
    kept_list::stops_of_the_mark::fail_the_sync(true);
    assert!(kept_list::removed_with_no_mark(&pinned).is_err());
    kept_list::stops_of_the_mark::fail_the_sync(false);
    assert!(list.exists(), "a failed sync removed the list");
    mark_unfinished_holding(
        &pinned,
        &archive,
        (&manifest, &[]),
        NodeMark::Unknown,
        &MarkList::None,
    )
    .unwrap();
    assert!(!kept_list::removed_with_no_mark(&pinned).unwrap());
    assert!(list.exists(), "the list went while a mark stands");
    std::fs::remove_file(pinned.path().join(UNFINISHED)).unwrap();
    assert!(kept_list::removed_with_no_mark(&pinned).unwrap());
    assert!(!list.exists());
}
