//! The mark of the fourth form, which holds the list of the redactions of this node and the bytes
//! of the path of its archive: each list reads back byte for byte, up to the bound of the reader of
//! a list, the path keeps every byte, a path past its budget gives no hint, a mark past its bound
//! is not written, a line that does not read refuses, and the build before this one takes such a
//! mark for the mark of another archive.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use tadoru_core::{Revision, UnixSeconds};

use super::mark::{MOST_BYTES, SEALED_MOST_NAMES, TAG};
use super::{
    Manifest, Mark, MarkList, PinnedRoot, UNFINISHED, fingerprint, kept_list, mark_allows,
    mark_unfinished_holding, marked_node_witness,
};
use crate::control::NodeMark;
use crate::witness::RanPointer;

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

/// Each refusal of a mark of the fourth form that does not read gives the one way on, and the mark
/// keeps its bytes.
fn refuses_with_the_way_on(pinned: &PinnedRoot, text: &[u8], case: &str) {
    std::fs::write(pinned.path().join(UNFINISHED), text).unwrap();
    let refused = Mark::read(pinned).unwrap_err().to_string();
    assert!(
        refused.contains("does not read") && refused.contains(super::mark::DAMAGED),
        "{case}: {refused}"
    );
    assert_eq!(
        std::fs::read(pinned.path().join(UNFINISHED)).unwrap(),
        text,
        "{case}"
    );
}

/// The reader of the fourth form takes only what its writer makes. A list in it must be a whole
/// list of the form of the old file, of at most 32 MiB, and not empty: empty, of another tag, cut,
/// and one byte over refuse. The path must be absolute, of at most 4,096 bytes, with no NUL. The
/// node line must be a value that the writer writes. Each cut of the trailer, and bytes after it,
/// refuse. Breaks: take any list that decodes; take a relative path for no hint; take a mark cut in
/// its trailer.
#[test]
fn the_reader_of_the_fourth_form_takes_only_what_its_writer_makes() {
    use base64::Engine as _;
    let encoded = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let manifest = manifest();
    let fp = fingerprint(&manifest);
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
    let bound = usize::try_from(kept_list::MOST_BYTES).unwrap();
    let mut over = b"tadoru-kept-redactions-1\n".to_vec();
    over.resize(bound, b'x');
    over.push(b'\n');
    for (case, list) in [
        ("empty", Vec::new()),
        ("another tag", b"tadoru-kept-redactions-2\nline\n".to_vec()),
        ("cut", b"tadoru-kept-redactions-1\nline".to_vec()),
        ("one byte over", over),
    ] {
        let line = format!("kept list: by {fp} {}", encoded(&list));
        let text = good.replacen("kept list: given up", &line, 1);
        refuses_with_the_way_on(&pinned, text.as_bytes(), case);
    }
    let archive_line = good
        .lines()
        .find(|line| line.starts_with("archive: "))
        .unwrap()
        .to_owned();
    for (case, path) in [
        ("relative", b"a.tar.gz".to_vec()),
        ("a NUL", b"/a\0b".to_vec()),
        (
            "past its budget",
            [b"/".to_vec(), vec![b'a'; 4096]].concat(),
        ),
    ] {
        let text = good.replacen(&archive_line, &format!("archive: {}", encoded(&path)), 1);
        refuses_with_the_way_on(&pinned, text.as_bytes(), case);
    }
    let text = good.replacen("node witness: unknown", "node witness: sometime", 1);
    refuses_with_the_way_on(&pinned, text.as_bytes(), "an unknown node line");
    for value in ["revision", "revision -1", "revision 1 2", "1", ""] {
        let line = format!("node pointer: {value}\n");
        let text = good.replacen("node pointer: unknown\n", &line, 1);
        assert_ne!(text, good);
        refuses_with_the_way_on(&pinned, text.as_bytes(), "a pointer line of no value");
    }
    let person = good.find("A restore of ").unwrap();
    for cut in person..good.len() {
        refuses_with_the_way_on(&pinned, &good.as_bytes()[..cut], "a cut trailer");
    }
    refuses_with_the_way_on(&pinned, format!("{good}more").as_bytes(), "bytes after it");
    std::fs::write(pinned.path().join(UNFINISHED), &good).unwrap();
    assert!(Mark::read(&pinned).is_ok());
}

/// A list of 32 MiB of empty lines, the densest that a reader takes, is read by lines borrowed
/// from its bytes: the count of its lines comes with no copy of a line.
#[test]
fn a_dense_list_is_read_by_borrowed_lines() {
    let bound = usize::try_from(kept_list::MOST_BYTES).unwrap();
    let mut list = b"tadoru-kept-redactions-1\n".to_vec();
    let head = list.len();
    list.resize(bound, b'\n');
    let (mut count, mut bytes) = (0, 0);
    for line in kept_list::lines(&list).unwrap() {
        count += 1;
        bytes += line.len();
    }
    assert_eq!((count, bytes), (bound - head, 0));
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
/// mark stands. A sync that fails removes nothing. Its seam exists only with debug assertions.
#[cfg(debug_assertions)]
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

/// At the end of a restore under a mark of an older form, the removal of the mark is synced before
/// the list beside it goes, and a sync that fails there keeps the list and is an error: the mark
/// could come back. A list that cannot go after that sync leaves words, not an error. Breaks: no
/// sync through the seam at the end; remove the list before that sync.
#[cfg(debug_assertions)]
#[test]
fn the_end_syncs_the_removal_of_the_mark_before_the_list_goes() {
    use super::kept_list::stops_of_the_mark;
    let manifest = manifest();
    let (_dir, pinned, archive) = a_root(b"a.tar.gz");
    let older = || {
        super::mark_unfinished(&pinned, &archive, &manifest, &[], NodeMark::Unknown).unwrap();
        std::fs::write(
            kept_list::path(pinned.path()),
            b"tadoru-kept-redactions-1\nline\n",
        )
        .unwrap();
    };
    older();
    stops_of_the_mark::recording(true);
    assert_eq!(super::mark_finished(&pinned).unwrap(), None);
    let events = stops_of_the_mark::events();
    stops_of_the_mark::recording(false);
    let synced = events.iter().position(|e| *e == "the mark removal synced");
    let removed = events.iter().position(|e| *e == "the list removed");
    assert!(synced.is_some() && synced < removed, "{events:?}");

    older();
    stops_of_the_mark::fail_the_sync(true);
    let failed = super::mark_finished(&pinned);
    stops_of_the_mark::fail_the_sync(false);
    assert!(failed.is_err());
    assert!(
        kept_list::path(pinned.path()).exists(),
        "the list went with no sync"
    );

    older();
    std::fs::remove_file(kept_list::path(pinned.path())).unwrap();
    std::fs::create_dir(kept_list::path(pinned.path())).unwrap();
    std::fs::write(kept_list::path(pinned.path()).join("x"), b"x").unwrap();
    let left = super::mark_finished(&pinned).unwrap().unwrap();
    assert!(
        left.contains("was not removed, or its removal may not be durable"),
        "{left}"
    );
    assert!(!pinned.path().join(UNFINISHED).exists());
}

/// The temporary of the mark that a run left before its rename goes, and the mark and the list
/// stay.
#[test]
fn the_temporary_of_the_mark_goes_and_the_mark_stays() {
    let manifest = manifest();
    let (_dir, pinned, archive) = a_root(b"a.tar.gz");
    super::mark_unfinished(&pinned, &archive, &manifest, &[], NodeMark::Unknown).unwrap();
    let list = kept_list::path(pinned.path());
    std::fs::write(&list, b"tadoru-kept-redactions-1\nline\n").unwrap();
    let partial = pinned.path().join("restore-unfinished.partial");
    std::fs::write(&partial, b"a cut mark").unwrap();
    assert!(super::partial_removed(&pinned).unwrap());
    assert!(!partial.exists());
    assert!(pinned.path().join(UNFINISHED).exists() && list.exists());
    assert!(!super::partial_removed(&pinned).unwrap());
}

/// Each mark of the fourth form that does not read gives the one way on: a byte that is no UTF-8,
/// a mark over its bound, and a mark just under its bound that is mostly line breaks, which the
/// reader refuses at its eighth line. Break: refuse a mark that is no text with other words. The
/// refusal of the mark of line breaks holds also where the reader collects its lines first, so the
/// test of the memory of the reader of the mark holds that it makes no list of them.
#[test]
fn every_damaged_mark_of_the_fourth_form_gives_the_way_on() {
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
    let good = std::fs::read(pinned.path().join(UNFINISHED)).unwrap();
    let mut not_text = good.clone();
    let at = not_text.len() / 2;
    not_text[at] |= 0x80;
    refuses_with_the_way_on(&pinned, &not_text, "no UTF-8");
    let bound = usize::try_from(MOST_BYTES).unwrap();
    let mut over = good.clone();
    over.resize(bound + 1, b'x');
    refuses_with_the_way_on(&pinned, &over, "over its bound");
    let mut breaks = format!("{TAG}{}\n", fingerprint(&manifest)).into_bytes();
    breaks.resize(bound - 1, b'\n');
    refuses_with_the_way_on(&pinned, &breaks, "mostly line breaks");
}

/// The sealed line of a mark names at most as many files as a manifest that a restore reads can
/// hold: at that bound it reads, one name past it a mark of the fourth form refuses with the way
/// on, and a mark of an older form reads with no sealed file named. Break: no bound on the names.
#[test]
fn the_sealed_line_holds_at_most_the_names_of_a_manifest() {
    let manifest = manifest();
    let (_dir, pinned, archive) = a_root(b"a.tar.gz");
    let names = |count: u64| {
        let count = usize::try_from(count).unwrap();
        format!("sealed: [{}]", vec!["\"\""; count].join(","))
    };
    let with_line = |text: &str, line: &str| {
        let mut lines: Vec<&str> = text.split('\n').collect();
        lines[1] = line;
        lines.join("\n")
    };
    mark_unfinished_holding(
        &pinned,
        &archive,
        (&manifest, &[]),
        NodeMark::Unknown,
        &MarkList::GivenUp,
    )
    .unwrap();
    let fourth = text_of(&pinned);
    let at_bound = with_line(&fourth, &names(SEALED_MOST_NAMES));
    std::fs::write(pinned.path().join(UNFINISHED), &at_bound).unwrap();
    assert!(Mark::read(&pinned).unwrap().is_some());
    let past = with_line(&fourth, &names(SEALED_MOST_NAMES + 1));
    refuses_with_the_way_on(&pinned, past.as_bytes(), "past the bound of the names");
    super::mark_unfinished(&pinned, &archive, &manifest, &[], NodeMark::Unknown).unwrap();
    let older = with_line(&text_of(&pinned), &names(SEALED_MOST_NAMES + 1));
    std::fs::write(pinned.path().join(UNFINISHED), &older).unwrap();
    assert!(Mark::read(&pinned).unwrap().is_some());
    let sealed = [PathBuf::from("secrets/one")];
    let refused = mark_allows(&pinned, &manifest, &sealed).unwrap_err();
    assert!(refused.to_string().contains("older build"), "{refused}");
}

/// The name of an archive with a control character keeps every byte in the mark, and the line for a
/// person shows the character escaped, so the mark reads back. Another line of advice reads too, so
/// a later build may word it otherwise.
#[test]
fn a_name_with_a_control_character_and_another_advice_read_back() {
    let manifest = manifest();
    let (_dir, pinned, archive) = a_root(b"a\tb.tar.gz");
    mark_unfinished_holding(
        &pinned,
        &archive,
        (&manifest, &[]),
        NodeMark::Unknown,
        &MarkList::None,
    )
    .unwrap();
    let text = text_of(&pinned);
    assert!(text.contains("a\\tb.tar.gz started"), "{text}");
    let held = Mark::read(&pinned).unwrap().unwrap();
    assert_eq!(
        held.hint().unwrap().as_os_str().as_bytes(),
        std::fs::canonicalize(&archive)
            .unwrap()
            .as_os_str()
            .as_bytes()
    );
    let advice = text.lines().last().unwrap().to_owned();
    std::fs::write(
        pinned.path().join(UNFINISHED),
        text.replacen(
            &advice,
            "Finish it with tadoru restore and this archive.",
            1,
        ),
    )
    .unwrap();
    assert!(Mark::read(&pinned).is_ok());
}

/// The removal of a list syncs the root only where it removed a file.
#[cfg(debug_assertions)]
#[test]
fn the_removal_of_a_list_syncs_only_where_a_file_went() {
    use super::kept_list::stops_of_the_mark;
    let (_dir, pinned, _archive) = a_root(b"a.tar.gz");
    stops_of_the_mark::recording(true);
    assert!(!kept_list::removed(&pinned).unwrap());
    let none = stops_of_the_mark::events();
    std::fs::write(
        kept_list::path(pinned.path()),
        b"tadoru-kept-redactions-1\nline\n",
    )
    .unwrap();
    stops_of_the_mark::recording(true);
    assert!(kept_list::removed(&pinned).unwrap());
    let some = stops_of_the_mark::events();
    stops_of_the_mark::recording(false);
    assert!(!none.contains(&"the list removal synced"), "{none:?}");
    assert!(some.contains(&"the list removal synced"), "{some:?}");
}

/// The pointer of the node reads back from a mark of each form that this build writes. A mark with
/// no such line, as an older build wrote it, says that nothing names the pointer, and every other
/// line of it still reads.
#[test]
fn the_pointer_of_the_node_reads_back_and_an_older_mark_lacks_it() {
    let manifest = manifest();
    for (pointer, line) in [
        (RanPointer::At(Some(41)), "node pointer: revision 41\n"),
        (RanPointer::At(None), "node pointer: none\n"),
        (RanPointer::Unknown, "node pointer: unknown\n"),
    ] {
        for list in [None, Some(MarkList::GivenUp)] {
            let (_dir, pinned, archive) = a_root(b"a.tar.gz");
            let node = super::MarkedNode {
                mark: NodeMark::Known(None),
                pointer,
            };
            match &list {
                Some(list) => {
                    mark_unfinished_holding(&pinned, &archive, (&manifest, &[]), node, list)
                }
                None => super::mark_unfinished(&pinned, &archive, &manifest, &[], node),
            }
            .unwrap();
            assert_eq!(Mark::read(&pinned).unwrap().unwrap().pointer(), pointer);
            let text = text_of(&pinned);
            assert!(text.contains(line), "{text}");
            std::fs::write(pinned.path().join(UNFINISHED), text.replacen(line, "", 1)).unwrap();
            let older = Mark::read(&pinned).unwrap().unwrap();
            assert_eq!(older.pointer(), RanPointer::Unknown);
            assert_eq!(older.list(), list.as_ref());
            assert_eq!(
                older.node_mark(&pinned).unwrap(),
                Some(NodeMark::Known(None))
            );
            assert!(older.hint().is_some());
            mark_allows(&pinned, &manifest, &[]).unwrap();
        }
    }
}

/// The archive path of the two oldest forms of the mark is plain text, so a line break in it can put
/// words like those of the pointer on line 4. The mark reads, and nothing names the pointer. The
/// control has both lines before it. Break: line 4 counts whatever stands before it.
#[test]
fn a_path_of_an_older_mark_is_no_pointer() {
    let print = super::fingerprint(&manifest());
    let path = |lines: &str| format!("A restore of /srv/{lines} started and did not finish.\n");
    let first = path("a\nb\nnode pointer: revision 7");
    let damaged = path("a\nb\nnode pointer: 7 of 9");
    let second = format!("sealed: []\n{}", path("a\nnode pointer: revision 7"));
    let whole = "sealed: []\nnode witness: unknown\nnode pointer: revision 7\nA restore\n";
    for (rest, pointer) in [
        (first.as_str(), RanPointer::Unknown),
        (&damaged, RanPointer::Unknown),
        (&second, RanPointer::Unknown),
        (whole, RanPointer::At(Some(7))),
    ] {
        let (_dir, pinned, _archive) = a_root(b"a.tar.gz");
        std::fs::write(pinned.path().join(UNFINISHED), format!("{print}\n{rest}")).unwrap();
        let mark = Mark::read(&pinned).unwrap().unwrap();
        assert_eq!(mark.pointer(), pointer, "{rest}");
        assert_eq!(mark.fingerprint(), print);
    }
}
