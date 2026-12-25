#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write as _;

use super::names::{Leave, unrestorable};
use super::*;

/// One entry of a raw archive: the path as its header holds it, the kind, the bytes, and a size in
/// a PAX record where one is given.
struct Raw {
    path: Vec<u8>,
    kind: tar::EntryType,
    bytes: Vec<u8>,
    pax_size: Option<u64>,
}

/// A file entry at `path` with `bytes`.
fn file(path: &str, bytes: &[u8]) -> Raw {
    Raw {
        path: path.as_bytes().to_vec(),
        kind: tar::EntryType::Regular,
        bytes: bytes.to_vec(),
        pax_size: None,
    }
}

/// A directory entry at `path`.
fn directory(path: &str) -> Raw {
    Raw {
        path: path.as_bytes().to_vec(),
        kind: tar::EntryType::Directory,
        bytes: Vec::new(),
        pax_size: None,
    }
}

/// Append to `writing` a header of `kind` whose name is `name` as it stands, with `bytes`, and
/// with the size `size` in the header where one is given, else the size of `bytes`.
fn appended(
    writing: &mut tar::Builder<impl std::io::Write>,
    name: &[u8],
    (kind, size): (tar::EntryType, Option<u64>),
    bytes: &[u8],
) {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_size(size.unwrap_or(bytes.len() as u64));
    header.set_mode(match kind {
        tar::EntryType::Directory => 0o700,
        _ => 0o600,
    });
    let slot = &mut header.as_old_mut().name;
    slot[..name.len()].copy_from_slice(name);
    header.set_cksum();
    writing.append(&header, bytes).unwrap();
}

/// A raw archive at `to`: `manifest`, then each of `entries` with its header written by hand, so a
/// path holds what the test gives, a `.`, a `..`, an empty part, a root or a name past 100 bytes
/// in a GNU long name, and a size can come from a PAX record.
fn raw_archive(to: &Path, manifest: &Manifest, entries: &[Raw]) {
    let text = serde_json::to_vec_pretty(manifest).unwrap();
    let out = std::fs::File::create(to).unwrap();
    let mut writing = tar::Builder::new(flate2::write::GzEncoder::new(
        out,
        flate2::Compression::default(),
    ));
    appended(
        &mut writing,
        MANIFEST.as_bytes(),
        (tar::EntryType::Regular, None),
        &text,
    );
    for entry in entries {
        // A PAX record of the size, and a raw header that gives one byte, so only a reader of the
        // effective size sees what the entry writes.
        let size = entry.pax_size.map(|size| {
            let record = pax_record("size", &size.to_string());
            appended(
                &mut writing,
                b"pax",
                (tar::EntryType::XHeader, None),
                record.as_bytes(),
            );
            1
        });
        let name = match entry.path.len() > 99 {
            true => {
                let mut long = entry.path.clone();
                long.push(0);
                appended(
                    &mut writing,
                    b"././@LongLink",
                    (tar::EntryType::GNULongName, None),
                    &long,
                );
                &entry.path[..99]
            }
            false => &entry.path[..],
        };
        appended(&mut writing, name, (entry.kind, size), &entry.bytes);
    }
    writing
        .into_inner()
        .unwrap()
        .finish()
        .unwrap()
        .flush()
        .unwrap();
}

/// A PAX record `<length> <key>=<value>\n`, whose length counts itself.
fn pax_record(key: &str, value: &str) -> String {
    let body = format!(" {key}={value}\n");
    let mut length = body.len();
    loop {
        let record = format!("{length}{body}");
        if record.len() == length {
            return record;
        }
        length = record.len();
    }
}

/// A manifest of revision 3, written by version 0.9.0, of the files `files`, each with its size
/// and checksum.
fn listing(files: &[(&str, &[u8])]) -> Manifest {
    Manifest {
        version: String::from("0.9.0"),
        revision: Revision::new(3),
        created: UnixSeconds::new(0),
        encryption: None,
        entries: files
            .iter()
            .map(|(path, bytes)| Entry {
                path: PathBuf::from(path),
                bytes: bytes.len() as u64,
                blake3: blake3::hash(bytes).to_hex().to_string(),
                encrypted: false,
            })
            .collect(),
        telemetry_copied_at: None,
        node: None,
    }
}

/// The files of an archive whose revision 2 holds two spellings of a directory, beside revision 3,
/// which it restores, and revision 20.
fn files() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("generations/current", b"3\n"),
        ("generations/3/server.toml", b"max_retries = 4\n"),
        ("generations/2/Zones/a.md", b"a\n"),
        ("generations/2/zones/b.md", b"b\n"),
        ("generations/20/notes.md", b"twenty\n"),
    ]
}

/// The entries of `files` as a backup writes them, each at `state/<path>`.
fn entries_of(files: &[(&str, &[u8])]) -> Vec<Raw> {
    files
        .iter()
        .map(|(path, bytes)| file(&format!("state/{path}"), bytes))
        .collect()
}

/// The stage of the raw archive of `manifest` and `entries` under `leave`, into a state root of its
/// own, with the room that it asked of its place.
fn staged(
    manifest: &Manifest,
    entries: &[Raw],
    leave: Leave,
) -> (Result<Staged, StoreError>, Option<u64>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("raw.tar.gz");
    raw_archive(&archive, manifest, entries);
    let state_root = dir.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let root = PinnedRoot::open(&state_root).unwrap();
    hooks::ASKED.with(|asked| asked.set(None));
    let archive = inputs::Archive::opened(&archive).unwrap();
    let staged = stage_leaving_out(&root, &archive, "0.9.0", None, (WithoutMac::Refuse, leave));
    let asked = hooks::ASKED.with(std::cell::Cell::take);
    (staged.map_err(|refused| refused.error), asked, dir)
}

/// The bound of the stream of an archive of `manifest` with no MAC, as the stage counts it.
fn allowed_of(manifest: &Manifest) -> u64 {
    let text = serde_json::to_vec_pretty(manifest).unwrap();
    let bytes: u64 = manifest.entries.iter().map(|entry| entry.bytes).sum();
    bytes + (manifest.entries.len() as u64 + 1) * SLACK_PER_ENTRY + text.len() as u64
}

/// A restore of an archive whose names clash refuses before it makes its staging folder, and asks
/// no room. Control: the clean archive makes one. Break: the check of the names after the folder.
#[test]
fn a_clash_refuses_before_the_staging_folder() {
    let manifest = listing(&files());
    let (staged_with, asked, _dir) = staged(&manifest, &entries_of(&files()), Leave::Refuse);
    let refused = staged_with.expect_err("a clash in revision 2");
    assert!(unrestorable(&refused), "{refused}");
    assert!(
        refused
            .to_string()
            .contains("--leave-out-clashing-revisions"),
        "{refused}"
    );
    assert_eq!(asked, None, "a staging folder was made");
    let clean: Vec<_> = files()
        .into_iter()
        .filter(|(path, _)| !path.starts_with("generations/2/"))
        .collect();
    let (staged_with, asked, _dir) = staged(&listing(&clean), &entries_of(&clean), Leave::Refuse);
    staged_with.unwrap();
    assert!(asked.is_some());
}

/// With the flag, the restore leaves out revision 2 and keeps 20: no entry of 2 is written, the
/// room asked is less by the bytes of its entries, and a directory entry of it is taken and not
/// made. Breaks: a left-out revision unpacked, room asked for the whole archive, and a prefix of the
/// text in place of the canonical number.
#[test]
fn the_flag_leaves_out_a_clashing_older_revision() {
    let manifest = listing(&files());
    let mut entries = entries_of(&files());
    entries.insert(2, directory("state/generations/2/"));
    let (whole, _, _dir) = staged(&listing(&files()), &entries_of(&files()), Leave::Refuse);
    assert!(whole.is_err());
    let (staged_with, asked, _dir) = staged(&manifest, &entries, Leave::Clashing);
    let staged_with = staged_with.unwrap();
    assert_eq!(
        staged_with.left_out().iter().copied().collect::<Vec<_>>(),
        [2]
    );
    let state = staged_with.directory.path().join("state/generations");
    assert!(!state.join("2").exists(), "revision 2 was written");
    assert!(state.join("20/notes.md").exists());
    // The room asked is the bound of the stream less the bytes of the two entries of revision 2.
    assert_eq!(asked, Some(allowed_of(&manifest) - 4));
}

/// Each entry of a left-out revision that does not hold to its manifest refuses: other bytes,
/// another size, a directory at a listed file path, an unlisted entry in another case, a file at
/// `state/generations/2`, a listed entry missing, and one twice. Break: no check of what streams
/// past, and no check that each listed entry came once.
#[test]
fn each_entry_of_a_left_out_revision_is_checked() {
    let manifest = listing(&files());
    let swap = |at: usize, with: Raw| {
        let mut entries = entries_of(&files());
        entries[at] = with;
        entries
    };
    let cases: Vec<(&str, Vec<Raw>, &str)> = vec![
        (
            "other bytes",
            swap(2, file("state/generations/2/Zones/a.md", b"x\n")),
            "not what the manifest says",
        ),
        (
            "another size",
            swap(2, file("state/generations/2/Zones/a.md", b"abc\n")),
            "the manifest says",
        ),
        (
            "a directory",
            swap(2, directory("state/generations/2/Zones/a.md")),
            "not in its manifest",
        ),
        (
            "another case",
            swap(2, file("state/generations/2/ZONES/a.md", b"a\n")),
            "not in its manifest",
        ),
        (
            "the revision itself",
            swap(2, file("state/generations/2", b"a\n")),
            "not in its manifest",
        ),
        (
            "missing",
            {
                let mut entries = entries_of(&files());
                entries.remove(2);
                entries
            },
            "is in the manifest and not in the archive",
        ),
        (
            "twice",
            {
                let mut entries = entries_of(&files());
                entries.push(file("state/generations/2/Zones/a.md", b"a\n"));
                entries
            },
            "streams past twice",
        ),
    ];
    for (case, entries, said) in cases {
        let (staged_with, _, _dir) = staged(&manifest, &entries, Leave::Clashing);
        let refused = staged_with.expect_err(case).to_string();
        assert!(refused.contains(said), "{case}: {refused}");
    }
}

/// The path of each entry holds to the rule of plain parts, in a left-out revision and in a placed
/// one, for every restore: a `..` part, a `.` part in the middle, a `.` part first, a root, an empty
/// part, a file entry with a `/` at its end, and a GNU long name with a `..` part. Controls: a
/// directory entry with a `/` at its end, and a long name of plain parts. Breaks: no rule, a rule on
/// `Path::components`, and a rule on the raw header in place of the effective path.
#[test]
fn every_path_of_the_stream_is_of_plain_parts() {
    let long_dirs = "d/".repeat(60);
    for at in ["generations/2", "generations/3"] {
        let bad = [
            format!("state/{at}/../x"),
            format!("state/{at}/./x"),
            format!("./state/{at}/x"),
            format!("/state/{at}/x"),
            format!("state//{at}/x"),
            format!("state/{at}/x/"),
            format!("state/{at}/{long_dirs}../x"),
        ];
        for path in bad {
            let mut entries = entries_of(&files());
            entries.push(file(&path, b"x\n"));
            let (staged_with, _, _dir) = staged(&listing(&files()), &entries, Leave::Clashing);
            let refused = staged_with.expect_err(&path);
            assert!(unrestorable(&refused), "{path}: {refused}");
            assert!(
                refused.to_string().contains("no plain name"),
                "{path}: {refused}"
            );
        }
    }
    let mut entries = entries_of(&files());
    entries.insert(0, directory("state/generations/3/"));
    let (staged_with, _, _dir) = staged(&listing(&files()), &entries, Leave::Clashing);
    staged_with.unwrap();
    let long = format!("generations/3/{long_dirs}notes.md");
    let mut with_long = files();
    with_long.push((long.as_str(), b"long\n"));
    let (staged_with, _, _dir) = staged(
        &listing(&with_long),
        &entries_of(&with_long),
        Leave::Clashing,
    );
    staged_with.unwrap();
}

/// The bytes that the stage writes have a budget, the room that it asked: with revision 2 left out,
/// a placed entry whose PAX size is past its manifest entry, and a placed path many times, run past
/// the budget inside the bound of the stream, and refuse before the entry is written. Breaks: a
/// budget of the size in the raw header, and a budget of the whole bound.
#[test]
fn the_written_bytes_stay_within_the_room_asked() {
    // Revision 2 is large, so the room asked is far less than the bound of the stream, and a
    // placed entry first in the stream passes the room long before the stream passes its bound.
    let large = vec![b'a'; 50_000];
    let mut listed = files();
    listed[2] = ("generations/2/Zones/a.md", &large);
    listed[3] = ("generations/2/zones/b.md", &large);
    let manifest = listing(&listed);
    let big = vec![b'x'; 40_000];
    let mut padded = entries_of(&listed);
    padded[1] = Raw {
        path: b"state/generations/3/server.toml".to_vec(),
        kind: tar::EntryType::Regular,
        bytes: big.clone(),
        pax_size: Some(big.len() as u64),
    };
    padded.swap(0, 1);
    let mut twice = entries_of(&listed);
    for _ in 0..8 {
        twice.insert(0, file("state/generations/20/notes.md", &[b'y'; 5_000]));
    }
    for (case, entries) in [("a PAX size", padded), ("a path many times", twice)] {
        let (staged_with, _, _dir) = staged(&manifest, &entries, Leave::Clashing);
        let refused = staged_with.expect_err(case).to_string();
        assert!(
            refused.contains("takes the archive past the"),
            "{case}: {refused}"
        );
    }
}

/// An entry spelled `STATE/...` refuses as it streams past, before it is written and before the
/// entries after it: a staging volume that ignores case would take it for an entry of `state/`,
/// past the branch of a left-out revision. Break: no check of the exact names at the top of the
/// archive, where the stream then refuses the entry after it.
#[test]
fn an_entry_beside_the_state_root_refuses_before_it_is_written() {
    let mut entries = entries_of(&files());
    entries.push(file("STATE/generations/2/Zones/a.md", b"a\n"));
    // An entry after it that the stream refuses with words of its own, so a refusal by the walk
    // after the stream, which names `STATE` too, does not pass for the refusal before the write.
    entries.push(file("state/generations/3/../x", b"x\n"));
    let (staged_with, _, _dir) = staged(&listing(&files()), &entries, Leave::Clashing);
    let refused = staged_with.expect_err("STATE").to_string();
    assert!(refused.contains("is beside the state root"), "{refused}");
}

/// The walk of the stage takes no file of a left-out revision as listed, so a file of it that came
/// into the stage some other way refuses. Break: the walk that lists every entry of the manifest.
#[test]
fn the_walk_of_the_stage_takes_no_file_of_a_left_out_revision() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state/generations/2/Zones");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("a.md"), b"a\n").unwrap();
    std::fs::write(dir.path().join(MANIFEST), b"{}").unwrap();
    let manifest = listing(&files());
    let left_out: names::LeftOut = [2].into_iter().collect();
    let refused = unpacked_entries(dir.path(), &manifest, (false, &left_out))
        .expect_err("a file of revision 2")
        .to_string();
    assert!(refused.contains("not in its manifest"), "{refused}");
    unpacked_entries(dir.path(), &manifest, (false, &names::LeftOut::new())).unwrap();
}

/// With revision 2 left out, the sweep still carries a sealed secret and the query log of an older
/// build, so the files of the node at their paths stay, and it carries nothing of revision 2, so
/// the node's own copy of it goes. Break: the sweep that drops every path left in the archive.
#[test]
fn the_sweep_drops_the_left_out_revision_alone() {
    let mut listed = files();
    listed.push(("telemetry.sqlite", b"the query log of an older build"));
    listed.push(("secrets/tsig/key", b"sealed"));
    let mut manifest = listing(&listed);
    for entry in &mut manifest.entries {
        entry.encrypted = entry.path.starts_with("secrets");
    }
    let (staged_with, _, dir) = staged(&manifest, &entries_of(&listed), Leave::Clashing);
    let staged_with = staged_with.unwrap();
    assert_eq!(staged_with.sealed, [PathBuf::from("secrets/tsig/key")]);
    let sweep = Sweep::of(
        &staged_with,
        &dir.path().join("state"),
        super::keys::OnDisk::default(),
    );
    assert!(sweep.keeps(Path::new("secrets/tsig/key")));
    assert!(sweep.keeps(Path::new("telemetry.sqlite")));
    assert!(!sweep.keeps(Path::new("generations/2")));
    assert!(sweep.keeps(Path::new("generations/20")));
}

/// The refusal of an entry beside the state root is of the kind of a path that no restore takes, so
/// its words under a mark name the way out of that mark.
#[test]
fn an_entry_beside_the_state_root_is_a_refusal_of_its_kind() {
    let mut entries = entries_of(&files());
    entries.push(file("STATE/x", b"x\n"));
    let (staged_with, _, _dir) = staged(&listing(&files()), &entries, Leave::Clashing);
    let refused = staged_with.expect_err("STATE");
    assert!(unrestorable(&refused), "{refused}");
}
