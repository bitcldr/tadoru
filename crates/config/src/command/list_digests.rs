//! Tests of the list file of a `path` source in the check of a generation: `Source::list_path`,
//! the SHA-256 that the check records from the set, and the refusal of a path that the walk of the
//! config root skips.

use std::path::{Path, PathBuf};

use super::tests::{command, manager, replace};
use super::*;

/// A `blocking.toml` of one source `home` that reads `path`.
fn reading(path: &str) -> String {
    format!("[[source]]\nid = \"home\"\npath = \"{path}\"\n")
}

/// [`reading`] after a source with a `url`, so that the source of `path` is the second one, at
/// index 1, and a refusal of it names `source[1].path`.
fn reading_after_a_url(path: &str) -> String {
    format!(
        "[[source]]\nid = \"web\"\nurl = \"https://lists.example/a.txt\"\n{}",
        reading(path)
    )
}

/// `blocking.toml` reading `path`, with the list file at `file` holding `list` where it is given,
/// as one revision.
fn revision(manager: &ConfigManager, name: &str, path: &str, list: Option<(&str, &str)>) -> u64 {
    let mut batch = vec![replace("blocking.toml", &reading(path))];
    if let Some((file, list)) = list {
        batch.push(Payload::CreateFile {
            path: PathBuf::from(file),
            content: list.into(),
        });
    }
    let at = 100 + i64::try_from(manager.generations.revisions().len()).unwrap();
    (manager
        .submit(command(name, Payload::Batch(batch)), UnixSeconds::new(at))
        .unwrap()
        .revision)
        .value()
}

/// The one source of the snapshot of `revision`.
fn source_of(manager: &ConfigManager, revision: u64) -> settings::blocking::Source {
    let snapshot = manager.snapshot_of(Revision::new(revision)).unwrap();
    assert_eq!(snapshot.blocking.sources().len(), 1);
    snapshot.blocking.sources()[0].clone()
}

/// A set with the list file gives its SHA-256, and a set without it gives none. A source with a
/// `url`, and a text checked alone, give none either.
#[test]
fn a_set_with_the_list_file_gives_its_digest_and_one_without_it_none() {
    let (_dir, manager) = manager();
    let list = "ads.example\n";
    let with = revision(
        &manager,
        "with",
        "blocklists/home.txt",
        Some(("blocklists/home.txt", list)),
    );
    let source = source_of(&manager, with);
    // The SHA-256 of `ads.example\n`, written out, and the digest that the manifest records.
    let written: [u8; 32] = [
        0x09, 0x32, 0xe7, 0x79, 0x63, 0x20, 0x4c, 0xa3, 0x3e, 0x65, 0x76, 0x86, 0x00, 0x71, 0xb7,
        0xb0, 0x53, 0xf9, 0x46, 0xf9, 0x4f, 0xd0, 0xb4, 0x43, 0x80, 0x53, 0xd3, 0xfc, 0x51, 0xc0,
        0xbc, 0x40,
    ];
    assert_eq!(source.list_digest(), Some(written));
    let generation = manager
        .recorded_generation(Revision::new(with))
        .unwrap()
        .unwrap();
    let recorded = generation
        .manifest
        .iter()
        .find(|entry| entry.path == Path::new("blocklists/home.txt"))
        .unwrap();
    assert_eq!(source.list_digest(), Some(recorded.digest));
    assert_eq!(
        source.list_path(),
        Some(PathBuf::from("blocklists/home.txt"))
    );

    let without = revision(&manager, "without", "blocklists/other.txt", None);
    assert_eq!(source_of(&manager, without).list_digest(), None);

    let checked = settings::Blocking::from_text(
        &reading("blocklists/home.txt"),
        Path::new("/config/blocking.toml"),
    )
    .unwrap();
    assert_eq!(checked.sources()[0].list_digest(), None, "a text alone");
    let url = settings::Blocking::from_text(
        "[[source]]\nid = \"far\"\nurl = \"https://example.net/list.txt\"\n",
        Path::new("/config/blocking.toml"),
    )
    .unwrap();
    assert_eq!(url.sources()[0].list_path(), None);
    assert_eq!(url.sources()[0].list_digest(), None);
}

/// `./blocklists/x.txt` and `blocklists/x.txt` name one file: one `list_path()` and one digest.
/// `origin()` keeps the path as the file writes it.
#[test]
fn a_leading_dot_step_names_the_same_list_file() {
    let (_dir, manager) = manager();
    let list = "ads.example\n";
    let plain = revision(
        &manager,
        "plain",
        "blocklists/x.txt",
        Some(("blocklists/x.txt", list)),
    );
    let dotted = revision(&manager, "dotted", "./blocklists/x.txt", None);
    let (plain, dotted) = (source_of(&manager, plain), source_of(&manager, dotted));
    assert_eq!(plain.list_path(), dotted.list_path());
    assert_eq!(plain.list_digest(), dotted.list_digest());
    assert!(dotted.list_digest().is_some());
    assert_eq!(
        dotted.origin(),
        &settings::blocking::Origin::Path(PathBuf::from("./blocklists/x.txt"))
    );
}

/// A revision that changes the list file alone, and not `blocking.toml`, is another snapshot:
/// another digest, so the source is not the source of the revision before.
#[test]
fn a_change_of_the_list_file_alone_changes_the_snapshot() {
    let (_dir, manager) = manager();
    let first = revision(
        &manager,
        "first",
        "blocklists/x.txt",
        Some(("blocklists/x.txt", "ads.example\n")),
    );
    let second = manager
        .submit(
            command("second", replace("blocklists/x.txt", "tracker.example\n")),
            UnixSeconds::new(200),
        )
        .unwrap()
        .revision;
    let (before, after) = (
        manager.snapshot_of(Revision::new(first)).unwrap(),
        manager.snapshot_of(second).unwrap(),
    );
    assert_eq!(
        before.blocking.sources()[0].origin(),
        after.blocking.sources()[0].origin()
    );
    assert_ne!(
        before.blocking.sources()[0].list_digest(),
        after.blocking.sources()[0].list_digest()
    );
    assert_ne!(before.blocking, after.blocking);
}

/// A `blocking.toml` that the build before this one took, with a source whose path the walk skips:
/// the check refuses it, and the message names the file and says to rename it. A command with it
/// is refused. A leading `./` is no such name.
#[test]
fn a_path_that_the_watcher_skips_is_refused() {
    let file = Path::new("/config/blocking.toml");
    for path in [
        ".local-list",
        "names.tmp",
        "names~",
        "blocklists/.hidden.txt",
        ".lists/x.txt",
        "./.local-list",
        "bootstrap.toml",
        "blocklists/HOME.TMP",
        "BOOTSTRAP.toml",
    ] {
        let said = settings::Blocking::from_text(&reading(path), file)
            .expect_err(path)
            .to_string();
        assert!(said.contains("setting source[0].path"), "{said}");
        assert!(
            said.contains(&format!("source home names {path}, a name that")),
            "{said}"
        );
        assert!(
            said.contains(
                "so no revision can hold it. Rename the file, and change path to the new name"
            ),
            "{said}"
        );
    }
    assert!(settings::Blocking::from_text(&reading("./blocklists/x.txt"), file).is_ok());
    // A name in another case is refused only where a volume that ignores case takes it for a
    // skipped one, and says so.
    let alias = settings::Blocking::from_text(&reading("blocklists/HOME.TMP"), file)
        .unwrap_err()
        .to_string();
    assert!(alias.contains("a volume that ignores case"), "{alias}");
    assert!(settings::Blocking::from_text(&reading("blocklists/HOME.txt"), file).is_ok());
    // A path of `.` steps alone, and a path that the zones directory does not take.
    for (path, words) in [
        (".", "names no file"),
        ("./", "names no file"),
        ("zones/list.txt", "the zones directory does not take"),
        ("Zones/home/list.txt", "the zones directory does not take"),
    ] {
        let said = settings::Blocking::from_text(&reading(path), file)
            .expect_err(path)
            .to_string();
        assert!(said.contains(words), "{path}: {said}");
    }

    let (_dir, manager) = manager();
    let said = manager
        .submit(
            command("skipped", replace("blocking.toml", &reading(".local-list"))),
            UnixSeconds::new(100),
        )
        .expect_err("a source that names a skipped file")
        .to_string();
    assert!(said.contains(".local-list"), "{said}");
    assert!(said.contains("Rename the file"), "{said}");
}

/// Two sources that read one file get one digest, hashed once. A path that the set holds only in
/// another case, as a volume that ignores case reads it, is refused with the spelling of the set.
#[test]
fn one_file_read_twice_and_a_file_in_another_case() {
    let (_dir, manager) = manager();
    let two = "[[source]]\nid = \"one\"\npath = \"blocklists/home.txt\"\n\
               [[source]]\nid = \"two\"\npath = \"./blocklists/home.txt\"\n";
    let batch = Payload::Batch(vec![
        replace("blocking.toml", two),
        Payload::CreateFile {
            path: PathBuf::from("blocklists/home.txt"),
            content: "ads.example\n".into(),
        },
    ]);
    let revision = manager
        .submit(command("two", batch), UnixSeconds::new(100))
        .unwrap()
        .revision;
    let snapshot = manager.snapshot_of(revision).unwrap();
    let digests: Vec<_> = snapshot
        .blocking
        .sources()
        .iter()
        .map(settings::blocking::Source::list_digest)
        .collect();
    assert!(digests[0].is_some());
    assert_eq!(digests[0], digests[1]);

    let said = manager
        .submit(
            command(
                "case",
                replace("blocking.toml", &reading_after_a_url("blocklists/Home.txt")),
            ),
            UnixSeconds::new(200),
        )
        .expect_err("a path in another case")
        .to_string();
    assert!(said.contains("setting source[1].path:"), "{said}");
    assert!(
        said.contains(
            "source home names blocklists/Home.txt, and the configuration holds the file as \
             blocklists/home.txt, a name in another case. Change path to blocklists/home.txt"
        ),
        "{said}"
    );
}

/// A config root of today, from the build before the refusal: its running revision names
/// `.local-list`. The check of that revision refuses it with the words of the manual. The way
/// through then works: a change of `path` on top of it is taken, and the renamed file, written by
/// hand, is the next revision, whose source has its digest.
#[cfg(debug_assertions)]
#[test]
fn a_revision_of_the_build_before_is_refused_and_the_way_through_is_taken() {
    let (dir, manager) = manager();
    let before = settings::without_list_path_refusals(|| {
        manager.submit(
            command("before", replace("blocking.toml", &reading(".local-list"))),
            UnixSeconds::new(100),
        )
    })
    .unwrap()
    .revision;
    let said = manager
        .snapshot_of(before)
        .expect_err("the revision of the build before")
        .to_string();
    assert!(
        said.contains(
            "setting source[0].path: source home names .local-list, a name that the server skips as an \
             editor's file, so no revision can hold it. Rename the file, and change path to the \
             new name"
        ),
        "{said}"
    );

    let edited = manager
        .submit(
            command(
                "edit",
                replace("blocking.toml", &reading("blocklists/local.txt")),
            ),
            UnixSeconds::new(200),
        )
        .expect("the change of path")
        .revision;
    assert_eq!(source_of(&manager, edited.value()).list_digest(), None);
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    std::fs::write(root.join("blocklists/local.txt"), "ads.example\n").unwrap();
    let manager = std::sync::Arc::new(manager);
    crate::watcher::Reconciler::new(std::sync::Arc::clone(&manager))
        .reconcile(UnixSeconds::new(300))
        .unwrap();
    let renamed = manager.generations.current().unwrap().unwrap();
    assert!(renamed > edited);
    assert!(source_of(&manager, renamed.value()).list_digest().is_some());
}

/// A rollback to a revision of the build before, whose source names `.local-list`, is refused with
/// words that say to choose another revision, not to rename a file that no revision holds.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_to_a_skipped_path_says_to_choose_another_revision() {
    let (_dir, manager) = manager();
    let before = settings::without_list_path_refusals(|| {
        manager.submit(
            command(
                "before",
                replace("blocking.toml", &reading_after_a_url(".local-list")),
            ),
            UnixSeconds::new(100),
        )
    })
    .unwrap()
    .revision;
    manager
        .submit(
            command("after", replace("blocking.toml", "")),
            UnixSeconds::new(200),
        )
        .unwrap();
    let said = manager
        .submit(
            command("back", Payload::Rollback { to: before }),
            UnixSeconds::new(300),
        )
        .expect_err("the rollback")
        .to_string();
    assert!(said.contains("setting source[1].path:"), "{said}");
    assert!(said.contains("source home names .local-list"), "{said}");
    assert!(
        said.contains(&format!(
            "Revision {before} cannot run again. Choose another revision"
        )),
        "{said}"
    );
    assert!(!said.contains("Rename the file"), "{said}");
}

/// A rollback to a revision whose source names its list file in another case, as a build before the
/// refusal wrote it, says to choose another revision or to change `path` in a new one: the revision
/// cannot change.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_to_a_path_in_another_case_says_to_choose_another_revision() {
    let (_dir, manager) = manager();
    let batch = Payload::Batch(vec![
        replace("blocking.toml", &reading_after_a_url("blocklists/Home.txt")),
        Payload::CreateFile {
            path: PathBuf::from("blocklists/home.txt"),
            content: "ads.example\n".into(),
        },
    ]);
    let before = settings::without_list_path_refusals(|| {
        manager.submit(command("before", batch), UnixSeconds::new(100))
    })
    .unwrap()
    .revision;
    manager
        .submit(
            command("after", replace("blocking.toml", "")),
            UnixSeconds::new(200),
        )
        .unwrap();
    let said = manager
        .submit(
            command("back", Payload::Rollback { to: before }),
            UnixSeconds::new(300),
        )
        .expect_err("the rollback")
        .to_string();
    assert!(said.contains("setting source[1].path:"), "{said}");
    assert!(
        said.contains(&format!(
            "source home names blocklists/Home.txt, and revision {before} holds the file as \
             blocklists/home.txt, a name in another case. Revision {before} cannot run again. \
             Choose another revision, or change path to blocklists/home.txt in a new revision"
        )),
        "{said}"
    );
}

/// The two payloads of bytes: `CreateBytes` adds a file byte for byte and refuses
/// one that the set holds, `ReplaceBytes` replaces one and refuses one that it does not hold, and
/// both refuse a file that this server reads as text and a name that the walk skips. Each has a
/// command id of its own, apart from its text twin.
#[test]
fn the_payloads_of_bytes_write_a_list_and_refuse_a_file_read_as_text() {
    let (dir, manager) = manager();
    let latin = b"caf\xe9.example\n".to_vec();
    let bytes = |path: &str, create: bool, content: &[u8]| match create {
        true => Payload::CreateBytes {
            path: PathBuf::from(path),
            content: content.to_vec(),
        },
        false => Payload::ReplaceBytes {
            path: PathBuf::from(path),
            content: content.to_vec(),
        },
    };
    manager
        .submit(
            command("create", bytes("blocklists/latin.txt", true, &latin)),
            UnixSeconds::new(100),
        )
        .unwrap();
    let file = dir.path().join("config/blocklists/latin.txt");
    assert_eq!(std::fs::read(&file).unwrap(), latin);
    let again = manager
        .submit(
            command("again", bytes("blocklists/latin.txt", true, b"x\xff")),
            UnixSeconds::new(200),
        )
        .expect_err("a file that the set holds");
    assert!(matches!(again, CommandError::Exists(_)), "{again}");
    let other = b"b\xe4d.example\n";
    manager
        .submit(
            command("replace", bytes("blocklists/latin.txt", false, other)),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), other);
    let missing = manager
        .submit(
            command("missing", bytes("blocklists/none.txt", false, other)),
            UnixSeconds::new(400),
        )
        .expect_err("a file that the set does not hold");
    assert!(missing.to_string().contains("none.txt"), "{missing}");
    // Both payloads, with bytes that are UTF-8 too, so no check of the text can stand in for the
    // refusal.
    for path in [
        "server.toml",
        "blocking.toml",
        "zones/home-arpa/zone.toml",
        "zones/home-arpa/records.zone",
        "zones/home-arpa/extra.zone",
    ] {
        for create in [true, false] {
            for content in [&b"\xff"[..], b"# text\n"] {
                let said = manager
                    .submit(
                        command(&path.replace('/', ":"), bytes(path, create, content)),
                        UnixSeconds::new(500),
                    )
                    .expect_err(path)
                    .to_string();
                assert!(said.contains("reads as text"), "{path} {create}: {said}");
            }
        }
    }
    let said = manager
        .submit(
            command("skipped", bytes("blocklists/.hidden", true, b"\xff")),
            UnixSeconds::new(600),
        )
        .expect_err("a skipped name")
        .to_string();
    assert!(said.contains("skips such a name"), "{said}");

    let text = Payload::CreateFile {
        path: PathBuf::from("notes/a.txt"),
        content: "a\n".into(),
    };
    let id = |payload: &Payload| command_id("t", payload, Revision::new(1));
    let replaced = Payload::ReplaceFile {
        path: PathBuf::from("notes/a.txt"),
        content: "a\n".into(),
    };
    let ids = [
        id(&text),
        id(&bytes("notes/a.txt", true, b"a\n")),
        id(&bytes("notes/a.txt", false, b"a\n")),
        id(&replaced),
    ];
    for (at, one) in ids.iter().enumerate() {
        for other in &ids[at + 1..] {
            assert_ne!(one, other);
        }
    }
}
