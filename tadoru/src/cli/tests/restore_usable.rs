//! Tests of the checks that the server can run on a staged archive.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::cli::archive::backup;
use crate::cli::tests::adopted;
use crate::cli::*;
use config::{Decided, Source};
use tadoru_core::Revision;

/// The generations of an archive come in the order of their numbers, so a restore that
/// refuses names the fault of the earliest one: `2` before `10`, which sorts first as text.
#[test]
fn the_generations_of_an_archive_come_in_the_order_of_their_numbers() {
    let root = tempfile::tempdir().expect("a temporary directory");
    for name in ["10", "2", "1"] {
        std::fs::create_dir_all(root.path().join("generations").join(name))
            .expect("a generation directory");
    }
    let names: Vec<String> = generations_in(root.path())
        .expect("the generations")
        .into_iter()
        .map(|generation| generation.name.display().to_string())
        .collect();
    assert_eq!(names, ["generations/1", "generations/2", "generations/10"]);
}

/// An archive whose pointer names a revision its own command log does not record is
/// refused before anything is replaced. A start verifies the generation it serves
/// against that record, so restoring one of these would replace a working
/// installation with one that cannot start, and the mark would stay. Found by review.
#[test]
fn an_archive_whose_generation_has_no_record_is_refused() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: roots.state.path.clone(),
        telemetry: false,
        passphrase: None,
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, &archive).unwrap();

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    // The pointer names a revision nothing recorded. The manifest still matches every
    // file, so the checksums pass and this is the check that has to catch it.
    std::fs::write(
        staged
            .directory
            .path()
            .join("state")
            .join("generations")
            .join("current"),
        "7\n",
    )
    .unwrap();

    let refused = usable_staged(&staged).expect_err("that archive cannot be served");
    assert!(refused.contains("revision 7"), "{refused}");
    assert!(refused.contains("Nothing was written"), "{refused}");
}

/// An archive whose generation holds two files that disagree is refused here.
///
/// Every file in it reads on its own, so the per-file check passes. The group names a
/// source `blocking.toml` does not define, which the write path refuses. Without this
/// check the restore replaces the whole state root and then cannot record its own
/// revision, which leaves the unfinished mark behind. Found by review.
#[test]
fn an_archive_whose_generation_files_disagree_is_refused() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: roots.state.path.clone(),
        telemetry: false,
        passphrase: None,
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, &archive).unwrap();

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let generation = staged
        .directory
        .path()
        .join("state")
        .join("generations")
        .join("1");
    std::fs::write(
        generation.join(config::blocking::FILE),
        "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
    )
    .unwrap();
    std::fs::write(
        generation.join(config::clients::FILE),
        "[[group]]\nname = \"kids\"\nsources = [\"add\"]\n",
    )
    .unwrap();

    let refused = usable_staged(&staged).expect_err("that archive cannot be served");
    assert!(refused.contains("group.kids.sources"), "{refused}");
    assert!(refused.contains("nothing was replaced"), "{refused}");
}

/// An archive whose master file does not read is refused before anything is replaced.
///
/// A zone is two files, and a generation carries them under `zones/<zone-id>/`. The first
/// version of this check looked at `*.toml` only and keyed each set by the file's name, so
/// `records.zone` was never read and `zone.toml` arrived as a set of one file. An archive
/// holding a master file this build cannot read replaced a working installation, and the
/// server it left could not start. Review found it.
#[test]
fn an_archive_whose_zone_does_not_read_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    // A good zone, adopted with the rest of the config root, so the generation carries both
    // of its files and the archive carries the generation.
    let zone = roots.config.path.join("zones").join("home-arpa");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
    std::fs::write(
        zone.join("records.zone"),
        "$TTL 300\n\
         @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.home.arpa.\n\
         ns IN A   192.168.1.2\n",
    )
    .unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    manager.adopt(100).unwrap();

    let archive = dir.path().join("backup.tar.gz");
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: roots.state.path.clone(),
        telemetry: false,
        passphrase: None,
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, &archive).unwrap();

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let records = staged
        .directory
        .path()
        .join("state")
        .join("generations")
        .join("1")
        .join("zones")
        .join("home-arpa")
        .join("records.zone");
    assert!(records.is_file(), "the archive carries the master file");
    std::fs::write(
        &records,
        "$TTL 300\n\
         @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.home.arpa.\n\
         ns IN A   not-an-address\n",
    )
    .unwrap();

    let refused = usable_staged(&staged).expect_err("that archive cannot be served");
    assert!(refused.contains("not-an-address"), "{refused}");
    assert!(refused.contains("nothing was replaced"), "{refused}");
}

/// An archive holding a generation the write path would refuse, in the two ways that are not
/// about one file's content: a tree too deep, and a file this build parses that is not text.
///
/// Both reach the same end without this. The restore replaces the state root, the server
/// starts on defaults or refuses to start, and the mark the restore wrote stays behind.
#[test]
fn an_archive_whose_generation_breaks_a_set_rule_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    manager.adopt(100).unwrap();

    let archive = dir.path().join("backup.tar.gz");
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: roots.state.path.clone(),
        telemetry: false,
        passphrase: None,
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, &archive).unwrap();

    // Not text, and a file this build parses. A version of this skipped it, and `check_set`
    // then read the defaults for a file that is in the archive and damaged.
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let generation = staged
        .directory
        .path()
        .join("state")
        .join("generations")
        .join("1");
    std::fs::write(generation.join("blocking.toml"), [0x80, 0x00, 0xff]).unwrap();
    let refused = usable_staged(&staged).expect_err("a damaged blocking.toml");
    assert!(refused.contains("blocking.toml"), "{refused}");
    assert!(refused.contains("is not text"), "{refused}");

    // Deeper than a config root goes. The walk over a config root stops at four, so this
    // generation commits nothing after the restore.
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let generation = staged
        .directory
        .path()
        .join("state")
        .join("generations")
        .join("1");
    let deep = generation.join("a").join("b").join("c").join("d");
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("notes.txt"), "too deep\n").unwrap();
    let refused = usable_staged(&staged).expect_err("a tree too deep");
    assert!(refused.contains("directories deep"), "{refused}");
    assert!(refused.contains("nothing was replaced"), "{refused}");

    // A stray file under `zones/` that is not text. The write path refuses the path before it
    // reads anything, and this read the bytes first: not text, so skipped, so never judged.
    // Review found it.
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let zone = staged
        .directory
        .path()
        .join("state")
        .join("generations")
        .join("1")
        .join("zones")
        .join("home-arpa");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("junk"), [0x80, 0x00, 0xff]).unwrap();
    let refused = usable_staged(&staged).expect_err("a stray file in a zone");
    assert!(refused.contains("junk"), "{refused}");
    assert!(refused.contains("nothing was replaced"), "{refused}");

    // A generation holding nothing this build reads. Every file was skipped, so the
    // generation never reached the check for the two files every configuration has, and an
    // archive of one picture passed. Review found it.
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let generation = staged
        .directory
        .path()
        .join("state")
        .join("generations")
        .join("1");
    std::fs::remove_dir_all(&generation).unwrap();
    std::fs::create_dir_all(&generation).unwrap();
    std::fs::write(generation.join("picture.png"), [0x89, 0x50, 0x4e, 0x47]).unwrap();
    let refused = usable_staged(&staged).expect_err("a generation of one picture");
    assert!(
        refused.contains(config::ConfigFile::Node.name()),
        "{refused}"
    );
    assert!(refused.contains("nothing was replaced"), "{refused}");
}

/// A restore takes a generation with a list file of 16 MiB under `blocklists/`, and refuses the
/// same archive where the list holds one byte more, before it replaces anything. The
/// bound is the one of the walk and of a command, so a restored config root is one that the
/// next pass reads.
#[test]
fn a_restore_takes_a_list_file_at_its_bound_and_not_past_it() {
    let (dir, roots) = adopted();
    let list = "#".repeat(usize::try_from(config::MAX_LIST_FILE_BYTES).unwrap());
    let revision = {
        let manager = open(&roots).unwrap();
        let created = config::Command {
            id: config::CommandId::new("list").unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::CreateFile {
                path: PathBuf::from("blocklists/ours.txt"),
                content: list,
            },
        };
        manager.submit(created, 200).unwrap().revision
    };
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    usable_staged(&staged).expect("a list file at its bound");

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let file = staged
        .directory
        .path()
        .join("state")
        .join("generations")
        .join(revision.to_string())
        .join("blocklists")
        .join("ours.txt");
    {
        use std::io::Write as _;
        let mut grown = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .unwrap();
        grown.write_all(b"#").unwrap();
    }
    let refused = usable_staged(&staged).expect_err("a list file one byte past its bound");
    let limit = config::MAX_LIST_FILE_BYTES;
    assert!(
        refused.contains(&format!("one list file holds {limit}")),
        "{refused}"
    );
    assert!(refused.contains("nothing was replaced"), "{refused}");
}

/// A file called `zone.toml` outside `zones/` is a note, on the restore path as well.
///
/// `config::check_file` reads the name, so it parsed any `zone.toml` as a zone's metadata,
/// while the write path reads a top-level `zone.toml` as an ordinary file and carries it. So
/// a backup the server itself wrote could not be restored. Review found it.
#[test]
fn an_archive_holding_a_note_called_zone_toml_is_restorable() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    // In the config root before the first generation, so the generation carries it and its
    // record matches. Not zone metadata at all, and not TOML either.
    std::fs::write(
        roots.config.path.join("zone.toml"),
        "notes about the zone\n",
    )
    .unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    manager.adopt(100).unwrap();

    let archive = dir.path().join("backup.tar.gz");
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: roots.state.path.clone(),
        telemetry: false,
        passphrase: None,
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, &archive).unwrap();

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    assert!(
        staged
            .directory
            .path()
            .join("state/generations/1/zone.toml")
            .is_file(),
        "the note is in the generation this checks"
    );
    usable_staged(&staged).expect("a note called zone.toml");
}

/// The staged archive of a server whose generation holds the zone `corp` of `adopted`, its
/// `zone.toml`, with that file in the generation that the restore makes active replaced by
/// `staged` where it is given. Gives the staged archive, the directory of the server, and the
/// `zone.toml` of the zone in its state root.
fn staged_with_zone(
    adopted: &str,
    staged: Option<&str>,
) -> (state::backup::Staged, tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    // A stub that learns its servers holds `zone.toml` alone, as a secondary and a local root do,
    // so a staged generation of another kind differs in that one file.
    let zone = roots.config.path.join("zones").join("corp");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), adopted).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    manager.adopt(100).unwrap();

    let archive = dir.path().join("backup.tar.gz");
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: roots.state.path.clone(),
        telemetry: false,
        passphrase: None,
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, &archive).unwrap();

    let staging = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let in_generation = |root: &Path| {
        root.join("generations")
            .join("1")
            .join("zones")
            .join("corp")
            .join("zone.toml")
    };
    let staged_meta = in_generation(&staging.directory.path().join("state"));
    assert!(staged_meta.is_file(), "the archive carries the zone");
    if let Some(meta) = staged {
        std::fs::write(&staged_meta, meta).unwrap();
    }
    let running = in_generation(&roots.state.path);
    (staging, dir, running)
}

/// A stub that learns its servers.
const STUB: &str = "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.53\"]\n";

/// Test 33. An archive whose generation holds a secondary zone, which a manager adopted, restores:
/// the check of the set that a restore makes active takes the kind. One whose generation holds a
/// local root, written into the staged archive, is refused before anything is replaced, naming
/// `kind` of its `zone.toml`, because the walk of this build does not read a local root, and the
/// state root keeps its stub. Break: keep the refusal of a secondary in the check of the set that a
/// restore makes active.
#[test]
fn an_archive_with_a_secondary_restores_and_one_with_a_local_root_is_refused() {
    let secondary = "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n";
    let (staged, _dir, _) = staged_with_zone(secondary, None);
    usable_staged(&staged).expect("an archive with a secondary");

    let (staged, _dir, running) =
        staged_with_zone(STUB, Some("name = \".\"\nkind = \"local_root\"\n"));
    let refused = usable_staged(&staged).expect_err("a local root is not served");
    assert!(refused.contains("setting kind"), "{refused}");
    assert!(
        refused.contains("the walk asks the root servers"),
        "{refused}"
    );
    assert!(refused.contains("nothing was replaced"), "{refused}");
    assert_eq!(std::fs::read_to_string(running).unwrap(), STUB);
}
