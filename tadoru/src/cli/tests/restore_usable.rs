//! Tests of the checks that the server can run on a staged archive.

use super::*;
use crate::cli::archive::backup;
use crate::cli::tests::adopted;
use crate::cli::*;
use config::{Decided, Source};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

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
        generation.join(settings::blocking::FILE),
        "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
    )
    .unwrap();
    std::fs::write(
        generation.join(settings::clients::FILE),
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
    manager.adopt(UnixSeconds::new(100)).unwrap();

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
    manager.adopt(UnixSeconds::new(100)).unwrap();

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
        refused.contains(settings::ConfigFile::Node.name()),
        "{refused}"
    );
    assert!(refused.contains("nothing was replaced"), "{refused}");
}

/// An archive keeps its use where an old generation holds a `sign-in.toml` from before the file had a
/// meaning, whatever its bytes are, and is refused where the generation that it makes active holds one that
/// does not read. Breaks: hold the history to the rules of the file; leave the active one out.
#[test]
fn an_archive_with_an_old_file_of_the_sign_in_name_is_refused_for_the_active_one_alone() {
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
    for bytes in [&b"a note, and no TOML\n"[..], &[0x80, 0x00, 0xff]] {
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let generations = staged.directory.path().join("state").join("generations");
        let old = generations.join("0");
        std::fs::create_dir_all(&old).unwrap();
        for name in ["node.toml", "server.toml"] {
            std::fs::copy(generations.join("1").join(name), old.join(name)).unwrap();
        }
        std::fs::write(old.join("sign-in.toml"), bytes).unwrap();
        usable_staged(&staged).expect("an old generation keeps the file");

        std::fs::write(generations.join("1").join("sign-in.toml"), bytes).unwrap();
        let refused = usable_staged(&staged).expect_err("the active generation");
        assert!(refused.contains("sign-in.toml"), "{refused}");
        assert!(refused.contains("nothing was replaced"), "{refused}");
    }
}

/// A restore takes a generation with a list file of 16 MiB under `blocklists/`, and refuses the
/// same archive where the list holds one byte more, before it replaces anything. The
/// bound is the one of the walk and of a command, so a restored config root is one that the
/// next pass reads.
#[test]
fn a_restore_takes_a_list_file_at_its_bound_and_not_past_it() {
    let (dir, roots) = adopted();
    let list = "#".repeat(usize::try_from(settings::MAX_LIST_FILE_BYTES).unwrap());
    let revision = {
        let manager = open(&roots).unwrap();
        let created = config::Command {
            id: config::CommandId::new("list").unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::CreateFile {
                path: PathBuf::from("blocklists/ours.txt"),
                content: list,
            },
        };
        manager
            .submit(created, UnixSeconds::new(200))
            .unwrap()
            .revision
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
    let limit = settings::MAX_LIST_FILE_BYTES;
    assert!(
        refused.contains(&format!("one list file holds {limit}")),
        "{refused}"
    );
    assert!(refused.contains("nothing was replaced"), "{refused}");
}

/// A file called `zone.toml` outside `zones/` is a note, on the restore path as well.
///
/// `settings::check_file` reads the name, so it parsed any `zone.toml` as a zone's metadata,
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
    manager.adopt(UnixSeconds::new(100)).unwrap();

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
/// `zone.toml`. Gives the staged archive and the directory of the server.
fn staged_with_zone(adopted: &str) -> (state::backup::Staged, tempfile::TempDir) {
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
    let zone = roots.config.path.join("zones").join("corp");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), adopted).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    manager.adopt(UnixSeconds::new(100)).unwrap();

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
    let staged_meta = staging
        .directory
        .path()
        .join("state/generations/1/zones/corp/zone.toml");
    assert!(staged_meta.is_file(), "the archive carries the zone");
    (staging, dir)
}

/// Test 33. An archive whose generation holds a secondary zone, which a manager
/// adopted, restores: the check of the set that a restore makes active takes the kind. So does one
/// whose generation holds a local root that a manager adopted. Break: the check of the set that a
/// restore makes active refuses either kind.
#[test]
fn an_archive_with_a_secondary_or_a_local_root_restores() {
    let secondary = "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n";
    let (staged, _dir) = staged_with_zone(secondary);
    usable_staged(&staged).expect("an archive with a secondary");

    let (staged, _dir) = staged_with_zone("name = \".\"\nkind = \"local_root\"\n");
    usable_staged(&staged).expect("an archive with a local root");
}

/// The preview of a restore of an archive of a node that holds a local root says that
/// the walk asks the root servers until the local root transfers again, and `tadoru restore --yes`
/// records a revision that holds the local root. Break: the adoption that records the restore
/// refuses a revision that holds a local root.
#[test]
fn a_restore_with_yes_puts_the_local_root_back() {
    let (dir, roots) = crate::cli::tests::adopted_with_zone(crate::cli::tests::ZONE);
    let place = roots.config.path.join("zones").join("root");
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(
        place.join("zone.toml"),
        "name = \".\"\nkind = \"local_root\"\n",
    )
    .unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    let done = config::watcher::Reconciler::new(std::sync::Arc::new(manager))
        .reconcile(UnixSeconds::new(200))
        .unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    std::fs::remove_file(place.join("zone.toml")).unwrap();
    std::fs::remove_dir(&place).unwrap();

    let mut report = Vec::new();
    crate::cli::restore::restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report)
        .expect("the preview");
    let report = String::from_utf8(report).unwrap();
    assert!(
        report.contains(
            "is a local root. An archive holds no copy, so where the server walks from the root, \
             the walk asks the root servers until it transfers again"
        ),
        "{report}"
    );
    crate::cli::restore::restore(&roots, &archive, None, true, "0.1.0").expect("the restore");
    let manager = ConfigManager::open(&roots).unwrap();
    let revision = manager.generations().current().unwrap().unwrap();
    let restored = manager.snapshot_of(revision).unwrap();
    assert_eq!(
        restored.local_root.as_ref().map(|root| root.id().as_str()),
        Some("root"),
        "the restored revision"
    );
    // The adoption that records the restore is in the history as a revision in force, and its
    // projection wrote the deleted `zone.toml` back into the config root.
    let audit = manager.audit(UnixSeconds::new(0), 20).unwrap();
    let recorded = audit
        .iter()
        .find(|row| row.id.as_str().starts_with("restore:"))
        .expect("the command of the restore");
    assert_eq!(recorded.state, tadoru_core::CommandState::Activated);
    assert_eq!(
        recorded.revision.map(|at| at.value()),
        Some(revision.value())
    );
    assert_eq!(
        std::fs::read_to_string(place.join("zone.toml"))
            .ok()
            .as_deref(),
        Some("name = \".\"\nkind = \"local_root\"\n"),
        "the restore put no zone.toml of the local root back"
    );
}

/// An archive whose active generation holds `sign-in.toml` beside another spelling restores, as an older
/// build left the two. The server then takes a change of something else, and an operator cannot take the
/// second name away. No archive holds two names that differ in case alone, so the second name here has a
/// letter that folds to an `s`. A volume that folds case can hold one entry for the two names, so nothing is
/// checked there.
/// Break: refuse the active set, or each set after it, for the pair.
#[cfg(debug_assertions)]
#[test]
fn an_archive_with_two_spellings_of_the_sign_in_file_restores() {
    use tadoru_core::Role;
    use tadoru_core::rights::{Authority, Rights, Word};
    let other = Path::new("\u{17f}ign-in.toml");
    let (dir, roots) = adopted();
    std::fs::write(dir.path().join("fold"), "").unwrap();
    if dir.path().join("FOLD").exists() {
        return;
    }
    let command = |name: &str, authority: Authority, payload: config::Payload| config::Command {
        id: config::CommandId::new(name).unwrap(),
        origin: match authority {
            Authority::Account { .. } => config::ChangeOrigin::Api {
                user: String::from("ana"),
            },
            _ => config::ChangeOrigin::Filesystem,
        },
        authority,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    };
    let manager = ConfigManager::open(&roots).unwrap();
    config::older_build_for_tests(&manager, true);
    let note = config::Payload::CreateFile {
        path: other.to_path_buf(),
        content: "a note\n".into(),
    };
    let pair = command("pair", Authority::Server, note);
    manager.submit(pair, UnixSeconds::new(200)).unwrap();
    drop(manager);

    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    crate::cli::restore::restore(&roots, &archive, None, true, "0.1.0").expect("the restore");
    let manager = ConfigManager::open(&roots).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    manager.snapshot_of(running).expect("the restored pair");

    let operator = || Authority::Account {
        rights: Rights::of_role(Role::Operator),
        word: Word::Proof,
        read: std::time::Instant::now(),
    };
    let save = config::Payload::ReplaceFile {
        path: "server.toml".into(),
        content: "max_retries = 5\n".into(),
    };
    let save = command("save", operator(), save);
    manager.submit(save, UnixSeconds::new(300)).unwrap();
    let delete = || config::Payload::DeleteFile {
        path: other.to_path_buf(),
    };
    let refused = manager.submit(
        command("operator", operator(), delete()),
        UnixSeconds::new(310),
    );
    assert!(
        matches!(refused, Err(config::CommandError::NotAllowed { .. })),
        "{refused:?}"
    );
    let by_hand = command("hand", Authority::Server, delete());
    manager.submit(by_hand, UnixSeconds::new(320)).unwrap();
}
