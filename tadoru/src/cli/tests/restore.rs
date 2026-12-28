//! Tests of `tadoru restore`: a round trip, the preview, the history of the generations, the locks
//! and the mark.

use super::*;
use crate::cli::archive::backup;
#[cfg(debug_assertions)]
use crate::cli::archive::backup_reporting;
#[cfg(debug_assertions)]
use crate::cli::config_command::rollback;
use crate::cli::restore_lines::deletions;
#[cfg(debug_assertions)]
use crate::cli::restore_usable::LEDGER_READ_FAILS;
use crate::cli::restore_usable::usable_staged;
use crate::cli::tests::{
    ZONE, adopted, adopted_with_zone, blocking_revision, digests_under, fake_roots, import_zone,
    zone_file,
};
#[cfg(debug_assertions)]
use crate::cli::tests::{fake_server, http};
use crate::cli::zone_command::{freeze_zone, thaw_zone};
use crate::cli::*;
use config::{Decided, Source};
#[cfg(debug_assertions)]
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// As root, a restore over a state root that another user owns refuses before it makes a root
/// or takes the lock: the state root stays as it was, with no `owner.lock`, and no other root
/// is made. It runs only as root, because only root makes a directory that another user owns,
/// and another user returns at once. The rule itself has its test in `state::backup`
/// (`root_is_refused_over_a_state_root_of_another_user`).
#[test]
fn root_refuses_a_state_root_of_another_user_before_it_writes() {
    if !rustix::process::geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    std::fs::create_dir(&roots.state.path).unwrap();
    std::os::unix::fs::chown(&roots.state.path, Some(65534), Some(65534)).unwrap();
    // The restore opens its archive first, so one is there.
    let archive = dir.path().join("backup.tar.gz");
    std::fs::write(&archive, b"no archive").unwrap();
    let mut report = Vec::new();
    let refused = restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
        .expect_err("root over the state root of another user");
    assert!(refused.contains("belongs to user 65534"), "{refused}");
    assert_eq!(std::fs::read_dir(&roots.state.path).unwrap().count(), 0);
    assert!(!roots.config.path.exists(), "a root was made");
}

/// A restore of an archive whose running revision has the setting `enabled = false` says that
/// blocking is off for every client, and the revision that the next start serves holds the
/// setting. A restore of the setting true says nothing of it.
///
/// Breaks it: print no line after the restore, or read the setting from the state root before
/// the restore.
#[test]
fn a_restore_of_the_setting_false_says_so_and_the_next_start_serves_it() {
    for enabled in [false, true] {
        let (dir, roots) = adopted();
        {
            let manager = ConfigManager::open(&roots).unwrap();
            assert_eq!(blocking_revision(&manager, "setting", enabled, 100), 2);
        }
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

        let fresh = tempfile::tempdir().unwrap();
        let elsewhere = |name: &str| Decided {
            path: fresh.path().join(name),
            source: Source::Flag,
        };
        let new_machine = Roots {
            config: elsewhere("config"),
            state: elsewhere("state"),
            runtime: elsewhere("run"),
        };
        let mut report = Vec::new();
        restore_reporting(&new_machine, &archive, None, true, "0.1.0", &mut report).unwrap();
        let report = String::from_utf8(report).unwrap();
        assert_eq!(
            report.contains("turns blocking off for every client"),
            !enabled,
            "enabled = {enabled}: {report}"
        );
        let manager = ConfigManager::open(&new_machine).unwrap();
        let running = manager.generations().current().unwrap().unwrap();
        assert_eq!(
            manager.snapshot_of(running).unwrap().blocking.enabled(),
            enabled,
            "the revision that the next start serves"
        );
    }
}

/// A backup and a restore round trip: configure, back up, wipe, restore, and find the
/// configuration and the history where they were.
#[test]
fn a_backup_and_a_restore_round_trip() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");

    // Something to find again afterwards.
    {
        let manager = open(&roots).unwrap();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("before-the-backup").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: Payload::Set {
                        path: PathBuf::from("server.toml"),
                        setting: String::from("max_retries"),
                        value: String::from("7"),
                    },
                },
                UnixSeconds::new(100),
            )
            .unwrap();
    }

    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    assert!(archive.exists());

    // Wipe both roots, the way a lost volume does.
    std::fs::remove_dir_all(&roots.config.path).unwrap();
    std::fs::remove_dir_all(&roots.state.path).unwrap();

    // Without `--yes`, nothing is written.
    restore(&roots, &archive, None, false, "0.1.0").unwrap();
    assert!(
        !roots.config.path.join("server.toml").exists(),
        "a restore wrote something without being told to"
    );

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let text = std::fs::read_to_string(roots.config.path.join("server.toml")).unwrap();
    assert!(text.contains("max_retries = 7"), "{text}");

    // The history came back with it, and the restore is in the history too.
    let manager = open(&roots).unwrap();
    let audit = manager.audit(UnixSeconds::new(0), 10).unwrap();
    assert!(
        audit
            .iter()
            .any(|row| row.id.as_str() == "before-the-backup"),
        "the audit history did not come back"
    );
    assert!(
        audit
            .iter()
            .any(|row| row.id.as_str().starts_with("restore:")),
        "the restore left no trace of itself: {:?}",
        audit.iter().map(|row| row.id.as_str()).collect::<Vec<_>>()
    );
    assert!(manager.generations().current().unwrap().is_some());
}

/// A restore of an archive whose running revision an older build wrote with `.notes`, a name
/// that the walk of the config root skips, says so once, with the revision that runs after it:
/// over the same root, and onto a new machine whose config root never held the file. The file
/// that the projection wrote stays where it is, and none appears where there was none. The
/// switch of an older build needs debug assertions.
#[cfg(debug_assertions)]
#[test]
fn a_restore_says_once_that_the_restored_revision_records_a_skipped_name() {
    let (dir, roots) = adopted();
    {
        let manager = open(&roots).unwrap();
        config::older_build_for_tests(&manager, true);
        let created = config::Command {
            id: config::CommandId::new("older-build").unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::CreateFile {
                path: PathBuf::from(".notes"),
                content: "# a note\n".into(),
            },
        };
        assert_eq!(
            manager
                .submit(created, UnixSeconds::new(100))
                .unwrap()
                .revision,
            2
        );
    }
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

    let fresh = tempfile::tempdir().unwrap();
    let elsewhere = |name: &str| Decided {
        path: fresh.path().join(name),
        source: Source::Flag,
    };
    let new_machine = Roots {
        config: elsewhere("config"),
        state: elsewhere("state"),
        runtime: elsewhere("run"),
    };
    for (target, copy) in [(&roots, true), (&new_machine, false)] {
        let mut report = Vec::new();
        restore_reporting(target, &archive, None, true, "0.1.0", &mut report).unwrap();
        let report = String::from_utf8(report).unwrap();
        let lines: Vec<&str> = report
            .lines()
            .filter(|line| line.contains(".notes"))
            .collect();
        // The adoption records revision 3, without the file: read after it, nothing would
        // be said.
        let running = open(target).unwrap().generations().current().unwrap();
        assert_eq!(running, Some(Revision::new(3)));
        assert_eq!(
            lines,
            [
                "revision 2 records .notes, a name that the walk of the config root skips: the \
              restore records revision 3 without it, and a file at that path in the config \
              root is left as it is"
            ],
            "{report}"
        );
        assert_eq!(target.config.path.join(".notes").exists(), copy);
    }
}

/// A backup beside a running server carries a revision that an older build wrote with `.notes`,
/// with its history, and says on a line of its own that a rollback to it is refused, with the
/// words of that rollback. After a restore of the archive, the rollback gives the same words.
/// Review found the online backup reported it as one to roll back to.
#[cfg(debug_assertions)]
#[test]
fn a_backup_says_which_revision_a_rollback_after_its_restore_refuses() {
    let (dir, roots) = adopted();
    {
        let manager = open(&roots).unwrap();
        config::older_build_for_tests(&manager, true);
        let created = config::Command {
            id: config::CommandId::new("older-build").unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::CreateFile {
                path: PathBuf::from(".notes"),
                content: "# a note\n".into(),
            },
        };
        assert_eq!(
            manager
                .submit(created, UnixSeconds::new(100))
                .unwrap()
                .revision,
            2
        );
        config::older_build_for_tests(&manager, false);
        let next = config::Command {
            id: config::CommandId::new("next").unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::Set {
                path: PathBuf::from("server.toml"),
                setting: String::from("max_retries"),
                value: String::from("7"),
            },
        };
        assert_eq!(
            manager
                .submit(next, UnixSeconds::new(200))
                .unwrap()
                .revision,
            3
        );
    }
    let archive = dir.path().join("backup.tar.gz");
    let mut said = Vec::new();
    {
        // The lock held, the lock of pruning made and a server on the socket, as a running
        // server has them.
        let _server = crate::cli::tests::held_as_server(&roots.state.path);
        state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
        fake_server(&roots.runtime.path, |_| http("200 OK", "", ""));
        backup_reporting(
            &roots,
            Some(archive.clone()),
            false,
            None,
            "0.1.0",
            &mut said,
        )
        .unwrap();
        std::fs::remove_file(roots.runtime.path.join(crate::socket::SOCKET)).unwrap();
    }
    let said = String::from_utf8(said).unwrap();
    assert!(
        said.contains("taken beside a running server, carrying 3 revisions"),
        "{said}"
    );
    let refused = "generations/2/.notes, setting generation: has a name that starts with `.`, \
                   and the walk of the config root skips such a name. Revision 2 was recorded \
                   with the file, so a rollback cannot put back all that it held. Choose \
                   another revision";
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| line.contains(".notes"))
        .collect();
    assert_eq!(
        lines,
        [format!(
            "revision 2 is in the archive with its history, and a rollback to it is \
             refused, after a restore too: {refused}"
        )],
        "{said}"
    );

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert_eq!(rollback(&roots, 2).unwrap_err(), refused);
}

/// A restore of an older archive over a state root with later generations finishes: the
/// directories of the generations past the archive go with their files, so the revision that
/// records the restore, the one after the archive's last, can be written. The mark goes, the
/// generation of the restore holds the archive's files, and the same archive runs again. Review
/// found the restore stopped halfway: "revision 2 already exists, and a revision is written
/// once".
#[test]
fn a_restore_of_an_older_archive_over_later_generations_finishes() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let before = open(&roots)
        .unwrap()
        .generations()
        .current()
        .unwrap()
        .unwrap();
    {
        let manager = open(&roots).unwrap();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("after-the-backup").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: Payload::Set {
                        path: PathBuf::from("server.toml"),
                        setting: String::from("max_retries"),
                        value: String::from("7"),
                    },
                },
                UnixSeconds::new(100),
            )
            .unwrap();
    }
    let later = roots
        .state
        .path
        .join(format!("generations/{}", before.value() + 1));
    assert!(later.is_dir());

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(
        !state::backup::unfinished(&roots.state.path),
        "the mark stayed"
    );
    let manager = open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(before.value() + 1))
    );
    let text = std::fs::read_to_string(later.join("server.toml")).unwrap();
    assert!(
        !text.contains("max_retries = 7"),
        "the later generation stayed: {text}"
    );
    drop(manager);
    // The same archive again is a plain restore.
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// A link in a directory that the restore would remove refuses the restore with `--yes` before
/// its mark and before anything is removed, and the dry run says so. Review found the restore
/// stopped after the sweep, at each run of the same archive.
#[cfg(unix)]
#[test]
fn a_link_in_a_directory_that_goes_refuses_the_restore_before_its_mark() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let current = open(&roots)
        .unwrap()
        .generations()
        .current()
        .unwrap()
        .unwrap();
    let old = roots
        .state
        .path
        .join(format!("generations/{current}/zones/old"));
    std::fs::create_dir_all(&old).unwrap();
    std::os::unix::fs::symlink(dir.path(), old.join("linked")).unwrap();
    let extra = roots
        .state
        .path
        .join(format!("generations/{current}/later.toml"));
    std::fs::write(&extra, "# later\n").unwrap();

    restore(&roots, &archive, None, false, "0.1.0").unwrap();
    let refused = restore(&roots, &archive, None, true, "0.1.0").expect_err("a link in the way");
    assert!(refused.contains("zones/old/linked"), "{refused}");
    assert!(refused.contains("Remove it by hand"), "{refused}");
    assert!(
        !state::backup::unfinished(&roots.state.path),
        "the mark was written"
    );
    assert!(extra.exists(), "a file went before the refusal");

    std::fs::remove_file(old.join("linked")).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!extra.exists() && !old.exists());
}

/// The preview reads the files and the directories that go together: it never says that nothing
/// is deleted where a directory goes, and one file or one directory is named in the singular.
#[test]
fn the_preview_reads_the_files_and_the_directories_together() {
    let one = [PathBuf::from("/s/generations/2")];
    assert_eq!(
        deletions(&[], &one),
        ["this removes 1 directory, including:", "  /s/generations/2"]
    );
    assert_eq!(deletions(&[], &[]), ["nothing here will be deleted"]);
    let files = [PathBuf::from("/s/a"), PathBuf::from("/s/b")];
    assert_eq!(
        deletions(&files, &one),
        [
            "this deletes 2 files, including:",
            "  /s/a",
            "  /s/b",
            "and it removes 1 directory, including:",
            "  /s/generations/2",
        ]
    );
    assert_eq!(
        listing("this replaces", &files[..1], ("file", "files")),
        ["this replaces 1 file, including:", "  /s/a"]
    );
}

/// The preview names the entries that stop a restore with a heading in the singular or the
/// plural and their paths, and nothing where none stops it.
#[test]
fn the_preview_names_the_entries_that_stop_a_restore() {
    let one = [PathBuf::from("/s/generations/1/zones/old/linked")];
    assert_eq!(
        blocker_lines(&one),
        [
            "this cannot remove 1 entry that is neither a file nor a directory, including:",
            "  /s/generations/1/zones/old/linked",
        ]
    );
    let two = [one[0].clone(), PathBuf::from("/s/generations/7/fifo")];
    assert_eq!(
        blocker_lines(&two)[0],
        "this cannot remove 2 entries that are neither a file nor a directory, including:"
    );
    assert!(blocker_lines(&[]).is_empty());
    assert_eq!(blocked_restore(&[]), None);
    assert!(blocked_restore(&two).is_some_and(|refusal| {
        refusal.contains("/s/generations/1/zones/old/linked")
            && refusal.contains("Remove it by hand")
    }),);
}

/// A restore that stopped halfway, which left the directory of a later generation empty under
/// its mark, finishes when the same archive runs again: the directory goes, and the revision
/// of the restore is written.
#[test]
fn the_same_archive_finishes_a_restore_that_left_an_empty_generation() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let next = (open(&roots)
        .unwrap()
        .generations()
        .current()
        .unwrap()
        .unwrap())
    .value()
        + 1;
    // What a restore of the old sweep left: an empty directory with the number the restored
    // ledger gives next, and its mark.
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    state::backup::mark_unfinished(
        &pinned,
        &archive,
        &staged.manifest,
        &staged.sealed,
        state::NodeMark::Known(None),
    )
    .unwrap();
    let empty = roots.state.path.join(format!("generations/{next}/zones"));
    std::fs::create_dir_all(&empty).unwrap();

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(
        !state::backup::unfinished(&roots.state.path),
        "the mark stayed"
    );
    let manager = open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(next))
    );
    assert!(!empty.exists());
}

/// A restore takes an archive whose earlier generation holds `proxy_protocol_from =
/// ["2000::/3"]`, which an older build took, where the generation that it makes active names
/// the load balancers. An archive whose active generation holds that list is refused, and the
/// refusal names the generation.
#[cfg(debug_assertions)]
#[test]
fn a_restore_takes_wide_load_balancers_in_the_history_alone() {
    let set = |list: &str| config::Command {
        id: config::CommandId::new(format!("lb-{}", list.len())).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Set {
            path: PathBuf::from(settings::node::FILE),
            setting: String::from("proxy_protocol_from"),
            value: String::from(list),
        },
    };
    let wide = r#"["2000::/3"]"#;
    let named = r#"["192.0.2.10", "192.0.2.11"]"#;
    // The history holds the wide list, and the generation that runs names the load balancers.
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    let earlier = {
        let manager = open(&roots).unwrap();
        let earlier = settings::without_whole_family_refusal(|| {
            manager.submit(set(wide), UnixSeconds::new(100))
        })
        .unwrap()
        .revision;
        manager.submit(set(named), UnixSeconds::new(200)).unwrap();
        earlier
    };
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    std::fs::remove_dir_all(&roots.config.path).unwrap();
    std::fs::remove_dir_all(&roots.state.path).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    // The restored state runs the named load balancers, and a rollback to the wide list is
    // refused with the message of the family and leaves them running.
    let running = |roots: &Roots| {
        let manager = open(roots).unwrap();
        let revision = manager.generations().current().unwrap().unwrap();
        let text = manager
            .file_of(revision, Path::new(settings::node::FILE))
            .unwrap()
            .unwrap();
        settings::setting_value_of(
            settings::node::FILE,
            &String::from_utf8(text).unwrap(),
            "proxy_protocol_from",
        )
        .unwrap()
    };
    let named_value: toml::Value = toml::from_str(&format!("v = {named}")).unwrap();
    assert_eq!(running(&roots).as_ref(), named_value.get("v"));
    let refused = rollback(&roots, earlier.value()).expect_err("the rollback of the wide list");
    assert!(
        refused.contains("proxy_protocol_from") && refused.contains("2000::/4"),
        "{refused}"
    );
    assert_eq!(running(&roots).as_ref(), named_value.get("v"));

    // The generation that runs holds the wide list: refused, naming it.
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    let active = {
        let manager = open(&roots).unwrap();
        manager.submit(set(named), UnixSeconds::new(100)).unwrap();
        settings::without_whole_family_refusal(|| manager.submit(set(wide), UnixSeconds::new(200)))
            .unwrap()
            .revision
    };
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let refused =
        usable_staged(&staged).expect_err("the running list trusts every allocated address");
    let named_file = Path::new("generations")
        .join(active.to_string())
        .join(settings::node::FILE);
    assert!(
        refused.contains(&named_file.display().to_string())
            && refused.contains("proxy_protocol_from")
            && refused.contains("2000::/4"),
        "{refused}"
    );
}

/// A restore takes an archive whose earlier generation has a source whose `path` the walk
/// skips, which the build before took. A rollback to it is refused with words
/// that say to choose another revision. An archive whose generation that it makes active has
/// such a source is refused, and the refusal names that generation.
#[cfg(debug_assertions)]
#[test]
fn a_restore_takes_a_skipped_list_path_in_the_history_alone() {
    let set = |id: &str, text: &str| config::Command {
        id: config::CommandId::new(id).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from(settings::blocking::FILE),
            content: String::from(text),
        },
    };
    let skipped = "[[source]]\nid = \"home\"\npath = \".local-list\"\n";
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    let earlier = {
        let manager = open(&roots).unwrap();
        let earlier = settings::without_list_path_refusals(|| {
            manager.submit(set("before", skipped), UnixSeconds::new(100))
        })
        .unwrap()
        .revision;
        manager
            .submit(set("after", ""), UnixSeconds::new(200))
            .unwrap();
        earlier
    };
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    std::fs::remove_dir_all(&roots.config.path).unwrap();
    std::fs::remove_dir_all(&roots.state.path).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let refused = rollback(&roots, earlier.value()).expect_err("the rollback to the skipped path");
    assert!(
        refused.contains("source home names .local-list"),
        "{refused}"
    );
    assert!(
        refused.contains(&format!(
            "Revision {earlier} cannot run again. Choose another revision"
        )),
        "{refused}"
    );

    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    let active = {
        let manager = open(&roots).unwrap();
        settings::without_list_path_refusals(|| {
            manager.submit(set("active", skipped), UnixSeconds::new(100))
        })
        .unwrap()
        .revision
    };
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let refused = usable_staged(&staged).expect_err("the running source names a skipped path");
    let named = Path::new("generations")
        .join(active.to_string())
        .join(settings::blocking::FILE);
    assert!(
        refused.contains(&named.display().to_string())
            && refused.contains("source home names .local-list"),
        "{refused}"
    );
}

/// A restore refuses an archive whose generation that it makes active has a source whose `path`
/// names its list file in another case, before it replaces anything, and takes the same source
/// in an earlier generation, to which a rollback is refused.
#[cfg(debug_assertions)]
#[test]
fn a_restore_refuses_a_list_path_in_another_case_where_it_runs_alone() {
    let alias = |id: &str| config::Command {
        id: config::CommandId::new(id).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Batch(vec![
            Payload::ReplaceFile {
                path: PathBuf::from(settings::blocking::FILE),
                content: String::from(
                    "[[source]]\nid = \"home\"\npath = \"blocklists/Home.txt\"\n",
                ),
            },
            Payload::CreateFile {
                path: PathBuf::from("blocklists/home.txt"),
                content: String::from("ads.example\n"),
            },
        ]),
    };
    let cleared = config::Command {
        id: config::CommandId::new("cleared").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from(settings::blocking::FILE),
            content: String::new(),
        },
    };

    // Where it runs: refused, naming the generation, and the state root is as it was.
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    let active = {
        let manager = open(&roots).unwrap();
        settings::without_list_path_refusals(|| {
            manager.submit(alias("active"), UnixSeconds::new(100))
        })
        .unwrap()
        .revision
    };
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let refused =
        usable_staged(&staged).expect_err("the running source names its file in another case");
    let named = Path::new("generations")
        .join(active.to_string())
        .join(settings::blocking::FILE);
    assert!(
        refused.contains(&named.display().to_string())
            && refused.contains("a name in another case")
            && refused.contains("nothing was replaced"),
        "{refused}"
    );
    let other = adopted();
    let refused =
        restore(&other.1, &archive, None, true, "0.1.0").expect_err("the restore of that archive");
    assert!(refused.contains("a name in another case"), "{refused}");
    assert!(!state::backup::unfinished(&other.1.state.path), "a mark");
    assert_eq!(
        open(&other.1).unwrap().generations().current().unwrap(),
        Some(Revision::new(1)),
        "the revision that ran before the restore"
    );

    // In the history: taken, and a rollback to it is refused with the words of a revision.
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    let earlier = {
        let manager = open(&roots).unwrap();
        let earlier = settings::without_list_path_refusals(|| {
            manager.submit(alias("earlier"), UnixSeconds::new(100))
        })
        .unwrap()
        .revision;
        manager.submit(cleared, UnixSeconds::new(200)).unwrap();
        earlier
    };
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    std::fs::remove_dir_all(&roots.config.path).unwrap();
    std::fs::remove_dir_all(&roots.state.path).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let refused = rollback(&roots, earlier.value()).expect_err("the rollback to the alias");
    assert!(
        refused.contains(&format!(
            "Revision {earlier} cannot run again. Choose another revision, or change path to \
             blocklists/home.txt in a new revision"
        )),
        "{refused}"
    );
}

/// Each file under `root`, by its path, with its bytes: what a refused restore leaves as it was.
#[cfg(debug_assertions)]
fn files_under(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    let mut waiting = vec![root.to_path_buf()];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                waiting.push(path);
            } else {
                found.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    found
}

/// The count of a new set that the tests of a set past the count give, in place of
/// `config::command::MAX_FILES`. Each file of a stage and of a restore is flushed to the disk, so a
/// set of 2,500 files took minutes. The tests of `config` hold the real count.
#[cfg(debug_assertions)]
const SMALL: usize = 100;

/// The count of [`SMALL`] on this thread while this is held, and the real count again after.
#[cfg(debug_assertions)]
struct SmallLimit;

#[cfg(debug_assertions)]
impl SmallLimit {
    fn set() -> Self {
        config::limit_files_for_tests(Some(SMALL));
        Self
    }
}

#[cfg(debug_assertions)]
impl Drop for SmallLimit {
    fn drop(&mut self) {
        config::limit_files_for_tests(None);
    }
}

/// Make the running set of `roots` hold `total` files with list files that no source names, as
/// an earlier build could, and give its revision.
#[cfg(debug_assertions)]
fn older_set_of(roots: &Roots, total: usize, prefix: &str) -> u64 {
    let manager = open(roots).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let have = manager.files_of(running).unwrap().len();
    let notes = (have..total)
        .map(|at| Payload::CreateFile {
            path: PathBuf::from(format!("blocklists/{prefix}{at:05}.txt")),
            content: String::from("x\n"),
        })
        .collect();
    config::admit_any_count_for_tests(true);
    let applied = manager.submit(
        config::Command {
            id: config::CommandId::new(format!("{prefix}-older")).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::Batch(notes),
        },
        UnixSeconds::new(150),
    );
    config::admit_any_count_for_tests(false);
    let revision = applied.unwrap().revision;
    assert_eq!(manager.files_of(revision).unwrap().len(), total);
    revision.value()
}

/// An archive of `roots` with no ledger, as `restore_era::archive_with_no_ledger` makes one, at
/// the revision that runs.
#[cfg(debug_assertions)]
fn archive_without_a_ledger(roots: &Roots, archive: &Path) {
    let revision = open(roots)
        .unwrap()
        .generations()
        .current()
        .unwrap()
        .unwrap();
    let carried = roots.state.path.join("carried");
    std::fs::create_dir_all(&carried).unwrap();
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .arg(roots.state.path.join("generations"))
        .arg(carried.join("generations"))
        .status()
        .unwrap();
    assert!(copied.success());
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: carried.clone(),
        telemetry: false,
        passphrase: None,
        revision,
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, archive).unwrap();
    std::fs::remove_dir_all(&carried).unwrap();
}

/// The config root and the generations of `roots`, file by file, which a refused restore
/// leaves as they were.
#[cfg(debug_assertions)]
fn installation_of(
    roots: &Roots,
) -> (
    std::collections::BTreeMap<PathBuf, Vec<u8>>,
    std::collections::BTreeMap<PathBuf, Vec<u8>>,
) {
    (
        files_under(&roots.config.path),
        files_under(&roots.state.path.join("generations")),
    )
}

/// A restore refuses an archive whose active configuration holds more files than a new one
/// holds and whose ledger does not record them, in its preview and in its run, before its mark
/// and before it replaces anything. Break: no `admit_restored` in
/// `usable`, and the run restores it.
#[cfg(debug_assertions)]
#[test]
fn a_restore_refuses_an_active_set_past_the_count_before_its_mark() {
    let _small = SmallLimit::set();
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    older_set_of(&roots, SMALL + 1, "n");
    archive_without_a_ledger(&roots, &archive);

    let other = adopted();
    let before = installation_of(&other.1);
    let words = "holds 101 files, and a restored configuration holds 100 at most where the \
                 ledger of the archive does not record them";
    for yes in [false, true] {
        let refused = restore(&other.1, &archive, None, yes, "0.1.0")
            .expect_err("an active set past the count");
        assert!(
            refused.contains(words) && refused.contains("nothing was replaced"),
            "{refused}"
        );
        assert!(!state::backup::unfinished(&other.1.state.path), "a mark");
    }
    assert_eq!(
        open(&other.1).unwrap().generations().current().unwrap(),
        Some(Revision::new(1)),
        "the revision that ran before the restore"
    );
    assert!(
        before == installation_of(&other.1),
        "the files of the installation changed"
    );
}

/// A server that an older build left with more files than the count restores its own backup on
/// this build, at the count of [`SMALL`] with 125 files:
/// the record of the archive holds the set. A stop after the mark, then the same archive again,
/// ends with no mark. A change that grows the set is still refused. Break: the count of a new
/// set on a set that the record holds, and the restore is refused.
#[cfg(debug_assertions)]
#[test]
fn a_restore_takes_its_own_backup_of_a_set_past_the_count() {
    let _small = SmallLimit::set();
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    older_set_of(&roots, 125, "b");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

    let other = adopted();
    restore(&other.1, &archive, None, true, "0.1.0").expect("its own backup");
    assert!(!state::backup::unfinished(&other.1.state.path));
    let manager = open(&other.1).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    assert_eq!(manager.files_of(running).unwrap().len(), 125);
    let grown = manager
        .submit(
            config::Command {
                id: config::CommandId::new("grow").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::CreateFile {
                    path: PathBuf::from("blocklists/grown.txt"),
                    content: String::from("x\n"),
                },
            },
            UnixSeconds::new(400),
        )
        .expect_err("a set that grows");
    assert!(
        grown.to_string().contains("would hold 126 files"),
        "{grown}"
    );
    drop(manager);

    let again = adopted();
    RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
    let stopped = restore(&again.1, &archive, None, true, "0.1.0");
    RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(stopped.unwrap_err().contains("after the mark"));
    assert!(
        state::backup::unfinished(&again.1.state.path),
        "the mark of the stop"
    );
    restore(&again.1, &archive, None, true, "0.1.0").expect("the same archive again");
    assert!(!state::backup::unfinished(&again.1.state.path));
}

/// The adoption of a restore carries the moves of the record of the archive that no projection
/// here landed. An archive whose record holds that many moves that it is near the bound of the
/// ledger, with five zones, is refused before the mark, in the preview and the run, and the
/// installation stays as it was. Break: the moves of the record left out of the bound, and the
/// restore replaces the files and then fails with its mark.
#[cfg(debug_assertions)]
#[test]
fn a_restore_refuses_a_record_of_many_moves_before_its_mark() {
    let (_dir, archive) = an_archive_of_many_moves();
    let other = adopted();
    let before = installation_of(&other.1);
    for yes in [false, true] {
        let refused =
            restore(&other.1, &archive, None, yes, "0.1.0").expect_err("a record of many moves");
        assert!(
            refused.contains("setting generation: would need a record of up to")
                && refused.contains("nothing was replaced"),
            "{refused}"
        );
        assert!(!state::backup::unfinished(&other.1.state.path), "a mark");
    }
    assert!(
        before == installation_of(&other.1),
        "the files of the installation changed"
    );
}

/// Where the read of the record of the archive fails once, the restore refuses before the
/// replace, in the preview and in the run, rather than judge the archive with no record: the
/// fixture of many moves would then pass and fail after its files were in place. Break: a
/// failed read taken as no record, and the preview passes.
#[cfg(debug_assertions)]
#[test]
fn a_restore_refuses_where_the_read_of_its_record_fails() {
    let (_dir, archive) = an_archive_of_many_moves();
    let other = adopted();
    let before = installation_of(&other.1);
    for yes in [false, true] {
        LEDGER_READ_FAILS.with(|fails| fails.set(true));
        let refused = restore(&other.1, &archive, None, yes, "0.1.0");
        LEDGER_READ_FAILS.with(|fails| fails.set(false));
        let refused = refused.expect_err("a read of the record that fails");
        assert!(
            refused.contains("command log cannot be read: a test failed the read"),
            "{refused}"
        );
        assert!(!state::backup::unfinished(&other.1.state.path), "a mark");
    }
    assert!(
        before == installation_of(&other.1),
        "the files of the installation changed"
    );
}

/// An archive of five zones whose record of the running revision holds moves until it is within
/// 1,000 bytes of the bound of the ledger, and the directory that holds it.
#[cfg(debug_assertions)]
fn an_archive_of_many_moves() -> (tempfile::TempDir, PathBuf) {
    let (dir, roots) = adopted();
    for at in 0..5 {
        let file = zone_file(&dir, &format!("z{at}.zone"), ZONE);
        import_zone(
            &roots,
            &format!("z{at}"),
            Some(&format!("z{at}.arpa")),
            &file,
        )
        .unwrap();
    }
    let revision = open(&roots)
        .unwrap()
        .generations()
        .current()
        .unwrap()
        .unwrap();
    {
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let bytes = control
            .by_revision(revision)
            .unwrap()
            .unwrap()
            .generation
            .unwrap();
        let record = config::ConfigGeneration::from_bytes(&bytes).unwrap();
        let with_moves = |count: u32| {
            let mut record = record.clone();
            record
                .moves
                .extend((0..count).map(|serial| config::generation::MoveRecord {
                    zone: format!("z{}", serial % 5),
                    serial_before: Serial::new(serial),
                    serial_after: Serial::new(serial + 1),
                    replaced: [u8::MAX; 32],
                }));
            record.to_bytes().unwrap()
        };
        let near = |count| with_moves(count).len() > state::MAX_GENERATION_BYTES - 1_000;
        // A record grows with each move, so the halves of the range find the first count that comes
        // near the bound. A record written down after each move takes a minute.
        let (mut below, mut count) = (0, 1);
        while !near(count) {
            (below, count) = (count, count * 2);
        }
        while count - below > 1 {
            let middle = below + (count - below) / 2;
            if near(middle) {
                count = middle;
            } else {
                below = middle;
            }
        }
        let bytes = with_moves(count);
        assert!(bytes.len() <= state::MAX_GENERATION_BYTES);
        let written = control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                (bytes.as_slice(), i64::try_from(revision.value()).unwrap()),
            )
            .unwrap();
        assert_eq!(written, 1);
    }
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    (dir, archive)
}

/// An archive whose row of the revision that its pointer names holds the record of another
/// revision is refused before the replace, in the preview and the run: the record of the other
/// revision would verify the other directory and give its room. Break: no check of the revision
/// of the record, and the preview passes.
#[cfg(debug_assertions)]
#[test]
fn a_restore_refuses_the_record_of_another_revision_under_its_pointer() {
    let (dir, roots) = adopted();
    let first = open(&roots)
        .unwrap()
        .generations()
        .current()
        .unwrap()
        .unwrap();
    let second = open(&roots)
        .unwrap()
        .submit(
            config::Command {
                id: config::CommandId::new("second").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::CreateFile {
                    path: PathBuf::from("notes/second.txt"),
                    content: String::from("x\n"),
                },
            },
            UnixSeconds::new(200),
        )
        .unwrap()
        .revision;
    // A server refuses to back up a generation that its record does not name, so the archive
    // is made by hand from a copy of the state root, as a crafted one is.
    let carried = dir.path().join("carried");
    std::fs::create_dir_all(&carried).unwrap();
    // The state file goes with its log, which can hold rows that no checkpoint folded yet.
    let log = format!("{}-wal", state::STATE_FILE);
    for name in ["generations", state::STATE_FILE, log.as_str()] {
        if !roots.state.path.join(name).exists() {
            continue;
        }
        let copied = std::process::Command::new("cp")
            .arg("-a")
            .arg(roots.state.path.join(name))
            .arg(carried.join(name))
            .status()
            .unwrap();
        assert!(copied.success());
    }
    {
        let control = state::ControlStore::open(&carried).unwrap();
        let other = control
            .by_revision(first)
            .unwrap()
            .unwrap()
            .generation
            .unwrap();
        let written = control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                (other.as_slice(), i64::try_from(second.value()).unwrap()),
            )
            .unwrap();
        assert_eq!(written, 1);
    }
    let archive = dir.path().join("backup.tar.gz");
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: carried.clone(),
        telemetry: false,
        passphrase: None,
        revision: second,
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, &archive).unwrap();

    let other = adopted();
    let before = installation_of(&other.1);
    for yes in [false, true] {
        let refused = restore(&other.1, &archive, None, yes, "0.1.0")
            .expect_err("the record of another revision");
        assert!(
            refused.contains(&format!(
                "points at revision {second} and its command log records revision {first} in \
                 its place"
            )),
            "{refused}"
        );
        assert!(!state::backup::unfinished(&other.1.state.path), "a mark");
    }
    assert!(
        before == installation_of(&other.1),
        "the files of the installation changed"
    );
}

/// A restore takes an archive whose history holds a generation past the count, where the active
/// one is within it, and a rollback to that generation is then refused (the rollback grows the
/// set). Break: the count of a new set on each generation of the archive, and the restore is
/// refused.
#[cfg(debug_assertions)]
#[test]
fn a_restore_takes_a_history_past_the_count_and_refuses_its_rollback() {
    let _small = SmallLimit::set();
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    let larger = older_set_of(&roots, 125, "h");
    {
        let manager = open(&roots).unwrap();
        let down = (0..30)
            .map(|at| Payload::DeleteFile {
                path: PathBuf::from(format!("blocklists/h{:05}.txt", 125 - 1 - at)),
            })
            .collect();
        let applied = manager
            .submit(
                config::Command {
                    id: config::CommandId::new("down").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: Payload::Batch(down),
                },
                UnixSeconds::new(200),
            )
            .unwrap();
        assert_eq!(manager.files_of(applied.revision).unwrap().len(), 95);
    }
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    std::fs::remove_dir_all(&roots.config.path).unwrap();
    std::fs::remove_dir_all(&roots.state.path).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").expect("the history travels");
    let refused = rollback(&roots, larger).expect_err("the rollback to the larger set");
    assert!(
        refused.contains(&format!(
            "revision {larger} holds 125 files, more than the files that run now, and a \
             configuration holds 100 at most, so a rollback cannot put it back"
        )),
        "{refused}"
    );
}

/// A restore refuses an archive whose active configuration is within the count, and whose
/// record of the adoption that follows can pass the bound of the ledger: 200 files under names
/// of control characters, which TOML writes six bytes to each. The
/// preview and the run meet the same `usable`, which the test above holds to the mark. Break:
/// no record in `admit_restored`, and `usable` takes it.
#[test]
fn a_restore_refuses_an_active_set_whose_record_cannot_fit() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let generation = staged
        .directory
        .path()
        .join("state")
        .join("generations")
        .join("1");
    // Four parts, each of 245 control characters and a five-digit number.
    let part = |n: usize| {
        let mut text: String = std::iter::repeat_n('\u{1}', 245).collect();
        text.push_str(&format!("{n:05}"));
        text
    };
    for at in 0..200 {
        let directory = generation.join(part(0)).join(part(1)).join(part(2));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(part(at)), "x\n").unwrap();
    }
    let refused = usable_staged(&staged).expect_err("a record past the bound");
    assert!(
        refused.contains("generations/1, setting generation: would need a record of up to")
            && refused.contains("nothing was replaced"),
        "{refused}"
    );
}

/// A restore takes an archive whose earlier generation trusts a whole family in `http_trust`,
/// which an earlier build took, where the generation that it makes active names the proxies. A
/// rollback to the earlier one is refused with the message of a whole family, as a change to
/// that list is. A refusal of a generation of the history names that generation.
#[cfg(debug_assertions)]
#[test]
fn a_restore_takes_an_earlier_generation_that_trusts_a_whole_family() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    let trust = |id: &str, list: &str| config::Command {
        id: config::CommandId::new(id).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Set {
            path: PathBuf::from(settings::node::FILE),
            setting: String::from("http_trust"),
            value: String::from(list),
        },
    };
    let wide = {
        let manager = open(&roots).unwrap();
        let wide = settings::without_whole_family_refusal(|| {
            manager.submit(trust("wide", r#"["0.0.0.0/0"]"#), UnixSeconds::new(100))
        })
        .unwrap()
        .revision;
        manager
            .submit(trust("named", r#"["192.0.2.1"]"#), UnixSeconds::new(200))
            .unwrap();
        wide
    };
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

    // A generation of the history that fails another check of `node.toml` is still refused,
    // and the refusal names it.
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let earlier = Path::new("generations").join(wide.to_string());
    std::fs::write(
        staged
            .directory
            .path()
            .join("state")
            .join(&earlier)
            .join(settings::node::FILE),
        "http_trust = [\"0.0.0.0/0\", \"proxy.lan\"]\n",
    )
    .unwrap();
    let refused = usable_staged(&staged).expect_err("a node.toml that does not read");
    let named = earlier.join(settings::node::FILE);
    assert!(refused.contains(&named.display().to_string()), "{refused}");
    drop(staged);

    std::fs::remove_dir_all(&roots.config.path).unwrap();
    std::fs::remove_dir_all(&roots.state.path).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let refused = rollback(&roots, wide.value()).expect_err("the rollback of a whole family");
    assert!(
        refused.contains("http_trust")
            && refused.contains("the allow entries together hold every public IPv4 address"),
        "{refused}"
    );
    let manager = open(&roots).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let shown = settings::setting_value_of(
        settings::node::FILE,
        &String::from_utf8(
            manager
                .file_of(running, Path::new(settings::node::FILE))
                .unwrap()
                .unwrap(),
        )
        .unwrap(),
        "http_trust",
    )
    .unwrap();
    assert_eq!(shown, Some(toml::Value::Array(vec!["192.0.2.1".into()])));
}

/// A restore takes an archive whose history holds a stub at a cut that an update added: the
/// generation that added the stub reads with that cut in the journal alone, and only the
/// checkpoint after it wrote the cut into the files. The generation that the restore makes
/// active gets the whole check, and the start after it serves the stub.
#[test]
fn a_restore_takes_a_stub_at_a_cut_that_an_update_added() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    {
        let live = std::sync::Arc::new(settings::Live::starting());
        let manager = open(&roots).unwrap().with_live(live);
        let file = |path: &str, content: &str| Payload::CreateFile {
            path: PathBuf::from(path),
            content: content.into(),
        };
        let generation = |id: &str, payload: Payload, now: i64| {
            manager
                .submit(
                    config::Command {
                        id: config::CommandId::new(id).unwrap(),
                        origin: config::ChangeOrigin::Filesystem,
                        authority: tadoru_core::rights::Authority::Server,
                        acting: tadoru_core::Acting::server(),
                        revision: None,
                        payload,
                    },
                    UnixSeconds::new(now),
                )
                .unwrap();
        };
        generation(
            "zone",
            Payload::Batch(vec![
                file(
                    "zones/example-test/zone.toml",
                    "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\n\
                     from = [\"192.0.2.1\"]\nnames = [\"*.example.test\"]\ntypes = [\"NS\"]\n",
                ),
                file("zones/example-test/records.zone", ZONE),
            ]),
            100,
        );
        // The cut at `iot`, to a server outside the zone, by an update.
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        bytes.extend_from_slice(b"\x03iot\x07example\x04test\x00");
        bytes.extend_from_slice(&[0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16]);
        bytes.extend_from_slice(b"\x02ns\x07example\x03org\x00");
        let update = dns_proto::Update::parse(&bytes).unwrap().into_owned();
        manager
            .zones()
            .submit_update(
                config::Command {
                    id: config::CommandId::new("cut").unwrap(),
                    origin: config::ChangeOrigin::DynamicUpdate {
                        zone: "example-test".into(),
                    },
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: Payload::ZoneUpdate {
                        zone: zone::ZoneId::new("example-test").unwrap(),
                        update,
                        sender: zone::Sender::new(
                            std::net::IpAddr::from([192, 0, 2, 1]),
                            zone::Transport::Stream,
                        ),
                        transport: tadoru_core::Transport::Tcp,
                    },
                },
                UnixSeconds::new(200),
            )
            .unwrap();
        generation(
            "stub",
            Payload::Batch(vec![
                file(
                    "zones/iot-stub/zone.toml",
                    "name = \"iot.example.test\"\nkind = \"stub\"\n",
                ),
                file(
                    "zones/iot-stub/records.zone",
                    "iot.example.test. 300 IN NS ns.iot.example.test.\n\
                     ns.iot.example.test. 300 IN A 192.0.2.53\n",
                ),
            ]),
            300,
        );
        manager
            .zones()
            .checkpoint(
                &zone::ZoneId::new("example-test").unwrap(),
                (
                    config::ChangeOrigin::Api {
                        user: "operator".to_string(),
                    },
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(400),
            )
            .unwrap();
    }
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    std::fs::remove_dir_all(&roots.config.path).unwrap();
    std::fs::remove_dir_all(&roots.state.path).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();

    let live = std::sync::Arc::new(settings::Live::starting());
    let manager = open(&roots)
        .unwrap()
        .with_live(std::sync::Arc::clone(&live));
    manager.recover(UnixSeconds::new(500)).unwrap();
    let revision = manager.verified_current().unwrap().unwrap();
    let held = manager.snapshot_of(revision).unwrap();
    manager
        .zones()
        .replay_and_publish(held, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    let www = dns_proto::Name::from_text("www.iot.example.test").unwrap();
    assert!(
        live.snapshot().stubs.covering(&www).is_some(),
        "the stub is served"
    );
}

/// A restore without the passphrase succeeds when the archive's credentials are
/// encrypted. The staged `parts/auth.sqlite` is ciphertext, so opening it as a database
/// fails, and the usability check has to leave a sealed secret alone. The
/// destination credentials survive untouched, rather than being overwritten with
/// ciphertext or wiped.
#[test]
fn a_restore_without_the_passphrase_keeps_the_existing_credentials() {
    let (dir, roots) = adopted();
    // An account, so the archive carries accounts to encrypt and the node has some to keep.
    state::AuthStore::open(&roots.state.path)
        .unwrap()
        .create_account(
            "alice",
            tadoru_core::Role::Admin,
            None,
            None,
            state::Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let passphrase_file = dir.path().join("passphrase");
    std::fs::write(&passphrase_file, "a long enough passphrase\n").unwrap();

    backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase_file),
        "0.1.0",
    )
    .unwrap();

    // The archive really carries the credentials, and encrypted. Without this the
    // test would pass just as well on an archive that left the accounts out.
    let inspected = state::backup::stage(&archive, "0.1.0", None).unwrap();
    assert!(
        inspected
            .manifest
            .entries
            .iter()
            .any(|entry| { entry.path == state::backup::accounts_entry() && entry.encrypted }),
        "the archive did not carry an encrypted credentials database"
    );
    drop(inspected);

    // The accounts here change after the backup. A passphrase-less restore must leave them as
    // they are now.
    let store = state::AuthStore::open(&roots.state.path).unwrap();
    let alice = store.account_named("alice").unwrap().unwrap();
    store
        .create_account(
            "bob",
            tadoru_core::Role::Viewer,
            None,
            None,
            state::Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(200),
        )
        .unwrap()
        .unwrap();
    let before = store.accounts().unwrap();
    drop(store);

    // No passphrase: the configuration comes back and the credentials stay sealed.
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(roots.config.path.join("server.toml").exists());
    let store = state::AuthStore::open(&roots.state.path).unwrap();
    assert_eq!(
        store.accounts().unwrap(),
        before,
        "the sealed accounts of the archive were written over those of the node"
    );
    assert_eq!(store.account_named("alice").unwrap(), Some(alice));
}

/// A state root with an archive of it, and the lock of the prune that the server makes at its
/// start.
fn archived_with_the_lock() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
    (dir, roots, archive)
}

/// A restore waits for a backup beside the server that still holds the lock of the prune, and
/// writes nothing until the backup lets it go: no mark, no file.
#[test]
fn a_restore_waits_for_a_backup_that_holds_the_lock_of_the_prune() {
    let (_dir, roots, archive) = archived_with_the_lock();
    let backup = state::prune_lock::PruneLock::share(&roots.state.path)
        .unwrap()
        .expect("made");
    let before = std::fs::read(roots.state.path.join(state::STATE_FILE)).unwrap();
    let restoring = {
        let roots = roots.clone();
        std::thread::spawn(move || restore(&roots, &archive, None, true, "0.1.0"))
    };
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert!(!restoring.is_finished(), "the restore did not wait");
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(
        std::fs::read(roots.state.path.join(state::STATE_FILE)).unwrap(),
        before
    );
    drop(backup);
    restoring.join().unwrap().unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// A restore holds the lock of the prune from before its mark to after the mark goes, so no
/// prune and no backup meets a state root that a restore is replacing. The lock file keeps its
/// inode. Review asked for the hold through `mark_finished`.
#[test]
fn a_restore_holds_the_lock_of_the_prune_until_its_mark_goes() {
    let (_dir, roots, archive) = archived_with_the_lock();
    let lock = roots.state.path.join(state::prune_lock::FILE);
    let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&lock).unwrap());
    let restoring = {
        let roots = roots.clone();
        std::thread::spawn(move || restore(&roots, &archive, None, true, "0.1.0"))
    };
    let (mut seen, mut free) = (0, 0);
    while !restoring.is_finished() {
        if state::backup::unfinished(&roots.state.path) {
            match state::prune_lock::PruneLock::try_take(&roots.state.path).unwrap() {
                // Seen again after a drop: the mark can go between the two reads.
                Some(held) => {
                    drop(held);
                    if state::backup::unfinished(&roots.state.path) {
                        free += 1;
                    }
                }
                None => seen += 1,
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    restoring.join().unwrap().unwrap();
    assert!(seen > 0, "no look came while the mark was there");
    assert_eq!(free, 0, "the lock was free while the mark was there");
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&lock).unwrap()),
        inode
    );
    crate::free_locks::await_free_locks(&roots.state.path);
    assert!(
        state::prune_lock::PruneLock::try_take(&roots.state.path)
            .unwrap()
            .is_some()
    );
}

/// A restore that finishes leaves no mark, and a dry run leaves none either.
///
/// The mark is what stops a start on a half-restored state root, so a restore
/// that finished and left it behind would be a server that will not start.
#[test]
fn a_finished_restore_leaves_no_mark() {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

    // A dry run writes nothing at all, the mark included.
    restore(&roots, &archive, None, false, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(
        !state::backup::unfinished(&roots.state.path),
        "a finished restore left the mark, so the server will not start"
    );
}

/// A restore over a frozen zone that a thaw takes is refused before it replaces any file of the
/// installation, and names the zone and the thaw. The dry run shows its plan and names the
/// zone, and writes nothing but the roots and the lock. After the thaw, the restore goes
/// through.
#[test]
fn a_restore_over_a_frozen_zone_is_refused() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    freeze_zone(&roots, "home-arpa").unwrap();
    // A staging directory that a run left, which the owner of the state root sweeps.
    let staging = roots.state.path.join("generations").join(".staging.left");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("server.toml"), "# left\n").unwrap();
    // The count first, because an open of the database can rewrite its pages.
    let rows_before = state::ControlStore::open(&roots.state.path)
        .unwrap()
        .revisions(None, 100)
        .unwrap()
        .len();
    let state_before = digests_under(&roots.state.path);
    let config_before = digests_under(&roots.config.path);
    // The gate and the lock of the accounts, which a preview makes where they are missing,
    // and which hold nothing.
    let without_lock = |set: std::collections::BTreeMap<PathBuf, Vec<u8>>| {
        set.into_iter()
            .filter(|(path, _)| {
                !path.ends_with(state::auth_lock::FILE) && !path.ends_with(state::auth_lock::GATE)
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    // The dry run writes the roots and the locks, and nothing else: the staging directory and
    // every octet of the databases stay.
    restore(&roots, &archive, None, false, "0.1.0").unwrap();
    assert_eq!(
        without_lock(digests_under(&roots.state.path)),
        without_lock(state_before.clone())
    );
    assert_eq!(digests_under(&roots.config.path), config_before);
    let error = restore(&roots, &archive, None, true, "0.1.0").expect_err("frozen");
    assert!(
        error.contains("zone home-arpa is frozen") && error.contains("tadoru zone thaw home-arpa"),
        "{error}"
    );
    assert_eq!(digests_under(&roots.config.path), config_before);
    // The run with --yes reads the running revision beside the owner, and its preflight reads the
    // serial witness, as a start does. Both open `state.sqlite`, and each can rewrite its pages.
    // Nothing else in the state root moves, the staging directory included, and the ledger keeps
    // its rows.
    let kept = |set: std::collections::BTreeMap<PathBuf, Vec<u8>>| {
        set.into_iter()
            .filter(|(path, _)| {
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                name != "lock"
                    && name != state::auth_lock::FILE
                    && name != state::auth_lock::GATE
                    && !name.starts_with(state::STATE_FILE)
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    assert_eq!(kept(digests_under(&roots.state.path)), kept(state_before));
    let control = state::ControlStore::open(&roots.state.path).unwrap();
    assert_eq!(control.revisions(None, 100).unwrap().len(), rows_before);
    // The publication of the restore moves the state file aside, so no ledger of this test holds
    // it open.
    drop(control);
    // A thawed journal stops no restore.
    thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap();
    let later = dir.path().join("later.tar.gz");
    backup(&roots, Some(later.clone()), false, None, "0.1.0").unwrap();
    restore(&roots, &later, None, true, "0.1.0").unwrap();
}

/// A journal that does not read says nothing of a freeze, as the start reads it, so it does not
/// stop a restore. The restore leaves the journal as it is.
#[test]
fn a_restore_over_a_journal_that_does_not_read_goes_through() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    freeze_zone(&roots, "home-arpa").unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    std::fs::write(&journal, b"not a journal").unwrap();
    restore(&roots, &archive, None, false, "0.1.0").unwrap();
}

/// The end of a restore holds the lines of the DNS-01 challenges and the held adds of the
/// restored ledger to each other: a held add with no line gets one, and a line whose add the
/// ledger does not hold goes. The report lists a TXT record at the owner of a name of
/// `acme_names`, and the restore leaves the zone files as the archive holds them.
#[test]
fn a_restore_gives_each_held_add_a_line() {
    let (dir, roots) = adopted();
    let records = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                   ns IN A 192.0.2.1\n_acme-challenge 60 IN TXT \"left-over\"\n";
    {
        let node = "tls_listen = [\"192.0.2.1:8853\"]\nacme_terms_agreed = true\n\
                    acme_challenge = \"http-01\"\nacme_http_listen = [\"192.0.2.1:8080\"]\n\
                    acme_names = [\"example.test\"]\n";
        let file = |path: &str, content: &str| Payload::CreateFile {
            path: PathBuf::from(path),
            content: content.into(),
        };
        open(&roots)
            .unwrap()
            .submit(
                config::Command {
                    id: config::CommandId::new("set-up").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
authority: tadoru_core::rights::Authority::Server,
acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: Payload::Batch(vec![
                        file(
                            "zones/example-test/zone.toml",
                            "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
                        ),
                        file("zones/example-test/records.zone", records),
                        Payload::ReplaceFile {
                            path: PathBuf::from("node.toml"),
                            content: node.into(),
                        },
                    ]),
                },
                UnixSeconds::new(100),
            )
            .unwrap();
    }
    {
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let id = config::CommandId::new("acme:held").unwrap();
        let origin = config::ChangeOrigin::Acme {
            zone: "example-test".into(),
        };
        let entry = state::AcmeEntry {
            action: state::AcmeAction::Add,
            digest: [7; 32],
        };
        let record = state::AcmeTxt {
            zone: "example-test".into(),
            owner: "_acme-challenge.example.test.".into(),
            value: "held-value".into(),
        };
        control
            .record_acme(
                &id,
                &origin,
                &tadoru_core::Acting::server(),
                "held",
                &entry,
                &record,
                UnixSeconds::new(200),
            )
            .unwrap();
        control
            .set_state(
                &id,
                tadoru_core::CommandState::Activated,
                None,
                UnixSeconds::new(210),
            )
            .unwrap();
    }
    let stale = acme::store::ChallengeLine {
        name: None,
        zone: "example-test".into(),
        owner: "_acme-challenge.example.test.".into(),
        value: "stale-value".into(),
        placement: None,
        add: "acme:gone".into(),
        removal: None,
    };
    let store = acme::store::Store::new(&roots.state.path);
    store.write_challenges(&[stale]).unwrap();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    std::fs::remove_dir_all(&roots.config.path).unwrap();
    std::fs::remove_dir_all(&roots.state.path).unwrap();

    let mut report = Vec::new();
    restore_reporting(
        &roots,
        &archive,
        Some(&passphrase),
        true,
        "0.1.0",
        &mut report,
    )
    .unwrap();
    let lines = store.challenges().unwrap();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(
        (lines[0].add.as_str(), lines[0].value.as_str()),
        ("acme:held", "held-value")
    );
    let said = String::from_utf8(report).unwrap();
    for words in [
        "1 records of DNS-01 challenges got a line",
        "1 lines of pki/acme/challenges.toml went",
        "  _acme-challenge.example.test. TXT \"left-over\" in zone example-test",
        "  _acme-challenge.example.test. TXT \"stale-value\" in zone example-test",
    ] {
        assert!(said.contains(words), "{words:?} is not in {said}");
    }
    let zone_file = roots.config.path.join("zones/example-test/records.zone");
    assert_eq!(std::fs::read(zone_file).unwrap(), records.as_bytes());
}

/// A backup is refused while a restore is unfinished, and a restore of another
/// archive is refused too. Both would turn a mixture of two installations into
/// something that looks whole.
#[test]
fn a_mark_from_a_restore_stops_a_backup_and_another_archive() {
    let (dir, roots) = adopted();
    let first = dir.path().join("first.tar.gz");
    backup(&roots, Some(first.clone()), false, None, "0.1.0").unwrap();

    // A second archive of the same root, a second apart, so its fingerprint
    // differs from the first one's.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let second = dir.path().join("second.tar.gz");
    backup(&roots, Some(second.clone()), false, None, "0.1.0").unwrap();

    // As though a restore of the first archive stopped halfway.
    let staged = state::backup::stage(&first, "0.1.0", None).unwrap();
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    state::backup::mark_unfinished(
        &pinned,
        &first,
        &staged.manifest,
        &staged.sealed,
        state::NodeMark::Known(None),
    )
    .unwrap();
    drop(staged);

    let problem = backup(
        &roots,
        Some(dir.path().join("third.tar.gz")),
        false,
        None,
        "0.1.0",
    )
    .expect_err("a backup of a mixture");
    assert!(problem.contains("did not finish"), "{problem}");

    let problem =
        restore(&roots, &second, None, true, "0.1.0").expect_err("another archive's restore");
    assert!(problem.contains("another archive"), "{problem}");

    // The one that left the mark finishes the job and clears it.
    restore(&roots, &first, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    backup(
        &roots,
        Some(dir.path().join("fourth.tar.gz")),
        false,
        None,
        "0.1.0",
    )
    .unwrap();
}

/// A restore of an archive whose running zone ends in such a backslash goes through: the check
/// of a restore holds a file of a zone to the rules of a start, which take it.
#[test]
fn a_restore_of_an_archive_with_such_a_file_goes_through() {
    let ended = format!("{ZONE}note IN TXT a\\");
    let (dir, roots) = adopted_with_zone(&ended);
    // A backup takes a state root that a start made.
    state::testing::state_file(&roots.state.path).unwrap();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    std::fs::remove_dir_all(&roots.config.path).unwrap();
    std::fs::remove_dir_all(&roots.state.path).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").expect("a restore takes such a file");
    let records = roots.config.path.join("zones/home-arpa/records.zone");
    assert_eq!(std::fs::read_to_string(records).unwrap(), ended);
}
