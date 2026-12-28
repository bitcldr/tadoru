//! Tests of `tadoru config`: show, apply, edit and rollback, offline and through the socket.

use super::*;
use crate::cli::blocklist_status::configured_in;
use crate::cli::tests::{
    DANGLING, ZONE, adopted, adopted_with_zone, blocking_revision, editor_writing, fake_running,
    fake_server, fake_server_of, header_of, http, key_of, problem, zone_file,
};
use crate::cli::*;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// An edit with the server stopped holds itself to the record of the revision that it read. A
/// record that does not read is the error of the edit, and not an edit sent against no tag.
#[cfg(debug_assertions)]
#[test]
fn an_offline_edit_says_that_the_record_does_not_read() {
    let (_dir, roots) = adopted();
    let manager = open(&roots).unwrap();
    let revision = manager.generations().current().unwrap().unwrap();
    assert!(super::read_against(&manager, revision.value()).is_ok());
    state::state_file::testing::control(&roots.state.path)
        .unwrap()
        .lock_for_tests()
        .execute(
            "UPDATE commands SET generation = ?1 WHERE revision = ?2",
            (
                b"not a generation".to_vec(),
                i64::try_from(revision.value()).unwrap(),
            ),
        )
        .unwrap();
    let refused =
        super::read_against(&manager, revision.value()).expect_err("a record that does not read");
    assert!(refused.contains("does not read"), "{refused}");
}

/// The answer of the fake server to a rollback that landed as revision 9.
fn rolled_back_as_9() -> String {
    http(
        "200 OK",
        "Content-Type: application/json\r\n",
        r#"{"revision": 9, "command": "api:first"}"#,
    )
}

/// `config rollback` beside a running server posts to the route of the revision, with a key of
/// its run, made at random, and no `If-Match`.
#[test]
fn a_rollback_sends_a_key_of_its_run() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| rolled_back_as_9());
    super::rollback_online(&fake_running(dir.path()), 4).unwrap();
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let post = &requests[0];
    assert!(
        post.starts_with("POST http://localhost/api/revisions/4/rollback "),
        "{post}"
    );
    assert!(header_of(post, "if-match").is_none(), "{post}");
    let key = key_of(post).expect("a key");
    assert!(
        key.starts_with("config-rollback-") && key.len() == 48,
        "{key}"
    );
}

/// A rollback whose answer is lost, or is a 503 or a 500 that settles nothing, is sent again,
/// with the same key to the same route each time, and the run prints the answer of the try
/// that settled. So a try after one that landed gets the answer of that one, and the run makes
/// one rollback. Without the key, a send again after the first landed was named by the
/// revision that it moved, and made a second rollback.
#[test]
fn a_rollback_whose_answer_is_lost_is_sent_again_with_the_same_key() {
    let dir = tempfile::tempdir().unwrap();
    let tries = std::sync::atomic::AtomicUsize::new(0);
    let seen = fake_server_of(dir.path(), move |_| {
        match tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            // The answer is lost: the connection closes with nothing sent.
            0 => String::new(),
            1 => problem(
                "503 Service Unavailable",
                "too-many-changes",
                "8 changes are already waiting for the write path. Try again in a moment",
            ),
            2 => problem(
                "500 Internal Server Error",
                "storage",
                "the ledger could not be written",
            ),
            _ => rolled_back_as_9(),
        }
    });
    let server = fake_running(dir.path());
    let said =
        super::rolled_back_online(&server, 4, "config-rollback-one", std::time::Duration::ZERO)
            .expect("the fourth try");
    assert_eq!(said, "revision 9 holds what revision 4 held");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 4, "{requests:?}");
    for request in &requests {
        assert!(
            request.starts_with("POST http://localhost/api/revisions/4/rollback "),
            "{request}"
        );
        assert_eq!(
            key_of(request).as_deref(),
            Some("config-rollback-one"),
            "{request}"
        );
    }
}

/// A run that gets no settled answer in its tries says that the rollback can have landed,
/// where to look, and that a new run sends a key of its own and so can make a second revision.
#[test]
fn a_rollback_with_no_settled_answer_says_it_can_have_landed() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| {
        problem(
            "503 Service Unavailable",
            "still-writing",
            "the write path has held this for 20 seconds",
        )
    });
    let said = super::rolled_back_online(
        &fake_running(dir.path()),
        4,
        "config-rollback-one",
        std::time::Duration::ZERO,
    )
    .expect_err("no try settled");
    assert!(
        said.contains("the rollback to revision 4 can have landed")
            && said.contains("GET /api/revisions")
            && said.contains("A new run sends a key of its own")
            && said.contains("a second revision")
            && said.ends_with("the write path has held this for 20 seconds"),
        "{said}"
    );
    // Four tries, as `docs/server/cli.md` says.
    assert_eq!(seen.lock().unwrap().len(), 4);
}

/// A refusal of the rollback, and a 503 that says the server is stopping and took no change,
/// end the run after one send, with the words of the server. Its control is the test above,
/// where a 503 that settles nothing is sent again.
#[test]
fn a_rollback_that_is_refused_or_meets_a_stop_is_sent_once() {
    for (answer, words) in [
        (
            problem(
                "422 Unprocessable Entity",
                "invalid-configuration",
                "revision 4 failed, so a rollback cannot reach it",
            ),
            "revision 4 failed, so a rollback cannot reach it",
        ),
        (
            problem(
                "503 Service Unavailable",
                "stopping",
                "the server is stopping and took no change",
            ),
            "the server is stopping and took no change",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server_of(dir.path(), move |_| answer.clone());
        let said = super::rolled_back_online(
            &fake_running(dir.path()),
            4,
            "config-rollback-one",
            std::time::Duration::ZERO,
        )
        .expect_err(words);
        assert_eq!(said, words);
        assert_eq!(seen.lock().unwrap().len(), 1, "{words}");
    }
}

/// A stop of the server after a try whose answer was lost ends the run at once, and says that
/// the rollback can have landed, with the words of the server last. The lost try can have
/// landed, so "took no change" alone sent the operator to a run again that made a second
/// rollback. Review found it. Its control is the test above, where a stop on the first try is
/// the refusal of the server alone.
#[test]
fn a_stop_after_a_lost_answer_says_the_rollback_can_have_landed() {
    let dir = tempfile::tempdir().unwrap();
    let tries = std::sync::atomic::AtomicUsize::new(0);
    let seen = fake_server_of(dir.path(), move |_| {
        match tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => String::new(),
            _ => problem(
                "503 Service Unavailable",
                "stopping",
                "the server is stopping and took no change",
            ),
        }
    });
    let said = super::rolled_back_online(
        &fake_running(dir.path()),
        4,
        "config-rollback-one",
        std::time::Duration::ZERO,
    )
    .expect_err("a stop after a lost answer");
    assert!(
        said.contains("the rollback to revision 4 can have landed")
            && said.contains("GET /api/revisions")
            && said.ends_with("the server is stopping and took no change"),
        "{said}"
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
}

/// A row that recovery has not settled, met by a later try, ends the run the same way: the try
/// before can have landed.
#[test]
fn an_unsettled_row_after_a_failed_try_says_the_rollback_can_have_landed() {
    let dir = tempfile::tempdir().unwrap();
    let tries = std::sync::atomic::AtomicUsize::new(0);
    let seen = fake_server_of(dir.path(), move |_| {
        match tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => problem(
                "500 Internal Server Error",
                "storage",
                "the ledger could not be written",
            ),
            _ => problem(
                "409 Conflict",
                "unfinished",
                "it is at staged, and recovery has not finished it",
            ),
        }
    });
    let said = super::rolled_back_online(
        &fake_running(dir.path()),
        4,
        "config-rollback-one",
        std::time::Duration::ZERO,
    )
    .expect_err("an unsettled row");
    assert!(
        said.contains("the rollback to revision 4 can have landed")
            && said.ends_with("it is at staged, and recovery has not finished it"),
        "{said}"
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
}

/// Each run makes a key of its own, at random.
#[test]
fn each_rollback_run_makes_a_key_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server(dir.path(), |_| rolled_back_as_9());
    super::rollback_online(&fake_running(dir.path()), 4).unwrap();
    super::rollback_online(&fake_running(dir.path()), 4).unwrap();
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_ne!(key_of(&requests[0]), key_of(&requests[1]));
}

/// An offline rollback to a revision with the setting `enabled = false` records it and says
/// that blocking is off for every client, because no server commit runs to warn of it. A
/// rollback to a revision with the setting true says nothing of it. The revision that runs
/// after it holds the setting, which is what the next start reads.
///
/// Breaks it: print no line, or read the setting of the revision before the rollback.
#[test]
fn an_offline_rollback_to_the_setting_false_says_that_blocking_is_off() {
    let (_dir, roots) = adopted();
    {
        let manager = ConfigManager::open(&roots).unwrap();
        assert_eq!(blocking_revision(&manager, "off", false, 100), 2);
        assert_eq!(blocking_revision(&manager, "on", true, 110), 3);
    }
    let off = rolled_back_offline(&roots, 2).unwrap();
    assert!(
        off.starts_with("revision 4 holds what revision 2 held\n"),
        "{off}"
    );
    assert!(
        off.contains("turns blocking off for every client with the setting enabled = false"),
        "{off}"
    );
    let manager = ConfigManager::open(&roots).unwrap();
    assert!(
        !manager
            .snapshot_of(Revision::new(4))
            .unwrap()
            .blocking
            .enabled()
    );
    drop(manager);

    let on = rolled_back_offline(&roots, 3).unwrap();
    assert_eq!(on, "revision 5 holds what revision 3 held\n");
    let manager = ConfigManager::open(&roots).unwrap();
    assert!(
        manager
            .snapshot_of(Revision::new(5))
            .unwrap()
            .blocking
            .enabled()
    );
}

/// Two offline rollbacks to a revision that the machine refuses are two attempts, each judged
/// on its own, as each run of the command line is named by its moment. Review asked for it: a
/// rollback does not compare the text with what runs, so only its name keeps a second run from
/// the refusal of the first.
#[test]
fn two_offline_rollbacks_after_a_refusal_are_two_attempts() {
    let (_dir, roots) = adopted();
    {
        // A revision that this machine refuses, written past the checks of the binary.
        let manager = ConfigManager::open(&roots).unwrap();
        let command = |name: &str, setting: &str, value: &str, path: &str| config::Command {
            id: config::CommandId::new(name).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::Set {
                path: PathBuf::from(path),
                setting: setting.to_owned(),
                value: value.to_owned(),
            },
        };
        let held = command(
            "held",
            "outbound_addresses",
            r#"["192.0.2.1"]"#,
            "node.toml",
        );
        assert_eq!(
            manager
                .submit(held, UnixSeconds::new(100))
                .unwrap()
                .revision,
            2
        );
        let next = command("next", "max_retries", "7", "server.toml");
        assert_eq!(
            manager
                .submit(next, UnixSeconds::new(110))
                .unwrap()
                .revision,
            3
        );
    }
    let first = rollback(&roots, 2).unwrap_err();
    let second = rollback(&roots, 2).unwrap_err();
    for refused in [&first, &second] {
        assert!(refused.contains("cannot send from it"), "{refused}");
        assert!(!refused.contains("already refused"), "{refused}");
    }
    let manager = ConfigManager::open(&roots).unwrap();
    let rows = manager.revisions(None, 10).unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| (row.revision.map(tadoru_core::Revision::value), row.state))
            .collect::<Vec<_>>()[..2],
        [
            (Some(5), tadoru_core::CommandState::Failed),
            (Some(4), tadoru_core::CommandState::Failed)
        ]
    );
    assert_ne!(rows[0].id, rows[1].id, "two runs share a name");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(3))
    );
}

/// A setting's value as `show` prints it.
fn shown(roots: &Roots, setting: &str) -> String {
    let generations = config::Generations::new(&roots.state.path);
    let revision = generations.current().unwrap().unwrap();
    let files = generations.files(revision).unwrap();
    let (stem, key) = setting.split_once('.').unwrap();
    let name = format!("{stem}.toml");
    let (contents, _) = files.get(&PathBuf::from(&name)).unwrap();
    settings::setting_of(&name, &String::from_utf8_lossy(contents), key).unwrap()
}

/// A setting nobody wrote still prints the value the server is using, because
/// it comes from the checked configuration and not from the text.
#[test]
fn show_prints_a_default_that_nobody_wrote() {
    let (_dir, roots) = adopted();
    show(&roots, Some("server.max_retries"), false).unwrap();
    assert_eq!(shown(&roots, "server.max_retries"), "2");
    assert_eq!(shown(&roots, "node.udp_workers"), "0");
}

/// A setting that is not there says so rather than printing nothing.
#[test]
fn show_refuses_a_setting_that_does_not_exist() {
    let (_dir, roots) = adopted();
    let problem = show(&roots, Some("server.nonsense"), false).expect_err("no such setting");
    assert!(problem.contains("nonsense"), "{problem}");

    let problem = show(&roots, Some("nofile.thing"), false).expect_err("no such file");
    assert!(problem.contains("nofile.toml"), "{problem}");

    let problem = show(&roots, Some("nodots"), false).expect_err("not a setting");
    assert!(problem.contains("<file>.<setting>"), "{problem}");
}

/// `config apply` and `config edit` of a name that the walk of the config root skips are
/// refused with the words of the write path, with the server stopped, before a revision number
/// is spent: the running revision stays 1 and the next change is revision 2. The file and the
/// editor are not asked for, so neither a missing file nor a missing `$EDITOR` comes first.
#[test]
fn apply_and_edit_refuse_a_name_the_walk_skips() {
    let (dir, roots) = adopted();
    // A file that is not there: the name is refused before the file is read.
    let file = dir.path().join("no-such-file");
    let skipped = ConfigCommand::Apply {
        file: file.to_str().unwrap().to_string(),
        as_file: Some(String::from("notes~")),
    };
    assert_eq!(
        outcome_of(skipped, &roots).problem().unwrap(),
        format!(
            "{}, setting payload: has a name that ends with `~`, and the walk of the config \
             root skips such a name, so a command cannot write this path. Choose another name",
            roots.config.path.join("notes~").display()
        )
    );
    let edit = ConfigCommand::Edit {
        file: String::from(".server.toml"),
    };
    let refused = outcome_of(edit, &roots).problem().unwrap();
    assert!(refused.contains("starts with `.`"), "{refused}");
    let server = dir.path().join("server.toml");
    std::fs::write(&server, "# after\n").unwrap();
    apply(&roots, server.to_str().unwrap(), None).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// A file goes in as a command, so it gets a revision and an audit row with
/// origin `api`. Nothing writes a config file directly.
#[test]
fn apply_goes_through_the_write_path() {
    let (dir, roots) = adopted();
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "# through the command line\nmax_retries = 6\n").unwrap();

    apply(&roots, file.to_str().unwrap(), None).unwrap();

    assert_eq!(shown(&roots, "server.max_retries"), "6");
    let manager = ConfigManager::open(&roots).unwrap();
    let audit = manager.audit(UnixSeconds::new(0), 10).unwrap();
    assert!(
        audit
            .iter()
            .any(|row| row.origin.label() == "api" && row.revision == Some(Revision::new(2))),
        "the change is not in the audit log as an api change: {audit:?}"
    );
}

/// An offline apply refuses a `[[forward]]` pointing at this machine's own listener.
///
/// The command line writes a revision while the server is stopped, so it carries the refusals
/// that belong to this node. Without them the revision became current and the next start refused
/// it, after the command line had already said the change went through. Review found that.
///
/// This drives `apply`, so it proves the preflight is installed rather than that the check
/// works. `settings::cross_file` is where the check itself is tested.
#[test]
fn an_offline_apply_refuses_a_forward_that_points_at_this_node() {
    let (dir, roots) = adopted();
    let listener = shown(&roots, "node.listen");
    // The default is a list of one, written the way TOML writes it.
    let mine = listener.trim_matches(|c| c == '[' || c == ']' || c == '"');

    let file = dir.path().join("server.toml");
    std::fs::write(
        &file,
        format!("[[forward]]\nsuffix = \"home.lan\"\nto = [\"{mine}\"]\n"),
    )
    .unwrap();
    let refused = apply(&roots, file.to_str().unwrap(), None)
        .expect_err("that destination is this server's own listener");
    assert!(refused.contains(mine), "{refused}");
    assert!(refused.contains("home.lan"), "{refused}");

    // Nothing was published, so the revision the pointer names has no forward in it.
    assert_eq!(shown(&roots, "server.forward"), "[]");

    // The same suffix pointed somewhere else goes through.
    std::fs::write(
        &file,
        "[[forward]]\nsuffix = \"home.lan\"\nto = [\"192.168.1.1\"]\n",
    )
    .unwrap();
    apply(&roots, file.to_str().unwrap(), None).expect("a destination that is not this server");
}

/// The same content twice is one change, and the second says so.
///
/// Not because of the identifier: that carries the revision, so the second
/// attempt is a different command. It is because the text is compared with
/// what is running, which is also what makes a deployment script that runs on
/// every deploy stop spending a revision number each time.
#[test]
fn applying_the_same_text_twice_makes_one_revision() {
    let (dir, roots) = adopted();
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 6\n").unwrap();

    apply(&roots, file.to_str().unwrap(), None).unwrap();
    apply(&roots, file.to_str().unwrap(), None).unwrap();

    let manager = ConfigManager::open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// With the server stopped, `config apply` of a `clients.toml` that the running revision does
/// not hold adds the file, where it was refused as a file that cannot be replaced.
#[test]
fn an_offline_apply_adds_a_clients_file_the_revision_does_not_hold() {
    let (dir, roots) = adopted();
    let manager = ConfigManager::open(&roots).unwrap();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("gone").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::DeleteFile {
                    path: PathBuf::from("clients.toml"),
                },
            },
            UnixSeconds::new(150),
        )
        .unwrap();
    drop(manager);
    let file = dir.path().join("clients.toml");
    let text = "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n";
    std::fs::write(&file, text).unwrap();

    apply(&roots, file.to_str().unwrap(), None).unwrap();

    let manager = ConfigManager::open(&roots).unwrap();
    let revision = manager.generations().current().unwrap().unwrap();
    assert_eq!(revision, 3);
    let held = manager
        .file_of(revision, Path::new("clients.toml"))
        .unwrap()
        .expect("the revision holds the file");
    assert_eq!(held, text.as_bytes());
}

/// A change while the state root is held is refused, and the message says
/// what to do instead.
#[test]
fn a_change_is_refused_while_something_else_holds_the_state_root() {
    let (dir, roots) = adopted();
    let held = crate::cli::tests::held_as_server(&roots.state.path);
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 6\n").unwrap();

    let problem = apply(&roots, file.to_str().unwrap(), None).expect_err("it is held");
    assert!(
        problem.contains("is locked by another process"),
        "{problem}"
    );
    assert!(problem.contains("management API"), "{problem}");
    drop(held);

    // And it works once the holder is gone.
    apply(&roots, file.to_str().unwrap(), None).unwrap();
}

/// An editor that changes nothing makes no revision.
#[test]
fn edit_that_changes_nothing_makes_no_revision() {
    let (dir, roots) = adopted();
    let editor = dir.path().join("nothing.sh");
    std::fs::write(&editor, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    edit_with(&roots, "server.toml", editor.to_str().unwrap()).unwrap();

    let manager = ConfigManager::open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// The offline edit reads the running file as it was recorded, and refuses a damaged one
/// rather than open it in the editor as what runs.
#[test]
fn edit_refuses_a_damaged_running_file() {
    let (dir, roots) = adopted();
    let manager = ConfigManager::open(&roots).unwrap();
    let revision = manager.generations().current().unwrap().unwrap();
    let copy = manager
        .generations()
        .directory(revision)
        .join("server.toml");
    drop(manager);
    let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&copy, permissions).unwrap();
    std::fs::write(&copy, "# damaged on disk\n").unwrap();
    // An editor that leaves a mark, so a damaged file opened in it shows.
    let opened = dir.path().join("opened");
    let editor = dir.path().join("marking.sh");
    std::fs::write(
        &editor,
        format!("#!/bin/sh\ntouch '{}'\n", opened.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let problem = edit_with(&roots, "server.toml", editor.to_str().unwrap())
        .expect_err("the running file is damaged");
    assert!(
        problem.contains("does not match what was recorded"),
        "{problem}"
    );
    assert!(
        !opened.exists(),
        "the damaged file was opened in the editor"
    );
}

/// Make the copy of `name` in the running generation other than what was recorded for it.
fn damage_running(roots: &Roots, name: &str) {
    let manager = ConfigManager::open(roots).unwrap();
    let revision = manager.generations().current().unwrap().unwrap();
    let copy = manager.generations().directory(revision).join(name);
    let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&copy, permissions).unwrap();
    std::fs::write(&copy, "# damaged on disk\n").unwrap();
}

/// Each reader of a running file that the command line holds refuses a damaged one, before
/// it acts on it: `config apply` for `server.toml`, the node settings for `node.toml`, which
/// `acme rotate-account-key` reads, and the lists for `blocking.toml`, which the offline
/// `blocklist` commands read. Each read the whole generation, damaged bytes and all, and the
/// last two then acted on them.
#[test]
fn the_readers_of_a_running_file_refuse_a_damaged_one() {
    let damaged = |problem: &str| {
        assert!(
            problem.contains("does not match what was recorded"),
            "{problem}"
        );
    };

    let (dir, roots) = adopted();
    let rows = |roots: &Roots| {
        ConfigManager::open(roots)
            .unwrap()
            .audit(UnixSeconds::new(0), 100)
            .unwrap()
            .len()
    };
    let before = rows(&roots);
    damage_running(&roots, "server.toml");
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 6\n").unwrap();
    damaged(&apply(&roots, file.to_str().unwrap(), None).expect_err("server.toml"));
    assert_eq!(
        rows(&roots),
        before,
        "the change went as far as the write path"
    );

    let (_dir, roots) = adopted();
    damage_running(&roots, settings::node::FILE);
    damaged(&running_node(&open(&roots).unwrap(), &roots).expect_err("node.toml"));

    let (_dir, roots) = adopted();
    damage_running(&roots, settings::blocking::FILE);
    damaged(&configured_in(&open(&roots).unwrap(), &roots).expect_err("blocking.toml"));
}

/// The node settings come from the config root only where no revision runs. A running
/// revision without a `node.toml` is damaged, and reading the checkout in its place answered
/// with settings nothing runs.
#[test]
fn a_running_revision_without_node_settings_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("node.toml");
    std::fs::write(&file, "").unwrap();

    let problem = node_of(None, Some(3), &file).expect_err("revision 3 runs");
    assert!(
        problem.contains("revision 3 holds no node.toml"),
        "{problem}"
    );
    assert!(
        problem.contains("Roll back to a revision that verifies, or restore from a backup"),
        "{problem}"
    );
    node_of(None, None, &file).expect("no revision runs, so the checkout is the answer");
}

/// What the editor saved becomes a revision.
#[test]
fn edit_submits_what_the_editor_saved() {
    let (dir, roots) = adopted();
    let editor = editor_writing(dir.path(), "max_retries = 8\n");

    edit_with(&roots, "server.toml", editor.to_str().unwrap()).unwrap();

    assert_eq!(shown(&roots, "server.max_retries"), "8");
}

/// An editor that keeps saving something invalid is opened twice, and then
/// the text is kept where the message says.
///
/// Losing somebody's typing because a value was out of range is not
/// acceptable, and the path costs one line.
#[test]
fn edit_that_stays_invalid_keeps_the_text_and_says_where() {
    let (_dir, roots) = adopted();
    let editor = editor_writing(&roots.runtime.path, "max_retries = 4242\n");

    let problem = edit_with(&roots, "server.toml", editor.to_str().unwrap())
        .expect_err("4242 is outside the range");
    assert!(problem.contains("max_retries"), "{problem}");

    let kept = problem
        .lines()
        .last()
        .and_then(|line| line.split_whitespace().last())
        .expect("the message names the file");
    assert!(
        std::fs::read_to_string(kept).unwrap().contains("4242"),
        "the text was not kept at {kept}"
    );

    let manager = ConfigManager::open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// `config apply` of a `.zone` file checks the text before its own test of no change, so the
/// text that runs, which ends in a backslash that escapes nothing, is refused and is not
/// "unchanged". The same text with that backslash escaped is a change, and goes through.
#[test]
fn apply_of_the_running_text_that_ends_so_is_refused() {
    let ended = format!("{ZONE}note IN TXT a\\");
    let (dir, roots) = adopted_with_zone(&ended);
    // The state file that a start makes, which the command needs.
    state::testing::state_file(&roots.state.path).unwrap();
    let file = zone_file(&dir, "records.zone", &ended);
    let as_file = Some("zones/home-arpa/records.zone");
    let refused = apply(&roots, &file, as_file).expect_err("the text that runs ends so");
    assert_eq!(
        refused,
        format!("zones/home-arpa/records.zone, line 7: {DANGLING}")
    );
    std::fs::write(&file, format!("{ZONE}note IN TXT a\\\\")).unwrap();
    apply(&roots, &file, as_file).expect("an escaped backslash");
    let manager = open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// `config apply` of a `.zone` file names the first line that ends in a backslash right before
/// its line end, an LF or a CRLF, in the order of the lines, before its own test of no change:
/// one fix at a time, in order.
#[test]
fn apply_names_the_first_line_of_either_line_end() {
    let (dir, roots) = adopted_with_zone(ZONE);
    // The state file that a start makes, which the command needs.
    state::testing::state_file(&roots.state.path).unwrap();
    let as_file = Some("zones/home-arpa/records.zone");
    let both = format!("{ZONE}a IN TXT b\\\nc IN TXT d\\\r\n");
    let file = zone_file(&dir, "records.zone", &both);
    let refused = apply(&roots, &file, as_file).expect_err("both line ends");
    assert_eq!(
        refused,
        "zones/home-arpa/records.zone, line 7: a backslash escapes the end of the line"
    );
    std::fs::write(&file, format!("{ZONE}a IN TXT b\nc IN TXT d\\\r\n")).unwrap();
    let refused = apply(&roots, &file, as_file).expect_err("the CRLF line end");
    assert_eq!(
        refused,
        "zones/home-arpa/records.zone, line 8: a backslash escapes the end of the line"
    );
    let manager = open(&roots).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}
