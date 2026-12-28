//! Who changes `sign-in.toml` and `console_url`, through the real applier, with each fault that hides what
//! runs.

use std::sync::Arc;

use settings::live::Live;
use tadoru_core::Again;

use super::*;
use crate::command::touched::wider::Wider;

const FILE: &str = "sign-in.toml";
const DAYS: &str = "outside_login_days = 7\n";
const URL: &str = "console_url = \"https://dns.example.com\"\n";
const PROVEN: Touched = Touched::AdminOnly {
    needs: tadoru_core::rights::Word::Proof,
};

/// The command with rights read now, so a slow machine refuses none of them for their age.
fn on(authority: &Authority, name: &str, payload: Payload) -> Command {
    let mut command = super::on(authority, name, payload);
    if let Authority::Account { read, .. } = &mut command.authority {
        *read = std::time::Instant::now();
    }
    command
}

fn proved(role: Role) -> Authority {
    Authority::Account {
        rights: Rights::of_role(role),
        word: tadoru_core::rights::Word::Proof,
        read: std::time::Instant::now(),
    }
}

/// A server that published a revision with both settings, and a revision before it with neither.
fn served() -> (tempfile::TempDir, ConfigManager, Revision) {
    let (dir, manager) = manager();
    let manager = manager.with_live(Arc::new(Live::starting()));
    let retries = replace("server.toml", "max_retries = 3\n");
    let bare = submit(
        &manager,
        "bare",
        Payload::Batch(vec![retries, delete(FILE)]),
    );
    submit(
        &manager,
        "both",
        Payload::Batch(vec![create(FILE, DAYS), replace("node.toml", URL)]),
    );
    (dir, manager, bare)
}

fn live(manager: &ConfigManager) -> Arc<settings::live::Snapshot> {
    manager.live.as_ref().unwrap().snapshot()
}

/// What the process publishes of the two settings: the days, whether there is a file, and the address.
fn published(manager: &ConfigManager) -> (u64, bool, Option<String>) {
    let live = live(manager);
    (
        u64::from(live.sign_in.settings().outside_login_days()),
        live.sign_in.digest().is_some(),
        live.node.console_url().map(|url| url.as_str().to_owned()),
    )
}

fn set_key(path: &str, setting: &str, value: &str) -> Payload {
    Payload::Set {
        path: PathBuf::from(path),
        setting: setting.to_owned(),
        value: value.to_owned(),
    }
}

/// Each way to change one of the two settings, from a server that has both.
fn each_change(bare: Revision) -> Vec<(&'static str, Payload)> {
    let retries = || replace("server.toml", "max_retries = 4\n");
    vec![
        ("set", set_key(FILE, "outside_login_days", "9")),
        (
            "unset",
            Payload::Unset {
                path: PathBuf::from(FILE),
                setting: "outside_login_days".into(),
            },
        ),
        ("replace", replace(FILE, "outside_login_days = 9\n")),
        ("comment", replace(FILE, &format!("{DAYS}# a note\n"))),
        ("delete", delete(FILE)),
        ("batch", Payload::Batch(vec![retries(), delete(FILE)])),
        ("rollback", Payload::Rollback { to: bare }),
        (
            "url-set",
            set_key("node.toml", "console_url", "\"https://ns.example.com\""),
        ),
        ("url-replace", replace("node.toml", "")),
        (
            "url-batch",
            Payload::Batch(vec![retries(), replace("node.toml", "")]),
        ),
    ]
}

/// Neither an operator with a fresh proof nor an admin without one changes the two settings, and each of
/// them leaves every file, the ledger and what the process publishes alone. The admin with the proof and
/// the socket land the same change. Breaks: a way to change that is not asked for; the proof not asked for.
#[test]
fn a_proved_admin_alone_changes_who_signs_in() {
    let count = each_change(Revision::new(1)).len();
    for socket in [false, true] {
        for at in 0..count {
            let (_dir, manager, bare) = served();
            let before = published(&manager);
            let change = || each_change(bare).swap_remove(at);
            let (name, _) = change();
            for refused in [
                role(Role::Operator),
                proved(Role::Operator),
                role(Role::Admin),
            ] {
                let asked = on(&refused, "change", change().1);
                assert_eq!(missing(&manager, asked), PROVEN, "{name}");
                assert_eq!(published(&manager), before, "{name}");
            }
            // The refused id is free.
            let word = match socket {
                true => Authority::Socket,
                false => proved(Role::Admin),
            };
            passes(&manager, on(&word, "change", change().1));
            let after = published(&manager);
            assert_eq!(after == before, name == "comment", "{name}: {after:?}");
        }
    }
}

/// A batch that was refused for one part leaves nothing for the next start to finish.
#[test]
fn a_restart_finishes_no_refused_change_of_the_file() {
    let (dir, manager, _) = served();
    let batch = Payload::Batch(vec![
        replace("server.toml", "max_retries = 5\n"),
        delete(FILE),
    ]);
    missing(&manager, on(&proved(Role::Operator), "refused", batch));
    let before = state_of(&manager);
    let current = before.0;
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(NOW).unwrap();
    assert_eq!(state_of(&manager), before);
    let held = manager.snapshot_of(current.unwrap()).unwrap();
    assert_eq!(held.sign_in.settings().outside_login_days(), 7);
}

/// An operator changes the rest of `node.toml` and goes back over `server.toml` with both settings there.
/// Break: ask for an admin for the whole of `node.toml`, or for each rollback.
#[test]
fn an_operator_keeps_the_rest_of_the_configuration() {
    let (_dir, manager, _) = served();
    let before = published(&manager);
    let operator = role(Role::Operator);
    let both = manager.generations.current().unwrap().unwrap();
    let retries = replace("server.toml", "max_retries = 5\n");
    passes(&manager, on(&operator, "retries", retries));
    let spelled = "# a note\nconsole_url = 'https://dns.example.com'\n";
    passes(
        &manager,
        on(&operator, "note", replace("node.toml", spelled)),
    );
    let back = Payload::Rollback { to: both };
    passes(&manager, on(&operator, "back", back));
    assert_eq!(live(&manager).server.max_retries(), 3);
    assert_eq!(published(&manager), before);
}

/// A name that one volume takes for the file is the file, and so is a directory there. An operator makes
/// none, where the file is and where it is not. An admin makes none beside the file either, because one
/// volume then holds one of the two alone. Breaks: the exact name; the fold of ASCII alone.
#[test]
fn each_spelling_of_the_name_is_the_file() {
    let spellings = [
        "Sign-In.toml",
        "SIGN-IN.TOML",
        "\u{17f}ign-in.toml",
        "s\u{131}gn-in.toml",
        "sign-in.toml/notes.md",
        "Sign-In.toml/notes.md",
    ];
    for path in spellings {
        let (_dir, manager, bare) = served();
        let operator = role(Role::Operator);
        let beside = |word: &Authority| on(word, "beside", create(path, DAYS));
        assert_eq!(missing(&manager, beside(&operator)), PROVEN, "{path}");
        let before = (published(&manager), manager.generations.current().unwrap());
        for word in [proved(Role::Admin), Authority::Socket] {
            let refused = manager.submit(
                Command {
                    id: id(match word {
                        Authority::Socket => "beside-socket",
                        _ => "beside-admin",
                    }),
                    ..beside(&word)
                },
                NOW,
            );
            assert!(refused.is_err(), "{path}: {refused:?}");
        }
        let after = (published(&manager), manager.generations.current().unwrap());
        assert_eq!(after, before, "{path}");

        // Without the file too.
        passes(
            &manager,
            on(&Authority::Socket, "gone", Payload::Rollback { to: bare }),
        );
        let alone = on(&operator, "alone", create(path, DAYS));
        assert_eq!(missing(&manager, alone), PROVEN, "{path}");
    }
}

/// How the state of the running revision is damaged.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Fault {
    /// The ledger has no record of the revision.
    Record,
    /// The files of the generation have other bytes than the record says.
    Bytes,
    /// The generation has no `sign-in.toml` and no `node.toml`.
    Files,
    /// The generation has no directory.
    Directory,
    /// The ledger has no record, and the generation lost the two files.
    RecordAndFiles,
}

const FAULTS: [Fault; 5] = [
    Fault::Record,
    Fault::Bytes,
    Fault::Files,
    Fault::Directory,
    Fault::RecordAndFiles,
];

fn damage(manager: &ConfigManager, fault: Fault) {
    let running = manager.generations.current().unwrap().unwrap();
    let directory = manager.generations.directory(running);
    if matches!(fault, Fault::Record | Fault::RecordAndFiles) {
        let connection = manager.control.lock_for_tests();
        let gone = "UPDATE commands SET generation = NULL WHERE revision = ?1";
        assert_eq!(connection.execute(gone, [running.value()]).unwrap(), 1);
    }
    for file in [FILE, "node.toml"] {
        let path = directory.join(file);
        match fault {
            Fault::Bytes | Fault::Files | Fault::RecordAndFiles if path.exists() => {
                std::fs::remove_file(&path).unwrap();
                if fault == Fault::Bytes {
                    std::fs::write(&path, "").unwrap();
                }
            }
            _ => {}
        }
    }
    if fault == Fault::Directory {
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

/// Whatever hides what runs, a rollback that changes one of the two settings takes an admin, and one that
/// keeps both stays open for an operator, who so has the way out. Breaks: read an absent file of the
/// damaged generation as "the file was not there"; ask for an admin for each rollback.
#[test]
fn a_damaged_revision_hides_no_change_of_who_signs_in() {
    for fault in FAULTS {
        let (_dir, manager, bare) = served();
        let both = manager.generations.current().unwrap().unwrap();
        let url = replace("node.toml", "console_url = \"https://ns.example.com\"\n");
        let other_url = submit(&manager, "other-url", url);
        let days = Payload::Batch(vec![
            replace("node.toml", URL),
            replace(FILE, "outside_login_days = 9\n"),
        ]);
        let other_days = submit(&manager, "other-days", days);
        submit(&manager, "again", Payload::Rollback { to: both });
        let before = published(&manager);
        damage(&manager, fault);
        for (name, to) in [
            ("to-bare", bare),
            ("to-url", other_url),
            ("to-days", other_days),
        ] {
            let back = on(&proved(Role::Operator), name, Payload::Rollback { to });
            assert_eq!(missing(&manager, back), PROVEN, "{fault:?} {name}");
            assert_eq!(published(&manager), before);
        }
        let back = on(
            &role(Role::Operator),
            "same",
            Payload::Rollback { to: both },
        );
        passes(&manager, back);
        assert_eq!(published(&manager), before, "{fault:?}");
    }
}

/// The same from a revision that has neither: what was published says that they were absent. Break: take
/// "known to be absent" for "not known".
#[test]
fn a_damaged_revision_without_the_file_is_known_to_have_none() {
    for fault in FAULTS {
        let (_dir, manager, bare) = served();
        let both = manager.generations.current().unwrap().unwrap();
        submit(&manager, "again", Payload::Rollback { to: bare });
        damage(&manager, fault);
        let back = |word: &Authority, name, to| on(word, name, Payload::Rollback { to });
        let operator = role(Role::Operator);
        assert_eq!(
            missing(&manager, back(&operator, "to-both", both)),
            PROVEN,
            "{fault:?}"
        );
        passes(&manager, back(&operator, "same", bare));
    }
}

/// A snapshot of another revision says nothing of the one that runs, and neither does no snapshot. Then
/// the two settings are not known, and each rollback takes an admin or the socket. Break: compare with
/// whatever was published last, or with the directory.
#[test]
fn an_old_snapshot_says_nothing_of_what_runs() {
    for stale in [true, false] {
        let (dir, manager, bare) = served();
        // The snapshot has both settings, as the target has, and what runs has neither.
        let both = manager.generations.current().unwrap().unwrap();
        let old = manager.snapshot_of(both).unwrap();
        let zones = old.zones.clone().check().unwrap();
        let old = old.serve(Arc::new(zones));
        submit(&manager, "again", Payload::Rollback { to: bare });
        drop(manager);
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        let live = Arc::new(Live::starting());
        if stale {
            live.publish(old);
        }
        let manager = manager.with_live(live);
        damage(&manager, Fault::Record);
        let back = |word: &Authority| on(word, "back", Payload::Rollback { to: both });
        for word in [proved(Role::Operator), role(Role::Admin)] {
            assert_eq!(missing(&manager, back(&word)), PROVEN, "stale: {stale}");
        }
        passes(&manager, back(&proved(Role::Admin)));
    }
}

/// A refused try of a change keeps its row, and neither the row nor the error repeats what somebody
/// pasted: in a value, in a key, and in the text of the whole file. Breaks: the line of the file in the
/// words of a refusal; the value in the summary of the row.
#[test]
fn a_failed_try_repeats_no_part_of_the_file() {
    const PASTED: &str = "hunter2-pasted";
    let (_dir, manager, _) = served();
    const NUMBER: &str = "48151623";
    let both = |change| Payload::Batch(vec![replace("server.toml", "max_retries = 5\n"), change]);
    let node = "node.toml";
    let url = format!("\"https://dns.example.com/?key={PASTED}\"");
    let tries = [
        set_key(FILE, "oidc.client_id", PASTED),
        both(set_key(FILE, "oidc.client_id", PASTED)),
        set_key(FILE, "outside_login_days", NUMBER),
        both(set_key(FILE, "outside_login_days", NUMBER)),
        replace(FILE, &format!("outside_login_days = {NUMBER}\n")),
        replace(
            FILE,
            &format!("outside_login_days = {NUMBER}{NUMBER}{NUMBER}\n"),
        ),
        replace(
            FILE,
            &format!("[oidc]\nname = \"{PASTED}\"\nname = \"{PASTED}\"\n"),
        ),
        set_key(FILE, &format!("oidc.{PASTED}.x"), "1"),
        both(set_key(FILE, &format!("a.b.c.{PASTED}"), "1")),
        Payload::Unset {
            path: PathBuf::from(FILE),
            setting: PASTED.into(),
        },
        set_key(node, "console_url", PASTED),
        set_key(node, "console_url", NUMBER),
        set_key(node, "console_url", &url),
        both(set_key(node, "\"console_url\"", &url)),
        set_key(node, "\"console\\u005furl\"", &url),
        set_key(node, &format!("console_url.{PASTED}"), "1"),
        both(set_key(
            node,
            "name",
            &format!("\"a\"\nconsole_url = {url}"),
        )),
        replace(node, &format!("console_url = {url}\n")),
        replace(node, &format!("console_url = \"https://{PASTED}/\"\n")),
        replace(node, &format!("console_url = {PASTED}\n")),
        Payload::Batch(vec![
            replace(node, &format!("console_url = {PASTED}\n")),
            set_key(node, "name", "\"a\""),
        ]),
        set_key(FILE, "outside_login_days", &format!("\"{PASTED}\"")),
        set_key(FILE, PASTED, "1"),
        replace(FILE, &format!("{PASTED} = 1\n")),
        replace(FILE, &format!("[oidc]\nissuer = \"http://{PASTED}\"\n")),
        replace(FILE, &format!("= {PASTED}\n")),
        Payload::Batch(vec![
            replace("server.toml", "max_retries = 5\n"),
            set_key(FILE, "oidc.client_id", &format!("\"{PASTED}\u{e9}\"")),
        ]),
    ];
    let count = tries.len();
    let before = published(&manager);
    for (at, payload) in tries.into_iter().enumerate() {
        let name = format!("try-{at}");
        let refused = manager.submit(on(&proved(Role::Admin), &name, payload), NOW);
        let error = refused.expect_err("a refused file");
        let shown = format!("{error} {error:?} {}", error.logged());
        assert!(
            !shown.contains(PASTED) && !shown.contains(NUMBER),
            "{at}: {shown}"
        );
        let row = manager.command_of(&id(&name)).unwrap().expect("a row");
        let row = format!("{row:?}");
        assert!(
            !row.contains(PASTED) && !row.contains(NUMBER),
            "{at}: {row}"
        );
    }
    let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap();
    assert!(rows.len() > count, "each try has its row: {}", rows.len());
    assert_eq!(published(&manager), before);
}

/// The watcher takes an edit of the file by hand, and a file that does not pass is refused with the running
/// revision kept. A restart then serves what ran. A deletion is an edit too. Breaks: a watcher that leaves the
/// file out; a refused edit that is published.
#[test]
fn an_edit_by_hand_passes_the_same_check() {
    let (dir, manager, _) = served();
    let manager = Arc::new(manager);
    let file = manager.roots.config.path.join(FILE);
    let reconciler = crate::watcher::Reconciler::new(Arc::clone(&manager));
    let edit = |text: &str, at: i64| {
        std::fs::write(&file, text).unwrap();
        reconciler.reconcile(UnixSeconds::new(at)).unwrap()
    };
    let at = NOW.value();
    let passed = edit("outside_login_days = 11\n", at + 10);
    assert_eq!(
        (passed.applied.len(), passed.refused.len()),
        (1, 0),
        "{passed:?}"
    );
    assert_eq!(published(&manager).0, 11);
    let landed = manager.generations.current().unwrap().unwrap();
    let generation = manager.generations.directory(landed).join(FILE);
    let passed = edit("outside_login_days = 48151623\n", at + 20);
    assert_eq!(
        (passed.applied.len(), passed.refused.len()),
        (0, 1),
        "{passed:?}"
    );
    assert!(!format!("{passed:?}").contains("48151623"), "{passed:?}");
    assert_eq!(published(&manager).0, 11);
    assert_eq!(manager.generations.current().unwrap(), Some(landed));
    let ran = "outside_login_days = 11\n";
    assert_eq!(std::fs::read_to_string(&generation).unwrap(), ran);
    drop(reconciler);
    drop(manager);

    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(NOW).unwrap();
    let held = manager.snapshot_of(landed).unwrap();
    assert_eq!(held.sign_in.settings().outside_login_days(), 11);
    assert_eq!(std::fs::read_to_string(&generation).unwrap(), ran);

    let manager = Arc::new(manager.with_live(Arc::new(Live::starting())));
    std::fs::remove_file(&file).unwrap();
    let reconciler = crate::watcher::Reconciler::new(Arc::clone(&manager));
    let passed = reconciler.reconcile(UnixSeconds::new(at + 30)).unwrap();
    assert_eq!(
        (passed.applied.len(), passed.refused.len()),
        (1, 0),
        "{passed:?}"
    );
    assert!(!published(&manager).1);
}

/// Keep `record` as the one of `revision`.
fn keep(manager: &ConfigManager, revision: Revision, record: &crate::generation::ConfigGeneration) {
    let written = manager.control.lock_for_tests().execute(
        "UPDATE commands SET generation = ?1 WHERE revision = ?2",
        (
            record.to_bytes().unwrap(),
            i64::try_from(revision.value()).unwrap(),
        ),
    );
    assert_eq!(written.unwrap(), 1);
}

/// Put `bytes` in the place of the `sign-in.toml` of `revision`, in its directory and in its record, as a
/// build that gave the file no meaning left them.
fn forge(manager: &ConfigManager, revision: Revision, bytes: &[u8]) {
    let mut record = manager.recorded_generation(revision).unwrap().unwrap();
    for entry in &mut record.manifest {
        if entry.path == Path::new(FILE) {
            entry.digest = crate::generation::digest_of(bytes);
            entry.bytes = bytes.len() as u64;
        }
    }
    let file = manager.generations.directory(revision).join(FILE);
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, bytes).unwrap();
    keep(manager, revision, &record);
}

/// Whether the volume of `dir` takes two spellings of a name for one file. No generation there holds the
/// two, so the tests of such a pair have nothing to check.
fn folds_case(dir: &tempfile::TempDir) -> bool {
    std::fs::write(dir.path().join("fold"), "").unwrap();
    dir.path().join("FOLD").exists()
}

/// A server that runs the file beside `other`, as an older build left the two, with the revision before it
/// that has the file alone. `None` where the volume folds case.
fn beside(other: &str) -> Option<(tempfile::TempDir, ConfigManager, Revision)> {
    let (dir, manager, _) = served();
    if folds_case(&dir) {
        return None;
    }
    let alone = manager.generations.current().unwrap().unwrap();
    crate::older_build_for_tests(&manager, true);
    submit(&manager, "pair", create(other, "a note\n"));
    crate::older_build_for_tests(&manager, false);
    Some((dir, manager, alone))
}

const OTHERS: [&str; 3] = [
    "Sign-In.toml",
    "\u{17f}ign-in.toml",
    "SIGN-IN.TOML/notes.md",
];

/// A server that runs the file beside another spelling starts, and takes each change of something else. A
/// change or a removal of the other spelling takes a proved admin, and a third one is refused for everybody.
/// Breaks: refuse each set with a pair; let the running revision vouch for a new spelling too.
#[test]
fn a_pair_that_runs_holds_up_no_other_change() {
    for other in OTHERS {
        let Some((dir, manager, _)) = beside(other) else {
            return;
        };
        let operator = proved(Role::Operator);
        let retries = replace("server.toml", "max_retries = 5\n");
        passes(&manager, on(&operator, "retries", retries));
        let current = manager.generations.current().unwrap().unwrap();
        for (name, change) in [
            ("delete", delete(other)),
            ("replace", replace(other, "another note\n")),
            ("own", delete(FILE)),
        ] {
            assert_eq!(
                missing(&manager, on(&operator, name, change)),
                PROVEN,
                "{other}"
            );
        }
        let third = on(&Authority::Socket, "third", create("SIGN-in.toml", ""));
        manager.submit(third, NOW).expect_err("a third spelling");
        drop(manager);

        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        manager.recover(NOW).unwrap();
        manager.snapshot_of(current).unwrap();
        passes(&manager, on(&proved(Role::Admin), "delete", delete(other)));
    }
}

/// A new name of a file in a directory that already runs beside the file is a change like each other one of
/// it: for a proved admin. Break: compare the whole paths for a new spelling.
#[test]
fn a_file_moves_inside_a_directory_that_runs() {
    let Some((_dir, manager, _)) = beside("SIGN-IN.TOML/notes.md") else {
        return;
    };
    let rename = || {
        Payload::Batch(vec![
            create("SIGN-IN.TOML/readme.md", "a note\n"),
            delete("SIGN-IN.TOML/notes.md"),
        ])
    };
    let operator = on(&proved(Role::Operator), "rename", rename());
    assert_eq!(missing(&manager, operator), PROVEN);
    passes(&manager, on(&proved(Role::Admin), "rename", rename()));
}

/// The read of the config root and the read of a revision agree where another spelling is there alone: no
/// file, and every default. Break: open the file by its path in one of them, which finds the other spelling
/// on a volume that folds case.
#[test]
fn both_readers_take_another_spelling_for_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_of(&dir);
    crate::prepare(&roots).unwrap();
    std::fs::remove_file(roots.config.path.join(FILE)).unwrap();
    std::fs::write(
        roots.config.path.join("Sign-In.toml"),
        "hunter2, and no TOML\n",
    )
    .unwrap();
    let root = crate::load(&roots).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    let revision = manager.adopt(NOW).unwrap().unwrap();
    let running = manager.snapshot_of(revision).unwrap();
    for read in [&root.sign_in, &running.sign_in] {
        assert_eq!(read.digest(), None);
        assert_eq!(read.settings(), &settings::sign_in::SignIn::default());
    }
}

/// A server that runs a pair and lost the record of it, with an older revision that holds the same pair.
fn beside_with_no_record(other: &str) -> Option<(tempfile::TempDir, ConfigManager, Revision)> {
    let (dir, manager, _) = beside(other)?;
    let pair = manager.generations.current().unwrap().unwrap();
    submit(
        &manager,
        "more",
        replace("server.toml", "max_retries = 5\n"),
    );
    damage(&manager, Fault::Record);
    manager.verified_current().unwrap_err();
    Some((dir, manager, pair))
}

/// The way out that the manual gives where the ledger lost its record of a running pair: a rollback to a
/// revision that holds the pair too, and then the second name moved away by hand. The next start takes what
/// that made. Before the rollback no edit by hand goes in, and the rollback writes the file again.
/// Break: take a missing record for a revision with no names.
#[test]
fn a_lost_record_of_a_pair_has_a_way_out() {
    for other in OTHERS {
        let Some((dir, manager, pair)) = beside_with_no_record(other) else {
            return;
        };
        let manager = Arc::new(manager);
        let second = manager.roots.config.path.join(other);
        let kept = dir.path().join("kept");
        let reconciler = crate::watcher::Reconciler::new(Arc::clone(&manager));
        let at = |seconds: i64| UnixSeconds::new(NOW.value() + seconds);
        std::fs::rename(&second, &kept).unwrap();
        reconciler.reconcile(at(10)).expect_err("no record");

        let back = on(&Authority::Socket, "back", Payload::Rollback { to: pair });
        let made = passes(&manager, back);
        assert!(second.exists(), "the rollback writes {other} again");
        assert_eq!(manager.verified_current().unwrap(), Some(made), "{other}");
        assert!(live(&manager).sign_in.has_other_spelling(), "{other}");

        std::fs::rename(&second, &kept).unwrap();
        let passed = reconciler.reconcile(at(20)).unwrap();
        assert_eq!(
            (passed.applied.len(), passed.refused.len()),
            (1, 0),
            "{passed:?}"
        );
        drop(reconciler);
        drop(manager);

        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        manager.recover(NOW).unwrap();
        let running = manager
            .verified_current()
            .unwrap()
            .expect("a revision runs");
        assert!(running > made, "{other}");
        let held = manager.snapshot_of(running).unwrap().sign_in;
        assert!(
            held.digest().is_some() && !held.has_other_spelling(),
            "{other}"
        );
    }
}

/// With the record lost, who can change a pair stays as it was: an operator can take no part of it away, and
/// not even keep it, because nobody can prove that it stays. Break: take the names of the directory for the
/// proof that nothing of the pair changed.
#[test]
fn a_lost_record_of_a_pair_opens_nothing_for_an_operator() {
    for other in OTHERS {
        let Some((_dir, manager, pair)) = beside_with_no_record(other) else {
            return;
        };
        let alone = Revision::new(pair.value() - 1);
        for to in [pair, alone] {
            for word in [proved(Role::Operator), role(Role::Admin)] {
                let back = on(&word, "back", Payload::Rollback { to });
                assert_eq!(missing(&manager, back), PROVEN, "{other} to {to}");
            }
        }
        let back = Payload::Rollback { to: pair };
        passes(&manager, on(&proved(Role::Admin), "back", back));
    }
}

/// With the record lost, a rollback brings no spelling that does not run, for nobody. Break: let each pair
/// pass where the record is missing.
#[test]
fn a_lost_record_lets_no_new_spelling_in() {
    for (other, third) in [
        ("Sign-In.toml", "SIGN-in.toml"),
        ("Sign-In.toml", "SIGN-IN.TOML/notes.md"),
        ("SIGN-IN.TOML/notes.md", "\u{17f}ign-in.toml"),
    ] {
        let Some((_dir, manager, alone)) = beside(other) else {
            return;
        };
        let pair = manager.generations.current().unwrap().unwrap();
        crate::older_build_for_tests(&manager, true);
        let swap = Payload::Batch(vec![delete(other), create(third, "a note\n")]);
        submit(&manager, "swap", swap);
        crate::older_build_for_tests(&manager, false);
        damage(&manager, Fault::Record);
        let back = |name: &str, to| on(&Authority::Socket, name, Payload::Rollback { to });
        let refused = manager.submit(back("back-pair", pair), NOW);
        let error = refused.expect_err("another spelling than the one that runs");
        assert!(error.to_string().contains("another spelling"), "{error}");
        passes(&manager, back("alone", alone));

        damage(&manager, Fault::Record);
        let refused = manager.submit(back("again", pair), NOW);
        refused.expect_err("a second spelling beside the file alone");
    }
}

/// With the record lost and a directory of the running revision that does not read, or that is not there, a
/// rollback to the pair is refused. Breaks: take a directory that does not read for one that holds the pair.
/// Keep the names that a walk gave before it failed.
#[test]
fn a_lost_record_and_no_directory_let_no_pair_in() {
    for other in OTHERS {
        let Some((_dir, manager, pair)) = beside_with_no_record(other) else {
            return;
        };
        let running = manager.generations.current().unwrap().unwrap();
        let directory = manager.generations.directory(running);
        let back = |name: &str| on(&Authority::Socket, name, Payload::Rollback { to: pair });
        let link = directory.join("link");
        std::os::unix::fs::symlink("gone", &link).unwrap();
        manager.files_of(running).unwrap_err();
        let refused = manager.submit(back("back-link"), NOW);
        let error = refused.expect_err("a directory that does not read");
        assert!(error.to_string().contains("another spelling"), "{error}");
        assert!(manager.names_held(running).is_empty(), "{other}");

        // A listing can have the oldest entry first or the newest one. So the walk meets the names before
        // the link in one of these two orders.
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.symlink_metadata().unwrap().is_file() {
                let bytes = std::fs::read(&path).unwrap();
                std::fs::remove_file(&path).unwrap();
                std::fs::write(&path, bytes).unwrap();
            }
        }
        manager.files_of(running).unwrap_err();
        assert!(manager.names_held(running).is_empty(), "{other}");

        std::fs::remove_dir_all(&directory).unwrap();
        let refused = manager.submit(back("back-gone"), NOW);
        refused.expect_err("a directory that is not there");
    }
}

/// The directory speaks for the running revision only where the ledger has no record. A record that does not
/// read, or that is of another revision, is there, and a rollback to the pair is refused. Break: take each of
/// the two for no record.
#[test]
fn a_record_that_is_wrong_is_no_missing_record() {
    for other in OTHERS {
        for of_another in [false, true] {
            let Some((_dir, manager, pair)) = beside_with_no_record(other) else {
                return;
            };
            let running = manager.generations.current().unwrap().unwrap();
            let bytes = match of_another {
                true => {
                    let record = manager.recorded_generation(pair).unwrap().unwrap();
                    record.to_bytes().unwrap()
                }
                false => b"no record".to_vec(),
            };
            let written = manager.control.lock_for_tests().execute(
                "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                (bytes, i64::try_from(running.value()).unwrap()),
            );
            assert_eq!(written.unwrap(), 1);
            assert!(manager.names_held(running).is_empty(), "{other}");
            let back = on(&Authority::Socket, "back", Payload::Rollback { to: pair });
            let refused = manager.submit(back, NOW);
            refused.expect_err("a record that is wrong");
        }
    }
}

/// Where the ledger lost the whole row of the newest revision, which runs, the first rollback gets its number
/// and is refused, because its directory is there. That try keeps the number, so the next one goes in, as the
/// manual says. Break: a directory that runs with no row gives no names.
#[test]
fn a_lost_row_takes_the_second_rollback() {
    for other in OTHERS {
        let Some((_dir, manager, pair)) = beside_with_no_record(other) else {
            return;
        };
        let running = manager.generations.current().unwrap().unwrap();
        let gone = "DELETE FROM commands WHERE revision = ?1";
        let number = i64::try_from(running.value()).unwrap();
        let deleted = manager.control.lock_for_tests().execute(gone, [number]);
        assert_eq!(deleted.unwrap(), 1);
        let back = |name: &str| on(&Authority::Socket, name, Payload::Rollback { to: pair });
        let error = manager.submit(back("one"), NOW).unwrap_err();
        assert!(error.to_string().contains("already exists"), "{error}");
        let made = passes(&manager, back("two"));
        assert_eq!(manager.verified_current().unwrap(), Some(made), "{other}");
    }
}

/// A server that runs the other spelling alone takes no `sign-in.toml` beside it, from nobody. The names of
/// ASCII have a rule of their own, and this holds for the others too. Break: leave the pair to that rule.
#[test]
fn a_running_spelling_lets_no_file_in_beside_it() {
    for other in OTHERS {
        let Some((_dir, manager, _)) = beside(other) else {
            return;
        };
        submit(&manager, "own", delete(FILE));
        let before = state_of(&manager);
        let add = on(&Authority::Socket, "add", create(FILE, DAYS));
        manager.submit(add, NOW).expect_err("the pair");
        let after = state_of(&manager);
        assert_eq!((after.0, &after.3), (before.0, &before.3), "{other}");
    }
}

/// A rollback brings no pair back, for nobody. Break: leave the pair to the check of the new names, which no
/// rollback meets.
#[test]
fn a_rollback_brings_no_second_spelling() {
    for other in OTHERS {
        let Some((_dir, manager, alone)) = beside(other) else {
            return;
        };
        let pair = manager.generations.current().unwrap().unwrap();
        submit(&manager, "again", Payload::Rollback { to: alone });
        let before = state_of(&manager);
        let back = on(&Authority::Socket, "back", Payload::Rollback { to: pair });
        let refused = manager.submit(back, NOW).expect_err("the pair");
        assert!(
            refused.to_string().contains("another spelling"),
            "{refused}"
        );
        let after = state_of(&manager);
        assert_eq!((after.0, &after.3), (before.0, &before.3), "{other}");
    }
}

/// Where the ledger lost its record of a running pair, a rollback that takes the other spelling away takes a
/// proved admin, though the file itself stays. Break: compare the file alone with what was published.
#[test]
fn a_lost_record_hides_no_other_spelling() {
    for other in OTHERS {
        let Some((_dir, manager, alone)) = beside(other) else {
            return;
        };
        damage(&manager, Fault::Record);
        let back = |word: &Authority| on(word, "back", Payload::Rollback { to: alone });
        for word in [proved(Role::Operator), role(Role::Admin)] {
            assert_eq!(missing(&manager, back(&word)), PROVEN, "{other}");
        }
        passes(&manager, back(&proved(Role::Admin)));
    }
}

/// The rule of a pair on each volume, for the sets that no volume that folds case holds.
#[test]
fn a_new_set_brings_no_second_spelling() {
    use crate::command::files::{check_sign_in_alone, has_other_sign_in};
    let root = Path::new("/config");
    let held = |names: &[&str]| names.iter().map(PathBuf::from).collect::<BTreeSet<_>>();
    for other in OTHERS {
        let alone = set(&[(other, "")]);
        let pair = set(&[(FILE, ""), (other, "")]);
        assert!(has_other_sign_in(&alone) && has_other_sign_in(&pair));
        for (files, ran, passes) in [
            (&alone, held(&[]), true),
            (&pair, held(&[FILE, other]), true),
            (&pair, held(&[FILE]), false),
            (&pair, held(&[other]), false),
            (&pair, held(&[]), false),
        ] {
            let answer = check_sign_in_alone(root, files, || ran.clone());
            assert_eq!(answer.is_ok(), passes, "{other} over {ran:?}");
        }
    }
    // Another file in a directory that is there is no new name, and a file is no directory.
    let inside = "SIGN-IN.TOML/notes.md";
    for (now, before, passes) in [
        ("SIGN-IN.TOML/readme.md", inside, true),
        ("SIGN-IN.TOML/a/b.md", inside, true),
        ("Sign-In.TOML/notes.md", inside, false),
        ("SIGN-IN.TOML", inside, false),
        (inside, "SIGN-IN.TOML", false),
    ] {
        let answer = check_sign_in_alone(root, &set(&[(FILE, ""), (now, "")]), || {
            held(&[FILE, before])
        });
        assert_eq!(answer.is_ok(), passes, "{now} over {before}");
    }
    let own = set(&[(FILE, "")]);
    assert!(!has_other_sign_in(&own));
    check_sign_in_alone(root, &own, || panic!("no read of what runs")).unwrap();
}

/// The repair of a note from before the file had a meaning keeps no text of it in the row, though its types
/// are those of the file. Break: keep the values where the types alone fit.
#[test]
fn a_repair_of_an_old_note_keeps_none_of_it() {
    for (name, repair) in [("replace", replace(FILE, DAYS)), ("delete", delete(FILE))] {
        let (_dir, manager, _) = served();
        let running = manager.generations.current().unwrap().unwrap();
        forge(
            &manager,
            running,
            b"[oidc]\nclient_auth = \"hunter2\"\nsign_up = \"hunter2\"\n",
        );
        submit(&manager, name, repair);
        let kept = manager.control.values_of(&id(name)).unwrap().unwrap();
        assert!(kept.contains(FILE) && !kept.contains("hunter2"), "{kept}");
        assert!(!kept.contains("client_auth"), "{kept}");
    }
}

/// A generation of the history from before the file had a meaning is refused as the target of a rollback,
/// and changes nothing. A start that runs such a file is refused too, with the file named. Break: a
/// rollback, or the read of what runs, that skips the check of the file.
#[test]
fn a_revision_with_a_file_that_does_not_read_never_runs() {
    for bytes in [&b"hunter2, and no TOML\n"[..], b"\xff\xfe"] {
        let (_dir, manager, bare) = served();
        let old = manager.generations.current().unwrap().unwrap();
        submit(&manager, "again", Payload::Rollback { to: bare });
        let before = published(&manager);
        forge(&manager, old, bytes);
        for word in [proved(Role::Admin), Authority::Socket] {
            let name = format!("back-{}", matches!(word, Authority::Socket));
            let back = on(&word, &name, Payload::Rollback { to: old });
            let refused = manager.submit(back, NOW).expect_err("the old file");
            assert!(refused.to_string().contains(FILE), "{refused}");
            assert!(!refused.to_string().contains("hunter2"), "{refused}");
        }
        assert_eq!(published(&manager), before);
        let error = manager.snapshot_of(old).unwrap_err();
        assert!(error.to_string().contains(FILE), "{error}");
    }
}

/// The days stand for the three words of a setting that asks for a second factor, because no setting of this
/// build has such words yet: 30, the default, is `off`, 60 is `admins` and 90 is `all`.
const THREE: &[Wider] = &[Wider {
    file: FILE,
    key: "outside_login_days",
    words: &["30", "60", "90"],
    published: |live| match live.sign_in.settings().outside_login_days() {
        30 => 0,
        60 => 1,
        90 => 2,
        _ => 3,
    },
}];
const WORDS: [u32; 3] = [30, 60, 90];
const PHONE: Touched = Touched::AdminOnly {
    needs: Word::ProofByPhone,
};

fn admin(word: Word) -> Authority {
    Authority::Account {
        rights: Rights::of_role(Role::Admin),
        word,
        read: std::time::Instant::now(),
    }
}

fn days(days: u32) -> String {
    format!("outside_login_days = {days}\n")
}

/// A server that ran `new` once, and runs `old` now with another `server.toml`. The revision is the one with
/// `new`.
fn from_old_to_new(old: u32, new: u32) -> (tempfile::TempDir, ConfigManager, Revision) {
    let (dir, manager) = manager();
    let manager = manager.with_live(Arc::new(Live::starting()));
    manager.wider_for_tests(THREE);
    let to = submit(&manager, "new", replace(FILE, &days(new)));
    let retries = replace("server.toml", "max_retries = 3\n");
    let text = format!("{}# the old one\n", days(old));
    submit(
        &manager,
        "old",
        Payload::Batch(vec![retries, replace(FILE, &text)]),
    );
    (dir, manager, to)
}

fn days_now(manager: &ConfigManager) -> u32 {
    live(manager).sign_in.settings().outside_login_days()
}

/// The nine pairs of an old and a new word, each by a set and by a rollback, with each word of a person. A wider
/// one lands with a code of the phone alone, and the word in force does not move without it. Every other pair
/// lands with each proof. The socket needs none. Breaks: only the narrowest word is asked as the old one; each
/// change of the setting is asked; a rollback is not asked; each proof counts as one by the phone.
#[test]
fn a_wider_word_takes_a_code_of_the_phone() {
    for old in WORDS {
        for new in WORDS {
            for rollback in [false, true] {
                let (_dir, manager, to) = from_old_to_new(old, new);
                let change = || match rollback {
                    true => Payload::Rollback { to },
                    false => set_key(FILE, "outside_login_days", &new.to_string()),
                };
                let name = format!("{old} to {new}, rollback: {rollback}");
                let (needs, refused, enough) = match new > old {
                    true => (
                        PHONE,
                        &[Word::Role, Word::Proof][..],
                        &[Word::ProofByPhone][..],
                    ),
                    false => (
                        PROVEN,
                        &[Word::Role][..],
                        &[Word::Proof, Word::ProofByPhone][..],
                    ),
                };
                // A set of the word that runs writes the same file, so nothing of it needs a proof but its name.
                for word in refused {
                    let said = missing(&manager, on(&admin(*word), "change", change()));
                    // The names of a set are asked first, and they do not say what the file held.
                    let by_name = !rollback && *word == Word::Role;
                    assert_eq!(said, if by_name { PROVEN } else { needs.clone() }, "{name}");
                    assert_eq!(days_now(&manager), old, "{name}");
                }
                let phone = Authority::Account {
                    rights: Rights::of_role(Role::Operator),
                    word: Word::ProofByPhone,
                    read: std::time::Instant::now(),
                };
                assert!(matches!(
                    missing(&manager, on(&phone, "change", change())),
                    Touched::AdminOnly { .. }
                ));
                for word in enough
                    .iter()
                    .map(|word| admin(*word))
                    .chain([Authority::Socket])
                {
                    let (_dir, manager, to) = from_old_to_new(old, new);
                    let payload = match rollback {
                        true => Payload::Rollback { to },
                        false => change(),
                    };
                    passes(&manager, on(&word, "change", payload));
                    assert_eq!(days_now(&manager), new, "{name} on {word:?}");
                }
            }
        }
    }
}

/// A file that goes, and a key that goes, put the default back, which is the narrowest word. A batch that hides
/// the wider word behind another change is asked for it. Breaks: a file that is not there has no word; the
/// members of a batch are not asked.
#[test]
fn the_default_is_the_narrowest_word_and_a_batch_hides_nothing() {
    let unset = Payload::Unset {
        path: PathBuf::from(FILE),
        setting: "outside_login_days".into(),
    };
    for narrower in [delete(FILE), unset] {
        let (_dir, manager, _) = from_old_to_new(90, 90);
        passes(&manager, on(&admin(Word::Proof), "narrower", narrower));
        assert_eq!(days_now(&manager), 30);
        // From no file to a wider word.
        let text = days(60);
        let batch = || {
            let file = match live(&manager).sign_in.digest() {
                None => create(FILE, &text),
                Some(_) => replace(FILE, &text),
            };
            Payload::Batch(vec![replace("server.toml", "max_retries = 5\n"), file])
        };
        let word = admin(Word::Proof);
        assert_eq!(missing(&manager, on(&word, "wider", batch())), PHONE);
        passes(&manager, on(&admin(Word::ProofByPhone), "wider", batch()));
        assert_eq!(days_now(&manager), 60);
    }
}

/// Where a fault hides what runs, the process says the old word, and a wider one is still asked for the phone.
/// Where nothing was published either, the old word counts as the narrowest. The socket keeps its way. Breaks: an
/// unknown word counts as the same; the published one is not asked, so a change that keeps the widest word is
/// refused.
#[test]
fn what_hides_the_word_in_force_hides_no_wider_one() {
    for fault in FAULTS {
        for (old, new, needs) in [
            (30, 90, Word::ProofByPhone),
            (60, 90, Word::ProofByPhone),
            (90, 90, Word::Proof),
            (90, 30, Word::Proof),
        ] {
            let (_dir, manager, to) = from_old_to_new(old, new);
            damage(&manager, fault);
            let back = |word: &Authority| on(word, "back", Payload::Rollback { to });
            let name = format!("{fault:?}, {old} to {new}");
            let touched = |manager: &ConfigManager| {
                let files = manager.files_of(to).unwrap();
                manager.touched_by(&files, true)
            };
            assert_eq!(
                touched(&manager).contains(&PHONE),
                needs == Word::ProofByPhone,
                "{name}"
            );
            if needs == Word::ProofByPhone {
                let word = admin(Word::Proof);
                assert_eq!(missing(&manager, back(&word)), PHONE, "{name}");
                assert_eq!(days_now(&manager), old, "{name}");
            }
            // The same revision, where this process published nothing.
            let silent = Live::starting();
            let mut manager = manager;
            manager.live = Some(Arc::new(silent));
            assert_eq!(
                touched(&manager).contains(&PHONE),
                new > 30,
                "{name}, silent"
            );
            passes(&manager, back(&Authority::Socket));
        }
    }
}

/// A new file whose word is none of the table, or that does not read, counts as the widest one. Break: it counts
/// as the default.
#[test]
fn a_word_that_nobody_knows_is_the_widest() {
    let (_dir, manager, _) = from_old_to_new(90, 90);
    submit(&manager, "off", replace(FILE, &days(30)));
    for text in ["outside_login_days = 45\n", "outside_login_days = \n"] {
        let word = admin(Word::Proof);
        let asked = on(&word, "odd", replace(FILE, text));
        let touched = manager.touched_by(&set(&[(FILE, text)]), false);
        assert!(touched.contains(&PHONE), "{text}");
        assert!(manager.submit(asked, NOW).is_err(), "{text}");
        assert_eq!(days_now(&manager), 30);
    }
}

/// The early look says the word that the save then asks for, for each kind of change, and writes nothing. It
/// refuses an operator as the save does. Breaks: it answers after the names of the payload; it takes the word of
/// the command; it says a word to a person who is no admin.
#[test]
fn the_early_look_says_what_the_save_asks() {
    let (_dir, manager, to) = from_old_to_new(30, 90);
    let set_to = |days: &str| set_key(FILE, "outside_login_days", days);
    let retries = || replace("server.toml", "max_retries = 6\n");
    for (name, payload, needs) in [
        ("ordinary", retries(), Word::Role),
        (
            "name",
            set_key("node.toml", "console_url", "\"https://ns.example.com\""),
            Word::Proof,
        ),
        (
            "comment",
            replace(FILE, "outside_login_days = 30\n# a note\n"),
            Word::Proof,
        ),
        ("set", set_to("60"), Word::ProofByPhone),
        (
            "batch",
            Payload::Batch(vec![retries(), set_to("60")]),
            Word::ProofByPhone,
        ),
        ("rollback", Payload::Rollback { to }, Word::ProofByPhone),
    ] {
        let before = state_of(&manager);
        for word in [Word::Role, Word::Proof, Word::ProofByPhone] {
            let asked = on(&admin(word), name, payload.clone());
            assert_eq!(
                manager.early().word_for(&asked, Again::Never, NOW).unwrap(),
                needs,
                "{name}"
            );
        }
        let operator = on(&proved(Role::Operator), name, payload.clone());
        match manager.early().word_for(&operator, Again::Never, NOW) {
            Ok(word) => assert_eq!((word, needs), (Word::Role, Word::Role), "{name}"),
            Err(CommandError::NotAllowed {
                missing: Touched::AdminOnly { .. },
            }) => {
                assert!(needs > Word::Role, "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
        assert_eq!(state_of(&manager), before, "{name}");
        assert!(manager.command_of(&id(name)).unwrap().is_none(), "{name}");
    }
}

/// A change that needs two words of an admin tells an operator the first thing that is missing, from the save and
/// from the early look, and never a stronger word. An admin hears the strongest one at once where the content is
/// read, as at a rollback. A batch asks for the names of its files first, whoever sends it. Break: each caller
/// hears the strongest word.
#[test]
fn an_operator_hears_of_no_stronger_word() {
    let (_dir, manager, _) = from_old_to_new(30, 30);
    let both = |keep_days: u32, url: &str| {
        let audit = format!("[audit]\nkeep_days = {keep_days}\n");
        Payload::Batch(vec![
            replace("server.toml", &audit),
            replace("node.toml", url),
        ])
    };
    let to = submit(&manager, "with", both(31, URL));
    submit(&manager, "without", both(32, ""));
    let wide_audit = replace("server.toml", "[audit]\nkeep_days = 33\n");
    let wide_file = replace(FILE, &days(90));
    let to_wide = submit(
        &manager,
        "wide",
        Payload::Batch(vec![wide_audit, wide_file]),
    );
    let audit = replace("server.toml", "[audit]\nkeep_days = 34\n");
    // The text of before, so a rollback to `to` changes nothing of the file.
    let text = format!("{}# the old one\n", days(30));
    let narrow = Payload::Batch(vec![audit, replace(FILE, &text)]);
    submit(&manager, "narrow", narrow);
    let wide = || Payload::Batch(vec![replace("node.toml", URL), replace(FILE, &days(90))]);
    let role = Touched::AdminOnly { needs: Word::Role };
    let cases = [
        (
            "the audit and the address",
            Payload::Rollback { to },
            role,
            PROVEN,
        ),
        // The file asks for a proof before its keys are read.
        (
            "the audit and a wider word",
            Payload::Rollback { to: to_wide },
            PROVEN,
            PHONE,
        ),
        ("a batch of files", wide(), PROVEN, PROVEN),
    ];
    for (case, change, first, strongest) in cases {
        for word in [Word::Role, Word::ProofByPhone] {
            let operator = Authority::Account {
                rights: Rights::of_role(Role::Operator),
                word,
                read: std::time::Instant::now(),
            };
            let asked = || on(&operator, "operator", change.clone());
            let early = manager
                .early()
                .word_for(&asked(), Again::Never, NOW)
                .expect_err("an operator has no word for it");
            let saved = manager
                .submit(asked(), NOW)
                .expect_err("an operator does not save it");
            assert_eq!(format!("{early:?}"), format!("{saved:?}"), "{case}");
            assert_eq!(early.to_string(), saved.to_string(), "{case}");
            assert_eq!(missing(&manager, asked()), first, "{case}, {word:?}");
        }
        let bare = on(&admin(Word::Role), "admin", change);
        assert_eq!(missing(&manager, bare), strongest, "{case}, an admin");
    }
}

/// The rule gets narrower between the early look and the save, so the change is a wider one by then. The save
/// refuses the proof that was enough before. Break: the save takes the word of the early look.
#[test]
fn a_word_that_got_narrower_after_the_early_look_is_asked_again() {
    let (_dir, manager, _) = from_old_to_new(90, 90);
    let text = format!("{}# another note\n", days(90));
    let change = on(&admin(Word::Proof), "note", replace(FILE, &text));
    let early = manager
        .early()
        .word_for(&change, Again::Never, NOW)
        .unwrap();
    assert_eq!(early, Word::Proof);
    submit(&manager, "narrower", replace(FILE, &days(30)));
    assert_eq!(missing(&manager, change), PHONE);
    assert_eq!(days_now(&manager), 30);
}

/// A repeat with no proof gets the answer of the first try, whatever the setting is now. A person who lost the
/// role gets a refusal, and so does an operator who asks for such an answer. An id that the ledger does not hold
/// gives nothing. Nothing is applied. Breaks: the proof is asked; the role is not asked with it.
#[test]
fn a_repeat_with_no_proof_gets_the_first_answer() {
    let (_dir, manager, to) = from_old_to_new(30, 90);
    let set_60 = || set_key(FILE, "outside_login_days", "60");
    let wide = admin(Word::ProofByPhone);
    let first = passes(&manager, on(&wide, "set", set_60()));
    let second = passes(&manager, on(&wide, "back", Payload::Rollback { to }));
    submit(&manager, "narrower", replace(FILE, &days(30)));
    let before = state_of(&manager);
    for (name, payload, revision) in [
        ("set", set_60(), first),
        ("back", Payload::Rollback { to }, second),
    ] {
        let bare = on(&admin(Word::Role), name, payload.clone());
        assert!(manager.repeat_of(&bare).is_err(), "{name}");
        match manager.early().stored_for(&bare).unwrap() {
            Some(CommandError::AlreadyApplied(applied)) => {
                assert_eq!(applied.revision, revision, "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
        for lost in [
            role(Role::Operator),
            proved(Role::Operator),
            role(Role::Viewer),
        ] {
            let asked = manager
                .early()
                .stored_for(&on(&lost, name, payload.clone()));
            assert!(
                matches!(asked, Err(CommandError::NotAllowed { .. })),
                "{name}: {asked:?}"
            );
        }
        let fresh = on(&admin(Word::Role), "fresh", payload);
        assert!(
            manager.early().stored_for(&fresh).unwrap().is_none(),
            "{name}"
        );
    }
    assert_eq!(state_of(&manager), before);
}

/// An operator who repeats an ordinary change gets its answer, as from every other way. Break: each caller of a
/// stored answer has to be an admin.
#[test]
fn an_operator_repeats_an_ordinary_change() {
    let (_dir, manager, _) = from_old_to_new(30, 90);
    let change = || {
        on(
            &role(Role::Operator),
            "edit",
            replace("server.toml", "max_retries = 8\n"),
        )
    };
    let landed = passes(&manager, change());
    match manager.early().stored_for(&change()).unwrap() {
        Some(CommandError::AlreadyApplied(applied)) => assert_eq!(applied.revision, landed),
        other => panic!("{other:?}"),
    }
    let viewer = on(&role(Role::Viewer), "edit", change().payload);
    assert!(manager.early().stored_for(&viewer).is_err());
}

/// An edit by hand and a restore of the files widen the setting with no word of a person. Break: the need is
/// asked of each word.
#[test]
fn a_hand_edit_widens_the_setting_with_no_proof() {
    let (_dir, manager, _) = from_old_to_new(30, 90);
    let by_hand = |days_text: String| Command {
        origin: ChangeOrigin::Filesystem,
        ..on(&Authority::Server, "hand", replace(FILE, &days_text))
    };
    passes(&manager, by_hand(days(90)));
    assert_eq!(days_now(&manager), 90);
}

/// No setting of this build has such words, so no change of this build asks for a code of the phone. Break: a
/// row in the table with no plan for its page.
#[test]
fn no_setting_of_this_build_asks_for_the_phone_yet() {
    assert!(crate::command::touched::wider::WIDER.is_empty());
    let (_dir, manager, _) = served();
    passes(
        &manager,
        on(&admin(Word::Proof), "more", replace(FILE, &days(90))),
    );
}
