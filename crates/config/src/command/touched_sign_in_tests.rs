//! Who changes `sign-in.toml` and `console_url`, through the real applier, with each fault that hides what
//! runs.

use std::sync::Arc;

use settings::live::Live;

use super::*;

const FILE: &str = "sign-in.toml";
const DAYS: &str = "outside_login_days = 7\n";
const URL: &str = "console_url = \"https://dns.example.com\"\n";
const PROVEN: Touched = Touched::AdminOnly { proof: true };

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
        proved: true,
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
    let (current, next, rows, _) = state_of(&manager);
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(NOW).unwrap();
    let after = state_of(&manager);
    assert_eq!((after.0, after.1, after.2), (current, next, rows));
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
    let tries = [
        set_key(FILE, "outside_login_days", &format!("\"{PASTED}\"")),
        set_key(FILE, PASTED, "1"),
        replace(FILE, &format!("{PASTED} = 1\n")),
        replace(FILE, &format!("[oidc]\nissuer = \"http://{PASTED}\"\n")),
        replace(FILE, &format!("= {PASTED}\n")),
        Payload::Batch(vec![
            replace("server.toml", "max_retries = 5\n"),
            set_key(FILE, "oidc.client_id", &format!("\"{PASTED}\"")),
        ]),
    ];
    let before = published(&manager);
    for (at, payload) in tries.into_iter().enumerate() {
        let name = format!("try-{at}");
        let refused = manager.submit(on(&proved(Role::Admin), &name, payload), NOW);
        let error = refused.expect_err("a refused file");
        assert!(!format!("{error} {error:?}").contains(PASTED), "{error:?}");
    }
    let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap();
    assert!(rows.len() > 6, "each try has its row: {}", rows.len());
    assert!(!format!("{rows:?}").contains(PASTED), "{rows:?}");
    assert_eq!(published(&manager), before);
}

/// The walk of the config root takes an edit by hand as the start does, and a file that does not pass is
/// refused with the running revision kept. A restart then serves what ran. Breaks: read the config root in
/// place of the revision; a refused edit that is published.
#[test]
fn an_edit_by_hand_passes_the_same_check() {
    let (dir, manager, _) = served();
    let file = manager.roots.config.path.join(FILE);
    let edit = |name: &str, text: &str| {
        std::fs::write(&file, text).unwrap();
        let command = Command {
            origin: ChangeOrigin::Filesystem,
            authority: Authority::Server,
            ..command(name, replace(FILE, text))
        };
        manager.submit(command, NOW).map(|made| made.revision)
    };
    let landed = edit("hand-1", "outside_login_days = 11\n").unwrap();
    assert_eq!(published(&manager).0, 11);
    edit("hand-2", "outside_login_days = 0.5\n").unwrap_err();
    assert_eq!(published(&manager).0, 11);
    assert_eq!(manager.generations.current().unwrap(), Some(landed));
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(NOW).unwrap();
    let held = manager.snapshot_of(landed).unwrap();
    assert_eq!(held.sign_in.settings().outside_login_days(), 11);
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

/// A revision of an older build can hold the file beside another spelling of its name. A rollback to it is
/// refused for everybody, and a read of what runs takes it, so a server that runs it starts. The sets are
/// built here, because a volume that folds case holds one file for the two names. Breaks: leave the pair to
/// the check of the new names, which no rollback meets; refuse the pair that runs.
#[test]
fn two_spellings_are_refused_except_in_what_runs() {
    use settings::cross_file::Judged;
    let (_dir, manager, _) = served();
    let running = manager.generations.current().unwrap().unwrap();
    let judge = |files: &FileSet, judged| {
        crate::command::validate(files, &manager.roots, running, judged, &manager.rows())
            .map(drop)
            .map_err(|error| error.to_string())
    };
    for beside in [
        "Sign-In.toml",
        "\u{17f}ign-in.toml",
        "SIGN-IN.TOML/notes.md",
    ] {
        let mut files = manager.files_of(running).unwrap();
        judge(&files, Judged::New).unwrap();
        let bytes = (DAYS.as_bytes().to_vec(), Scope::Shared);
        files.insert(PathBuf::from(beside), bytes);
        let refused = judge(&files, Judged::New).unwrap_err();
        assert!(refused.contains("another spelling"), "{refused}");
        judge(&files, Judged::Running).unwrap();
        // The other spelling alone is a file that nobody reads.
        files.remove(Path::new(FILE));
        judge(&files, Judged::New).unwrap();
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
