//! Restores that would replace the only password that opens the PKCS #12 file of the restored
//! revision: what they refuse, what they ask for, and what they leave, through the real backup and
//! the real restore. A is the password of the archive and B the password here. `p256.p12` opens
//! with `secret`, `p256-other.p12` with `other`, and `p256-empty.p12` with the empty password.

use std::cell::Cell;
use std::os::unix::fs::PermissionsExt as _;
use std::rc::Rc;

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::hooks::{BEFORE_THE_PRUNE_LOCK, set};
use crate::cli::restore::{RESTORE_RUNS_AT, RESTORE_STOPS_AT, restore_checking};
use crate::cli::restore_pkcs12::Pkcs12Password;
use front::certificates::testing::fixture;
use front::secrets::{Files, Outcome};
use tadoru_core::{NodeSecret, Secret};

/// The path of the password in a state root.
const P: &str = "secrets/node/tls_pkcs12_password";

/// A node whose running revision names a PKCS #12 file, and an archive of it with a passphrase.
struct Node {
    _dir: tempfile::TempDir,
    base: PathBuf,
    roots: Roots,
    archive: PathBuf,
    passphrase: PathBuf,
}

/// An adopted node whose revision names the file that `file` gives below the folder of the test,
/// with the password `archived` set where it is some, backed up with a passphrase. `before` runs on
/// the node before the backup.
fn node_with(
    file: impl FnOnce(&Path, &Roots) -> PathBuf,
    archived: Option<&str>,
    before: impl FnOnce(&Roots),
) -> Node {
    let (dir, roots) = adopted();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let file = file(&base, &roots);
    named(&roots, &file);
    if let Some(value) = archived {
        put(&roots, value);
    }
    before(&roots);
    let passphrase = base.join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    let archive = base.join("backup.tar.gz");
    backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    Node {
        _dir: dir,
        base,
        roots,
        archive,
        passphrase,
    }
}

/// A revision that names `file` as the PKCS #12 file of the node.
fn named(roots: &Roots, file: &Path) {
    let manager = ConfigManager::open(roots).unwrap();
    let command = config::Command {
        id: config::CommandId::new("pkcs12").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from("node.toml"),
            content: format!("tls_pkcs12_file = '{}'\n", file.display()),
        },
    };
    manager.submit(command, UnixSeconds::new(150)).unwrap();
}

/// The password here set to `value`, as the secret task writes it.
fn put(roots: &Roots, value: &str) {
    let written = Files::new(roots.state.path.clone()).write(
        NodeSecret::TlsPkcs12Password,
        &Secret::new(value.to_owned()),
    );
    assert!(
        matches!(written, Outcome::Committed { synced: Ok(()), .. }),
        "{written:?}"
    );
}

/// The password here, as its file holds it.
fn here(roots: &Roots) -> Option<String> {
    std::fs::read_to_string(roots.state.path.join(P)).ok()
}

/// The file `name` of the fixtures at `path`, at mode 0600.
fn bundle(path: &Path, name: &str) -> PathBuf {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, fixture(name)).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path.to_path_buf()
}

/// A run of the restore of `node`, with the passphrase where `passphrase` says so, and its report.
fn run_with(
    node: &Node,
    passphrase: bool,
    yes: bool,
    flag: Pkcs12Password,
) -> (Result<(), String>, String) {
    let mut report = Vec::new();
    let ran = restore_checking(
        &node.roots,
        &node.archive,
        passphrase.then_some(node.passphrase.as_path()),
        yes,
        "0.1.0",
        (
            state::backup::WithoutMac::Refuse,
            state::backup::names::Leave::Refuse,
            flag,
        ),
        &mut report,
    );
    (ran, String::from_utf8(report).unwrap())
}

fn run(node: &Node, yes: bool, flag: Pkcs12Password) -> (Result<(), String>, String) {
    run_with(node, true, yes, flag)
}

fn marked(node: &Node) -> bool {
    state::backup::unfinished(&node.roots.state.path)
}

/// The case of most tests: A = `old`, F = `p256.p12` outside the roots, and B = `secret`, the only
/// password that opens F.
fn only_here_opens() -> Node {
    let node = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256.p12"),
        Some("old"),
        |_| {},
    );
    put(&node.roots, "secret");
    node
}

/// A run with `--yes` and no flag refuses at the check early in the run, before it waits for the
/// lock of the prune: the hook there never runs. No mark stands, and the password here keeps its
/// bytes. The words name F, the password here and the flag. Break: let the early check always
/// pass, and the check before the mark refuses after the hook.
#[test]
fn a_restore_that_replaces_the_only_password_that_opens_the_file_is_refused_early() {
    let node = only_here_opens();
    let reached = Rc::new(Cell::new(false));
    let told = Rc::clone(&reached);
    set(&BEFORE_THE_PRUNE_LOCK, move || told.set(true));
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    let file = node.base.join("x/server.p12");
    assert!(
        refused.starts_with(&format!(
            "this restore is refused: the restored revision names the PKCS #12 file {}, and the \
             password here, {}, is the only one that opens it",
            file.display(),
            node.roots.state.path.join(P).display()
        )) && refused.contains("Nothing was replaced.")
            && refused.contains("--replace-pkcs12-password"),
        "{refused}"
    );
    assert!(!reached.get(), "the run waited for the prune first");
    assert!(!marked(&node));
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
}

/// With the flag, the same run finishes, puts the password of the archive in place, and says what
/// it replaced and what to do if the start stops. Stopped right after its mark, the report already
/// holds that line, so the line comes before the mark. Break: ignore the flag in the check before
/// the mark.
#[test]
fn the_flag_replaces_the_password_and_says_so_before_the_mark() {
    let node = only_here_opens();
    RESTORE_STOPS_AT.with(|stop| stop.set(Some("after the mark")));
    let (ran, report) = run(&node, true, Pkcs12Password::ReplaceAndRepair);
    RESTORE_STOPS_AT.with(|stop| stop.set(None));
    assert_eq!(
        ran.unwrap_err(),
        "a test stopped the restore after the mark"
    );
    assert!(marked(&node));
    assert!(
        report
            .contains("as --replace-pkcs12-password asks, the restore replaces the password here"),
        "{report}"
    );
    let (ran, report) = run(&node, true, Pkcs12Password::ReplaceAndRepair);
    ran.unwrap();
    assert!(report.contains("put your saved copy of"), "{report}");
    assert_eq!(here(&node.roots).as_deref(), Some("old"));
    assert!(!marked(&node));
}

/// The preview of the same case says what `--yes` refuses, and changes nothing: the password and
/// F keep their bytes, and no mark stands. Break: run the check only with `--yes`.
#[test]
fn the_preview_says_what_a_run_refuses() {
    let node = only_here_opens();
    let (ran, report) = run(&node, false, Pkcs12Password::Keep);
    ran.unwrap();
    assert!(
        report.contains(
            "with --yes, this restore is refused: the restored revision names the PKCS #12 file"
        ) && !report.contains("Run it again with --yes"),
        "{report}"
    );
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
    assert!(!marked(&node));
}

/// Where the password of the archive opens F, the run finishes with no word of PKCS #12, also
/// where the password here is another. Break: read the staged password as a start reads a file of
/// its mode now, so it does not read, and the run asks.
#[test]
fn a_restore_whose_password_opens_the_file_says_nothing() {
    let node = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256.p12"),
        Some("secret"),
        |_| {},
    );
    put(&node.roots, "other");
    let (ran, report) = run(&node, true, Pkcs12Password::Keep);
    ran.unwrap();
    assert!(!report.contains("PKCS #12"), "{report}");
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
}

/// Without the passphrase the secrets stay, so the password here stays and nothing is said.
/// Break: take a sealed entry as placed.
#[test]
fn a_restore_without_the_passphrase_leaves_the_password() {
    let node = only_here_opens();
    let (ran, report) = run_with(&node, false, true, Pkcs12Password::Keep);
    ran.unwrap();
    assert!(!report.contains("PKCS #12"), "{report}");
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
}

/// An archive that carries another secret and no password deletes the password here: where only
/// that password opens F, the run is refused. Break: take a removed password as one that stays.
#[test]
fn a_restore_that_deletes_the_only_password_that_opens_the_file_is_refused() {
    let node = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256.p12"),
        None,
        |roots| {
            let written = Files::new(roots.state.path.clone()).write(
                NodeSecret::OutboundProxyPassword,
                &Secret::new(String::from("proxy")),
            );
            assert!(matches!(written, Outcome::Committed { .. }));
        },
    );
    put(&node.roots, "secret");
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    assert!(ran.unwrap_err().starts_with("this restore is refused:"));
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
}

/// Where no password is set here, a missing file gives a line alone: on a fresh machine with no F,
/// the line says to put the file there. Where only the empty password opens F, the password that
/// the restore leaves is proven not to open it, so the run is refused, and with
/// `--restore-needs-pkcs12-password` it goes on and says to clear the password after the restore.
/// Breaks: ask for consent on a missing file; take that mismatch as a line.
#[test]
fn with_no_password_here_a_missing_file_gives_a_line_and_a_mismatch_needs_the_flag() {
    let node = node_with(|base, _| base.join("x/server.p12"), Some("secret"), |_| {});
    let fresh = tempfile::tempdir().unwrap();
    let elsewhere = |name: &str| Decided {
        path: fresh.path().join(name),
        source: Source::Flag,
    };
    let new_machine = Node {
        _dir: tempfile::tempdir().unwrap(),
        base: node.base.clone(),
        roots: Roots {
            config: elsewhere("config"),
            state: elsewhere("state"),
            runtime: elsewhere("run"),
        },
        archive: node.archive.clone(),
        passphrase: node.passphrase.clone(),
    };
    let (ran, report) = run(&new_machine, true, Pkcs12Password::Keep);
    ran.unwrap();
    assert!(
        report.contains("no file is at the PKCS #12 file") && report.contains("put the file there"),
        "{report}"
    );

    let empty = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256-empty.p12"),
        Some("secret"),
        |_| {},
    );
    std::fs::remove_file(empty.roots.state.path.join(P)).unwrap();
    let (ran, _) = run(&empty, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("--restore-needs-pkcs12-password")
            && refused.contains("only the empty password opens the PKCS #12 file"),
        "{refused}"
    );
    let (ran, report) = run(&empty, true, Pkcs12Password::Repair);
    ran.unwrap();
    assert!(
        report.contains("only the empty password opens the PKCS #12 file")
            && report.contains("tadoru secret clear tls_pkcs12_password"),
        "{report}"
    );
}

/// `secrets/node` at mode 02700 now: the placement leaves the set-group bit, so the start refuses
/// the directory, and what the restore leaves of the password cannot be told, with that reason.
/// The password here does not read either. The run asks, and with `--replace-pkcs12-password`
/// alone it finishes: nothing proves that the password that the restore leaves does not open the
/// file, so no line asks for repair. It skips where the volume drops the bit. Breaks: judge the
/// directory by `found & 0o777`, and the run finishes with no word; count a consent as a proven
/// mismatch.
#[test]
fn directories_of_the_secrets_that_a_start_refuses_ask_with_their_reason() {
    let node = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256-other.p12"),
        Some("secret"),
        |_| {},
    );
    put(&node.roots, "other");
    let directory = node.roots.state.path.join("secrets/node");
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o2700)).unwrap();
    if std::fs::metadata(&directory).unwrap().permissions().mode() & 0o7777 != 0o2700 {
        eprintln!("skipped: the volume drops the set-group bit of a directory");
        return;
    }
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let asked = ran.unwrap_err();
    assert!(
        asked.starts_with("this restore asks for --replace-pkcs12-password:")
            && asked.contains(
                "what the restore leaves of the password cannot be told (the directories of the \
                 secrets, as the restore leaves them, fail a start: the mode of a directory of \
                 the secrets is not 0700)"
            ),
        "{asked}"
    );
    let (ran, report) = run(&node, true, Pkcs12Password::Replace);
    ran.unwrap();
    assert!(
        !report.contains("--restore-needs-pkcs12-password"),
        "{report}"
    );
}

/// F in the state root, in a directory that the archive carries: the file of the archive is what
/// the next start reads. Where the password of the archive opens it, nothing is said. Where only
/// the password here opens it, the run is refused, also through a link outside the roots. Breaks:
/// judge the file here in place of the file of the archive; walk F with no link followed.
#[test]
fn a_file_in_the_state_root_is_judged_as_the_archive_leaves_it() {
    let opens = node_with(
        |_, roots| bundle(&roots.state.path.join("pki/server.p12"), "p256.p12"),
        Some("secret"),
        |_| {},
    );
    bundle(
        &opens.roots.state.path.join("pki/server.p12"),
        "p256-other.p12",
    );
    put(&opens.roots, "other");
    let (ran, report) = run(&opens, true, Pkcs12Password::Keep);
    ran.unwrap();
    assert!(!report.contains("PKCS #12"), "{report}");

    for through_a_link in [false, true] {
        let refuses = node_with(
            |base, roots| {
                let file = bundle(&roots.state.path.join("pki/server.p12"), "p256-other.p12");
                match through_a_link {
                    false => file,
                    true => {
                        std::fs::create_dir_all(base.join("x")).unwrap();
                        std::os::unix::fs::symlink(&file, base.join("x/server.p12")).unwrap();
                        base.join("x/server.p12")
                    }
                }
            },
            Some("secret"),
            |_| {},
        );
        bundle(&refuses.roots.state.path.join("pki/server.p12"), "p256.p12");
        put(&refuses.roots, "other");
        let (ran, _) = run(&refuses, true, Pkcs12Password::Keep);
        let refused = ran.unwrap_err();
        assert!(
            refused.starts_with("this restore is refused:")
                && refused.contains("the file of the archive, which the restore puts there"),
            "{through_a_link}: {refused}"
        );
    }
}

/// F in a directory of the state root that the archive does not own stays. On a volume that takes
/// two Unicode forms of one name for one name, as the seam says for the state root, a name outside
/// ASCII cannot be told, and the run asks with that reason. On a volume that tells them apart, F
/// stays, only the password here opens it, and the run is refused. Break: drop the rule of the
/// normal forms, and the first run is refused too.
#[test]
fn a_name_outside_ascii_on_a_volume_that_folds_normal_forms_asks() {
    for folds in [true, false] {
        let node = node_with(
            |_, roots| {
                bundle(&roots.state.path.join("pki/x.crt"), "p256.crt");
                roots.state.path.join("zones/cafe\u{301}.p12")
            },
            Some("secret"),
            |_| {},
        );
        bundle(
            &node.roots.state.path.join("zones/cafe\u{301}.p12"),
            "p256-other.p12",
        );
        put(&node.roots, "other");
        for answer in [[false, false], [folds, false]] {
            state::backup::set_setup_for_tests(Ok(state::backup::Setup::for_tests(answer)));
        }
        let (ran, _) = run(&node, true, Pkcs12Password::Keep);
        let said = ran.unwrap_err();
        match folds {
            true => assert!(
                said.starts_with("this restore asks for --replace-pkcs12-password:")
                    && said.contains("can take a name outside ASCII for another"),
                "{said}"
            ),
            false => assert!(said.starts_with("this restore is refused:"), "{said}"),
        }
    }
}

/// A file in the state root that the sweep deletes, which the password here opens: the run asks,
/// and says to save the file and the password. With the flag it finishes, and F is gone. Break:
/// take a deletion as a line.
#[test]
fn a_restore_that_deletes_the_file_that_the_password_here_opens_asks() {
    let node = node_with(
        |_, roots| {
            bundle(&roots.state.path.join("pki/ca.crt"), "ca.crt");
            roots.state.path.join("pki/server.p12")
        },
        Some("secret"),
        |_| {},
    );
    bundle(
        &node.roots.state.path.join("pki/server.p12"),
        "p256-other.p12",
    );
    put(&node.roots, "other");
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let asked = ran.unwrap_err();
    assert!(
        asked.starts_with("this restore asks for --replace-pkcs12-password:")
            && asked.contains("deletes the PKCS #12 file")
            && asked.contains("save both the file and the password here"),
        "{asked}"
    );
    let (ran, report) = run(&node, true, Pkcs12Password::Replace);
    ran.unwrap();
    assert!(
        !report.contains("--restore-needs-pkcs12-password"),
        "{report}"
    );
    assert!(!node.roots.state.path.join("pki/server.p12").exists());
}

/// F in the config root, which the restored generation lacks and only the password here opens: the
/// file here stays where the projection stops before it, so the run is refused, and the words then
/// say that the projection can delete it. Break: rank a consent above a refusal.
#[test]
fn a_file_of_the_config_root_that_only_the_password_here_opens_is_refused() {
    let node = node_with(
        |_, roots| roots.config.path.join("x.p12"),
        Some("secret"),
        |_| {},
    );
    bundle(&node.roots.config.path.join("x.p12"), "p256-other.p12");
    put(&node.roots, "other");
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    let first = refused.find("the projection of the restored configuration can stop");
    let then = refused.find("can delete the PKCS #12 file");
    assert!(
        refused.starts_with("this restore is refused:") && first.is_some() && first < then,
        "{refused}"
    );
}

/// The check before the mark reads F again under the prune. A file put at F after the early check,
/// which only the password here opens, refuses the run before its mark: the password here keeps
/// its bytes. Break: decide by the early check alone.
#[test]
fn a_file_that_changes_after_the_early_check_is_refused_before_the_mark() {
    let node = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256.p12"),
        Some("secret"),
        |_| {},
    );
    put(&node.roots, "other");
    let file = node.base.join("x/server.p12");
    RESTORE_RUNS_AT.with(|runs| {
        *runs.borrow_mut() = Some((
            "after the preflight",
            Box::new(move || {
                bundle(&file, "p256-other.p12");
            }),
        ));
    });
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    RESTORE_RUNS_AT.with(|runs| *runs.borrow_mut() = None);
    let refused = ran.unwrap_err();
    assert!(refused.starts_with("this restore is refused:"), "{refused}");
    assert!(!marked(&node));
    assert_eq!(here(&node.roots).as_deref(), Some("other"));
}

/// No value of a password reaches the words, the report, or a file of the roots other than the
/// password file: two canary values in a refusal, a preview and a run with the flag. Break: put
/// the value in the words of a refusal.
#[test]
fn no_password_reaches_the_words_or_another_file() {
    let (a, b) = ("canary-a-7f3e9b21d4c6", "canary-b-0a58c2e6f913");
    let node = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256-canary-b.p12"),
        Some(a),
        |_| {},
    );
    put(&node.roots, b);
    let mut said = Vec::new();
    for (yes, flag) in [
        (true, Pkcs12Password::Keep),
        (false, Pkcs12Password::Keep),
        (true, Pkcs12Password::ReplaceAndRepair),
    ] {
        let (ran, report) = run(&node, yes, flag);
        said.push(format!("{ran:?}\n{report}"));
    }
    assert!(said[0].contains("this restore is refused"), "{}", said[0]);
    for text in &said {
        assert!(!text.contains(a) && !text.contains(b), "{text}");
    }
    assert_eq!(here(&node.roots).as_deref(), Some(a));
    let password = node.roots.state.path.join(P);
    let mut waiting = vec![
        node.roots.state.path.clone(),
        node.roots.config.path.clone(),
    ];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            let found = std::fs::symlink_metadata(&path).unwrap();
            if found.is_dir() {
                waiting.push(path);
            } else if found.is_file() && path != password {
                let bytes = std::fs::read(&path).unwrap();
                for value in [a, b] {
                    assert!(
                        !bytes
                            .windows(value.len())
                            .any(|window| window == value.as_bytes()),
                        "{path:?}"
                    );
                }
            }
        }
    }
}

/// A report whose flush fails after the line of the flag ends the run before its mark: the
/// password here keeps its bytes. Break: write the line after the mark.
#[test]
fn a_report_that_fails_after_the_line_of_the_flag_leaves_no_mark() {
    struct Failing(Vec<u8>);
    impl std::io::Write for Failing {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            let text = String::from_utf8_lossy(&self.0);
            match text.contains("as --replace-pkcs12-password asks") {
                true => Err(std::io::Error::other("a full disk")),
                false => Ok(()),
            }
        }
    }
    let node = only_here_opens();
    let mut report = Failing(Vec::new());
    let ran = restore_checking(
        &node.roots,
        &node.archive,
        Some(&node.passphrase),
        true,
        "0.1.0",
        (
            state::backup::WithoutMac::Refuse,
            state::backup::names::Leave::Refuse,
            Pkcs12Password::ReplaceAndRepair,
        ),
        &mut report,
    );
    let failed = ran.unwrap_err();
    assert!(
        failed.starts_with("the report failed: a full disk"),
        "{failed}"
    );
    assert!(!marked(&node));
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
}

/// The four calls of the setup check refuse in turn, each with the sentence of the supported
/// setup. At the call by path and the call after the claim, the run changes nothing of the state
/// root: no staging folder, no kept list, no mark. The call under the prune, before the
/// publication, and the call before the mark end in "Nothing was replaced.", with no mark. Breaks:
/// drop the call under the prune, and the third run finishes; call the check after the staging.
#[test]
fn each_call_of_the_setup_check_refuses_before_any_change() {
    let refusal = || {
        Err(state::backup::Unsupported::FoldsCase {
            root: state::backup::Root::State,
            path: PathBuf::from("/srv/state"),
        })
    };
    let ok = || Ok(state::backup::Setup::for_tests([false, false]));
    for call in 0..4 {
        let node = node_with(
            |base, _| bundle(&base.join("x/server.p12"), "p256.p12"),
            Some("secret"),
            |_| {},
        );
        for at in 0..=call {
            state::backup::set_setup_for_tests(match at == call {
                true => refusal(),
                false => ok(),
            });
        }
        let (ran, _) = run(&node, true, Pkcs12Password::Keep);
        let refused = ran.unwrap_err();
        let end = match call {
            0 => "Nothing was changed.",
            1 => crate::cli::restore_lines::ROOTS_STAY,
            _ => "Nothing was replaced.",
        };
        assert!(
            refused.starts_with("this restore is refused: the volume of the state root")
                && refused.contains("A restore supports this setup:")
                && refused.ends_with(end),
            "call {call}: {refused}"
        );
        assert!(!marked(&node), "call {call}");
        if call < 2 {
            let staged = std::fs::read_dir(&node.roots.state.path)
                .unwrap()
                .any(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with(state::backup::staging::RESTORE_PREFIX)
                });
            assert!(!staged, "call {call}: a staging folder");
            assert!(
                !state::backup::kept_list::path(&node.roots.state.path).exists(),
                "call {call}: a kept list"
            );
        }
        assert_eq!(here(&node.roots).as_deref(), Some("secret"), "call {call}");
    }
}

/// The call under the prune runs on the way that only finishes a publication of the same
/// selection, which builds nothing: a run cut right after the marker of its publication, run again
/// with a refusal of that call, refuses and leaves the marker and the mark with their bytes. Its
/// words say that the mark stays, in place of "Nothing was replaced.". Breaks: drop the call under
/// the prune, and the run again finishes; end a refusal under a mark with "Nothing was replaced.".
#[test]
fn the_setup_is_checked_again_before_a_publication_of_the_same_selection() {
    let node = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256.p12"),
        Some("secret"),
        |_| {},
    );
    state::publish::stop_after_the_marker();
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    assert!(ran.is_err());
    let marker = node.roots.state.path.join(state::publish::MARKER);
    let mark = state::backup::unfinished_path(&node.roots.state.path);
    let bytes = |path: &Path| std::fs::read(path).unwrap();
    let (marker_before, mark_before) = (bytes(&marker), bytes(&mark));
    for answer in [Ok(()), Ok(()), Err(())] {
        state::backup::set_setup_for_tests(match answer {
            Ok(()) => Ok(state::backup::Setup::for_tests([false, false])),
            Err(()) => Err(state::backup::Unsupported::Moved {
                root: state::backup::Root::State,
                path: node.roots.state.path.clone(),
            }),
        });
    }
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused: the state root")
            && refused.ends_with(crate::cli::restore_lines::MARK_STAYS)
            && !refused.contains("Nothing was replaced"),
        "{refused}"
    );
    assert_eq!(bytes(&marker), marker_before);
    assert_eq!(bytes(&mark), mark_before);
}

/// The call before the mark, in a run again over the mark of a run cut right after it, refuses with
/// the words that the mark stays, and the mark keeps its bytes. Break: end a refusal under a mark
/// with "Nothing was replaced.".
#[test]
fn a_refusal_of_the_setup_before_the_mark_of_a_run_again_says_the_mark_stays() {
    let node = node_with(
        |base, _| bundle(&base.join("x/server.p12"), "p256.p12"),
        Some("secret"),
        |_| {},
    );
    crate::cli::restore::RESTORE_STOPS_AT.with(|stop| stop.set(Some("after the mark")));
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    crate::cli::restore::RESTORE_STOPS_AT.with(|stop| stop.set(None));
    assert_eq!(
        ran.unwrap_err(),
        "a test stopped the restore after the mark"
    );
    let mark = state::backup::unfinished_path(&node.roots.state.path);
    let before = std::fs::read(&mark).unwrap();
    for at in 0..4 {
        state::backup::set_setup_for_tests(match at {
            3 => Err(state::backup::Unsupported::Moved {
                root: state::backup::Root::State,
                path: node.roots.state.path.clone(),
            }),
            _ => Ok(state::backup::Setup::for_tests([false, false])),
        });
    }
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused: the state root")
            && refused.ends_with(crate::cli::restore_lines::MARK_STAYS),
        "{refused}"
    );
    assert_eq!(std::fs::read(&mark).unwrap(), before);
}

/// A refusal at the call under the prune or at the call before the mark, in a first run of an
/// archive that carries the tree of the query log, takes away again the list of the redactions
/// that the run kept, and leaves no mark. Break: keep the list after a refusal before the mark.
#[test]
fn a_refusal_of_the_setup_under_the_prune_or_before_the_mark_leaves_no_kept_list() {
    for call in [2, 3] {
        let (dir, roots) = adopted();
        super::restore_tree::a_tree(&roots);
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
        let node = Node {
            _dir: dir,
            base: PathBuf::new(),
            roots,
            archive,
            passphrase: PathBuf::new(),
        };
        for at in 0..=call {
            state::backup::set_setup_for_tests(match at == call {
                true => Err(state::backup::Unsupported::Moved {
                    root: state::backup::Root::State,
                    path: node.roots.state.path.clone(),
                }),
                false => Ok(state::backup::Setup::for_tests([false, false])),
            });
        }
        let (ran, report) = run_with(&node, false, true, Pkcs12Password::Keep);
        let refused = ran.unwrap_err();
        assert!(
            refused.ends_with("Nothing was replaced."),
            "call {call}: {refused}"
        );
        assert!(report.contains("redactions"), "call {call}: {report}");
        assert!(!marked(&node), "call {call}");
        assert!(
            !state::backup::kept_list::path(&node.roots.state.path).exists(),
            "call {call}: the kept list stays"
        );
    }
}

/// The call by path comes before the restore makes a root, narrows its mode or makes a lock file:
/// after its refusal, the state root and the config root keep the mode 0755, and no lock file
/// stands. Break: call it after `config::make_roots`, and the modes narrow and the locks stand.
#[test]
fn the_check_by_path_refuses_before_the_roots_and_the_locks_are_made() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    for root in [&roots.state.path, &roots.config.path] {
        std::fs::create_dir_all(root).unwrap();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    state::backup::set_setup_for_tests(Err(state::backup::Unsupported::Overlap {
        state: roots.state.path.clone(),
        config: roots.config.path.clone(),
    }));
    let mut report = Vec::new();
    let archive = dir.path().join("backup.tar.gz");
    std::fs::write(&archive, b"no archive").unwrap();
    let refused = restore_checking(
        &roots,
        &archive,
        None,
        true,
        "0.1.0",
        (
            state::backup::WithoutMac::Refuse,
            state::backup::names::Leave::Refuse,
            Pkcs12Password::Keep,
        ),
        &mut report,
    )
    .unwrap_err();
    assert!(refused.ends_with("Nothing was changed."), "{refused}");
    for root in [&roots.state.path, &roots.config.path] {
        let mode = std::fs::metadata(root).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "{root:?}");
    }
    assert_eq!(std::fs::read_dir(&roots.state.path).unwrap().count(), 0);
}

/// The variable that tells a child of this test binary that it is the child, and names the file
/// that it writes once its test ran.
const CHILD: &str = "TADORU_PKCS12_CHILD_MARK";

/// Run `check` in a child of this test binary, the test `test` alone, in the working directory
/// `cwd`, and in a user and mount namespace of its own where `namespace` says so. Gives false where
/// this user makes no such namespace, and the test skips.
fn in_a_child(test: &str, cwd: &Path, namespace: bool, check: impl FnOnce()) -> bool {
    let unshare: &[&str] = match namespace {
        true => &["-Urm"],
        false => &[],
    };
    in_a_child_with(test, cwd, unshare, check)
}

/// [`in_a_child`], with the child run under `unshare` with the flags `unshare` where they are not
/// empty, such as `-Urmpf` for a process namespace of its own too, in which a procfs mounts.
pub(super) fn in_a_child_with(
    test: &str,
    cwd: &Path,
    unshare: &[&str],
    check: impl FnOnce(),
) -> bool {
    if let Some(mark) = std::env::var_os(CHILD) {
        check();
        std::fs::write(mark, "ran\n").unwrap();
        return true;
    }
    let mut child = match unshare.is_empty() {
        false => {
            let works = std::process::Command::new("unshare")
                .args(unshare)
                .arg("true")
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
            if !works {
                eprintln!("skipped: this user makes no namespace of its own with {unshare:?}");
                return false;
            }
            let mut child = std::process::Command::new("unshare");
            child.args(unshare).arg(std::env::current_exe().unwrap());
            child
        }
        true => std::process::Command::new(std::env::current_exe().unwrap()),
    };
    let marks = tempfile::tempdir().unwrap();
    let mark = marks.path().join("mark");
    let status = child
        .args(["--exact", test, "--test-threads", "1", "--quiet"])
        .current_dir(cwd)
        .env(CHILD, &mark)
        .status()
        .unwrap();
    assert!(status.success(), "the child in {cwd:?} said {status}");
    assert!(mark.exists(), "the child ran no test");
    true
}

/// F through `/proc/self/cwd` names a file that depends on the process that reads it: the restore
/// and the server can read two files. From a working directory whose `server.p12` opens with A,
/// and from one whose file opens with B alone, the run asks where B is set, and gives a line where
/// no password is set here. Break: drop the rule of `/proc`, and the run from the directory of A
/// finishes with no word.
#[test]
fn a_file_by_the_working_directory_asks_from_each_directory() {
    let test = "cli::tests::restore_pkcs12_paths::a_file_by_the_working_directory_asks_from_each_directory";
    let check = || {
        let node = node_with(
            |_, _| PathBuf::from("/proc/self/cwd/server.p12"),
            Some("secret"),
            |_| {},
        );
        put(&node.roots, "other");
        let (ran, _) = run(&node, true, Pkcs12Password::Keep);
        let asked = ran.unwrap_err();
        assert!(
            asked.starts_with("this restore asks for --replace-pkcs12-password:")
                && asked.contains("depends on the process that reads it"),
            "{asked}"
        );
        std::fs::remove_file(node.roots.state.path.join(P)).unwrap();
        let (ran, report) = run(&node, true, Pkcs12Password::Keep);
        ran.unwrap();
        assert!(
            report.contains("depends on the process that reads it"),
            "{report}"
        );
    };
    if std::env::var_os(CHILD).is_some() {
        in_a_child(test, Path::new("."), false, check);
        return;
    }
    for name in ["p256.p12", "p256-other.p12"] {
        let cwd = tempfile::tempdir().unwrap();
        bundle(&cwd.path().join("server.p12"), name);
        in_a_child(test, cwd.path(), false, check);
    }
}

/// A real mount below the state root refuses the run at the check by path, before a root is
/// narrowed or a lock file made: the state root holds only what it held, at its mode. It runs as
/// root of a user and mount namespace of its own, and skips where none can be made. Break: call
/// the check by path after `config::make_roots`, and the lock files stand.
#[test]
fn a_real_mount_below_the_state_root_refuses_before_any_change() {
    let test = "cli::tests::restore_pkcs12_paths::a_real_mount_below_the_state_root_refuses_before_any_change";
    in_a_child(test, Path::new("/"), true, || {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let pki = roots.state.path.join("pki");
        std::fs::create_dir_all(&pki).unwrap();
        std::fs::create_dir_all(&roots.config.path).unwrap();
        std::fs::set_permissions(&roots.state.path, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let mounted = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "none"])
            .arg(&pki)
            .status()
            .unwrap();
        assert!(mounted.success());
        let mut report = Vec::new();
        let archive = dir.path().join("backup.tar.gz");
        std::fs::write(&archive, b"no archive").unwrap();
        let refused = restore_checking(
            &roots,
            &archive,
            None,
            true,
            "0.1.0",
            (
                state::backup::WithoutMac::Refuse,
                state::backup::names::Leave::Refuse,
                Pkcs12Password::Keep,
            ),
            &mut report,
        )
        .unwrap_err();
        assert!(
            refused.contains("is a mount point under the state root")
                && refused.ends_with("Nothing was changed."),
            "{refused}"
        );
        let names: Vec<_> = std::fs::read_dir(&roots.state.path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["pki"]);
        let mode = std::fs::metadata(&roots.state.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        let _ = std::process::Command::new("umount").arg(&pki).status();
    });
}

/// Two roots that are not there, below two bind mounts of one directory, would be made as one
/// directory: the check by path refuses them before the restore makes either. It runs as root of a
/// user and mount namespace of its own, and skips where none can be made. Break: pass where neither
/// root stands, and the restore makes the directory before a later call refuses.
#[test]
fn two_missing_roots_below_two_binds_of_one_directory_refuse_before_any_change() {
    let test = "cli::tests::restore_pkcs12_paths::two_missing_roots_below_two_binds_of_one_directory_refuse_before_any_change";
    in_a_child(test, Path::new("/"), true, || {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        for name in ["shared", "a", "b"] {
            std::fs::create_dir(base.join(name)).unwrap();
        }
        for name in ["a", "b"] {
            let mounted = std::process::Command::new("mount")
                .arg("--bind")
                .arg(base.join("shared"))
                .arg(base.join(name))
                .status()
                .unwrap();
            assert!(mounted.success());
        }
        let decided = |path: PathBuf| Decided {
            path,
            source: Source::Flag,
        };
        let roots = Roots {
            state: decided(base.join("a/tadoru")),
            config: decided(base.join("b/tadoru")),
            runtime: decided(base.join("run")),
        };
        let mut report = Vec::new();
        let archive = base.join("backup.tar.gz");
        std::fs::write(&archive, b"no archive").unwrap();
        let refused = restore_checking(
            &roots,
            &archive,
            None,
            true,
            "0.1.0",
            (
                state::backup::WithoutMac::Refuse,
                state::backup::names::Leave::Refuse,
                Pkcs12Password::Keep,
            ),
            &mut report,
        )
        .unwrap_err();
        assert!(
            refused.contains("overlaps the state root")
                && refused.ends_with("Nothing was changed."),
            "{refused}"
        );
        assert!(!base.join("shared/tadoru").exists());
        for name in ["a", "b"] {
            let _ = std::process::Command::new("umount")
                .arg(base.join(name))
                .status();
        }
    });
}

/// A revision that adds `relative` to the config root, with the bytes of the fixture `name`.
fn carried(roots: &Roots, relative: &str, name: &str) {
    let manager = ConfigManager::open(roots).unwrap();
    let command = config::Command {
        id: config::CommandId::new(format!("carried-{}", relative.replace(['/', '.'], "-")))
            .unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::CreateBytes {
            path: PathBuf::from(relative),
            content: fixture(name),
        },
    };
    manager.submit(command, UnixSeconds::new(150)).unwrap();
}

/// F outside the roots at mode 0644, which a start refuses: with a password set here the run asks,
/// with the fault of the mode, and keeps the password. With no password here it gives a line and
/// finishes. Break: take a file that does not read as a start reads it as a line.
#[test]
fn a_file_that_a_start_refuses_asks_where_a_password_is_set_here() {
    let node = only_here_opens();
    let file = node.base.join("x/server.p12");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let asked = ran.unwrap_err();
    assert!(
        asked.starts_with("this restore asks for --replace-pkcs12-password:")
            && asked.contains(
                "does not read as a start reads it: its mode gives it to other users, or a write \
                 to its group (the file there now, which the restore leaves)"
            ),
        "{asked}"
    );
    assert!(!marked(&node));
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
    std::fs::remove_file(node.roots.state.path.join(P)).unwrap();
    let (ran, report) = run(&node, true, Pkcs12Password::Keep);
    ran.unwrap();
    assert!(
        report.contains("does not read as a start reads it: its mode gives it"),
        "{report}"
    );
}

/// F in a directory of the state root that the archive does not carry stays as it is: at mode
/// 0644 the run asks, and once its mode is 0600, only the password here opens it and the run is
/// refused, with the words of the file there now. Break: take the file of the archive at a path
/// that it does not carry.
#[test]
fn a_file_of_the_state_root_that_stays_is_judged_as_it_is() {
    let node = node_with(
        |_, roots| roots.state.path.join("own/server.p12"),
        Some("old"),
        |_| {},
    );
    put(&node.roots, "secret");
    let file = bundle(&node.roots.state.path.join("own/server.p12"), "p256.p12");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let asked = ran.unwrap_err();
    assert!(
        asked.starts_with("this restore asks for --replace-pkcs12-password:"),
        "{asked}"
    );
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused:")
            && refused.contains("the file there now, which the restore leaves"),
        "{refused}"
    );
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
}

/// The password here does not read, at mode 0644, and the password of the archive does not open
/// F: the run asks, with the fault of the password here, and keeps it. The password of the archive
/// was tried and refused, so `--replace-pkcs12-password` alone is refused before the mark, with
/// the words of a proven mismatch. With both flags it finishes. Breaks: take a password here that
/// does not read as one that is not set; leave the refused try out of the rank of a consent.
#[test]
fn a_password_here_that_does_not_read_asks() {
    let node = only_here_opens();
    let password = node.roots.state.path.join(P);
    std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let asked = ran.unwrap_err();
    assert!(
        asked.starts_with("this restore asks for --replace-pkcs12-password:")
            && asked.contains("the password here does not read"),
        "{asked}"
    );
    assert!(!marked(&node));
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
    let (ran, _) = run(&node, true, Pkcs12Password::Replace);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused:")
            && refused.contains("--restore-needs-pkcs12-password"),
        "{refused}"
    );
    assert!(!marked(&node));
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
    let (ran, _) = run(&node, true, Pkcs12Password::ReplaceAndRepair);
    ran.unwrap();
    assert_eq!(here(&node.roots).as_deref(), Some("old"));
}

/// F is a link outside the roots to `STATE/pki/server.p12`, which is not there now: the walk still
/// reaches the state root, and the file of the archive, which only the password here opens, is
/// what the next start reads. The run is refused, with the words of the file of the archive.
/// Break: take a link with no target as a missing file.
#[test]
fn a_link_with_no_target_into_the_state_root_is_judged_by_the_archive() {
    let node = node_with(
        |base, roots| {
            let file = bundle(&roots.state.path.join("pki/server.p12"), "p256-other.p12");
            std::fs::create_dir_all(base.join("x")).unwrap();
            std::os::unix::fs::symlink(&file, base.join("x/server.p12")).unwrap();
            base.join("x/server.p12")
        },
        Some("secret"),
        |_| {},
    );
    put(&node.roots, "other");
    std::fs::remove_file(node.roots.state.path.join("pki/server.p12")).unwrap();
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused:")
            && refused.contains("the file of the archive, which the restore puts there"),
        "{refused}"
    );
    assert_eq!(here(&node.roots).as_deref(), Some("other"));
}

/// A link inside a directory of the state root that the archive carries, `pki/cur` to `server.p12`
/// beside it, and a link on the way to F in the config root, cannot be told: the restore can
/// change both. With a password set here the run asks with that reason. Breaks: follow a link in
/// an owned directory; take a link in the config root as a directory.
#[test]
fn a_link_inside_a_root_asks() {
    let state = node_with(
        |_, roots| {
            bundle(&roots.state.path.join("pki/server.p12"), "p256.p12");
            roots.state.path.join("pki/cur")
        },
        Some("secret"),
        |_| {},
    );
    put(&state.roots, "other");
    std::os::unix::fs::symlink("server.p12", state.roots.state.path.join("pki/cur")).unwrap();
    let (ran, _) = run(&state, true, Pkcs12Password::Keep);
    let asked = ran.unwrap_err();
    assert!(
        asked.starts_with("this restore asks for --replace-pkcs12-password:")
            && asked.contains("a link, or an entry that is no file, stands on its way"),
        "{asked}"
    );

    let config = node_with(
        |_, roots| roots.config.path.join("certs/server.p12"),
        Some("secret"),
        |_| {},
    );
    put(&config.roots, "other");
    let real = bundle(&config.base.join("y/server.p12"), "p256-other.p12");
    std::os::unix::fs::symlink(
        real.parent().unwrap(),
        config.roots.config.path.join("certs"),
    )
    .unwrap();
    let (ran, _) = run(&config, true, Pkcs12Password::Keep);
    let asked = ran.unwrap_err();
    assert!(
        asked.starts_with("this restore asks for --replace-pkcs12-password:")
            && asked.contains("a link or `..` lies inside a root"),
        "{asked}"
    );
    assert_eq!(here(&config.roots).as_deref(), Some("other"));
}

/// The archive carries `pki/server.p12`, which the empty password opens, and no password, so the
/// sweep deletes the password here. Here a link stands at `pki/server.p12`, which the placement
/// refuses after the mark and the sweep: the staged file is not what the next start reads, so the
/// run asks, before its mark, and keeps the password here. Break: trust the staged file whatever
/// stands at its name now.
#[test]
fn a_link_at_the_name_of_a_placed_file_asks_before_the_mark() {
    let node = node_with(
        |_, roots| bundle(&roots.state.path.join("pki/server.p12"), "p256-empty.p12"),
        None,
        |roots| {
            let written = Files::new(roots.state.path.clone()).write(
                NodeSecret::OutboundProxyPassword,
                &Secret::new(String::from("proxy")),
            );
            assert!(matches!(written, Outcome::Committed { .. }));
        },
    );
    put(&node.roots, "other");
    let real = bundle(&node.base.join("y/server.p12"), "p256-other.p12");
    let at = node.roots.state.path.join("pki/server.p12");
    std::fs::remove_file(&at).unwrap();
    std::os::unix::fs::symlink(&real, &at).unwrap();
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let asked = ran.unwrap_err();
    assert!(
        asked.starts_with("this restore asks for --replace-pkcs12-password:")
            && asked.contains("a link, or an entry that is no file, stands on its way"),
        "{asked}"
    );
    assert!(!marked(&node));
    assert_eq!(here(&node.roots).as_deref(), Some("other"));
}

/// F in the config root, which the generation of the archive carries and which changed here since
/// the backup: the file here stays where the projection stops before it, and the projection
/// writes the file of the generation, at the mode of the file here. Each is judged. Where only the
/// password here opens the file here, the run is refused with the words of the config root. Where
/// only it opens the file of the generation, the run is refused with the words of the projection.
/// Breaks: drop the file here; drop the file of the generation.
#[test]
fn both_files_of_the_config_root_are_judged() {
    for (archived, now, words) in [
        (
            "p256.p12",
            "p256-other.p12",
            "the projection of the restored configuration can stop before it reaches",
        ),
        (
            "p256-other.p12",
            "p256.p12",
            "the file that the projection of the restored configuration writes there",
        ),
    ] {
        let node = node_with(
            |_, roots| roots.config.path.join("certs/server.p12"),
            Some("secret"),
            |roots| carried(roots, "certs/server.p12", archived),
        );
        put(&node.roots, "other");
        bundle(&node.roots.config.path.join("certs/server.p12"), now);
        let (ran, _) = run(&node, true, Pkcs12Password::Keep);
        let refused = ran.unwrap_err();
        assert!(
            refused.starts_with("this restore is refused:") && refused.contains(words),
            "{archived}: {refused}"
        );
        assert_eq!(here(&node.roots).as_deref(), Some("other"));
    }
}

/// F in the config root, which the generation carries and which is not here now: the projection
/// writes the file of the generation, which only the password here opens, so the run is refused.
/// Break: take a file that is not here now as missing, whatever the generation carries.
#[test]
fn a_file_of_the_generation_that_is_not_here_is_judged() {
    let node = node_with(
        |_, roots| roots.config.path.join("certs/server.p12"),
        Some("secret"),
        |roots| carried(roots, "certs/server.p12", "p256-other.p12"),
    );
    put(&node.roots, "other");
    std::fs::remove_file(node.roots.config.path.join("certs/server.p12")).unwrap();
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused:")
            && refused.contains(
                "the file that the projection of the restored configuration writes there"
            ),
        "{refused}"
    );
}

/// The case of the file here of [`both_files_of_the_config_root_are_judged`], run with the flag
/// where the projection stops before it reaches F: a directory of mode 000 stands at the name of
/// an earlier file of the generation. The line of the flag says that the projection can stop before
/// F, the run finishes, and F keeps the bytes of the file here, where with no such directory the
/// projection writes the file of the generation over it. Break: drop the file here, and
/// the run with the flag finishes with no line.
#[test]
fn a_projection_that_stops_before_the_file_leaves_the_file_here() {
    for stops in [true, false] {
        let node = node_with(
            |_, roots| roots.config.path.join("certs/server.p12"),
            Some("secret"),
            |roots| {
                carried(roots, "certs/a.p12", "p256.p12");
                carried(roots, "certs/server.p12", "p256.p12");
            },
        );
        put(&node.roots, "other");
        let file = bundle(
            &node.roots.config.path.join("certs/server.p12"),
            "p256-other.p12",
        );
        let earlier = node.roots.config.path.join("certs/a.p12");
        if stops {
            std::fs::remove_file(&earlier).unwrap();
            std::fs::create_dir(&earlier).unwrap();
            std::fs::set_permissions(&earlier, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let (ran, report) = run(&node, true, Pkcs12Password::ReplaceAndRepair);
        if stops {
            std::fs::set_permissions(&earlier, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(
            report.contains("as --replace-pkcs12-password asks")
                && report.contains("can stop before it reaches the PKCS #12 file"),
            "{ran:?}: {report}"
        );
        ran.unwrap();
        // Where the projection does not stop, it writes the file of the generation over F.
        let left = match stops {
            true => "p256-other.p12",
            false => "p256.p12",
        };
        assert_eq!(std::fs::read(&file).unwrap(), fixture(left), "{stops}");
    }
}

/// F in the config root at a name that the walk of the config root skips, `.server.p12`, which
/// neither password opens: the restore leaves whatever is there, so the run asks with that reason.
/// Break: take a skipped name as one that the generation lacks, and the run finishes with a line.
#[test]
fn a_name_that_the_config_root_skips_asks() {
    let node = node_with(
        |_, roots| roots.config.path.join(".server.p12"),
        Some("old"),
        |_| {},
    );
    put(&node.roots, "other");
    bundle(&node.roots.config.path.join(".server.p12"), "p256.p12");
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let asked = ran.unwrap_err();
    assert!(
        asked.starts_with("this restore asks for --replace-pkcs12-password:")
            && asked.contains("the walk of the config root skips the name"),
        "{asked}"
    );
}

/// `STATE/pki` with the flag of a directory that folds case, where the volume takes it: the name
/// of F cannot be told, and the run asks with that reason. It skips where `chattr +F` fails on the
/// temporary volume. Break: drop the read of the flag.
#[test]
fn a_directory_that_folds_case_asks() {
    let node = node_with(
        |_, roots| {
            std::fs::create_dir_all(roots.state.path.join("pki")).unwrap();
            roots.state.path.join("pki/server.p12")
        },
        Some("secret"),
        |_| {},
    );
    put(&node.roots, "other");
    let pki = node.roots.state.path.join("pki");
    let flagged = std::process::Command::new("chattr")
        .arg("+F")
        .arg(&pki)
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !flagged {
        eprintln!("skipped: the temporary volume takes no flag of a directory that folds case");
        return;
    }
    bundle(&pki.join("server.p12"), "p256-other.p12");
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let asked = ran.unwrap_err();
    assert!(
        asked.starts_with("this restore asks for --replace-pkcs12-password:")
            && asked.contains("a directory on its way folds case"),
        "{asked}"
    );
}

/// A run with the flag stops right after its mark. A run again without the flag is refused: its
/// words say that the mark stays, and give no way without the passphrase, which the mark does not
/// allow. A run with the flag then finishes. Break: skip the check on a run again.
#[test]
fn a_run_again_after_the_mark_is_checked_again() {
    let node = only_here_opens();
    RESTORE_STOPS_AT.with(|stop| stop.set(Some("after the mark")));
    let (ran, _) = run(&node, true, Pkcs12Password::ReplaceAndRepair);
    RESTORE_STOPS_AT.with(|stop| stop.set(None));
    assert!(ran.is_err());
    assert!(marked(&node));
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused:")
            && refused.contains(crate::cli::restore_lines::MARK_STAYS)
            && !refused.contains("Restore without --passphrase-file"),
        "{refused}"
    );
    assert!(marked(&node));
    let (ran, _) = run(&node, true, Pkcs12Password::ReplaceAndRepair);
    ran.unwrap();
    assert_eq!(here(&node.roots).as_deref(), Some("old"));
}

/// A run without the passphrase stops right after its mark. A run again with the passphrase is
/// refused, and its words give the way without the passphrase, as the first run of this restore
/// did. Break: never give that way under a mark.
#[test]
fn a_run_again_with_the_passphrase_says_the_way_of_the_first_run() {
    let node = only_here_opens();
    RESTORE_STOPS_AT.with(|stop| stop.set(Some("after the mark")));
    let (ran, _) = run_with(&node, false, true, Pkcs12Password::Keep);
    RESTORE_STOPS_AT.with(|stop| stop.set(None));
    assert!(ran.is_err());
    assert!(marked(&node));
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused:")
            && refused.contains(
                "Restore without --passphrase-file: the secrets here stay, and so does this \
                 password, as the first run of this restore did"
            ),
        "{refused}"
    );
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
}

/// A run with the flags stops right before the publication, after its files, or right after the
/// publication: the password of the archive is in place. A run again with
/// `--restore-needs-pkcs12-password` alone finishes, since the password that it puts in place is
/// the one here, and says that the start stops until the password is set. Break: take two equal
/// passwords as two, and the run again asks for `--replace-pkcs12-password`.
#[test]
fn a_run_again_after_the_files_finishes_with_no_word() {
    for step in ["before the publication", "after the publication"] {
        let node = only_here_opens();
        RESTORE_STOPS_AT.with(|stop| stop.set(Some(step)));
        let (ran, _) = run(&node, true, Pkcs12Password::ReplaceAndRepair);
        RESTORE_STOPS_AT.with(|stop| stop.set(None));
        assert_eq!(
            ran.unwrap_err(),
            format!("a test stopped the restore {step}")
        );
        assert!(marked(&node), "{step}");
        assert_eq!(here(&node.roots).as_deref(), Some("old"), "{step}");
        let (ran, report) = run(&node, true, Pkcs12Password::Repair);
        ran.unwrap();
        assert!(
            report.contains("the next start stops until the password that opens"),
            "{step}: {report}"
        );
        assert!(
            !report.contains("replaces the password here"),
            "{step}: {report}"
        );
        assert_eq!(here(&node.roots).as_deref(), Some("old"), "{step}");
        assert!(!marked(&node), "{step}");
    }
}

/// A run cut right before the PKCS #12 file of the archive is placed, after the sweep of the
/// directories that the archive owns, keeps the password here, though the archive drops it: the
/// restore changes that password last, also where the file lies in `secrets/` beside it. A link put at F after the cut, as a late link, makes the run
/// again ask, with the password here intact. Once the link goes, the run again finishes, with the
/// file of the archive at F and the password gone. Break: sweep and place the password with the
/// rest, and the cut leaves no password.
#[test]
fn a_cut_before_the_file_keeps_the_password_for_a_run_again() {
    for relative in ["pki/server.p12", "secrets/server.p12"] {
        let (archived, fresh) = (None, "p256-empty.p12");
        let node = node_with(
            |_, roots| {
                // A directory of the secrets has the mode that a start asks of it.
                let secrets = roots.state.path.join("secrets");
                std::fs::create_dir_all(&secrets).unwrap();
                std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
                bundle(&roots.state.path.join(relative), fresh)
            },
            archived,
            |roots| {
                let written = Files::new(roots.state.path.clone()).write(
                    NodeSecret::OutboundProxyPassword,
                    &Secret::new(String::from("proxy")),
                );
                assert!(matches!(written, Outcome::Committed { .. }));
            },
        );
        put(&node.roots, "other");
        let file = bundle(&node.roots.state.path.join(relative), "p256-other.p12");
        state::backup::stops::stop_at(Some((
            PathBuf::from(relative),
            state::backup::stops::Side::Before,
        )));
        let (ran, _) = run(&node, true, Pkcs12Password::Keep);
        state::backup::stops::stop_at(None);
        let stopped = ran.unwrap_err();
        assert!(marked(&node), "{relative}: {stopped}");
        assert_eq!(here(&node.roots).as_deref(), Some("other"), "{relative}");
        assert_eq!(std::fs::read(&file).unwrap(), fixture("p256-other.p12"));

        let real = bundle(&node.base.join("y/server.p12"), "p256-other.p12");
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&real, &file).unwrap();
        let (ran, _) = run(&node, true, Pkcs12Password::Keep);
        let asked = ran.unwrap_err();
        assert!(
            asked.starts_with("this restore asks for --replace-pkcs12-password:")
                && asked.contains("a link, or an entry that is no file, stands on its way"),
            "{relative}: {asked}"
        );
        assert_eq!(here(&node.roots).as_deref(), Some("other"), "{relative}");

        std::fs::remove_file(&file).unwrap();
        let (ran, _) = run(&node, true, Pkcs12Password::Keep);
        ran.unwrap();
        assert!(!marked(&node), "{relative}");
        assert_eq!(here(&node.roots).as_deref(), archived, "{relative}");
        assert_eq!(std::fs::read(&file).unwrap(), fixture(fresh), "{relative}");
    }
}

/// A marker of a publication that does not read, in the case of the refusal: the run with `--yes`
/// stops with the error of the marker, and no word of PKCS #12. Break: run the check of the
/// password where the marker does not read.
#[test]
fn a_marker_that_does_not_read_comes_before_the_check() {
    let node = only_here_opens();
    std::fs::write(
        node.roots.state.path.join(state::publish::MARKER),
        b"no marker",
    )
    .unwrap();
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(!refused.contains("PKCS #12"), "{refused}");
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
}

/// A marker of the publication of a start, in the case of the refusal. The preview prints the
/// report of the marker and no word of PKCS #12. A run with `--yes` and no flag finishes that
/// publication first, so the marker goes, and then the check before the mark refuses, with no
/// mark. Break: let the early check decide where the marker is of a start.
#[test]
fn a_marker_of_a_start_is_finished_and_then_the_check_refuses() {
    let node = only_here_opens();
    let root = &node.roots.state.path;
    std::fs::rename(
        root.join(state::STATE_FILE),
        root.join(state::publish::NEW_FILE),
    )
    .unwrap();
    let held = state::auth_lock::AuthLock::take_waiting(root, || {}).unwrap();
    state::publish::stop_after_the_marker();
    let stopped = state::publish::publish(root, state::publish::Kind::Made, &held).unwrap_err();
    drop(held);
    let marker = root.join(state::publish::MARKER);
    assert!(marker.exists(), "{stopped}");
    let (ran, report) = run(&node, false, Pkcs12Password::Keep);
    ran.unwrap();
    assert!(!report.contains("PKCS #12"), "{report}");
    let reached = Rc::new(Cell::new(false));
    let told = Rc::clone(&reached);
    set(&BEFORE_THE_PRUNE_LOCK, move || told.set(true));
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused: the restored revision names the PKCS #12"),
        "{refused}"
    );
    assert!(
        reached.get(),
        "the early check refused before the publication"
    );
    assert!(!marker.exists());
    assert!(!marked(&node));
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
}

/// The marker of the publication of a restore of this archive with another selection, in the case
/// of the refusal, with the password here put back after the cut. The preview prints no word of
/// PKCS #12. A run with `--yes` and no flag finishes that publication first, so the marker goes,
/// builds again with its own selection, and then the check before the mark refuses, with the
/// password here kept. Break: let the early check decide where the marker is of another selection.
#[test]
fn a_marker_of_another_selection_is_finished_and_then_the_check_refuses() {
    let node = only_here_opens();
    state::publish::stop_after_the_marker();
    let (ran, _) = run(&node, true, Pkcs12Password::ReplaceAndRepair);
    assert!(ran.is_err());
    let marker = node.roots.state.path.join(state::publish::MARKER);
    let mut text: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap();
    text["selection"] = serde_json::json!(["another selection"]);
    std::fs::write(&marker, serde_json::to_vec(&text).unwrap()).unwrap();
    put(&node.roots, "secret");
    let (ran, report) = run(&node, false, Pkcs12Password::Keep);
    ran.unwrap();
    assert!(!report.contains("PKCS #12"), "{report}");
    let reached = Rc::new(Cell::new(false));
    let told = Rc::clone(&reached);
    set(&BEFORE_THE_PRUNE_LOCK, move || told.set(true));
    let (ran, _) = run(&node, true, Pkcs12Password::Keep);
    let refused = ran.unwrap_err();
    assert!(
        refused.starts_with("this restore is refused: the restored revision names the PKCS #12"),
        "{refused}"
    );
    assert!(
        reached.get(),
        "the early check refused before the publication"
    );
    assert!(!marker.exists());
    assert_eq!(here(&node.roots).as_deref(), Some("secret"));
}

/// F in the state root, which the archive does not carry, and the password of the archive equal
/// to the password here: the password stays, and the restore deletes F, so the run finishes with
/// the line of the deletion. Break: end the check where the two passwords are equal.
#[test]
fn equal_passwords_still_say_what_the_restore_deletes() {
    let node = node_with(
        |_, roots| {
            bundle(&roots.state.path.join("pki/ca.crt"), "ca.crt");
            roots.state.path.join("pki/server.p12")
        },
        Some("secret"),
        |_| {},
    );
    bundle(&node.roots.state.path.join("pki/server.p12"), "p256.p12");
    let (ran, report) = run(&node, true, Pkcs12Password::Keep);
    ran.unwrap();
    assert!(
        report.contains("the restore deletes the PKCS #12 file"),
        "{report}"
    );
    assert!(!node.roots.state.path.join("pki/server.p12").exists());
}

/// Where the password stays, F in the config root that the generation lacks can be deleted by the
/// projection, or stay where it stops first: the line says "can delete". Break: say "deletes" of
/// every deletion.
#[test]
fn a_file_of_the_config_root_that_the_projection_can_delete_says_so() {
    let node = node_with(
        |_, roots| roots.config.path.join("x.p12"),
        Some("secret"),
        |_| {},
    );
    bundle(&node.roots.config.path.join("x.p12"), "p256.p12");
    let (ran, report) = run_with(&node, false, true, Pkcs12Password::Keep);
    ran.unwrap();
    assert!(
        report.contains("the restore can delete the PKCS #12 file")
            && !report.contains("the restore deletes"),
        "{report}"
    );
}
