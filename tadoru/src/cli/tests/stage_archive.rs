//! A staged password of a change of the PKCS #12 file, as a backup, a restore and `tadoru secret`
//! with the server stopped meet it. The files of a stage are written by hand here, in the form of
//! the secret task: the value `.tls_pkcs12_password.staged.<id>` and the record
//! `.tls_pkcs12_password.pair`.

use std::cell::Cell;
use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::rc::Rc;

use super::*;
use crate::cli::archive::{STAGE_CHECK_OFF, backup};
use crate::cli::restore::hooks::{BEFORE_THE_PRUNE_LOCK, set as set_hook};
use crate::cli::restore::restore_checking;
use crate::cli::restore_lines::ROOTS_STAY;
use crate::cli::restore_pkcs12::Pkcs12Password;
use crate::cli::secret::set;
use front::certificates::testing::{fixture, placed};
use front::secrets::{Files, Outcome};
use tadoru_core::{NodeSecret, Secret};

const ID: &str = "0123456789abcdef0123456789abcdef";

/// An adopted node whose revision names `p256.p12` under the command `pkcs12`, with its password.
fn node() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let file = placed(&base, "a.p12", &fixture("p256.p12"), 0o600);
    let manager = ConfigManager::open(&roots).unwrap();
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
    manager
        .submit(command, tadoru_core::UnixSeconds::new(150))
        .unwrap();
    let written = Files::new(roots.state.path.clone())
        .write(NodeSecret::TlsPkcs12Password, &Secret::new("secret"));
    assert!(matches!(written, Outcome::Committed { synced: Ok(()), .. }));
    (dir, roots, file)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A stage of `value` for `command` and `path`, with mode `mode` on the record.
fn staged(roots: &Roots, command: &str, path: &Path, value: &str, mode: u32) {
    let node = roots.state.path.join("secrets/node");
    let record = format!(
        "2 {ID} {} {}\n",
        hex(command.as_bytes()),
        hex(path.to_str().unwrap().as_bytes())
    );
    placed(
        &node,
        &format!(".tls_pkcs12_password.staged.{ID}"),
        value.as_bytes(),
        0o600,
    );
    placed(&node, ".tls_pkcs12_password.pair", record.as_bytes(), mode);
}

fn stage_names(roots: &Roots) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(roots.state.path.join("secrets/node"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with(".tls_pkcs12_password."))
        .collect();
    names.sort();
    names
}

fn password(roots: &Roots) -> String {
    std::fs::read_to_string(roots.state.path.join("secrets/node/tls_pkcs12_password")).unwrap()
}

/// A backup with a stage there refuses before it pins or writes, and leaves the output path as
/// it was. Break: drop the call of `stage_refused` from the backup.
#[test]
fn a_backup_refuses_a_stage() {
    let (dir, roots, file) = node();
    staged(&roots, "pkcs12", &file, "other", 0o600);
    let archive = dir.path().join("backup.tar.gz");
    std::fs::write(&archive, b"the archive of before").unwrap();
    let refused = backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap_err();
    assert!(refused.contains("staged password"), "{refused}");
    assert!(refused.contains(".tls_pkcs12_password."), "{refused}");
    assert_eq!(std::fs::read(&archive).unwrap(), b"the archive of before");
}

fn restored(roots: &Roots, archive: &Path, passphrase: &Path) -> Result<(), String> {
    let mut report = Vec::new();
    restore_checking(
        roots,
        archive,
        Some(passphrase),
        true,
        "0.1.0",
        (
            state::backup::WithoutMac::Refuse,
            state::backup::names::Leave::Refuse,
            Pkcs12Password::Keep,
        ),
        &mut report,
    )
}

/// A restore over a stage refuses at the front of its run: before the wait for `prune.lock`, and
/// with the stage and the password as they were. After the stage goes, the restore runs. Break:
/// check for the stage after the take of `prune.lock`.
#[test]
fn a_restore_refuses_over_a_stage_at_the_front() {
    let (dir, roots, file) = node();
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
    staged(&roots, "pkcs12", &file, "other", 0o600);
    let reached = Rc::new(Cell::new(false));
    let noted = Rc::clone(&reached);
    set_hook(&BEFORE_THE_PRUNE_LOCK, move || noted.set(true));
    let refused = restored(&roots, &archive, &passphrase).unwrap_err();
    assert!(refused.starts_with("this restore is refused:"), "{refused}");
    assert!(refused.contains("staged password"), "{refused}");
    assert!(refused.ends_with(ROOTS_STAY), "{refused}");
    assert!(!reached.get(), "it waited for prune.lock");
    assert_eq!(stage_names(&roots).len(), 2);
    assert_eq!(password(&roots), "secret");
}

/// An archive made by hand that holds a stage is refused before the mark, and nothing changes.
/// Break: drop the check of the manifest after the stage of the archive.
#[test]
fn a_restore_refuses_an_archive_that_holds_a_stage() {
    let (dir, roots, file) = node();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    staged(&roots, "pkcs12", &file, "other", 0o600);
    let archive = dir.path().join("backup.tar.gz");
    STAGE_CHECK_OFF.with(|off| off.set(true));
    let made = backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    );
    STAGE_CHECK_OFF.with(|off| off.set(false));
    made.unwrap();
    // The stage here goes, so the restore meets the stage of the archive alone.
    for name in stage_names(&roots) {
        std::fs::remove_file(roots.state.path.join("secrets/node").join(name)).unwrap();
    }
    let refused = restored(&roots, &archive, &passphrase).unwrap_err();
    assert!(
        refused.contains("the archive holds secrets/node/.tls_pkcs12_password."),
        "{refused}"
    );
    assert!(refused.ends_with(ROOTS_STAY), "{refused}");
    assert!(
        !state::backup::unfinished(&roots.state.path),
        "no mark stands"
    );
    assert_eq!(password(&roots), "secret");
}

/// `tadoru secret set` with the server stopped settles a stage first. One whose command is in
/// force with its file is promoted, and then the value is written. One that does not read stops
/// it, with words that name the file, and nothing changes. Break: write before the settle in
/// `set`.
#[test]
fn an_offline_set_settles_the_stage_first() {
    let (_dir, roots, file) = node();
    let (read, write) = rustix::pipe::pipe().unwrap();
    rustix::io::write(&write, b"next\n").unwrap();
    drop(write);
    staged(&roots, "pkcs12", &file, "secret", 0o644);
    let said = set(
        &roots,
        NodeSecret::TlsPkcs12Password,
        read.as_fd(),
        std::io::stderr().as_fd(),
    );
    let Err(stop) = &said.result else {
        panic!("it went on");
    };
    assert!(
        stop.text.contains(".tls_pkcs12_password.pair"),
        "{}",
        stop.text
    );
    assert!(stop.text.contains("Nothing changed"), "{}", stop.text);
    assert_eq!(password(&roots), "secret");
    assert_eq!(stage_names(&roots).len(), 2);

    std::fs::set_permissions(
        roots
            .state
            .path
            .join("secrets/node/.tls_pkcs12_password.pair"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let (read, write) = rustix::pipe::pipe().unwrap();
    rustix::io::write(&write, b"next\n").unwrap();
    drop(write);
    let said = set(
        &roots,
        NodeSecret::TlsPkcs12Password,
        read.as_fd(),
        std::io::stderr().as_fd(),
    );
    assert!(
        said.result.is_ok(),
        "{:?}",
        said.result.err().map(|stop| stop.text)
    );
    assert_eq!(stage_names(&roots), Vec::<String>::new());
    assert_eq!(password(&roots), "next");
}

/// A temporary file of the write of a stage that a crash left holds the new password. A backup
/// refuses it as it refuses a stage, and an archive made by hand that holds one is refused by a
/// restore before the mark. Break: leave the temporary files out of `is_stage_name`.
#[test]
fn a_temporary_file_of_a_stage_is_kept_out_of_an_archive() {
    let (dir, roots, _file) = node();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    let node = roots.state.path.join("secrets/node");
    placed(&node, ".tls_pkcs12_password.staged.tmp", b"other", 0o600);
    let archive = dir.path().join("backup.tar.gz");
    std::fs::write(&archive, b"the archive of before").unwrap();
    let refused = backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap_err();
    assert!(
        refused.contains("secrets/node/.tls_pkcs12_password.staged.tmp"),
        "{refused}"
    );
    assert_eq!(std::fs::read(&archive).unwrap(), b"the archive of before");
    STAGE_CHECK_OFF.with(|off| off.set(true));
    let made = backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    );
    STAGE_CHECK_OFF.with(|off| off.set(false));
    made.unwrap();
    std::fs::remove_file(node.join(".tls_pkcs12_password.staged.tmp")).unwrap();
    let refused = restored(&roots, &archive, &passphrase).unwrap_err();
    assert!(
        refused.contains("the archive holds secrets/node/.tls_pkcs12_password.staged.tmp"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(password(&roots), "secret");
}

/// A restore of the old revision of file A with its options in `options`, and what it reported.
fn restored_with(
    roots: &Roots,
    archive: &Path,
    passphrase: Option<&Path>,
    pkcs12: Pkcs12Password,
) -> (Result<(), String>, String) {
    let mut report = Vec::new();
    let done = restore_checking(
        roots,
        archive,
        passphrase,
        true,
        "0.1.0",
        (
            state::backup::WithoutMac::Refuse,
            state::backup::names::Leave::Refuse,
            pkcs12,
        ),
        &mut report,
    );
    (done, String::from_utf8_lossy(&report).into_owned())
}

/// After a backup, a pair rotates the node to file B and password B, and `rotated` names it.
fn rotated(roots: &Roots, file: &Path, password: Option<&str>) {
    let base = file.parent().unwrap();
    let b = placed(base, "b.p12", &fixture("p256-other.p12"), 0o600);
    let rotated = config::Command {
        id: config::CommandId::new("rotated").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from("node.toml"),
            content: format!("tls_pkcs12_file = '{}'\n", b.display()),
        },
    };
    ConfigManager::open(roots)
        .unwrap()
        .submit(rotated, tadoru_core::UnixSeconds::new(160))
        .unwrap();
    let files = Files::new(roots.state.path.clone());
    match password {
        Some(password) => assert!(matches!(
            files.write(NodeSecret::TlsPkcs12Password, &Secret::new(password)),
            Outcome::Committed { synced: Ok(()), .. }
        )),
        None => assert!(matches!(
            files.clear(NodeSecret::TlsPkcs12Password),
            Outcome::Committed { synced: Ok(()), .. }
        )),
    }
}

/// A restore of an archive from before a rotation, without the passphrase, keeps password B and
/// puts back the revision of file A, which only the sealed password of the archive opens. The file
/// is at a path outside the roots, so the restore leaves it as it is. It is refused, before the
/// mark, and nothing changes. `--replace-pkcs12-password` does not let it go on.
/// `--restore-needs-pkcs12-password` does, and says that the start stops until the password is set.
/// With the passphrase, the password of the archive comes back with the file, and the run asks
/// nothing. Breaks: leave the try of the kept password out of the branch of a password that stays;
/// let `--replace-pkcs12-password` approve a mismatch.
#[test]
fn a_restore_that_keeps_a_password_that_the_restored_file_refuses_is_refused() {
    let (dir, roots, file) = node();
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
    rotated(&roots, &file, Some("other"));

    for flag in [Pkcs12Password::Keep, Pkcs12Password::Replace] {
        let (refused, _) = restored_with(&roots, &archive, None, flag);
        let refused = refused.unwrap_err();
        assert!(refused.starts_with("this restore is refused"), "{refused}");
        assert!(refused.contains("keeps the password here"), "{refused}");
        assert!(
            refused.contains("--restore-needs-pkcs12-password"),
            "{refused}"
        );
        assert!(refused.contains("--passphrase-file"), "{refused}");
        assert!(!state::backup::unfinished(&roots.state.path));
        assert_eq!(password(&roots), "other");
    }

    let (done, report) = restored_with(&roots, &archive, None, Pkcs12Password::Repair);
    assert!(done.is_ok(), "{done:?}");
    assert!(
        report.contains("the next start stops until the password that opens"),
        "{report}"
    );
    assert_eq!(password(&roots), "other");

    let (done, report) = restored_with(&roots, &archive, Some(&passphrase), Pkcs12Password::Keep);
    assert!(done.is_ok(), "{done:?}");
    assert!(
        !report.contains("--restore-needs-pkcs12-password"),
        "{report}"
    );
    assert_eq!(password(&roots), "secret");
}

/// The password was cleared after the backup, and a pair of a file with no password followed: a
/// restore without the passphrase keeps no password, and puts back the revision of file A, which
/// the empty password does not open. It is refused, though no password is set here. Break: try
/// the kept password only where one is set.
#[test]
fn a_restore_that_keeps_no_password_for_a_file_that_needs_one_is_refused() {
    let (dir, roots, file) = node();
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
    rotated(&roots, &file, None);
    let (refused, _) = restored_with(&roots, &archive, None, Pkcs12Password::Keep);
    let refused = refused.unwrap_err();
    assert!(
        refused.contains("no password is set here, and the empty password does not open"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(&roots.state.path));
    let (done, _) = restored_with(&roots, &archive, None, Pkcs12Password::Repair);
    assert!(done.is_ok(), "{done:?}");
}

/// A stage whose command is in force with its file, where the file was changed by hand to one
/// that neither password opens: with the server stopped, `tadoru secret set` of a value that does
/// not open it refuses and names the way out. A value that opens it goes through, and the stage
/// goes, so the command stays the way out of a start that stops. Break: refuse every kept stage in
/// `settle_offline`.
#[test]
fn an_offline_set_replaces_a_stage_that_neither_password_opens() {
    let (_dir, roots, file) = node();
    staged(&roots, "pkcs12", &file, "other", 0o600);
    std::fs::write(&file, fixture("p256-canary-a.p12")).unwrap();
    let set_with = |value: &str| {
        let (read, write) = rustix::pipe::pipe().unwrap();
        rustix::io::write(&write, format!("{value}\n").as_bytes()).unwrap();
        drop(write);
        set(
            &roots,
            NodeSecret::TlsPkcs12Password,
            read.as_fd(),
            std::io::stderr().as_fd(),
        )
    };
    let said = set_with("wrong");
    let Err(stop) = &said.result else {
        panic!("it went on");
    };
    assert!(
        stop.text
            .contains("with the password that opens the PKCS #12 file"),
        "{}",
        stop.text
    );
    assert_eq!(password(&roots), "secret");
    assert_eq!(stage_names(&roots).len(), 2);
    let said = set_with("canary-a-7f3e9b21d4c6");
    assert!(
        said.result.is_ok(),
        "{:?}",
        said.result.err().map(|stop| stop.text)
    );
    assert_eq!(password(&roots), "canary-a-7f3e9b21d4c6");
    assert_eq!(stage_names(&roots), Vec::<String>::new());
}
