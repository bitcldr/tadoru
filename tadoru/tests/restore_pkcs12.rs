//! `tadoru restore` through the built binary over a node whose PKCS #12 file changed since its
//! archive: the run with `--yes` refuses to replace the only password that opens the file, names
//! the file and the flag, and exits 1. With `--replace-pkcs12-password` it finishes. The help of
//! the command names the flag.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::os::unix::fs::PermissionsExt as _;
#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
use front::certificates::testing::fixture;
use witness::*;

/// Write `bytes` at `path` with `mode`.
#[cfg(target_os = "linux")]
fn written(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("the directory is made");
    std::fs::write(path, bytes).expect("the file is written");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("the mode is set");
}

/// The password of the PKCS #12 file of the node under `dir`, as the secret task writes it.
#[cfg(target_os = "linux")]
fn password(dir: &Path, value: &str) {
    for directory in ["state/secrets", "state/secrets/node"] {
        std::fs::create_dir_all(dir.join(directory)).expect("the directory is made");
        std::fs::set_permissions(dir.join(directory), std::fs::Permissions::from_mode(0o700))
            .expect("the mode is set");
    }
    written(
        &dir.join("state/secrets/node/tls_pkcs12_password"),
        value.as_bytes(),
        0o600,
    );
}

/// A node that served through one start with `server.p12`, which opens with `secret`, its archive
/// with a passphrase, and then a new file and password here: `p256-other.p12` and `other`. A run
/// with `--yes` refuses, and with the flag it finishes and puts `secret` back. Break: map the flag
/// to its default where the binary reads its command line.
#[cfg(target_os = "linux")]
#[test]
fn the_binary_refuses_the_restore_and_takes_the_flag() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let dir = std::fs::canonicalize(dir.path()).expect("a real path");
    let file = dir.join("tls/server.p12");
    written(&file, &fixture("p256.p12"), 0o600);
    password(&dir, "secret");
    let listen = format!("127.0.0.1:{}", common::port());
    written(
        &dir.join("config/node.toml"),
        format!(
            "listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n\
             tls_pkcs12_file = '{}'\n",
            file.display()
        )
        .as_bytes(),
        0o640,
    );
    std::fs::create_dir_all(dir.join("run")).expect("the runtime root is made");
    let (server, _) = started_on(&dir, 1, Some(&listen));
    stop(server);
    let passphrase = dir.join("passphrase");
    written(&passphrase, b"a long enough passphrase\n", 0o600);
    let archive = dir.join("backup.tar.gz");
    let path = |path: &Path| path.to_str().expect("a path").to_owned();
    let backed = command(
        &dir,
        &[
            "backup",
            "--output",
            &path(&archive),
            "--passphrase-file",
            &path(&passphrase),
        ],
    );
    assert!(backed.status.success(), "{}", said(&backed));
    written(&file, &fixture("p256-other.p12"), 0o600);
    password(&dir, "other");

    let restore = |flags: &[&str]| {
        let mut words = vec![
            String::from("restore"),
            path(&archive),
            String::from("--passphrase-file"),
            path(&passphrase),
            String::from("--yes"),
        ];
        words.extend(flags.iter().map(|flag| (*flag).to_owned()));
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        command(&dir, &words)
    };
    let refused = restore(&[]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{}", said(&refused));
    assert!(
        stderr.contains("this restore is refused:")
            && stderr.contains(&file.display().to_string())
            && stderr.contains("--replace-pkcs12-password"),
        "{stderr}"
    );
    // The password of the archive does not open the file either, so the next start stops until the
    // password is set: the run needs both flags.
    let asked = restore(&["--replace-pkcs12-password"]);
    assert_eq!(asked.status.code(), Some(1), "{}", said(&asked));
    assert!(
        String::from_utf8_lossy(&asked.stderr).contains("--restore-needs-pkcs12-password"),
        "{}",
        said(&asked)
    );
    let ran = restore(&[
        "--replace-pkcs12-password",
        "--restore-needs-pkcs12-password",
    ]);
    assert!(ran.status.success(), "{}", said(&ran));
    assert_eq!(
        std::fs::read_to_string(dir.join("state/secrets/node/tls_pkcs12_password"))
            .expect("the password reads"),
        "secret"
    );

    let help = command(&dir, &["restore", "--help"]);
    assert!(
        String::from_utf8_lossy(&help.stdout).contains("--replace-pkcs12-password")
            && String::from_utf8_lossy(&help.stdout).contains("--restore-needs-pkcs12-password"),
        "{}",
        said(&help)
    );
}

/// Off Linux a restore refuses at its first check, by the paths of the roots, before it reads the
/// archive: its setup check cannot read the access control list of an open root there. Two roots
/// of mode 0700 that the user owns refuse with that reason, exit 1, and stay empty. It runs on
/// macOS, by hand.
#[cfg(not(target_os = "linux"))]
#[test]
fn off_linux_the_binary_refuses_a_restore_with_its_reason() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let dir = std::fs::canonicalize(dir.path()).expect("a real path");
    for root in ["state", "config", "run"] {
        std::fs::create_dir_all(dir.join(root)).expect("the root is made");
        std::fs::set_permissions(dir.join(root), std::fs::Permissions::from_mode(0o700))
            .expect("the mode is set");
    }
    let archive = dir.join("backup.tar.gz");
    std::fs::write(&archive, b"no archive").expect("the file is written");
    let refused = command(
        &dir,
        &["restore", archive.to_str().expect("a path"), "--yes"],
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{}", said(&refused));
    assert!(
        stderr.contains("this restore is refused: a restore on this system is not supported yet")
            && stderr.contains("Nothing was changed."),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_dir(dir.join("state"))
            .expect("the state root")
            .count(),
        0
    );
}
