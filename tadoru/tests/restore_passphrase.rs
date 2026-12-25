//! `tadoru restore` through the built binary with a passphrase that is in no regular file: a named
//! pipe and `/dev/stdin` behind a pipe restore, and `/dev/stdin` on a terminal refuses before the
//! restore makes a root. Each run has a deadline. A backup without the keys of the signed zones ends
//! with an exit code of its own.
#![cfg(target_os = "linux")]
// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use witness::*;

/// A restore of `archive` into the roots under `dir`, with the passphrase file `passphrase` and the
/// standard input `stdin`: whether it finished well, and what it said to its standard error. It is
/// killed after a minute.
fn restored(dir: &Path, archive: &Path, passphrase: &Path, stdin: Stdio) -> (bool, String) {
    let said = dir.join("said");
    let mut child = Command::new(env!("CARGO_BIN_EXE_tadoru"))
        .args(["restore", "--yes", "--data-dir"])
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .arg("--passphrase-file")
        .arg(passphrase)
        .arg(archive)
        .stdin(stdin)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&said).expect("the file of the words"))
        .spawn()
        .expect("the restore starts");
    let limit = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().expect("the state of the restore") {
            break status;
        }
        if Instant::now() > limit {
            child.kill().expect("the restore is killed");
            child.wait().expect("the restore is gone");
            panic!("the restore with {} does not end", passphrase.display());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let words = std::fs::read_to_string(&said).expect("the words read");
    (status.success(), words)
}

/// A terminal, whose main end stays open with nothing typed. Its other end is the standard input.
fn terminal() -> (std::os::fd::OwnedFd, Stdio) {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::OpenptFlags;
    let main = rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
        .expect("a pseudoterminal");
    rustix::pty::grantpt(&main).expect("grantpt");
    rustix::pty::unlockpt(&main).expect("unlockpt");
    let name = rustix::pty::ptsname(&main, Vec::new()).expect("the name of its other end");
    let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
    let other = rustix::fs::open(name.as_c_str(), flags, Mode::empty()).expect("the other end");
    (main, other.into())
}

/// Write the passphrase to the named pipe `pipe` once a reader has it open. An open for writing that
/// does not wait gives `ENXIO` until then, so a restore that never opens the pipe ends this in an
/// error after a minute, and not in a wait with no end.
fn written(pipe: &Path) -> std::io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let limit = Instant::now() + Duration::from_secs(60);
    let open = loop {
        match rustix::fs::open(pipe, flags, Mode::empty()) {
            Err(rustix::io::Errno::NXIO) if Instant::now() < limit => {
                std::thread::sleep(Duration::from_millis(20));
            }
            opened => break opened?,
        }
    };
    std::io::Write::write_all(
        &mut std::fs::File::from(open),
        b"a long enough passphrase\n",
    )
}

/// Breaks: take a regular file alone for the passphrase; open a pipe with no wait for its writer;
/// take every kind of file for the passphrase, and the run on the terminal waits for a key; end well
/// and never open the pipe; make the config root before the passphrase file opens.
#[test]
fn the_binary_takes_a_passphrase_from_a_pipe_and_from_no_terminal() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let dir = std::fs::canonicalize(dir.path()).expect("a real path");
    let (source, target) = (dir.join("source"), dir.join("target"));
    let listen = format!("127.0.0.1:{}", common::port());
    std::fs::create_dir_all(source.join("config")).expect("the config root");
    std::fs::create_dir_all(source.join("run")).expect("the runtime root");
    std::fs::create_dir_all(&target).expect("the folder of the target");
    std::fs::write(
        source.join("config/node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml");
    let (server, _) = started_on(&source, 1, Some(&listen));
    stop(server);
    let (passphrase, archive) = (dir.join("passphrase"), dir.join("backup.tar.gz"));
    std::fs::write(&passphrase, "a long enough passphrase\n").expect("the passphrase");
    let path = |path: &Path| path.to_str().expect("a path").to_owned();
    let backed = command(
        &source,
        &[
            "backup",
            "--output",
            &path(&archive),
            "--passphrase-file",
            &path(&passphrase),
        ],
    );
    assert!(backed.status.success(), "{}", said(&backed));
    let stdin = Path::new("/dev/stdin");

    let (main, other) = terminal();
    let (well, words) = restored(&target, &archive, stdin, other);
    assert!(!well, "{words}");
    assert!(
        words.contains("the passphrase file /dev/stdin is neither a regular file nor a pipe."),
        "{words}"
    );
    for root in ["config", "state", "run"] {
        assert!(!target.join(root).exists(), "the restore made {root}");
    }
    drop(main);

    let named = dir.join("named");
    let made = Command::new("mkfifo").arg(&named).status();
    assert!(made.expect("mkfifo runs").success());
    let writer = {
        let named = named.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            written(&named)
        })
    };
    let (well, words) = restored(&target, &archive, &named, Stdio::null());
    assert!(well, "{words}");
    for root in ["config", "state"] {
        assert!(target.join(root).exists(), "the restore made no {root}");
    }
    // The restore read the pipe to its end, so the writer is done. It has its own deadline.
    writer.join().expect("the writer").expect("the write");

    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    std::io::Write::write_all(&mut writer, b"a long enough passphrase\n").expect("the write");
    drop(writer);
    let (well, words) = restored(&target, &archive, stdin, reader.into());
    assert!(well, "{words}");
}

/// A backup of a node with a key file ends with 0 where the serial witness reads, and with 3 where
/// it does not: the archive is there without the keys and says so, and its restore marks that the
/// facts of the signing are lost. A node with no directory for keys ends with 0 on either side. Break: a success
/// of the command for an archive without the keys.
#[test]
fn a_backup_without_the_signing_keys_ends_with_its_own_code() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let dir = std::fs::canonicalize(dir.path()).expect("a real path");
    let passphrase = dir.join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").expect("the passphrase");
    let path = |path: &Path| path.to_str().expect("a path").to_owned();
    for signs in [false, true] {
        let source = dir.join(format!("source-{signs}"));
        let listen = format!("127.0.0.1:{}", common::port());
        std::fs::create_dir_all(source.join("config")).expect("the config root");
        std::fs::create_dir_all(source.join("run")).expect("the runtime root");
        std::fs::write(
            source.join("config/node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml");
        let (server, _) = started_on(&source, 1, Some(&listen));
        stop(server);
        let keys = source.join("state/secrets/dnssec/home");
        if signs {
            std::fs::create_dir_all(&keys).expect("the directory of a key");
            std::fs::write(keys.join("keys.toml"), "a key").expect("a key file");
        }
        for damaged in [false, true] {
            if damaged {
                rusqlite::Connection::open(source.join("state").join(state::STATE_FILE))
                    .and_then(|file| file.execute_batch("DROP TABLE served_signed"))
                    .expect("the damage of the witness");
            }
            let archive = dir.join(format!("{signs}-{damaged}.tar.gz"));
            let (output, words) = (path(&archive), path(&passphrase));
            let args = ["backup", "--output", &output, "--passphrase-file", &words];
            let backed = command(&source, &args);
            let lost = signs && damaged;
            let code = if lost { 3 } else { 0 };
            assert_eq!(backed.status.code(), Some(code), "{}", said(&backed));
            let manifest = state::backup::manifest_of(&archive).expect("a manifest");
            assert_eq!(manifest.signing_lost(), lost);
            let target = dir.join(format!("target-{signs}-{damaged}"));
            std::fs::create_dir_all(&target).expect("the folder of the target");
            let (well, words) = restored(&target, &archive, &passphrase, Stdio::null());
            assert!(well, "{words}");
            let marked: Option<bool> =
                rusqlite::Connection::open(target.join("state").join(state::STATE_FILE))
                    .and_then(|file| {
                        let sql = "SELECT signing_lost IS NOT NULL FROM store";
                        file.query_row(sql, [], |row| row.get(0))
                    })
                    .ok();
            // The ledger of the archive tells of a lost witness too, so each damage gives the mark.
            assert_eq!(marked, Some(damaged), "{signs} {damaged}");
        }
    }
}
