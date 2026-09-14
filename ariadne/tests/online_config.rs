//! `ariadne config` and `ariadne accounts` against a server that is running.
//!
//! The whole point of the socket path is that a change lands without stopping the
//! server, so this test runs the built binary twice: once as the server, and once as the
//! command. Nothing here reaches inside the crates, because what is being tested is the
//! thing an operator types (ADR-025, `06-config-cli.md`).

// A test panics where a program would answer, and that is the point of `expect` here:
// the message says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_ariadne");

/// A server this test started, stopped when the test ends.
struct Server {
    process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// A port nothing else in this run is using.
///
/// The process identifier keeps two test binaries apart, and the counter keeps the tests
/// inside one binary apart. They are threads of one process, so the identifier alone gave
/// both of them the same port and the second server had nothing to bind.
fn port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let mine = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = 20_000 + u16::try_from(std::process::id() % 10_000).unwrap_or(1);
    base + mine * 3
}

/// A config root with a node file that keeps this test off anybody's ports.
fn roots(dir: &Path) -> (PathBuf, PathBuf) {
    let config = dir.join("config");
    let runtime = dir.join("run");
    std::fs::create_dir_all(&config).expect("the config root can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    let node = format!(
        "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\n",
        port()
    );
    std::fs::write(config.join("node.toml"), node).expect("node.toml can be written");
    (config, runtime)
}

/// Start the server on these roots, and wait for its socket to answer.
fn start(dir: &Path, runtime: &Path) -> Server {
    let process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the server starts");
    let server = Server { process };

    let socket = runtime.join("api.sock");
    for _ in 0..200 {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            return server;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("the server did not answer on {}", socket.display());
}

/// Run one `ariadne` command against these roots.
fn run(dir: &Path, runtime: &Path, arguments: &[&str]) -> (bool, String) {
    let output = Command::new(BINARY)
        .args(arguments)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .output()
        .expect("the command runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), said)
}

/// `apply` reaches a running server, and says which revision the change became.
#[test]
fn apply_lands_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);

    // The file the server adopted, with one setting changed.
    let running = std::fs::read_to_string(config.join("server.toml")).expect("server.toml");
    let mut changed = std::fs::File::create(dir.path().join("mine.toml")).expect("a file");
    write!(changed, "{running}\nmax_retries = 5\n").expect("the file can be written");
    drop(changed);

    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "config",
            "apply",
            dir.path().join("mine.toml").to_str().expect("a path"),
            "--as-file",
            "server.toml",
        ],
    );
    assert!(ok, "apply was refused: {said}");
    assert!(said.contains("revision"), "apply said: {said}");

    // The server is running it, which `show` reads from the generation.
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["config", "show", "server.max_retries"],
    );
    assert!(ok, "show was refused: {said}");
    assert_eq!(said.trim(), "5", "show said: {said}");

    // And the same text again is not a second change.
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "config",
            "apply",
            dir.path().join("mine.toml").to_str().expect("a path"),
            "--as-file",
            "server.toml",
        ],
    );
    assert!(ok, "the second apply was refused: {said}");
    assert!(
        said.contains("unchanged"),
        "the same text twice said: {said}"
    );
}

/// A change back to what the file said before is a change, not a repeat.
///
/// The first version of the socket client sent an idempotency key derived from the text.
/// That key has no time in it, so this sequence answered "already applied" for the third
/// step and left B running while the command reported success. Found by review.
#[test]
fn a_change_back_to_an_older_value_still_applies() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);

    let running = std::fs::read_to_string(config.join("server.toml")).expect("server.toml");
    let a = dir.path().join("a.toml");
    let b = dir.path().join("b.toml");
    std::fs::write(&a, format!("{running}\nmax_retries = 3\n")).expect("a.toml");
    std::fs::write(&b, format!("{running}\nmax_retries = 8\n")).expect("b.toml");

    let apply = |file: &Path| {
        run(
            dir.path(),
            &runtime,
            &[
                "config",
                "apply",
                file.to_str().expect("a path"),
                "--as-file",
                "server.toml",
            ],
        )
    };

    for (file, expected) in [(&a, "3"), (&b, "8"), (&a, "3")] {
        let (ok, said) = apply(file);
        assert!(ok, "apply was refused: {said}");
        let (ok, shown) = run(
            dir.path(),
            &runtime,
            &["config", "show", "server.max_retries"],
        );
        assert!(ok, "show was refused: {shown}");
        assert_eq!(
            shown.trim(),
            expected,
            "after applying {}, the server runs {shown} and {said}",
            file.display()
        );
    }
}

/// `edit` reaches a running server, and the audit row names the uid that asked.
#[test]
fn edit_lands_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);

    // An editor that changes one setting and exits.
    let editor = dir.path().join("editor.sh");
    std::fs::write(
        &editor,
        "#!/bin/sh\nprintf '\\nmax_retries = 7\\n' >> \"$1\"\n",
    )
    .expect("the editor can be written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755))
            .expect("the editor can be run");
    }

    let output = Command::new(BINARY)
        .args(["config", "edit", "server.toml"])
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(&runtime)
        .env("EDITOR", &editor)
        .output()
        .expect("the command runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "edit was refused: {said}");
    assert!(said.contains("revision"), "edit said: {said}");

    let (ok, shown) = run(
        dir.path(),
        &runtime,
        &["config", "show", "server.max_retries"],
    );
    assert!(ok, "show was refused: {shown}");
    assert_eq!(shown.trim(), "7", "show said: {shown}");
}

/// With no server, the same commands do the work themselves.
///
/// The fallback is the older path, and this is what keeps it working: a change here has
/// to land with nothing listening on the socket.
#[test]
fn the_same_commands_work_with_no_server() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());

    // One start writes the files and adopts them, and then it stops.
    let server = start(dir.path(), &runtime);
    drop(server);
    // The lock goes with the process, and the socket's name stays behind.
    std::thread::sleep(std::time::Duration::from_millis(300));
    let _ = std::fs::remove_file(runtime.join("api.sock"));

    let running = std::fs::read_to_string(config.join("server.toml")).expect("server.toml");
    std::fs::write(
        dir.path().join("mine.toml"),
        format!("{running}\nmax_retries = 9\n"),
    )
    .expect("the file can be written");

    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "config",
            "apply",
            dir.path().join("mine.toml").to_str().expect("a path"),
            "--as-file",
            "server.toml",
        ],
    );
    assert!(ok, "the offline apply was refused: {said}");
    assert!(said.contains("revision"), "the offline apply said: {said}");

    let (ok, shown) = run(
        dir.path(),
        &runtime,
        &["config", "show", "server.max_retries"],
    );
    assert!(ok, "show was refused: {shown}");
    assert_eq!(shown.trim(), "9", "show said: {shown}");
}

/// Making an administrator takes the setup token away, server or no server.
///
/// A start with no account writes a token, and anybody who reads it becomes an
/// administrator. Making one another way leaves the token with nothing to do, and a
/// secret with nothing to do is one to remove. Found by review.
#[test]
fn making_an_administrator_settles_the_setup_token() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());

    // A start with no account writes the token.
    let server = start(dir.path(), &runtime);
    let token = dir.path().join("state/setup-token");
    assert!(token.exists(), "the first start wrote no setup token");

    // An administrator made beside that running server takes it away.
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").expect("the passphrase");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "accounts",
            "add",
            "alice",
            "--role",
            "admin",
            "--password-file",
            passphrase.to_str().expect("a path"),
        ],
    );
    assert!(ok, "add was refused: {said}");
    assert!(
        !token.exists(),
        "the setup token outlived the administrator that made it pointless"
    );
    drop(server);
}

/// Every account command works while the server runs, reads and writes alike.
///
/// The state root's lock is about configuration generations, which no database orders
/// for us. An account is a few statements in `auth.sqlite`, and SQLite orders those, so
/// these commands take no lock at all (ADR-021, `06-config-cli.md`). Found by the
/// maintainer.
#[test]
fn accounts_change_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());

    // One account, made with nothing running.
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").expect("the passphrase");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "accounts",
            "add",
            "alice",
            "--role",
            "admin",
            "--password-file",
            passphrase.to_str().expect("a path"),
        ],
    );
    assert!(ok, "add was refused with no server running: {said}");

    let _server = start(dir.path(), &runtime);

    let (ok, said) = run(dir.path(), &runtime, &["accounts", "list"]);
    assert!(ok, "list was refused while the server runs: {said}");
    assert!(said.contains("alice"), "list said: {said}");

    // A write lands too, beside the running server.
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "accounts",
            "add",
            "bob",
            "--role",
            "viewer",
            "--password-file",
            passphrase.to_str().expect("a path"),
        ],
    );
    assert!(ok, "add was refused beside a running server: {said}");

    // The running server reads the same database, so it sees the new account. `list` is
    // this test's window on that, because it opens the file the server has open.
    let (ok, said) = run(dir.path(), &runtime, &["accounts", "list"]);
    assert!(ok, "list was refused: {said}");
    assert!(said.contains("bob"), "list said: {said}");

    // A role change, a password, and a removal, all with the server up.
    for arguments in [
        vec!["accounts", "role", "bob", "operator"],
        vec![
            "accounts",
            "password",
            "bob",
            "--password-file",
            passphrase.to_str().expect("a path"),
        ],
        vec!["accounts", "remove", "bob"],
    ] {
        let (ok, said) = run(dir.path(), &runtime, &arguments);
        assert!(ok, "{arguments:?} was refused: {said}");
    }

    let (ok, said) = run(dir.path(), &runtime, &["accounts", "list"]);
    assert!(ok, "list was refused: {said}");
    assert!(!said.contains("bob"), "bob is still there: {said}");

    // The last administrator is still refused, which is the invariant a second writer
    // could have broken. It holds because the check and the write are one transaction.
    let (ok, said) = run(dir.path(), &runtime, &["accounts", "remove", "alice"]);
    assert!(!ok, "the last administrator was removed: {said}");
    assert!(
        said.contains("the only account that can change who exists"),
        "the refusal does not say why: {said}"
    );
}

/// A backup runs beside a running server, and its archive restores.
///
/// The lock used to be the quiesce, so a backup meant stopping DNS. It does not need the
/// state root to itself: the databases go through SQLite's own backup interface, and a
/// generation never changes after it is written (ADR-027). Found by the maintainer, who
/// did not want to stop the server to take a backup.
#[test]
fn a_backup_runs_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let archive = dir.path().join("backup.tar.gz");

    let server = start(dir.path(), &runtime);

    // A change first, so the archive carries more than a first boot.
    let running = std::fs::read_to_string(config.join("server.toml")).expect("server.toml");
    std::fs::write(
        dir.path().join("mine.toml"),
        format!("{running}\nmax_retries = 6\n"),
    )
    .expect("the file can be written");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "config",
            "apply",
            dir.path().join("mine.toml").to_str().expect("a path"),
            "--as-file",
            "server.toml",
        ],
    );
    assert!(ok, "apply was refused: {said}");

    // The backup, with the server still up.
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["backup", "--output", archive.to_str().expect("a path")],
    );
    assert!(ok, "the backup was refused while the server ran: {said}");
    assert!(
        said.contains("beside a running server"),
        "the backup did not say it was online: {said}"
    );
    assert!(archive.exists(), "no archive was written");

    // And the archive is one a restore accepts. A restore does need the server stopped,
    // because it replaces the files the server is reading.
    drop(server);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let _ = std::fs::remove_file(runtime.join("api.sock"));
    std::fs::remove_dir_all(dir.path().join("state")).expect("the state root goes");
    std::fs::remove_dir_all(&config).expect("the config root goes");

    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["restore", archive.to_str().expect("a path"), "--yes"],
    );
    assert!(ok, "the restore was refused: {said}");
    let text = std::fs::read_to_string(config.join("server.toml")).expect("server.toml is back");
    assert!(text.contains("max_retries = 6"), "{text}");

    // And a server starts on what came back.
    let _restarted = start(dir.path(), &runtime);
    let (ok, shown) = run(
        dir.path(),
        &runtime,
        &["config", "show", "server.max_retries"],
    );
    assert!(ok, "show was refused: {shown}");
    assert_eq!(shown.trim(), "6", "show said: {shown}");
}

/// A rollback to content that is gone is refused, and the message names the directory.
///
/// `manual/cli.md` says a rollback reaches the last ten revisions the server ran, so the
/// answer past that has to be one a person can act on. Through the socket the answer used
/// to be the problem document's `detail` on its own, which read as `No such file or
/// directory (os error 2)` and named nothing at all. Found by review.
#[test]
fn a_rollback_to_content_that_is_gone_names_the_directory() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);

    // Two changes on top of the generation the server adopted, so revision 1 is one this
    // server is not running and can lose.
    let running = std::fs::read_to_string(config.join("server.toml")).expect("server.toml");
    for retries in [4, 5] {
        let file = dir.path().join(format!("{retries}.toml"));
        std::fs::write(&file, format!("{running}\nmax_retries = {retries}\n")).expect("a file");
        let (ok, said) = run(
            dir.path(),
            &runtime,
            &[
                "config",
                "apply",
                file.to_str().expect("a path"),
                "--as-file",
                "server.toml",
            ],
        );
        assert!(ok, "apply was refused: {said}");
    }

    let gone = dir.path().join("state").join("generations").join("1");
    std::fs::remove_dir_all(&gone).expect("revision 1's directory goes");

    let (ok, said) = run(dir.path(), &runtime, &["config", "rollback", "1"]);
    assert!(!ok, "it rolled back to content that is gone: {said}");
    assert!(
        said.contains(&gone.display().to_string()),
        "the refusal named no directory: {said}"
    );
}
