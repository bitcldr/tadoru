//! `tadoru config` and `tadoru accounts` against a server that is running.
//!
//! The whole point of the socket path is that a change lands without stopping the
//! server, so this test runs the built binary twice: once as the server, and once as the
//! command. Nothing here reaches inside the crates, because what is being tested is the
//! thing an operator types (ADR-025, `06-config-cli.md`). One test runs a start alone, which
//! must refuse a state root that lost its pointer.

// A test panics where a program would answer, and that is the point of `expect` here:
// the message says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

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

/// A config root with a node file that keeps this test off anybody's ports, and one zone.
///
/// The zone is what makes `a_query` answerable with no upstream configured: the server holds
/// `example.test` itself, so the reply carries a record rather than a refusal. It is also the
/// only place these tests read a zone through the running binary, so it proves the two files
/// under `zones/` reach the query path.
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
    let zone = config.join("zones").join("example-test");
    std::fs::create_dir_all(&zone).expect("the zone directory can be made");
    std::fs::write(
        zone.join("zone.toml"),
        "name = \"example.test\"\nkind = \"primary\"\n",
    )
    .expect("zone.toml can be written");
    std::fs::write(
        zone.join("records.zone"),
        "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         @  IN A   127.0.0.1\n\
         ns IN A   127.0.0.1\n",
    )
    .expect("records.zone can be written");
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

/// Run one `tadoru` command against these roots.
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

/// A damaged `bootstrap.toml` does not stop the health check.
///
/// A supervisor runs `health` against a server that is answering. A refusal there restarts a
/// working server, and the restart reads the same file, so a typo in it became an outage. The
/// command says it could not read the file and looks for the socket anyway. Found by review.
#[test]
fn health_answers_with_a_damaged_bootstrap_file() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);

    let (ok, said) = run(dir.path(), &runtime, &["health"]);
    assert!(ok, "{said}");

    std::fs::write(config.join("bootstrap.toml"), "state_dir = [not toml\n")
        .expect("the file this test damages");
    let (ok, said) = run(dir.path(), &runtime, &["health"]);
    assert!(ok, "a damaged bootstrap.toml stopped the check: {said}");
    assert!(
        said.contains("bootstrap.toml"),
        "{said} says nothing about the file it could not read"
    );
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

/// The response code of one A query for `example.test` over UDP.
fn rcode_of(socket: &std::net::UdpSocket, address: &str, id: u16) -> u8 {
    socket
        .send_to(&a_query(id), address)
        .expect("the query goes out");
    let mut reply = [0u8; 512];
    let (read, _) = socket.recv_from(&mut reply).expect("an answer comes back");
    assert!(read >= 12, "{read} bytes are not a message");
    assert_eq!(
        u16::from_be_bytes([reply[0], reply[1]]),
        id,
        "another answer"
    );
    reply[3] & 0x0f
}

/// Apply the running `server.toml` with `query_from` of `[zones]` set to `ranges`.
fn query_from(dir: &Path, runtime: &Path, config: &Path, ranges: &str) {
    let running = std::fs::read_to_string(config.join("server.toml")).expect("server.toml");
    let base = match running.find("\n[zones]") {
        Some(at) => &running[..at],
        None => &running,
    };
    let mine = dir.join("mine.toml");
    std::fs::write(&mine, format!("{base}\n[zones]\nquery_from = {ranges}\n"))
        .expect("the file can be written");
    let (ok, said) = run(
        dir,
        runtime,
        &[
            "config",
            "apply",
            mine.to_str().expect("a path"),
            "--as-file",
            "server.toml",
        ],
    );
    assert!(ok, "apply was refused: {said}");
}

/// `query_from` of `[zones]` reaches the query path of a running server: a list without the
/// client hides the zone, and a list with it gets the answer again, with no restart
/// (`09-authoritative-zones/08-zone-defaults.md`). The zone `example.test` sits under the built-in
/// zone `test`, so a client outside the list gets the NXDOMAIN of that zone, as where no zone of
/// the operator is.
#[test]
fn query_from_lands_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);
    let address = listener(&config);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .expect("a read timeout");
    assert_eq!(
        rcode_of(&socket, &address, 1),
        0,
        "the zone answers at first"
    );

    query_from(dir.path(), &runtime, &config, "[\"192.0.2.0/24\"]");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["config", "show", "server.zones.query_from"],
    );
    assert!(ok && said.contains("192.0.2.0/24"), "show said: {said}");
    assert_eq!(
        rcode_of(&socket, &address, 2),
        3,
        "the NXDOMAIN of the built-in zone outside the list"
    );

    query_from(dir.path(), &runtime, &config, "[\"127.0.0.0/8\"]");
    assert_eq!(rcode_of(&socket, &address, 3), 0, "the answer inside it");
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

/// `validate` asks the running server, which checks the file against the configuration that runs,
/// and the answer says so. A file that the server refuses fails, and with the server stopped the
/// same command reads the file alone and says that too.
#[test]
fn validate_asks_the_running_server() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let server = start(dir.path(), &runtime);

    // The file that runs is a change that makes no revision.
    let running = config.join("server.toml");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["config", "validate", running.to_str().expect("a path")],
    );
    assert!(ok, "{said}");
    assert!(
        said.contains("valid. The running server checked it against revision"),
        "{said}"
    );
    assert!(
        said.contains("runs this already, so applying it makes no revision"),
        "{said}"
    );
    assert!(said.contains("The check binds no listener"), "{said}");

    // Another count of workers waits for a restart, and the answer names it.
    let elsewhere = dir.path().join("new");
    std::fs::create_dir_all(&elsewhere).expect("the directory can be made");
    let node = std::fs::read_to_string(config.join("node.toml")).expect("node.toml");
    let changed = elsewhere.join("node.toml");
    std::fs::write(&changed, format!("{node}udp_workers = 3\n")).expect("node.toml can be written");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "config",
            "validate",
            changed.to_str().expect("a path"),
            "--json",
        ],
    );
    assert!(ok, "{said}");
    let answer: serde_json::Value = serde_json::from_str(said.trim()).expect("one JSON document");
    assert_eq!(answer["checked_by"], "server", "{answer}");
    assert_eq!(answer["valid"], true, "{answer}");
    assert_eq!(answer["unchanged"], false, "{answer}");
    assert_eq!(answer["listeners_bound"], false, "{answer}");
    assert_eq!(
        answer["waits_for_restart"],
        serde_json::json!(["udp_workers"]),
        "{answer}"
    );

    // A refusal fails, and names the file that was sent.
    let refused = elsewhere.join("server.toml");
    std::fs::write(&refused, "max_retries = 900\n").expect("server.toml can be written");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["config", "validate", refused.to_str().expect("a path")],
    );
    assert!(!ok, "{said}");
    assert!(said.contains(&refused.display().to_string()), "{said}");
    assert!(said.contains("max_retries"), "{said}");
    assert!(said.contains("The running server refused"), "{said}");

    // A forward to this node's own listener: the running server refuses it, and `--alone` reads
    // the file alone, where nothing says which node it is for.
    let listen = node
        .lines()
        .find_map(|line| line.strip_prefix("listen = [\""))
        .and_then(|rest| rest.split('"').next())
        .expect("the listener of the test")
        .to_string();
    let forward = elsewhere.join("forward").join("server.toml");
    std::fs::create_dir_all(forward.parent().expect("a directory")).expect("the directory");
    std::fs::write(
        &forward,
        format!("[[forward]]\nsuffix = \"home.lan\"\nto = [\"{listen}\"]\n"),
    )
    .expect("server.toml can be written");
    let path = forward.to_str().expect("a path");
    let (ok, said) = run(dir.path(), &runtime, &["config", "validate", path]);
    assert!(!ok, "{said}");
    assert!(said.contains("The running server refused"), "{said}");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["config", "validate", "--alone", path],
    );
    assert!(ok, "{said}");
    assert!(
        said.contains("valid. Read alone, because --alone asks for that"),
        "{said}"
    );

    // With the server stopped, the same file is read alone.
    drop(server);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let _ = std::fs::remove_file(runtime.join("api.sock"));
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["config", "validate", changed.to_str().expect("a path")],
    );
    assert!(ok, "{said}");
    assert!(
        said.contains("valid. Read alone, because no server answers on"),
        "{said}"
    );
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

/// `config edit` of a name that the walk of the config root skips is refused with the words of
/// the write path before `$EDITOR` is looked up: with neither `$EDITOR` nor `$VISUAL` set, the
/// answer names the rule of the name and not the missing editor.
#[test]
fn a_skipped_name_is_refused_before_the_editor_is_looked_up() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());
    let output = Command::new(BINARY)
        .args(["config", "edit", ".server.toml", "--data-dir"])
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(&runtime)
        .env_remove("EDITOR")
        .env_remove("VISUAL")
        .output()
        .expect("the command runs");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{said}");
    assert!(
        said.contains(
            ".server.toml, setting payload: has a name that starts with `.`, and the walk of the \
             config root skips such a name, so a command cannot write this path. Choose another \
             name"
        ),
        "{said}"
    );
    assert!(!said.contains("EDITOR"), "{said}");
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

/// A rollback of revision `to` to the API of the server over `api.sock`, with `key` as its
/// `Idempotency-Key` and no `If-Match`, as `tadoru config rollback` sends it: the status, and the
/// revision and the command of the answer.
fn rollback_keyed(runtime: &Path, to: u64, key: &str) -> (u16, u64, String) {
    use std::io::Read as _;
    let mut stream = std::os::unix::net::UnixStream::connect(runtime.join("api.sock"))
        .expect("the socket answers");
    write!(
        stream,
        "POST /api/revisions/{to}/rollback HTTP/1.0\r\nHost: localhost\r\n\
         Idempotency-Key: {key}\r\nContent-Length: 0\r\n\r\n"
    )
    .expect("the request goes");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .expect("the answer reads");
    let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status");
    let document: serde_json::Value = serde_json::from_str(body).expect("a JSON body");
    let revision = document["revision"].as_u64().expect("a revision");
    let command = document["command"].as_str().expect("a command").to_owned();
    (status, revision, command)
}

/// The rule of the server that `tadoru config rollback` counts on: a rollback sent again with the
/// key of its first send gets the answer of the first, and makes no second revision. The same key
/// with another revision is a command of its own. Then the command itself lands through the
/// server. This holds the server, not the command: the tests of `cli.rs` hold that each run sends
/// one key at each of its tries.
#[test]
fn a_rollback_sent_again_with_its_key_makes_one_revision() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);

    // Revisions 2 and 3 on top of revision 1, which the start adopted.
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

    let (status, first, command) = rollback_keyed(&runtime, 1, "config-rollback-run");
    assert_eq!(status, 200, "the first send");
    assert_eq!(first, 4, "the first send made revision 4");
    assert_ne!(
        command,
        unkeyed(1, 3),
        "the key named the command, not the revision that ran"
    );
    let again = rollback_keyed(&runtime, 1, "config-rollback-run");
    assert_eq!(again, (200, first, command.clone()), "the send again");

    // The same key with another revision is a command of its own, and the next revision after the
    // first rollback: the send again made none.
    let (status, other, other_command) = rollback_keyed(&runtime, 2, "config-rollback-run");
    assert_eq!((status, other), (200, first + 1), "another revision");
    assert_ne!(other_command, command);

    let (ok, said) = run(dir.path(), &runtime, &["config", "rollback", "1"]);
    assert!(ok, "the rollback was refused: {said}");
    assert_eq!(
        said.trim(),
        format!("revision {} holds what revision 1 held", other + 1)
    );

    // The command sent a key of its own to the server: the row of its rollback is named by the
    // key, and not by the rollback and the revision that ran, as a request with no key is.
    let (status, _, history) = over_the_socket(&runtime, "/api/revisions");
    assert_eq!(status, 200, "{history}");
    let rows: serde_json::Value = serde_json::from_str(&history).expect("a JSON history");
    let row = rows
        .as_array()
        .expect("a list of revisions")
        .iter()
        .find(|row| row["revision"].as_u64() == Some(other + 1))
        .expect("the row of the rollback of the command");
    let named = row["command"].as_str().expect("a command");
    assert!(named.starts_with("api:"), "{named}");
    assert_ne!(named, unkeyed(1, other), "the command sent no key");
}

/// The name that the server gives a rollback to revision `to` with no key, while revision
/// `running` runs.
fn unkeyed(to: u64, running: u64) -> String {
    config::command_id("api", &config::Payload::Rollback { to }, running).to_string()
}

/// The address the server in this config root answers queries on.
fn listener(config: &Path) -> String {
    let node = std::fs::read_to_string(config.join("node.toml")).expect("node.toml");
    let line = node
        .lines()
        .find(|line| line.starts_with("listen"))
        .expect("node.toml names a listener");
    let opening = line.find('"').expect("a quoted address") + 1;
    let closing = line.rfind('"').expect("a quoted address");
    line[opening..closing].to_string()
}

/// One A query for `example.test`, as bytes on the wire.
///
/// Written here rather than through `dns-proto`, because what this test needs is a
/// question the server answers and a reply that is about it. `roots` writes an
/// `example.test` zone, so the server answers it with no upstream configured.
fn a_query(id: u16) -> Vec<u8> {
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    // Recursion desired, one question, nothing else.
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in ["example", "test"] {
        query.push(u8::try_from(label.len()).expect("a short label"));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    // Type A, class IN.
    query.extend_from_slice(&[0, 1, 0, 1]);
    query
}

/// Ask once, and say what came back.
fn ask(socket: &std::net::UdpSocket, address: &str, id: u16) -> Result<usize, String> {
    socket
        .send_to(&a_query(id), address)
        .map_err(|error| format!("sending query {id}: {error}"))?;
    let mut reply = [0u8; 512];
    let (read, _) = socket
        .recv_from(&mut reply)
        .map_err(|error| format!("query {id} went unanswered: {error}"))?;
    if read < 12 {
        return Err(format!(
            "query {id} got {read} bytes, which is not a message"
        ));
    }
    if u16::from_be_bytes([reply[0], reply[1]]) != id {
        return Err(format!("query {id} got an answer to another question"));
    }
    if reply[2] & 0x80 == 0 {
        return Err(format!("query {id} got something that is not a response"));
    }
    let answers = u16::from_be_bytes([reply[6], reply[7]]);
    if answers == 0 {
        return Err(format!("query {id} got no answer record"));
    }
    Ok(read)
}

/// Start `tadoru backup` and leave it running.
fn backup_of(dir: &Path, runtime: &Path, archive: &Path) -> Child {
    Command::new(BINARY)
        .arg("backup")
        .arg("--output")
        .arg(archive)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the backup starts")
}

/// Apply one change through the socket, as a whole file with a comment that makes it new.
///
/// A comment rather than a setting, so every change is valid and every one differs.
fn change(dir: &Path, runtime: &Path, running: &str, n: usize) -> (bool, String) {
    let file = dir.join(format!("change{n}.toml"));
    std::fs::write(&file, format!("{running}\n# change {n}\n")).expect("the file is written");
    run(
        dir,
        runtime,
        &[
            "config",
            "apply",
            file.to_str().expect("a path"),
            "--as-file",
            "server.toml",
        ],
    )
}

/// A change lands while a backup runs, and the archive is one a restore accepts.
///
/// This is one of the two tests `14-backup-restore.md` said were waiting for the online
/// backup. A change writes a new generation and prunes an old one, and the backup is
/// copying that same directory. The archive must hold whole generations or leave them out,
/// because a restore checks each one against its record and refuses the archive over a
/// single missing file.
///
/// The store is filled past the retention count first, so every change in the loop below
/// prunes. Without that, a change during a backup deletes nothing and the test proves
/// nothing. Found by review of the first version of this test.
///
/// What this proves is that the two run together and neither breaks the other. It does
/// not prove that pruning took a revision the backup was copying: that timing is not a
/// test's to arrange, and the rule for it is tested in `crates/state/src/backup.rs`.
#[test]
fn a_change_lands_while_a_backup_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let server = start(dir.path(), &runtime);
    let archive = dir.path().join("backup.tar.gz");
    let running = std::fs::read_to_string(config.join("server.toml")).expect("server.toml");

    // Twelve revisions, which is past the ten the store keeps.
    for n in 1..=12 {
        let (ok, said) = change(dir.path(), &runtime, &running, n);
        assert!(ok, "filling the store was refused: {said}");
    }

    // The backup, and changes for as long as it runs. Whether the backup was still
    // running is read **before** each change, so a change that follows a backup that
    // already ended is not counted as one that ran beside it. Found by review of the
    // first version of this test, which could pass with no overlap at all.
    let mut backup = backup_of(dir.path(), &runtime, &archive);
    let mut applied = 0;
    let mut beside = 0;
    let finished = loop {
        applied += 1;
        let running_still = backup.try_wait().expect("the backup can be waited on");
        let (ok, said) = change(dir.path(), &runtime, &running, 12 + applied);
        assert!(ok, "a change was refused while a backup ran: {said}");
        match running_still {
            Some(status) => break status,
            None if applied > 50 => panic!("the backup did not finish"),
            None => beside += 1,
        }
    };
    assert!(
        beside > 0,
        "the backup ended before the first change started, so nothing ran beside it"
    );
    let mut said = String::new();
    if let Some(output) = backup.stdout.as_mut() {
        use std::io::Read as _;
        let _ = output.read_to_string(&mut said);
    }
    if let Some(output) = backup.stderr.as_mut() {
        use std::io::Read as _;
        let _ = output.read_to_string(&mut said);
    }

    if !finished.success() {
        // A refusal is an allowed outcome. It has to say what to do, and it must leave no
        // archive behind for somebody to restore later.
        assert!(
            said.contains("again"),
            "the backup failed without saying to run it again: {said}"
        );
        assert!(
            !archive.exists(),
            "a refused backup left an archive: {said}"
        );
        return;
    }

    // The archive restores, which is where a generation with a file missing fails.
    drop(server);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let _ = std::fs::remove_file(runtime.join("api.sock"));
    std::fs::remove_dir_all(dir.path().join("state")).expect("the state root goes");
    std::fs::remove_dir_all(&config).expect("the config root goes");

    let (ok, restored) = run(
        dir.path(),
        &runtime,
        &["restore", archive.to_str().expect("a path"), "--yes"],
    );
    assert!(
        ok,
        "the archive taken beside a change does not restore: {restored}\n\
         the backup said: {said}"
    );

    let _restarted = start(dir.path(), &runtime);
    let (ok, shown) = run(
        dir.path(),
        &runtime,
        &["config", "show", "server.max_retries"],
    );
    assert!(ok, "the restored server refused a read: {shown}");
}

/// Queries are answered throughout a backup.
///
/// The other test `14-backup-restore.md` said was waiting. A backup copies the state
/// root, and the query path reads a snapshot in memory, so one has nothing to take from
/// the other. This asks before, during and after, and every question must be answered.
///
/// The store is filled first, so the backup has eleven generations and the databases to
/// copy. A backup that finishes before the first question inside the loop proves nothing,
/// so the test fails on that rather than passing quietly. Found by review.
#[test]
fn queries_are_answered_while_a_backup_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);
    let address = listener(&config);
    let archive = dir.path().join("backup.tar.gz");
    let running = std::fs::read_to_string(config.join("server.toml")).expect("server.toml");
    for n in 1..=12 {
        let (ok, said) = change(dir.path(), &runtime, &running, n);
        assert!(ok, "filling the store was refused: {said}");
    }

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket to ask from");
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("a read timeout");

    // One before, so a failure during the backup is about the backup.
    ask(&socket, &address, 1).expect("the server answers before the backup starts");

    let mut backup = backup_of(dir.path(), &runtime, &archive);
    let mut asked = 1u16;
    let mut during = 0;
    let finished = loop {
        asked += 1;
        ask(&socket, &address, asked).expect("the server answers while the backup runs");
        match backup.try_wait().expect("the backup can be waited on") {
            Some(status) => break status,
            // A query and a wait take microseconds, and the backup copies files, so the
            // loop is paced. Two hundred turns of it is twenty seconds.
            None if asked > 200 => panic!("the backup did not finish"),
            None => {
                during += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    };

    assert!(finished.success(), "the backup was refused");
    assert!(
        during > 0,
        "the backup finished before the first question, so no question was asked while it \
         ran"
    );
    ask(&socket, &address, asked + 1).expect("the server answers after the backup");
    assert!(archive.exists(), "no archive was written");
}

/// A restore beside a running server is refused, and it says to stop the server.
///
/// The way out differs per command: a `config` change has a path through the running server
/// (ADR-025) and a restore has none. One sentence for both told an operator to use an API route
/// that does not exist. Found by reading what the command prints beside what `manual/cli.md`
/// promises.
#[test]
fn a_restore_beside_a_running_server_says_to_stop_it() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);
    let archive = dir.path().join("backup.tar.gz");

    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["backup", "--output", archive.to_str().expect("a path")],
    );
    assert!(ok, "the backup was refused: {said}");

    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["restore", archive.to_str().expect("a path"), "--yes"],
    );
    assert!(!ok, "the restore was not refused: {said}");
    assert!(
        said.contains("is locked by another process"),
        "the refusal is not about the lock at all: {said}"
    );
    assert!(
        said.contains("Run this again, and start the server afterwards"),
        "the refusal does not say what to do: {said}"
    );
    assert!(
        !said.contains("management API"),
        "the refusal points at an API route that does not exist: {said}"
    );
}

/// `zone export` beside a running server reads the zone from the server, as it serves it, over
/// the socket. A zone that the server does not hold is refused with the server's own answer, and
/// the command reads nothing else. With the server stopped, the export reads the state root under
/// its lock and gives the same text.
#[test]
fn zone_export_reads_the_running_server() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());
    let server = start(dir.path(), &runtime);

    let (ok, online) = run(dir.path(), &runtime, &["zone", "export", "example-test"]);
    assert!(ok, "the export was refused: {online}");
    assert!(online.contains("$ORIGIN example.test."), "{online}");
    assert!(
        !online.contains("holds the lock"),
        "the export took the lock beside a server: {online}"
    );

    let (ok, said) = run(dir.path(), &runtime, &["zone", "export", "other-test"]);
    assert!(
        !ok,
        "a zone that the server does not hold was exported: {said}"
    );
    assert!(
        said.contains("the running server answers 404"),
        "the refusal is not the server's answer: {said}"
    );

    // A stop as a supervisor stops it, so the server folds its log in before it ends.
    let mut server = server;
    let stopped = Command::new("kill")
        .args(["-TERM", &server.process.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(stopped.success());
    server.process.wait().expect("the server ends");
    let (ok, offline) = run(dir.path(), &runtime, &["zone", "export", "example-test"]);
    assert!(ok, "the export with no server was refused: {offline}");
    assert!(offline.contains("holds the lock"), "{offline}");
    let text = |said: &str| {
        said.lines()
            .filter(|line| !line.starts_with("tadoru zone export:"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(
        text(&online),
        text(&offline),
        "the server and the files differ"
    );
}

/// `zone import` beside a running server goes over the socket (ADR-150): `--name` makes the zone,
/// which the server serves at once, `--replace` replaces its records, and the same `--name` again
/// is refused with the note that no try of that run made it. The command sends a key, so the same
/// file again is a revision of its own. An import whose standard output is gone still lands and
/// ends well: it reports after the revision landed, and a broken pipe does not decide the outcome.
#[test]
fn zone_import_lands_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);
    let records = |serial: u32, extra: &str| {
        format!(
            "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. ( {serial} 3600 600 604800 300 )\n\
             @ IN NS ns.other.test.\nns IN A 127.0.0.1\n{extra}"
        )
    };
    let file = dir.path().join("other.zone");
    std::fs::write(&file, records(1, "www IN A 192.0.2.80\n")).expect("the file can be written");
    let file = file.to_str().expect("a path of text");

    let import = ["zone", "import", "other-test", "--name", "other.test", file];
    let (ok, said) = run(dir.path(), &runtime, &import);
    assert!(ok, "the import was refused: {said}");
    assert!(said.contains("revision"), "{said}");
    assert!(
        !said.contains("holds the lock"),
        "the import took the lock: {said}"
    );
    let (ok, exported) = run(dir.path(), &runtime, &["zone", "export", "other-test"]);
    assert!(ok, "{exported}");
    assert!(
        exported.contains("192.0.2.80"),
        "the server does not serve it: {exported}"
    );

    let (ok, said) = run(dir.path(), &runtime, &import);
    assert!(!ok, "a second make went through: {said}");
    assert!(said.contains("No try of this run made it"), "{said}");

    std::fs::write(
        dir.path().join("other.zone"),
        records(2, "www IN A 192.0.2.81\n"),
    )
    .expect("the file can be written");
    let replace = ["zone", "import", "other-test", "--replace", file];
    let (ok, said) = run(dir.path(), &runtime, &replace);
    assert!(ok, "the replace was refused: {said}");
    let (ok, exported) = run(dir.path(), &runtime, &["zone", "export", "other-test"]);
    assert!(ok, "{exported}");
    assert!(
        exported.contains("192.0.2.81") && !exported.contains("192.0.2.80"),
        "{exported}"
    );
    let (ok, said) = run(dir.path(), &runtime, &replace);
    assert!(ok, "the same file again was refused: {said}");
    assert!(said.contains("revision"), "{said}");

    std::fs::write(
        dir.path().join("other.zone"),
        records(3, "www IN A 192.0.2.82\n"),
    )
    .expect("the file can be written");
    let mut closed = Command::new(BINARY)
        .args(replace)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(&runtime)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the command runs");
    drop(closed.stdout.take());
    let status = closed.wait().expect("the command ends");
    let mut stderr = String::new();
    if let Some(mut pipe) = closed.stderr.take() {
        let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
    }
    assert!(
        status.success(),
        "a closed standard output failed it: {stderr}"
    );
    let (ok, exported) = run(dir.path(), &runtime, &["zone", "export", "other-test"]);
    assert!(ok, "{exported}");
    assert!(exported.contains("192.0.2.82"), "{exported}");
}

/// `zone export` beside a server that stops the zone for its journal gives the server's answer,
/// 503, and reads nothing else. The journal is damaged while the server is stopped, so the next
/// start stops the zone.
#[test]
fn zone_export_beside_a_stopped_zone_gives_the_answer_of_the_server() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());
    let mut server = start(dir.path(), &runtime);
    let stopped = Command::new("kill")
        .args(["-TERM", &server.process.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(stopped.success());
    server.process.wait().expect("the server ends");
    let zone = dir.path().join("state").join("zones").join("example-test");
    std::fs::create_dir_all(&zone).expect("the directory of the zone");
    std::fs::write(zone.join("updates.jnl"), [0x55; 200]).expect("a damaged journal");
    let _server = start(dir.path(), &runtime);

    let (ok, said) = run(dir.path(), &runtime, &["zone", "export", "example-test"]);
    assert!(!ok, "a zone that the server stops was exported: {said}");
    assert!(
        said.contains("the running server answers 503"),
        "the refusal is not the server's answer: {said}"
    );
}

/// `tadoru health` exits zero against a running server, and non-zero with none.
///
/// The exit code is the interface, because a container health check and a systemd
/// `ExecStartPost` read a code rather than a line
/// (`04-blocking-and-first-deploy/13-packaging-basics.md`).
#[test]
fn health_reads_a_running_server_and_says_so() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_, runtime) = roots(dir.path());

    // With no server, the command fails and says where it looked.
    let (ok, said) = run(dir.path(), &runtime, &["health"]);
    assert!(!ok, "a health check with no server must not pass: {said}");
    assert!(said.contains("no server is answering"), "{said}");
    assert!(said.contains(runtime.to_string_lossy().as_ref()), "{said}");

    let _server = start(dir.path(), &runtime);

    let (ok, said) = run(dir.path(), &runtime, &["health"]);
    assert!(ok, "the server is serving: {said}");
    assert!(said.starts_with("ok, revision "), "{said}");

    // `--json` prints what the endpoint said, so a script reads the fields rather than the line.
    let (ok, said) = run(dir.path(), &runtime, &["health", "--json"]);
    assert!(ok, "{said}");
    let answer: serde_json::Value =
        serde_json::from_str(said.trim()).expect("the json form is json");
    assert_eq!(
        answer.get("live").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert!(
        answer
            .get("revision")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|revision| revision > 0),
        "{said}"
    );
}

/// A change refused in the past does not make the health check fail.
///
/// The endpoint carries the newest refusal and keeps carrying it after the server recovers. A
/// check that failed on it would call a server unhealthy for ever, because of one bad edit
/// (`04-blocking-and-first-deploy/13-packaging-basics.md`).
#[test]
fn a_refused_change_in_the_past_does_not_fail_the_health_check() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);

    // A `[[forward]]` for the name this test's own zone holds. The command line checks one file,
    // and this file is valid on its own, so the refusal comes from the server and lands in the
    // record the health endpoint reads. A value outside its range never reaches the server, because
    // the command line refuses that itself.
    let bad = dir.path().join("bad.toml");
    std::fs::write(
        &bad,
        "[[forward]]\nsuffix = \"example.test\"\nto = [\"192.168.1.1\"]\n",
    )
    .expect("the file writes");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "config",
            "apply",
            bad.to_str().expect("a path"),
            "--as-file",
            "server.toml",
        ],
    );
    assert!(!ok, "a zone of this server's own holds that name: {said}");

    // Then a good one, so the server is serving a revision again.
    let good = dir.path().join("good.toml");
    std::fs::write(&good, "max_retries = 5\n").expect("the file writes");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "config",
            "apply",
            good.to_str().expect("a path"),
            "--as-file",
            "server.toml",
        ],
    );
    assert!(ok, "{said}");

    let (ok, said) = run(dir.path(), &runtime, &["health"]);
    assert!(
        ok,
        "a refusal in the past is not a reason to restart: {said}"
    );
    assert!(said.contains("a past change was refused"), "{said}");

    // And the record the line reads is the refusal this test made, which `--json` shows whole.
    let (ok, json) = run(dir.path(), &runtime, &["health", "--json"]);
    assert!(ok, "{json}");
    let answer: serde_json::Value =
        serde_json::from_str(json.trim()).expect("the json form is json");
    let problem = answer
        .get("last_failure")
        .and_then(|failure| failure.get("problem"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    assert!(problem.contains("forward[0].suffix"), "{json}");
    let _ = config;
}

/// A start with no pointer, where the store of the generations holds a revision or only an entry
/// named like one, stops before it adopts anything, and it writes no pointer. An adopt there hides
/// the marks that keep an unfinished update waiting, and the next start discards the update.
#[test]
fn a_start_with_a_lost_pointer_adopts_nothing() {
    for (entry, said_here) in [
        ("1", "generations up to revision 1"),
        ("5", "an entry named like a revision"),
    ] {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let (_config, runtime) = roots(dir.path());
        let store = dir.path().join("state").join("generations");
        std::fs::create_dir_all(&store).expect("the store can be made");
        if entry == "1" {
            std::fs::create_dir(store.join(entry)).expect("a revision directory");
        } else {
            std::fs::write(store.join(entry), b"").expect("an entry named like a revision");
        }

        let log = dir.path().join("start.log");
        let mut process = Command::new(BINARY)
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--runtime-dir")
            .arg(&runtime)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).expect("the log can be made"))
            .spawn()
            .expect("the server starts");
        let mut status = None;
        for _ in 0..600 {
            status = process.try_wait().expect("the process can be read");
            if status.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let Some(status) = status else {
            let _ = process.kill();
            let _ = process.wait();
            panic!("the server started over a lost pointer with {entry} in the store");
        };
        let said = std::fs::read_to_string(&log).expect("the log can be read");
        assert!(!status.success(), "the start went on: {said}");
        assert!(
            said.contains("names no active revision") && said.contains(said_here),
            "the refusal did not say why: {said}"
        );
        assert!(!store.join("current").exists(), "a pointer was written");
    }
}

/// One request to the API of the server over `api.sock`, as HTTP/1.0 so the answer is not chunked:
/// the status, the entity tag and the body.
fn over_the_socket(runtime: &Path, path: &str) -> (u16, Option<String>, String) {
    use std::io::Read as _;
    let mut stream = std::os::unix::net::UnixStream::connect(runtime.join("api.sock"))
        .expect("the socket answers");
    write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").expect("the request goes");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .expect("the answer reads");
    let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status");
    let tag = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("etag")
            .then(|| value.trim().to_owned())
    });
    (status, tag, body.to_owned())
}

/// A change of `body` to the API of the server over `api.sock`, by `method` at `path`, written
/// against the entity tag `against`: the status and the body.
fn change_over_the_socket(
    runtime: &Path,
    method: &str,
    path: &str,
    against: &str,
    body: &str,
) -> (u16, String) {
    use std::io::Read as _;
    let mut stream = std::os::unix::net::UnixStream::connect(runtime.join("api.sock"))
        .expect("the socket answers");
    write!(
        stream,
        "{method} {path} HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         If-Match: {against}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .expect("the request goes");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .expect("the answer reads");
    let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status");
    (status, body.to_owned())
}

/// A version of the records from before a restore is a conflict after it, where the restore
/// brings the same revision number back for other records. A restore puts the ledger of the
/// archive back, so the revision that records it is the one after the last of the archive, a
/// number that the server gave before to records of the zone that the archive does not hold. The
/// restore runs in place, over the state root with its later generation. The version names the
/// record of the revision by its nonce, so the page of a cursor from before is refused rather than
/// read as the same records (RC1-002, RCN1-01, RV1-003). The entity tag of a read names the
/// record as well, so a change written against a tag from before the restore is the conflict of a
/// stale tag, and one written against a read after it applies (ADR-099).
#[test]
fn a_version_from_before_a_restore_is_a_conflict_after_it() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let archive = dir.path().join("backup.tar.gz");
    let stop = |mut server: Server| {
        let stopped = Command::new("kill")
            .args(["-TERM", &server.process.id().to_string()])
            .status()
            .expect("kill runs");
        assert!(stopped.success());
        server.process.wait().expect("the server ends");
        let _ = std::fs::remove_file(runtime.join("api.sock"));
    };
    let server = start(dir.path(), &runtime);
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["backup", "--output", archive.to_str().expect("a path")],
    );
    assert!(ok, "the backup was refused: {said}");
    let (status, _, archived) = over_the_socket(&runtime, "/api/zones/example-test/records");
    assert_eq!(status, 200, "{archived}");
    stop(server);

    // Other records of the zone after the backup. The start takes the edit as a revision.
    let records = config.join("zones/example-test/records.zone");
    let mut text = std::fs::read_to_string(&records).expect("records.zone");
    text.push_str("www IN A 127.0.0.2\n");
    std::fs::write(&records, text).expect("records.zone can be written");
    let server = start(dir.path(), &runtime);
    let (status, before, body) = over_the_socket(&runtime, "/api/zones/example-test");
    assert_eq!(status, 200, "{body}");
    let (status, _, edited) = over_the_socket(&runtime, "/api/zones/example-test/records");
    assert_eq!(status, 200, "{edited}");
    assert!(edited.contains("www.example.test."), "{edited}");
    let version_of = |body: &str| {
        let page: serde_json::Value = serde_json::from_str(body).expect("a page");
        page["version"].as_str().expect("a version").to_owned()
    };
    let (status, _, body) = over_the_socket(&runtime, "/api/zones/example-test/records?limit=1");
    assert_eq!(status, 200, "{body}");
    let old = version_of(&body);
    stop(server);

    // The archive back in place, over the state root with the later generation.
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["restore", archive.to_str().expect("a path"), "--yes"],
    );
    assert!(ok, "the restore was refused: {said}");
    let _restarted = start(dir.path(), &runtime);

    let (status, after, body) = over_the_socket(&runtime, "/api/zones/example-test");
    assert_eq!(status, 200, "{body}");
    // The entity tag names the revision and its record (ADR-099): the same number, another record.
    let revision_of = |tag: &Option<String>| {
        let tag = tag.as_deref().expect("an entity tag");
        let (revision, _) = tag
            .trim_matches('"')
            .split_once('.')
            .expect("a revision and a record");
        revision.to_owned()
    };
    assert_eq!(
        revision_of(&after),
        revision_of(&before),
        "the restore gave the revision number again"
    );
    assert_ne!(
        after, before,
        "the tag from before the restore names its record"
    );
    let enable = r#"{"enabled": true}"#;
    let (status, body) = change_over_the_socket(
        &runtime,
        "PATCH",
        "/api/zones/example-test",
        before.as_deref().expect("a tag"),
        enable,
    );
    assert_eq!(
        status, 409,
        "a change against a tag from before the restore: {body}"
    );
    assert!(body.contains("stale-revision"), "{body}");
    let (status, body) = change_over_the_socket(
        &runtime,
        "PATCH",
        "/api/zones/example-test",
        after.as_deref().expect("a tag"),
        enable,
    );
    assert_eq!(
        status, 200,
        "a change against the tag of a read after the restore: {body}"
    );
    let (status, _, restored) = over_the_socket(&runtime, "/api/zones/example-test/records");
    assert_eq!(status, 200, "{restored}");
    assert!(!restored.contains("www.example.test."), "{restored}");
    let stale = format!("/api/zones/example-test/records?limit=1&from=1&version={old}");
    let (status, _, body) = over_the_socket(&runtime, &stale);
    assert_eq!(
        status, 409,
        "a page of the records from before the restore: {body}"
    );
    let (status, _, body) = over_the_socket(&runtime, "/api/zones/example-test/records?limit=1");
    assert_eq!(status, 200, "{body}");
    assert_ne!(version_of(&body), old);
}

/// `zone change` beside a running server reads the version, lands the change under a key of its
/// own, and `zone records` shows it. A change written against the version from before it is a
/// `409 version-moved`, and a second run makes a new key: it lands another change, where one key
/// for two bodies would be a `422 key-reused` (ADR-095 Decision 11).
#[test]
fn zone_change_lands_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);
    let (status, before, body) =
        over_the_socket(&runtime, "/api/zones/example-test/records?limit=1");
    assert_eq!(status, 200, "{body}");
    let before = before.expect("an entity tag");

    let first = [
        "zone",
        "change",
        "example-test",
        "--add",
        "www.example.test. IN A 127.0.0.2",
        "--ttl",
        "ns.example.test.",
        "A",
        "600",
    ];
    let (ok, said) = run(dir.path(), &runtime, &first);
    assert!(ok, "the change was refused: {said}");
    assert!(said.contains("2 lines acted"), "{said}");
    let (ok, records) = run(dir.path(), &runtime, &["zone", "records", "example-test"]);
    assert!(ok, "{records}");
    assert!(
        records.contains("www.example.test. 3600 IN A 127.0.0.2"),
        "{records}"
    );
    assert!(
        records.contains("ns.example.test. 600 IN A 127.0.0.1"),
        "{records}"
    );

    // The version from before the change is stale now.
    let (status, body) = {
        use std::io::Read as _;
        let request = r#"{"add":["old.example.test. IN A 127.0.0.3"]}"#;
        let mut stream = std::os::unix::net::UnixStream::connect(runtime.join("api.sock"))
            .expect("the socket answers");
        write!(
            stream,
            "POST /api/zones/example-test/records HTTP/1.0\r\nHost: localhost\r\n\
             Content-Type: application/json\r\nIdempotency-Key: stale-1\r\nIf-Match: {before}\r\n\
             Content-Length: {}\r\n\r\n{request}",
            request.len()
        )
        .expect("the request goes");
        let mut answer = String::new();
        stream
            .read_to_string(&mut answer)
            .expect("the answer reads");
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status");
        (status, body.to_owned())
    };
    assert_eq!(status, 409, "{body}");
    assert!(body.contains("version-moved"), "{body}");

    // Another run, another body, another key.
    let second = [
        "zone",
        "change",
        "example-test",
        "--off",
        "www.example.test. IN A 127.0.0.2",
    ];
    let (ok, said) = run(dir.path(), &runtime, &second);
    assert!(ok, "the second change was refused: {said}");
    let (_, records) = run(dir.path(), &runtime, &["zone", "records", "example-test"]);
    assert!(records.contains(";off www.example.test."), "{records}");

    // A line that names no record of the zone is refused and says which.
    let absent = [
        "zone",
        "change",
        "example-test",
        "--off",
        "nope.example.test. IN A 127.0.0.9",
    ];
    let (ok, said) = run(dir.path(), &runtime, &absent);
    assert!(!ok, "{said}");
    assert!(said.contains("line 1 of --off"), "{said}");
}

/// `zone change --replace` takes the record of a set that no line of the run names, and
/// `--comment` with `--expires` of one record land as one note, which the page of the records
/// shows. The same note again is in effect already, and `--no-comment` with `--no-expires` clears
/// both (11.01 task 26a). Break: the options make no item, or two notes of one record.
#[test]
fn zone_change_replaces_a_set_and_notes_a_record() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    std::fs::write(
        config.join("zones/example-test/zone.toml"),
        "name = \"example.test\"\nkind = \"primary\"\nrecord_expiry = true\n",
    )
    .expect("zone.toml can be written");
    let _server = start(dir.path(), &runtime);
    let change = |words: &[&str]| {
        let arguments = [&["zone", "change", "example-test"][..], words].concat();
        run(dir.path(), &runtime, &arguments)
    };
    let two = "www.example.test. IN A 127.0.0.2";
    let three = "www.example.test. IN A 127.0.0.3";
    let (ok, said) = change(&["--add", two, "--add", three]);
    assert!(ok, "{said}");
    let (ok, said) = change(&["--replace", "www.example.test.", "A", "--add", three]);
    assert!(ok, "the replace was refused: {said}");
    assert!(said.contains("1 line acted, 1 in effect already"), "{said}");
    let (ok, records) = run(dir.path(), &runtime, &["zone", "records", "example-test"]);
    assert!(ok, "{records}");
    assert!(!records.contains("127.0.0.2"), "{records}");
    assert!(records.contains("127.0.0.3"), "{records}");

    let note = [
        "--comment",
        three,
        "the web",
        "--expires",
        three,
        "2099-01-01T00:00:00Z",
    ];
    let (ok, said) = change(&note);
    assert!(ok, "the note was refused: {said}");
    assert!(said.contains("1 line acted"), "one note: {said}");
    let line_of_www = || {
        let (status, _, body) = over_the_socket(&runtime, "/api/zones/example-test/records");
        assert_eq!(status, 200, "{body}");
        let page: serde_json::Value = serde_json::from_str(&body).expect("a page");
        page["records"]
            .as_array()
            .expect("records")
            .iter()
            .find(|line| {
                line["record"]
                    .as_str()
                    .is_some_and(|record| record.starts_with("www.example.test."))
            })
            .cloned()
            .expect("the record of www")
    };
    let www = line_of_www();
    assert_eq!(www["comment"], "the web", "{www}");
    assert_eq!(www["expires_at"], 4_070_908_800_u64, "{www}");
    let (ok, said) = change(&note);
    assert!(ok, "{said}");
    assert!(said.contains("every line is in effect already"), "{said}");
    let (ok, said) = change(&["--no-comment", three, "--no-expires", three]);
    assert!(ok, "the clear was refused: {said}");
    let www = line_of_www();
    assert!(www.get("comment").is_none(), "{www}");
    assert!(www.get("expires_at").is_none(), "{www}");
}

/// `zone import --merge` beside a running server adds the records of a file and keeps the other
/// records of the zone, the same file again is in effect already, and `--replace-sets` takes the
/// record of a set that the file does not hold. A refusal at a record of the file names its line
/// (11.01 task 26b). Break: the merge goes to the route without `replace`, or reads no counts.
#[test]
fn zone_import_merges_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);
    let file = dir.path().join("more.zone");
    std::fs::write(&file, "$TTL 300\nwww IN A 127.0.0.2\nmail IN A 127.0.0.4\n")
        .expect("the file can be written");
    let path = file.to_string_lossy().into_owned();
    let merge = |words: &[&str]| {
        let arguments = [
            &["zone", "import", "example-test", "--merge"][..],
            words,
            &[&path],
        ]
        .concat();
        run(dir.path(), &runtime, &arguments)
    };
    let (ok, said) = merge(&[]);
    assert!(ok, "the merge was refused: {said}");
    assert!(
        said.contains("2 added, 0 removed, 0 in effect already, 0 skipped"),
        "{said}"
    );
    let (ok, said) = merge(&[]);
    assert!(ok, "{said}");
    assert!(said.contains("is in effect already"), "{said}");

    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "zone",
            "change",
            "example-test",
            "--add",
            "www.example.test. IN A 127.0.0.3",
        ],
    );
    assert!(ok, "{said}");
    let (ok, said) = merge(&["--replace-sets"]);
    assert!(ok, "the merge of the sets was refused: {said}");
    assert!(
        said.contains("0 added, 1 removed, 2 in effect already"),
        "{said}"
    );
    let (ok, records) = run(dir.path(), &runtime, &["zone", "records", "example-test"]);
    assert!(ok, "{records}");
    assert!(!records.contains("127.0.0.3"), "{records}");
    assert!(
        records.contains("www.example.test. 300 IN A 127.0.0.2"),
        "{records}"
    );
    assert!(
        records.contains("ns.example.test."),
        "the zone keeps its other records: {records}"
    );

    std::fs::write(
        &file,
        "$TTL 300\nmail IN A 127.0.0.4\nwww IN CNAME web.example.net.\n",
    )
    .expect("the file can be written");
    let (ok, said) = merge(&[]);
    assert!(!ok, "{said}");
    assert!(said.contains(&format!("line 3 of {path}")), "{said}");
}

/// `zone import --name --serial` beside a running server makes the zone with `serial` in its
/// `zone.toml`, and `--serial` without `--name` is refused before any request (11.01 task 26,
/// decision 220). Break: the query leaves out `serial`.
#[test]
fn zone_import_writes_the_serial_scheme_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);
    let file = dir.path().join("other.zone");
    std::fs::write(
        &file,
        "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. ( 1 3600 600 604800 300 )\n\
         @ IN NS ns.other.test.\nns IN A 127.0.0.1\n",
    )
    .expect("the file can be written");
    let file = file.to_str().expect("a path of text");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "zone",
            "import",
            "other-test",
            "--name",
            "other.test",
            "--serial",
            "date",
            file,
        ],
    );
    assert!(ok, "the import was refused: {said}");
    let meta = std::fs::read_to_string(config.join("zones/other-test/zone.toml"))
        .expect("the zone.toml of the new zone");
    assert!(meta.contains("serial = \"date\""), "{meta}");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &[
            "zone",
            "import",
            "example-test",
            "--replace",
            "--serial",
            "date",
            file,
        ],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("--serial"), "{said}");
}

/// Run one `tadoru` command with `editor` as `$EDITOR`.
fn run_editing(dir: &Path, runtime: &Path, editor: &Path, arguments: &[&str]) -> (bool, String) {
    let output = Command::new(BINARY)
        .args(arguments)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .env("EDITOR", editor)
        .output()
        .expect("the command runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), said)
}

/// `edit`, `apply`, `validate` and `show` of `blocking.toml` and `clients.toml` on a running server
/// whose configuration holds neither file (`10-web-console/05-blocking-and-clients.md`). The edit
/// starts from the empty text and adds the file, and the same apply twice is one revision.
#[test]
fn the_two_files_change_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (config, runtime) = roots(dir.path());
    // A first start writes both files. A start without them takes their deletion.
    drop(start(dir.path(), &runtime));
    std::thread::sleep(std::time::Duration::from_millis(300));
    let _ = std::fs::remove_file(runtime.join("api.sock"));
    for name in ["blocking.toml", "clients.toml"] {
        std::fs::remove_file(config.join(name)).expect("the file of the first start");
    }
    let _server = start(dir.path(), &runtime);
    let (ok, shown) = run(dir.path(), &runtime, &["config", "show"]);
    assert!(ok, "{shown}");
    assert!(!shown.contains("--- clients.toml ---"), "{shown}");
    assert!(!shown.contains("--- blocking.toml ---"), "{shown}");

    // An editor that records what it opened, then writes one client.
    let opened = dir.path().join("opened");
    let editor = dir.path().join("editor.sh");
    std::fs::write(
        &editor,
        format!(
            "#!/bin/sh\ncp \"$1\" '{}'\nprintf '[[client]]\\nname = \"tv\"\\naddresses = [\"192.168.1.20\"]\\n' > \"$1\"\n",
            opened.display()
        ),
    )
    .expect("the editor can be written");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755))
            .expect("the editor can be run");
    }
    let (ok, said) = run_editing(
        dir.path(),
        &runtime,
        &editor,
        &["config", "edit", "clients.toml"],
    );
    assert!(ok, "edit was refused: {said}");
    assert!(said.contains("revision"), "edit said: {said}");
    assert_eq!(std::fs::read_to_string(&opened).expect("opened"), "");
    let (ok, shown) = run(dir.path(), &runtime, &["config", "show"]);
    assert!(ok, "{shown}");
    assert!(
        shown.contains("--- clients.toml ---") && shown.contains("192.168.1.20"),
        "{shown}"
    );

    // `apply` adds `blocking.toml`, and the same text again makes no revision.
    let blocking = dir.path().join("blocking.toml");
    std::fs::write(&blocking, "[[block]]\nname = \"ads.example.net\"\n").expect("blocking.toml");
    let apply = ["config", "apply", blocking.to_str().expect("a path")];
    let (ok, said) = run(dir.path(), &runtime, &apply);
    assert!(ok, "apply was refused: {said}");
    assert!(said.contains("revision"), "apply said: {said}");
    let (ok, said) = run(dir.path(), &runtime, &apply);
    assert!(ok, "the second apply was refused: {said}");
    assert!(said.contains("blocking.toml is unchanged"), "{said}");

    // The server checks `clients.toml`, and the answer names no listener.
    let clients = dir.path().join("clients.toml");
    std::fs::write(
        &clients,
        "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.21\"]\n",
    )
    .expect("clients.toml");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["config", "validate", clients.to_str().expect("a path")],
    );
    assert!(ok, "{said}");
    assert!(
        said.contains("valid. The running server checked it against revision"),
        "{said}"
    );
    assert!(!said.contains("binds no listener"), "{said}");
}

/// A `clients.toml` whose group names a source that `blocking.toml` does not define reads well
/// alone, and the running server refuses it, in the check and in the apply, twice. The
/// configuration does not move.
#[test]
fn the_running_server_refuses_a_clients_file_that_blocking_does_not_match() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (_config, runtime) = roots(dir.path());
    let _server = start(dir.path(), &runtime);
    let (_, before) = run(dir.path(), &runtime, &["config", "show"]);

    let clients = dir.path().join("clients.toml");
    std::fs::write(
        &clients,
        "[[group]]\nname = \"kids\"\nsources = [\"nope\"]\n",
    )
    .expect("clients.toml");
    let path = clients.to_str().expect("a path");
    let (ok, said) = run(
        dir.path(),
        &runtime,
        &["config", "validate", "--alone", path],
    );
    assert!(ok, "{said}");
    let (ok, said) = run(dir.path(), &runtime, &["config", "validate", path]);
    assert!(!ok, "{said}");
    assert!(said.contains("The running server refused"), "{said}");
    for attempt in 1..=2 {
        let (ok, said) = run(dir.path(), &runtime, &["config", "apply", path]);
        assert!(!ok, "attempt {attempt}: {said}");
        assert!(said.contains("nope"), "attempt {attempt}: {said}");
    }
    let (_, after) = run(dir.path(), &runtime, &["config", "show"]);
    assert_eq!(
        before.lines().next(),
        after.lines().next(),
        "the revision moved"
    );
}
