//! `tadoru rewrite`, the built binary: a stopped root is
//! rewritten and the server starts on it, a running server keeps it out, the mark of a restore and
//! a start that did not finish refuse it, `--only` names its store and refuses the query log, which
//! needs no rewrite, and an account command holds the rewrite of the state file. No run and no
//! start touches a file of the old query log, `telemetry.sqlite`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[cfg(debug_assertions)]
mod common;
#[path = "common/free_locks.rs"]
mod free_locks;

use std::io::{BufRead as _, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
#[cfg(debug_assertions)]
use std::process::Child;
use std::process::{Command, Output, Stdio};
#[cfg(debug_assertions)]
use std::sync::mpsc::Receiver;
use std::time::Duration;

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// `tadoru rewrite` on `dir` with `args`, run to its end.
fn rewrite(dir: &Path, args: &[&str]) -> Output {
    Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .arg("rewrite")
        .args(args)
        .output()
        .expect("the binary runs")
}

/// The outer limit of a command that [`rewrite_within`] runs. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// [`rewrite`] within [`LIMIT`]: past it the command is killed and reaped, and the test fails with
/// what the command wrote.
fn rewrite_within(dir: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .arg("rewrite")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary runs");
    let read = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = read(child.stdout.take().map(|pipe| Box::new(pipe) as _));
    let stderr = read(child.stderr.take().map(|pipe| Box::new(pipe) as _));
    let began = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("a status") {
            break Some(status);
        }
        if began.elapsed() >= LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout.join().expect("the output");
    let stderr = stderr.join().expect("the errors");
    match status {
        Some(status) => Output {
            status,
            stdout,
            stderr,
        },
        None => panic!(
            "tadoru rewrite {args:?} did not end within {LIMIT:?}, so it was killed:\n{}\n{}",
            text(&stdout),
            text(&stderr)
        ),
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A state root under `dir` with the state file and `telemetry.sqlite`, the query log of an older
/// build, made by their own opens, and the files of the accounts and of the ledger of an older
/// build. No rewrite touches a file of an older build.
fn stores(dir: &Path) -> std::path::PathBuf {
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(dir.join("run")).unwrap();
    // The lock of the state root, as a start makes it: a rewrite makes none.
    drop(state::Owner::take(&state).unwrap());
    state::testing::state_file(&state).unwrap();
    state::testing::older_accounts_file(&state).unwrap();
    state::testing::older_ledger_file(&state).unwrap();
    free_locks::await_free_locks(&state);
    // The file of the query log of an older build: plain bytes, since no build opens it.
    std::fs::write(
        state.join(query_log::FILE),
        b"the query log of an older build",
    )
    .unwrap();
    state
}

/// The bytes of each file of an older build that stands under `state`, by name. A rewrite never
/// reads or changes one.
fn older_files(state: &Path) -> Vec<(&'static str, Option<Vec<u8>>)> {
    state::older_build::FILES
        .iter()
        .map(|name| (*name, std::fs::read(state.join(name)).ok()))
        .collect()
}

/// The inode of the state file and of `telemetry.sqlite` of an older build under `state`, where
/// each is there, by its name: the rewrite replaces the first and never the second.
fn inodes(state: &Path) -> Vec<(String, Option<u64>)> {
    [state::STATE_FILE, query_log::FILE]
        .iter()
        .map(|name| {
            let inode = std::fs::metadata(state.join(name))
                .ok()
                .map(|metadata| metadata.ino());
            ((*name).to_owned(), inode)
        })
        .collect()
}

/// A server that a test started. Its drop kills it and reaps it, so a test that fails leaves no
/// server running.
#[cfg(debug_assertions)]
struct Server(Child);

#[cfg(debug_assertions)]
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// What the steps of [`started`] give when the query log says that it is open: its store is then at
/// the newest version, and ready.
#[cfg(debug_assertions)]
const QUERY_LOG_OPEN: &str = "query log open";

/// A server on `dir` that listens on `port` alone, and the steps of its start as it logs them,
/// with [`QUERY_LOG_OPEN`] among them. Where `gate` names a file, the start of the query log waits
/// with its tree made, before its flow runs, while the file is there.
// The gate across processes is built only with debug assertions.
#[cfg(debug_assertions)]
fn started(dir: &Path, port: u16, gate: Option<&Path>) -> (Server, Receiver<String>) {
    let config = dir.join("config");
    let runtime = dir.join("run");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::write(
        config.join("node.toml"),
        format!("listen = [\"127.0.0.1:{port}\"]\nmetrics_listen = \"\"\nlog_format = \"json\"\n"),
    )
    .unwrap();
    let mut command = Command::new(BINARY);
    command
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(&runtime)
        .env(
            "TADORU_LOG",
            "warn,tadoru::start=debug,state::telemetry=info",
        )
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(gate) = gate {
        let mut asked =
            std::ffi::OsString::from(format!("{}:", query_log::gate::Point::BeforeReady.label()));
        asked.push(gate);
        command
            .env(query_log::gate::VARIABLE, asked)
            .env(query_log::gate::ROOT, dir.join("state"));
    }
    let mut process = Server(command.spawn().expect("the server starts"));
    let stdout = process.0.stdout.take().unwrap();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                return;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            // Of the query log, only the line that says it is ready counts: no other line of it is
            // a step or a deleted copy.
            if value["target"]
                .as_str()
                .is_some_and(|target| target.starts_with("state::telemetry"))
            {
                let ready = "the query log is ready";
                if value["target"] == "state::telemetry::store"
                    && (value["message"] == ready || value["fields"]["message"] == ready)
                    && sent.send(String::from(QUERY_LOG_OPEN)).is_err()
                {
                    return;
                }
                continue;
            }
            let said = value["step"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| {
                    value["fields"]["file"]
                        .as_str()
                        .map(|file| format!("deleted {file}"))
                })
                .or_else(|| value["file"].as_str().map(|file| format!("deleted {file}")));
            if let Some(said) = said
                && sent.send(said).is_err()
            {
                return;
            }
        }
    });
    (process, received)
}

/// What `steps` gives within a minute, until `last`.
#[cfg(debug_assertions)]
fn steps_until(steps: &Receiver<String>, last: &str) -> Vec<String> {
    let mut seen = Vec::new();
    while let Ok(step) = steps.recv_timeout(Duration::from_secs(60)) {
        let done = step == last;
        seen.push(step);
        if done {
            break;
        }
    }
    seen
}

/// Wait, within a minute, until the gate across processes at `gate` holds the writer of the query
/// log.
#[cfg(debug_assertions)]
fn held_at(gate: &Path, server: &mut Server) {
    let reached = query_log::gate::reached_marker(gate);
    let began = std::time::Instant::now();
    while !reached.exists() {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "the server ended before the query log reached its gate"
        );
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "the query log did not reach its gate"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A root that a start made: a rewrite beside the running server is refused and changes no store;
/// once it is stopped, the rewrite rewrites the state file, and the next start deletes the copies
/// of the state file that a rewrite left, leaves the copy of the old query log, and serves. The
/// query log starts on its own thread, and the start of the
/// server does not wait for it, so a gate holds it before its flow runs until the refused rewrite
/// is done, and the server is stopped only once the query log said it is ready. The log of
/// segments makes no `telemetry.sqlite`, so the rewrite has none to rewrite. Breaks: no claim (the
/// rewrite runs beside the server); no sweep at the start (the copy of the state file stays);
/// the sweep of the start takes `query_log::FILE` as a store (the copy of the old query log goes).
#[cfg(debug_assertions)]
#[test]
fn a_stopped_root_is_rewritten_and_the_server_starts_on_it() {
    let dir = tempfile::tempdir().unwrap();
    let port = common::port();
    let state = dir.path().join("state");
    let gate = dir.path().join("gate");
    std::fs::write(&gate, b"").unwrap();
    let (mut first, steps) = started(dir.path(), port, Some(&gate));
    let seen = steps_until(&steps, "timer");
    assert_eq!(seen.last().map(String::as_str), Some("timer"), "{seen:?}");
    held_at(&gate, &mut first);

    let before = inodes(&state);
    let refused = rewrite(dir.path(), &[]);
    assert!(!refused.status.success());
    let said = text(&refused.stderr);
    assert!(
        said.contains("this needs the state root to itself"),
        "{said}"
    );
    assert_eq!(inodes(&state), before);
    std::fs::remove_file(&gate).unwrap();
    let seen = steps_until(&steps, QUERY_LOG_OPEN);
    drop(first);
    assert_eq!(
        seen.last().map(String::as_str),
        Some(QUERY_LOG_OPEN),
        "{seen:?}"
    );

    let done = rewrite(dir.path(), &[]);
    let out = text(&done.stdout);
    assert!(done.status.success(), "{out}{}", text(&done.stderr));
    // A start keeps the accounts and the ledger in the state file, and makes no file of an older
    // build, which the rewrite does not list.
    for older in state::older_build::FILES {
        assert!(!out.contains(older), "{older}: {out}");
        assert!(!state.join(older).exists(), "{older}");
    }
    assert!(out.contains("rewrote state.sqlite: "), "{out}");
    assert!(!out.contains("rewrote telemetry.sqlite"), "{out}");
    assert!(!state.join("telemetry.sqlite").exists());
    assert!(out.contains("Start the server"), "{out}");
    for (file, inode) in inodes(&state) {
        let was = before.iter().find(|(name, _)| *name == file).unwrap().1;
        if was.is_some() {
            assert_ne!(inode, was, "{file} was not replaced");
        }
    }

    for name in ["state.sqlite.rewrite", "telemetry.sqlite.rewrite-journal"] {
        std::fs::write(state.join(name), b"a copy that a rewrite left").unwrap();
    }
    let (second, steps) = started(dir.path(), port, None);
    let seen = steps_until(&steps, "timer");
    drop(second);
    assert_eq!(seen.last().map(String::as_str), Some("timer"), "{seen:?}");
    // The start sweeps the copy of the state file, and leaves the copy of the old query log.
    assert!(!state.join("state.sqlite.rewrite").exists());
    assert_eq!(
        std::fs::read(state.join("telemetry.sqlite.rewrite-journal")).unwrap(),
        b"a copy that a rewrite left"
    );
}

/// The mark of a restore that did not finish refuses the rewrite, and no store changes. Break: no
/// check of the mark.
#[test]
fn the_mark_of_a_restore_refuses_the_rewrite() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    std::fs::write(state::backup::unfinished_path(&state), b"a restore\n").unwrap();
    let before = inodes(&state);
    let refused = rewrite(dir.path(), &[]);
    assert!(!refused.status.success());
    let said = text(&refused.stderr);
    assert!(
        said.contains("a restore of this state root started and did not finish"),
        "{said}"
    );
    assert_eq!(inodes(&state), before);
}

/// `--only state` rewrites the state file, and a bare run does too. `--only telemetry`, alone or
/// beside `--only state`, refuses with its line before it opens anything, and changes nothing. No
/// run touches `telemetry.sqlite` of an older build, and the files of an older build keep their
/// bytes. Breaks: `--only telemetry` taken as a store; the bare run with the old query log; a
/// rewrite that reads or replaces a file of an older build.
#[test]
fn only_names_its_stores() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    let older = older_files(&state);
    assert!(older.iter().filter(|(_, bytes)| bytes.is_some()).count() >= 2);
    let before = inodes(&state);
    assert_eq!(
        before
            .iter()
            .map(|(file, _)| file.as_str())
            .collect::<Vec<_>>(),
        ["state.sqlite", "telemetry.sqlite"]
    );
    let log = std::fs::read(state.join(query_log::FILE)).unwrap();

    let done = rewrite(dir.path(), &["--only", "state"]);
    assert!(done.status.success(), "{}", text(&done.stderr));
    let after = inodes(&state);
    assert_ne!(after[0], before[0], "state.sqlite was rewritten");
    assert_eq!(after[1], before[1], "telemetry.sqlite was left");
    let out = text(&done.stdout);
    assert!(out.contains("rewrote state.sqlite: "), "{out}");
    assert!(!out.contains("telemetry.sqlite"), "{out}");

    for only in [
        &["--only", "telemetry"][..],
        &["--only", "telemetry", "--only", "state"][..],
    ] {
        let before = inodes(&state);
        let refused = rewrite(dir.path(), only);
        assert!(!refused.status.success(), "{only:?}");
        let said = text(&refused.stderr);
        assert!(said.contains("the query log is a log of segments, which needs no rewrite, so tadoru rewrite no longer takes telemetry"), "{only:?}: {said}");
        assert!(said.contains("Nothing was rewritten"), "{only:?}: {said}");
        assert_eq!(inodes(&state), before, "{only:?}");
    }

    // With no `--only`, the state file alone.
    let before = inodes(&state);
    let done = rewrite(dir.path(), &[]);
    assert!(done.status.success(), "{}", text(&done.stderr));
    let after = inodes(&state);
    assert_ne!(after[0], before[0]);
    assert_eq!(after[1], before[1]);
    let out = text(&done.stdout);
    assert!(!out.contains("telemetry.sqlite"), "{out}");
    for older in state::older_build::FILES {
        assert!(!out.contains(older), "{older}: {out}");
    }
    assert_eq!(older_files(&state), older);
    assert_eq!(std::fs::read(state.join(query_log::FILE)).unwrap(), log);
}

/// The words of the stores that an older build kept in files of their own are no word of `--only`:
/// the command refuses each at its parse, names the one store that it takes, and changes nothing.
/// `telemetry` is no store of the list, and its own refusal says why. Breaks: a word kept as an
/// alias of `state`; `telemetry` listed as a store.
#[test]
fn the_words_of_the_older_stores_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    let before = (inodes(&state), older_files(&state));
    for word in ["auth", "control", "serials", "record-times", "record_times"] {
        let refused = rewrite(dir.path(), &["--only", word]);
        assert!(!refused.status.success(), "{word}");
        let said = text(&refused.stderr);
        assert!(said.contains("invalid value"), "{word}: {said}");
        assert!(said.contains("[possible values: state]"), "{word}: {said}");
        assert_eq!((inodes(&state), older_files(&state)), before, "{word}");
    }
}

/// A refusal of the state file stops the run and says what it rewrote: a start that did not finish a
/// publication of `state.sqlite` refuses at the look, before any write. The run takes one store, so
/// it lists none as not reached, also beside `telemetry.sqlite` of an older build, which it never
/// looks at and leaves byte for byte. Breaks: the run goes on after a refusal; the old query log
/// chosen.
#[test]
fn a_refusal_lists_what_was_rewritten_and_what_was_not_reached() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    // The old query log of an older build, which no store reads.
    let log = std::fs::read(state.join(query_log::FILE)).unwrap();
    std::fs::write(state.join(state::publish::NEW_FILE), b"").unwrap();
    let before = inodes(&state);
    let refused = rewrite(dir.path(), &[]);
    assert!(!refused.status.success());
    let said = text(&refused.stderr);
    assert!(
        said.contains("a start of the server did not finish with it"),
        "{said}"
    );
    assert!(
        said.contains("rewrote: none\nrefused: state.sqlite"),
        "{said}"
    );
    assert!(!said.contains("not reached"), "{said}");
    assert!(!said.contains("telemetry.sqlite"), "{said}");
    assert_eq!(inodes(&state), before);

    std::fs::remove_file(state.join(state::publish::NEW_FILE)).unwrap();
    let done = rewrite(dir.path(), &[]);
    assert!(done.status.success(), "{}", text(&done.stderr));
    let after = inodes(&state);
    assert_ne!(after[0], before[0], "state.sqlite was rewritten");
    assert_eq!(after[1], before[1], "telemetry.sqlite stays");
    assert_eq!(std::fs::read(state.join(query_log::FILE)).unwrap(), log);
}

/// An account command that holds the lock of the accounts holds the rewrite of the state file,
/// which says so and goes on once the command ends. `--only telemetry` refuses at once, with no
/// wait for the lock. Breaks: no lock of the accounts; the lock taken before the refusal.
#[test]
fn an_account_command_holds_the_rewrite_of_the_state_file() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    let held = match state::auth_lock::AuthLock::share_now(&state).unwrap() {
        state::auth_lock::Shared::Held(held) => held,
        state::auth_lock::Shared::Busy => panic!("the lock is free"),
    };

    let alone = rewrite_within(dir.path(), &["--only", "telemetry"]);
    assert!(!alone.status.success());
    assert!(text(&alone.stderr).contains("the query log is a log of segments, which needs no rewrite, so tadoru rewrite no longer takes telemetry"), "{}", text(&alone.stderr));

    let mut waiting = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(dir.path().join("run"))
        .args(["rewrite", "--only", "state"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = std::io::BufReader::new(waiting.stderr.take().unwrap());
    let mut line = String::new();
    stderr.read_line(&mut line).unwrap();
    assert!(
        line.contains("The rewrite waits for it to finish"),
        "{line}"
    );
    assert!(
        line.contains(&format!(
            "is using {}",
            state.join("state.sqlite").display()
        )),
        "{line}"
    );
    assert!(
        waiting.try_wait().unwrap().is_none(),
        "the rewrite did not wait"
    );
    drop(held);
    let status = waiting.wait().unwrap();
    let mut out = String::new();
    waiting
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert!(status.success(), "{out}");
    assert!(out.contains("rewrote state.sqlite: "), "{out}");
}

/// A root that is not there is no refusal, and the rewrite makes nothing.
#[test]
fn a_root_that_is_not_there_is_left_unmade() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    let done = rewrite(dir.path(), &[]);
    assert!(done.status.success(), "{}", text(&done.stderr));
    assert!(text(&done.stdout).contains("there is nothing to rewrite"));
    assert!(!dir.path().join("state").exists());
}

/// The copy of the state file that a rewrite left goes before the look: the run says so, and the
/// state file is rewritten. The copy of a rewrite of the old query log stays byte for byte, with
/// no line of it. Breaks: the sweep after the look; the sweep of the rewrite takes
/// `query_log::FILE` as a store.
#[test]
fn the_copies_go_before_the_look() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    std::fs::write(state.join("state.sqlite.rewrite"), b"a copy").unwrap();
    std::fs::write(state.join("telemetry.sqlite.rewrite"), b"a copy").unwrap();
    let done = rewrite(dir.path(), &[]);
    let out = text(&done.stdout);
    assert!(done.status.success(), "{out}{}", text(&done.stderr));
    assert!(
        out.contains("deleted a copy that an earlier rewrite left, state.sqlite.rewrite"),
        "{out}"
    );
    assert!(!state.join("state.sqlite.rewrite").exists());
    let deleted = out.find("deleted a copy").unwrap();
    assert!(
        deleted < out.find("state.sqlite: main file").unwrap(),
        "{out}"
    );
    assert!(!out.contains("telemetry.sqlite"), "{out}");
    assert_eq!(
        std::fs::read(state.join("telemetry.sqlite.rewrite")).unwrap(),
        b"a copy"
    );
    assert!(out.contains("rewrote state.sqlite: "), "{out}");
}

/// `--only telemetry` refuses before the command reads its bootstrap file: beside a
/// `bootstrap.toml` that does not parse, it gives its own line, and the bootstrap error alone comes
/// for `--only state`. Break: the refusal after the read of the bootstrap file.
#[test]
fn only_telemetry_refuses_before_the_bootstrap_file() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    std::fs::create_dir_all(dir.path().join("config")).unwrap();
    std::fs::write(
        dir.path().join("config").join(config::Bootstrap::FILE),
        b"this is = not [toml\n",
    )
    .unwrap();
    let before = inodes(&state);
    let refused = rewrite_within(dir.path(), &["--only", "telemetry"]);
    assert!(!refused.status.success());
    let said = text(&refused.stderr);
    assert!(said.contains("the query log is a log of segments, which needs no rewrite, so tadoru rewrite no longer takes telemetry"), "{said}");
    let other = rewrite_within(dir.path(), &["--only", "state"]);
    assert!(!other.status.success());
    let words = text(&other.stderr);
    assert!(!words.contains("needs no rewrite"), "{words}");
    assert!(words.contains(config::Bootstrap::FILE), "{words}");
    assert_eq!(inodes(&state), before);
}

/// Run as root over a state root of the user of the server, the rewrite refuses before any lock or
/// sweep: no `owner.lock` is made, and the copy that a rewrite left stays. The test gives the
/// binary the user 0 through `TADORU_TEST_REWRITE_EUID`, which a build without debug assertions
/// does not read. Break: the claim or the sweep before the check of the owner.
#[cfg(debug_assertions)]
#[test]
fn root_over_the_root_of_another_user_makes_no_file() {
    if rustix::process::geteuid().as_raw() == 0 {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    let _ = std::fs::remove_file(state.join(state::owner::FILE));
    std::fs::write(state.join("state.sqlite.rewrite"), b"a copy").unwrap();
    let refused = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(dir.path().join("run"))
        .arg("rewrite")
        .env("TADORU_TEST_REWRITE_EUID", "0")
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let said = text(&refused.stderr);
    assert!(said.contains("belongs to user"), "{said}");
    assert!(!state.join(state::owner::FILE).exists());
    assert!(state.join("state.sqlite.rewrite").exists());
}

/// An account command that finds the gate of the accounts held says that a restore or a rewrite
/// holds it, since a rewrite of the state file holds it the same way. Break: the words of a restore
/// alone.
#[test]
fn an_account_command_beside_a_rewrite_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    let held = state::auth_lock::AuthLock::take_waiting(&state, || {}).unwrap();
    let refused = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(dir.path().join("run"))
        .args(["accounts", "list"])
        .output()
        .unwrap();
    drop(held);
    assert!(!refused.status.success());
    let said = text(&refused.stderr);
    assert!(
        said.contains(
            "a restore, a rewrite or a start of the server that opens the state file holds"
        ),
        "{said}"
    );
}

/// The device and the inode of the file at `path`.
#[cfg(debug_assertions)]
fn identity(path: &Path) -> (u64, u64) {
    let metadata = std::fs::symlink_metadata(path).unwrap();
    (metadata.dev(), metadata.ino())
}

/// A start of the binary on `dir`, run to its end, with `fault` as the step of a rewrite that
/// fails where it is given. Its standard error.
#[cfg(debug_assertions)]
fn start_once(dir: &Path, fault: Option<&str>) -> (bool, String) {
    let mut command = Command::new(BINARY);
    command
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .env_remove("TADORU_LOG")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(fault) = fault {
        command.env("TADORU_TEST_REWRITE_FAULT", fault);
    }
    let mut process = command.spawn().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = process.try_wait().unwrap() {
            break Some(status);
        }
        if std::time::Instant::now() > deadline {
            let _ = process.kill();
            let _ = process.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = process.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    (status.is_some_and(|status| status.success()), stderr)
}

/// A file aside that the sweep keeps stops the start before any store opens: `state.sqlite` keeps
/// its bytes, and no log of it comes beside it. Break: the start logs the file and goes on (it
/// opens the store).
#[cfg(debug_assertions)]
#[test]
fn a_file_aside_that_the_sweep_keeps_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    let auth = state.join(state::STATE_FILE);
    let before = std::fs::read(&auth).unwrap();
    let stranger = format!(
        "{}.rewrite-aside-1-2-3-{}",
        state::STATE_FILE,
        "0".repeat(64)
    );
    std::fs::write(state.join(&stranger), b"rows of somebody").unwrap();
    let (started, said) = start_once(dir.path(), None);
    assert!(!started, "{said}");
    assert!(said.contains("left a store unresolved"), "{said}");
    assert_eq!(std::fs::read(&auth).unwrap(), before);
    assert!(
        !state.join(format!("{}-wal", state::STATE_FILE)).exists(),
        "the start opened the state file"
    );
    assert!(state.join(&stranger).exists());
}

/// A put back that fails at the start stops it before any store opens: the published copy keeps its
/// bytes, and the file of the other process stays aside. Break: the start says the failure and goes
/// on.
#[cfg(debug_assertions)]
#[test]
fn a_put_back_that_fails_at_the_start_stops_it() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    let auth = state.join(state::STATE_FILE);
    let theirs = state.join("theirs");
    std::fs::rename(&auth, &theirs).unwrap();
    rusqlite::Connection::open(&theirs)
        .unwrap()
        .execute("VACUUM INTO ?1", [auth.to_str().unwrap()])
        .unwrap();
    let source = (identity(&auth).0, identity(&auth).1 + 1_000_000);
    let aside =
        state::rewrite::aside_name_for_tests(state::STATE_FILE, source, identity(&auth), &auth)
            .unwrap();
    std::fs::rename(&theirs, state.join(&aside)).unwrap();
    let before = std::fs::read(&auth).unwrap();
    let (started, said) = start_once(dir.path(), Some("PutBack"));
    assert!(!started, "{said}");
    assert!(said.contains("could not sort out"), "{said}");
    assert_eq!(std::fs::read(&auth).unwrap(), before);
    assert!(
        !state.join(format!("{}-wal", state::STATE_FILE)).exists(),
        "the start opened the state file"
    );
    assert!(state.join(&aside).exists());
}

/// A sweep that cannot run stops the start too: an unresolved publication of `state.sqlite` and a
/// lock of the accounts that does not open, here a directory under the name `auth.lock`. The start
/// refuses before any store opens, and both databases keep their bytes. Break: the start logs the
/// failed sweep and goes on.
#[cfg(debug_assertions)]
#[test]
fn a_sweep_that_cannot_take_the_lock_of_the_accounts_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    let auth = state.join(state::STATE_FILE);
    let theirs = state.join("theirs");
    std::fs::rename(&auth, &theirs).unwrap();
    rusqlite::Connection::open(&theirs)
        .unwrap()
        .execute("VACUUM INTO ?1", [auth.to_str().unwrap()])
        .unwrap();
    let source = (identity(&auth).0, identity(&auth).1 + 1_000_000);
    let aside =
        state::rewrite::aside_name_for_tests(state::STATE_FILE, source, identity(&auth), &auth)
            .unwrap();
    std::fs::rename(&theirs, state.join(&aside)).unwrap();
    let _ = std::fs::remove_file(state.join(state::auth_lock::FILE));
    std::fs::create_dir(state.join(state::auth_lock::FILE)).unwrap();
    let before = (
        std::fs::read(&auth).unwrap(),
        std::fs::read(state.join(&aside)).unwrap(),
    );
    let (started, said) = start_once(dir.path(), None);
    assert!(!started, "{said}");
    assert!(said.contains("the sweep did not run"), "{said}");
    assert_eq!(
        (
            std::fs::read(&auth).unwrap(),
            std::fs::read(state.join(&aside)).unwrap()
        ),
        before
    );
    assert!(
        !state.join(format!("{}-wal", state::STATE_FILE)).exists(),
        "the start opened the state file"
    );
}

/// `telemetry.place` in `state`, naming `root`, with the identity of the state root.
fn place_naming(state: &Path, root: query_log::Root) {
    let metadata = std::fs::metadata(state).unwrap();
    query_log::place_file::write(
        state,
        &query_log::place_file::Recorded {
            place: query_log::Place::new(root, query_log::StoreId::from_bytes([0x42; 16])),
            identity: (metadata.dev(), metadata.ino()),
            boot: None,
            runtime_root: None,
            state_root: (root == query_log::Root::Runtime)
                .then_some((metadata.dev(), metadata.ino())),
            cleanup: None,
        },
    )
    .unwrap();
}

/// The bytes of each file of the query log in `state`, by name.
fn query_log_files(state: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(state)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(query_log::FILE)
        })
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    files.sort();
    files
}

/// A record of a store in memory that is not bound to this state root, one written for another
/// state root, as in a copy (version 3), and one of version 2 or 1 that holds no state root, with a
/// runtime root and with none: `--only telemetry` refuses with its own line whatever the record
/// says, and every file of the query log and `telemetry.place` stay byte for byte. The command
/// runs within [`LIMIT`], and is killed and reaped past it. Break: take the old file where the
/// record is not bound.
#[test]
fn a_query_log_under_a_record_in_memory_that_is_not_bound_is_not_rewritten() {
    for (state_root, runtime_root, version) in [
        (Some((1, 1)), Some((1, 3)), 3),
        (None, Some((1, 3)), 2),
        (None, None, 1),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let state = stores(dir.path());
        let record = query_log::place_file::Recorded {
            place: query_log::Place::new(
                query_log::Root::Runtime,
                query_log::StoreId::from_bytes([0x42; 16]),
            ),
            identity: (1, 2),
            boot: None,
            runtime_root,
            state_root,
            cleanup: None,
        };
        assert!(
            record.to_text().contains(&format!("version = {version}\n")),
            "{version}"
        );
        query_log::place_file::write(&state, &record).unwrap();
        let before = query_log_files(&state);
        let place = std::fs::read(state.join(query_log::place_file::PLACE_FILE)).unwrap();
        let refused = rewrite_within(dir.path(), &["--only", "telemetry"]);
        assert!(!refused.status.success(), "{state_root:?}");
        let said = text(&refused.stderr);
        assert!(said.contains("the query log is a log of segments, which needs no rewrite, so tadoru rewrite no longer takes telemetry"), "{state_root:?}: {said}");
        assert_eq!(query_log_files(&state), before, "{state_root:?}");
        assert_eq!(
            std::fs::read(state.join(query_log::place_file::PLACE_FILE)).unwrap(),
            place,
            "{state_root:?}"
        );
    }
}

/// Wherever `telemetry.place` puts the query log, in memory, in the state root, or nowhere that
/// reads, `--only telemetry` refuses with its own line before any sweep or write, and the bare run
/// rewrites `state.sqlite` alone: every file of the old query log in the state root, with a copy of
/// a rewrite beside it, stays byte for byte. Breaks: `--only telemetry` taken where the file names
/// the state root; the old query log in the bare run.
#[test]
fn a_query_log_in_memory_is_not_rewritten() {
    let dir = tempfile::tempdir().unwrap();
    let state = stores(dir.path());
    std::fs::write(state.join("telemetry.sqlite.rewrite"), b"a copy").unwrap();
    let before = query_log_files(&state);
    for place in ["runtime", "damaged", "state"] {
        match place {
            "runtime" => place_naming(&state, query_log::Root::Runtime),
            "damaged" => {
                std::fs::write(state.join(query_log::place_file::PLACE_FILE), b"damaged\n").unwrap()
            }
            _ => place_naming(&state, query_log::Root::State),
        }
        let refused = rewrite(dir.path(), &["--only", "telemetry"]);
        assert!(!refused.status.success(), "{place}");
        let said = text(&refused.stderr);
        assert!(said.contains("the query log is a log of segments, which needs no rewrite, so tadoru rewrite no longer takes telemetry"), "{place}: {said}");
        assert_eq!(query_log_files(&state), before, "{place}");

        let telemetry = inodes(&state)[1].1;
        let auth = inodes(&state)[0].1;
        let done = rewrite(dir.path(), &[]);
        assert!(done.status.success(), "{place}: {}", text(&done.stderr));
        assert_ne!(inodes(&state)[0].1, auth, "{place}");
        assert_eq!(inodes(&state)[1].1, telemetry, "{place}");
        assert_eq!(query_log_files(&state), before, "{place}");
    }
}

/// Each `--only <word>` that a page of the manual writes is a store that the command takes. Break:
/// a page that still says `--only auth`.
#[test]
fn each_only_of_the_manual_is_a_store_of_the_rewrite() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../manual");
    let mut walk = vec![root];
    let mut seen = 0;
    while let Some(directory) = walk.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk.push(path);
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for (at, _) in text.match_indices("--only ") {
                let word: String = text[at + "--only ".len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .collect();
                // A column of a table of options names the placeholder, not a store.
                if word == "STORE" {
                    continue;
                }
                seen += 1;
                assert!(
                    ["state", "telemetry"].contains(&word.as_str()),
                    "{}: --only {word}",
                    path.display()
                );
            }
        }
    }
    assert!(seen >= 2, "the manual names {seen} uses of --only");
}
