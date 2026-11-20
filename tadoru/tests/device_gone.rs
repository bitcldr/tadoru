//! The server warns where the device of a listener that it serves is gone
//! (`11-console-parity/06-transport-settings.md`, task 18), and its health says so (task 18b). The
//! unit tests of `tadoru/src/listeners/device/tests.rs` hold the pass and the watch. This test
//! holds the wiring in `start` that runs the watch and hands its report to the API: the binary
//! runs in a user and network namespace of its own, with a dummy device, and the test deletes that
//! device.
//!
//! It skips where the host has no `unshare`, `ip` or `nsenter`, or allows no user namespace, and
//! fails instead where `TADORU_REQUIRE_DEVICE_TESTS=1` is set, as in CI.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{BufRead as _, Read, Write as _};
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// Set to `1` where the tests of a device must run, as in CI: a skip then fails.
const REQUIRE: &str = "TADORU_REQUIRE_DEVICE_TESTS";

/// The wait for the start line, and then for the warning. The watch reads every 10 seconds, the
/// first time 10 seconds after the start.
const WAIT: Duration = Duration::from_secs(40);

/// The path for the child, with `/usr/sbin` and `/sbin`, where `ip` lives on a host whose path of
/// a user leaves them out.
fn path() -> String {
    format!(
        "{}:/usr/sbin:/sbin",
        std::env::var("PATH").unwrap_or_default()
    )
}

/// Skip with `why`, or fail where [`REQUIRE`] is set. The line goes past the capture of the test
/// harness, so a run that skips says so.
fn skip(why: &str) {
    assert!(
        std::env::var_os(REQUIRE).is_none(),
        "the device test of the start cannot run: {why}, and {REQUIRE} is set"
    );
    let _ = writeln!(
        std::io::stderr(),
        "the_server_warns_where_the_device_of_a_listener_is_gone skipped: {why}"
    );
}

/// A child that is killed where it drops, so an assert that fails leaves no server behind.
struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The longest that a short command of the test runs: the probe, and `nsenter`.
const COMMAND: Duration = Duration::from_secs(20);

/// How long the pipes of a command can stay open after it ends.
const PIPES: Duration = Duration::from_secs(1);

/// Run `command` to its end with its output, or kill its process group and reap it at `limit`
/// (reviews DG-X-104 and DG-Z-003). The command leads a process group of its own, so a process
/// that it started dies with it and lets go of its pipes. Its output is read beside the wait, so a
/// command that writes much never blocks on a full pipe, and the readers get [`PIPES`] from the
/// end of the command. A reader that a process outside the group holds is left behind.
fn bounded(command: &mut Command, limit: Duration) -> Result<std::process::Output, String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|error| error.to_string())?;
    let (sent, texts) = mpsc::channel();
    let pipes: [(usize, Box<dyn Read + Send>); 2] = [
        (
            0,
            Box::new(child.stdout.take().expect("standard output is piped")),
        ),
        (
            1,
            Box::new(child.stderr.take().expect("standard error is piped")),
        ),
    ];
    for (which, mut pipe) in pipes {
        let sent = sent.clone();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            let _ = sent.send((which, bytes));
        });
    }
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
            break Ok(status);
        }
        if Instant::now() >= deadline {
            let group = rustix::process::Pid::from_child(&child);
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
            let _ = child.kill();
            let _ = child.wait();
            break Err(format!(
                "the command did not end in {limit:?}, and its process group was killed"
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let ended = Instant::now();
    let mut output = [Vec::new(), Vec::new()];
    for _ in 0..2 {
        match texts.recv_timeout((ended + PIPES).saturating_duration_since(Instant::now())) {
            Ok((which, bytes)) => output[which] = bytes,
            Err(_) => {
                return Err(status.err().unwrap_or_else(|| {
                    format!("a process of the command held its output open {PIPES:?} after its end")
                }));
            }
        }
    }
    let [stdout, stderr] = output;
    Ok(std::process::Output {
        status: status?,
        stdout,
        stderr,
    })
}

/// The next line of the log that `pick` takes, before `deadline`. The deadline is checked before
/// each receive, so a flood of other lines cannot hold the wait past it (review DG-X-104).
fn wait_for(
    lines: &mpsc::Receiver<String>,
    deadline: Instant,
    what: &str,
    pick: impl Fn(&serde_json::Value) -> bool,
) -> Result<serde_json::Value, String> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("no line of {what} before its deadline"));
        }
        let line = lines
            .recv_timeout(deadline - now)
            .map_err(|_| format!("no line of {what} before its deadline"))?;
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&line)
            && pick(&value)
        {
            return Ok(value);
        }
    }
}

/// Whether the process `pid` runs: it has an entry in `/proc` that is not a zombie.
fn runs(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| !rest.starts_with('Z'))
    })
}

/// A command that does not end is killed at its limit with its process group, and reaped: its
/// shell has no entry in `/proc` once the call returns, and the `sleep` that the shell started is
/// not running within 5 seconds, once the system reaps it (review DG-Z-002). Control: a command
/// that ends gives its output. The bound of 20 seconds watches the whole test alone.
#[test]
fn a_command_that_stalls_is_killed_with_its_group() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (shell, sleep) = (dir.path().join("shell"), dir.path().join("sleep"));
    let started = Instant::now();
    let stalled = bounded(
        Command::new("sh").args([
            "-c",
            "echo $$ > \"$0\"; sleep 30 & echo $! > \"$1\"; wait",
            &shell.display().to_string(),
            &sleep.display().to_string(),
        ]),
        Duration::from_secs(1),
    );
    assert!(stalled.is_err(), "{stalled:?}");
    let shell = std::fs::read_to_string(&shell).expect("the shell wrote its id");
    let sleep = std::fs::read_to_string(&sleep).expect("the shell wrote the id of sleep");
    assert!(
        !std::path::Path::new(&format!("/proc/{}", shell.trim())).exists(),
        "the shell was not reaped"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while runs(sleep.trim()) {
        assert!(
            Instant::now() < deadline,
            "the sleep of the shell still runs, so its group was not killed"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(started.elapsed() < Duration::from_secs(20));

    let ended = bounded(Command::new("echo").arg("ended"), COMMAND).expect("echo ends");
    assert!(ended.status.success());
    assert_eq!(ended.stdout, b"ended\n");
}

/// A wait whose deadline has passed takes no line, though a line that it would take is queued
/// already, so a flood of lines cannot hold it past its deadline (review DG-Z-002). Control: the
/// same line with a deadline to come is taken.
#[test]
fn a_wait_takes_no_line_past_its_deadline() {
    let (sent, lines) = mpsc::channel();
    sent.send(String::from("{\"message\":\"wanted\"}")).unwrap();
    let wanted = |line: &serde_json::Value| line["message"] == "wanted";
    let passed = Instant::now();
    assert_eq!(
        wait_for(&lines, passed, "a line", wanted),
        Err(String::from("no line of a line before its deadline"))
    );
    let taken = wait_for(&lines, Instant::now() + WAIT, "a line", wanted).expect("the line");
    assert_eq!(taken["message"], "wanted");
}

/// The server starts in a namespace with `listen` on the dummy device `tdr-start`, and writes its
/// start line. Once the test deletes the device, the server writes the warning of the watch, with
/// the entry, the list, and the sockets of each transport. Then `tadoru health --json` and
/// `tadoru health`, run in the namespace against the runtime root of the server, give the entry of
/// `listener_devices`, written by hand, and the part of the line, both with exit code 0 (task 18b).
#[test]
fn the_server_warns_where_the_device_of_a_listener_is_gone() {
    let probe = bounded(
        Command::new("unshare")
            .args(["--user", "--map-root-user", "--net", "--"])
            .args(["sh", "-c", "ip link add tdr-probe type dummy"])
            .env("PATH", path()),
        COMMAND,
    );
    match probe {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            return skip(&format!(
                "no user and network namespace with a dummy device: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Err(error) => return skip(&format!("unshare: {error}")),
    }
    if let Err(error) = bounded(Command::new("nsenter").arg("--version"), COMMAND) {
        return skip(&format!("nsenter: {error}"));
    }

    let dir = tempfile::tempdir().expect("a temporary directory");
    let config = dir.path().join("config");
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&config).expect("the config root can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    std::fs::write(
        config.join("node.toml"),
        "listen = [\"10.9.7.1:5301@tdr-start\"]\nudp_workers = 2\nmetrics_listen = \"\"\n\
         log_format = \"json\"\n",
    )
    .expect("node.toml can be written");

    let devices = "ip link set lo up && ip link add tdr-start type dummy && \
                   ip link set tdr-start up && ip addr add 10.9.7.1/24 dev tdr-start && \
                   exec \"$@\"";
    let mut server = Server(
        Command::new("unshare")
            .args(["--user", "--map-root-user", "--net", "--"])
            .args(["sh", "-c", devices, "sh", BINARY])
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--runtime-dir")
            .arg(&runtime)
            .env("PATH", path())
            .env_remove("TADORU_LOG")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the server starts"),
    );
    let stdout = server.0.stdout.take().expect("standard output is piped");
    let (sent, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if sent.send(line).is_err() {
                break;
            }
        }
    });

    let deadline = Instant::now() + WAIT;
    wait_for(&lines, deadline, "the start", |line| {
        line["message"] == "tadoru started"
    })
    .unwrap_or_else(|problem| panic!("{problem}, in {WAIT:?}"));
    // `unshare` and `sh` run the server in their own process, so its id is the id of the child.
    let pid = server.0.id().to_string();
    let inside = |args: &[&std::ffi::OsStr]| {
        bounded(
            Command::new("nsenter")
                .args(["-t", &pid, "--user", "--net", "--preserve-credentials"])
                .args(args)
                .env("PATH", path()),
            COMMAND,
        )
        .unwrap_or_else(|problem| panic!("nsenter: {problem}"))
    };
    let shown = inside(&["ip", "-o", "link", "show", "tdr-start"].map(std::ffi::OsStr::new));
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    let index: u32 = shown
        .split_once(':')
        .and_then(|(index, _)| index.trim().parse().ok())
        .unwrap_or_else(|| panic!("no index of tdr-start in {shown:?}"));
    let deleted = bounded(
        Command::new("nsenter")
            .args(["-t", &pid, "--user", "--net", "--preserve-credentials"])
            .args(["ip", "link", "del", "tdr-start"])
            .env("PATH", path()),
        COMMAND,
    )
    .unwrap_or_else(|problem| panic!("nsenter: {problem}"));
    assert!(
        deleted.status.success(),
        "the device did not go: {}",
        String::from_utf8_lossy(&deleted.stderr)
    );

    let deadline = Instant::now() + WAIT;
    let warning = wait_for(&lines, deadline, "the warning", |line| {
        line["level"] == "WARN" && line["listener"] == "10.9.7.1:5301@tdr-start"
    })
    .unwrap_or_else(|problem| panic!("{problem}, in {WAIT:?}"));
    assert_eq!(warning["setting"], "listen", "{warning}");
    assert_eq!(warning["sockets"], "UDP 2 of 2, TCP 1 of 1", "{warning}");
    let message = warning["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("which no device has now, and no device is named \"tdr-start\""),
        "{warning}"
    );

    // The pass stores the health before it gives back its lock, and the watch writes the warning
    // after, so the health holds the entry once the warning is in the log.
    let health = |json: bool| {
        let mut args: Vec<&std::ffi::OsStr> = vec![
            BINARY.as_ref(),
            "health".as_ref(),
            "--data-dir".as_ref(),
            dir.path().as_os_str(),
            "--runtime-dir".as_ref(),
            runtime.as_os_str(),
        ];
        if json {
            args.push("--json".as_ref());
        }
        inside(&args)
    };
    let json = health(true);
    assert!(
        json.status.success(),
        "tadoru health --json: {}",
        String::from_utf8_lossy(&json.stderr)
    );
    let answer: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("the health answer is JSON");
    assert_eq!(
        answer["listener_devices"],
        serde_json::json!([{
            "listener": "10.9.7.1:5301@tdr-start",
            "setting": "listen",
            "sockets": {"udp": 2, "tcp": 1},
            "states": [{"state": "gone", "index": index, "sockets": {"udp": 2, "tcp": 1}}],
        }]),
        "{answer}"
    );
    let line = health(false);
    let said = String::from_utf8_lossy(&line.stdout);
    assert!(line.status.success(), "tadoru health: {said}");
    assert!(
        said.starts_with("ok, revision ")
            && said.contains(", 1 listener with sockets on a device index that no device has now"),
        "{said}"
    );
}
