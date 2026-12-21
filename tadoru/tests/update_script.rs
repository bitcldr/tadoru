//! The wait of step 5 of the update script of the Raspberry Pi recipe
//! (`cookbook/run-tadoru-on-a-raspberry-pi/tadoru-update.sh`). The test cuts the functions of the
//! wait out of the script, between its two marker comments, and runs them with `sh`, a stub of the
//! binary that answers from a list, seconds since the boot that only `sleep` moves, and a
//! `systemctl` that gives the timeout of a case. It needs `sh` and `jq`, as the script does on the Pi, and fails where either is
//! missing.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// The script, from the workspace root.
fn script() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .join("cookbook/run-tadoru-on-a-raspberry-pi/tadoru-update.sh");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The text of `log`, `fail` and the functions of the wait, as the script defines them.
fn functions() -> String {
    let text = script();
    let own: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("log() ") || line.starts_with("fail() "))
        .collect();
    assert_eq!(
        own.len(),
        2,
        "the script defines log and fail on one line each"
    );
    let (_, rest) = text
        .split_once("# wait-for-health: begin\n")
        .expect("the begin marker");
    let (wait, _) = rest
        .split_once("# wait-for-health: end\n")
        .expect("the end marker");
    format!("{}\n{wait}", own.join("\n"))
}

/// What one run of the functions gave.
struct Ran {
    code: Option<i32>,
    out: String,
    err: String,
    calls: usize,
}

/// One case: a stub of the binary in a directory of its own, and a state root.
struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    /// A case whose stub gives `answers` in turn, each the exit code and the standard output of
    /// `health --json`, and the last for ever. `health` with no flag prints one line.
    fn new(answers: &[(i32, &str)]) -> Self {
        let jq = Command::new("jq").arg("--version").output();
        assert!(
            jq.is_ok_and(|output| output.status.success()),
            "jq is missing, and the script needs it"
        );
        let dir = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(dir.path().join("state")).expect("a state root");
        for (index, (code, out)) in answers.iter().enumerate() {
            std::fs::write(dir.path().join(format!("answer.{index}")), out).expect("an answer");
            std::fs::write(dir.path().join(format!("code.{index}")), code.to_string())
                .expect("a code");
        }
        std::fs::write(dir.path().join("count"), answers.len().to_string()).expect("a count");
        let stub = dir.path().join("tadoru");
        std::fs::write(
            &stub,
            "#!/bin/sh\n\
             here=$(dirname \"$0\")\n\
             echo \"$*\" >>\"$here/calls\"\n\
             [ \"${2:-}\" = --json ] || { echo 'ok, revision 1, query log ready'; exit 0; }\n\
             n=$(cat \"$here/n\" 2>/dev/null || echo 0)\n\
             last=$(($(cat \"$here/count\") - 1))\n\
             [ \"$n\" -le \"$last\" ] || n=$last\n\
             echo $((n + 1)) >\"$here/n\"\n\
             cat \"$here/answer.$n\"\n\
             exit \"$(cat \"$here/code.$n\")\"\n",
        )
        .expect("the stub");
        let mut permissions = std::fs::metadata(&stub).expect("the stub").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
        std::fs::set_permissions(&stub, permissions).expect("the mode of the stub");
        Self { dir }
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    /// Run `body` after the functions, with `variables` set before it.
    fn run(&self, variables: &str, body: &str) -> Ran {
        let program = format!(
            "set -eu\n{}\n\
             TADORU={stub}\nTADORU_STATE={state}\nSTATE_DIR={dir}\nversion=9.9.9\nstarted=1000\n\
             HEALTH_SECONDS=900\nQUERY_LOG_SECONDS=10800\nUNIT_TIMEOUT=infinity\n{variables}\n\
             clock=1000\n\
             sleep() {{ clock=$((clock + $1)); }}\n\
             up() {{ echo \"$clock\"; }}\n\
             systemctl() {{ echo \"$UNIT_TIMEOUT\"; }}\n\
             {body}\n",
            functions(),
            stub = self.dir.path().join("tadoru").display(),
            state = self.state().display(),
            dir = self.dir.path().display(),
        );
        let output = Command::new("sh")
            .arg("-c")
            .arg(program)
            .env_remove("INVOCATION_ID")
            .output()
            .expect("sh runs");
        let calls = std::fs::read_to_string(self.dir.path().join("calls"))
            .unwrap_or_default()
            .lines()
            .count();
        Ran {
            code: output.status.code(),
            out: String::from_utf8_lossy(&output.stdout).into_owned(),
            err: String::from_utf8_lossy(&output.stderr).into_owned(),
            calls,
        }
    }
}

const OPENING: &str = r#"{"query_log":"opening"}"#;
const READY: &str = r#"{"query_log":"ready"}"#;

/// The wait goes on through no answer and through `opening`, and ends at `ready`, with the plain
/// line of the health: 4 calls for the wait and 1 for the line. Break: end the wait at the first
/// answer, as the script did before, and it ends at `opening`.
#[test]
fn the_wait_goes_on_through_opening_until_the_log_is_ready() {
    let case = Case::new(&[(1, ""), (0, OPENING), (0, OPENING), (0, READY)]);
    let ran = case.run("", "wait_for_health");
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    assert_eq!(ran.calls, 5, "{}", ran.out);
    assert!(ran.out.contains("query log ready"), "{}", ran.out);
}

/// A log that is off fails the wait with its reason and its problem. Break: read only the exit code
/// of the health.
#[test]
fn a_log_that_is_off_fails_with_its_reason() {
    let off = r#"{"query_log":"off","telemetry":{"off":{"reason":"unopenable","problem":"migration to version 20 failed"}}}"#;
    let case = Case::new(&[(0, OPENING), (0, off)]);
    let ran = case.run("", "wait_for_health");
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.err.contains("query log is off: unopenable"),
        "{}",
        ran.err
    );
    assert!(
        ran.err.contains("migration to version 20 failed"),
        "{}",
        ran.err
    );
}

/// A log that is off with no report of why says `unknown`. Break: drop the default of jq.
#[test]
fn a_log_that_is_off_with_no_report_says_unknown() {
    let case = Case::new(&[(0, r#"{"query_log":"off"}"#)]);
    let ran = case.run("", "wait_for_health");
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.err.contains("query log is off: unknown."),
        "{}",
        ran.err
    );
}

/// A log that stays `opening` past its bound fails with words that say the upgrade goes on.
/// Break: put the deadline of the log later than its bound.
#[test]
fn a_log_that_stays_opening_fails_at_its_bound() {
    let case = Case::new(&[(0, OPENING)]);
    let ran = case.run("QUERY_LOG_SECONDS=10", "wait_for_health");
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.err
            .contains("still upgrading its query log after 10 seconds, which goes on"),
        "{}",
        ran.err
    );
    // The bound is a deadline: answers at 0, 5 and 10 seconds, and the third one ends the wait.
    assert_eq!(ran.calls, 3, "{}", ran.err);
}

/// A server that never answers fails at the bound of the answer. Break: count no answer against
/// the bound of the log, or put its deadline later.
#[test]
fn a_server_that_never_answers_fails_at_its_bound() {
    let case = Case::new(&[(1, "")]);
    let ran = case.run("HEALTH_SECONDS=10", "wait_for_health");
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.err.contains("does not answer after 10 seconds"),
        "{}",
        ran.err
    );
    assert_eq!(ran.calls, 3, "{}", ran.err);
}

/// A server that answers `opening` and then stops answering ends the wait at the deadline of the
/// log, not `HEALTH_SECONDS` later: answers at 0, then silence at 5 and 10 seconds. Break: wait out
/// the silence alone.
#[test]
fn a_server_that_stops_answering_while_opening_fails_at_the_bound_of_the_log() {
    let case = Case::new(&[(0, OPENING), (1, "")]);
    let ran = case.run("QUERY_LOG_SECONDS=10", "wait_for_health");
    assert_eq!(ran.code, Some(1));
    assert!(
        ran.err.contains(
            "stopped answering while its query log was upgrading, and the wait of 10 seconds"
        ),
        "{}",
        ran.err
    );
    assert_eq!(ran.calls, 3, "{}", ran.err);
}

/// The waits take their seconds from the time since the boot, never from the clock, which the time
/// service of a Pi with no clock of its own can step forward during the wait. Break: read `date +%s`
/// in a wait.
#[test]
fn the_waits_read_no_clock() {
    let text = functions();
    assert!(!text.contains("date +%s"), "{text}");
    assert!(text.contains("$(up)"), "{text}");
    let script = script();
    assert!(
        script.contains("up() { cut -d. -f1 /proc/uptime; }"),
        "the script reads the seconds since the boot"
    );
    assert!(script.contains("started=$(up)"));
}

/// After `ready`, the wait names the file that the server set aside since the restart, and no older
/// kept file and no file whose name ends in more than a number. The file is made before the marker
/// and renamed after it, as the server renames it, so only its time of change is newer. Break: find
/// by the time of the last write, and the file is not named.
#[test]
fn the_kept_file_of_this_restart_is_named() {
    let case = Case::new(&[(0, READY)]);
    let aside = case.state().join("telemetry/set-aside");
    std::fs::create_dir_all(&aside).expect("the folder of the set asides");
    let older = aside.join("log-2020-01-01-001.seg.damaged-20200101T000000Z");
    std::fs::write(&older, b"older").expect("an older kept file");
    let source = case.state().join("telemetry/001.seg");
    std::fs::write(&source, b"damaged").expect("a segment");
    let ran = case.run("", "mark_restart");
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    std::thread::sleep(std::time::Duration::from_millis(50));
    let kept = aside.join("log-2026-11-24-001.seg.damaged-20261124T101530Z");
    std::fs::rename(&source, &kept).expect("the move aside");
    for side in [".copy", ".1copy"] {
        let mut name = kept.as_os_str().to_owned();
        name.push(side);
        std::fs::write(PathBuf::from(name), b"beside").expect("a file beside");
    }
    let ran = case.run("", "wait_for_health\nname_kept");
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    let named: Vec<&str> = ran
        .out
        .lines()
        .filter(|line| line.contains("set it aside as"))
        .collect();
    assert_eq!(named.len(), 1, "{}", ran.out);
    assert!(
        named[0].contains(&kept.display().to_string()),
        "{}",
        ran.out
    );
}

/// Under systemd, a timeout of the unit that comes before both waits end lowers the wait for the
/// log, with a warning, and one of infinity lowers nothing. A timeout below the wait for an answer
/// and its margin lowers that wait too, and one too short for any wait says so. Break: read the
/// timeout and never use it.
#[test]
fn a_short_unit_timeout_lowers_the_wait_for_the_log() {
    let case = Case::new(&[(0, READY)]);
    let show = "fit_to_unit\necho \"bound=$QUERY_LOG_SECONDS health=$HEALTH_SECONDS\"";
    let ran = case.run("INVOCATION_ID=x\nUNIT_TIMEOUT=30min", show);
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    assert!(
        ran.out.contains("QUERY_LOG_SECONDS is lowered to 780"),
        "{}",
        ran.out
    );
    assert!(ran.out.contains("daemon-reload"), "{}", ran.out);
    assert!(ran.out.contains("bound=780"), "{}", ran.out);

    let ran = case.run("INVOCATION_ID=x\nUNIT_TIMEOUT=infinity", show);
    assert!(ran.out.contains("bound=10800"), "{}", ran.out);
    let ran = case.run("INVOCATION_ID=x\nUNIT_TIMEOUT='1h 30min'", show);
    assert!(ran.out.contains("bound=4380"), "{}", ran.out);
    let ran = case.run("INVOCATION_ID=x\nUNIT_TIMEOUT=4h", show);
    assert!(ran.out.contains("bound=10800"), "{}", ran.out);
    let ran = case.run("UNIT_TIMEOUT=30min", show);
    assert!(
        ran.out.contains("bound=10800"),
        "outside systemd: {}",
        ran.out
    );
    let ran = case.run("INVOCATION_ID=x\nUNIT_TIMEOUT=15min", show);
    assert!(ran.out.contains("bound=60 health=720"), "{}", ran.out);
    assert!(
        ran.out.contains("HEALTH_SECONDS is lowered to 720"),
        "{}",
        ran.out
    );
    let ran = case.run("INVOCATION_ID=x\nUNIT_TIMEOUT=3min", show);
    assert!(
        ran.out.contains("leaves no time for the waits"),
        "{}",
        ran.out
    );
    assert!(ran.out.contains("bound=10800 health=900"), "{}", ran.out);
    let ran = case.run("INVOCATION_ID=x\nUNIT_TIMEOUT=soon", show);
    assert!(ran.out.contains("does not read"), "{}", ran.out);
    assert!(ran.out.contains("bound=10800"), "{}", ran.out);
}

/// The time spans of systemd read as seconds. Break: read `min` as months.
#[test]
fn the_time_spans_of_systemd_read_as_seconds() {
    let case = Case::new(&[(0, READY)]);
    for (span, seconds) in [
        ("4h", "14400"),
        ("30min", "1800"),
        ("1h 30min", "5400"),
        ("90s", "90"),
        ("500ms", "0"),
        ("1d 2h", "93600"),
        ("infinity", ""),
    ] {
        let ran = case.run("", &format!("echo \"[$(seconds_of '{span}')]\""));
        assert!(
            ran.out.contains(&format!("[{seconds}]")),
            "{span}: {}",
            ran.out
        );
    }
    let ran = case.run(
        "",
        "if seconds_of soon; then echo read; else echo refused; fi",
    );
    assert!(ran.out.contains("refused"), "{}", ran.out);
}
