//! The install script `packaging/tadoru-install.sh`, run under `dash` and under `bash --posix` with
//! fake system commands on the `PATH`.
//!
//! The script reads the machine through a few commands: `uname`, `getconf`, `id`, `stat` and `df`.
//! Each test builds a machine out of shims that answer from the test, runs the script on it, and
//! reads the exit code and the two streams. One case per refusal sits beside a control that passes,
//! so a test cannot pass because the script refuses everything.
//!
//! Every case runs under both shells. A machine that lacks `dash` or `bash` skips each test and
//! says so, and fails it instead where `TADORU_REQUIRE_SHELLS` is set, as CI sets it, so a run
//! cannot pass under one shell alone.

// A test panics where a program would answer, and that is the point of `expect` here.
#![allow(clippy::expect_used, clippy::unwrap_used)]
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// What a finished shell left, as `Command::output` would give it.
struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// A shell that runs the script, with the arguments that put it in its strict mode.
struct Shell {
    name: &'static str,
    path: PathBuf,
    args: &'static [&'static str],
}

/// The path of a program on this machine, looked up as a shell would.
fn find(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/bin", "/usr/bin"].map(PathBuf::from))
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// The variable that makes a missing shell fail the tests rather than skip them. CI sets it, on a
/// runner that has both shells.
const REQUIRE_SHELLS: &str = "TADORU_REQUIRE_SHELLS";

/// What a test does about the shells that are missing.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Run,
    Skip,
    Fail,
}

/// Skip where a shell is missing, and fail instead where the machine requires both.
fn verdict(missing: &[&str], require: bool) -> Verdict {
    match (missing.is_empty(), require) {
        (true, _) => Verdict::Run,
        (false, false) => Verdict::Skip,
        (false, true) => Verdict::Fail,
    }
}

/// `dash` and `bash --posix`, or none where one is missing and the machine does not require both.
/// A machine with one of them would check the script under one shell alone, so a test never runs
/// on one. Where `TADORU_REQUIRE_SHELLS` is set, a missing shell fails the test and names the
/// package.
fn shells() -> Option<Vec<Shell>> {
    let wanted = [("dash", &[][..]), ("bash", &["--posix"][..])];
    let found: Vec<_> = wanted.iter().map(|(name, _)| find(name)).collect();
    let missing: Vec<&str> = wanted
        .iter()
        .zip(&found)
        .filter(|(_, path)| path.is_none())
        .map(|((name, _), _)| *name)
        .collect();
    match verdict(&missing, std::env::var_os(REQUIRE_SHELLS).is_some()) {
        Verdict::Run => Some(
            wanted
                .iter()
                .zip(found)
                .map(|((name, args), path)| Shell {
                    name,
                    path: path.expect("found"),
                    args,
                })
                .collect(),
        ),
        Verdict::Skip => {
            println!("skipped: {} is not on the path", missing.join(" and "));
            None
        }
        Verdict::Fail => panic!(
            "{REQUIRE_SHELLS} is set, and these shells are missing: {} (for example `apt-get install dash bash`)",
            missing.join(", ")
        ),
    }
}

/// Every command that the script may call. A shim of each one that the machine has goes on the
/// `PATH`, and nothing else does, so a command that the script calls without naming it fails.
const COMMANDS: &[&str] = &[
    "uname",
    "id",
    "df",
    "getconf",
    "getent",
    "stat",
    "curl",
    "tar",
    "gzip",
    "sha256sum",
    "install",
    "useradd",
    "systemctl",
    "sudo",
];

/// The commands that change a machine or fetch from one. A run of this version of the script calls
/// none of them.
const ACTING: &[&str] = &[
    "curl",
    "tar",
    "gzip",
    "sha256sum",
    "install",
    "useradd",
    "systemctl",
    "sudo",
];

/// What one run left behind.
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
    calls: Vec<String>,
}

impl Run {
    /// The lines of standard error, with no empty one.
    fn errors(&self) -> Vec<&str> {
        self.stderr
            .lines()
            .filter(|line| !line.is_empty())
            .collect()
    }
}

/// What one command does wrong, to reach a refusal of the script that a healthy machine never meets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    UnameSystemFails,
    UnameMachineFails,
    LongBitFails,
    IdFails,
    IdJunk,
    DfFails,
    DfJunk,
    StatJunkOwner,
    StatJunkMode,
}

/// A machine that the script reads, which passes every check until a test changes it.
#[derive(Clone)]
struct Machine {
    os: &'static str,
    machine: &'static str,
    long_bit: &'static str,
    /// The answer of `getconf GNU_LIBC_VERSION`, or none where getconf has no such variable.
    libc: Option<&'static str>,
    uid: u32,
    systemd: bool,
    /// Commands that are not on the `PATH`.
    missing: Vec<&'static str>,
    /// `path -> (type, uid, mode)` as `stat -L -c '%F|%u|%a'` prints it.
    paths: BTreeMap<String, (&'static str, u32, &'static str)>,
    /// The free KiB that `df -Pk` reports for a path. The `*` entry is the default.
    free: BTreeMap<String, u64>,
    /// The mode of the directory that holds the script.
    script_dir_mode: &'static str,
    /// The owner of that directory.
    script_dir_uid: u32,
    /// A command that fails or prints junk.
    fault: Option<Fault>,
}

impl Machine {
    fn new() -> Self {
        let mut paths = BTreeMap::new();
        for dir in ["/", "/usr", "/usr/bin", "/etc", "/var", "/var/lib"] {
            paths.insert(dir.to_string(), ("directory", 0, "755"));
        }
        let mut free = BTreeMap::new();
        free.insert("*".to_string(), 10_000_000);
        Self {
            os: "Linux",
            machine: "x86_64",
            long_bit: "64",
            libc: Some("glibc 2.36"),
            uid: 1000,
            systemd: true,
            missing: Vec::new(),
            paths,
            free,
            script_dir_mode: "700",
            script_dir_uid: 1000,
            fault: None,
        }
    }

    fn without(mut self, command: &'static str) -> Self {
        self.missing.push(command);
        self
    }

    fn path(mut self, path: &str, uid: u32, mode: &'static str) -> Self {
        self.paths
            .insert(path.to_string(), ("directory", uid, mode));
        self
    }

    fn absent(mut self, path: &str) -> Self {
        self.paths.remove(path);
        self
    }

    /// Runs the script under one shell with these arguments.
    fn run(&self, shell: &Shell, args: &[&str]) -> Run {
        self.run_with(shell, args, None, Duration::from_secs(120))
    }

    /// Runs the script with a `TMPDIR` of the test's choice (`None` is a directory of the scratch
    /// tree) and a deadline. A script that outlives it is killed and the test fails.
    fn run_with(
        &self,
        shell: &Shell,
        args: &[&str],
        tmpdir: Option<&str>,
        deadline: std::time::Duration,
    ) -> Run {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let root = dir.path().canonicalize().expect("the scratch path");
        let bin = root.join("bin");
        let work = root.join("work");
        let tmp = root.join("tmp");
        for made in [&bin, &work, &tmp] {
            std::fs::create_dir(made).expect("a directory of the scratch tree");
        }
        let log = root.join("calls.log");
        std::fs::write(&log, "").expect("the log");

        // The tables that the shims of `stat` and `df` read.
        let mut paths = self.paths.clone();
        if self.systemd {
            paths.insert("/run/systemd/system".to_string(), ("directory", 0, "755"));
        }
        paths.insert(
            work.display().to_string(),
            ("directory", self.script_dir_uid, self.script_dir_mode),
        );
        let mut stat_table = String::new();
        for (path, (kind, uid, mode)) in &paths {
            writeln!(stat_table, "{path}|{kind}|{uid}|{mode}").unwrap();
        }
        std::fs::write(root.join("stat.table"), stat_table).expect("the stat table");
        let mut df_table = String::new();
        for (path, kib) in &self.free {
            let path = if path == "TMP" {
                tmp.display().to_string()
            } else {
                path.clone()
            };
            writeln!(df_table, "{path}|{kib}").unwrap();
        }
        std::fs::write(root.join("df.table"), df_table).expect("the df table");

        for command in COMMANDS {
            if self.missing.contains(command) {
                continue;
            }
            let body = self.shim(command, &root);
            let file = bin.join(command);
            std::fs::write(&file, body).expect("a shim");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755))
                .expect("the mode of a shim");
        }

        let script = work.join("tadoru-install.sh");
        let source =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../packaging/tadoru-install.sh");
        std::fs::copy(&source, &script)
            .unwrap_or_else(|error| panic!("{}: {error}", source.display()));

        let mut child = Command::new(&shell.path)
            .args(shell.args)
            .arg(&script)
            .args(args)
            .env_clear()
            .env("PATH", &bin)
            .env("TMPDIR", tmpdir.map_or_else(|| tmp.clone(), PathBuf::from))
            .current_dir(&work)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the shell runs");
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("the wait") {
                break status;
            }
            if started.elapsed() > deadline {
                child.kill().expect("the kill");
                panic!("{}: the script ran past {deadline:?}", shell.name);
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut output = Output {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        child
            .stdout
            .take()
            .expect("stdout")
            .read_to_end(&mut output.stdout)
            .expect("stdout");
        child
            .stderr
            .take()
            .expect("stderr")
            .read_to_end(&mut output.stderr)
            .expect("stderr");
        Run {
            code: output.status.code().expect("the shell exits"),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            calls: std::fs::read_to_string(&log)
                .expect("the log")
                .lines()
                .map(str::to_string)
                .collect(),
        }
    }

    /// The text of the shim of one command. Each logs its call, and answers from the machine.
    fn shim(&self, command: &str, root: &Path) -> String {
        let log = root.join("calls.log").display().to_string();
        let head = format!("#!/bin/sh\necho \"{command} $*\" >> '{log}'\n");
        let body = match command {
            "uname" => {
                let system = match self.fault {
                    Some(Fault::UnameSystemFails) => "echo 'uname: broken' >&2; exit 1".to_string(),
                    _ => format!("echo {}", self.os),
                };
                let machine = match self.fault {
                    Some(Fault::UnameMachineFails) => {
                        "echo 'uname: broken' >&2; exit 1".to_string()
                    }
                    _ => format!("echo {}", self.machine),
                };
                format!("case \"$1\" in -s) {system} ;; -m) {machine} ;; *) exit 64 ;; esac\n")
            }
            "id" => {
                let answer = match self.fault {
                    Some(Fault::IdFails) => "echo 'id: broken' >&2; exit 1".to_string(),
                    Some(Fault::IdJunk) => "echo root".to_string(),
                    _ => format!("echo {}", self.uid),
                };
                format!("case \"$1\" in -u) {answer} ;; *) exit 64 ;; esac\n")
            }
            "getconf" => {
                let libc = match self.libc {
                    Some(text) => format!("echo '{text}'"),
                    None => "exit 1".to_string(),
                };
                let bits = match self.fault {
                    Some(Fault::LongBitFails) => "echo 'getconf: broken' >&2; exit 1".to_string(),
                    _ => format!("echo {}", self.long_bit),
                };
                format!(
                    "case \"$1\" in LONG_BIT) {bits} ;; GNU_LIBC_VERSION) {libc} ;; *) exit 64 ;; esac\n"
                )
            }
            "stat" => {
                let (uid, mode) = match self.fault {
                    Some(Fault::StatJunkOwner) => ("root", "$mode"),
                    Some(Fault::StatJunkMode) => ("$uid", "rwx"),
                    _ => ("$uid", "$mode"),
                };
                format!(
                    "for last; do :; done\n\
                     while IFS='|' read -r path kind uid mode; do\n\
                     \tif [ \"$path\" = \"$last\" ]; then echo \"$kind|{uid}|{mode}\"; exit 0; fi\n\
                     done < '{}'\n\
                     exit 1\n",
                    root.join("stat.table").display()
                )
            }
            "df" if self.fault == Some(Fault::DfFails) => {
                "echo 'df: broken' >&2\nexit 1\n".to_string()
            }
            "df" if self.fault == Some(Fault::DfJunk) => {
                "echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'\n\
                 echo '/dev/fake 99999999 1 plenty 1% /'\n"
                    .to_string()
            }
            "df" => format!(
                "for last; do :; done\n\
                 kib=''\n\
                 while IFS='|' read -r path free; do\n\
                 \tif [ \"$path\" = \"$last\" ]; then kib=$free; fi\n\
                 \tif [ \"$path\" = '*' ] && [ -z \"$kib\" ]; then default=$free; fi\n\
                 done < '{}'\n\
                 echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'\n\
                 echo \"/dev/fake 99999999 1 ${{kib:-$default}} 1% /\"\n",
                root.join("df.table").display()
            ),
            _ => String::new(),
        };
        format!("{head}{body}")
    }
}

/// Runs a machine under each shell, and hands each run to the check.
fn each_shell(machine: &Machine, args: &[&str], check: impl Fn(&str, &Run)) {
    for shell in shells().unwrap_or_default() {
        let run = machine.run(&shell, args);
        check(shell.name, &run);
    }
}

/// The run refused with `code`: two lines on standard error, the first with `what`, and nothing
/// fetched or installed.
fn refused(machine: &Machine, args: &[&str], code: i32, what: &str) {
    each_shell(machine, args, |shell, run| {
        assert_eq!(
            run.code, code,
            "{shell}: {what}: stderr was {:?}",
            run.stderr
        );
        let lines = run.errors();
        assert_eq!(
            lines.len(),
            2,
            "{shell}: {what}: two lines expected in {lines:?}"
        );
        assert!(
            lines
                .iter()
                .all(|line| line.starts_with("tadoru-install: ")),
            "{shell}: {what}: a line lacks the prefix: {lines:?}"
        );
        assert!(
            lines[0].contains(what),
            "{shell}: {what} is not in {:?}",
            lines[0]
        );
        assert_acted_not(shell, run);
    });
}

/// No command that fetches or changes the machine ran.
fn assert_acted_not(shell: &str, run: &Run) {
    for call in &run.calls {
        let name = call.split(' ').next().unwrap_or_default();
        assert!(
            !ACTING.contains(&name),
            "{shell}: the script called `{call}`"
        );
    }
}

/// The run passed every check.
fn passes(machine: &Machine, args: &[&str]) {
    each_shell(machine, args, |shell, run| {
        assert_eq!(run.code, 0, "{shell}: stderr was {:?}", run.stderr);
        assert!(
            run.stdout.contains("every check passed"),
            "{shell}: {:?}",
            run.stdout
        );
        assert_acted_not(shell, run);
    });
}

#[test]
fn both_shells_are_present_or_the_tests_skip() {
    if let Some(found) = shells() {
        let names: Vec<_> = found.iter().map(|shell| shell.name).collect();
        assert_eq!(names, ["dash", "bash"]);
    }
}

/// A missing shell skips the tests, and fails them only where the machine requires both. Break:
/// make `Skip` the answer for `(false, true)`, and a CI runner without `dash` passes unseen.
#[test]
fn a_missing_shell_skips_and_fails_only_where_both_are_required() {
    assert_eq!(verdict(&[], false), Verdict::Run);
    assert_eq!(verdict(&[], true), Verdict::Run);
    assert_eq!(verdict(&["dash"], false), Verdict::Skip);
    assert_eq!(verdict(&["dash", "bash"], false), Verdict::Skip);
    assert_eq!(verdict(&["dash"], true), Verdict::Fail);
    assert_eq!(verdict(&["bash"], true), Verdict::Fail);
}

#[test]
fn a_machine_that_passes_every_check_is_the_control() {
    each_shell(&Machine::new(), &[], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert_eq!(
            run.stderr, "",
            "{shell}: a clean run prints nothing on standard error"
        );
        for step in [
            "system: Linux",
            "architecture: x86_64 (linux-amd64)",
            "C library: glibc 2.36",
            "init system: systemd",
            "tools: present",
            "user: uid 1000, with sudo",
            "disk: enough room",
            "paths: owned by root",
        ] {
            assert!(
                run.stdout
                    .lines()
                    .any(|line| line == format!("tadoru-install: {step}")),
                "{shell}: no line for `{step}` in {:?}",
                run.stdout
            );
        }
        assert_acted_not(shell, run);
    });
    // Other machines that pass: aarch64, root with no sudo, and the oldest glibc.
    let mut arm = Machine::new();
    arm.machine = "aarch64";
    passes(&arm, &[]);
    let mut root = Machine::new().without("sudo");
    root.uid = 0;
    passes(&root, &[]);
    let mut old = Machine::new();
    old.libc = Some("glibc 2.31");
    passes(&old, &[]);
}

#[test]
fn the_arguments_are_read() {
    each_shell(&Machine::new(), &["--help"], |shell, run| {
        assert_eq!(run.code, 0, "{shell}");
        assert!(
            run.stdout.starts_with("Usage: sh tadoru-install.sh"),
            "{shell}"
        );
        assert!(run.calls.is_empty(), "{shell}: --help reads no machine");
    });
    each_shell(&Machine::new(), &["-h"], |shell, run| {
        assert_eq!(run.code, 0, "{shell}")
    });
    for args in [
        &["--version", "0.2.0"][..],
        &["--start"],
        &["--upgrade"],
        &["--uninstall"],
        &["--check-only"],
        &["--require-signature"],
        &["--from", "/somewhere", "--version", "0.2.0-dev.42"],
        &["--version", "0.2.0", "--start", "--upgrade"],
    ] {
        passes(&Machine::new(), args);
    }
}

#[test]
fn a_wrong_argument_exits_2_before_any_check() {
    // A machine that would be refused at the first check, so a late argument check would show.
    let mut darwin = Machine::new();
    darwin.os = "Darwin";
    for (args, what) in [
        (&["--bogus"][..], "unknown argument: --bogus"),
        (&["--version"], "--version needs a value"),
        (&["--version", ""], "--version needs a value"),
        (&["--from"], "--from needs a value"),
        (&["--from", "/x"], "--from needs --version"),
        (&["--start", "extra"], "unknown argument: extra"),
    ] {
        refused(&darwin, args, 2, what);
    }
}

#[test]
fn the_system_must_be_linux() {
    let mut darwin = Machine::new();
    darwin.os = "Darwin";
    refused(&darwin, &[], 1, "macOS");
    let mut other = Machine::new();
    other.os = "FreeBSD";
    refused(&other, &[], 1, "FreeBSD");
    refused(
        &Machine::new().without("uname"),
        &[],
        1,
        "uname is not installed",
    );
}

#[test]
fn a_missing_tool_of_the_checks_is_named() {
    for tool in ["id", "df", "getconf", "getent", "stat"] {
        refused(&Machine::new().without(tool), &[], 1, &format!("{tool} ("));
    }
    // All the missing ones are in one message.
    refused(
        &Machine::new().without("getconf").without("df"),
        &[],
        1,
        "df (coreutils) getconf (libc-bin)",
    );
}

#[test]
fn the_architecture_must_be_64_bit_x86_or_arm() {
    for machine in ["armv7l", "armv6l", "i686", "riscv64"] {
        let mut m = Machine::new();
        m.machine = machine;
        refused(&m, &[], 1, &format!("this machine is {machine}"));
    }
    // A 32-bit system on a 64-bit kernel: `uname -m` says aarch64, and the programs are 32-bit.
    let mut m = Machine::new();
    m.machine = "aarch64";
    m.long_bit = "32";
    refused(
        &m,
        &[],
        1,
        "this system runs 32-bit programs (getconf LONG_BIT is 32)",
    );
    each_shell(&m, &[], |shell, run| {
        assert!(
            run.errors()[1].contains("64-bit Raspberry Pi OS"),
            "{shell}"
        );
    });
}

#[test]
fn the_c_library_must_be_glibc_2_31_or_later() {
    let mut musl = Machine::new();
    musl.libc = None;
    refused(&musl, &[], 1, "does not run glibc");
    each_shell(&musl, &[], |shell, run| {
        assert!(run.errors()[1].contains("container image"), "{shell}");
    });
    for old in ["glibc 2.30", "glibc 2.9", "glibc 1.99", "glibc 2.30.5"] {
        let mut m = Machine::new();
        m.libc = Some(old);
        refused(&m, &[], 1, "needs glibc 2.31 or later");
    }
    for fine in ["glibc 2.31", "glibc 2.31.1", "glibc 2.100", "glibc 3.0"] {
        let mut m = Machine::new();
        m.libc = Some(fine);
        passes(&m, &[]);
    }
    for (odd, what) in [
        (
            "uClibc 0.9",
            "the C library of this system is \"uClibc 0.9\"",
        ),
        ("glibc", "the C library of this system is \"glibc\""),
        (
            "glibc 2",
            "the version of glibc is \"2\", which this script cannot read",
        ),
        (
            "glibc 3",
            "the version of glibc is \"3\", which this script cannot read",
        ),
        (
            "glibc 2.x",
            "the version of glibc is \"2.x\", which this script cannot read",
        ),
        (
            "glibc 2..3",
            "the version of glibc is \"2..3\", which this script cannot read",
        ),
    ] {
        let mut m = Machine::new();
        m.libc = Some(odd);
        refused(&m, &[], 1, what);
    }
}

#[test]
fn systemd_must_run_as_the_init_system() {
    let mut none = Machine::new();
    none.systemd = false;
    refused(&none, &[], 1, "systemd does not run as the init system");
    // Present, but not a directory.
    let mut file = Machine::new();
    file.paths
        .insert("/run/systemd/system".into(), ("regular file", 0, "644"));
    file.systemd = false;
    refused(&file, &[], 1, "systemd does not run as the init system");
}

#[test]
fn a_missing_tool_of_the_fetch_or_the_install_is_named() {
    for (tool, package) in [
        ("curl", "curl"),
        ("tar", "tar"),
        ("gzip", "gzip"),
        ("sha256sum", "coreutils"),
        ("install", "coreutils"),
        ("useradd", "passwd"),
        ("systemctl", "systemd"),
    ] {
        refused(
            &Machine::new().without(tool),
            &[],
            1,
            &format!("{tool} ({package})"),
        );
    }
    // With `--from`, nothing is fetched, so curl is not needed.
    passes(
        &Machine::new().without("curl"),
        &["--from", "/files", "--version", "0.2.0"],
    );
    refused(
        &Machine::new().without("tar"),
        &["--from", "/files", "--version", "0.2.0"],
        1,
        "tar (tar)",
    );
}

#[test]
fn another_user_needs_sudo_and_root_does_not() {
    refused(
        &Machine::new().without("sudo"),
        &[],
        1,
        "sudo is not installed",
    );
    let mut root = Machine::new().without("sudo");
    root.uid = 0;
    passes(&root, &[]);
    // As root, the script says so.
    each_shell(&root, &[], |shell, run| {
        assert!(run.stdout.contains("user: root, so no sudo"), "{shell}");
    });
}

#[test]
fn the_script_never_calls_sudo_at_this_stage() {
    // A user that needs sudo: the check looks for it and never runs it.
    each_shell(&Machine::new(), &["--start", "--upgrade"], |shell, run| {
        assert!(
            !run.calls.iter().any(|call| call.starts_with("sudo")),
            "{shell}: {:?}",
            run.calls
        );
    });
}

#[test]
fn the_temporary_directory_and_the_binary_directory_need_room() {
    // 256 MiB for the temporary directory, 128 MiB for the binary directory, in KiB.
    let mut tmp_low = Machine::new();
    tmp_low.free.insert("TMP".into(), 262_143);
    refused(&tmp_low, &[], 1, "the temporary directory");
    let mut tmp_exact = Machine::new();
    tmp_exact.free.insert("TMP".into(), 262_144);
    passes(&tmp_exact, &[]);
    let mut bin_low = Machine::new();
    bin_low.free.insert("/usr/bin".into(), 131_071);
    refused(&bin_low, &[], 1, "the directory of the binary");
    let mut bin_exact = Machine::new();
    bin_exact.free.insert("/usr/bin".into(), 131_072);
    passes(&bin_exact, &[]);
    // The message says what is free and what is needed, in MiB.
    each_shell(&tmp_low, &[], |shell, run| {
        assert!(
            run.errors()[0].contains("has 255 MiB free, and the install needs 256 MiB"),
            "{shell}"
        );
    });
}

#[test]
fn each_directory_down_to_the_binary_and_the_roots_belongs_to_root_alone() {
    for dir in ["/", "/usr", "/usr/bin", "/etc", "/var", "/var/lib"] {
        // Another owner, a group that writes, and others that write.
        for (uid, mode, shown) in [
            (1000, "755", "uid 1000"),
            (0, "775", "mode 775"),
            (0, "757", "mode 757"),
            (0, "777", "mode 777"),
            (0, "1777", "mode 1777"),
            (0, "2775", "mode 2775"),
        ] {
            let machine = Machine::new().path(dir, uid, mode);
            refused(
                &machine,
                &[],
                1,
                &format!("the directory {dir} belongs to uid {uid} and has mode {mode}"),
            );
            each_shell(&machine, &[], |shell, run| {
                assert!(run.errors()[0].contains(shown), "{shell}");
                assert!(
                    run.errors()[1].contains("replace a program that root runs"),
                    "{shell}"
                );
            });
        }
    }
    // Stricter modes and a sticky bit of root are fine.
    for mode in ["700", "750", "755", "555", "1755", "2755", "644"] {
        passes(&Machine::new().path("/usr", 0, mode), &[]);
    }
}

#[test]
fn a_directory_that_does_not_exist_is_skipped() {
    passes(&Machine::new().absent("/usr/bin").absent("/var/lib"), &[]);
}

#[test]
fn a_script_directory_that_others_can_write_is_a_warning() {
    for mode in ["775", "757", "777", "1777", "770", "702", "722"] {
        let mut m = Machine::new();
        m.script_dir_mode = mode;
        each_shell(&m, &[], |shell, run| {
            assert_eq!(
                run.code, 0,
                "{shell}: mode {mode} warns and does not refuse"
            );
            let warnings: Vec<_> = run
                .errors()
                .into_iter()
                .filter(|line| line.contains("warning"))
                .collect();
            assert_eq!(warnings.len(), 2, "{shell}: mode {mode}: {warnings:?}");
            assert!(warnings[0].contains(&format!("has mode {mode}")), "{shell}");
            assert!(
                warnings[1].contains("Run it from your home directory or a new directory"),
                "{shell}"
            );
            assert!(run.stdout.contains("every check passed"), "{shell}");
        });
    }
    for mode in ["700", "755", "750", "705", "711"] {
        let mut m = Machine::new();
        m.script_dir_mode = mode;
        each_shell(&m, &[], |shell, run| {
            assert_eq!(run.stderr, "", "{shell}: mode {mode} is no warning");
        });
    }
}

#[test]
fn an_earlier_check_is_the_one_that_refuses() {
    let machine = |change: &dyn Fn(&mut Machine)| {
        let mut m = Machine::new();
        change(&mut m);
        m
    };
    // Each machine fails two checks. The first of the order speaks.
    let cases: Vec<(Machine, &str)> = vec![
        // The tools of the checks come before the architecture that uses them.
        (
            machine(&|m| m.machine = "armv7l").without("getconf"),
            "getconf (",
        ),
        // The system before its tools.
        (machine(&|m| m.os = "Darwin").without("getconf"), "macOS"),
        // The architecture before the C library.
        (
            machine(&|m| {
                m.machine = "armv7l";
                m.libc = None;
            }),
            "this machine is armv7l",
        ),
        (
            machine(&|m| {
                m.long_bit = "32";
                m.libc = None;
            }),
            "32-bit programs",
        ),
        // The C library before systemd.
        (
            machine(&|m| {
                m.libc = None;
                m.systemd = false;
            }),
            "does not run glibc",
        ),
        // Systemd before the tools of the install.
        (
            machine(&|m| m.systemd = false).without("curl"),
            "systemd does not run",
        ),
        // The tools of the install before root.
        (machine(&|_| {}).without("curl").without("sudo"), "curl ("),
        // Root before the disk.
        (
            machine(&|m| {
                m.free.insert("TMP".into(), 1);
            })
            .without("sudo"),
            "sudo is not installed",
        ),
        // The disk before the owners.
        (
            machine(&|m| {
                m.free.insert("TMP".into(), 1);
            })
            .path("/usr", 1000, "755"),
            "the temporary directory",
        ),
    ];
    for (machine, what) in &cases {
        refused(machine, &[], 1, what);
    }
}

#[test]
fn a_command_that_fails_or_prints_junk_is_a_refusal_of_two_lines() {
    for (fault, what) in [
        (Fault::UnameSystemFails, "uname -s failed"),
        (Fault::UnameMachineFails, "uname -m failed"),
        (Fault::LongBitFails, "getconf LONG_BIT failed"),
        (Fault::IdFails, "id -u failed"),
        (Fault::IdJunk, "id -u gave \"root\", which is not a number"),
        (Fault::DfFails, "df failed for"),
        (Fault::DfJunk, "df gave a free size that is not a number"),
        (
            Fault::StatJunkOwner,
            "stat gave an owner that is not a number for /",
        ),
        (
            Fault::StatJunkMode,
            "stat gave a mode that is not octal for /",
        ),
    ] {
        let mut m = Machine::new();
        m.fault = Some(fault);
        refused(&m, &[], 1, what);
    }
}

#[test]
fn a_relative_temporary_directory_that_does_not_exist_ends_the_run() {
    // The walk up to a directory that exists once looped on a name with no `/`. The run has a
    // deadline, so a loop fails the test where it would hang it.
    for shell in shells().unwrap_or_default() {
        let machine = Machine::new();
        let run = machine.run_with(&shell, &[], Some("nope"), Duration::from_secs(60));
        assert_eq!(run.code, 0, "{}: {:?}", shell.name, run.stderr);
    }
}
