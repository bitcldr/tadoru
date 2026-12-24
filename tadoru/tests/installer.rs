//! The install script `packaging/tadoru-install.sh`, run under `dash` and under `bash --posix` with
//! fake system commands on the `PATH`.
//!
//! The script reads the machine through a few commands: `uname`, `getconf`, `id`, `stat` and `df`.
//! Each test builds a machine out of shims that answer from the test, runs the script on it, and
//! reads the exit code and the two streams. One case per refusal sits beside a control that passes,
//! so a test cannot pass because the script refuses everything.
//!
//! An existing install is a table too: `stat` answers for the binary and the unit, a shim of `env`
//! answers for `env -i /usr/bin/tadoru --version`, `dpkg-query` for the owner of the binary, and
//! `systemctl` for the state of the service. `sudo` and `sh` log their call and run the command, so
//! the installer of the fixture archive, a fake that logs its call, runs where the script asks root
//! for it.
//!
//! The start is a service of the test too. `systemctl` keeps the state of the service in two files
//! of the scratch tree, which `enable` and `restart` change, and names its main process and its
//! invocation. `env` answers `tadoru health` once the wait has paused often enough, `journalctl`
//! gives the lines of the log, with a migration where the test asks for one, and `stat` gives the
//! device and inode of the binary and of the file of the process. `sleep` returns at once and counts
//! its call, so a wait of 30 minutes takes the time of its commands alone, and the count is the
//! clock that the shims read.
//!
//! The fetch reads a fixture release that the test builds in its scratch tree: a real archive, made
//! by `tar`, with a fake binary that logs its call and prints the line of the test, and its
//! `SHA256SUMS` with a signature. The keys of the tests live in memory alone, and the copy of the
//! script that a rig runs holds their public halves. A fake `openssl` says yes for the exact keys, bytes
//! and signatures that the rig knows, and no for all others. A fake `curl` answers each address of the release from it, so no test touches the
//! network. `tar`, `gzip`, `sha256sum`, `mktemp` and `rm` are shims that log their call and run the
//! real tool, so the checks of the archive run on real bytes.
//!
//! Every case runs under both shells. A machine that lacks `dash` or `bash` skips each test and
//! says so, and fails it instead where `TADORU_REQUIRE_SHELLS` is set, as CI sets it, so a run
//! cannot pass under one shell alone.

// A test panics where a program would answer, and that is the point of `expect` here.
#![allow(clippy::expect_used, clippy::unwrap_used)]
#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{LazyLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use sha2::{Digest, Sha256};

/// The lock between the writes of the shims and the start of a process. A thread that writes a
/// shim holds a descriptor of it open for writing. A process that another thread forks at that
/// moment inherits the descriptor until it runs its own program, and while it holds it, the
/// kernel refuses to run the shim: ETXTBSY, text file busy. A shell that meets it says that the
/// command failed, as `uname -s failed`. So `Machine::rig` holds the write side while it writes
/// and marks the shims, and each start of a process in this file holds the read side around the
/// fork alone. A rename of a finished file does not help, because the descriptor is the one that
/// the fork took.
static SPAWN: RwLock<()> = RwLock::new(());

/// Starts a process while no shim is being written.
fn spawned(command: &mut Command) -> Child {
    let _guard = SPAWN.read().unwrap_or_else(PoisonError::into_inner);
    command.spawn().expect("the process starts")
}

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

/// The path of a real tool that a shim runs, or the test fails and names it.
fn real(name: &str) -> String {
    find(name)
        .unwrap_or_else(|| panic!("the tests need the real `{name}` on the path"))
        .display()
        .to_string()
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
    "mktemp",
    "rm",
    "install",
    "useradd",
    "systemctl",
    "sudo",
    "sh",
    "env",
    "dpkg-query",
    "timeout",
    "mv",
    "head",
    "wc",
    "cat",
    "dirname",
    "journalctl",
    "sleep",
    "true",
    "userdel",
    "groupdel",
    "openssl",
];

/// The commands whose shim runs the real tool, after it logs the call. The shim of `rm` runs the
/// real one only inside the scratch tree.
const PASSED_ON: &[&str] = &[
    "tar",
    "gzip",
    "sha256sum",
    "mktemp",
    "head",
    "wc",
    "sh",
    "cat",
    "dirname",
];

/// The commands that change a machine, fetch from one, or read what is installed. A refusal of a
/// check of the machine comes before every one of them.
const ACTING: &[&str] = &[
    "curl",
    "tar",
    "gzip",
    "sha256sum",
    "mktemp",
    "rm",
    "install",
    "useradd",
    "systemctl",
    "sudo",
    "sh",
    "env",
    "dpkg-query",
    "timeout",
    "journalctl",
    "sleep",
    "userdel",
    "groupdel",
    "openssl",
];

/// The commands of the install, which only the install step calls, and the installer of the
/// archive, which logs its call as `install.sh`, and the commands of the start, which only
/// `--start` calls. A read of the state of the service is not one.
const INSTALLING: &[&str] = &[
    "install",
    "useradd",
    "systemctl",
    "sudo",
    "sh",
    "install.sh",
    "mv",
    "journalctl",
    "sleep",
];

/// The two reads of the state of the service, which the check of an existing install makes.
const SERVICE_READS: &[&str] = &["systemctl is-active tadoru", "systemctl is-enabled tadoru"];

/// The line of the script that names the directories of the programs of root.
const ROOT_PATH: &str = "root_path=\"/usr/local/sbin:/usr/sbin:/sbin\"";

/// The address of the releases, which the script holds as a constant.
const RELEASES: &str = "https://github.com/bitcldr/tadoru/releases";

/// What every call of curl starts with: the flags of `fetch`, as the log of the shim joins them.
const FETCH_FLAGS: &str = "curl -q --proto =https --tlsv1.2 -fsSL --retry 3 --max-time 600 ";

/// The commit that the fake binary names, 40 lower-case hex digits as a release build has.
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// What one run left behind.
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
    calls: Vec<String>,
    /// What the temporary directory of the scratch tree holds after the run.
    leftover: Vec<String>,
    /// Whether the arguments held `--start`.
    started: bool,
}

impl Run {
    /// The lines of standard error, with no empty one.
    fn errors(&self) -> Vec<&str> {
        self.stderr
            .lines()
            .filter(|line| !line.is_empty())
            .collect()
    }

    /// Whether a line of standard output is `tadoru-install: ` and `text`.
    fn said(&self, text: &str) -> bool {
        self.stdout
            .lines()
            .any(|line| line == format!("tadoru-install: {text}"))
    }

    /// The calls of one command, with their arguments.
    fn calls_of(&self, command: &str) -> Vec<&str> {
        self.calls
            .iter()
            .filter(|call| call.split(' ').next() == Some(command))
            .map(String::as_str)
            .collect()
    }

    /// Whether the binary of the archive ran.
    fn ran_the_binary(&self) -> bool {
        !self.calls_of("tadoru").is_empty()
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

/// One entry of the archive of a fixture release.
#[derive(Clone)]
enum Entry {
    /// A regular file. The four names of a release get their files, the binary included, and
    /// another name gets a line of text.
    File(&'static str),
    /// A symbolic link, and its target.
    Link(&'static str, &'static str),
    /// A directory.
    Dir(&'static str),
    /// A hard link to an entry before it.
    HardLink(&'static str, &'static str),
}

/// What the fake curl does with one file of the release.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fetch {
    /// Writes the file, and exits 0.
    Whole,
    /// Answers 404, as a release without the file does.
    Missing,
    /// Writes half of the file, and exits 18, as a connection that closes does.
    CutShort,
    /// Writes half of the file, and exits 0, as a broken proxy can.
    HalfQuietly,
    /// Writes the file, and sends TERM to the script before it exits 0.
    Terminates,
    /// Writes the file, and sends HUP to the script, as a terminal that closes does.
    HangsUp,
    /// Writes the file, and sends INT to the script, as Ctrl-C does.
    Interrupts,
    /// Writes the file, and sends PIPE to the script, as a reader of its output that goes does.
    BreaksPipe,
    /// Answers 503, as a broken server does.
    Unavailable,
    /// Writes the file, and exits 0 after 302, as a redirect that names no address does.
    LeadsNowhere,
    /// Answers 404, and exits 18, as a connection that closes in the page of the error does.
    MissingCutShort,
    /// Exits 0 after 200 and leaves no file, as where another program took it away.
    TakenAway,
    /// Fails with an error line that holds an escape sequence of the terminal.
    FailsOddly,
}

/// Who signed the `SHA256SUMS` of a fixture release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signer {
    Release,
    Standby,
    /// A key that the script does not hold.
    Other,
    /// The key of the fixed signature in the script, whose private half RFC 8032 prints.
    Rfc,
    /// 64 bytes that no key made.
    Nobody,
    /// A file of 63 bytes.
    Short,
    /// A file of 65 bytes.
    Long,
    /// A file that is far larger than a signature.
    Huge,
}

/// The keys of this run of the tests, made in memory, and the one of TEST 2 of RFC 8032, whose
/// private half the RFC prints.
struct Keys {
    release: Ed25519KeyPair,
    standby: Ed25519KeyPair,
    other: Ed25519KeyPair,
    rfc: Ed25519KeyPair,
}

static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let made = || {
        let mut seed = [0; 32];
        SystemRandom::new().fill(&mut seed).expect("random bytes");
        Ed25519KeyPair::from_seed_unchecked(&seed).expect("a key")
    };
    let rfc = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
    let seed: Vec<u8> = (0..32)
        .map(|at| u8::from_str_radix(&rfc[at * 2..at * 2 + 2], 16).expect("hex"))
        .collect();
    Keys {
        release: made(),
        standby: made(),
        other: made(),
        rfc: Ed25519KeyPair::from_seed_unchecked(&seed).expect("the key of the RFC"),
    }
});

/// The base64 line of the PEM of a public key, as `openssl pkey -pubout` writes it.
fn key_line(pair: &Ed25519KeyPair) -> String {
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(pair.public_key().as_ref());
    base64::engine::general_purpose::STANDARD.encode(der)
}

/// What `openssl` is on a machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Openssl {
    /// The fake that knows the signatures of the rig.
    Good,
    /// The real one of this machine.
    Real,
    /// OpenSSL 1.1.1: its help names no `-rawin`.
    Old,
    /// A program that cannot load its library.
    Broken,
    /// OpenSSL 3 with no Ed25519: each check fails.
    NoEd25519,
    /// A program that says yes to everything.
    SaysYes,
    /// The good one, which ends with this exit code in its help, before it names `-rawin`.
    HelpStops(i32),
    /// The good one, which ends with this exit code where it checks the file of this name.
    StopsAt(&'static str, i32),
    /// The good one, which leaves a directory at the second name where it checks the file of the first.
    Takes(&'static str, &'static str),
}

/// The release that the fake curl and `--from` serve.
#[derive(Clone)]
struct Release {
    version: &'static str,
    /// The entries of the archive, in their order.
    entries: Vec<Entry>,
    /// The line that the binary prints for `--version`, and its exit code.
    says: String,
    exit: i32,
    /// A signal that the binary sends itself before it prints, such as `SEGV`.
    dies_on: Option<&'static str>,
    /// The modes that differ from those of a release, by the name of the entry.
    modes: Vec<(&'static str, u32)>,
    /// The text of `SHA256SUMS`, where `{sum}` is the SHA-256 of the archive and `{archive}` its
    /// name. None is the list of a release: both archives and the script.
    sums: Option<String>,
    /// Where the address of the latest release leads, or None where curl fails to read it.
    latest: Option<String>,
    sums_fetch: Fetch,
    signer: Signer,
    signature_fetch: Fetch,
    archive_fetch: Fetch,
    /// The exit code of the installer of the archive.
    install_exit: i32,
    /// The real `packaging/install.sh` in the archive, in place of the fake that logs its call.
    real_installer: bool,
    /// The binary sleeps in place of an answer to `--version`.
    sleeps: bool,
}

impl Release {
    fn new() -> Self {
        Self {
            version: "0.2.0",
            entries: ["LICENSE", "install.sh", "tadoru", "tadoru.service"]
                .map(Entry::File)
                .to_vec(),
            says: format!("tadoru 0.2.0 ({COMMIT})"),
            exit: 0,
            dies_on: None,
            modes: Vec::new(),
            sums: None,
            latest: Some(format!("{RELEASES}/tag/v0.2.0")),
            sums_fetch: Fetch::Whole,
            signer: Signer::Release,
            signature_fetch: Fetch::Whole,
            archive_fetch: Fetch::Whole,
            install_exit: 0,
            real_installer: false,
            sleeps: false,
        }
    }
}

/// What a machine has installed already.
#[derive(Clone)]
struct Installed {
    /// What `/usr/bin/tadoru --version` prints and its exit code, or None where there is no binary.
    binary: Option<(String, i32)>,
    /// Whether the unit file is there.
    unit: bool,
    /// The package that owns the binary, as `dpkg-query -S` names it.
    package: Option<&'static str>,
    /// `dpkg-query -S /usr/bin/tadoru` exits 2, as where it cannot read its database.
    query_fails: bool,
    /// The exit code of `dpkg-query -S /usr/bin/tadoru.new`: 0 where a package owns it, 1 where none
    /// does, and 2 where the query fails.
    query_of_copy: i32,
    /// What `systemctl is-active` and `is-enabled` print.
    active: &'static str,
    enabled: &'static str,
    /// The binary sleeps in place of an answer, writes a line on standard error first, or reads a
    /// line of its standard input and prints it in place of its version.
    sleeps: bool,
    noise: bool,
    reads_input: bool,
}

impl Installed {
    fn nothing() -> Self {
        Self {
            binary: None,
            unit: false,
            package: None,
            query_fails: false,
            query_of_copy: 1,
            active: "inactive",
            enabled: "disabled",
            sleeps: false,
            noise: false,
            reads_input: false,
        }
    }
}

/// What the service does once `--start` starts it.
#[derive(Clone)]
struct Service {
    /// What `systemctl is-active` prints after a start or a restart.
    after_start: &'static str,
    /// The pauses of the wait after which `tadoru health` answers, or None for never.
    health_after: Option<u32>,
    /// The pauses after which the log of this run holds the `migrating` line, and the `migrated`
    /// line after it.
    migrating_at: Option<u32>,
    migrated_at: Option<u32>,
    /// The log is in the JSON form, in place of the text form.
    json_log: bool,
    /// A command of systemctl that fails, such as `restart`, or `hang`, where `restart` and
    /// `enable` do not finish.
    fails: Option<&'static str>,
    /// What `systemctl show -p MainPID --value` prints.
    main_pid: &'static str,
    /// Whether the file of the process is the binary of the install.
    serves_installed: bool,
    /// `journalctl -u tadoru` fails, as where no journal is kept.
    log_fails: bool,
    /// `journalctl` of the invocation of this run fails.
    run_log_fails: bool,
    /// What `systemctl show` gives as the invocation, or `changes` for a new one at each call, as
    /// a service that crashes and restarts has.
    invocation: &'static str,
    /// The pauses after which `NRestarts` is 3 in place of 0.
    restarts_after: Option<u32>,
    /// `stat` cannot read the device and inode of the binary.
    binary_stat_fails: bool,
}

impl Service {
    fn healthy() -> Self {
        Self {
            after_start: "active",
            health_after: Some(0),
            migrating_at: None,
            migrated_at: None,
            json_log: false,
            fails: None,
            main_pid: "4242",
            serves_installed: true,
            log_fails: false,
            run_log_fails: false,
            invocation: INVOCATION,
            restarts_after: None,
            binary_stat_fails: false,
        }
    }
}

/// The invocation of the service that the shim of systemctl names.
const INVOCATION: &str = "0123456789abcdef0123456789abcdef";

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
    /// The release that the fetch finds.
    release: Release,
    /// What is installed already.
    installed: Installed,
    /// What the service does once it starts.
    service: Service,
    /// `sudo` refuses, as for a wrong password.
    sudo_fails: bool,
    /// The pauses after which `sudo -n` refuses, as where the password of sudo is no longer kept,
    /// or None where it is kept for the whole run.
    sudo_kept_until: Option<u32>,
    /// The seconds that the shim of `timeout` gives in place of the ones that it is asked for.
    timeout_secs: Option<&'static str>,
    /// What the standard input of the script holds, or None for no input.
    stdin: Option<&'static str>,
    /// A path of the system whose removal by `rm` fails, as for a file system mounted read-only.
    /// The rig keeps it in a file, which a test can empty between two runs.
    rm_fails: Option<&'static str>,
    /// `rm` exits 0 and leaves each path of the system where it is.
    rm_keeps: bool,
    /// Commands whose shim is in the directory of the programs of root alone, which is not on
    /// the path of the user, as `useradd` is in `/usr/sbin` on Debian 12.
    in_sbin: Vec<&'static str>,
    openssl: Openssl,
    /// The cutoff in the copy of the script, or None for the one that ships. Then whether the copy holds
    /// the release key and the standby key.
    cutoff: Option<&'static str>,
    keys: (bool, bool),
}

/// A scratch tree with the shims, the script and the fixture release of one machine, which can run
/// the script many times.
struct Rig {
    signer: Signer,
    _dir: tempfile::TempDir,
    bin: PathBuf,
    work: PathBuf,
    tmp: PathBuf,
    log: PathBuf,
    /// The directory of the fixture release, which `@release` in the arguments names.
    release: PathBuf,
    /// The name of the archive, and its SHA-256.
    archive: String,
    sum: String,
    /// A file that the standard input of the script reads, or None for no input.
    stdin: Option<PathBuf>,
    /// What `systemctl is-active` and `is-enabled` print before a run starts the service.
    service_state: (&'static str, &'static str),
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
            release: Release::new(),
            installed: Installed::nothing(),
            service: Service::healthy(),
            sudo_fails: false,
            sudo_kept_until: None,
            timeout_secs: None,
            stdin: None,
            rm_fails: None,
            rm_keeps: false,
            in_sbin: Vec::new(),
            openssl: Openssl::Good,
            cutoff: Some("0.1.0-alpha.3"),
            keys: (true, true),
        }
    }

    /// The same machine with `tadoru <version> (<commit>)` and its unit installed, the service
    /// stopped.
    fn installed(self, version: &str) -> Self {
        self.installed_says(&format!("tadoru {version} ({COMMIT})"))
    }

    /// The same machine with a binary that prints `says`, and the unit.
    fn installed_says(mut self, says: &str) -> Self {
        self.installed.binary = Some((says.to_string(), 0));
        self.installed.unit = true;
        self
    }

    /// The same machine with a change of what is installed.
    fn having(mut self, change: impl FnOnce(&mut Installed)) -> Self {
        change(&mut self.installed);
        self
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

    /// The same machine with a change of its release.
    fn with(mut self, change: impl FnOnce(&mut Release)) -> Self {
        change(&mut self.release);
        self
    }

    /// The same machine with a change of what its service does.
    fn serving(mut self, change: impl FnOnce(&mut Service)) -> Self {
        change(&mut self.service);
        self
    }

    /// The architecture of the release names for this machine.
    fn arch(&self) -> &'static str {
        if self.machine == "aarch64" {
            "arm64"
        } else {
            "amd64"
        }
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
        self.rig().run(shell, args, tmpdir, deadline)
    }

    /// Builds the scratch tree of this machine.
    fn rig(&self) -> Rig {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let root = dir.path().canonicalize().expect("the scratch path");
        let bin = root.join("bin");
        let work = root.join("work");
        let tmp = root.join("tmp");
        let release = root.join("release");
        let stage = root.join("stage");
        let sbin = root.join("sbin");
        for made in [&bin, &work, &tmp, &release, &stage, &sbin] {
            std::fs::create_dir(made).expect("a directory of the scratch tree");
        }
        let log = root.join("calls.log");
        std::fs::write(&log, "").expect("the log");
        // The clock of the wait, and the state of the service, which the shims change.
        std::fs::write(root.join("pauses"), "0\n").expect("the pauses");
        std::fs::write(root.join("shows"), "0\n").expect("the shows");
        std::fs::write(
            root.join("rm.fails"),
            format!("{}\n", self.rm_fails.unwrap_or("")),
        )
        .expect("the path that rm cannot remove");
        std::fs::write(
            root.join("service.active"),
            format!("{}\n", self.installed.active),
        )
        .expect("the state of the service");
        std::fs::write(
            root.join("service.enabled"),
            format!("{}\n", self.installed.enabled),
        )
        .expect("the state of the service");

        // The tables that the shims of `stat` and `df` read.
        let mut paths = self.paths.clone();
        if self.systemd {
            paths.insert("/run/systemd/system".to_string(), ("directory", 0, "755"));
        }
        if self.installed.binary.is_some() {
            // A test can give the binary another type, owner or mode in `paths`.
            paths
                .entry("/usr/bin/tadoru".to_string())
                .or_insert(("regular file", 0, "755"));
        }
        if self.installed.unit {
            paths.insert(
                "/etc/systemd/system/tadoru.service".to_string(),
                ("regular file", 0, "644"),
            );
        }
        paths.insert(
            work.display().to_string(),
            ("directory", self.script_dir_uid, self.script_dir_mode),
        );
        // The directories above the scratch tree belong to root. A path that `stat` cannot read
        // refuses the walk of TMPDIR, so each one is in the table.
        for ancestor in root.ancestors() {
            paths
                .entry(ancestor.display().to_string())
                .or_insert(("directory", 0, "755"));
        }
        let mut stat_table = String::new();
        for (path, (kind, uid, mode)) in &paths {
            writeln!(stat_table, "{path}|{kind}|{uid}|{mode}").unwrap();
        }
        std::fs::write(root.join("stat.table"), stat_table).expect("the stat table");
        // What `stat` says of the work directory that `mktemp` makes: the user, mode 0700.
        std::fs::write(root.join("work.stat"), format!("{}|700\n", self.uid))
            .expect("the stat of the work directory");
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

        let (archive, sum) = self.build_release(&stage, &release, &log);
        let version = self.release.version;
        let mut curl_table = String::new();
        if let Some(latest) = &self.release.latest {
            writeln!(curl_table, "{RELEASES}/latest|redirect|{latest}").unwrap();
        }
        for (name, fetch) in [
            ("SHA256SUMS", self.release.sums_fetch),
            ("SHA256SUMS.sig", self.release.signature_fetch),
            (archive.as_str(), self.release.archive_fetch),
        ] {
            let action = match fetch {
                Fetch::Whole => "whole",
                Fetch::Missing => continue,
                Fetch::CutShort => "cut",
                Fetch::HalfQuietly => "half",
                Fetch::Terminates => "term",
                Fetch::HangsUp => "hup",
                Fetch::Interrupts => "int",
                Fetch::BreaksPipe => "pipe",
                Fetch::FailsOddly => "odd",
                Fetch::Unavailable => "503",
                Fetch::LeadsNowhere => "302",
                Fetch::MissingCutShort => "404",
                Fetch::TakenAway => "taken",
            };
            let file = release.join(name);
            // The signature is made last, so its half is the half of 64 bytes.
            let half = std::fs::metadata(&file).map_or(32, |meta| meta.len() / 2);
            writeln!(
                curl_table,
                "{RELEASES}/download/v{version}/{name}|{action}|{}|{half}",
                file.display()
            )
            .unwrap();
        }
        std::fs::write(root.join("curl.table"), curl_table).expect("the curl table");

        // The write side of the lock, so that no other thread forks while a shim is open.
        let guard = SPAWN.write().unwrap_or_else(PoisonError::into_inner);
        for command in COMMANDS {
            if self.missing.contains(command) {
                continue;
            }
            let body = self.shim(command, &root);
            let dir = if self.in_sbin.contains(command) {
                &sbin
            } else {
                &bin
            };
            let file = dir.join(command);
            std::fs::write(&file, body).expect("a shim");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755))
                .expect("the mode of a shim");
        }
        drop(guard);

        // The copy looks for the programs of root in the scratch tree, not in the directories
        // of this machine, which can hold a real `useradd`.
        let script = work.join("tadoru-install.sh");
        let source = script_path();
        let text = std::fs::read_to_string(&source)
            .unwrap_or_else(|error| panic!("{}: {error}", source.display()));
        let line = format!("\t{ROOT_PATH}\n");
        assert_eq!(text.matches(&line).count(), 1, "the line {ROOT_PATH}");
        let mut text = text.replace(&line, &format!("\troot_path=\"{}\"\n", sbin.display()));
        let held = |there: bool, pair| {
            if there { key_line(pair) } else { String::new() }
        };
        for (name, value) in [
            ("release_key", held(self.keys.0, &KEYS.release)),
            ("standby_key", held(self.keys.1, &KEYS.standby)),
        ] {
            text = with_value(&text, name, &value);
        }
        if let Some(cutoff) = self.cutoff {
            text = with_value(&text, "unsigned_up_to", cutoff);
        }
        std::fs::write(&script, text).expect("the copy of the script");
        let stdin = self.stdin.map(|text| {
            let file = root.join("stdin");
            std::fs::write(&file, text).expect("the input");
            file
        });
        let rig = Rig {
            signer: self.release.signer,
            stdin,
            service_state: (self.installed.active, self.installed.enabled),
            _dir: dir,
            bin,
            work,
            tmp,
            log,
            release,
            archive,
            sum,
        };
        rig.sign();
        rig
    }

    /// Writes the archive of the release and its `SHA256SUMS` into `release`, from the files of
    /// `stage`. It gives the name of the archive and its SHA-256.
    fn build_release(&self, stage: &Path, release: &Path, log: &Path) -> (String, String) {
        let fixture = &self.release;
        let mut names = Vec::new();
        for entry in &fixture.entries {
            let name = match entry {
                Entry::File(name) => {
                    let file = stage.join(name);
                    if let Some(parent) = file.parent() {
                        std::fs::create_dir_all(parent).expect("the parent of an entry");
                    }
                    let (text, mode) = match file.file_name().and_then(|name| name.to_str()) {
                        Some("tadoru") => (
                            format!(
                                "#!/bin/sh\necho \"tadoru $*\" >> '{}'\n{}{}printf '%s\\n' '{}'\nexit {}\n",
                                log.display(),
                                if fixture.sleeps {
                                    format!("exec '{}' 10\n", real("sleep"))
                                } else {
                                    String::new()
                                },
                                fixture.dies_on.map_or_else(String::new, |signal| format!(
                                    "kill -{signal} $$\n"
                                )),
                                fixture.says,
                                fixture.exit
                            ),
                            0o755,
                        ),
                        Some("install.sh") if fixture.real_installer => {
                            (installer_on_shims(), 0o755)
                        }
                        Some("install.sh") => (
                            format!(
                                "#!/bin/sh\necho \"install.sh $*\" >> '{}'\necho 'installed by the fake installer'\nexit {}\n",
                                log.display(),
                                fixture.install_exit
                            ),
                            0o755,
                        ),
                        Some("tadoru.service") => ("[Unit]\n".to_string(), 0o644),
                        _ => ("a file of the release\n".to_string(), 0o644),
                    };
                    let mode = fixture
                        .modes
                        .iter()
                        .find(|(named, _)| named == name)
                        .map_or(mode, |(_, mode)| *mode);
                    std::fs::write(&file, text).expect("a file of the archive");
                    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode))
                        .expect("the mode of a file of the archive");
                    name
                }
                Entry::Link(name, target) => {
                    std::os::unix::fs::symlink(target, stage.join(name)).expect("a link");
                    name
                }
                Entry::Dir(name) => {
                    std::fs::create_dir(stage.join(name)).expect("a directory");
                    name
                }
                Entry::HardLink(name, target) => {
                    std::fs::hard_link(stage.join(target), stage.join(name)).expect("a hard link");
                    name
                }
            };
            names.push(*name);
        }
        let archive = format!("tadoru-{}-linux-{}.tar.gz", fixture.version, self.arch());
        let made = spawned(
            Command::new(real("tar"))
                .arg("-czf")
                .arg(release.join(&archive))
                .arg("-C")
                .arg(stage)
                .args(&names),
        )
        .wait()
        .expect("tar runs");
        assert!(made.success(), "tar made no archive of {names:?}");
        let bytes = std::fs::read(release.join(&archive)).expect("the archive");
        let sum = hex(&Sha256::digest(&bytes));
        let sums = match &fixture.sums {
            Some(text) => text.replace("{sum}", &sum).replace("{archive}", &archive),
            None => {
                let other = if self.arch() == "amd64" {
                    "arm64"
                } else {
                    "amd64"
                };
                let mut lines = [
                    format!("{sum}  {archive}"),
                    format!(
                        "{}  tadoru-{}-linux-{other}.tar.gz",
                        "b".repeat(64),
                        fixture.version
                    ),
                    format!("{}  tadoru-install.sh", "c".repeat(64)),
                ];
                lines.sort_by(|a, b| a[66..].cmp(&b[66..]));
                lines.iter().map(|line| format!("{line}\n")).collect()
            }
        };
        std::fs::write(release.join("SHA256SUMS"), sums).expect("SHA256SUMS");
        (archive, sum)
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
                // Under the shim of sudo, the installer of the archive asks as root.
                format!(
                    "case \"$1\" in -u) if [ -n \"${{TADORU_TEST_ROOT:-}}\" ]; then echo 0; else {answer}; fi ;; *) exit 64 ;; esac\n"
                )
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
                // The device and inode of the binary, and of the file that the process of the
                // service runs: the same where it serves the binary of the install.
                let served = if self.service.serves_installed {
                    "2049:1001"
                } else {
                    "2049:977"
                };
                format!(
                    "for last; do :; done\n\
                     if [ \"$3\" = '%d:%i' ]; then\n\
                     \tcase $last in\n\
                     \t/usr/bin/tadoru) {binary} ;;\n\
                     \t'/proc/{pid}/exe') echo {served}; exit 0 ;;\n\
                     \tesac\n\
                     \techo \"stat: cannot stat '$last'\" >&2; exit 1\n\
                     fi\n\
                     while IFS='|' read -r path kind uid mode gid; do\n\
                     \tif [ \"$path\" != \"$last\" ]; then continue; fi\n\
                     \tcase \"$*\" in *'%F|%u|%g|%a'*) gid_format=1 ;; *) gid_format='' ;; esac\n\
                     \tif [ -n \"$gid_format\" ]; then echo \"$kind|{uid}|${{gid:-0}}|{mode}\"; else echo \"$kind|{uid}|{mode}\"; fi\n\
                     \texit 0\n\
                     done < '{}'\n\
                     case $last in\n\
                     \t*/tadoru-install.????????) IFS='|' read -r work_uid work_mode work_type < '{work}'; echo \"${{work_type:-directory}}|$work_uid|$work_mode\"; exit 0 ;;\n\
                     \t'{root}'/*) echo \"directory|{owner}|700\"; exit 0 ;;\n\
                     esac\n\
                     exit 1\n",
                    root.join("stat.table").display(),
                    work = root.join("work.stat").display(),
                    root = root.display(),
                    owner = self.uid,
                    pid = self.service.main_pid,
                    binary = if self.service.binary_stat_fails {
                        "echo 'stat: cannot stat' >&2; exit 1"
                    } else {
                        "echo 2049:1001; exit 0"
                    },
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
            // The address is the last argument. The table names what to answer for it, and any
            // other address is 404.
            "curl" => format!(
                "out=''\nurl=''\nformat=''\n\
                 code() {{ if [ \"$format\" = '%{{http_code}}' ]; then printf '%s' \"$1\"; fi; }}\n\
                 while [ $# -gt 0 ]; do\n\
                 \tcase $1 in\n\
                 \t-o) out=$2; shift 2 ;;\n\
                 \t-w) format=$2; shift 2 ;;\n\
                 \t--retry | --max-time | --max-filesize | --proto) shift 2 ;;\n\
                 \t*) url=$1; shift ;;\n\
                 \tesac\n\
                 done\n\
                 while IFS='|' read -r address action file half; do\n\
                 \t[ \"$address\" = \"$url\" ] || continue\n\
                 \tcase $action in\n\
                 \t503) code 503; echo 'curl: (22) The requested URL returned error: 503' >&2; exit 22 ;;\n\
                 \t302) code 302; '{cp}' \"$file\" \"$out\"; exit 0 ;;\n\
                 \t404) code 404; echo 'curl: (18) end of response with data missing' >&2; exit 18 ;;\n\
                 \ttaken) code 200; '{mv}' \"$out\" \"$out.taken\"; exit 0 ;;\n\
                 \todd) code 000 ;;\n\
                 \t*) code 200 ;;\n\
                 \tesac\n\
                 \tcase $action in\n\
                 \tredirect) printf '%s' \"$file\"; exit 0 ;;\n\
                 \twhole) '{cp}' \"$file\" \"$out\"; exit 0 ;;\n\
                 \thalf) '{head}' -c \"$half\" \"$file\" > \"$out\"; exit 0 ;;\n\
                 \tcut) '{head}' -c \"$half\" \"$file\" > \"$out\"\n\
                 \t\techo 'curl: (18) transfer closed with outstanding read data remaining' >&2; exit 18 ;;\n\
                 \tterm) '{cp}' \"$file\" \"$out\"; kill -TERM \"$PPID\"; exit 0 ;;\n\
                 \thup) '{cp}' \"$file\" \"$out\"; kill -HUP \"$PPID\"; exit 0 ;;\n\
                 \tint) '{cp}' \"$file\" \"$out\"; kill -INT \"$PPID\"; exit 0 ;;\n\
                 \tpipe) '{cp}' \"$file\" \"$out\"; kill -PIPE \"$PPID\"; exit 0 ;;\n\
                 \todd) printf 'curl: (7) \\033[2J\\n' >&2; exit 7 ;;\n\
                 \tesac\n\
                 done < '{}'\n\
                 code 404\n\
                 echo 'curl: (22) The requested URL returned error: 404' >&2\n\
                 exit 22\n",
                root.join("curl.table").display(),
                cp = real("cp"),
                head = real("head"),
                mv = real("mv"),
            ),
            "sudo" if self.sudo_fails => {
                "echo 'sudo: 3 incorrect password attempts' >&2\nexit 1\n".to_string()
            }
            // `sudo -n` runs the command where the password is still kept, and refuses after.
            "sudo" => {
                let kept = match self.sudo_kept_until {
                    Some(until) => format!(
                        "\tread -r pauses < '{}'\n\
                         \tif [ \"$pauses\" -ge {until} ]; then echo 'sudo: a password is required' >&2; exit 1; fi\n",
                        root.join("pauses").display()
                    ),
                    None => String::new(),
                };
                format!(
                    "if [ \"$1\" = -n ]; then\n{kept}\tshift\nfi\n\
                     PATH=\"$PATH:{sbin}\" SUDO_USER=tester TADORU_TEST_ROOT=1 exec \"$@\"\n",
                    sbin = root.join("sbin").display()
                )
            }
            "env" => {
                // `tadoru health` answers once the wait has paused often enough.
                let health = match self.service.health_after {
                    Some(after) => format!(
                        "read -r pauses < '{}'\n\
                         if [ \"$pauses\" -ge {after} ]; then echo 'ok, revision 1, 0 of 0 blocklists serving, query log ready'; exit 0; fi\n\
                         echo 'tadoru: no server is answering on /run/tadoru' >&2; exit 1\n",
                        root.join("pauses").display()
                    ),
                    None => "echo 'tadoru: no server is answering on /run/tadoru' >&2; exit 1\n"
                        .to_string(),
                };
                let health =
                    format!("if [ \"$*\" = '-i /usr/bin/tadoru health' ]; then\n{health}fi\n");
                let version = match &self.installed.binary {
                    Some((says, code)) => {
                        let installed = &self.installed;
                        let mut before = String::new();
                        if installed.noise {
                            before.push_str("echo 'tadoru: a line on standard error' >&2; ");
                        }
                        if installed.reads_input {
                            before.push_str(
                            "if IFS= read -r line; then printf 'read: %s\\n' \"$line\"; exit 0; fi; ",
                        );
                        }
                        if installed.sleeps {
                            before.push_str(&format!("exec '{}' 10; ", real("sleep")));
                        }
                        format!(
                            "if [ \"$*\" = '-i /usr/bin/tadoru --version' ]; then {before}printf '%s\\n' '{says}'; exit {code}; fi\nexit 64\n"
                        )
                    }
                    None => "exit 64\n".to_string(),
                };
                format!("{health}{version}")
            }
            "timeout" => format!(
                "seconds=$1\nshift\nexec '{}' {} \"$@\"\n",
                real("timeout"),
                self.timeout_secs.unwrap_or("\"$seconds\"")
            ),
            "dpkg-query" => match self.installed.package {
                Some(package) => format!(
                    "if [ \"$*\" = '-S /usr/bin/tadoru' ]; then echo '{package}: /usr/bin/tadoru'; exit 0; fi\nexit 64\n"
                ),
                None if self.installed.query_fails => {
                    "echo 'dpkg-query: error: the database cannot be read' >&2\necho 'a second line' >&2\nexit 2\n"
                        .to_string()
                }
                None if self.installed.query_of_copy != 1 => {
                    format!(
                        "if [ \"$*\" = '-S /usr/bin/tadoru.new' ]; then exit {}; fi\nexit 1\n",
                        self.installed.query_of_copy
                    )
                }
                None => "echo \"dpkg-query: no path found matching pattern $2\" >&2\nexit 1\n"
                    .to_string(),
            },
            // The state of the service is in two files, which a start changes.
            "systemctl" => {
                let active = root.join("service.active").display().to_string();
                let enabled = root.join("service.enabled").display().to_string();
                let fails = |word: &str| {
                    match self.service.fails {
                    Some(failing) if failing == word => "echo 'Job for tadoru.service failed because the control process exited with error code.' >&2; exit 1; "
                        .to_string(),
                    Some("hang") if word != "daemon-reload" => {
                        format!("exec '{}' 10; ", real("sleep"))
                    }
                    _ => String::new(),
                }
                };
                format!(
                    "case \"$1\" in\n\
                     is-active) read -r state < '{active}'; echo \"$state\"; [ \"$state\" = active ] ;;\n\
                     is-enabled) read -r state < '{enabled}'; echo \"$state\"; [ \"$state\" = enabled ] ;;\n\
                     enable)\n\
                     \t{enable}echo enabled > '{enabled}'\n\
                     \tif [ \"$2\" = --now ]; then\n\
                     \t\tread -r state < '{active}'\n\
                     \t\tcase $state in inactive | failed) echo {after} > '{active}' ;; esac\n\
                     \tfi ;;\n\
                     restart) {restart}echo {after} > '{active}' ;;\n\
                     disable)\n\
                     \t{disable}echo disabled > '{enabled}'\n\
                     \tif [ \"$2\" = --now ]; then\n\
                     \t\tread -r state < '{active}'\n\
                     \t\t[ \"$state\" = failed ] || echo inactive > '{active}'\n\
                     \tfi ;;\n\
                     reset-failed)\n\
                     \t{reset}read -r state < '{active}'\n\
                     \tif [ \"$state\" = failed ]; then echo inactive > '{active}'; exit 0; fi\n\
                     \techo 'Failed to reset failed state of unit tadoru.service: Unit tadoru.service not loaded.' >&2; exit 1 ;;\n\
                     is-failed) read -r state < '{active}'; [ \"$state\" = failed ] ;;\n\
                     show)\n\
                     \tcase \"$*\" in\n\
                     \t'show -p MainPID --value tadoru') echo '{pid}' ;;\n\
                     \t'show -p InvocationID -p NRestarts tadoru')\n\
                     \t\t{invocation}\n\
                     \t\t{restarts} ;;\n\
                     \t*) exit 64 ;;\n\
                     \tesac ;;\n\
                     daemon-reload) {reload}: ;;\n\
                     *) exit 64 ;;\n\
                     esac\n",
                    enable = fails("enable"),
                    restart = fails("restart"),
                    disable = fails("disable"),
                    reset = fails("reset-failed"),
                    reload = fails("daemon-reload"),
                    after = self.service.after_start,
                    pid = self.service.main_pid,
                    invocation = if self.service.invocation == "changes" {
                        format!(
                            "read -r shows < '{shows}'; echo $((shows + 1)) > '{shows}'; printf 'InvocationID=%032d\\n' \"$shows\"",
                            shows = root.join("shows").display()
                        )
                    } else {
                        format!("echo 'InvocationID={}'", self.service.invocation)
                    },
                    restarts = match self.service.restarts_after {
                        Some(after) => format!(
                            "read -r pauses < '{}'; if [ \"$pauses\" -ge {after} ]; then echo NRestarts=3; else echo NRestarts=0; fi",
                            root.join("pauses").display()
                        ),
                        None => "echo NRestarts=0".to_string(),
                    },
                )
            }
            // The log of this run holds the lines of a migration where the test asks for them.
            // The log of the unit also holds a `migrating` line of an earlier start, with no
            // `migrated` line, and a line with an escape of the terminal.
            "journalctl" => {
                let line = |message: &str| {
                    if self.service.json_log {
                        format!(
                            "{{\"timestamp\":\"2026-11-30T10:00:00Z\",\"level\":\"INFO\",\"message\":\"{message}\",\"database\":\"/var/lib/tadoru/state.sqlite\",\"version\":3,\"target\":\"state::open\"}}"
                        )
                    } else {
                        format!(
                            "2026-11-30T10:00:00Z  INFO state::open: {message} database=/var/lib/tadoru/state.sqlite version=3"
                        )
                    }
                };
                let at = |pauses: Option<u32>, message: &str| match pauses {
                    Some(after) => format!(
                        "if [ \"$pauses\" -ge {after} ]; then printf '%s\\n' '{}'; fi\n",
                        line(message)
                    ),
                    None => String::new(),
                };
                // The last lines of this run, which a failure shows where the invocation is known.
                let run_log = if self.service.log_fails {
                    "echo 'No journal files were found.' >&2; exit 1".to_string()
                } else {
                    "printf '%s\\n' 'a line of the log of this start' 'a line with an escape \x1b[2J of the terminal' 'the last line of the log of tadoru'".to_string()
                };
                let unit_log = if self.service.log_fails {
                    "echo 'No journal files were found.' >&2; exit 1".to_string()
                } else {
                    format!(
                        "printf '%s\\n' 'a line of the log of tadoru' '{}' 'a line with an escape \x1b[2J of the terminal' 'the last line of the log of tadoru'",
                        line("migrating")
                    )
                };
                format!(
                    "read -r pauses < '{}'\n\
                     case \"$*\" in\n\
                     '_SYSTEMD_INVOCATION_ID='*' -n 200 -o cat --no-pager')\n\
                     \t{run_fails}echo 'a line of the start'\n\
                     {}{}\
                     \texit 0 ;;\n\
                     '_SYSTEMD_INVOCATION_ID='*' -n 20 --no-pager') {run_log} ;;\n\
                     '-u tadoru -n 20 --no-pager') {unit_log} ;;\n\
                     *) exit 64 ;;\n\
                     esac\n",
                    root.join("pauses").display(),
                    at(self.service.migrating_at, "migrating"),
                    at(self.service.migrated_at, "migrated"),
                    run_fails = if self.service.run_log_fails {
                        "echo 'Failed to add match' >&2; exit 1; "
                    } else {
                        ""
                    },
                )
            }
            // A pause takes no time, and the count of the pauses is the clock of the wait.
            "sleep" => format!(
                "read -r pauses < '{pauses}'\necho $((pauses + 1)) > '{pauses}'\n",
                pauses = root.join("pauses").display()
            ),
            // The real `rm` runs only where every path is inside the scratch tree, as the
            // temporary directory of the fetch is. A path of the system is never touched: the
            // removal takes its line out of the table of `stat`, so a later read finds it gone.
            "rm" => format!(
                "system=0\n\
                 for arg; do\n\
                 \tcase $arg in\n\
                 \t-*) ;;\n\
                 \t'{root}'/*) ;;\n\
                 \t*) system=1 ;;\n\
                 \tesac\n\
                 done\n\
                 if [ \"$system\" = 0 ]; then exec '{real}' \"$@\"; fi\n\
                 fails=''\n\
                 read -r fails < '{fails}' || :\n\
                 for arg; do\n\
                 \tcase $arg in -*) continue ;; esac\n\
                 \tif [ \"$arg\" = \"$fails\" ]; then echo \"rm: cannot remove '$arg': Read-only file system\" >&2; exit 1; fi\n\
                 \t{keeps}\n\
                 \t: > '{table}.new'\n\
                 \twhile IFS= read -r line; do\n\
                 \t\tcase $line in \"$arg|\"*) ;; *) printf '%s\\n' \"$line\" >> '{table}.new' ;; esac\n\
                 \tdone < '{table}'\n\
                 \t'{mv}' '{table}.new' '{table}'\n\
                 done\n\
                 exit 0\n",
                root = root.display(),
                real = real("rm"),
                mv = real("mv"),
                table = root.join("stat.table").display(),
                fails = root.join("rm.fails").display(),
                keeps = if self.rm_keeps { "continue" } else { ":" },
            ),
            "openssl" => self.openssl_shim(root),
            tool if PASSED_ON.contains(&tool) => format!("exec '{}' \"$@\"\n", real(tool)),
            _ => String::new(),
        };
        format!("{head}{body}")
    }

    /// The body of the shim of `openssl`. The good one says yes where the key, the bytes and the
    /// signature are one of the triples in the directory `good`, and the other arguments are the ones of a
    /// check of raw bytes.
    fn openssl_shim(&self, root: &Path) -> String {
        let help = |options: &str| {
            format!(
                "if [ \"$*\" = 'pkeyutl -help' ]; then printf '%s\\n' 'Usage: pkeyutl [options]' {options} >&2; exit 0; fi\n"
            )
        };
        let new = help("' -sigfile infile Signature file' ' -rawin Not yet hashed'");
        match self.openssl {
            Openssl::Real => format!("exec '{}' \"$@\"\n", real("openssl")),
            Openssl::Old => {
                help("' -sigfile infile Signature file'")
                    + "echo 'pkeyutl: Unrecognized flag rawin' >&2; exit 1\n"
            }
            Openssl::Broken => {
                "echo 'openssl: error while loading shared libraries: libcrypto.so.3' >&2; exit 127\n"
                    .to_string()
            }
            Openssl::NoEd25519 => new + "echo 'Error initializing context' >&2; exit 1\n",
            Openssl::SaysYes => new + "exit 0\n",
            Openssl::HelpStops(code) => format!(
                "printf '%s\\n' 'Usage: pkeyutl [options]' ' -sigfile infile Signature file' >&2; exit {code}\n"
            ),
            Openssl::Good | Openssl::StopsAt(..) | Openssl::Takes(..) => format!(
                "[ -z \"${{OPENSSL_CONF+x}}${{OPENSSL_MODULES+x}}${{OPENSSL_ENGINES+x}}\" ] || exit 65\n\
                 {new}{first}[ $# = 10 ] && [ \"$1 $2 $3 $4 $6 $7 $9\" = 'pkeyutl -verify -pubin -inkey -rawin -in -sigfile' ] || exit 64\n\
                 for good in '{good}'/*; do\n\
                 \tif '{cmp}' -s \"$5\" \"$good/key\" && '{cmp}' -s \"$8\" \"$good/bytes\" && '{cmp}' -s \"${{10}}\" \"$good/signature\"; then\n\
                 \t\techo 'Signature Verified Successfully'; exit 0\n\
                 \tfi\n\
                 done\n\
                 echo 'Signature Verification Failure' >&2; exit 1\n",
                first = match self.openssl {
                    Openssl::StopsAt(name, code) =>
                        format!("case $8 in */{name}) exit {code} ;; esac\n"),
                    Openssl::Takes(at, file) => format!(
                        "case $8 in */{at}) '{mv}' \"${{8%/*}}/{file}\" \"${{8%/*}}/taken\"; '{mkdir}' \"${{8%/*}}/{file}\" ;; esac\n",
                        mv = real("mv"),
                        mkdir = real("mkdir"),
                    ),
                    _ => String::new(),
                },
                good = root.join("good").display(),
                cmp = real("cmp"),
            ),
        }
    }
}

/// `text` with `value` in the one line that sets `name` in the script.
fn with_value(text: &str, name: &str, value: &str) -> String {
    let start = format!("\n\t{name}=\"");
    assert_eq!(text.matches(&start).count(), 1, "one line sets {name}");
    let (before, after) = text.split_once(&start).expect("the line");
    let (_, rest) = after.split_once("\"\n").expect("the end of the line");
    format!("{before}{start}{value}\"\n{rest}")
}

impl Rig {
    /// Signs `SHA256SUMS` of the fixture release as it is now, and tells the fake `openssl` each
    /// signature that is good. A test that writes the list again calls this again.
    fn sign(&self) {
        let list = std::fs::read(self.release.join("SHA256SUMS")).expect("SHA256SUMS");
        let good = self.log.with_file_name("good");
        let known = |name: &str, pair: &Ed25519KeyPair, bytes: &[u8]| -> Vec<u8> {
            let signature = pair.sign(bytes).as_ref().to_vec();
            let dir = good.join(name);
            std::fs::create_dir_all(&dir).expect("a directory");
            let pem = format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                key_line(pair)
            );
            std::fs::write(dir.join("key"), pem).expect("a key");
            std::fs::write(dir.join("bytes"), bytes).expect("the bytes");
            std::fs::write(dir.join("signature"), &signature).expect("a signature");
            signature
        };
        known("fixed", &KEYS.rfc, b"r");
        let signature = match self.signer {
            Signer::Release => known("release", &KEYS.release, &list),
            Signer::Standby => known("standby", &KEYS.standby, &list),
            Signer::Other => known("other", &KEYS.other, &list),
            Signer::Rfc => known("rfc", &KEYS.rfc, &list),
            Signer::Nobody => vec![7; 64],
            Signer::Short => vec![7; 63],
            Signer::Long => vec![7; 65],
            Signer::Huge => vec![7; 300_000],
        };
        std::fs::write(self.release.join("SHA256SUMS.sig"), signature).expect("the signature");
    }

    /// Runs the script. `@release` in the arguments is the directory of the fixture release.
    fn run(
        &self,
        shell: &Shell,
        args: &[&str],
        tmpdir: Option<&str>,
        deadline: std::time::Duration,
    ) -> Run {
        let release = self.release.display().to_string();
        let args: Vec<String> = args
            .iter()
            .map(|arg| arg.replace("@release", &release))
            .collect();
        self.run_file(
            shell,
            &self.work.join("tadoru-install.sh"),
            &args,
            &[],
            tmpdir,
            deadline,
        )
    }

    /// Runs one file of shell with the shims of the rig, extra variables of the environment and a
    /// deadline.
    fn run_file(
        &self,
        shell: &Shell,
        file: &Path,
        args: &[String],
        vars: &[(&str, &str)],
        tmpdir: Option<&str>,
        deadline: std::time::Duration,
    ) -> Run {
        std::fs::write(&self.log, "").expect("the log");
        let (active, enabled) = self.service_state;
        std::fs::write(self.log.with_file_name("pauses"), "0\n").expect("the pauses");
        std::fs::write(self.log.with_file_name("shows"), "0\n").expect("the shows");
        std::fs::write(
            self.log.with_file_name("service.active"),
            format!("{active}\n"),
        )
        .expect("the state of the service");
        std::fs::write(
            self.log.with_file_name("service.enabled"),
            format!("{enabled}\n"),
        )
        .expect("the state of the service");
        // A shell whose standard input is a socket reads the startup file of the user, even in
        // POSIX mode. So the script reads nothing, or a file.
        let stdin = match &self.stdin {
            Some(file) => Stdio::from(std::fs::File::open(file).expect("the input")),
            None => Stdio::null(),
        };
        let mut child = spawned(
            Command::new(&shell.path)
                .args(shell.args)
                .arg(file)
                .args(args)
                .env_clear()
                .env("PATH", &self.bin)
                .env(
                    "TMPDIR",
                    tmpdir.map_or_else(|| self.tmp.clone(), PathBuf::from),
                )
                .envs(vars.iter().copied())
                .current_dir(&self.work)
                .stdin(stdin)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        );
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("the wait") {
                break status;
            }
            if started.elapsed() > deadline {
                child.kill().expect("the kill");
                panic!("{}: the script ran past {deadline:?}", shell.name);
            }
            std::thread::sleep(Duration::from_millis(5));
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
        let mut leftover: Vec<String> = std::fs::read_dir(&self.tmp)
            .expect("the temporary directory")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        leftover.sort();
        let run = Run {
            code: output.status.code().expect("the shell exits"),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            calls: std::fs::read_to_string(&self.log)
                .expect("the log")
                .lines()
                .map(str::to_string)
                .collect(),
            leftover,
            started: args.iter().any(|arg| arg == "--start"),
        };
        // Every request goes through `fetch`, with the flags of TLS, to the releases alone.
        for call in run.calls_of("curl") {
            assert!(
                call.starts_with(FETCH_FLAGS),
                "{}: curl ran without the flags of fetch: {call}",
                shell.name
            );
            let address = call.rsplit(' ').next().unwrap_or_default();
            assert!(
                address.starts_with(&format!("{RELEASES}/")),
                "{}: curl asked another place: {call}",
                shell.name
            );
        }
        run
    }
}

/// The script in the checkout.
fn script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../packaging/tadoru-install.sh")
}

/// The installer for Linux in the checkout, which a release archive holds.
/// The line of `install.sh` that fixes its `PATH`, which a rig takes out so that the shims answer.
const FIXED_PATH: &str = "PATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n";

/// The text of `install.sh` for a run on shims: the real script, without the fixed `PATH`, which
/// would send each call to a tool of the machine that runs the test, as root's own would be.
fn installer_on_shims() -> String {
    let text = std::fs::read_to_string(installer_path()).expect("install.sh");
    assert!(text.contains(FIXED_PATH), "install.sh fixes its PATH");
    text.replacen(FIXED_PATH, "", 1)
}

fn installer_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../packaging/install.sh")
}

/// Bytes as lower-case hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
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
        two_lines(shell, run, code, what);
        assert_acted_not(shell, run);
    });
}

/// The run exited `code` with two lines on standard error, the first with `what`.
fn two_lines(shell: &str, run: &Run, code: i32, what: &str) {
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

/// The calls of the install: each call of a command of the install that is not a read of the
/// state of the service.
fn install_calls(run: &Run) -> Vec<&str> {
    run.calls
        .iter()
        .map(String::as_str)
        .filter(|call| INSTALLING.contains(&call.split(' ').next().unwrap_or_default()))
        .filter(|call| !SERVICE_READS.contains(call))
        .collect()
}

/// No command of the install ran, and the temporary directory of the run is gone.
fn assert_installed_not(shell: &str, run: &Run) {
    let calls = install_calls(run);
    assert!(calls.is_empty(), "{shell}: the script called {calls:?}");
    assert!(
        run.leftover.is_empty(),
        "{shell}: the run left {:?} in the temporary directory",
        run.leftover
    );
}

/// The install step ran once, after the last check of the fetch: `sudo sh` of the installer of
/// the archive with its binary, or `sh` alone where root runs the script. Nothing else of the
/// install ran, and the temporary directory of the run is gone. A run with `--start` goes on
/// with the calls of the start after the installer, which `start_calls` reads.
fn assert_installed(shell: &str, run: &Run, root: bool) {
    let calls = install_calls(run);
    let calls = match calls
        .iter()
        .position(|call| call.starts_with("install.sh --binary "))
    {
        Some(at) if run.started => calls[..=at].to_vec(),
        _ => calls,
    };
    let installer = calls
        .iter()
        .find_map(|call| call.strip_prefix("sh "))
        .and_then(|rest| rest.strip_suffix("/tadoru"))
        .and_then(|rest| rest.split_once("/install.sh --binary "))
        .filter(|(dir, binary_dir)| dir == binary_dir && dir.contains("/tadoru-install."))
        .map(|(dir, _)| dir.to_string())
        .unwrap_or_else(|| {
            panic!("{shell}: no `sh <unpack>/install.sh --binary <unpack>/tadoru` in {calls:?}")
        });
    let step = format!("sh {installer}/install.sh --binary {installer}/tadoru");
    let mut expected = Vec::new();
    if !root {
        expected.push(format!("sudo {step}"));
    }
    expected.push(step);
    expected.push(format!("install.sh --binary {installer}/tadoru"));
    assert_eq!(calls, expected, "{shell}: the calls of the install");
    // The first call of the install comes after the binary of the archive printed its version
    // line, the last check of the fetch.
    let first = run
        .calls
        .iter()
        .position(|call| call == &expected[0])
        .expect("the first call of the install");
    let checked = run
        .calls
        .iter()
        .rposition(|call| call == "tadoru --version")
        .unwrap_or_else(|| panic!("{shell}: the binary of the archive never ran"));
    assert!(
        checked < first,
        "{shell}: the install step ran before the last check of the fetch: {:?}",
        run.calls
    );
    assert!(
        run.leftover.is_empty(),
        "{shell}: the run left {:?} in the temporary directory",
        run.leftover
    );
}

/// The calls of the start: the calls of the install and the start after the installer of the
/// archive, or all of them where no installer ran, as for the same version.
fn start_calls(run: &Run) -> Vec<&str> {
    let calls = install_calls(run);
    match calls
        .iter()
        .position(|call| call.starts_with("install.sh --binary "))
    {
        Some(at) => calls[at + 1..].to_vec(),
        None => calls,
    }
}

/// The commands that change the service, as the shim of systemctl logs them.
fn service_writes(run: &Run) -> Vec<&str> {
    run.calls
        .iter()
        .map(String::as_str)
        .filter(|call| {
            let mut words = call.split(' ');
            words.next() == Some("systemctl")
                && !matches!(
                    words.next(),
                    Some("is-active" | "is-enabled" | "is-failed" | "show")
                )
        })
        .collect()
}

/// How many times the wait paused for 2 seconds.
fn pauses(run: &Run) -> usize {
    run.calls_of("sleep").len()
}

/// The commands that the start runs as root, without `sudo` in front: each call of `sudo`, or for
/// root the same commands, read from the calls of the start.
const ROOT_COMMANDS: &[&str] = &[
    "true",
    "timeout 300 systemctl ",
    "timeout 10 env -i /usr/bin/tadoru health",
    "stat -L -c %d:%i /proc/",
    "timeout 30 journalctl ",
];

/// The start ran as it should: the commands that change the service are `writes`, after the
/// install where there was one. Each command of the start that needs root ran through `sudo` for
/// another user and without it for root, and `sudo` ran nothing else. The commands of the service
/// and the first `sudo true` may ask for the password, and every command of the wait runs with
/// `sudo -n`, after one `sudo -n true`. The health answered, and the process of the service runs
/// the binary of the install. No command stopped the service.
fn assert_started(shell: &str, run: &Run, writes: &[&str], root: bool) {
    assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
    assert_eq!(
        service_writes(run),
        writes,
        "{shell}: the commands of the service"
    );
    let calls = start_calls(run);
    for call in &calls {
        let command = call.strip_prefix("sudo ");
        assert!(
            !root || command.is_none(),
            "{shell}: root ran {call} through sudo"
        );
        if let Some(command) = command {
            let quiet = command.strip_prefix("-n ");
            let command = quiet.unwrap_or(command);
            assert!(
                ROOT_COMMANDS.iter().any(|head| command.starts_with(head)),
                "{shell}: sudo ran {call}"
            );
            let asks = command.starts_with("timeout 300 systemctl ") || command == "true";
            assert!(
                asks || quiet.is_some(),
                "{shell}: a command of the wait can ask for the password: {call}"
            );
        }
    }
    if !root {
        let first = calls
            .iter()
            .position(|call| *call == "sudo true")
            .unwrap_or_else(|| panic!("{shell}: no sudo true in {calls:?}"));
        let quiet = calls
            .iter()
            .position(|call| *call == "sudo -n true")
            .unwrap_or_else(|| panic!("{shell}: no sudo -n true in {calls:?}"));
        let health = calls
            .iter()
            .position(|call| call.ends_with("tadoru health"))
            .unwrap_or_else(|| panic!("{shell}: no health in {calls:?}"));
        assert!(
            first < quiet && quiet < health,
            "{shell}: the check of the password comes before the wait: {calls:?}"
        );
    }
    if !root {
        for write in writes {
            assert!(
                calls.contains(&format!("sudo timeout 300 {write}").as_str()),
                "{shell}: {write} ran without sudo: {calls:?}"
            );
        }
        assert!(
            calls.contains(&"sudo -n timeout 10 env -i /usr/bin/tadoru health"),
            "{shell}: the health ran without sudo: {calls:?}"
        );
        assert!(
            calls.contains(&"sudo -n stat -L -c %d:%i /proc/4242/exe"),
            "{shell}: the file of the process was read without sudo: {calls:?}"
        );
    }
    assert!(
        !service_writes(run)
            .iter()
            .any(|call| call.contains(" stop") || call.contains(" kill")),
        "{shell}: the start stopped the service"
    );
    assert!(
        run.said("health: ok, revision 1, 0 of 0 blocklists serving, query log ready"),
        "{shell}: {:?}",
        run.stdout
    );
    assert!(
        run.said("served: the process 4242 runs /usr/bin/tadoru, tadoru 0.2.0"),
        "{shell}: {:?}",
        run.stdout
    );
    assert!(
        run.said("tadoru 0.2.0 runs, and it answers"),
        "{shell}: {:?}",
        run.stdout
    );
}

/// The fetch refused with `code`: two lines, the first with `what`, nothing installed, the
/// temporary directory gone, and the binary never run.
fn fetch_refused(machine: &Machine, args: &[&str], code: i32, what: &str) {
    each_shell(machine, args, |shell, run| {
        two_lines(shell, run, code, what);
        assert_installed_not(shell, run);
        assert!(!run.ran_the_binary(), "{shell}: {what}: the binary ran");
    });
}

/// The run passed every check. With `--check-only` or `--uninstall` it installed nothing, and
/// otherwise the install step ran once.
fn passes(machine: &Machine, args: &[&str]) {
    each_shell(machine, args, |shell, run| {
        assert_eq!(run.code, 0, "{shell}: stderr was {:?}", run.stderr);
        assert!(
            run.stdout.contains("every check passed"),
            "{shell}: {:?}",
            run.stdout
        );
        if args.contains(&"--check-only") || args.contains(&"--uninstall") {
            assert_installed_not(shell, run);
        } else {
            assert_installed(shell, run, machine.uid == 0);
        }
        if args.contains(&"--start") && !args.contains(&"--check-only") {
            assert_started(
                shell,
                run,
                &["systemctl enable tadoru", "systemctl restart tadoru"],
                machine.uid == 0,
            );
        }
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
            "existing install: none",
            "version: 0.2.0, the latest release",
            "SHA256SUMS: one line names tadoru-0.2.0-linux-amd64.tar.gz",
            "checksum: tadoru-0.2.0-linux-amd64.tar.gz matches SHA256SUMS",
            "signature: the release key signed SHA256SUMS",
            "archive: the four files of a release",
            &format!("binary: tadoru 0.2.0 ({COMMIT}) runs on this machine"),
            "every check passed. The installer of the archive runs as root next",
            "tadoru 0.2.0 is installed, and not started. Two commands start it:",
            "the first start writes the configuration into /etc/tadoru, and a one-time setup token that this command prints:",
        ] {
            assert!(
                run.said(step),
                "{shell}: no line for `{step}` in {:?}",
                run.stdout
            );
        }
        // The installer of the archive speaks, then the last block.
        assert!(
            run.stdout.contains(
                "installed by the fake installer\n\
                 tadoru-install: tadoru 0.2.0 is installed, and not started. Two commands start it:\n  \
                 sudo systemctl enable tadoru\n  sudo systemctl start tadoru\n\
                 tadoru-install: the first start writes the configuration into /etc/tadoru, and a one-time setup token that this command prints:\n  \
                 sudo cat /var/lib/tadoru/setup-token\n"
            ),
            "{shell}: {:?}",
            run.stdout
        );
        assert_installed(shell, run, false);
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
        assert!(
            run.stdout
                .contains("Take SHA256SUMS, SHA256SUMS.sig and the archive from DIR."),
            "{shell}"
        );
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
        &["--from", "@release", "--version", "0.2.0"],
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
        (
            &["--version", "01.2.3"],
            "--version 01.2.3 is not a version of a release",
        ),
        (
            &["--version", "v0.2.0"],
            "--version v0.2.0 is not a version of a release",
        ),
        (
            &["--version", "0.2"],
            "--version 0.2 is not a version of a release",
        ),
        (
            &["--version", "0.2.0+b"],
            "--version 0.2.0+b is not a version of a release",
        ),
        (
            &["--version", "0.2.0/../x"],
            "--version 0.2.0/../x is not a version of a release",
        ),
        (
            &["--version", "0.2.0\u{1b}[2J"],
            "--version (a text with characters that this script does not print) is not a version",
        ),
        (
            &["--from", "/no/such/dir", "--version", "0.2.0"],
            "--from /no/such/dir is not a directory",
        ),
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
    for tool in ["id", "df", "getconf", "getent", "stat", "env", "timeout"] {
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
        ("mktemp", "coreutils"),
        ("rm", "coreutils"),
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
        &["--from", "@release", "--version", "0.2.0"],
    );
    refused(
        &Machine::new().without("tar"),
        &["--from", "@release", "--version", "0.2.0"],
        1,
        "tar (tar)",
    );
    for tool in ["head", "wc"] {
        refused(
            &Machine::new().without(tool),
            &["--from", "@release", "--version", "0.2.0"],
            1,
            &format!("{tool} (coreutils)"),
        );
    }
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

/// The check of root looks for `sudo` and never runs it. The one call of `sudo` is the install
/// step, after the last check of the fetch, and root runs the installer with no `sudo`. Break:
/// call `sudo -v` in the check of root, or run the install step before the binary of the archive.
#[test]
fn sudo_runs_once_and_only_for_the_install_step() {
    each_shell(&Machine::new(), &[], |shell, run| {
        assert_eq!(run.calls_of("sudo").len(), 1, "{shell}: {:?}", run.calls);
        assert_installed(shell, run, false);
    });
    let mut root = Machine::new().without("sudo");
    root.uid = 0;
    each_shell(&root, &[], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert_installed(shell, run, true);
        // The last block names the commands without sudo.
        assert!(
            run.stdout
                .contains("\n  systemctl enable tadoru\n  systemctl start tadoru\n"),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(
            run.stdout
                .ends_with("that this command prints:\n  cat /var/lib/tadoru/setup-token\n"),
            "{shell}: {:?}",
            run.stdout
        );
    });
    // A root with sudo on the path uses none either.
    let mut root_with_sudo = Machine::new();
    root_with_sudo.uid = 0;
    each_shell(&root_with_sudo, &[], |shell, run| {
        assert_installed(shell, run, true);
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

/// The directory of the unit is walked like the other three, so a unit that another user can
/// replace is refused. Break: drop `walk_owners "${unit_file%/*}"`.
#[test]
fn the_directory_of_the_unit_belongs_to_root_alone() {
    for (uid, mode) in [(1000, "755"), (0, "775")] {
        let machine = Machine::new().path("/etc/systemd/system", uid, mode);
        refused(
            &machine,
            &[],
            1,
            &format!("the directory /etc/systemd/system belongs to uid {uid} and has mode {mode}"),
        );
    }
    passes(&Machine::new().path("/etc/systemd/system", 0, "755"), &[]);
}

/// The installer of the archive runs as root, so it sets its own `PATH` before it calls anything.
/// A fake `id` and a fake `useradd` come first on the `PATH` of the run. The script must run
/// neither, so it answers from the real `id` and refuses a user that is not root. Break: drop the
/// `PATH=` line, and the fake `id` answers 0 and leaves its mark.
#[test]
fn the_archive_installer_fixes_its_path_before_it_calls_a_tool() {
    let script = std::fs::read_to_string(installer_path()).expect("install.sh");
    let first = script
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .nth(1)
        .expect("a second command");
    assert_eq!(first, "PATH=/usr/sbin:/usr/bin:/sbin:/bin");

    let real_id = Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .or_else(|_| Command::new("/bin/id").arg("-u").output())
        .expect("the real id");
    if String::from_utf8_lossy(&real_id.stdout).trim() == "0" {
        // As root the script would install for real. The text check above holds the rule.
        return;
    }
    let dir = tempfile::tempdir().expect("a scratch directory");
    let bin = dir.path().join("bin");
    let marks = dir.path().join("marks");
    std::fs::create_dir(&bin).expect("bin");
    let guard = SPAWN.write().unwrap_or_else(PoisonError::into_inner);
    for name in ["id", "useradd"] {
        let file = bin.join(name);
        std::fs::write(
            &file,
            format!("#!/bin/sh\necho {name} >> '{}'\necho 0\n", marks.display()),
        )
        .expect("a shim");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755))
            .expect("the mode of a shim");
    }
    drop(guard);
    let mut path = bin.into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    let output = spawned(
        Command::new("/bin/sh")
            .arg(installer_path())
            .current_dir(dir.path())
            .env("PATH", path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .wait_with_output()
    .expect("the run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("run this as root"), "{stderr}");
    assert!(
        !marks.exists(),
        "a tool of the user ran: {:?}",
        std::fs::read_to_string(&marks)
    );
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
    // deadline, so a loop fails the test where it would hang it. The check of the room passes,
    // and the walk of TMPDIR then cannot enter it.
    for shell in shells().unwrap_or_default() {
        let machine = Machine::new();
        let run = machine.run_with(&shell, &[], Some("nope"), Duration::from_secs(60));
        two_lines(
            shell.name,
            &run,
            1,
            "this script cannot enter the temporary directory nope",
        );
        assert!(run.said("disk: enough room"), "{}", shell.name);
        assert!(run.calls_of("curl").is_empty(), "{}", shell.name);
    }
}

/// The address of one file of the fixture release.
fn download(version: &str, name: &str) -> String {
    format!("{RELEASES}/download/v{version}/{name}")
}

/// The addresses that curl asked for, in their order.
fn addresses(run: &Run) -> Vec<String> {
    run.calls_of("curl")
        .iter()
        .map(|call| call.rsplit(' ').next().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn the_latest_release_comes_from_its_redirect_and_sha256sums_comes_first() {
    each_shell(&Machine::new(), &[], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert_eq!(
            addresses(run),
            [
                format!("{RELEASES}/latest"),
                download("0.2.0", "SHA256SUMS"),
                download("0.2.0", "SHA256SUMS.sig"),
                download("0.2.0", "tadoru-0.2.0-linux-amd64.tar.gz"),
            ],
            "{shell}"
        );
        // The redirect is read for the address that it ends at.
        assert!(
            run.calls_of("curl")[0].contains(" -I -o /dev/null -w %{url_effective} "),
            "{shell}: {:?}",
            run.calls
        );
    });
    // With --version, no redirect is read.
    let pinned = Machine::new().with(|release| {
        release.version = "0.2.0-alpha.1";
        release.says = format!("tadoru 0.2.0-alpha.1 ({COMMIT})");
        release.latest = None;
    });
    each_shell(&pinned, &["--version", "0.2.0-alpha.1"], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert!(run.said("version: 0.2.0-alpha.1"), "{shell}");
        assert_eq!(
            addresses(run),
            [
                download("0.2.0-alpha.1", "SHA256SUMS"),
                download("0.2.0-alpha.1", "SHA256SUMS.sig"),
                download("0.2.0-alpha.1", "tadoru-0.2.0-alpha.1-linux-amd64.tar.gz"),
            ],
            "{shell}"
        );
    });
    // An arm64 machine takes the arm64 archive.
    let mut arm = Machine::new();
    arm.machine = "aarch64";
    each_shell(&arm, &[], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert!(
            run.said("checksum: tadoru-0.2.0-linux-arm64.tar.gz matches SHA256SUMS"),
            "{shell}"
        );
    });
}

#[test]
fn no_release_marked_latest_exits_3_and_asks_for_the_version() {
    for leads in [
        // No release is marked latest: GitHub leads to the list of releases.
        RELEASES.to_string(),
        // A tag that is not a version, and a tag with no `v`.
        format!("{RELEASES}/tag/v0.2"),
        format!("{RELEASES}/tag/0.2.0"),
        format!("{RELEASES}/tag/v0.2.0/"),
        format!("{RELEASES}/tag/v0.2.0?x=1"),
        // Another repository, and another host.
        "https://github.com/someone/tadoru/releases/tag/v0.2.0".to_string(),
        "https://example.com/bitcldr/tadoru/releases/tag/v0.2.0".to_string(),
    ] {
        let machine = Machine::new().with(|release| release.latest = Some(leads.clone()));
        fetch_refused(
            &machine,
            &[],
            3,
            &format!(
                "no release of bitcldr/tadoru is marked latest: its latest release leads to {leads}."
            ),
        );
        each_shell(&machine, &[], |shell, run| {
            assert!(
                run.errors()[1].contains("--version 0.2.0-alpha.1"),
                "{shell}"
            );
            assert_eq!(addresses(run), [format!("{RELEASES}/latest")], "{shell}");
        });
    }
    // An address with a control character is not printed.
    let escape = Machine::new()
        .with(|release| release.latest = Some(format!("{RELEASES}/tag/v0.2.0\u{1b}[2J")));
    fetch_refused(
        &escape,
        &[],
        3,
        "leads to (a text with characters that this script does not print).",
    );
    // The read of the redirect fails.
    let unread = Machine::new().with(|release| release.latest = None);
    fetch_refused(
        &unread,
        &[],
        3,
        &format!(
            "the download of {RELEASES}/latest failed: curl: (22) The requested URL returned error: 404"
        ),
    );
    each_shell(&unread, &[], |shell, run| {
        assert_eq!(
            run.errors()[1],
            "tadoru-install: no release may be marked latest yet, or the repository is not public: pass --version V, or --from DIR with the files of a release. This script reads no ~/.curlrc: give a proxy as https_proxy=... sh tadoru-install.sh.",
            "{shell}"
        );
    });
}

#[test]
fn a_release_without_sha256sums_or_without_the_archive_is_a_failed_download() {
    let no_sums = Machine::new().with(|release| release.sums_fetch = Fetch::Missing);
    fetch_refused(
        &no_sums,
        &[],
        3,
        &format!(
            "the download of {} failed: curl: (22)",
            download("0.2.0", "SHA256SUMS")
        ),
    );
    each_shell(&no_sums, &[], |shell, run| {
        assert_eq!(
            addresses(run).len(),
            2,
            "{shell}: the archive is never asked for"
        );
        assert_eq!(
            run.errors()[1],
            "tadoru-install: check the network, and that the release exists, then run this again. This script reads no ~/.curlrc: give a proxy as https_proxy=... sh tadoru-install.sh.",
            "{shell}"
        );
    });
    // An error line of curl with an escape of the terminal is not printed.
    let odd = Machine::new().with(|release| release.sums_fetch = Fetch::FailsOddly);
    fetch_refused(
        &odd,
        &[],
        3,
        &format!(
            "the download of {} failed: (a text with characters that this script does not print)",
            download("0.2.0", "SHA256SUMS")
        ),
    );
    let no_archive = Machine::new().with(|release| release.archive_fetch = Fetch::Missing);
    fetch_refused(
        &no_archive,
        &[],
        3,
        &format!(
            "the download of {} failed: curl: (22)",
            download("0.2.0", "tadoru-0.2.0-linux-amd64.tar.gz")
        ),
    );
}

#[test]
fn a_download_cut_short_is_refused_before_anything_is_unpacked() {
    // curl knows that the transfer closed: a failed download.
    let cut = Machine::new().with(|release| release.archive_fetch = Fetch::CutShort);
    fetch_refused(&cut, &[], 3, "failed: curl: (18) transfer closed");
    // Something in the way says nothing: the checksum catches it.
    let half = Machine::new().with(|release| release.archive_fetch = Fetch::HalfQuietly);
    fetch_refused(
        &half,
        &[],
        4,
        "the SHA-256 of tadoru-0.2.0-linux-amd64.tar.gz is ",
    );
    for machine in [&cut, &half] {
        each_shell(machine, &[], |shell, run| {
            assert!(run.calls_of("tar").is_empty(), "{shell}: {:?}", run.calls);
        });
    }
}

#[test]
fn the_checksum_of_the_archive_must_match_its_line() {
    let wrong = Machine::new().with(|release| {
        release.sums = Some(format!("{}  {{archive}}\n", "d".repeat(64)));
    });
    each_shell(&wrong, &[], |shell, run| {
        two_lines(
            shell,
            run,
            4,
            "the SHA-256 of tadoru-0.2.0-linux-amd64.tar.gz is ",
        );
        assert!(
            run.errors()[0].ends_with(&format!("and SHA256SUMS says {}.", "d".repeat(64))),
            "{shell}: {:?}",
            run.errors()
        );
        assert!(
            run.errors()[1].contains("Nothing was installed. Run the line again."),
            "{shell}"
        );
        assert!(run.calls_of("tar").is_empty(), "{shell}");
        assert_installed_not(shell, run);
    });
    // The control: the real sum on the same one line passes.
    passes(
        &Machine::new().with(|release| release.sums = Some("{sum}  {archive}\n".to_string())),
        &[],
    );
}

#[test]
fn sha256sums_must_name_the_archive_on_exactly_one_line_of_its_form() {
    // No line names the archive of this machine: no build for it, exit 1, and no download of it.
    let only_arm = Machine::new().with(|release| {
        release.sums = Some(format!(
            "{}  tadoru-0.2.0-linux-arm64.tar.gz\n",
            "b".repeat(64)
        ));
    });
    fetch_refused(
        &only_arm,
        &[],
        1,
        "this release has no build for linux-amd64: SHA256SUMS of v0.2.0 names no tadoru-0.2.0-linux-amd64.tar.gz.",
    );
    each_shell(&only_arm, &[], |shell, run| {
        assert_eq!(
            addresses(run).len(),
            3,
            "{shell}: the archive is never asked for"
        );
    });
    let mut arm = Machine::new().with(|release| {
        release.sums = Some(format!(
            "{}  tadoru-0.2.0-linux-amd64.tar.gz\n",
            "b".repeat(64)
        ))
    });
    arm.machine = "aarch64";
    fetch_refused(&arm, &[], 1, "this release has no build for linux-arm64");
    // Two lines name it, the same line or two sums.
    for text in [
        "{sum}  {archive}\n{sum}  {archive}\n".to_string(),
        format!("{{sum}}  {{archive}}\n{}  {{archive}}\n", "d".repeat(64)),
    ] {
        let twice = Machine::new().with(|release| release.sums = Some(text.clone()));
        fetch_refused(
            &twice,
            &[],
            4,
            "SHA256SUMS names tadoru-0.2.0-linux-amd64.tar.gz on 2 lines.",
        );
    }
    // A line of another form refuses the list, wherever it is and whatever it names.
    for (text, line) in [
        ("{SUM}  {archive}\n", 1),
        ("{sum} *{archive}\n", 1),
        ("{sum}  {archive}\r\n", 1),
        ("{sum}\t{archive}\n", 1),
        ("{sum}  \n", 1),
        ("{sum}  {archive}\n\n", 2),
        ("{sum}  {archive}\nnot a line\n", 2),
        ("{sum}  {archive}\n0{sum}  other\n", 2),
        ("{sum}  {archive}\n{short}  other\n", 2),
        (" {sum}  {archive}\n", 1),
    ] {
        // `{SUM}` is a sum in capitals, and `{short}` a sum of 63 digits.
        let machine = Machine::new().with(|release| {
            release.sums = Some(
                text.replace("{SUM}", &"E".repeat(64))
                    .replace("{short}", &"e".repeat(63)),
            );
        });
        fetch_refused(
            &machine,
            &[],
            4,
            &format!(
                "line {line} of SHA256SUMS is not 64 lower-case hex digits, two spaces and a name."
            ),
        );
    }
    // A name that starts or ends the name of the archive is another name, and the last line
    // needs no line end.
    passes(
        &Machine::new().with(|release| {
            release.sums = Some(format!(
                "{a}  {{archive}}.sig\n{a}  x{{archive}}\n{a}  {{archive}} \n{a}  tadoru-0.2.0-linux-amd64.tar\n{{sum}}  {{archive}}",
                a = "a".repeat(64)
            ));
        }),
        &[],
    );
}

#[test]
fn the_archive_holds_the_four_files_of_a_release_and_nothing_else() {
    use Entry::{Dir, File, HardLink, Link};
    let cases: Vec<(Vec<Entry>, &str)> = vec![
        // A link in place of the binary.
        (
            vec![
                File("LICENSE"),
                File("install.sh"),
                Link("tadoru", "/bin/sh"),
                File("tadoru.service"),
            ],
            "holds an entry that is not a regular file",
        ),
        // A hard link in place of the unit.
        (
            vec![
                File("LICENSE"),
                File("install.sh"),
                File("tadoru"),
                HardLink("tadoru.service", "LICENSE"),
            ],
            "holds an entry that is not a regular file",
        ),
        // A directory with a name of the release.
        (
            vec![
                File("LICENSE"),
                File("install.sh"),
                File("tadoru"),
                Dir("tadoru.service"),
            ],
            "does not hold exactly",
        ),
        // A fifth name, a fifth directory, and one missing.
        (
            vec![
                File("LICENSE"),
                File("install.sh"),
                File("tadoru"),
                File("tadoru.service"),
                File("extra"),
            ],
            "does not hold exactly",
        ),
        (
            vec![
                File("LICENSE"),
                File("install.sh"),
                File("tadoru"),
                File("tadoru.service"),
                Dir("share"),
            ],
            "does not hold exactly",
        ),
        (
            vec![File("LICENSE"), File("tadoru"), File("tadoru.service")],
            "does not hold exactly",
        ),
        // A path part, and another order.
        (
            vec![
                File("LICENSE"),
                File("install.sh"),
                File("./tadoru"),
                File("tadoru.service"),
            ],
            "does not hold exactly",
        ),
        (
            vec![
                File("LICENSE"),
                File("install.sh"),
                File("bin/tadoru"),
                File("tadoru.service"),
            ],
            "does not hold exactly",
        ),
        (
            vec![
                File("tadoru"),
                File("LICENSE"),
                File("install.sh"),
                File("tadoru.service"),
            ],
            "does not hold exactly",
        ),
    ];
    for (entries, what) in cases {
        let machine = Machine::new().with(|release| release.entries = entries.clone());
        fetch_refused(
            &machine,
            &[],
            4,
            &format!("tadoru-0.2.0-linux-amd64.tar.gz {what}"),
        );
        each_shell(&machine, &[], |shell, run| {
            // The checksum passed, and nothing was unpacked.
            assert!(
                run.said("checksum: tadoru-0.2.0-linux-amd64.tar.gz matches SHA256SUMS"),
                "{shell}"
            );
            assert!(
                !run.calls_of("tar")
                    .iter()
                    .any(|call| call.starts_with("tar -x")),
                "{shell}: {:?}",
                run.calls
            );
        });
    }
    // Each file has the mode of its file in a release. Break: drop the check of the mode.
    for (name, mode, at, shown) in [
        ("tadoru", 0o644, 3, "-rwxr-xr-x"),
        ("tadoru", 0o4755, 3, "-rwxr-xr-x"),
        ("tadoru", 0o775, 3, "-rwxr-xr-x"),
        ("install.sh", 0o700, 2, "-rwxr-xr-x"),
        ("LICENSE", 0o755, 1, "-rw-r--r--"),
        ("tadoru.service", 0o664, 4, "-rw-r--r--"),
    ] {
        let machine = Machine::new().with(|release| release.modes = vec![(name, mode)]);
        fetch_refused(
            &machine,
            &[],
            4,
            &format!(
                "entry {at} of tadoru-0.2.0-linux-amd64.tar.gz has another mode than its file in a release, {shown}."
            ),
        );
        each_shell(&machine, &[], |shell, run| {
            assert!(
                !run.calls_of("tar")
                    .iter()
                    .any(|call| call.starts_with("tar -x")),
                "{shell}: {name} {mode:o}: {:?}",
                run.calls
            );
        });
    }
    // A file that is not a gzip archive.
    let broken = Machine::new();
    for shell in shells().unwrap_or_default() {
        let rig = broken.rig();
        let archive = rig.release.join(&rig.archive);
        std::fs::write(&archive, "not an archive\n").unwrap();
        let sum = hex(&Sha256::digest(b"not an archive\n"));
        std::fs::write(
            rig.release.join("SHA256SUMS"),
            format!("{sum}  {}\n", rig.archive),
        )
        .unwrap();
        rig.sign();
        let run = rig.run(
            &shell,
            &["--from", "@release", "--version", "0.2.0"],
            None,
            Duration::from_secs(120),
        );
        two_lines(
            shell.name,
            &run,
            4,
            "tar cannot list tadoru-0.2.0-linux-amd64.tar.gz.",
        );
        assert_installed_not(shell.name, &run);
    }
}

#[test]
fn the_binary_must_print_the_version_line_of_the_release() {
    for says in [
        "tadoru 0.1.9 (0123456789abcdef0123456789abcdef01234567)".to_string(),
        "tadoru 0.2.0".to_string(),
        "tadoru 0.2.0 ()".to_string(),
        "tadoru 0.2.0 (abc123)".to_string(),
        format!("tadoru 0.2.0 ({COMMIT}0)"),
        format!("tadoru 0.2.0 ({})", COMMIT.to_uppercase()),
        format!("tadoru 0.2.0 ({COMMIT}) "),
        format!("tadoru 0.2.0-alpha.1 ({COMMIT})"),
        format!("other 0.2.0 ({COMMIT})"),
    ] {
        let machine = Machine::new().with(|release| release.says = says.clone());
        each_shell(&machine, &[], |shell, run| {
            two_lines(
                shell,
                run,
                4,
                &format!(
                    "the binary of tadoru-0.2.0-linux-amd64.tar.gz prints \"{says}\" and exits 0, and the release is tadoru 0.2.0 with its commit."
                ),
            );
            assert!(run.ran_the_binary(), "{shell}");
            assert_installed_not(shell, run);
        });
    }
    // A line with an escape of the terminal is not printed.
    let escape =
        Machine::new().with(|release| release.says = "tadoru 0.2.0 (\u{1b}[2J)".to_string());
    each_shell(&escape, &[], |shell, run| {
        two_lines(
            shell,
            run,
            4,
            "prints \"(a text with characters that this script does not print)\" and exits 0",
        );
    });
    // A binary that a signal stops does not run on this machine. Break: drop the check of a
    // code above 128, and the refusal of the version line speaks.
    let dies = Machine::new().with(|release| release.dies_on = Some("SEGV"));
    each_shell(&dies, &[], |shell, run| {
        two_lines(
            shell,
            run,
            1,
            "the binary of tadoru-0.2.0-linux-amd64.tar.gz does not run on this machine: it stopped on signal 11.",
        );
        assert!(
            run.errors()[1].contains("build the server from a checkout"),
            "{shell}"
        );
        assert!(run.ran_the_binary(), "{shell}");
        assert_installed_not(shell, run);
    });
    // The right line, from a binary that fails.
    let failing = Machine::new().with(|release| release.exit = 3);
    each_shell(&failing, &[], |shell, run| {
        two_lines(
            shell,
            run,
            4,
            "and exits 3, and the release is tadoru 0.2.0",
        );
    });
    // A short commit passes, as a build of a checkout names it.
    passes(
        &Machine::new().with(|release| release.says = "tadoru 0.2.0 (0123abc)".to_string()),
        &[],
    );
}

#[test]
fn a_temporary_directory_that_runs_no_program_names_tmpdir() {
    // A shell that cannot run the binary exits 126, and a fake says so. A binary of the archive
    // without the right to run is a refusal of the form of the archive, before it runs.
    let exits_126 = Machine::new().with(|release| release.exit = 126);
    {
        let machine = &exits_126;
        for shell in shells().unwrap_or_default() {
            let rig = machine.rig();
            let run = rig.run(&shell, &[], None, Duration::from_secs(120));
            two_lines(
                shell.name,
                &run,
                1,
                &format!(
                    "the binary of tadoru-0.2.0-linux-amd64.tar.gz cannot run from the temporary directory {} (exit 126)",
                    rig.tmp.display()
                ),
            );
            assert!(
                run.errors()[1].contains("set TMPDIR to a directory that runs programs, such as TMPDIR=\"$HOME/.cache\" sh tadoru-install.sh"),
                "{}: {:?}",
                shell.name,
                run.errors()
            );
            assert_installed_not(shell.name, &run);
        }
    }
}

#[test]
fn the_temporary_directory_goes_on_every_way_out() {
    // Each run of `fetch_refused` and `passes` holds that the directory is gone after a refusal
    // and after a pass. A signal goes through the trap too.
    for (fetch, code) in [
        (Fetch::HangsUp, 129),
        (Fetch::Interrupts, 130),
        (Fetch::BreaksPipe, 141),
        (Fetch::Terminates, 143),
    ] {
        let signalled = Machine::new().with(|release| release.sums_fetch = fetch);
        each_shell(&signalled, &[], |shell, run| {
            assert_eq!(run.code, code, "{shell}: {:?}", run.stderr);
            assert_eq!(run.calls_of("mktemp").len(), 1, "{shell}: {:?}", run.calls);
            assert_eq!(run.calls_of("rm").len(), 1, "{shell}: {:?}", run.calls);
            assert_installed_not(shell, run);
            assert!(!run.ran_the_binary(), "{shell}");
        });
    }
    // The control: without the trap the directory would stay, so the run made one.
    each_shell(&Machine::new(), &[], |shell, run| {
        assert_eq!(
            run.calls_of("mktemp").len(),
            2,
            "{shell}: the work and the unpack"
        );
        assert!(run.calls_of("rm")[0].starts_with("rm -rf -- "), "{shell}");
    });
}

#[test]
fn from_takes_the_files_of_a_directory_and_fetches_nothing() {
    let without_curl = Machine::new().without("curl");
    each_shell(
        &without_curl,
        &["--from", "@release", "--version", "0.2.0"],
        |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
            assert!(run.said("version: 0.2.0"), "{shell}");
            assert!(run.ran_the_binary(), "{shell}");
            assert_installed(shell, run, false);
        },
    );
    // A directory whose path holds a backslash: `sha256sum FILE` would start its line with one.
    for shell in shells().unwrap_or_default() {
        let rig = Machine::new().rig();
        let odd = rig.release.with_file_name("back\\slash");
        std::os::unix::fs::symlink(&rig.release, &odd).unwrap();
        let odd = odd.display().to_string();
        let run = rig.run(
            &shell,
            &["--from", &odd, "--version", "0.2.0"],
            None,
            Duration::from_secs(120),
        );
        assert_eq!(run.code, 0, "{}: {:?}", shell.name, run.stderr);
    }
    // A relative path with a `:`, for --from and for TMPDIR: tar would read it as the archive of
    // another host. Break: keep the path as it was given.
    for shell in shells().unwrap_or_default() {
        let rig = Machine::new().rig();
        std::os::unix::fs::symlink(&rig.release, rig.work.join("rel:ease")).unwrap();
        let run = rig.run(
            &shell,
            &["--from", "rel:ease", "--version", "0.2.0"],
            None,
            Duration::from_secs(120),
        );
        assert_eq!(run.code, 0, "{}: --from: {:?}", shell.name, run.stderr);
        std::fs::create_dir(rig.work.join("t:mp")).unwrap();
        let run = rig.run(&shell, &[], Some("t:mp"), Duration::from_secs(120));
        assert_eq!(run.code, 0, "{}: TMPDIR: {:?}", shell.name, run.stderr);
        let left = std::fs::read_dir(rig.work.join("t:mp")).unwrap().count();
        assert_eq!(left, 0, "{}: the run left its directory", shell.name);
    }
    // The checks of the fetch hold for the files of the directory too.
    let wrong = Machine::new().with(|release| {
        release.sums = Some(format!("{}  {{archive}}\n", "d".repeat(64)));
    });
    fetch_refused(
        &wrong,
        &["--from", "@release", "--version", "0.2.0"],
        4,
        "the SHA-256 of tadoru-0.2.0-linux-amd64.tar.gz is ",
    );
    // A version that the directory has no archive of, and a directory with no list.
    for shell in shells().unwrap_or_default() {
        let rig = Machine::new().rig();
        let other = rig.run(
            &shell,
            &["--from", "@release", "--version", "0.2.1"],
            None,
            Duration::from_secs(120),
        );
        two_lines(
            shell.name,
            &other,
            1,
            "this release has no build for linux-amd64",
        );
        std::fs::write(
            rig.release.join("SHA256SUMS"),
            format!("{}  tadoru-0.2.1-linux-amd64.tar.gz\n", rig.sum),
        )
        .unwrap();
        rig.sign();
        let absent = rig.run(
            &shell,
            &["--from", "@release", "--version", "0.2.1"],
            None,
            Duration::from_secs(120),
        );
        two_lines(
            shell.name,
            &absent,
            3,
            &format!(
                "the directory {} has no file tadoru-0.2.1-linux-amd64.tar.gz.",
                rig.release.display()
            ),
        );
        std::fs::remove_file(rig.release.join("SHA256SUMS")).unwrap();
        let no_list = rig.run(
            &shell,
            &["--from", "@release", "--version", "0.2.0"],
            None,
            Duration::from_secs(120),
        );
        two_lines(
            shell.name,
            &no_list,
            3,
            &format!(
                "the directory {} has no file SHA256SUMS.",
                rig.release.display()
            ),
        );
        for run in [&other, &absent, &no_list] {
            assert!(run.calls_of("curl").is_empty(), "{}", shell.name);
            assert_installed_not(shell.name, run);
        }
    }
}

/// Adds a directory to the table of `stat`.
fn add_stat(rig: &Rig, path: &Path, uid: u32, mode: &str) {
    add_stat_of(rig, path, "directory", uid, mode);
}

/// Adds a path of another type to the table of `stat`.
fn add_stat_of(rig: &Rig, path: &Path, kind: &str, uid: u32, mode: &str) {
    remove_stat(rig, path);
    let table = rig.log.with_file_name("stat.table");
    let mut text = std::fs::read_to_string(&table).expect("the stat table");
    writeln!(text, "{}|{kind}|{uid}|{mode}", path.display()).unwrap();
    std::fs::write(&table, text).expect("the stat table");
}

/// Takes a directory out of the table of `stat`, so `stat` cannot read it.
fn remove_stat(rig: &Rig, path: &Path) {
    let table = rig.log.with_file_name("stat.table");
    let text = std::fs::read_to_string(&table).expect("the stat table");
    let prefix = format!("{}|", path.display());
    let kept: String = text
        .lines()
        .filter(|line| !line.starts_with(&prefix))
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&table, kept).expect("the stat table");
}

/// A shim of `name` with `body`, written while no other test forks.
fn write_shim(rig: &Rig, name: &str, body: &str) {
    let _guard = SPAWN.write().unwrap_or_else(PoisonError::into_inner);
    let file = rig.bin.join(name);
    std::fs::write(
        &file,
        format!(
            "#!/bin/sh\necho \"{name} $*\" >> '{}'\n{body}",
            rig.log.display()
        ),
    )
    .expect("a shim");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755))
        .expect("the mode of a shim");
}

#[test]
fn from_reads_only_the_copies_of_its_files() {
    // A shim of `tar` swaps both files of the directory after the hash was read, as another user
    // who can write the directory would. The install takes what the hash read. Break: read the
    // files in place, and tar lists the swapped archive.
    for shell in shells().unwrap_or_default() {
        let rig = Machine::new().rig();
        let archive = rig.release.join(&rig.archive);
        let sums = rig.release.join("SHA256SUMS");
        {
            let _guard = SPAWN.write().unwrap_or_else(PoisonError::into_inner);
            let file = rig.bin.join("tar");
            let body = format!(
                "#!/bin/sh\necho \"tar $*\" >> '{log}'\n\
                 if [ ! -e '{done}' ]; then : > '{done}'; echo swapped > '{archive}'; echo swapped > '{sums}'; fi\n\
                 exec '{real}' \"$@\"\n",
                log = rig.log.display(),
                done = rig.tmp.with_file_name("swapped").display(),
                archive = archive.display(),
                sums = sums.display(),
                real = real("tar"),
            );
            std::fs::write(&file, body).expect("a shim");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755))
                .expect("the mode of a shim");
        }
        let run = rig.run(
            &shell,
            &["--from", "@release", "--version", "0.2.0"],
            None,
            Duration::from_secs(120),
        );
        assert_eq!(
            std::fs::read_to_string(&archive).unwrap(),
            "swapped\n",
            "{}: the shim swapped the archive",
            shell.name
        );
        assert_eq!(run.code, 0, "{}: {:?}", shell.name, run.stderr);
        // Each copy stops one byte past its bound, so a file such as /dev/zero cannot fill the disk.
        // Break: drop the bound of `head`.
        assert_eq!(
            run.calls_of("head"),
            [
                format!("head -c 1048577 -- {}/SHA256SUMS", rig.release.display()),
                format!("head -c 65 -- {}/SHA256SUMS.sig", rig.release.display()),
                format!(
                    "head -c 536870913 -- {}/{}",
                    rig.release.display(),
                    rig.archive
                ),
            ],
            "{}",
            shell.name
        );
        assert!(run.ran_the_binary(), "{}", shell.name);
        assert_installed(shell.name, &run, false);
        for call in run.calls_of("tar") {
            assert!(
                !call.contains(&archive.display().to_string()),
                "{}: tar read the archive in place: {call}",
                shell.name
            );
        }
    }
}

#[test]
fn a_from_directory_that_others_can_write_is_a_warning() {
    // Break: drop the warning, and no line says it.
    for mode in ["775", "757", "777", "1777", "770", "702", "722"] {
        for shell in shells().unwrap_or_default() {
            let rig = Machine::new().rig();
            add_stat(&rig, &rig.release, 1000, mode);
            let run = rig.run(
                &shell,
                &["--from", "@release", "--version", "0.2.0"],
                None,
                Duration::from_secs(120),
            );
            assert_eq!(run.code, 0, "{}: mode {mode}: {:?}", shell.name, run.stderr);
            let warnings: Vec<_> = run
                .errors()
                .into_iter()
                .filter(|line| line.contains("warning"))
                .collect();
            assert_eq!(
                warnings.len(),
                2,
                "{}: mode {mode}: {warnings:?}",
                shell.name
            );
            assert!(
                warnings[0].contains(&format!(
                    "the directory {} of --from belongs to uid 1000 and has mode {mode}",
                    rig.release.display()
                )),
                "{}: {warnings:?}",
                shell.name
            );
            assert!(
                warnings[1].contains("Keep them in a directory that only you can write"),
                "{}: {warnings:?}",
                shell.name
            );
        }
    }
    for mode in ["700", "755", "750", "705", "711"] {
        for shell in shells().unwrap_or_default() {
            let rig = Machine::new().rig();
            add_stat(&rig, &rig.release, 1000, mode);
            let run = rig.run(
                &shell,
                &["--from", "@release", "--version", "0.2.0"],
                None,
                Duration::from_secs(120),
            );
            assert_eq!(run.stderr, "", "{}: mode {mode} is no warning", shell.name);
        }
    }
}

#[test]
fn a_temporary_directory_that_another_user_can_rename_in_is_refused() {
    // (the owner and the mode of TMPDIR, of its parent, and whether the run passes)
    type Owned = (u32, &'static str);
    let cases: [(Owned, Owned, bool); 11] = [
        ((1000, "700"), (0, "755"), true),
        ((0, "755"), (0, "755"), true),
        // Another uid owns TMPDIR, or a directory above it. Break: skip the owner.
        ((1001, "700"), (0, "755"), false),
        ((1001, "1777"), (0, "755"), false),
        ((1000, "700"), (1001, "755"), false),
        // The group or others can write, with no sticky bit. Break: skip the mode.
        ((0, "777"), (0, "755"), false),
        ((1000, "770"), (0, "755"), false),
        ((1000, "700"), (0, "775"), false),
        // The sticky bit, as /tmp has it. Break: refuse the sticky bit.
        ((0, "1777"), (0, "755"), true),
        ((1000, "1770"), (0, "1777"), true),
        ((0, "1777"), (0, "777"), false),
    ];
    for ((uid, mode), (parent_uid, parent_mode), passes) in cases {
        for shell in shells().unwrap_or_default() {
            let rig = Machine::new().rig();
            let parent = rig.tmp.parent().unwrap().to_path_buf();
            add_stat(&rig, &rig.tmp, uid, mode);
            add_stat(&rig, &parent, parent_uid, parent_mode);
            let run = rig.run(&shell, &[], None, Duration::from_secs(120));
            let what = format!("{shell:?}", shell = shell.name);
            if passes {
                assert_eq!(
                    run.code, 0,
                    "{what}: {uid} {mode} / {parent_uid} {parent_mode}: {:?}",
                    run.stderr
                );
                continue;
            }
            let (bad, bad_uid, bad_mode) = if matches!((uid, mode), (1001, _) | (_, "777" | "770"))
            {
                (rig.tmp.clone(), uid, mode)
            } else {
                (parent, parent_uid, parent_mode)
            };
            assert_eq!(run.code, 1, "{what}: {uid} {mode}: {:?}", run.stderr);
            let first = format!("the directory {} ", bad.display());
            assert!(
                run.errors()[0].contains(&first),
                "{what}: {:?} for {bad_uid} {bad_mode}",
                run.errors()
            );
            assert_eq!(run.errors().len(), 2, "{what}: {:?}", run.errors());
            assert!(
                run.errors()[1].contains("set TMPDIR") || run.errors()[1].contains("Set TMPDIR")
            );
            assert!(run.calls_of("mktemp").is_empty(), "{what}: nothing is made");
            assert_installed_not(shell.name, &run);
        }
    }
}

#[test]
fn the_work_directory_must_be_the_users_with_mode_0700() {
    // Break: skip the check, and the run goes on in a directory that another user made.
    for (uid, mode) in [
        (1001u32, "700"),
        (0, "700"),
        (1000, "755"),
        (1000, "1700"),
        (1000, "770"),
    ] {
        for shell in shells().unwrap_or_default() {
            let rig = Machine::new().rig();
            std::fs::write(
                rig.log.with_file_name("work.stat"),
                format!("{uid}|{mode}\n"),
            )
            .unwrap();
            let run = rig.run(&shell, &[], None, Duration::from_secs(120));
            assert_eq!(
                run.code, 1,
                "{}: {uid} {mode}: {:?}",
                shell.name, run.stderr
            );
            assert!(
                run.errors()[0].contains(&format!(
                    "the temporary directory {}/tadoru-install.",
                    rig.tmp.display()
                )) && run.errors()[0]
                    .contains(&format!("belongs to uid {uid} and has mode {mode}")),
                "{}: {:?}",
                shell.name,
                run.errors()
            );
            assert!(
                run.leftover.is_empty(),
                "{}: {:?}",
                shell.name,
                run.leftover
            );
            assert_installed_not(shell.name, &run);
        }
    }
}

/// A run of `--from` with the options of a test, under each shell.
fn from_run(rig: &Rig, shell: &Shell, tmpdir: Option<&str>) -> Run {
    rig.run(
        shell,
        &["--from", "@release", "--version", "0.2.0"],
        tmpdir,
        Duration::from_secs(120),
    )
}

#[test]
fn a_temporary_directory_that_is_a_link_is_used_by_its_physical_path() {
    // The walk reads the physical path, so mktemp, the copies and the install step must use it too.
    // Break: keep the path as it was given, and mktemp gets the link.
    for shell in shells().unwrap_or_default() {
        let rig = Machine::new().rig();
        let link = rig.work.join("tlink");
        std::os::unix::fs::symlink(&rig.tmp, &link).unwrap();
        let run = from_run(&rig, &shell, Some(&link.display().to_string()));
        assert_eq!(run.code, 0, "{}: {:?}", shell.name, run.stderr);
        let made = run.calls_of("mktemp");
        assert!(
            made.iter()
                .all(|call| call.contains(&format!("{}/tadoru-install.", rig.tmp.display()))),
            "{}: {made:?}",
            shell.name
        );
    }
}

#[test]
fn a_temporary_directory_that_cannot_be_read_or_entered_refuses_the_run() {
    // Break: skip the directory that cannot be read, or the one that cannot be entered.
    for shell in shells().unwrap_or_default() {
        let rig = Machine::new().rig();
        let absent = rig.work.join("absent");
        let run = from_run(&rig, &shell, Some(&absent.display().to_string()));
        two_lines(
            shell.name,
            &run,
            1,
            &format!(
                "this script cannot enter the temporary directory {}",
                absent.display()
            ),
        );
        assert!(run.calls_of("mktemp").is_empty(), "{}", shell.name);
        let rig = Machine::new().rig();
        let above = rig.tmp.parent().unwrap().parent().unwrap().to_path_buf();
        remove_stat(&rig, &above);
        let run = from_run(&rig, &shell, None);
        two_lines(
            shell.name,
            &run,
            1,
            &format!("stat cannot read the directory {}", above.display()),
        );
        assert!(run.calls_of("mktemp").is_empty(), "{}", shell.name);
    }
}

#[test]
fn a_part_of_the_walk_that_is_not_a_directory_is_refused() {
    // `stat` says a link for TMPDIR, or for a directory above it. Break: read with `stat -L`, or
    // skip the check of the type.
    for shell in shells().unwrap_or_default() {
        for above in [false, true] {
            let rig = Machine::new().rig();
            let path = if above {
                rig.tmp.parent().unwrap().to_path_buf()
            } else {
                rig.tmp.clone()
            };
            add_stat_of(&rig, &path, "symbolic link", 0, "777");
            let run = from_run(&rig, &shell, None);
            two_lines(
                shell.name,
                &run,
                1,
                &format!("{} is a symbolic link, not a directory", path.display()),
            );
            assert!(run.calls_of("mktemp").is_empty(), "{}", shell.name);
            assert!(
                run.calls_of("stat")
                    .iter()
                    .all(|call| *call != format!("stat -L -c %F|%u|%a {}", path.display())),
                "{}: {:?}",
                shell.name,
                run.calls_of("stat")
            );
        }
    }
}

#[test]
fn a_work_directory_that_is_not_a_plain_directory_below_tmpdir_is_refused() {
    // Break: skip the check of the type, of the link, or of the parent.
    for shell in shells().unwrap_or_default() {
        let rig = Machine::new().rig();
        std::fs::write(
            rig.log.with_file_name("work.stat"),
            "1000|700|regular file\n",
        )
        .unwrap();
        let run = from_run(&rig, &shell, None);
        two_lines(
            shell.name,
            &run,
            1,
            "is a regular file that belongs to uid 1000",
        );

        let rig = Machine::new().rig();
        let elsewhere = rig.work.join("elsewhere");
        write_shim(
            &rig,
            "mktemp",
            &format!(
                "for last; do :; done\nname=${{last%XXXXXXXX}}AAAAAAAA\n'{1}' -p '{0}'\n'{2}' -s '{0}' \"$name\"\necho \"$name\"\n",
                elsewhere.display(),
                real("mkdir"),
                real("ln")
            ),
        );
        let run = from_run(&rig, &shell, None);
        two_lines(shell.name, &run, 1, "is a link");

        let rig = Machine::new().rig();
        write_shim(
            &rig,
            "mktemp",
            &format!(
                "for last; do :; done\ndir=${{last%/*}}/inner/tadoru-install.AAAAAAAA\n'{0}' -p \"$dir\"\n'{1}' 700 \"$dir\"\necho \"$dir\"\n",
                real("mkdir"),
                real("chmod")
            ),
        );
        let run = from_run(&rig, &shell, None);
        two_lines(shell.name, &run, 1, "is not directly below");
    }
}

#[test]
fn a_from_directory_of_another_user_warns_whatever_its_mode() {
    // Break: warn for the mode alone.
    for (uid, warns) in [(1001u32, true), (0, false), (1000, false)] {
        for shell in shells().unwrap_or_default() {
            let rig = Machine::new().rig();
            add_stat(&rig, &rig.release, uid, "755");
            let run = from_run(&rig, &shell, None);
            assert_eq!(run.code, 0, "{}: {:?}", shell.name, run.stderr);
            assert_eq!(
                run.stderr.contains("belongs to uid"),
                warns,
                "{}: uid {uid}: {:?}",
                shell.name,
                run.stderr
            );
        }
    }
}

#[test]
fn from_copies_only_a_regular_file_of_a_bounded_size() {
    // Break: drop the bound of head, the check of the size, or the check of the type.
    for shell in shells().unwrap_or_default() {
        type Change<'a> = &'a dyn Fn(&Path);
        let cases: [(&str, Change, i32, &str); 3] = [
            (
                "a list of 1 MiB and 1 byte",
                &|release| {
                    std::fs::write(release.join("SHA256SUMS"), vec![b'a'; 1_048_577]).unwrap();
                },
                3,
                "SHA256SUMS cannot be copied",
            ),
            (
                "an empty archive",
                &|release| {
                    let name = std::fs::read_dir(release)
                        .unwrap()
                        .map(|entry| entry.unwrap().path())
                        .find(|path| path.extension().is_some_and(|ext| ext == "gz"))
                        .unwrap();
                    std::fs::write(name, "").unwrap();
                },
                3,
                "cannot be copied",
            ),
            (
                "an archive that is a link to /dev/zero",
                &|release| {
                    let name = std::fs::read_dir(release)
                        .unwrap()
                        .map(|entry| entry.unwrap().path())
                        .find(|path| path.extension().is_some_and(|ext| ext == "gz"))
                        .unwrap();
                    std::fs::remove_file(&name).unwrap();
                    std::os::unix::fs::symlink("/dev/zero", name).unwrap();
                },
                3,
                "has no file",
            ),
        ];
        for (what, change, code, text) in cases {
            let rig = Machine::new().rig();
            change(&rig.release);
            let run = from_run(&rig, &shell, None);
            assert_eq!(run.code, code, "{}: {what}: {:?}", shell.name, run.stderr);
            assert!(
                run.errors()[0].contains(text),
                "{}: {what}: {:?}",
                shell.name,
                run.errors()
            );
            assert!(!run.ran_the_binary(), "{}: {what}", shell.name);
        }
    }
}

/// A release of the fixture with this version and signer.
fn signed(version: &'static str, signer: Signer) -> Machine {
    Machine::new().with(|release| {
        release.version = version;
        release.says = format!("tadoru {version} ({COMMIT})");
        release.latest = Some(format!("{RELEASES}/tag/v{version}"));
        release.signer = signer;
    })
}

/// The same with no signature: 404 on the network. For `--from`, a test removes the
/// file from the directory itself.
fn unsigned(version: &'static str) -> Machine {
    signed(version, Signer::Nobody).with(|release| release.signature_fetch = Fetch::Missing)
}

/// The script refused the signature with exit 4: nothing of the archive was fetched or read, no line of
/// the list was used, and the second line says what to do.
fn signature_refused(machine: &Machine, args: &[&str], what: &str, next: &str) {
    fetch_refused(machine, args, 4, what);
    each_shell(machine, args, |shell, run| {
        assert!(run.errors()[1].contains(next), "{shell}: {:?}", run.stderr);
        assert!(!run.stdout.contains("SHA256SUMS: one line"), "{shell}");
        assert!(run.calls_of("tar").is_empty(), "{shell}");
        assert!(run.leftover.is_empty(), "{shell}: {:?}", run.leftover);
        assert!(
            !addresses(run).iter().any(|url| url.ends_with(".tar.gz")),
            "{shell}: {:?}",
            run.calls
        );
    });
}

const NOT_SIGNED_BY_US: &str = "is not a signature of SHA256SUMS by a release key of this script.";
const DNS_RECORD: &str = "the DNS record _release-key.tadorudns.com.";

/// A signature by either key of the script passes, and the line names the key. Each other signature is
/// exit 4 before a line of the list is read. Break: leave out the standby key, or go on after a bad
/// signature.
#[test]
fn a_signature_by_either_key_passes_and_another_one_does_not() {
    for (signer, says) in [
        (
            Signer::Release,
            "signature: the release key signed SHA256SUMS",
        ),
        (
            Signer::Standby,
            "signature: the standby release key signed SHA256SUMS",
        ),
    ] {
        for args in [
            &[][..],
            &["--require-signature"],
            &["--version", "0.2.0"],
            &[
                "--from",
                "@release",
                "--version",
                "0.2.0",
                "--require-signature",
            ],
        ] {
            let machine = signed("0.2.0", signer);
            passes(&machine, args);
            each_shell(&machine, args, |shell, run| {
                assert!(run.said(says), "{shell}: {signer:?}: {:?}", run.stdout);
                assert_eq!(run.stderr, "", "{shell}");
            });
        }
    }
    for signer in [Signer::Other, Signer::Rfc, Signer::Nobody] {
        for args in [&[][..], &["--from", "@release", "--version", "0.2.0"]] {
            let machine = signed("0.2.0", signer);
            signature_refused(&machine, args, NOT_SIGNED_BY_US, DNS_RECORD);
        }
    }
    // A bad signature of an old release is as bad: the cutoff only lets a missing one pass.
    signature_refused(
        &signed("0.1.0-alpha.1", Signer::Other),
        &["--version", "0.1.0-alpha.1"],
        NOT_SIGNED_BY_US,
        DNS_RECORD,
    );
    for args in [&[][..], &["--from", "@release", "--version", "0.2.0"]] {
        signature_refused(
            &signed("0.2.0", Signer::Short),
            args,
            "SHA256SUMS.sig of v0.2.0 has 63 bytes, and a signature has 64.",
            "do not install this release where it stays so.",
        );
        for signer in [Signer::Long, Signer::Huge] {
            let machine = signed("0.2.0", signer);
            signature_refused(
                &machine,
                args,
                "SHA256SUMS.sig of v0.2.0 has more than 64 bytes, and a signature has 64.",
                "do not install this release where it stays so.",
            );
            // The bound of each way in: 65 bytes of a file, and the largest size for curl.
            each_shell(&machine, args, |shell, run| {
                let bounded = if args.is_empty() {
                    run.calls_of("curl").iter().any(|call| {
                        call.contains(" --max-filesize 1048576 ")
                            && call.ends_with("/SHA256SUMS.sig")
                    })
                } else {
                    run.calls_of("head")
                        .iter()
                        .any(|call| call.contains(" -c 65 ") && call.ends_with("/SHA256SUMS.sig"))
                };
                assert!(bounded, "{shell}: {args:?}: {:?}", run.calls);
            });
        }
    }
}

/// A list that changed after it was signed is exit 4, also where the archive matches the new list.
/// Break: check the signature over other bytes than the list that the script reads.
#[test]
fn a_list_that_changed_after_the_signature_is_refused() {
    for shell in shells().unwrap_or_default() {
        for openssl in capable() {
            let mut machine = Machine::new();
            machine.openssl = openssl;
            let rig = machine.rig();
            let list = rig.release.join("SHA256SUMS");
            let mut text = std::fs::read_to_string(&list).unwrap();
            text.push_str(&format!("{}  more\n", "e".repeat(64)));
            std::fs::write(&list, text).unwrap();
            let run = from_run(&rig, &shell, None);
            two_lines(shell.name, &run, 4, NOT_SIGNED_BY_US);
            assert_installed_not(shell.name, &run);
            // The control: signed again, the same list passes.
            rig.sign();
            let run = from_run(&rig, &shell, None);
            assert_eq!(run.code, 0, "{}: {:?}", shell.name, run.stderr);
        }
    }
}

/// A release after the cutoff with no signature is exit 4 however it is named, so nobody can take the
/// signature away. A release at the cutoff or below passes only where the user names it. Break: compare
/// with `lt`, or let the version that the script picked pass.
#[test]
fn a_missing_signature_passes_only_up_to_the_cutoff_and_by_name() {
    let gone = "somebody can have removed the signature or changed the release.";
    for version in [
        "0.1.0-alpha.4",
        "0.1.0-alpha.10",
        "0.1.0-beta.1",
        "0.1.0",
        "0.2.0",
    ] {
        for args in [&[][..], &["--version", version]] {
            signature_refused(
                &unsigned(version),
                args,
                &format!(
                    "the release v{version} has no SHA256SUMS.sig, and each release after 0.1.0-alpha.3 must have one."
                ),
                gone,
            );
        }
    }
    for version in ["0.1.0-alpha.3", "0.1.0-alpha.2", "0.1.0-alpha.1", "0.0.9"] {
        let machine = unsigned(version);
        passes(&machine, &["--version", version]);
        each_shell(&machine, &["--version", version], |shell, run| {
            assert!(
                run.said(&format!("signature: none. The release v{version} is from before the signatures. SHA256SUMS proves that the download is whole, not who made it")),
                "{shell}: {:?}",
                run.stdout
            );
        });
        signature_refused(
            &machine,
            &[],
            &format!(
                "the latest release v{version} has no SHA256SUMS.sig, and this script picks only a signed release by itself."
            ),
            &format!("name it: --version {version}."),
        );
        signature_refused(
            &machine,
            &["--version", version, "--require-signature"],
            &format!(
                "--require-signature is set, and the release v{version} is from before the signatures: it has no SHA256SUMS.sig."
            ),
            "install a version after 0.1.0-alpha.3 with --version.",
        );
    }
}

/// The same for the files of a directory, where a missing file is the answer, and a file that cannot be
/// copied is not.
#[test]
fn a_directory_without_a_signature_follows_the_cutoff_too() {
    for shell in shells().unwrap_or_default() {
        for (version, code) in [("0.1.0-alpha.3", 0), ("0.1.0-alpha.4", 4)] {
            let rig = signed(version, Signer::Release).rig();
            let file = rig.release.join("SHA256SUMS.sig");
            std::fs::remove_file(&file).unwrap();
            let args = ["--from", "@release", "--version", version];
            let run = rig.run(&shell, &args, None, Duration::from_secs(120));
            assert_eq!(run.code, code, "{}: {:?}", shell.name, run.stderr);
            if code != 0 {
                // The release can be good: the directory lacks the file.
                two_lines(
                    shell.name,
                    &run,
                    4,
                    "has no file SHA256SUMS.sig, and each release after 0.1.0-alpha.3 has one.",
                );
                assert!(
                    run.errors()[1].contains(
                        "download SHA256SUMS.sig of the release v0.1.0-alpha.4 into it, then run this again. If the release page has none, do not install it."
                    ),
                    "{}: {:?}",
                    shell.name,
                    run.stderr
                );
            }
            // A directory, and a link that leads nowhere, at the name of the signature.
            std::fs::create_dir(&file).unwrap();
            let run = rig.run(&shell, &args, None, Duration::from_secs(120));
            two_lines(shell.name, &run, 3, "SHA256SUMS.sig cannot be copied");
            std::fs::remove_dir(&file).unwrap();
            std::os::unix::fs::symlink("nowhere", &file).unwrap();
            let run = rig.run(&shell, &args, None, Duration::from_secs(120));
            two_lines(shell.name, &run, 3, "SHA256SUMS.sig cannot be copied");
            assert_installed_not(shell.name, &run);
        }
    }
}

/// Only the answer 404 says that a release has no signature. Another failure is a failed download, also
/// for a release that can lack one, and only 200 says that the file is there. Break: take each failure of
/// curl for a missing file, or look at the status alone, or at the exit code alone.
#[test]
fn a_failed_download_of_the_signature_is_no_missing_signature() {
    for (fetch, says) in [
        (
            Fetch::Unavailable,
            "503: curl: (22) The requested URL returned error: 503",
        ),
        (Fetch::CutShort, "200: curl: (18)"),
        (Fetch::FailsOddly, "000: (a text with characters"),
        (Fetch::LeadsNowhere, "302: no error text"),
        (Fetch::MissingCutShort, "404: curl: (18)"),
    ] {
        for version in ["0.1.0-alpha.3", "0.2.0"] {
            let machine =
                signed(version, Signer::Release).with(|release| release.signature_fetch = fetch);
            fetch_refused(
                &machine,
                &["--version", version],
                3,
                &format!(
                    "the download of {} failed with the HTTP status {says}",
                    download(version, "SHA256SUMS.sig")
                ),
            );
        }
    }
    // Half a file with a good answer is a bad signature.
    let half = Machine::new().with(|release| release.signature_fetch = Fetch::HalfQuietly);
    signature_refused(
        &half,
        &[],
        "has 32 bytes, and a signature has 64.",
        "do not install",
    );
}

/// A script with a placeholder in place of a key trusts no signature, and one with no cutoff takes no
/// release without one. Neither is a skip, also on a machine with no openssl. Break: look for openssl
/// before the keys, or read an empty cutoff as the highest version.
#[test]
fn a_placeholder_key_or_cutoff_fails_closed() {
    for keys in [(false, true), (true, false), (false, false)] {
        for no_openssl in [false, true] {
            for signer in [Signer::Release, Signer::Standby] {
                let mut machine = signed("0.2.0", signer);
                machine.keys = keys;
                if no_openssl {
                    machine = machine.without("openssl");
                }
                signature_refused(
                    &machine,
                    &["--version", "0.2.0"],
                    "this copy of the script lacks a release key, so it cannot check the signature of v0.2.0.",
                    "Download tadoru-install.sh of a release from",
                );
            }
        }
        // A release from before the signatures needs no key.
        let mut old = unsigned("0.1.0-alpha.3");
        old.keys = keys;
        passes(&old, &["--version", "0.1.0-alpha.3"]);
    }
    for cutoff in ["", "v0.1.0-alpha.3", "latest"] {
        let mut machine = unsigned("0.1.0-alpha.1");
        machine.cutoff = Some(cutoff);
        signature_refused(
            &machine,
            &["--version", "0.1.0-alpha.1"],
            "the release v0.1.0-alpha.1 has no SHA256SUMS.sig",
            "Do not install this release.",
        );
        // A signed release still passes.
        let mut machine = Machine::new();
        machine.cutoff = Some(cutoff);
        passes(&machine, &[]);
    }
}

/// No openssl, and one from before 3.0: the script says that it checked nothing and goes on, and
/// `--require-signature` makes that exit 4. The release must have its signature all the same. Break: say
/// nothing, or go on without the file.
#[test]
fn an_openssl_that_cannot_check_is_said_and_can_be_refused() {
    let mut old = Machine::new();
    old.openssl = Openssl::Old;
    for (machine, why) in [
        (
            Machine::new().without("openssl"),
            "openssl is not installed",
        ),
        (
            old,
            "the openssl of this machine has no -rawin, as OpenSSL before 3.0 and LibreSSL",
        ),
    ] {
        passes(&machine, &[]);
        each_shell(&machine, &[], |shell, run| {
            assert!(
                run.said(&format!("signature: not checked, because {why}. SHA256SUMS proves that the download is whole, not who made it. To check it, install OpenSSL 3.0 or later, then run this again with --check-only --require-signature")),
                "{shell}: {:?}",
                run.stdout
            );
        });
        signature_refused(
            &machine,
            &["--require-signature"],
            &format!(
                "--require-signature is set, and {why}, so the signature of v0.2.0 cannot be checked."
            ),
            "install OpenSSL 3.0 or later",
        );
        let missing = machine.with(|release| release.signature_fetch = Fetch::Missing);
        signature_refused(
            &missing,
            &["--version", "0.2.0"],
            "the release v0.2.0 has no SHA256SUMS.sig",
            "Nothing was installed.",
        );
    }
}

/// An openssl that is broken, that has no Ed25519, or that says yes to everything is exit 4, and the
/// text blames the tool and not the release. So is one that ends before its answer. Break: read an unknown
/// help or a part of one as an old openssl, drop either half of the check of the fixed signature, or take
/// each failure for a no.
#[test]
fn a_broken_openssl_is_no_skip_and_no_yes() {
    // A usage that ends with exit code 1 is a whole answer, as of a version that knows no -help.
    let mut usage = Machine::new();
    usage.openssl = Openssl::HelpStops(1);
    passes(&usage, &[]);
    for (openssl, what) in [
        (
            Openssl::Broken,
            "openssl does not work here: openssl pkeyutl -help did not print its options to the end (exit code 127).",
        ),
        (
            Openssl::HelpStops(124),
            "openssl does not work here: openssl pkeyutl -help did not print its options to the end (exit code 124).",
        ),
        (
            Openssl::StopsAt("test", 124),
            "openssl gave no answer about a signature: openssl pkeyutl -verify ended with exit code 124.",
        ),
        (
            Openssl::StopsAt("test.other", 124),
            "openssl gave no answer about a signature: openssl pkeyutl -verify ended with exit code 124.",
        ),
        (
            Openssl::StopsAt("test.other", 127),
            "openssl gave no answer about a signature: openssl pkeyutl -verify ended with exit code 127.",
        ),
        (
            Openssl::StopsAt("SHA256SUMS", 124),
            "openssl gave no answer about a signature: openssl pkeyutl -verify ended with exit code 124.",
        ),
        (
            Openssl::NoEd25519,
            "openssl cannot check an Ed25519 signature here: it gives a wrong answer for a known one.",
        ),
        (
            Openssl::SaysYes,
            "openssl cannot check an Ed25519 signature here: it gives a wrong answer for a known one.",
        ),
    ] {
        for signer in [Signer::Release, Signer::Nobody] {
            let mut machine = signed("0.2.0", signer);
            machine.openssl = openssl;
            for args in [&[][..], &["--require-signature"]] {
                signature_refused(&machine, args, what, "epair the package openssl");
            }
        }
    }
}

/// The fake `openssl`, and the real one of this machine where its help names `-rawin`. A machine that
/// requires both shells, as CI does, must have such an openssl.
fn capable() -> Vec<Openssl> {
    let real = find("openssl").is_some_and(|path| {
        let child = spawned(
            Command::new(path)
                .args(["pkeyutl", "-help"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        );
        let help = child.wait_with_output().expect("openssl runs");
        [help.stdout, help.stderr]
            .iter()
            .any(|text| String::from_utf8_lossy(text).contains("-rawin"))
    });
    if real {
        return vec![Openssl::Good, Openssl::Real];
    }
    assert!(
        std::env::var_os(REQUIRE_SHELLS).is_none(),
        "{REQUIRE_SHELLS} is set, and this machine has no OpenSSL 3.0 or later"
    );
    eprintln!("skipped: no OpenSSL 3.0 or later on this machine");
    vec![Openssl::Good]
}

/// The real openssl gives the answers of the fake one: each key, a key that the script does not hold,
/// the public key of the RFC, and bytes that are no signature. Break: drop `-rawin`, or change a byte of
/// the fixed signature in the script.
#[test]
fn the_real_openssl_agrees_with_the_fake_one() {
    for openssl in capable() {
        for (signer, good) in [
            (Signer::Release, true),
            (Signer::Standby, true),
            (Signer::Other, false),
            (Signer::Rfc, false),
            (Signer::Nobody, false),
        ] {
            let mut machine = signed("0.2.0", signer);
            machine.openssl = openssl;
            if good {
                passes(&machine, &["--require-signature"]);
            } else {
                signature_refused(&machine, &[], NOT_SIGNED_BY_US, DNS_RECORD);
            }
        }
    }
}

/// The value of the one line that sets `name` in the script of the checkout.
fn value_of(name: &str) -> String {
    let start = format!("\t{name}=\"");
    let lines: Vec<String> = script_code()
        .into_iter()
        .filter(|line| has_word(line, name) && line.contains(&format!("{name}=")))
        .collect();
    let [line] = &lines[..] else {
        panic!("one line of the script sets {name}: {lines:?}");
    };
    line.strip_prefix(&start)
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or_else(|| panic!("the form of the line that sets {name}: {line}"))
        .to_string()
}

/// The script never ships with a placeholder. Both keys are the public keys of the repository, they are
/// two keys, and neither is the key of the RFC, whose private half is public. The cutoff is a version.
/// Break: empty one of the three values, or change a character of a key.
#[test]
fn the_script_ships_with_real_keys_and_a_cutoff() {
    let mut keys = Vec::new();
    for (name, file) in [
        ("release_key", "release-key.pem"),
        ("standby_key", "release-key-standby.pem"),
    ] {
        let value = value_of(name);
        assert!(
            !value.is_empty(),
            "{name} of tadoru-install.sh is a placeholder"
        );
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../packaging")
            .join(file);
        let pem = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(
            pem,
            format!("-----BEGIN PUBLIC KEY-----\n{value}\n-----END PUBLIC KEY-----\n"),
            "{name} of tadoru-install.sh is not packaging/{file}"
        );
        assert_ne!(value, key_line(&KEYS.rfc), "{name} is the key of the RFC");
        keys.push(value);
    }
    assert_ne!(keys[0], keys[1], "the two keys are one");
    let cutoff = value_of("unsigned_up_to");
    tadoru_core::Version::parse_tag(&format!("v{cutoff}"))
        .unwrap_or_else(|_| panic!("the cutoff {cutoff:?} of tadoru-install.sh is not a version"));
    // The last release that was published with no signature. It never changes.
    assert_eq!(cutoff, "0.1.0-alpha.4", "the cutoff of tadoru-install.sh");
}

/// The cutoff that ships, in the script as it is: the last release with no signature passes by name, and
/// the next versions do not. Break: change the cutoff to another version.
#[test]
fn the_cutoff_that_ships_lets_no_later_release_pass() {
    let shipped = |version| {
        let mut machine = unsigned(version);
        machine.cutoff = None;
        machine
    };
    passes(&shipped("0.1.0-alpha.4"), &["--version", "0.1.0-alpha.4"]);
    for version in ["0.1.0-alpha.4.0", "0.1.0-alpha.5", "0.1.0"] {
        signature_refused(
            &shipped(version),
            &["--version", version],
            "has no SHA256SUMS.sig, and each release after 0.1.0-alpha.4 must have one.",
            "Do not install this release.",
        );
    }
}

/// The signature comes before the form of the list: a list that does not parse is refused for its
/// signature, and with a good signature for its form. Break: check the signature after the list is read.
#[test]
fn a_list_that_does_not_parse_is_refused_for_its_signature_first() {
    let broken =
        |signer| signed("0.2.0", signer).with(|release| release.sums = Some("no list\n".into()));
    signature_refused(
        &broken(Signer::Other),
        &["--version", "0.2.0"],
        NOT_SIGNED_BY_US,
        DNS_RECORD,
    );
    fetch_refused(
        &broken(Signer::Release),
        &["--version", "0.2.0"],
        4,
        "line 1 of SHA256SUMS is not 64",
    );
}

/// A file of the check that cannot be read or written is a fault of the machine, with its own text and
/// exit 1, never a bad release. Break: count the bytes of a missing file as 0, let the write of the key be
/// a no, or call openssl without a read of its files.
#[test]
fn a_file_of_the_check_that_fails_is_no_bad_release() {
    let gone = Machine::new().with(|release| release.signature_fetch = Fetch::TakenAway);
    let mut machines = vec![gone];
    // The key, the other bytes of the fixed signature, and the two files of the release, before the check
    // of the first key and before the one of the second.
    for (at, file, signer) in [
        ("test.other", "key.pem", Signer::Release),
        ("test", "test.other", Signer::Release),
        ("test.other", "SHA256SUMS", Signer::Release),
        ("test.other", "SHA256SUMS.sig", Signer::Release),
        ("SHA256SUMS", "SHA256SUMS", Signer::Standby),
        ("SHA256SUMS", "SHA256SUMS.sig", Signer::Standby),
    ] {
        let mut machine = signed("0.2.0", signer);
        machine.openssl = Openssl::Takes(at, file);
        machines.push(machine);
    }
    for machine in machines {
        for args in [&[][..], &["--require-signature"]] {
            let machine = machine.clone();
            each_shell(&machine, args, |shell, run| {
                two_lines(shell, run, 1, "cannot be written or read.");
                assert!(
                    run.errors()[1].contains("this says nothing about the release."),
                    "{shell}: {:?}",
                    run.stderr
                );
                assert!(!run.stdout.contains("SHA256SUMS: one line"), "{shell}");
                assert_installed_not(shell, run);
            });
        }
    }
}

/// The advice after a skipped check works once the release is installed: `--check-only` checks the files
/// of the release, where a run without it ends before the download. Break: end the run of the same version
/// with `--check-only` too.
#[test]
fn check_only_checks_the_signature_of_the_version_that_is_installed() {
    let args = ["--check-only", "--require-signature"];
    let good = signed("0.2.0", Signer::Release).installed("0.2.0");
    passes(&good, &args);
    each_shell(&good, &args, |shell, run| {
        assert!(
            run.said("signature: the release key signed SHA256SUMS"),
            "{shell}: {:?}",
            run.stdout
        );
    });
    signature_refused(
        &signed("0.2.0", Signer::Other).installed("0.2.0"),
        &args,
        NOT_SIGNED_BY_US,
        DNS_RECORD,
    );
}

/// The variables that point openssl at another configuration change nothing: each call runs without
/// them. The configuration here turns every algorithm off. Break: call openssl with the environment as it is.
#[test]
fn the_openssl_variables_of_the_caller_change_nothing() {
    for shell in shells().unwrap_or_default() {
        for openssl in capable() {
            let mut machine = Machine::new();
            machine.openssl = openssl;
            let rig = machine.rig();
            let file = rig.work.join("openssl.cnf");
            std::fs::write(
                &file,
                "openssl_conf = all\n[all]\nproviders = some\n[some]\nnull = one\n[one]\nactivate = 1\n",
            )
            .unwrap();
            let file = file.display().to_string();
            if openssl == Openssl::Real {
                // The control: the configuration breaks a call that gets it.
                let child = spawned(
                    Command::new(real("openssl"))
                        .args(["dgst", "-sha256"])
                        .env("OPENSSL_CONF", &file)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null()),
                );
                let done = child.wait_with_output().expect("openssl runs");
                assert!(!done.status.success(), "the configuration has no effect");
            }
            let run = rig.run_file(
                &shell,
                &rig.work.join("tadoru-install.sh"),
                &["--require-signature".to_string()],
                &[
                    ("OPENSSL_CONF", file.as_str()),
                    ("OPENSSL_MODULES", "/nowhere"),
                    ("OPENSSL_ENGINES", "/nowhere"),
                ],
                None,
                Duration::from_secs(120),
            );
            assert_eq!(run.code, 0, "{}: {openssl:?}: {:?}", shell.name, run.stderr);
            assert!(
                run.said("signature: the release key signed SHA256SUMS"),
                "{}: {:?}",
                shell.name,
                run.stdout
            );
        }
    }
}

/// The steps of the manual that compare the keys of a script with the fingerprints print the two
/// fingerprints of the manual for the script of the checkout. Break: leave the steps out, or change a key.
#[test]
fn the_steps_of_the_manual_print_the_fingerprints_of_the_keys() {
    const STEPS: &str = r#"for key in release_key standby_key; do
  sed -n "s/^[[:space:]]*$key=\"\(.*\)\"\$/\1/p" tadoru-install.sh | base64 -d | sha256sum
done
"#;
    let page = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../manual/server/install.md"),
    )
    .expect("the manual");
    assert!(
        page.contains(&format!("```bash\n{STEPS}```\n")),
        "install.md lacks the steps"
    );
    let printed: Vec<String> = page
        .lines()
        .filter(|line| line.contains("`packaging/release-key"))
        .filter_map(|line| line.split('`').nth(3))
        .map(|hash| format!("{hash}  -"))
        .collect();
    assert_eq!(printed.len(), 2, "the table of the two keys");
    let child = spawned(
        Command::new("sh")
            .args(["-c", STEPS])
            .current_dir(script_path().parent().expect("packaging"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    let done = child.wait_with_output().expect("sh runs");
    assert_eq!(
        String::from_utf8_lossy(&done.stdout)
            .lines()
            .collect::<Vec<_>>(),
        printed,
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
}

#[test]
fn check_only_goes_past_four_refusals_and_exits_with_the_first() {
    let clean = Machine::new();
    each_shell(&clean, &["--check-only"], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert_eq!(run.stderr, "", "{shell}");
        for line in [
            "check only: tadoru 0.2.0, from tadoru-0.2.0-linux-amd64.tar.gz",
            "check only: the install writes /usr/bin/tadoru, /etc/systemd/system/tadoru.service, /etc/tadoru and /var/lib/tadoru",
            "every check passed. Nothing was installed.",
        ] {
            assert!(run.said(line), "{shell}: no `{line}` in {:?}", run.stdout);
        }
        assert_installed_not(shell, run);
    });
    // The init system, a tool of the install and root: each prints its two lines, the fetch
    // still runs to its end, and the exit is 1.
    let mut no_systemd = Machine::new();
    no_systemd.systemd = false;
    let soft = [
        (
            no_systemd.clone(),
            "systemd does not run as the init system",
        ),
        (Machine::new().without("systemctl"), "systemctl (systemd)"),
        (Machine::new().without("sudo"), "sudo is not installed"),
    ];
    for (machine, what) in &soft {
        each_shell(machine, &["--check-only"], |shell, run| {
            two_lines(shell, run, 1, what);
            assert!(run.ran_the_binary(), "{shell}: {what}: the fetch stopped");
            assert!(
                run.said("check only: tadoru 0.2.0, from tadoru-0.2.0-linux-amd64.tar.gz"),
                "{shell}"
            );
            assert!(
                !run.stdout.contains("every check passed"),
                "{shell}: {what}"
            );
            assert_installed_not(shell, run);
        });
        // The control: without --check-only, the same machine stops at the check.
        refused(machine, &[], 1, what);
    }
    // All three: six lines.
    let mut all = Machine::new().without("systemctl").without("sudo");
    all.systemd = false;
    each_shell(&all, &["--check-only"], |shell, run| {
        assert_eq!(run.code, 1, "{shell}");
        assert_eq!(run.errors().len(), 6, "{shell}: {:?}", run.errors());
        assert!(run.ran_the_binary(), "{shell}");
    });
    // A later refusal of the fetch keeps the code of the first one.
    let mut damaged = Machine::new()
        .with(|release| release.sums = Some(format!("{}  {{archive}}\n", "d".repeat(64))));
    damaged.systemd = false;
    each_shell(&damaged, &["--check-only"], |shell, run| {
        assert_eq!(run.code, 1, "{shell}: {:?}", run.stderr);
        assert_eq!(run.errors().len(), 4, "{shell}: {:?}", run.errors());
        assert!(run.errors()[2].contains("the SHA-256 of"), "{shell}");
    });
    // Alone, the refusal of the fetch has its own code.
    let damaged_only = Machine::new()
        .with(|release| release.sums = Some(format!("{}  {{archive}}\n", "d".repeat(64))));
    fetch_refused(&damaged_only, &["--check-only"], 4, "the SHA-256 of");
    // The system, the architecture, the C library and a tool of the fetch stop the run.
    let mut darwin = Machine::new();
    darwin.os = "Darwin";
    let mut arm32 = Machine::new();
    arm32.machine = "armv7l";
    let mut musl = Machine::new();
    musl.libc = None;
    for (machine, what) in [
        (darwin, "macOS"),
        (arm32, "this machine is armv7l"),
        (musl, "does not run glibc"),
        (Machine::new().without("tar"), "tar (tar)"),
        (Machine::new().without("curl"), "curl (curl)"),
    ] {
        refused(&machine, &["--check-only"], 1, what);
    }
}

/// The lines of the script, with the comments left out.
fn script_code() -> Vec<String> {
    std::fs::read_to_string(script_path())
        .expect("the script")
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Whether `word` stands in `line` as a word of its own.
fn has_word(line: &str, word: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(word).any(|(at, _)| {
        !line[..at].chars().next_back().is_some_and(part)
            && !line[at + word.len()..].chars().next().is_some_and(part)
    })
}

/// `curl` runs in `fetch` alone, with the flags of TLS. Break: call curl from `fetch_failed`, or
/// drop `--tlsv1.2` from `fetch`.
#[test]
fn curl_appears_only_in_fetch_with_the_flags_of_tls() {
    let code = script_code();
    let start = code
        .iter()
        .position(|line| line == "\tfetch() {")
        .expect("the function fetch");
    let end = start
        + code[start..]
            .iter()
            .position(|line| line == "\t}")
            .expect("the end of fetch");
    let body: Vec<&String> = code[start + 1..end].iter().collect();
    assert_eq!(
        body,
        [&"\t\tcurl -q --proto '=https' --tlsv1.2 -fsSL --retry 3 --max-time 600 \"$@\" 2>\"$work/fetch.err\"".to_string()],
        "fetch is one call of curl with its flags"
    );
    let outside: Vec<&str> = code
        .iter()
        .enumerate()
        .filter(|(at, line)| (*at <= start || *at >= end) && has_word(line, "curl"))
        .map(|(_, line)| line.trim())
        .collect();
    // The check of the tools names it, and calls nothing.
    assert_eq!(
        outside,
        ["need_tools fail \"of the fetch\" curl tar gzip sha256sum mktemp rm wc"],
        "curl outside fetch"
    );
    assert!(has_word("a curl b", "curl"));
    assert!(!has_word("curl_said fetch_curl", "curl"));
}

/// The owner and the repository are a constant of the script, the repository of the manifest, and
/// every address is under it. Break: read the repository from a variable of the environment.
#[test]
fn the_owner_and_the_repository_are_the_repository_of_the_manifest() {
    let manifest =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../Cargo.toml"))
            .expect("the manifest");
    let repository = manifest
        .lines()
        .find_map(|line| line.strip_prefix("repository = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("the repository of the workspace");
    let code = script_code();
    let assigned: Vec<&str> = code
        .iter()
        .map(|line| line.trim())
        .filter(|line| line.starts_with("repository="))
        .collect();
    assert_eq!(assigned.len(), 1, "{assigned:?}");
    let constant = assigned[0]
        .strip_prefix("repository=\"")
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("a quoted constant");
    assert!(!constant.contains('$'), "{constant}");
    assert_eq!(format!("https://github.com/{constant}"), repository);
    let addresses: Vec<&str> = code
        .iter()
        .map(|line| line.trim())
        .filter(|line| line.contains("https://"))
        .collect();
    assert_eq!(
        addresses,
        ["releases=\"https://github.com/$repository/releases\""]
    );
}

/// The unpack keeps no owner of the archive, which matters where root runs the script. Break:
/// drop `--no-same-owner`.
#[test]
fn the_unpack_keeps_no_owner_of_the_archive() {
    let unpacks: Vec<String> = script_code()
        .into_iter()
        .filter(|line| line.contains("tar -x"))
        .collect();
    assert_eq!(unpacks.len(), 1, "{unpacks:?}");
    assert!(unpacks[0].contains(" --no-same-owner "), "{}", unpacks[0]);
}

/// A generator of the property tests, xorshift, so each seed gives one run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        ((self.next() >> 11) % bound as u64) as usize
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

/// What the model of the list makes of a `SHA256SUMS` text.
#[derive(Debug, PartialEq, Eq)]
enum Pick {
    Sum(String),
    NoLine,
    Twice,
    BadLine(usize),
}

/// The model: each line is 64 lower-case hex digits, two spaces and a name with no control
/// character. A line of another form refuses the list, and one line must name the archive.
fn model_pick(text: &str, archive: &str) -> Pick {
    let mut lines: Vec<&str> = text.split('\n').collect();
    if text.ends_with('\n') || text.is_empty() {
        lines.pop();
    }
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let bytes = line.as_bytes();
        let fits = bytes.len() > 66
            && bytes[..64]
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
            && &bytes[64..66] == b"  "
            && !bytes[66..].iter().any(|byte| *byte < 0x20 || *byte == 0x7f);
        if !fits {
            return Pick::BadLine(at + 1);
        }
        if &line[66..] == archive {
            found.push(line[..64].to_string());
        }
    }
    match found.len() {
        0 => Pick::NoLine,
        1 => Pick::Sum(found.remove(0)),
        _ => Pick::Twice,
    }
}

/// The model reads a few texts as written by hand.
#[test]
fn the_model_of_the_list_reads_texts_written_by_hand() {
    let a = "a".repeat(64);
    let name = "x.tar.gz";
    assert_eq!(
        model_pick(&format!("{a}  {name}\n"), name),
        Pick::Sum(a.clone())
    );
    assert_eq!(
        model_pick(&format!("{a}  {name}"), name),
        Pick::Sum(a.clone())
    );
    assert_eq!(model_pick("", name), Pick::NoLine);
    assert_eq!(model_pick(&format!("{a}  y\n"), name), Pick::NoLine);
    assert_eq!(
        model_pick(&format!("{a}  {name}\n{a}  {name}\n"), name),
        Pick::Twice
    );
    assert_eq!(
        model_pick(&format!("{a}  {name}\r\n"), name),
        Pick::BadLine(1)
    );
    assert_eq!(
        model_pick(&format!("{a} *{name}\n"), name),
        Pick::BadLine(1)
    );
    assert_eq!(
        model_pick(&format!("{a}  {name}\n\n"), name),
        Pick::BadLine(2)
    );
    assert_eq!(
        model_pick(&format!("{}  {name}\n", "A".repeat(64)), name),
        Pick::BadLine(1)
    );
}

/// One drawn `SHA256SUMS`: lines of names near the archive, of the right form and of others. Half
/// the texts hold lines of the right form alone, so a pick and two lines are drawn often.
fn draw_sums(draws: &mut Draws, archive: &str, real_sum: &str) -> String {
    let clean = draws.below(2) == 0;
    // A change of the form, one draw in `odds`, or none in a clean text.
    let odd = |draws: &mut Draws, odds: usize| !clean && draws.below(odds) == 0;
    let names = [
        archive.to_string(),
        archive.to_string(),
        format!("{archive}.sig"),
        format!("x{archive}"),
        format!("*{archive}"),
        format!("{archive} "),
        format!(" {archive}"),
        archive.trim_end_matches(".gz").to_string(),
        "tadoru-install.sh".to_string(),
        "a name  with spaces".to_string(),
        "caf\u{e9}".to_string(),
        "tab\there".to_string(),
    ];
    let mut text = String::new();
    for _ in 0..draws.below(5) {
        let sum = if odd(draws, 4) {
            match draws.below(3) {
                0 => real_sum.to_uppercase(),
                1 => real_sum[1..].to_string(),
                _ => format!("{real_sum}0"),
            }
        } else if draws.below(2) == 0 {
            real_sum.to_string()
        } else {
            (0..64)
                .map(|_| draws.pick(&["0", "7", "9", "a", "c", "f"]))
                .collect()
        };
        let gap = if odd(draws, 4) {
            draws.pick(&[" *", " ", "\t", "   "])
        } else {
            "  "
        };
        // The archive itself in one draw of three, so two lines name it often.
        let name = if draws.below(3) == 0 {
            archive
        } else {
            names[draws.below(names.len())].as_str()
        };
        // A tab in a name is a line of another form, so a clean text has none.
        let name = if clean && name.contains('\t') {
            "tab-free"
        } else {
            name
        };
        let end = if odd(draws, 6) {
            draws.pick(&["\r\n", "\n\n"])
        } else {
            "\n"
        };
        write!(text, "{sum}{gap}{name}{end}").unwrap();
    }
    if draws.below(6) == 0 {
        text.pop();
    }
    text
}

/// The script picks the sum of the archive, or refuses the list, exactly as the model does. A
/// picked sum that is not the sum of the archive shows in the refusal of the checksum, so each
/// case names the line that the script took. Break: count a line that holds the name, or skip
/// a line of another form.
#[test]
fn the_script_picks_the_sum_of_the_list_as_the_model_does() {
    for shell in shells().unwrap_or_default() {
        let rig = Machine::new().rig();
        let mut draws = Draws(0x2545_f491_4f6c_dd1d);
        let mut seen = BTreeMap::new();
        for case in 0..160 {
            let text = draw_sums(&mut draws, &rig.archive, &rig.sum);
            std::fs::write(rig.release.join("SHA256SUMS"), &text).unwrap();
            rig.sign();
            let run = rig.run(
                &shell,
                &["--from", "@release", "--version", "0.2.0"],
                None,
                Duration::from_secs(120),
            );
            let expected = model_pick(&text, &rig.archive);
            let first = run
                .errors()
                .first()
                .map(|line| line.to_string())
                .unwrap_or_default();
            let got = match run.code {
                0 => Pick::Sum(rig.sum.clone()),
                1 if first.contains("has no build for linux-amd64") => Pick::NoLine,
                4 if first.contains("on 2 lines")
                    || first.contains("on 3 lines")
                    || first.contains("on 4 lines") =>
                {
                    Pick::Twice
                }
                4 if first.contains("of SHA256SUMS is not 64") => {
                    let at = first
                        .split("line ")
                        .nth(1)
                        .and_then(|rest| rest.split(' ').next())
                        .and_then(|n| n.parse().ok())
                        .expect("a line number");
                    Pick::BadLine(at)
                }
                4 if first.contains("and SHA256SUMS says ") => Pick::Sum(
                    first
                        .rsplit("and SHA256SUMS says ")
                        .next()
                        .unwrap_or_default()
                        .trim_end_matches('.')
                        .to_string(),
                ),
                _ => panic!(
                    "{}: case {case}: {text:?}: {} {:?}",
                    shell.name, run.code, run.stderr
                ),
            };
            assert_eq!(got, expected, "{}: case {case}: {text:?}", shell.name);
            // The install step runs exactly where every check passed.
            if run.code == 0 {
                assert_installed(shell.name, &run, false);
            } else {
                assert_installed_not(shell.name, &run);
            }
            let kind = match expected {
                Pick::Sum(sum) if sum == rig.sum => "the real sum",
                Pick::Sum(_) => "another sum",
                Pick::NoLine => "no line",
                Pick::Twice => "two lines",
                Pick::BadLine(_) => "a bad line",
            };
            *seen.entry(kind).or_insert(0) += 1;
        }
        assert_eq!(
            seen.len(),
            5,
            "{}: each outcome is drawn: {seen:?}",
            shell.name
        );
    }
}

/// A version that passes the grammar of a release.
fn draw_version(draws: &mut Draws) -> String {
    const NUMBERS: &[&str] = &["0", "1", "2", "9", "10", "42", "9999999999999999999"];
    const IDENTIFIERS: &[&str] = &[
        "0",
        "1",
        "42",
        "dev",
        "beta",
        "rc",
        "a",
        "Z",
        "-",
        "a-",
        "0a",
        "x-1",
        "9999999999999999999",
    ];
    let numbers: Vec<&str> = (0..3).map(|_| draws.pick(NUMBERS)).collect();
    let mut text = numbers.join(".");
    let pre: Vec<&str> = (0..draws.below(4))
        .map(|_| draws.pick(IDENTIFIERS))
        .collect();
    if !pre.is_empty() {
        text = format!("{text}-{}", pre.join("."));
    }
    text
}

/// A near miss of a version: a number with a leading zero, 20 digits or a fourth number, a
/// pre-release part with a bad identifier or 49 bytes, a byte outside the grammar, a tag near 64
/// bytes, or no change.
fn near_miss(draws: &mut Draws, version: &str) -> String {
    let (numbers, pre) = version
        .split_once('-')
        .map_or((version.to_string(), None), |(a, b)| {
            (a.to_string(), Some(b.to_string()))
        });
    let mut parts: Vec<String> = numbers.split('.').map(str::to_string).collect();
    let at = draws.below(3);
    let join = |parts: &[String], pre: &Option<String>| match pre {
        Some(pre) => format!("{}-{pre}", parts.join(".")),
        None => parts.join("."),
    };
    let pre_or = |extra: &str| match &pre {
        Some(pre) => format!("{numbers}-{pre}{extra}"),
        None => format!("{numbers}-a{extra}"),
    };
    match draws.below(16) {
        0 => {
            parts[at] = format!("0{}", parts[at]);
            join(&parts, &pre)
        }
        1 => {
            parts[at] = "12345678901234567890".to_string();
            join(&parts, &pre)
        }
        2 => {
            parts.push("4".to_string());
            join(&parts, &pre)
        }
        3 => {
            parts.truncate(2);
            join(&parts, &pre)
        }
        4 => format!("{numbers}-01"),
        5 => pre_or(".01"),
        6 => pre_or(".."),
        7 => pre_or("."),
        8 => pre_or("-"),
        9 => format!("{numbers}-"),
        10 => format!("{numbers}-{}", "a".repeat(47 + draws.below(3))),
        11 => format!("{version}+build"),
        12 => {
            let cut = draws.below(version.len() + 1);
            format!(
                "{}{}{}",
                &version[..cut],
                draws.pick(&["\u{e9}", "/", " ", "_", "v", "\n"]),
                &version[cut..]
            )
        }
        13 => {
            // About the longest tag: 19 digits, then a pre-release part up to the bound.
            let long = format!("1234567890123456789.1.1-{}", "b".repeat(39));
            let cut = long.len() - draws.below(3);
            format!("{}{}", &long[..cut], "c".repeat(draws.below(3)))
        }
        14 => format!("v{version}"),
        _ => version.to_string(),
    }
}

/// Runs the script with `--version` and nothing on the path. A version that the script refuses
/// is exit 2, and one that it takes goes on to the first check, which finds no `uname`.
/// The run has a deadline, so a loop of the grammar fails the test where it would hang it.
fn takes_version(shell: &Shell, script: &Path, empty: &Path, version: &str) -> bool {
    let mut child = spawned(
        Command::new(&shell.path)
            .args(shell.args)
            .arg(script)
            .arg("--version")
            .arg(version)
            .env_clear()
            .env("PATH", empty)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
    );
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("the wait") {
            break status;
        }
        if started.elapsed() > Duration::from_secs(30) {
            child.kill().expect("the kill");
            panic!("{}: {version:?}: the script ran past 30 s", shell.name);
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut stderr)
        .expect("stderr");
    match status.code() {
        Some(1) if stderr.contains("uname is not installed") => true,
        Some(2) if stderr.contains("is not a version of a release") => false,
        Some(2) if version.is_empty() && stderr.contains("--version needs a value") => false,
        code => panic!("{}: {version:?}: {code:?} {stderr:?}", shell.name),
    }
}

/// The script takes a version exactly where `Version::parse_tag` takes it with its `v`. Half the
/// cases are near misses of a valid version. Break: allow a leading zero, or 20 digits, or a
/// pre-release part of 49 bytes.
#[test]
fn the_script_takes_a_version_exactly_where_parse_tag_takes_its_tag() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    for shell in shells().unwrap_or_default() {
        let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
        let mut taken = 0;
        let mut refused = 0;
        for case in 0..600 {
            let valid = draw_version(&mut draws);
            let version = if draws.below(2) == 0 {
                valid
            } else {
                near_miss(&mut draws, &valid)
            };
            let expected = tadoru_core::Version::parse_tag(&format!("v{version}")).is_ok();
            let got = takes_version(&shell, &script_path(), &empty, &version);
            assert_eq!(got, expected, "{}: case {case}: {version:?}", shell.name);
            if got {
                taken += 1;
            } else {
                refused += 1;
            }
        }
        assert!(
            taken > 150 && refused > 150,
            "{}: {taken} taken, {refused} refused",
            shell.name
        );
    }
}

/// The bounds of the grammar, written by hand: 19 digits and 48 bytes of a pre-release part pass,
/// one more does not, and a tag of 64 bytes passes where one of 65 does not.
#[test]
fn the_bounds_of_the_grammar_are_the_bounds_of_a_tag() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let nineteen = "1234567890123456789";
    let cases = [
        (format!("{nineteen}.0.0"), true),
        (format!("{nineteen}0.0.0"), false),
        (format!("1.2.3-{}", "a".repeat(48)), true),
        (format!("1.2.3-{}", "a".repeat(49)), false),
        // 63 bytes, so a tag of 64.
        (format!("{nineteen}.{nineteen}.1-{}", "a".repeat(21)), true),
        (format!("{nineteen}.{nineteen}.1-{}", "a".repeat(22)), false),
        ("1.2.3-0a".to_string(), true),
        ("1.2.3-01".to_string(), false),
        ("1.2.3-a-".to_string(), true),
        ("1.2.3-a.".to_string(), false),
        ("1.2.3-.a".to_string(), false),
        ("1.2.3-a..b".to_string(), false),
        ("1.2.3.4".to_string(), false),
        ("0.0.0".to_string(), true),
    ];
    for shell in shells().unwrap_or_default() {
        for (version, expected) in &cases {
            assert_eq!(
                tadoru_core::Version::parse_tag(&format!("v{version}")).is_ok(),
                *expected,
                "the hand-written answer for {version}"
            );
            assert_eq!(
                takes_version(&shell, &script_path(), &empty, version),
                *expected,
                "{}: {version}",
                shell.name
            );
        }
    }
}

/// The run stopped at the existing install with two lines, the first with `what`: nothing was
/// downloaded, the binary of a release never ran, and nothing was installed. curl asked at most
/// for the address of the latest release, which names the version to compare.
fn stopped_at_the_install(machine: &Machine, args: &[&str], what: &str) {
    each_shell(machine, args, |shell, run| {
        two_lines(shell, run, 1, what);
        assert!(
            addresses(run)
                .iter()
                .all(|address| *address == format!("{RELEASES}/latest")),
            "{shell}: {what}: {:?}",
            addresses(run)
        );
        assert!(!run.ran_the_binary(), "{shell}: {what}: the binary ran");
        assert_installed_not(shell, run);
    });
}

/// What a run for the version that is installed says about the signature.
const NOTHING_CHECKED: &str = "no file was downloaded, and no signature was checked";

/// The same version, as the binary prints it, with its unit: nothing changes and the run exits 0
/// before any download, also with `--upgrade`. Break: drop the exit of the same version, and the
/// install step runs.
#[test]
fn the_same_version_installed_changes_nothing() {
    let same = Machine::new().installed("0.2.0");
    for args in [
        &[][..],
        &["--upgrade"],
        &["--version", "0.2.0"],
        &["--require-signature"],
    ] {
        each_shell(&same, args, |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {args:?}: {:?}", run.stderr);
            assert_eq!(run.stderr, "", "{shell}");
            assert!(
                run.said("existing install: tadoru 0.2.0 and its unit, inactive and disabled"),
                "{shell}: {:?}",
                run.stdout
            );
            assert!(
                run.said("tadoru 0.2.0 is installed. Nothing changed."),
                "{shell}: {:?}",
                run.stdout
            );
            assert!(run.said(NOTHING_CHECKED), "{shell}: {:?}", run.stdout);
            assert!(
                addresses(run)
                    .iter()
                    .all(|address| *address == format!("{RELEASES}/latest")),
                "{shell}: {:?}",
                addresses(run)
            );
            assert!(!run.ran_the_binary(), "{shell}");
            assert_installed_not(shell, run);
            assert!(
                run.calls
                    .iter()
                    .any(|call| call == "env -i /usr/bin/tadoru --version"),
                "{shell}: the binary runs with an empty environment: {:?}",
                run.calls
            );
            assert!(
                run.calls
                    .iter()
                    .any(|call| call == "timeout 30 env -i /usr/bin/tadoru --version"),
                "{shell}: the binary has 30 seconds: {:?}",
                run.calls
            );
        });
    }
    // A build with no commit, and a short commit, print the same version. A running service is
    // read and left alone.
    for says in ["tadoru 0.2.0", "tadoru 0.2.0 (0123abc)"] {
        let machine = Machine::new().installed_says(says).having(|installed| {
            installed.active = "active";
            installed.enabled = "enabled";
        });
        each_shell(&machine, &[], |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {says}: {:?}", run.stderr);
            assert!(
                run.said("existing install: tadoru 0.2.0 and its unit, active and enabled"),
                "{shell}: {:?}",
                run.stdout
            );
            assert!(
                run.said("tadoru 0.2.0 is installed. Nothing changed."),
                "{shell}"
            );
            assert_installed_not(shell, run);
        });
    }
}

/// An older version gives way only to `--upgrade`, and without it the run names the backup and
/// stops before the download. Break: install without the flag, or drop the backup line.
#[test]
fn an_older_version_gives_way_only_to_upgrade() {
    for older in [
        "0.1.4",
        "0.2.0-beta.1",
        "0.2.0-alpha.1",
        "0.1.99999999999999999",
    ] {
        let machine = Machine::new().installed(older);
        stopped_at_the_install(
            &machine,
            &[],
            &format!("tadoru {older} is installed, and 0.2.0 replaces it only with --upgrade."),
        );
        each_shell(&machine, &[], |shell, run| {
            let todo = run.errors()[1];
            assert!(
                todo.contains("take a backup first")
                    && todo.contains("sudo -u tadoru tadoru backup --output DIR/before.tar.gz --passphrase-file DIR/passphrase")
                    && todo.ends_with("Then run this again with --upgrade."),
                "{shell}: {todo}"
            );
        });
        each_shell(&machine, &["--upgrade"], |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {older}: {:?}", run.stderr);
            assert!(
                run.said(&format!("upgrade: tadoru {older} to 0.2.0")),
                "{shell}: {:?}",
                run.stdout
            );
            assert_installed(shell, run, false);
            // A stopped service: the commands that start it, and no setup token, which the
            // first start of the older version wrote.
            assert!(
                run.said("tadoru 0.2.0 is installed, and not started. Two commands start it:"),
                "{shell}: {:?}",
                run.stdout
            );
            assert!(!run.stdout.contains("setup token"), "{shell}");
        });
    }
    // A running service keeps the old binary until a restart, and the last block says so.
    let running = Machine::new().installed("0.1.4").having(|installed| {
        installed.active = "active";
        installed.enabled = "enabled";
    });
    each_shell(&running, &["--upgrade"], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert_installed(shell, run, false);
        assert!(
            run.stdout.ends_with(
                "tadoru-install: tadoru 0.2.0 is installed in place of 0.1.4. The running server keeps the old binary until a restart:\n  sudo systemctl restart tadoru\n"
            ),
            "{shell}: {:?}",
            run.stdout
        );
    });
}

/// A newer version never gives way, also with `--upgrade`: an older build does not open the files
/// of a newer one. The downgrades of the order: an alpha after a beta, and a release before its
/// pre-release. Break: compare only MAJOR.MINOR.PATCH, or let `--upgrade` pass a downgrade.
#[test]
fn a_newer_version_never_gives_way() {
    for (installed, asked) in [
        ("0.2.0-beta.1", "0.2.0-alpha.2"),
        ("0.2.0", "0.2.0-beta.1"),
        ("0.3.0", "0.2.0"),
        ("0.2.0-rc.10", "0.2.0-rc.9"),
        ("1.0.0", "0.99.99"),
        ("0.2.0-a.1", "0.2.0-a"),
        ("0.2.0-a", "0.2.0-1"),
        ("9999999999999999999.0.0", "1000000000000000000.0.0"),
    ] {
        let machine = Machine::new().installed(installed);
        for args in [
            &["--version", asked][..],
            &["--version", asked, "--upgrade"],
        ] {
            stopped_at_the_install(
                &machine,
                args,
                &format!("tadoru {installed} is installed, and it is newer than {asked}."),
            );
            // An installed pre-release names the way across, and a release names a newer version.
            let way = if installed.contains('-') {
                format!(
                    "{installed} is a pre-release: to test {asked}, run sh tadoru-install.sh --uninstall, which keeps the roots, then sh tadoru-install.sh --version {asked}."
                )
            } else {
                format!("Install {installed} or a newer version.")
            };
            each_shell(&machine, args, |shell, run| {
                assert!(
                    run.errors()[1].contains("also with --upgrade"),
                    "{shell}: {:?}",
                    run.errors()
                );
                assert!(
                    run.errors()[1].ends_with(&way),
                    "{shell}: {:?}",
                    run.errors()
                );
                assert!(run.calls_of("curl").is_empty(), "{shell}");
            });
        }
    }
}

/// A build of main from before releases came from tags alone ranks by the order of versions
/// alone, as any version does: its run number counts for nothing. By that order `dev` comes after
/// `alpha` and `beta` and before `rc`. Break: bring back a check of the run numbers.
#[test]
fn an_old_build_of_main_ranks_by_the_order_of_versions_alone() {
    let machine = Machine::new().installed("0.2.0-dev.60");
    for asked in ["0.2.0-alpha.1", "0.2.0-beta.1"] {
        for args in [
            &["--version", asked][..],
            &["--version", asked, "--upgrade"],
        ] {
            stopped_at_the_install(
                &machine,
                args,
                &format!("tadoru 0.2.0-dev.60 is installed, and it is newer than {asked}."),
            );
            each_shell(&machine, args, |shell, run| {
                assert!(
                    !run.stderr.contains("run number"),
                    "{shell}: {:?}",
                    run.stderr
                );
                assert!(
                    run.errors()[1].ends_with(&format!(
                        "run sh tadoru-install.sh --uninstall, which keeps the roots, then sh tadoru-install.sh --version {asked}."
                    )),
                    "{shell}: {:?}",
                    run.errors()
                );
            });
        }
    }
    // The control: a release candidate comes after it, and is an upgrade.
    passes(
        &machine.clone().with(|release| {
            release.version = "0.2.0-rc.1";
            release.says = format!("tadoru 0.2.0-rc.1 ({COMMIT})");
        }),
        &["--version", "0.2.0-rc.1", "--upgrade"],
    );
}

/// A binary that does not print the version line of a build of this project is refused before
/// anything is fetched. Break: take any line that starts with `tadoru `.
#[test]
fn a_binary_that_is_not_a_build_of_this_project_is_refused() {
    for (says, code) in [
        ("something 1.0", 0),
        ("tadoru", 0),
        ("tadoru ", 0),
        ("tadoru 0.2", 0),
        ("tadoru v0.2.0", 0),
        ("Tadoru 0.2.0", 0),
        ("tadoru 0.2.0+local", 0),
        ("tadoru 0.2.0 ()", 0),
        ("tadoru 0.2.0 (abc12)", 0),
        ("tadoru 0.2.0 (ABCDEF0)", 0),
        (
            "tadoru 0.2.0 (0123456789abcdef0123456789abcdef012345678)",
            0,
        ),
        ("tadoru 0.2.0 (0123abc) x", 0),
        ("tadoru 0.2.0 0123abc", 0),
        ("tadoru 0.2.0", 1),
        ("tadoru 0.2.0", 126),
    ] {
        let machine = Machine::new().installed_says(says).having(|installed| {
            installed.binary = Some((says.to_string(), code));
        });
        let shown = says.trim_end();
        for args in [&[][..], &["--upgrade"]] {
            each_shell(&machine, args, |shell, run| {
                two_lines(shell, run, 1, &format!("/usr/bin/tadoru prints \"{shown}"));
                assert!(
                    run.errors()[0].ends_with(&format!(
                        "\" and exits {code} for --version, and a build of this project prints tadoru and its version."
                    )),
                    "{shell}: {:?}",
                    run.errors()
                );
                assert!(run.errors()[1].contains("Move it away"), "{shell}");
                assert!(run.calls_of("curl").is_empty(), "{shell}");
                assert!(run.calls_of("mktemp").is_empty(), "{shell}");
                assert_installed_not(shell, run);
            });
        }
    }
    // A line with an escape of the terminal is not printed.
    let escape = Machine::new().installed_says("tadoru 0.2.0\u{1b}[2J");
    each_shell(&escape, &[], |shell, run| {
        two_lines(
            shell,
            run,
            1,
            "/usr/bin/tadoru prints \"(a text with characters that this script does not print)\"",
        );
    });
}

/// A binary that a package owns is refused, and the package is named, before the binary runs.
/// Without `dpkg-query`, as on a system of another family, the check is not made. Break: drop the
/// check of the package.
#[test]
fn a_binary_of_a_package_is_refused() {
    let packaged = Machine::new()
        .installed("0.1.0")
        .having(|installed| installed.package = Some("tadoru-dns"));
    for args in [&[][..], &["--upgrade"]] {
        each_shell(&packaged, args, |shell, run| {
            two_lines(
                shell,
                run,
                1,
                "/usr/bin/tadoru belongs to the package tadoru-dns.",
            );
            assert!(
                run.errors()[1].contains("never replaces a file of a package"),
                "{shell}"
            );
            assert!(
                run.calls_of("env").is_empty(),
                "{shell}: the binary of a package ran"
            );
            assert!(run.calls_of("curl").is_empty(), "{shell}");
            assert_installed_not(shell, run);
        });
    }
    // The same machine with no dpkg-query: the order of versions speaks.
    stopped_at_the_install(
        &packaged.clone().without("dpkg-query"),
        &[],
        "tadoru 0.1.0 is installed, and 0.2.0 replaces it only with --upgrade.",
    );
    // No binary, no question to dpkg.
    each_shell(&Machine::new(), &[], |shell, run| {
        assert!(run.calls_of("dpkg-query").is_empty(), "{shell}");
        assert!(run.calls_of("env").is_empty(), "{shell}");
    });
}

/// Where `dpkg-query` cannot tell whether a package owns the binary, the install and the removal
/// refuse it with the reason, before anything is downloaded and before any command as root. Break:
/// take each failure of `dpkg-query` for no owner.
#[test]
fn a_binary_whose_package_cannot_be_read_is_refused() {
    let machine = Machine::new()
        .installed("0.1.4")
        .having(|installed| installed.query_fails = true);
    for args in [
        &["--upgrade"][..],
        &["--upgrade", "--start"],
        &["--uninstall"],
        &["--uninstall", "--check-only"],
    ] {
        each_shell(&machine, args, |shell, run| {
            two_lines(
                shell,
                run,
                1,
                "this script cannot tell whether a package owns /usr/bin/tadoru: dpkg-query -S exited 2: dpkg-query: error: the database cannot be read",
            );
            assert!(
                run.errors()[1].contains("Repair the package database"),
                "{shell}: {:?}",
                run.errors()
            );
            for command in ["curl", "sudo", "rm"] {
                assert!(
                    run.calls_of(command).is_empty(),
                    "{shell}: {args:?}: {command}"
                );
            }
        });
    }
}

/// A unit with no binary, or a binary of the same version with no unit, installs, and the run says
/// what it found. A binary with no unit keeps the rules of the order. Break: treat a unit alone as
/// an install of the same version.
#[test]
fn a_unit_without_a_binary_or_the_reverse_installs() {
    let unit_only = Machine::new().having(|installed| installed.unit = true);
    each_shell(&unit_only, &[], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert!(
            run.said("existing install: the unit /etc/systemd/system/tadoru.service, and no binary /usr/bin/tadoru. The install puts the binary in place"),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(run.calls_of("env").is_empty(), "{shell}");
        assert_installed(shell, run, false);
    });
    let binary_only = Machine::new()
        .installed("0.2.0")
        .having(|installed| installed.unit = false);
    each_shell(&binary_only, &[], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert!(
            run.said("existing install: tadoru 0.2.0, and no unit /etc/systemd/system/tadoru.service. The install puts the unit in place"),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(
            !run.said("tadoru 0.2.0 is installed. Nothing changed."),
            "{shell}"
        );
        assert_installed(shell, run, false);
        // No unit, so no read of the service.
        assert!(run.calls_of("systemctl").is_empty(), "{shell}");
    });
    stopped_at_the_install(
        &Machine::new()
            .installed("0.1.4")
            .having(|installed| installed.unit = false),
        &[],
        "tadoru 0.1.4 is installed, and 0.2.0 replaces it only with --upgrade.",
    );
}

/// The existing install is read before the first request, and a refusal of the order comes before
/// the download of `SHA256SUMS`.
#[test]
fn the_existing_install_is_read_before_anything_is_downloaded() {
    each_shell(
        &Machine::new().installed("0.1.4"),
        &["--upgrade"],
        |shell, run| {
            let at = |prefix: &str| {
                run.calls
                    .iter()
                    .position(|call| call.starts_with(prefix))
                    .unwrap_or_else(|| panic!("{shell}: no call of {prefix}: {:?}", run.calls))
            };
            assert!(
                at("stat -L -c %F|%u|%a /usr/bin/tadoru") < at("curl "),
                "{shell}"
            );
            assert!(at("env -i /usr/bin/tadoru") < at("curl "), "{shell}");
            assert!(at("dpkg-query -S /usr/bin/tadoru") < at("env "), "{shell}");
        },
    );
}

/// A failed install step is exit 5, with two lines that say what it can have left and that a
/// second run finishes it. Break: ignore the exit code of the installer.
#[test]
fn a_failed_install_step_exits_5() {
    let failing = Machine::new().with(|release| release.install_exit = 3);
    each_shell(&failing, &[], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "the install step (sudo sh install.sh) of tadoru-0.2.0-linux-amd64.tar.gz exited 3.",
        );
        assert!(
            run.errors()[1].contains("the account, the roots, /usr/bin/tadoru or the unit")
                && run.errors()[1].contains("the installer is safe to run twice"),
            "{shell}: {:?}",
            run.errors()
        );
        assert_eq!(run.calls_of("sudo").len(), 1, "{shell}");
        assert!(!run.stdout.contains("Two commands start it"), "{shell}");
        assert!(run.leftover.is_empty(), "{shell}: {:?}", run.leftover);
    });
    // As root, the step has no sudo.
    let mut root = failing.clone();
    root.uid = 0;
    each_shell(&root, &[], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "the install step (sh install.sh) of tadoru-0.2.0-linux-amd64.tar.gz exited 3.",
        );
    });
    // sudo refuses, as for a wrong password: the same exit, and the installer never ran.
    let mut refusing = Machine::new();
    refusing.sudo_fails = true;
    each_shell(&refusing, &[], |shell, run| {
        assert_eq!(run.code, 5, "{shell}: {:?}", run.stderr);
        let lines: Vec<&str> = run
            .errors()
            .into_iter()
            .filter(|line| line.starts_with("tadoru-install: "))
            .collect();
        assert_eq!(lines.len(), 2, "{shell}: {:?}", run.errors());
        assert!(
            lines[0].contains(
                "the install step (sudo sh install.sh) of tadoru-0.2.0-linux-amd64.tar.gz exited 1."
            ),
            "{shell}: {lines:?}"
        );
        assert!(run.calls_of("install.sh").is_empty(), "{shell}");
    });
    // A failed upgrade says that a run with --upgrade installs again. Break: keep the text of a new install for an upgrade.
    let upgrade = Machine::new()
        .installed("0.1.4")
        .with(|release| release.install_exit = 3);
    each_shell(&upgrade, &["--upgrade"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "the install step (sudo sh install.sh) of tadoru-0.2.0-linux-amd64.tar.gz exited 3, during the upgrade from 0.1.4.",
        );
        let todo = run.errors()[1];
        assert!(
            todo.contains("left the new unit in /etc/systemd/system/tadoru.service with the old /usr/bin/tadoru")
                && todo.contains("with --upgrade, which installs again while the binary is the old one")
                && !todo.contains("changes nothing")
                && !todo.contains("safe to run twice"),
            "{shell}: {todo}"
        );
    });
}

/// With `--check-only`, an existing install that would stop the run prints its two lines and the
/// fetch goes on, and the same version goes on to the fetch too. Break: make the refusal of the
/// order a hard one.
#[test]
fn check_only_goes_past_an_existing_install() {
    for (machine, what) in [
        (
            Machine::new().installed("0.1.4"),
            "tadoru 0.1.4 is installed, and 0.2.0 replaces it only with --upgrade.",
        ),
        (
            Machine::new().installed("0.3.0"),
            "tadoru 0.3.0 is installed, and it is newer than 0.2.0.",
        ),
        (
            Machine::new().installed_says("other 1.0"),
            "/usr/bin/tadoru prints \"other 1.0\"",
        ),
        (
            Machine::new()
                .installed("0.1.4")
                .having(|installed| installed.package = Some("tadoru-dns")),
            "/usr/bin/tadoru belongs to the package tadoru-dns.",
        ),
    ] {
        each_shell(&machine, &["--check-only"], |shell, run| {
            two_lines(shell, run, 1, what);
            assert!(run.ran_the_binary(), "{shell}: {what}: the fetch stopped");
            assert!(
                run.said("check only: tadoru 0.2.0, from tadoru-0.2.0-linux-amd64.tar.gz"),
                "{shell}"
            );
            assert_installed_not(shell, run);
        });
    }
    each_shell(
        &Machine::new().installed("0.2.0"),
        &["--check-only"],
        |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
            assert!(run.ran_the_binary(), "{shell}");
            assert!(
                run.said("every check passed. Nothing was installed."),
                "{shell}"
            );
            assert!(
                !run.said("tadoru 0.2.0 is installed. Nothing changed."),
                "{shell}"
            );
            assert_installed_not(shell, run);
        },
    );
}

/// The functions of the order of versions, as the script defines them.
fn order_functions() -> String {
    let text = std::fs::read_to_string(script_path()).expect("the script");
    let lines: Vec<&str> = text.lines().collect();
    let mut out = String::new();
    for name in [
        "text_order",
        "number_order",
        "identifier_order",
        "version_order",
    ] {
        let head = format!("\t{name}() {{");
        let start = lines
            .iter()
            .position(|line| *line == head)
            .unwrap_or_else(|| panic!("the function {name}"));
        let end = start
            + lines[start..]
                .iter()
                .position(|line| *line == "\t}")
                .expect("the end of the function");
        for line in &lines[start..=end] {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The order of the script for each pair, `lt`, `eq` or `gt`, from one run of the shell. The run
/// has a deadline, so a loop of the order fails the test where it would hang it.
fn script_orders(shell: &Shell, pairs: &[(String, String)]) -> Vec<String> {
    let dir = tempfile::tempdir().expect("a scratch directory");
    let input = dir.path().join("pairs");
    let text: String = pairs.iter().map(|(a, b)| format!("{a} {b}\n")).collect();
    std::fs::write(&input, text).expect("the pairs");
    let harness = dir.path().join("order.sh");
    std::fs::write(
        &harness,
        format!(
            "set -eu\n{}\nwhile read -r a b; do version_order \"$a\" \"$b\"; printf '%s\\n' \"$order\"; done < '{}'\n",
            order_functions(),
            input.display()
        ),
    )
    .expect("the harness");
    let mut child = spawned(
        Command::new(&shell.path)
            .args(shell.args)
            .arg(&harness)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    let mut stdout = String::new();
    let mut reader = child.stdout.take().expect("stdout");
    let started = Instant::now();
    let reading = std::thread::spawn(move || {
        reader.read_to_string(&mut stdout).expect("stdout");
        stdout
    });
    let status = loop {
        if let Some(status) = child.try_wait().expect("the wait") {
            break status;
        }
        if started.elapsed() > Duration::from_secs(120) {
            child.kill().expect("the kill");
            panic!("{}: the order ran past 120 s", shell.name);
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let stdout = reading.join().expect("the reader");
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut stderr)
        .expect("stderr");
    assert!(status.success(), "{}: {status:?} {stderr}", shell.name);
    stdout.lines().map(str::to_string).collect()
}

/// A version for the test of the order. The numbers favor equal values and 19 digits, and the
/// identifiers favor the stages of a release tag and words of digits and letters.
fn draw_ordered(draws: &mut Draws) -> String {
    const NUMBERS: &[&str] = &[
        "0",
        "1",
        "2",
        "9",
        "10",
        "42",
        "100",
        "1000000000000000000",
        "9999999999999999998",
        "9999999999999999999",
    ];
    const WORDS: &[&str] = &[
        "dev", "beta", "alpha", "rc", "a", "aa", "ab", "A", "Z", "z", "-", "a-", "-a", "0a", "1a",
        "a1", "x-1", "dev0", "DEV",
    ];
    let numbers: Vec<&str> = (0..3)
        .map(|at| {
            // MINOR and PATCH are 0 half the time, so equal triples are common.
            if at > 0 && draws.below(2) == 0 {
                "0"
            } else {
                draws.pick(NUMBERS)
            }
        })
        .collect();
    let mut pre: Vec<String> = Vec::new();
    match draws.below(4) {
        0 => {}
        1 => pre.extend([
            draws.pick(&["alpha", "beta", "rc"]).to_string(),
            draws.pick(NUMBERS).to_string(),
        ]),
        2 => pre.extend([
            draws.pick(&["beta", "alpha", "rc"]).to_string(),
            draws.pick(&["1", "2"]).to_string(),
            "dev".to_string(),
            draws.pick(NUMBERS).to_string(),
        ]),
        _ => {
            for _ in 0..1 + draws.below(3) {
                pre.push(if draws.below(2) == 0 {
                    draws.pick(NUMBERS).to_string()
                } else {
                    draws.pick(WORDS).to_string()
                });
            }
        }
    }
    let mut text = numbers.join(".");
    if !pre.is_empty() {
        text = format!("{text}-{}", pre.join("."));
    }
    text
}

/// A second version near the first: the same, one number or identifier changed, one identifier
/// more or fewer, or a version of its own.
fn draw_near(draws: &mut Draws, first: &str) -> String {
    let (numbers, pre) = first.split_once('-').unwrap_or((first, ""));
    let mut numbers: Vec<String> = numbers.split('.').map(str::to_string).collect();
    let mut pre: Vec<String> = if pre.is_empty() {
        Vec::new()
    } else {
        pre.split('.').map(str::to_string).collect()
    };
    let other = draw_ordered(draws);
    let (_, other_pre) = other.split_once('-').unwrap_or((&other, "rc.7"));
    let pick = other_pre.split('.').next().unwrap_or("7").to_string();
    match draws.below(7) {
        0 => return first.to_string(),
        1 => {
            numbers[draws.below(3)] = draws
                .pick(&["0", "1", "10", "9999999999999999999"])
                .to_string()
        }
        2 if !pre.is_empty() => {
            let at = draws.below(pre.len());
            pre[at] = pick;
        }
        3 => pre.push(pick),
        4 if !pre.is_empty() => {
            pre.pop();
        }
        5 => pre.clear(),
        _ => return other,
    }
    let mut text = numbers.join(".");
    if !pre.is_empty() {
        text = format!("{text}-{}", pre.join("."));
    }
    text
}

/// For two drawn versions, the order of the script is the `Ord` of `Version`. Break: compare a
/// number as text, put a word before a number, or put a pre-release after its release.
#[test]
fn the_order_of_the_script_is_the_order_of_version() {
    let mut draws = Draws(0x5851_f42d_4c95_7f2d);
    let mut pairs = Vec::new();
    while pairs.len() < 1500 {
        let first = draw_ordered(&mut draws);
        let second = draw_near(&mut draws, &first);
        let (Ok(a), Ok(b)) = (
            tadoru_core::Version::parse_tag(&format!("v{first}")),
            tadoru_core::Version::parse_tag(&format!("v{second}")),
        ) else {
            continue;
        };
        let expected = match a.cmp(&b) {
            std::cmp::Ordering::Less => "lt",
            std::cmp::Ordering::Equal => "eq",
            std::cmp::Ordering::Greater => "gt",
        };
        pairs.push((first, second, expected));
    }
    let mut seen = BTreeMap::new();
    for (first, second, expected) in &pairs {
        let same_numbers = first.split('-').next() == second.split('-').next();
        *seen.entry((*expected, same_numbers)).or_insert(0usize) += 1;
    }
    // Each outcome is drawn often, with the same numbers and with others.
    for outcome in ["lt", "gt"] {
        for same in [true, false] {
            assert!(
                seen.get(&(outcome, same)).copied().unwrap_or(0) > 100,
                "{seen:?}"
            );
        }
    }
    assert!(
        seen.get(&("eq", true)).copied().unwrap_or(0) > 100,
        "{seen:?}"
    );
    let input: Vec<(String, String)> = pairs
        .iter()
        .map(|(a, b, _)| (a.clone(), b.clone()))
        .collect();
    for shell in shells().unwrap_or_default() {
        let got = script_orders(&shell, &input);
        assert_eq!(got.len(), pairs.len(), "{}", shell.name);
        for ((first, second, expected), got) in pairs.iter().zip(&got) {
            assert_eq!(got, expected, "{}: {first} against {second}", shell.name);
        }
    }
}

/// The order, written by hand from section 11 of Semantic Versioning 2.0.0.
#[test]
fn the_order_of_the_script_reads_cases_written_by_hand() {
    let cases = [
        ("1.0.0-alpha", "1.0.0-alpha.1", "lt"),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta", "lt"),
        ("1.0.0-alpha.beta", "1.0.0-beta", "lt"),
        ("1.0.0-beta", "1.0.0-beta.2", "lt"),
        ("1.0.0-beta.2", "1.0.0-beta.11", "lt"),
        ("1.0.0-beta.11", "1.0.0-rc.1", "lt"),
        ("1.0.0-rc.1", "1.0.0", "lt"),
        ("1.0.0", "2.0.0", "lt"),
        ("2.0.0", "2.1.0", "lt"),
        ("2.1.0", "2.1.1", "lt"),
        ("0.2.0-rc.10", "0.2.0-rc.9", "gt"),
        ("0.2.0", "0.2.0-beta.1", "gt"),
        ("0.2.0-alpha.2", "0.2.0-beta.1", "lt"),
        ("9999999999999999999.0.0", "1000000000000000000.0.0", "gt"),
        ("1.0.0-Z", "1.0.0-a", "lt"),
        ("1.0.0--", "1.0.0-0", "gt"),
        ("1.0.0-1", "1.0.0--", "lt"),
        ("1.2.3", "1.2.3", "eq"),
        ("1.2.3-a.1", "1.2.3-a.1", "eq"),
    ];
    for (a, b, expected) in cases {
        let ord = tadoru_core::Version::parse_tag(&format!("v{a}"))
            .unwrap()
            .cmp(&tadoru_core::Version::parse_tag(&format!("v{b}")).unwrap());
        let model = match ord {
            std::cmp::Ordering::Less => "lt",
            std::cmp::Ordering::Equal => "eq",
            std::cmp::Ordering::Greater => "gt",
        };
        assert_eq!(
            model, expected,
            "the hand-written answer for {a} against {b}"
        );
    }
    let pairs: Vec<(String, String)> = cases
        .iter()
        .map(|(a, b, _)| (a.to_string(), b.to_string()))
        .collect();
    for shell in shells().unwrap_or_default() {
        let got = script_orders(&shell, &pairs);
        let expected: Vec<&str> = cases.iter().map(|(_, _, order)| *order).collect();
        assert_eq!(got, expected, "{}", shell.name);
    }
}

/// A binary that is not a regular file of root that only root can write is refused before it runs
/// or a package is asked about it, with its owner and its mode. Break: drop the check of the owner,
/// or of the mode.
#[test]
fn a_binary_that_root_does_not_own_alone_is_refused() {
    for (kind, uid, mode, what) in [
        (
            "regular file",
            1000,
            "755",
            "/usr/bin/tadoru is a regular file that belongs to uid 1000 and has mode 755.",
        ),
        (
            "regular file",
            0,
            "777",
            "/usr/bin/tadoru is a regular file that belongs to uid 0 and has mode 777.",
        ),
        (
            "regular file",
            0,
            "775",
            "/usr/bin/tadoru is a regular file that belongs to uid 0 and has mode 775.",
        ),
        (
            "directory",
            0,
            "755",
            "/usr/bin/tadoru is a directory that belongs to uid 0 and has mode 755.",
        ),
    ] {
        let mut machine = Machine::new().installed("0.1.4");
        machine
            .paths
            .insert("/usr/bin/tadoru".to_string(), (kind, uid, mode));
        for args in [&[][..], &["--upgrade"]] {
            each_shell(&machine, args, |shell, run| {
                two_lines(shell, run, 1, what);
                assert!(
                    run.errors()[1].contains("belongs to root, and only root can write it"),
                    "{shell}: {:?}",
                    run.errors()
                );
                assert!(run.calls_of("env").is_empty(), "{shell}: the binary ran");
                assert!(run.calls_of("dpkg-query").is_empty(), "{shell}");
                assert!(run.calls_of("curl").is_empty(), "{shell}");
                assert_installed_not(shell, run);
            });
        }
        // --check-only goes past it, and still does not run it.
        each_shell(&machine, &["--check-only"], |shell, run| {
            two_lines(shell, run, 1, what);
            assert!(run.ran_the_binary(), "{shell}: the fetch stopped");
            assert!(run.calls_of("env").is_empty(), "{shell}: the binary ran");
        });
    }
    // Stricter modes of root are fine.
    for mode in ["555", "700", "750"] {
        let mut machine = Machine::new().installed("0.2.0");
        machine
            .paths
            .insert("/usr/bin/tadoru".to_string(), ("regular file", 0, mode));
        each_shell(&machine, &[], |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {mode}: {:?}", run.stderr);
            assert!(
                run.said("tadoru 0.2.0 is installed. Nothing changed."),
                "{shell}"
            );
        });
    }
}

/// A binary that does not answer `--version` in 30 seconds is refused, the installed one and the
/// one of the archive. The shim of `timeout` gives 1 second in place of 30. Break: drop
/// `timeout 30`, or the check of its exit 124.
#[test]
fn a_binary_that_does_not_answer_in_30_seconds_is_refused() {
    let mut installed = Machine::new()
        .installed("0.1.4")
        .having(|installed| installed.sleeps = true);
    installed.timeout_secs = Some("1");
    each_shell(&installed, &[], |shell, run| {
        two_lines(
            shell,
            run,
            1,
            "/usr/bin/tadoru did not answer --version in 30 seconds.",
        );
        assert!(
            run.calls
                .iter()
                .any(|call| call == "timeout 30 env -i /usr/bin/tadoru --version"),
            "{shell}: {:?}",
            run.calls
        );
        assert!(run.calls_of("curl").is_empty(), "{shell}");
        assert_installed_not(shell, run);
    });
    let mut archive = Machine::new().with(|release| release.sleeps = true);
    archive.timeout_secs = Some("1");
    each_shell(&archive, &[], |shell, run| {
        two_lines(
            shell,
            run,
            4,
            "the binary of tadoru-0.2.0-linux-amd64.tar.gz did not answer --version in 30 seconds.",
        );
        assert!(run.ran_the_binary(), "{shell}");
        assert!(
            run.calls_of("timeout")
                .iter()
                .any(|call| call.starts_with("timeout 30 /") && call.ends_with("/tadoru --version")),
            "{shell}: {:?}",
            run.calls
        );
        assert_installed_not(shell, run);
    });
}

/// The read of the installed binary closes its standard error and gives it no input. Break: drop
/// `exec 2>/dev/null`, or `</dev/null`, of the read.
#[test]
fn the_read_of_the_installed_binary_gives_it_no_input_and_no_terminal() {
    let noisy = Machine::new()
        .installed("0.2.0")
        .having(|installed| installed.noise = true);
    each_shell(&noisy, &[], |shell, run| {
        assert_eq!(run.code, 0, "{shell}");
        assert_eq!(run.stderr, "", "{shell}: the binary wrote to the terminal");
    });
    let mut reading = Machine::new()
        .installed("0.2.0")
        .having(|installed| installed.reads_input = true);
    reading.stdin = Some("junk from the terminal\n");
    each_shell(&reading, &[], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert!(
            run.said("tadoru 0.2.0 is installed. Nothing changed."),
            "{shell}"
        );
    });
}

/// A state of the service other than inactive, failed or none counts as running, so the last
/// block of an upgrade gives the restart. Break: count `active` alone.
#[test]
fn a_service_that_is_starting_counts_as_running() {
    for (active, restart) in [
        ("activating", true),
        ("reloading", true),
        ("inactive", false),
        ("failed", false),
    ] {
        let machine = Machine::new()
            .installed("0.1.4")
            .having(|installed| installed.active = active);
        each_shell(&machine, &["--upgrade"], |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
            assert_eq!(
                run.stdout.contains("  sudo systemctl restart tadoru\n"),
                restart,
                "{shell}: {active}: {:?}",
                run.stdout
            );
        });
    }
}

/// Runs `packaging/install.sh` by hand, as root, under the shims of a machine, with a binary of
/// the scratch tree.
fn installer_by_hand(machine: &Machine, shell: &Shell, sudo_user: bool, more: &[&str]) -> Run {
    let rig = machine.rig();
    let binary = rig.work.join("tadoru");
    std::fs::write(&binary, "#!/bin/sh\nexit 0\n").expect("a binary");
    let script = rig.work.join("install.sh");
    std::fs::write(&script, installer_on_shims()).expect("the script");
    std::fs::copy(
        installer_path().with_file_name("tadoru.service"),
        rig.work.join("tadoru.service"),
    )
    .expect("the unit");
    let mut vars = vec![("TADORU_TEST_ROOT", "1")];
    if sudo_user {
        vars.push(("SUDO_USER", "tester"));
    }
    let mut args = vec!["--binary".to_string(), binary.display().to_string()];
    args.extend(more.iter().map(ToString::to_string));
    rig.run_file(shell, &script, &args, &vars, None, Duration::from_secs(60))
}

/// The last block of `install.sh` follows the state of the service: a service that runs gets the
/// restart, with sudo where a person ran the installer through sudo, and a stopped one the two
/// commands that start it. Break: drop the read of the state, or the sudo of the restart.
#[test]
fn the_installer_names_the_restart_of_a_service_that_runs() {
    for shell in shells().unwrap_or_default() {
        for (active, sudo_user, expected) in [
            ("active", true, Some("  sudo systemctl restart tadoru\n")),
            ("active", false, Some("  systemctl restart tadoru\n")),
            (
                "activating",
                true,
                Some("  sudo systemctl restart tadoru\n"),
            ),
            ("inactive", true, None),
            ("failed", false, None),
        ] {
            let machine = Machine::new().having(|installed| installed.active = active);
            let run = installer_by_hand(&machine, &shell, sudo_user, &[]);
            assert_eq!(run.code, 0, "{}: {active}: {:?}", shell.name, run.stderr);
            assert!(
                run.calls
                    .iter()
                    .any(|call| call == "systemctl is-active tadoru"),
                "{}: {:?}",
                shell.name,
                run.calls
            );
            match expected {
                Some(line) => {
                    assert!(
                        run.stdout.ends_with(&format!(
                            "Installed. The service runs, and it keeps the old binary until a restart:\n\n{line}"
                        )),
                        "{}: {active}: {:?}",
                        shell.name,
                        run.stdout
                    );
                    assert!(!run.stdout.contains("not started"), "{}", shell.name);
                }
                None => {
                    assert!(
                        run.stdout
                            .contains("Installed, and not started. Two commands start it:"),
                        "{}: {active}: {:?}",
                        shell.name,
                        run.stdout
                    );
                    assert!(!run.stdout.contains("restart"), "{}", shell.name);
                }
            }
        }
    }
    // Through the script, the real installer of the archive runs under sudo, and both blocks
    // name the restart with sudo.
    let through = Machine::new()
        .installed("0.1.4")
        .having(|installed| installed.active = "active")
        .with(|release| release.real_installer = true);
    each_shell(&through, &["--upgrade"], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert!(
            run.stdout.contains(
                "Installed. The service runs, and it keeps the old binary until a restart:\n\n  sudo systemctl restart tadoru\n"
            ),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(
            run.stdout.ends_with(
                "tadoru-install: tadoru 0.2.0 is installed in place of 0.1.4. The running server keeps the old binary until a restart:\n  sudo systemctl restart tadoru\n"
            ),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(
            run.calls_of("sudo")
                .iter()
                .any(|call| call.ends_with("/tadoru")),
            "{shell}: {:?}",
            run.calls
        );
    });
}

/// With `--no-next-steps`, `install.sh` does the same install and leaves out its last block, for a
/// service that runs and for a stopped one. Break: read the state and print the block with the flag
/// too, or stop before the rename.
#[test]
fn the_installer_leaves_out_its_last_block_where_it_is_asked_to() {
    for shell in shells().unwrap_or_default() {
        for active in ["active", "inactive"] {
            let machine = Machine::new().having(|installed| installed.active = active);
            let whole = installer_by_hand(&machine, &shell, true, &[]);
            let run = installer_by_hand(&machine, &shell, true, &["--no-next-steps"]);
            assert_eq!(run.code, 0, "{}: {active}: {:?}", shell.name, run.stderr);
            assert!(
                run.stdout.ends_with("\ninstalled /usr/bin/tadoru\n"),
                "{}: {active}: {:?}",
                shell.name,
                run.stdout
            );
            // The block is all that the flag takes away.
            let block = whole
                .stdout
                .strip_prefix(run.stdout.as_str())
                .unwrap_or_else(|| panic!("{}: {active}: {:?}", shell.name, run.stdout));
            assert!(
                block.starts_with("\nInstalled"),
                "{}: {block:?}",
                shell.name
            );
            position(
                shell.name,
                &run,
                "mv -f /usr/bin/tadoru.new /usr/bin/tadoru",
            );
        }
    }
}

/// With `--start`, the script gives the installer of the archive `--no-next-steps`, so no line says
/// that the service is not started or needs a restart by hand before the script starts it. Without
/// `--start`, the installer keeps its block. An installer from before the flag refuses it as an
/// unknown argument, and gets the binary alone: the fake installer has no such label. Break: pass
/// the flag always, never, or without the read of the installer.
#[test]
fn start_leaves_out_the_block_of_a_service_that_is_not_started() {
    let real = |machine: Machine| machine.with(|release| release.real_installer = true);
    let mut root = real(Machine::new()).without("sudo");
    root.uid = 0;
    let running = running_install().installed("0.1.4");
    let flagged = |run: &Run| {
        run.calls_of("sh")
            .iter()
            .filter(|call| call.ends_with("/tadoru --no-next-steps"))
            .count()
    };
    for (machine, args) in [
        (real(Machine::new()), &["--start"][..]),
        (root, &["--start"]),
        (real(running.clone()), &["--upgrade", "--start"]),
    ] {
        each_shell(&machine, args, |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
            assert_eq!(flagged(run), 1, "{shell}: {:?}", run.calls);
            // The block also said where the server answers, which a new install still says.
            assert_eq!(
                run.said("out of the box the server answers on 127.0.0.1:5300 and forwards nothing. Name the address of this machine in /etc/tadoru/node.toml to answer the rest of your network."),
                !args.contains(&"--upgrade"),
                "{shell}: {:?}",
                run.stdout
            );
            for text in [
                "not started",
                "Two commands start it",
                "keeps the old binary until a restart",
            ] {
                assert!(
                    !run.stdout.contains(text),
                    "{shell}: `{text}` in {:?}",
                    run.stdout
                );
            }
            assert!(
                run.stdout.contains("\ninstalled /usr/bin/tadoru\n"),
                "{shell}: {:?}",
                run.stdout
            );
            assert!(
                position(shell, run, "mv -f /usr/bin/tadoru.new /usr/bin/tadoru")
                    < position(shell, run, "systemctl restart tadoru"),
                "{shell}: {:?}",
                run.calls
            );
        });
    }
    each_shell(&real(Machine::new()), &[], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert_eq!(flagged(run), 0, "{shell}: {:?}", run.calls);
        assert!(
            run.stdout
                .contains("\nInstalled, and not started. Two commands start it:\n"),
            "{shell}: {:?}",
            run.stdout
        );
    });
    for (machine, args) in [
        (Machine::new(), &["--start"][..]),
        (running, &["--upgrade", "--start"]),
    ] {
        each_shell(&machine, args, |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
            assert_installed(shell, run, false);
        });
    }
}

/// A new install with `--start` names the command that prints the setup token also where the start
/// fails: the server does not answer in time, or sudo keeps no password for the wait. A second run
/// then finds a service that runs and names no token. An upgrade names none. Break: print the
/// command after the start alone.
#[test]
fn a_new_install_whose_start_fails_still_names_the_setup_token() {
    let token = "  sudo cat /var/lib/tadoru/setup-token\n";
    let silent = Machine::new()
        .with(|release| release.real_installer = true)
        .serving(|service| service.health_after = None);
    let mut no_password = Machine::new().with(|release| release.real_installer = true);
    no_password.sudo_kept_until = Some(0);
    for machine in [&silent, &no_password] {
        each_shell(machine, &["--start"], |shell, run| {
            assert_eq!(run.code, 5, "{shell}: {:?}", run.stderr);
            assert!(run.stdout.contains(token), "{shell}: {:?}", run.stdout);
        });
    }
    let upgrade = silent.installed("0.1.4");
    each_shell(&upgrade, &["--upgrade", "--start"], |shell, run| {
        assert_eq!(run.code, 5, "{shell}: {:?}", run.stderr);
        assert!(!run.stdout.contains(token), "{shell}: {:?}", run.stdout);
    });
}

/// `stat` of a translated system gives its words in English only in the C locale, which the script
/// sets for its commands. Break: drop the `LC_ALL=C` of the script, or its export.
#[test]
fn a_translated_stat_is_read_in_the_c_locale() {
    for shell in shells().unwrap_or_default() {
        let rig = running_install().rig();
        let english = rig.bin.join("stat.english");
        std::fs::rename(rig.bin.join("stat"), &english).expect("the shim of stat moves");
        write_shim(
            &rig,
            "stat",
            &format!(
                "if [ \"${{LC_ALL:-}}\" != C ]; then echo 'Verzeichnis|0|755'; exit 0; fi\nexec '{}' \"$@\"\n",
                english.display()
            ),
        );
        let run = rig.run(&shell, &["--uninstall"], None, Duration::from_secs(120));
        assert_removed(shell.name, &run, false, &REMOVAL);
    }
}

/// An existing account and two existing roots, for a run of `install.sh` under the shims.
struct Existing {
    uid: u32,
    gid: u32,
    login_shell: &'static str,
    /// The text of `login.defs`, or None for no file.
    login_defs: Option<&'static str>,
    /// The owner and the mode of both roots, which are directories of the scratch tree.
    root: (u32, &'static str),
    /// The group ID of both roots.
    root_gid: u32,
    /// The roots are symbolic links.
    link: bool,
    /// The shim of `mv` fails.
    mv_fails: bool,
    /// `getent group tadoru` finds no group.
    no_group: bool,
    /// The group ID that `getent group tadoru` gives, or None for the primary group ID.
    group_gid: Option<u32>,
    /// What `id -G tadoru` prints, or None for the primary group ID.
    groups: Option<&'static str>,
    /// What `stat` prints for a root, in place of the table.
    stat_says: Option<&'static str>,
    /// The links point at nothing.
    dangling: bool,
}

impl Existing {
    /// A system account of uid 999, whose roots are 0750 and owned by it.
    fn system() -> Self {
        Self {
            uid: 999,
            gid: 999,
            login_shell: "/usr/sbin/nologin",
            login_defs: None,
            root: (999, "750"),
            root_gid: 999,
            link: false,
            mv_fails: false,
            no_group: false,
            group_gid: None,
            groups: None,
            stat_says: None,
            dangling: false,
        }
    }

    /// Runs `install.sh` as root, with the account and the roots of this description.
    fn run(&self, shell: &Shell) -> Run {
        let rig = Machine::new().rig();
        let bin = &rig.bin;
        let log = rig.log.display();
        let write = |name: &str, body: String| {
            // A shim is written while no other test forks, or the fork keeps it open for writing and
            // its run fails with `Text file busy`.
            let _guard = SPAWN.write().unwrap_or_else(PoisonError::into_inner);
            let file = bin.join(name);
            std::fs::write(
                &file,
                format!("#!/bin/sh\necho \"{name} $*\" >> '{log}'\n{body}"),
            )
            .expect("a shim");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755))
                .expect("the mode of a shim");
        };
        let (uid, gid, login_shell) = (self.uid, self.gid, self.login_shell);
        let group_gid = self.group_gid.unwrap_or(gid);
        let group_line = if self.no_group {
            "exit 2".to_string()
        } else {
            format!("echo 'tadoru:x:{group_gid}:'")
        };
        let groups = self.groups.map_or_else(|| gid.to_string(), str::to_string);
        write(
            "id",
            format!(
                "case \"$*\" in\n-u) echo 0 ;;\n'-u tadoru') echo {uid} ;;\n'-g tadoru') echo {gid} ;;\n'-G tadoru') echo {groups} ;;\ntadoru) ;;\n*) exit 64 ;;\nesac\n"
            ),
        );
        write(
            "getent",
            format!(
                "case \"$*\" in\n'passwd tadoru') echo 'tadoru:x:{uid}:{gid}::/nonexistent:{login_shell}' ;;\n'group tadoru') {group_line} ;;\n*) exit 2 ;;\nesac\n"
            ),
        );
        if self.mv_fails {
            write("mv", "echo 'mv: cannot move' >&2\nexit 1\n".to_string());
        }
        if let Some(says) = self.stat_says {
            write("stat", format!("echo '{says}'\n"));
        }
        // The roots are directories of the scratch tree, and `stat` answers from its table.
        let config = rig.work.join("config");
        let state = rig.work.join("state");
        let table = rig.log.with_file_name("stat.table");
        let mut stat = std::fs::read_to_string(&table).expect("the stat table");
        for root in [&config, &state] {
            if self.link {
                let target = rig.work.join("elsewhere");
                if !self.dangling {
                    std::fs::create_dir_all(&target).expect("a target");
                }
                std::os::unix::fs::symlink(&target, root).expect("a link");
            } else {
                std::fs::create_dir(root).expect("a root");
            }
            writeln!(
                stat,
                "{}|directory|{}|{}|{}",
                root.display(),
                self.root.0,
                self.root.1,
                self.root_gid
            )
            .unwrap();
        }
        std::fs::write(&table, stat).expect("the stat table");
        let defs = rig.work.join("login.defs");
        let defs_path = match self.login_defs {
            Some(text) => {
                std::fs::write(&defs, text).expect("login.defs");
                defs.display().to_string()
            }
            None => rig.work.join("no-login.defs").display().to_string(),
        };
        let text = installer_on_shims()
            .replacen(
                "CONFIG_ROOT=\"/etc/tadoru\"",
                &format!("CONFIG_ROOT=\"{}\"", config.display()),
                1,
            )
            .replacen(
                "STATE_ROOT=\"/var/lib/tadoru\"",
                &format!("STATE_ROOT=\"{}\"", state.display()),
                1,
            )
            .replacen(
                "LOGIN_DEFS=\"/etc/login.defs\"",
                &format!("LOGIN_DEFS=\"{defs_path}\""),
                1,
            );
        assert!(
            text.contains(&config.display().to_string()),
            "the roots moved"
        );
        assert!(text.contains(&defs_path), "login.defs moved");
        let binary = rig.work.join("tadoru");
        std::fs::write(&binary, "#!/bin/sh\nexit 0\n").expect("a binary");
        let script = rig.work.join("install.sh");
        std::fs::write(&script, text).expect("the script");
        std::fs::copy(
            installer_path().with_file_name("tadoru.service"),
            rig.work.join("tadoru.service"),
        )
        .expect("the unit");
        rig.run_file(
            shell,
            &script,
            &["--binary".to_string(), binary.display().to_string()],
            &[],
            None,
            Duration::from_secs(60),
        )
    }
}

/// A refusal of `install.sh` changes nothing: no account, no root, no unit and no binary.
fn assert_changed_nothing(shell: &str, run: &Run) {
    for command in ["useradd", "install", "mv", "systemctl"] {
        assert!(
            run.calls_of(command).is_empty(),
            "{shell}: {command} ran: {:?}",
            run.calls
        );
    }
}

/// An existing account of uid 0, or of primary group 0, is refused before anything is written.
/// Break: drop the test of the uid, or of the group.
#[test]
fn an_account_of_root_is_refused() {
    for shell in shells().unwrap_or_default() {
        for (uid, gid) in [(0, 0), (0, 999), (999, 0)] {
            let run = Existing {
                uid,
                gid,
                ..Existing::system()
            }
            .run(&shell);
            assert_eq!(run.code, 1, "{}: {uid}/{gid}: {:?}", shell.name, run.stderr);
            assert!(
                run.stderr.contains("with the rights of root"),
                "{}: {:?}",
                shell.name,
                run.stderr
            );
            assert_changed_nothing(shell.name, &run);
        }
    }
}

/// The unit runs with `Group=tadoru`, so a group of that name with the ID 0, or an account that is
/// in the group of root, is refused too. Break: drop the read of `getent group`, or of `id -G`.
#[test]
fn a_group_of_root_is_refused() {
    for shell in shells().unwrap_or_default() {
        for (group_gid, groups) in [
            (Some(0), None),
            (None, Some("999 0")),
            (None, Some("0 999")),
        ] {
            let run = Existing {
                group_gid,
                groups,
                ..Existing::system()
            }
            .run(&shell);
            let what = format!("{}: {group_gid:?} {groups:?}: {:?}", shell.name, run.stderr);
            assert_eq!(run.code, 1, "{what}");
            assert!(run.stderr.contains("rights of root"), "{what}");
            assert_changed_nothing(shell.name, &run);
        }
        // Groups that only contain a 0 in a longer number pass.
        let run = Existing {
            groups: Some("999 100 1000"),
            ..Existing::system()
        }
        .run(&shell);
        assert_eq!(run.code, 0, "{}: {:?}", shell.name, run.stderr);
    }
}

/// A group `tadoru` that is not there is refused with its own text. Break: drop the refusal.
#[test]
fn an_account_with_no_group_of_its_name_is_refused() {
    for shell in shells().unwrap_or_default() {
        let run = Existing {
            no_group: true,
            ..Existing::system()
        }
        .run(&shell);
        assert_eq!(run.code, 1, "{}: {:?}", shell.name, run.stderr);
        assert!(
            run.stderr
                .contains("the tadoru account is there and the tadoru group is not"),
            "{}: {:?}",
            shell.name,
            run.stderr
        );
        assert_changed_nothing(shell.name, &run);
    }
}

/// The unit runs with the group `tadoru`, which can differ from the primary group of the account,
/// so a root is judged by the group of that name. Break: compare with `id -g`.
#[test]
fn a_root_is_judged_by_the_group_the_unit_names() {
    for shell in shells().unwrap_or_default() {
        for (root_gid, refused) in [(100, true), (999, false)] {
            let run = Existing {
                gid: 100,
                group_gid: Some(999),
                root_gid,
                root: (999, "750"),
                ..Existing::system()
            }
            .run(&shell);
            let what = format!("{}: {root_gid}: {:?}", shell.name, run.stderr);
            if refused {
                assert_eq!(run.code, 1, "{what}");
                assert!(run.stderr.contains("chgrp tadoru"), "{what}");
                assert_changed_nothing(shell.name, &run);
            } else {
                assert_eq!(run.code, 0, "{what}");
            }
        }
    }
}

/// An existing account at or above `UID_MIN` is the account of a person, and it is refused. The
/// limit is 1000 where `login.defs` says nothing, and the file's own where it does.
/// Break: drop the comparison, or read no `login.defs`.
#[test]
fn an_account_of_a_person_is_refused() {
    for shell in shells().unwrap_or_default() {
        for (uid, defs, refused) in [
            (1000, None, true),
            (1001, None, true),
            (999, None, false),
            (
                600,
                Some("# UID_MIN 100\nUID_MIN\t500\nUID_MAX 60000\n"),
                true,
            ),
            (500, Some("UID_MIN 500\n"), true),
            (1500, Some("UID_MIN 2000\n"), false),
            (1500, Some("#UID_MIN 100\n"), true),
            // The last line has no newline.
            (600, Some("UID_MIN 500"), true),
        ] {
            let run = Existing {
                uid,
                gid: 999,
                login_defs: defs,
                root: (uid, "750"),
                ..Existing::system()
            }
            .run(&shell);
            let what = format!("{}: uid {uid}, {defs:?}: {:?}", shell.name, run.stderr);
            if refused {
                assert_eq!(run.code, 1, "{what}");
                assert!(run.stderr.contains("account of a person"), "{what}");
                assert_changed_nothing(shell.name, &run);
            } else {
                assert_eq!(run.code, 0, "{what}");
            }
        }
    }
}

/// A shell that allows a login is a warning, and the run goes on. Break: drop the warning, or warn
/// for `nologin` or `false` too.
#[test]
fn a_shell_that_allows_a_login_warns() {
    for shell in shells().unwrap_or_default() {
        for (login_shell, warns) in [
            ("/bin/bash", true),
            ("/bin/sh", true),
            ("", true),
            ("/usr/sbin/nologin", false),
            ("/sbin/nologin", false),
            ("/bin/false", false),
            ("/usr/bin/false", false),
        ] {
            let run = Existing {
                login_shell,
                ..Existing::system()
            }
            .run(&shell);
            let what = format!("{}: {login_shell:?}: {:?}", shell.name, run.stderr);
            assert_eq!(run.code, 0, "{what}");
            assert_eq!(run.stderr.contains("warning: the shell"), warns, "{what}");
            if warns {
                assert!(run.stderr.contains("not nologin or false"), "{what}");
            }
        }
    }
}

/// A root that others can read or write, that the group can write, that a stranger owns, or that is
/// a link, is refused before anything is written. Break: drop one of the four tests.
#[test]
fn a_root_that_others_can_reach_is_refused() {
    for shell in shells().unwrap_or_default() {
        for (owner, mode, link) in [
            (999, "777", false),
            (0, "777", false),
            (0, "700", false),
            (0, "750", false),
            (1000, "750", false),
            (1000, "700", false),
            (999, "770", false),
            (999, "720", false),
            (999, "755", false),
            (999, "754", false),
            (999, "752", false),
            (999, "2775", false),
            (999, "1777", false),
            (999, "7", false),
            (999, "750", true),
        ] {
            let run = Existing {
                root: (owner, mode),
                link,
                ..Existing::system()
            }
            .run(&shell);
            let what = format!("{}: {owner} {mode} {link}: {:?}", shell.name, run.stderr);
            assert_eq!(run.code, 1, "{what}");
            assert_eq!(run.stderr.contains("symbolic link"), link, "{what}");
            if owner == 0 && mode == "750" {
                assert!(run.stderr.contains("chown tadoru:tadoru"), "{what}");
            }
            assert!(run.stderr.contains("install.sh: "), "{what}");
            assert_changed_nothing(shell.name, &run);
        }
    }
}

/// A root whose group is another group is refused where its mode gives that group a right, and
/// passes where the group is root or the account, or the mode gives the group nothing.
/// Break: drop the test of the group, or test it where the group digit is 0.
#[test]
fn a_root_of_another_group_is_refused() {
    for shell in shells().unwrap_or_default() {
        for (gid, mode, refused) in [
            (100, "750", true),
            (100, "710", true),
            (999, "750", false),
            (100, "700", false),
            (0, "750", false),
        ] {
            let run = Existing {
                root_gid: gid,
                root: (999, mode),
                ..Existing::system()
            }
            .run(&shell);
            let what = format!("{}: {gid} {mode}: {:?}", shell.name, run.stderr);
            if refused {
                assert_eq!(run.code, 1, "{what}");
                assert!(
                    run.stderr.contains("chgrp tadoru") && run.stderr.contains("chmod 700"),
                    "{what}"
                );
                assert_changed_nothing(shell.name, &run);
            } else {
                assert_eq!(run.code, 0, "{what}");
            }
        }
    }
}

/// A root whose owner or mode `stat` does not give as numbers is refused, and so is a link that
/// points at nothing. Break: let junk pass, or test `-d` before `-L`.
#[test]
fn a_root_that_cannot_be_read_or_leads_nowhere_is_refused() {
    for shell in shells().unwrap_or_default() {
        for says in [
            "directory|root|0|750",
            "directory|999|0|rwx",
            "directory|999||750",
            "directory|||",
            "",
        ] {
            let run = Existing {
                stat_says: Some(says),
                ..Existing::system()
            }
            .run(&shell);
            let what = format!("{}: {says:?}: {:?}", shell.name, run.stderr);
            assert_eq!(run.code, 1, "{what}");
            assert!(
                run.stderr.contains("cannot read the owner and the mode"),
                "{what}"
            );
            assert_changed_nothing(shell.name, &run);
        }
        let run = Existing {
            link: true,
            dangling: true,
            ..Existing::system()
        }
        .run(&shell);
        assert_eq!(run.code, 1, "{}: {:?}", shell.name, run.stderr);
        assert!(
            run.stderr.contains("symbolic link"),
            "{}: {:?}",
            shell.name,
            run.stderr
        );
        assert_changed_nothing(shell.name, &run);
    }
}

/// A root that an operator narrowed to 0700, or that has the setgid bit, passes.
/// Break: demand 0750.
#[test]
fn a_root_of_mode_0700_passes() {
    for shell in shells().unwrap_or_default() {
        for (owner, mode) in [
            (999, "700"),
            (999, "750"),
            (999, "710"),
            (999, "2750"),
            (999, "500"),
            (999, "1750"),
        ] {
            let run = Existing {
                root: (owner, mode),
                ..Existing::system()
            }
            .run(&shell);
            let what = format!("{}: {owner} {mode}: {:?}", shell.name, run.stderr);
            assert_eq!(run.code, 0, "{what}");
            assert!(
                run.stdout.contains("keeps its own owner and mode"),
                "{what}"
            );
            assert!(run.stderr.is_empty(), "{what}");
        }
    }
}

/// The unit and `daemon-reload` come before the rename of the binary, so a stop of `mv` leaves the
/// new unit with the old binary, and the next run with `--upgrade` installs again.
/// Break: put the rename back before the unit.
#[test]
fn a_stop_at_the_rename_leaves_the_new_unit_and_the_old_binary() {
    for shell in shells().unwrap_or_default() {
        let run = Existing {
            mv_fails: true,
            ..Existing::system()
        }
        .run(&shell);
        assert_eq!(run.code, 1, "{}: {:?}", shell.name, run.stderr);
        let at = |prefix: &str| {
            run.calls
                .iter()
                .position(|call| call.starts_with(prefix))
                .unwrap_or_else(|| panic!("{}: no {prefix}: {:?}", shell.name, run.calls))
        };
        let unit = at("install -o root -g root -m 0644 ");
        let reload = at("systemctl daemon-reload");
        let binary = at("install -o root -g root -m 0755 ");
        let rename = at("mv -f /usr/bin/tadoru.new /usr/bin/tadoru");
        assert!(
            unit < reload && reload < binary && binary < rename,
            "{}: {:?}",
            shell.name,
            run.calls
        );
        assert!(
            run.stdout
                .contains("installed /etc/systemd/system/tadoru.service")
                && !run.stdout.contains("installed /usr/bin/tadoru"),
            "{}: {:?}",
            shell.name,
            run.stdout
        );
    }
    // The old binary is still the old version, so the script installs again, and it does not say
    // that nothing changed.
    let stopped = Machine::new()
        .installed("0.1.4")
        .with(|release| release.real_installer = true);
    each_shell(&stopped, &["--upgrade"], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert!(!run.stdout.contains("Nothing changed"), "{shell}");
        assert!(
            run.calls
                .iter()
                .any(|call| call == "mv -f /usr/bin/tadoru.new /usr/bin/tadoru"),
            "{shell}: {:?}",
            run.calls
        );
    });
}

/// The four states of a service: enabled or not, and running or not.
const STATES: [(&str, &str); 4] = [
    ("enabled", "active"),
    ("enabled", "inactive"),
    ("disabled", "active"),
    ("disabled", "inactive"),
];

/// The two commands of the start after an install or an upgrade.
const RESTART: &[&str] = &["systemctl enable tadoru", "systemctl restart tadoru"];

/// Where a call is in the log of a run, or the test fails.
fn position(shell: &str, run: &Run, call: &str) -> usize {
    run.calls
        .iter()
        .position(|logged| logged == call)
        .unwrap_or_else(|| panic!("{shell}: no call {call} in {:?}", run.calls))
}

/// Runs a machine under each shell with a deadline of its own, for a wait that pauses many times.
fn each_shell_within(
    machine: &Machine,
    args: &[&str],
    deadline: Duration,
    check: impl Fn(&str, &Run),
) {
    for shell in shells().unwrap_or_default() {
        let run = machine.run_with(&shell, args, None, deadline);
        check(shell.name, &run);
    }
}

/// After an install or an upgrade, `--start` enables the service and restarts it, in each of the
/// four states of the service, and only after the installer. A new install then names the setup
/// token, and an upgrade does not, nor the restart that the last block names without `--start`.
/// Root runs the same commands without sudo. Break: drop the enable, start in place of restart,
/// or keep the last block of a run without `--start`.
#[test]
fn start_after_an_install_enables_and_restarts_in_each_state() {
    each_shell(&Machine::new(), &["--start"], |shell, run| {
        assert_installed(shell, run, false);
        assert_started(shell, run, RESTART, false);
        assert!(
            run.said(
                "tadoru 0.2.0 is installed. --start enables the service, and starts it or restarts it"
            ),
            "{shell}: {:?}",
            run.stdout
        );
        let installer = run
            .calls
            .iter()
            .position(|call| call.starts_with("install.sh --binary "))
            .expect("the installer");
        assert!(
            installer < position(shell, run, "systemctl enable tadoru"),
            "{shell}: the service started before the install: {:?}",
            run.calls
        );
        assert!(
            run.stdout.ends_with(
                "tadoru-install: the first start writes the configuration into /etc/tadoru, and a one-time setup token that this command prints:\n  sudo cat /var/lib/tadoru/setup-token\n"
            ),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(!run.stdout.contains("Two commands start it"), "{shell}");
    });
    for (enabled, active) in STATES {
        let machine = Machine::new().installed("0.1.4").having(|installed| {
            installed.enabled = enabled;
            installed.active = active;
        });
        each_shell(&machine, &["--upgrade", "--start"], |shell, run| {
            assert_installed(shell, run, false);
            assert_started(shell, run, RESTART, false);
            assert!(
                !run.stdout.contains("setup-token"),
                "{shell}: {enabled} {active}"
            );
            assert!(
                !run.stdout.contains("keeps the old binary until a restart"),
                "{shell}: {enabled} {active}: {:?}",
                run.stdout
            );
        });
    }
    let mut root = Machine::new().installed("0.1.4").without("sudo");
    root.uid = 0;
    each_shell(&root, &["--upgrade", "--start"], |shell, run| {
        assert_installed(shell, run, true);
        assert_started(shell, run, RESTART, true);
        for call in [
            "timeout 300 systemctl enable tadoru",
            "timeout 300 systemctl restart tadoru",
            "timeout 10 env -i /usr/bin/tadoru health",
            "stat -L -c %d:%i /proc/4242/exe",
        ] {
            position(shell, run, call);
        }
    });
}

/// With the same version installed, `--start` installs nothing and downloads nothing past the
/// version. A service that is enabled and runs, as any state but inactive, failed or none counts,
/// is left as it is. Any other is enabled and started, and no state is restarted. Break: restart
/// in place of `enable --now`, or start a service that runs.
#[test]
fn start_with_the_same_version_starts_only_a_service_that_is_stopped() {
    for (enabled, active) in STATES
        .into_iter()
        .chain([("enabled", "activating"), ("enabled", "failed")])
    {
        let machine = Machine::new().installed("0.2.0").having(|installed| {
            installed.enabled = enabled;
            installed.active = active;
        });
        let left = enabled == "enabled" && matches!(active, "active" | "activating");
        let writes: &[&str] = if left {
            &[]
        } else {
            &["systemctl enable --now tadoru"]
        };
        // A rule for an install, so the flag changes nothing here, and the release has no signature.
        let unsigned = machine
            .clone()
            .with(|release| release.signature_fetch = Fetch::Missing);
        each_shell(
            &unsigned,
            &["--start", "--require-signature"],
            |shell, run| {
                assert_started(shell, run, writes, false);
                assert!(run.said(NOTHING_CHECKED), "{shell}: {:?}", run.stdout);
            },
        );
        each_shell(&machine, &["--start"], |shell, run| {
            assert_started(shell, run, writes, false);
            assert!(run.said(NOTHING_CHECKED), "{shell}: {:?}", run.stdout);
            assert!(
                run.said("tadoru 0.2.0 is installed, so this run installs nothing"),
                "{shell}: {:?}",
                run.stdout
            );
            assert_eq!(
                run.said("start: the service is enabled and runs, so it is left as it is"),
                left,
                "{shell}: {enabled} {active}"
            );
            assert!(run.calls_of("install.sh").is_empty(), "{shell}");
            assert!(!run.ran_the_binary(), "{shell}");
            assert!(
                addresses(run)
                    .iter()
                    .all(|address| *address == format!("{RELEASES}/latest")),
                "{shell}: {:?}",
                addresses(run)
            );
            assert!(
                !run.calls.iter().any(|call| call.contains("restart")),
                "{shell}: {enabled} {active}: {:?}",
                run.calls
            );
        });
    }
}

/// With no answer of `tadoru health` and no migration, the wait ends after 60 pauses of 2 seconds,
/// with the last 20 lines of the log read as root, and exit 5. The service is not stopped. The
/// log of the unit holds a `migrating` line of an earlier start, which does not hold the wait,
/// because the log of this run is read by its invocation. Break: wait 61 pauses, or read the log
/// of the migration with `-u`.
#[test]
fn the_wait_ends_at_120_seconds_without_an_answer() {
    let machine = Machine::new().serving(|service| service.health_after = None);
    each_shell(&machine, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "the service tadoru gave no answer to tadoru health in 120 seconds after the start.",
        );
        let todo = run.errors()[1];
        // The log of this start was read and shows no migration, so the second line names the
        // restart.
        assert!(
            todo.contains("tadoru 0.2.0 stays installed")
                && todo.contains("the log of this start shows no migration that still runs")
                && todo.contains("then run sudo systemctl restart tadoru")
                && !todo.contains("do not stop or restart"),
            "{shell}: {todo}"
        );
        assert_eq!(pauses(run), 60, "{shell}");
        assert_eq!(
            run.calls
                .iter()
                .filter(|call| *call == "sudo -n timeout 10 env -i /usr/bin/tadoru health")
                .count(),
            61,
            "{shell}"
        );
        position(
            shell,
            run,
            &format!(
                "sudo -n timeout 30 journalctl _SYSTEMD_INVOCATION_ID={INVOCATION} -n 200 -o cat --no-pager"
            ),
        );
        position(
            shell,
            run,
            &format!(
                "sudo -n timeout 30 journalctl _SYSTEMD_INVOCATION_ID={INVOCATION} -n 20 --no-pager"
            ),
        );
        assert!(
            !run.calls.iter().any(|call| call.contains("journalctl -u ")),
            "{shell}: the log of the unit in place of this start: {:?}",
            run.calls
        );
        assert!(
            run.stdout.contains(
                "tadoru-install: the last 20 lines of the log of this start of tadoru:\n  a line of the log of this start\n"
            ),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(
            !run.stdout
                .contains("tadoru-install: wait: a database migrates"),
            "{shell}: {:?}",
            run.stdout
        );
        assert_eq!(service_writes(run), RESTART, "{shell}");
        assert_installed(shell, run, false);
    });
}

/// A `migrating` line with no `migrated` line after it holds the wait past 120 seconds, with a
/// line every 15 pauses. The `migrated` line gives the server 60 pauses more, and an answer then
/// ends the wait. Both forms of the log count. Break: drop the read of the migration, or the
/// 60 pauses after it.
#[test]
fn a_migration_holds_the_wait_past_120_seconds() {
    for json in [false, true] {
        let machine = Machine::new().serving(|service| {
            service.health_after = Some(230);
            service.migrating_at = Some(10);
            service.migrated_at = Some(200);
            service.json_log = json;
        });
        each_shell_within(
            &machine,
            &["--start"],
            Duration::from_secs(300),
            |shell, run| {
                assert_started(shell, run, RESTART, false);
                assert_eq!(pauses(run), 230, "{shell}: json {json}");
                let waits = run
                    .stdout
                    .lines()
                    .filter(|line| line.starts_with("tadoru-install: wait: a database migrates"))
                    .count();
                assert_eq!(waits, 10, "{shell}: json {json}: {:?}", run.stdout);
                for line in [
                    "wait: a database migrates, after 120 seconds. Do not stop the server. The wait goes on for at most 1680 seconds more",
                    "wait: a database migrates, after 390 seconds. Do not stop the server. The wait goes on for at most 1410 seconds more",
                    "wait: the migration is done, after 420 seconds. The server has 120 seconds more to answer",
                ] {
                    assert!(run.said(line), "{shell}: json {json}: {line}");
                }
            },
        );
    }
}

/// The `migrated` line ends the wait 60 pauses after the poll that read it, where the server does
/// not answer: 330 seconds here. Break: hold the wait while any migration line is in the log.
#[test]
fn a_migrated_line_ends_the_wait() {
    let machine = Machine::new().serving(|service| {
        service.health_after = None;
        service.migrating_at = Some(10);
        service.migrated_at = Some(100);
    });
    each_shell_within(
        &machine,
        &["--start"],
        Duration::from_secs(300),
        |shell, run| {
            two_lines(
                shell,
                run,
                5,
                "the service tadoru gave no answer to tadoru health in 330 seconds after the start.",
            );
            assert_eq!(pauses(run), 165, "{shell}");
            assert!(
                run.said("wait: the migration is done, after 210 seconds. The server has 120 seconds more to answer"),
                "{shell}: {:?}",
                run.stdout
            );
        },
    );
}

/// A migration that never ends holds the wait for 900 pauses, 30 minutes, and no more. The run
/// then exits 5 and says not to stop the service. Break: drop the bound of 900.
#[test]
fn the_wait_never_passes_30_minutes() {
    let machine = Machine::new().serving(|service| {
        service.health_after = None;
        service.migrating_at = Some(0);
    });
    each_shell_within(
        &machine,
        &["--start"],
        Duration::from_secs(600),
        |shell, run| {
            two_lines(
                shell,
                run,
                5,
                "a database of the service still migrates after 30 minutes, and tadoru health gets no answer yet.",
            );
            assert!(
                run.errors()[1].contains("do not stop the service")
                    && run.errors()[1].contains("sudo journalctl -u tadoru -f"),
                "{shell}: {:?}",
                run.errors()
            );
            assert_eq!(pauses(run), 900, "{shell}");
            assert_eq!(service_writes(run), RESTART, "{shell}");
        },
    );
}

/// A service that systemd marks failed ends the wait at once. Break: drop the read of the state.
#[test]
fn a_service_that_failed_ends_the_wait_at_once() {
    let machine = Machine::new().serving(|service| {
        service.health_after = None;
        service.after_start = "failed";
    });
    each_shell(&machine, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "the service tadoru failed 0 seconds after the start: systemctl is-active says failed.",
        );
        assert_eq!(pauses(run), 0, "{shell}");
        assert!(
            run.said("the last 20 lines of the log of this start of tadoru:"),
            "{shell}"
        );
    });
}

/// The process of the service must run the binary of the install, by its device and inode read
/// through the link of the process as root. A process that runs another file is exit 5, and a
/// service that runs with the same version is not restarted for it. No file that a process number
/// names is run. Break: compare nothing, or run the file of the process.
#[test]
fn a_process_that_runs_another_binary_is_exit_5() {
    let other = Machine::new().serving(|service| service.serves_installed = false);
    each_shell(&other, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "the process 4242 of tadoru runs another file than the installed /usr/bin/tadoru, so it does not serve tadoru 0.2.0.",
        );
        assert!(
            run.errors()[1].contains("sudo systemctl restart tadoru"),
            "{shell}: {:?}",
            run.errors()
        );
        assert!(
            run.said("health: ok, revision 1, 0 of 0 blocklists serving, query log ready"),
            "{shell}"
        );
        assert!(
            run.said("the last 20 lines of the log of this start of tadoru:"),
            "{shell}"
        );
        position(shell, run, "sudo -n stat -L -c %d:%i /proc/4242/exe");
        position(shell, run, "stat -L -c %d:%i /usr/bin/tadoru");
        for call in &run.calls {
            assert!(
                !call.contains("/proc/") || call.contains("stat -L -c %d:%i /proc/4242/exe"),
                "{shell}: {call}"
            );
        }
    });
    let same = Machine::new()
        .installed("0.2.0")
        .having(|installed| {
            installed.enabled = "enabled";
            installed.active = "active";
        })
        .serving(|service| service.serves_installed = false);
    each_shell(&same, &["--start"], |shell, run| {
        assert_eq!(run.code, 5, "{shell}: {:?}", run.stderr);
        assert!(service_writes(run).is_empty(), "{shell}: {:?}", run.calls);
    });
    for pid in ["0", ""] {
        let none = Machine::new().serving(|service| service.main_pid = pid);
        each_shell(&none, &["--start"], |shell, run| {
            two_lines(
                shell,
                run,
                5,
                &format!(
                    "systemctl names no main process of tadoru (MainPID is \"{pid}\"), so the binary that it runs cannot be checked."
                ),
            );
            assert!(
                run.calls_of("sudo")
                    .iter()
                    .all(|call| !call.contains("/proc/")),
                "{shell}"
            );
        });
    }
}

/// A command of the service that fails, or does not finish in 300 seconds, is exit 5 with the
/// log, before any wait. The shim of `timeout` gives 1 second in place of 300 for the one that
/// hangs. Break: ignore the exit code of systemctl, or drop `timeout 300`.
#[test]
fn a_failed_command_of_the_service_is_exit_5() {
    for (machine, args, what) in [
        (
            Machine::new().serving(|service| service.fails = Some("restart")),
            &["--start"][..],
            "systemctl restart tadoru exited 1.",
        ),
        (
            Machine::new().serving(|service| service.fails = Some("enable")),
            &["--start"],
            "systemctl enable tadoru exited 1.",
        ),
        (
            Machine::new()
                .installed("0.2.0")
                .serving(|service| service.fails = Some("enable")),
            &["--start"],
            "systemctl enable --now tadoru exited 1.",
        ),
    ] {
        each_shell(&machine, args, |shell, run| {
            assert_eq!(run.code, 5, "{shell}: {what}: {:?}", run.stderr);
            let lines: Vec<&str> = run
                .errors()
                .into_iter()
                .filter(|line| line.starts_with("tadoru-install: "))
                .collect();
            assert_eq!(lines.len(), 2, "{shell}: {:?}", run.errors());
            assert!(lines[0].contains(what), "{shell}: {lines:?}");
            assert!(
                run.stderr.contains("Job for tadoru.service failed"),
                "{shell}: the error of systemctl"
            );
            assert_eq!(pauses(run), 0, "{shell}");
            assert!(
                !run.calls.iter().any(|call| call.ends_with("tadoru health")),
                "{shell}"
            );
            assert!(
                run.said("the last 20 lines of the log of tadoru:"),
                "{shell}"
            );
        });
    }
    // The restart never runs after a failed enable.
    each_shell(
        &Machine::new().serving(|service| service.fails = Some("enable")),
        &["--start"],
        |shell, run| {
            assert_eq!(service_writes(run), ["systemctl enable tadoru"], "{shell}");
        },
    );
    let mut hangs = Machine::new().serving(|service| service.fails = Some("hang"));
    hangs.timeout_secs = Some("1");
    each_shell(&hangs, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "systemctl enable tadoru did not finish in 300 seconds.",
        );
        position(shell, run, "sudo timeout 300 systemctl enable tadoru");
    });
}

/// The log is read as root, a line with a byte that is not printable shows as a placeholder, and a
/// log that cannot be read is said in one line before the two of the failure. Root reads it
/// without sudo. Break: print the lines of the log as they are, or read the log as the user.
#[test]
fn the_log_is_read_as_root_and_shown_safely() {
    let machine = Machine::new().serving(|service| service.health_after = None);
    each_shell(&machine, &["--start"], |shell, run| {
        assert_eq!(run.code, 5, "{shell}");
        assert!(
            run.stdout
                .contains("\n  (a text with characters that this script does not print)\n"),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(
            !run.stdout.contains('\u{1b}'),
            "{shell}: an escape reached the terminal"
        );
        assert!(
            run.stdout
                .contains("\n  the last line of the log of tadoru\n"),
            "{shell}"
        );
    });
    let unreadable = Machine::new().serving(|service| {
        service.health_after = None;
        service.log_fails = true;
    });
    each_shell(&unreadable, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "the service tadoru gave no answer to tadoru health in 120 seconds after the start.",
        );
        assert!(
            run.said("the log of this start of tadoru cannot be read as root, so it is not shown here: No journal files were found."),
            "{shell}: {:?}",
            run.stdout
        );
    });
    let mut root = machine.clone().without("sudo");
    root.uid = 0;
    each_shell(&root, &["--start"], |shell, run| {
        assert_eq!(run.code, 5, "{shell}");
        position(
            shell,
            run,
            &format!("timeout 30 journalctl _SYSTEMD_INVOCATION_ID={INVOCATION} -n 20 --no-pager"),
        );
        assert!(
            run.errors()[1].contains("then run systemctl restart tadoru"),
            "{shell}: {:?}",
            run.errors()
        );
    });
}

/// `--check-only` stops before root, so `--start` with it starts nothing: no sudo, no command of
/// the service, no wait. Break: start the service before the stop of `--check-only`.
#[test]
fn check_only_never_starts_the_service() {
    for (machine, args) in [
        (Machine::new(), &["--start", "--check-only"][..]),
        (
            Machine::new().installed("0.2.0"),
            &["--start", "--check-only"],
        ),
        (
            Machine::new().installed("0.1.4"),
            &["--start", "--upgrade", "--check-only"],
        ),
    ] {
        each_shell(&machine, args, |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {args:?}: {:?}", run.stderr);
            assert!(
                run.said("every check passed. Nothing was installed."),
                "{shell}: {args:?}"
            );
            assert!(run.calls_of("sudo").is_empty(), "{shell}: {args:?}");
            assert!(service_writes(run).is_empty(), "{shell}: {args:?}");
            assert_eq!(pauses(run), 0, "{shell}: {args:?}");
            assert!(run.calls_of("journalctl").is_empty(), "{shell}: {args:?}");
            assert!(
                !run.calls.iter().any(|call| call.ends_with("tadoru health")),
                "{shell}: {args:?}"
            );
        });
    }
}

/// The start needs `journalctl` and `sleep`, and check 6 asks for them only with `--start`.
/// Break: drop them from the tools of the start.
#[test]
fn the_tools_of_the_start_are_asked_for_with_start() {
    refused(
        &Machine::new().without("journalctl"),
        &["--start"],
        1,
        "a tool of the install and the start is missing: journalctl (systemd).",
    );
    refused(
        &Machine::new().without("sleep"),
        &["--start"],
        1,
        "a tool of the install and the start is missing: sleep (coreutils).",
    );
    passes(&Machine::new().without("journalctl").without("sleep"), &[]);
}

/// A service that crashes and restarts is a new invocation at each start, with a migrating line
/// in each. That is not a migration that runs: the wait ends with exit 5 at the first poll that
/// sees the new invocation, long before 900 pauses, and says that the service restarted. A count
/// of restarts that grows ends it too, where the invocation stays. Break: drop the read of the
/// run, or compare only the count.
#[test]
fn a_crash_loop_ends_the_wait() {
    let changing = Machine::new().serving(|service| {
        service.health_after = None;
        service.migrating_at = Some(0);
        service.invocation = "changes";
    });
    each_shell(&changing, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "the service tadoru restarted at least once since the start, 0 seconds ago, so it stops as it starts.",
        );
        assert!(
            run.errors()[1].contains("also where it follows a migrating line"),
            "{shell}: {:?}",
            run.errors()
        );
        assert_eq!(pauses(run), 0, "{shell}");
        assert!(
            !run.stdout
                .contains("tadoru-install: wait: a database migrates"),
            "{shell}"
        );
        assert!(
            run.said("the last 20 lines of the log of this start of tadoru:"),
            "{shell}"
        );
    });
    let counting = Machine::new().serving(|service| {
        service.health_after = None;
        service.restarts_after = Some(5);
    });
    each_shell(&counting, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "the service tadoru restarted 3 times since the start, 10 seconds ago, so it stops as it starts.",
        );
        assert_eq!(pauses(run), 5, "{shell}");
    });
}

/// Where the log of this start cannot be read, the wait says that it cannot see a migration, and
/// the failure at 120 seconds says to look for a migrating line before a restart. Break: drop the
/// line, or keep the old second line.
#[test]
fn a_log_of_the_start_that_cannot_be_read_is_said() {
    let machine = Machine::new().serving(|service| {
        service.health_after = None;
        service.run_log_fails = true;
    });
    each_shell(&machine, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "the service tadoru gave no answer to tadoru health in 120 seconds after the start.",
        );
        assert!(
            run.said(
                "wait: the log of this start cannot be read, so the wait cannot see a migration"
            ),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(
            run.errors()[1].contains("do not stop or restart the service"),
            "{shell}"
        );
    });
}

/// An invocation that is not 32 lower-case hex digits is never put into a command: the log of the
/// start is not read, the run says so, and the wait ends at 120 seconds. Break: drop the check of
/// the invocation.
#[test]
fn an_invocation_that_does_not_read_is_never_used() {
    for invocation in [
        "0123456789abcdef0123456789abcde",
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcde; x",
    ] {
        let machine = Machine::new().serving(|service| {
            service.health_after = None;
            service.invocation = invocation;
        });
        each_shell(&machine, &["--start"], |shell, run| {
            two_lines(
                shell,
                run,
                5,
                "the service tadoru gave no answer to tadoru health in 120 seconds after the start.",
            );
            assert!(
                !run.calls
                    .iter()
                    .any(|call| call.contains("_SYSTEMD_INVOCATION_ID")),
                "{shell}: {invocation}: {:?}",
                run.calls
            );
            assert!(
                run.said(
                    "wait: the log of this start cannot be read, so the wait cannot see a migration"
                ),
                "{shell}: {invocation}"
            );
            assert_eq!(pauses(run), 60, "{shell}: {invocation}");
        });
    }
}

/// A main process that is not a number is never put into a path: no file under `/proc` is read,
/// and the run is exit 5. Break: drop the check of the number.
#[test]
fn a_main_process_that_is_not_a_number_is_never_used() {
    for pid in ["self", "12 34", "-1"] {
        let machine = Machine::new().serving(|service| service.main_pid = pid);
        each_shell(&machine, &["--start"], |shell, run| {
            two_lines(
                shell,
                run,
                5,
                &format!(
                    "systemctl names no main process of tadoru (MainPID is \"{pid}\"), so the binary that it runs cannot be checked."
                ),
            );
            assert!(
                !run.calls.iter().any(|call| call.contains("/proc/")),
                "{shell}: {pid}: {:?}",
                run.calls
            );
        });
    }
}

/// sudo that keeps no password between commands stops the start right after `sudo true`, with a
/// second line of its own: the service is installed and started, and the script as root has the
/// wait run. sudo that no longer keeps the password during the wait stops it at the next end of
/// the wait. In both, the log of the failure is read with `sudo -n`, never with a sudo that asks,
/// and the refusal of sudo is named. Break: run the wait with plain sudo, drop either check, or
/// read the log of a failure with a sudo that asks.
#[test]
fn a_password_that_sudo_no_longer_keeps_ends_the_start() {
    let mut gone = Machine::new();
    gone.sudo_kept_until = Some(0);
    each_shell(&gone, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "sudo -n true exited 1 right after sudo true: sudo keeps no password between commands here, so the wait cannot run.",
        );
        let todo = run.errors()[1];
        assert!(
            todo.contains("tadoru 0.2.0 is installed and started")
                && todo.contains("sudo tadoru health")
                && todo.contains("sudo sh tadoru-install.sh --start")
                && !todo.contains("again with --start"),
            "{shell}: {todo}"
        );
        assert_eq!(pauses(run), 0, "{shell}");
        assert!(
            !run.calls.iter().any(|call| call.ends_with("tadoru health")),
            "{shell}"
        );
        assert_eq!(service_writes(run), RESTART, "{shell}");
        position(
            shell,
            run,
            "sudo -n timeout 30 journalctl -u tadoru -n 20 --no-pager",
        );
        assert!(
            !run.calls
                .iter()
                .any(|call| call == "sudo timeout 30 journalctl -u tadoru -n 20 --no-pager"),
            "{shell}: the log was read with a sudo that asks: {:?}",
            run.calls
        );
        assert!(
            run.said("the log of tadoru cannot be read as root, so it is not shown here: sudo: a password is required"),
            "{shell}: {:?}",
            run.stdout
        );
    });
    let mut lapses = Machine::new().serving(|service| service.health_after = None);
    lapses.sudo_kept_until = Some(30);
    each_shell(&lapses, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "sudo -n true exited 1: sudo asks for the password again, and the wait cannot ask for it.",
        );
        let todo = run.errors()[1];
        assert!(
            todo.contains("timestamp_timeout") && !todo.contains("minutes"),
            "{shell}: {todo}"
        );
        assert_eq!(pauses(run), 60, "{shell}");
        assert!(
            run.said("the log of this start of tadoru cannot be read as root, so it is not shown here: sudo: a password is required"),
            "{shell}: {:?}",
            run.stdout
        );
    });
    // sudo true itself fails, where no command of the service asked before it: exit 5, and the
    // log is not read with a sudo that asks again.
    let mut refused = Machine::new().installed("0.2.0").having(|installed| {
        installed.enabled = "enabled";
        installed.active = "active";
    });
    refused.sudo_fails = true;
    each_shell(&refused, &["--start"], |shell, run| {
        // sudo writes its own refusal above the two lines.
        assert_eq!(run.code, 5, "{shell}: {:?}", run.stderr);
        let lines: Vec<&str> = run
            .errors()
            .into_iter()
            .filter(|line| line.starts_with("tadoru-install: "))
            .collect();
        assert_eq!(lines.len(), 2, "{shell}: {:?}", run.errors());
        assert!(
            lines[0].contains("sudo true exited 1, so the start cannot run its commands as root."),
            "{shell}: {lines:?}"
        );
        assert!(
            run.stderr.contains("sudo: 3 incorrect password attempts"),
            "{shell}"
        );
        assert_eq!(
            run.calls_of("sudo")[0],
            "sudo true",
            "{shell}: {:?}",
            run.calls
        );
        assert!(
            !run.calls
                .iter()
                .any(|call| call == "sudo timeout 30 journalctl -u tadoru -n 20 --no-pager"),
            "{shell}: {:?}",
            run.calls
        );
        position(
            shell,
            run,
            "sudo -n timeout 30 journalctl -u tadoru -n 20 --no-pager",
        );
        assert_eq!(pauses(run), 0, "{shell}");
    });
}

/// Where the log of this start was read and shows no migration, the failure at 120 seconds names
/// the restart. Where it could not be read, the failure says to look for a migration first and
/// not to stop or restart the service. Break: keep one second line for both.
#[test]
fn the_failure_at_120_seconds_follows_what_the_log_of_the_start_showed() {
    let read = Machine::new().serving(|service| service.health_after = None);
    each_shell(&read, &["--start"], |shell, run| {
        assert_eq!(run.code, 5, "{shell}");
        let todo = run.errors()[1];
        assert!(
            todo.contains("the log of this start shows no migration that still runs")
                && todo.contains(
                    "Fix what the log above names, then run sudo systemctl restart tadoru"
                )
                && !todo.contains("First look"),
            "{shell}: {todo}"
        );
    });
    let unread = Machine::new().serving(|service| {
        service.health_after = None;
        service.run_log_fails = true;
    });
    each_shell(&unread, &["--start"], |shell, run| {
        assert_eq!(run.code, 5, "{shell}");
        let todo = run.errors()[1];
        assert!(
            todo.contains(
                "First look in the log above for a migrating line with no migrated line after it"
            ) && todo.contains("do not stop or restart the service")
                && !todo.contains("shows no migration"),
            "{shell}: {todo}"
        );
        // The last lines shown are those of this start.
        assert!(
            run.said("the last 20 lines of the log of this start of tadoru:"),
            "{shell}: {:?}",
            run.stdout
        );
    });
}

/// With the same version, a start from a stop ends with the command that prints the setup token,
/// and a service that ran before does not. Break: drop the line.
#[test]
fn a_same_version_start_from_a_stop_names_the_setup_token() {
    for (enabled, active, token) in [
        ("disabled", "inactive", true),
        ("enabled", "inactive", true),
        ("disabled", "active", false),
        ("enabled", "active", false),
    ] {
        let machine = Machine::new().installed("0.2.0").having(|installed| {
            installed.enabled = enabled;
            installed.active = active;
        });
        each_shell(&machine, &["--start"], |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
            assert_eq!(
                run.stdout.ends_with(
                    "it wrote the configuration into /etc/tadoru, and a one-time setup token that this command prints:\n  sudo cat /var/lib/tadoru/setup-token\n"
                ),
                token,
                "{shell}: {enabled} {active}: {:?}",
                run.stdout
            );
        });
    }
}

/// Near the bound of 30 minutes, the time after a migration is what is left, and the wait still
/// ends at 900 pauses. Break: give 60 pauses past the bound.
#[test]
fn the_time_after_a_migration_never_passes_the_bound() {
    let machine = Machine::new().serving(|service| {
        service.health_after = None;
        service.migrating_at = Some(0);
        service.migrated_at = Some(890);
    });
    each_shell_within(
        &machine,
        &["--start"],
        Duration::from_secs(600),
        |shell, run| {
            two_lines(
                shell,
                run,
                5,
                "the service tadoru gave no answer to tadoru health in 1800 seconds after the start.",
            );
            assert_eq!(pauses(run), 900, "{shell}");
            assert!(
                run.said("wait: a database migrates, after 1770 seconds. Do not stop the server. The wait goes on for at most 30 seconds more"),
                "{shell}: {:?}",
                run.stdout
            );
        },
    );
}

/// Where `stat` cannot read the binary, that is its own failure, and the file of the process is
/// not read. Break: compare an empty answer with the file of the process.
#[test]
fn a_binary_that_stat_cannot_read_is_its_own_failure() {
    let machine = Machine::new().serving(|service| service.binary_stat_fails = true);
    each_shell(&machine, &["--start"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "stat cannot read the device and the inode of /usr/bin/tadoru, so the binary that the service runs cannot be checked.",
        );
        assert!(
            !run.calls.iter().any(|call| call.contains("/proc/")),
            "{shell}"
        );
    });
}

/// The `case` of the script that reads a line of the log, taken out of `start_step`.
fn migration_case() -> String {
    let text = std::fs::read_to_string(script_path()).expect("the script");
    let lines: Vec<&str> = text.lines().collect();
    let from = lines
        .iter()
        .position(|line| line.trim() == "case $journal_line in")
        .expect("the case of a line of the log");
    let to = from
        + lines[from..]
            .iter()
            .position(|line| line.trim() == "esac" && line.len() - line.trim_start().len() == 4)
            .expect("the end of the case");
    lines[from..=to].join("\n")
}

/// The lines of the open of a store that the real server writes, in one form of its log: the
/// first `migrating` line and the first `migrated` line after it.
fn real_migration_lines(json: bool) -> (String, String) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let config = dir.path().join("config");
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&config).expect("the config root");
    std::fs::create_dir_all(&runtime).expect("the runtime root");
    std::fs::write(
        config.join("node.toml"),
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\n",
            common::port()
        ),
    )
    .expect("node.toml");
    let mut process = spawned(
        Command::new(env!("CARGO_BIN_EXE_tadoru"))
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--runtime-dir")
            .arg(&runtime)
            .env_remove("TADORU_LOG")
            .env_remove("RUST_LOG")
            .env("TADORU_LOG_FORMAT", if json { "json" } else { "text" })
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
    );
    let stdout = process.stdout.take().expect("standard output");
    // On a thread with a bound, so that a server that writes no such line fails the test.
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut migrating = None;
        for line in std::io::BufRead::lines(std::io::BufReader::new(stdout)) {
            let Ok(line) = line else { break };
            if !line.contains("state::open") {
                continue;
            }
            if migrating.is_none() && line.contains("migrating") {
                migrating = Some(line);
            } else if migrating.is_some() && line.contains("migrated") {
                let _ = sent.send((migrating.take().unwrap_or_default(), line));
                break;
            }
        }
    });
    let found = received.recv_timeout(Duration::from_secs(60));
    let _ = process.kill();
    let _ = process.wait();
    found
        .unwrap_or_else(|_| panic!("the server wrote no migrating and migrated lines, json {json}"))
}

/// The patterns of the script read the lines that the real server writes, in the text form and in
/// the JSON form: a `migrating` line alone is a migration that runs, and a `migrated` line after it
/// ends it. Break: change the text of a pattern, or the target of the lines.
#[test]
fn the_patterns_of_the_wait_read_the_lines_of_the_real_server() {
    let case = migration_case();
    for json in [false, true] {
        let (migrating, migrated) = real_migration_lines(json);
        for shell in shells().unwrap_or_default() {
            let dir = tempfile::tempdir().expect("a scratch directory");
            let file = dir.path().join("read.sh");
            let body = format!(
                "pending=0\nwhile IFS= read -r journal_line; do\n{case}\ndone < \"$1\"\necho $pending\n"
            );
            std::fs::write(&file, body).expect("the reader");
            for (text, expected) in [
                (format!("{migrating}\n"), "1"),
                (format!("{migrating}\n{migrated}\n"), "0"),
                ("a line of the start\n".to_string(), "0"),
            ] {
                let input = dir.path().join("log");
                std::fs::write(&input, &text).expect("the log");
                let output = spawned(
                    Command::new(&shell.path)
                        .args(shell.args)
                        .arg(&file)
                        .arg(&input)
                        .env_clear()
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped()),
                )
                .wait_with_output()
                .expect("the shell runs");
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout).trim(),
                    expected,
                    "{}: json {json}: {text:?}: {}",
                    shell.name,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

/// The commands of a whole removal, in their order, as root runs them.
const REMOVAL: [&str; 5] = [
    "timeout 300 systemctl disable --now tadoru",
    "rm -f -- /usr/bin/tadoru",
    "rm -f -- /etc/systemd/system/tadoru.service",
    "timeout 300 systemctl daemon-reload",
    "timeout 300 systemctl reset-failed tadoru",
];

/// The commands that the removal ran as root: each call of `sudo` without it, or for root the
/// calls of `rm` and the calls of `timeout 300`, in their order.
fn removal_calls(run: &Run, root: bool) -> Vec<&str> {
    run.calls
        .iter()
        .map(String::as_str)
        .filter_map(|call| {
            if root {
                (call.starts_with("rm ") || call.starts_with("timeout 300 ")).then_some(call)
            } else {
                call.strip_prefix("sudo ")
            }
        })
        .collect()
}

/// The commands of the removal ran, as root, through `sudo` for another user and with none for
/// root, and nothing else changed the machine: nothing fetched, unpacked or installed, no
/// temporary directory, and no command that names a root or the account.
fn assert_removed(shell: &str, run: &Run, root: bool, removal: &[&str]) {
    assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
    assert_eq!(run.stderr, "", "{shell}");
    assert_eq!(
        removal_calls(run, root),
        removal,
        "{shell}: the commands of the removal"
    );
    if root {
        assert!(run.calls_of("sudo").is_empty(), "{shell}: root ran sudo");
    }
    // Each command ran once, under its own name too, so the shim of each logged it.
    let rm: Vec<&str> = removal
        .iter()
        .copied()
        .filter(|call| call.starts_with("rm "))
        .collect();
    assert_eq!(run.calls_of("rm"), rm, "{shell}");
    let writes: Vec<&str> = removal
        .iter()
        .filter_map(|call| call.strip_prefix("timeout 300 "))
        .collect();
    assert_eq!(service_writes(run), writes, "{shell}");
    for command in [
        "curl",
        "tar",
        "gzip",
        "sha256sum",
        "mktemp",
        "install",
        "install.sh",
        "useradd",
        "userdel",
        "groupdel",
        "journalctl",
        "sleep",
        "tadoru",
    ] {
        assert!(
            run.calls_of(command).is_empty(),
            "{shell}: the removal called {command}: {:?}",
            run.calls
        );
    }
    for call in &run.calls {
        for root_or_account in [
            "/etc/tadoru",
            "/var/lib/tadoru",
            "/run/tadoru",
            "userdel",
            "groupdel",
        ] {
            assert!(
                !call.contains(root_or_account),
                "{shell}: a call names {root_or_account}: {call}"
            );
        }
    }
    assert!(run.leftover.is_empty(), "{shell}: {:?}", run.leftover);
    assert!(
        !run.stdout.contains("disk: "),
        "{shell}: the removal measured the disk"
    );
    let sudo = if root { "" } else { "sudo " };
    assert!(
        run.stdout.ends_with(&format!(
            "tadoru-install: the configuration in /etc/tadoru, the state in /var/lib/tadoru and the account tadoru stay. These commands remove them, and nothing brings them back:\n  \
             {sudo}rm -rf /etc/tadoru /var/lib/tadoru\n  {sudo}userdel tadoru\n"
        )),
        "{shell}: {:?}",
        run.stdout
    );
}

/// The removal stopped with exit 5: the last two lines of standard error are the two lines of the
/// script, the first with `what`, and the lines above them are the errors of the command that
/// failed, which the script lets through.
fn removal_failed(shell: &str, run: &Run, what: &str) {
    assert_eq!(run.code, 5, "{shell}: {what}: {:?}", run.stderr);
    let lines = run.errors();
    let ours: Vec<&&str> = lines
        .iter()
        .filter(|line| line.starts_with("tadoru-install: "))
        .collect();
    assert_eq!(ours.len(), 2, "{shell}: {what}: {lines:?}");
    assert!(
        lines.len() >= 2
            && lines[lines.len() - 2..]
                .iter()
                .all(|line| line.starts_with("tadoru-install: ")),
        "{shell}: {what}: the two lines come last: {lines:?}"
    );
    assert!(
        ours[0].contains(what),
        "{shell}: {what} is not in {:?}",
        ours[0]
    );
}

/// A machine with `tadoru 0.2.0` and its unit, enabled and running.
fn running_install() -> Machine {
    Machine::new().installed("0.2.0").having(|installed| {
        installed.active = "active";
        installed.enabled = "enabled";
    })
}

/// `--uninstall` stops and disables the service, removes the binary and the unit, and reloads
/// systemd, as root, in that order. It reads what is installed with the checks of an install,
/// downloads nothing and keeps the roots and the account, whose commands it prints and never
/// runs. A second run finds nothing to remove. Break: remove the unit before the stop, or run
/// `rm -rf` of the roots.
#[test]
fn uninstall_stops_the_service_and_removes_the_binary_and_the_unit() {
    let mut root = running_install().without("sudo");
    root.uid = 0;
    for (machine, is_root) in [(running_install(), false), (root, true)] {
        for runner in shells().unwrap_or_default() {
            let rig = machine.rig();
            let run = rig.run(&runner, &["--uninstall"], None, Duration::from_secs(120));
            let shell = runner.name;
            assert_removed(shell, &run, is_root, &REMOVAL);
            for line in [
                "existing install: tadoru 0.2.0 and its unit, active and enabled",
                "every check passed. The removal runs as root next",
                "remove: systemctl disable --now tadoru, which stops the service",
                "remove: /usr/bin/tadoru",
                "remove: /etc/systemd/system/tadoru.service, then systemctl daemon-reload",
                "remove: systemctl reset-failed tadoru, so no failed state of the service stays",
                "removed: /usr/bin/tadoru and /etc/systemd/system/tadoru.service, so tadoru 0.2.0 is no longer installed",
            ] {
                assert!(run.said(line), "{shell}: no `{line}` in {:?}", run.stdout);
            }
            // The stop comes first, and the reload of systemd last.
            let at = |call: &str| position(shell, &run, call);
            assert!(
                at("systemctl disable --now tadoru") < at("rm -f -- /usr/bin/tadoru")
                    && at("rm -f -- /etc/systemd/system/tadoru.service")
                        < at("systemctl daemon-reload"),
                "{shell}: {:?}",
                run.calls
            );
            // The binary of the install was read before anything was removed.
            assert!(
                at("env -i /usr/bin/tadoru --version") < at("rm -f -- /usr/bin/tadoru"),
                "{shell}"
            );
            let state = |name: &str| {
                std::fs::read_to_string(rig.log.with_file_name(name)).expect("the service state")
            };
            assert_eq!(state("service.active"), "inactive\n", "{shell}");
            assert_eq!(state("service.enabled"), "disabled\n", "{shell}");
            // The paths are gone for stat, so a second run removes nothing.
            let again = rig.run(&runner, &["--uninstall"], None, Duration::from_secs(120));
            assert_eq!(again.code, 0, "{shell}: {:?}", again.stderr);
            assert!(
                again.said("existing install: none")
                    && again
                        .said("every check passed. Nothing is installed, so nothing is removed."),
                "{shell}: {:?}",
                again.stdout
            );
            assert!(removal_calls(&again, is_root).is_empty(), "{shell}");
            assert!(again.calls_of("rm").is_empty(), "{shell}");
        }
    }
}

/// A half install loses what it has: a unit with no binary loses the unit and its service, and a
/// binary with no unit loses the binary alone, with no command of systemctl. Break: drop the
/// condition on the unit, and systemctl disables a service that has no unit.
#[test]
fn uninstall_removes_what_a_half_install_left() {
    let unit_only = Machine::new().having(|installed| installed.unit = true);
    each_shell(&unit_only, &["--uninstall"], |shell, run| {
        assert_removed(
            shell,
            run,
            false,
            &[
                "timeout 300 systemctl disable --now tadoru",
                "rm -f -- /etc/systemd/system/tadoru.service",
                "timeout 300 systemctl daemon-reload",
                "timeout 300 systemctl reset-failed tadoru",
            ],
        );
        assert!(
            run.said("removed: /etc/systemd/system/tadoru.service"),
            "{shell}: {:?}",
            run.stdout
        );
    });
    let binary_only = Machine::new()
        .installed("0.2.0")
        .having(|installed| installed.unit = false);
    each_shell(&binary_only, &["--uninstall"], |shell, run| {
        assert_removed(shell, run, false, &["rm -f -- /usr/bin/tadoru"]);
        assert!(
            run.said("removed: /usr/bin/tadoru, so tadoru 0.2.0 is no longer installed"),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(run.calls_of("systemctl").is_empty(), "{shell}");
    });
}

/// The path of the copy that the installer renames onto the binary.
const COPY: &str = "/usr/bin/tadoru.new";

/// The removal also takes the copy that an install left where it stopped before its rename, whole,
/// or empty where the stop came at once, beside an install and alone. `--check-only` names it. A
/// second run finds nothing. Break: drop the removal of the copy, take a whole copy alone, or look
/// for it only where a binary is there.
#[test]
fn uninstall_removes_the_copy_that_an_install_left() {
    let with_copy = |mut machine: Machine, kind: &'static str, mode: &'static str| {
        machine.paths.insert(COPY.to_string(), (kind, 0, mode));
        machine
    };
    let mut whole = REMOVAL.to_vec();
    whole.insert(2, "rm -f -- /usr/bin/tadoru.new");
    let alone = ["rm -f -- /usr/bin/tadoru.new"];
    let mut root = with_copy(running_install(), "regular file", "755").without("sudo");
    root.uid = 0;
    for (machine, is_root, removal, removed) in [
        (
            with_copy(running_install(), "regular file", "755"),
            false,
            &whole[..],
            "/usr/bin/tadoru and /usr/bin/tadoru.new and /etc/systemd/system/tadoru.service",
        ),
        (
            root,
            true,
            &whole,
            "/usr/bin/tadoru and /usr/bin/tadoru.new and /etc/systemd/system/tadoru.service",
        ),
        (
            with_copy(Machine::new(), "regular empty file", "600"),
            false,
            &alone,
            COPY,
        ),
    ] {
        for runner in shells().unwrap_or_default() {
            let shell = runner.name;
            let rig = machine.rig();
            let checked = rig.run(
                &runner,
                &["--uninstall", "--check-only"],
                None,
                Duration::from_secs(120),
            );
            assert_eq!(checked.code, 0, "{shell}: {:?}", checked.stderr);
            assert!(
                checked.stdout.contains(&format!("removes {removed}\n")),
                "{shell}: {:?}",
                checked.stdout
            );
            assert!(checked.calls_of("rm").is_empty(), "{shell}");
            std::fs::write(&rig.log, "").expect("an empty log");
            let run = rig.run(&runner, &["--uninstall"], None, Duration::from_secs(120));
            assert_removed(shell, &run, is_root, removal);
            assert!(
                run.said(
                    "leftover: /usr/bin/tadoru.new, the copy of an install that stopped before its rename"
                ) && run
                    .stdout
                    .contains(&format!("tadoru-install: removed: {removed}")),
                "{shell}: {:?}",
                run.stdout
            );
            std::fs::write(&rig.log, "").expect("an empty log");
            let again = rig.run(&runner, &["--uninstall"], None, Duration::from_secs(120));
            assert_eq!(again.code, 0, "{shell}: {:?}", again.stderr);
            assert!(
                again.said("every check passed. Nothing is installed, so nothing is removed."),
                "{shell}: {:?}",
                again.stdout
            );
            assert!(again.calls_of("rm").is_empty(), "{shell}");
        }
    }
    // An install writes over the copy, so it says nothing of it.
    let install = with_copy(Machine::new(), "regular file", "755");
    each_shell(&install, &[], |shell, run| {
        assert_installed(shell, run, false);
        assert!(!run.stdout.contains(COPY), "{shell}: {:?}", run.stdout);
    });
    // A copy that is still there after its removal is exit 5.
    let mut kept = with_copy(Machine::new(), "regular file", "755");
    kept.rm_keeps = true;
    each_shell(&kept, &["--uninstall"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "/usr/bin/tadoru.new is still there after the removal.",
        );
    });
}

/// A file at the name of the copy that the installer cannot have left stays, with a warning, and the
/// removal of the install goes on: a link, a directory, a file of another user, a file that others
/// can write, a file of a package, and a file whose package cannot be read. Break: drop one of the
/// checks of the copy, read it with links followed, or take each failure of `dpkg-query` for no owner.
#[test]
fn uninstall_keeps_a_file_that_is_not_the_copy_of_an_install() {
    for (kind, uid, mode, query) in [
        ("symbolic link", 0, "777", 1),
        ("directory", 0, "755", 1),
        ("regular file", 1000, "755", 1),
        ("regular file", 0, "775", 1),
        ("regular file", 0, "757", 1),
        ("regular file", 0, "755", 0),
        ("regular file", 0, "755", 2),
    ] {
        let mut machine = running_install().having(|installed| installed.query_of_copy = query);
        machine.paths.insert(COPY.to_string(), (kind, uid, mode));
        each_shell(&machine, &["--uninstall"], |shell, run| {
            let what = format!("{shell}: {kind} {uid} {mode} {query}");
            assert_eq!(run.code, 0, "{what}: {:?}", run.stderr);
            assert_eq!(removal_calls(run, false), REMOVAL, "{what}");
            let lines = run.errors();
            assert_eq!(lines.len(), 2, "{what}: {lines:?}");
            assert_eq!(
                lines[0],
                format!(
                    "tadoru-install: warning: /usr/bin/tadoru.new is not the copy that an install leaves, so it stays: a {kind} of uid {uid} with mode {mode}, or a file of a package, or its package cannot be read."
                ),
                "{what}"
            );
            assert!(!run.stdout.contains(COPY), "{what}: {:?}", run.stdout);
            // The shim of `stat` answers the same with `-L`, so the call shows that no link is
            // followed.
            let reads: Vec<&str> = run
                .calls_of("stat")
                .into_iter()
                .filter(|call| call.ends_with(COPY))
                .collect();
            assert_eq!(reads, [format!("stat -c %F|%u|%a {COPY}")], "{what}");
        });
    }
}

/// Where nothing is installed, the removal runs no command as root and exits 0.
#[test]
fn uninstall_of_nothing_removes_nothing() {
    each_shell(&Machine::new(), &["--uninstall"], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert!(
            run.said("every check passed. Nothing is installed, so nothing is removed."),
            "{shell}: {:?}",
            run.stdout
        );
        assert!(run.calls_of("sudo").is_empty(), "{shell}");
        assert!(run.calls_of("rm").is_empty(), "{shell}");
        assert!(service_writes(run).is_empty(), "{shell}");
        assert!(run.leftover.is_empty(), "{shell}");
    });
}

/// `--check-only` with `--uninstall` makes every check, reads the install, names what the removal
/// would remove, and removes nothing. Break: drop the stop of `--check-only` in the removal.
#[test]
fn uninstall_with_check_only_removes_nothing() {
    for (machine, line) in [
        (
            running_install(),
            "check only: the removal stops and disables the service tadoru, and removes /usr/bin/tadoru and /etc/systemd/system/tadoru.service",
        ),
        (
            Machine::new()
                .installed("0.2.0")
                .having(|installed| installed.unit = false),
            "check only: the removal removes /usr/bin/tadoru",
        ),
    ] {
        each_shell(&machine, &["--uninstall", "--check-only"], |shell, run| {
            assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
            assert!(run.said(line), "{shell}: {:?}", run.stdout);
            assert!(
                run.said("every check passed. Nothing was removed."),
                "{shell}"
            );
            assert!(run.calls_of("sudo").is_empty(), "{shell}");
            assert!(run.calls_of("rm").is_empty(), "{shell}");
            assert!(service_writes(run).is_empty(), "{shell}");
        });
    }
}

/// The removal refuses a binary that is not a build of this project, that a package owns, or that
/// root does not own alone, before any command as root. `--check-only` prints the same refusal
/// and exits 1. Break: skip the read of the existing install for `--uninstall`.
#[test]
fn uninstall_refuses_a_binary_that_is_not_of_this_project() {
    let mut other_owner = running_install();
    other_owner
        .paths
        .insert("/usr/bin/tadoru".to_string(), ("regular file", 1000, "755"));
    for (machine, what) in [
        (
            running_install().having(|installed| {
                installed.binary = Some(("other 1.0".to_string(), 0));
            }),
            "/usr/bin/tadoru prints \"other 1.0\" and exits 0",
        ),
        (
            running_install().having(|installed| installed.package = Some("tadoru-deb")),
            "/usr/bin/tadoru belongs to the package tadoru-deb.",
        ),
        (
            other_owner,
            "/usr/bin/tadoru is a regular file that belongs to uid 1000 and has mode 755.",
        ),
    ] {
        for args in [&["--uninstall"][..], &["--uninstall", "--check-only"]] {
            each_shell(&machine, args, |shell, run| {
                two_lines(shell, run, 1, what);
                assert!(run.calls_of("sudo").is_empty(), "{shell}: {what}");
                assert!(run.calls_of("rm").is_empty(), "{shell}: {what}");
                assert!(service_writes(run).is_empty(), "{shell}: {what}");
                assert!(!run.stdout.contains("Nothing was removed"), "{shell}");
                assert!(
                    !run.stdout.contains("check only: the removal"),
                    "{shell}: {what}: {:?}",
                    run.stdout
                );
            });
        }
    }
}

/// A command of the removal that fails, or that does not end in time, is exit 5 with two lines,
/// and nothing after it runs. A second run removes what is left. Break: drop the check of the
/// code of a command, and the removal goes on past a stop that failed.
#[test]
fn a_failed_removal_exits_5_and_a_second_run_finishes_it() {
    let cases: [(Machine, &str, usize); 5] = [
        (
            running_install().serving(|service| service.fails = Some("disable")),
            "the removal stopped: sudo timeout 300 systemctl disable --now tadoru exited 1.",
            1,
        ),
        (
            {
                let mut machine = running_install();
                machine.rm_fails = Some("/usr/bin/tadoru");
                machine
            },
            "the removal stopped: sudo rm -f -- /usr/bin/tadoru exited 1.",
            2,
        ),
        (
            running_install().serving(|service| service.fails = Some("daemon-reload")),
            "the removal stopped: sudo timeout 300 systemctl daemon-reload exited 1.",
            4,
        ),
        (
            {
                let mut machine = running_install().serving(|service| service.fails = Some("hang"));
                machine.timeout_secs = Some("1");
                machine
            },
            "the removal stopped: sudo timeout 300 systemctl disable --now tadoru did not finish in 300 seconds.",
            1,
        ),
        (
            {
                let mut machine = running_install();
                machine.sudo_fails = true;
                machine
            },
            "the removal stopped: sudo timeout 300 systemctl disable --now tadoru exited 1.",
            1,
        ),
    ];
    for (machine, what, ran) in &cases {
        each_shell(machine, &["--uninstall"], |shell, run| {
            removal_failed(shell, run, what);
            let second = if what.ends_with("did not finish in 300 seconds.") {
                "systemd can still be at the job. Check with sudo systemctl status tadoru, then run this again with --uninstall"
            } else {
                "the roots and the account stay, and so does what the removal did not reach yet."
            };
            assert!(
                run.errors()[run.errors().len() - 1].contains(second),
                "{shell}: {:?}",
                run.errors()
            );
            assert_eq!(
                removal_calls(run, false),
                REMOVAL[..*ran],
                "{shell}: {what}: the commands up to the one that failed"
            );
        });
    }
    // The unit cannot go at first: the binary is gone, and a second run, where rm works, removes
    // the unit and its service.
    let mut stuck = running_install();
    stuck.rm_fails = Some("/etc/systemd/system/tadoru.service");
    for shell in shells().unwrap_or_default() {
        let rig = stuck.rig();
        let run = rig.run(&shell, &["--uninstall"], None, Duration::from_secs(120));
        removal_failed(
            shell.name,
            &run,
            "the removal stopped: sudo rm -f -- /etc/systemd/system/tadoru.service exited 1.",
        );
        std::fs::write(rig.log.with_file_name("rm.fails"), "\n").expect("rm works again");
        let again = rig.run(&shell, &["--uninstall"], None, Duration::from_secs(120));
        assert_removed(
            shell.name,
            &again,
            false,
            &[
                "timeout 300 systemctl disable --now tadoru",
                "rm -f -- /etc/systemd/system/tadoru.service",
                "timeout 300 systemctl daemon-reload",
                "timeout 300 systemctl reset-failed tadoru",
            ],
        );
        assert!(
            again.said("existing install: the unit /etc/systemd/system/tadoru.service, and no binary /usr/bin/tadoru"),
            "{}: {:?}",
            shell.name,
            again.stdout
        );
    }
}

/// A path that is still there after its removal is exit 5. Break: drop the read of the paths
/// after the removal.
#[test]
fn a_path_that_stays_after_the_removal_is_exit_5() {
    let mut machine = running_install();
    machine.rm_keeps = true;
    each_shell(&machine, &["--uninstall"], |shell, run| {
        two_lines(
            shell,
            run,
            5,
            "/usr/bin/tadoru is still there after the removal.",
        );
        assert_eq!(removal_calls(run, false), REMOVAL, "{shell}");
        assert!(!run.stdout.contains("removed: "), "{shell}");
    });
}

/// `--uninstall` takes no argument of an install, so a line that mixes them removes nothing.
/// Break: drop the check of the arguments of the removal.
#[test]
fn uninstall_takes_no_argument_of_an_install() {
    // A machine that would be refused at the first check, so a late argument check would show.
    let mut darwin = Machine::new();
    darwin.os = "Darwin";
    for args in [
        &["--uninstall", "--start"][..],
        &["--start", "--uninstall"],
        &["--uninstall", "--upgrade"],
        &["--uninstall", "--version", "0.2.0"],
        &["--uninstall", "--from", "@release", "--version", "0.2.0"],
        &["--uninstall", "--require-signature"],
    ] {
        refused(
            &darwin,
            args,
            2,
            "--uninstall takes no --version, --from, --start, --upgrade or --require-signature.",
        );
    }
}

/// The removal fetches nothing, so it needs no tool of the fetch and no room on the disk. It
/// needs `systemctl` and `rm`, systemd and sudo, and `--check-only` goes past their refusals.
/// Break: ask for the tools of the fetch in a removal.
#[test]
fn uninstall_needs_the_tools_of_the_removal_alone() {
    let mut bare = running_install();
    for tool in [
        "curl",
        "tar",
        "gzip",
        "sha256sum",
        "mktemp",
        "install",
        "useradd",
    ] {
        bare = bare.without(tool);
    }
    bare.free.insert("*".to_string(), 1);
    each_shell(&bare, &["--uninstall"], |shell, run| {
        assert_removed(shell, run, false, &REMOVAL);
        assert!(run.said("tools: present"), "{shell}: {:?}", run.stdout);
    });
    let mut no_systemd = running_install();
    no_systemd.systemd = false;
    for (machine, what) in [
        (
            running_install().without("systemctl"),
            "systemctl (systemd)",
        ),
        (running_install().without("rm"), "rm (coreutils)"),
        (running_install().without("sudo"), "sudo is not installed"),
        (no_systemd, "systemd does not run as the init system"),
    ] {
        refused(&machine, &["--uninstall"], 1, what);
        each_shell(&machine, &["--uninstall", "--check-only"], |shell, run| {
            two_lines(shell, run, 1, what);
            assert!(
                run.stdout.contains("check only: the removal "),
                "{shell}: {what}: {:?}",
                run.stdout
            );
            assert!(run.calls_of("sudo").is_empty(), "{shell}");
            assert!(service_writes(run).is_empty(), "{shell}");
        });
    }
}

/// A service that a kill left failed loses its failed state after the removal, and a reset that
/// fails while systemd still lists it as failed is exit 5. A reset of a unit that is not loaded,
/// as for a service that stopped cleanly, is no failure. Break: drop the reset, or fail on every
/// code of it.
#[test]
fn the_removal_resets_a_failed_state_of_the_service() {
    let failed = Machine::new().installed("0.2.0").having(|installed| {
        installed.active = "failed";
        installed.enabled = "enabled";
    });
    for shell in shells().unwrap_or_default() {
        let rig = failed.rig();
        let run = rig.run(&shell, &["--uninstall"], None, Duration::from_secs(120));
        assert_removed(shell.name, &run, false, &REMOVAL);
        let state =
            std::fs::read_to_string(rig.log.with_file_name("service.active")).expect("the state");
        assert_eq!(state, "inactive\n", "{}", shell.name);
        assert!(
            run.calls_of("timeout")
                .iter()
                .all(|call| !call.contains("is-failed")),
            "{}: a reset that passed reads no failed state",
            shell.name
        );
    }
    // A clean stop: the reset finds no loaded unit, and the run reads that nothing failed.
    each_shell(&running_install(), &["--uninstall"], |shell, run| {
        assert_removed(shell, run, false, &REMOVAL);
        assert!(
            run.calls
                .iter()
                .any(|call| call == "timeout 30 systemctl is-failed --quiet tadoru"),
            "{shell}: {:?}",
            run.calls
        );
    });
    let stays = failed
        .clone()
        .serving(|service| service.fails = Some("reset-failed"));
    each_shell(&stays, &["--uninstall"], |shell, run| {
        removal_failed(
            shell,
            run,
            "the removal stopped: sudo timeout 300 systemctl reset-failed tadoru exited 1, and systemd still lists the service as failed.",
        );
        assert_eq!(removal_calls(run, false), REMOVAL, "{shell}");
    });
}

/// The tools that root alone runs, `install` and `useradd`, count where they are in a directory
/// of the programs of root that the path of the user lacks, as `/usr/sbin` on Debian 12. A tool
/// that is nowhere is still refused, and the path of the script does not change: the other tools
/// are still looked up on the path of the user alone. Break: look up `useradd` on the path of the
/// user alone.
#[test]
fn a_tool_of_root_in_sbin_alone_passes_check_6() {
    let mut sbin = Machine::new();
    sbin.in_sbin = vec!["useradd", "install"];
    passes(&sbin, &[]);
    each_shell(&sbin, &[], |shell, run| {
        assert!(run.said("tools: present"), "{shell}: {:?}", run.stdout);
    });
    // Nowhere at all.
    refused(
        &Machine::new().without("useradd"),
        &[],
        1,
        "useradd (passwd)",
    );
    // A tool that the user runs too counts on the path of the user alone.
    let mut systemctl = Machine::new();
    systemctl.in_sbin = vec!["systemctl"];
    refused(&systemctl, &[], 1, "systemctl (systemd)");
    // The path of the script stays as it was after the lookup: `sudo`, which the check of root
    // looks for later, is not found where it is only in sbin.
    let mut late = Machine::new();
    late.in_sbin = vec!["useradd", "sudo"];
    refused(&late, &[], 1, "sudo is not installed");
}
