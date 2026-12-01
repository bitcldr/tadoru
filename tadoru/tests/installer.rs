//! The install script `packaging/tadoru-install.sh`, run under `dash` and under `bash --posix` with
//! fake system commands on the `PATH`.
//!
//! The script reads the machine through a few commands: `uname`, `getconf`, `id`, `stat` and `df`.
//! Each test builds a machine out of shims that answer from the test, runs the script on it, and
//! reads the exit code and the two streams. One case per refusal sits beside a control that passes,
//! so a test cannot pass because the script refuses everything.
//!
//! The fetch reads a fixture release that the test builds in its scratch tree: a real archive, made
//! by `tar`, with a fake binary that logs its call and prints the line of the test, and its
//! `SHA256SUMS`. A fake `curl` answers each address of the release from it, so no test touches the
//! network. `tar`, `gzip`, `sha256sum`, `mktemp` and `rm` are shims that log their call and run the
//! real tool, so the checks of the archive run on real bytes.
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

use sha2::{Digest, Sha256};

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
];

/// The commands whose shim runs the real tool, after it logs the call.
const PASSED_ON: &[&str] = &["tar", "gzip", "sha256sum", "mktemp", "rm"];

/// The commands that change a machine or fetch from one. A refusal of a check of the machine
/// comes before every one of them.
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
];

/// The commands of the install. This version of the script calls none of them.
const INSTALLING: &[&str] = &["install", "useradd", "systemctl", "sudo"];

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
    /// Fails with an error line that holds an escape sequence of the terminal.
    FailsOddly,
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
    archive_fetch: Fetch,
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
            archive_fetch: Fetch::Whole,
        }
    }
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
    /// The release that the fetch finds.
    release: Release,
}

/// A scratch tree with the shims, the script and the fixture release of one machine, which can run
/// the script many times.
struct Rig {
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

    /// The same machine with a change of its release.
    fn with(mut self, change: impl FnOnce(&mut Release)) -> Self {
        change(&mut self.release);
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
        for made in [&bin, &work, &tmp, &release, &stage] {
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

        let (archive, sum) = self.build_release(&stage, &release, &log);
        let version = self.release.version;
        let mut curl_table = String::new();
        if let Some(latest) = &self.release.latest {
            writeln!(curl_table, "{RELEASES}/latest|redirect|{latest}").unwrap();
        }
        for (name, fetch) in [
            ("SHA256SUMS", self.release.sums_fetch),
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
            };
            let file = release.join(name);
            let half = std::fs::metadata(&file).map_or(0, |meta| meta.len() / 2);
            writeln!(
                curl_table,
                "{RELEASES}/download/v{version}/{name}|{action}|{}|{half}",
                file.display()
            )
            .unwrap();
        }
        std::fs::write(root.join("curl.table"), curl_table).expect("the curl table");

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
        let source = script_path();
        std::fs::copy(&source, &script)
            .unwrap_or_else(|error| panic!("{}: {error}", source.display()));
        Rig {
            _dir: dir,
            bin,
            work,
            tmp,
            log,
            release,
            archive,
            sum,
        }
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
                                "#!/bin/sh\necho \"tadoru $*\" >> '{}'\n{}printf '%s\\n' '{}'\nexit {}\n",
                                log.display(),
                                fixture.dies_on.map_or_else(String::new, |signal| format!(
                                    "kill -{signal} $$\n"
                                )),
                                fixture.says,
                                fixture.exit
                            ),
                            0o755,
                        ),
                        Some("install.sh") => ("#!/bin/sh\nexit 0\n".to_string(), 0o755),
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
        let made = Command::new(real("tar"))
            .arg("-czf")
            .arg(release.join(&archive))
            .arg("-C")
            .arg(stage)
            .args(&names)
            .status()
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
            // The address is the last argument. The table names what to answer for it, and any
            // other address is 404.
            "curl" => format!(
                "out=''\nurl=''\n\
                 while [ $# -gt 0 ]; do\n\
                 \tcase $1 in\n\
                 \t-o) out=$2; shift 2 ;;\n\
                 \t-w | --retry | --max-time | --proto) shift 2 ;;\n\
                 \t*) url=$1; shift ;;\n\
                 \tesac\n\
                 done\n\
                 while IFS='|' read -r address action file half; do\n\
                 \t[ \"$address\" = \"$url\" ] || continue\n\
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
                 echo 'curl: (22) The requested URL returned error: 404' >&2\n\
                 exit 22\n",
                root.join("curl.table").display(),
                cp = real("cp"),
                head = real("head"),
            ),
            tool if PASSED_ON.contains(&tool) => format!("exec '{}' \"$@\"\n", real(tool)),
            _ => String::new(),
        };
        format!("{head}{body}")
    }
}

impl Rig {
    /// Runs the script. `@release` in the arguments is the directory of the fixture release.
    fn run(
        &self,
        shell: &Shell,
        args: &[&str],
        tmpdir: Option<&str>,
        deadline: std::time::Duration,
    ) -> Run {
        std::fs::write(&self.log, "").expect("the log");
        let release = self.release.display().to_string();
        let args: Vec<String> = args
            .iter()
            .map(|arg| arg.replace("@release", &release))
            .collect();
        let mut child = Command::new(&shell.path)
            .args(shell.args)
            .arg(self.work.join("tadoru-install.sh"))
            .args(&args)
            .env_clear()
            .env("PATH", &self.bin)
            .env(
                "TMPDIR",
                tmpdir.map_or_else(|| self.tmp.clone(), PathBuf::from),
            )
            .current_dir(&self.work)
            // A shell whose standard input is a socket reads the startup file of the user, even
            // in POSIX mode. So the script reads nothing.
            .stdin(Stdio::null())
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

/// No command of the install ran, and the temporary directory of the run is gone.
fn assert_installed_not(shell: &str, run: &Run) {
    for call in &run.calls {
        let name = call.split(' ').next().unwrap_or_default();
        assert!(
            !INSTALLING.contains(&name),
            "{shell}: the script called `{call}`"
        );
    }
    assert!(
        run.leftover.is_empty(),
        "{shell}: the run left {:?} in the temporary directory",
        run.leftover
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

/// The run passed every check.
fn passes(machine: &Machine, args: &[&str]) {
    each_shell(machine, args, |shell, run| {
        assert_eq!(run.code, 0, "{shell}: stderr was {:?}", run.stderr);
        assert!(
            run.stdout.contains("every check passed"),
            "{shell}: {:?}",
            run.stdout
        );
        assert_installed_not(shell, run);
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
            "version: 0.2.0, the latest release",
            "SHA256SUMS: one line names tadoru-0.2.0-linux-amd64.tar.gz",
            "checksum: tadoru-0.2.0-linux-amd64.tar.gz matches SHA256SUMS",
            "signature: none checked. SHA256SUMS proves that the download is whole, not who made it",
            "archive: the four files of a release",
            &format!("binary: tadoru 0.2.0 ({COMMIT}) runs on this machine"),
            "every check passed. This version of the script installs nothing yet.",
        ] {
            assert!(
                run.said(step),
                "{shell}: no line for `{step}` in {:?}",
                run.stdout
            );
        }
        assert_installed_not(shell, run);
        assert!(run.ran_the_binary(), "{shell}: the binary never ran");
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
    // deadline, so a loop fails the test where it would hang it. The check of the room passes,
    // and the temporary directory of the fetch then cannot be made there.
    for shell in shells().unwrap_or_default() {
        let machine = Machine::new();
        let run = machine.run_with(&shell, &[], Some("nope"), Duration::from_secs(60));
        two_lines(
            shell.name,
            &run,
            1,
            "the temporary directory nope takes no new directory",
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
        release.version = "0.2.0-dev.42";
        release.says = format!("tadoru 0.2.0-dev.42 ({COMMIT})");
        release.latest = None;
    });
    each_shell(&pinned, &["--version", "0.2.0-dev.42"], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert!(run.said("version: 0.2.0-dev.42"), "{shell}");
        assert_eq!(
            addresses(run),
            [
                download("0.2.0-dev.42", "SHA256SUMS"),
                download("0.2.0-dev.42", "tadoru-0.2.0-dev.42-linux-amd64.tar.gz"),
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
                run.errors()[1].contains("--version 0.2.0-dev.42"),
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
            2,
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
        format!("tadoru 0.2.0-dev.1 ({COMMIT})"),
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
            assert_installed_not(shell, run);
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

#[test]
fn require_signature_fails_where_no_signature_can_be_checked() {
    let args = ["--require-signature"];
    fetch_refused(
        &Machine::new(),
        &args,
        4,
        "--require-signature is set, and this script cannot check a signature of tadoru-0.2.0-linux-amd64.tar.gz yet.",
    );
    each_shell(&Machine::new(), &args, |shell, run| {
        // After the checksum, and before the archive is read.
        assert!(
            run.said("checksum: tadoru-0.2.0-linux-amd64.tar.gz matches SHA256SUMS"),
            "{shell}"
        );
        assert!(run.calls_of("tar").is_empty(), "{shell}");
    });
}

#[test]
fn uninstall_fetches_nothing() {
    each_shell(&Machine::new(), &["--uninstall"], |shell, run| {
        assert_eq!(run.code, 0, "{shell}: {:?}", run.stderr);
        assert!(
            run.said("every check passed. This version of the script removes nothing yet."),
            "{shell}"
        );
        assert_acted_not(shell, run);
    });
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
        ["need_tools fail \"of the fetch\" curl tar gzip sha256sum mktemp rm"],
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
            assert_installed_not(shell.name, &run);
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
    let mut child = Command::new(&shell.path)
        .args(shell.args)
        .arg(script)
        .arg("--version")
        .arg(version)
        .env_clear()
        .env("PATH", empty)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the shell runs");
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
