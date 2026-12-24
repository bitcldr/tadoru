//! `tadoru debug-bundle`: one small archive that a person can attach to a report of a bug.
//!
//! Each value in it is a constant of this program, a number, a word of a closed list or a stand-in,
//! such as `zone-1`. Only `--include-log-text` adds text of the server: warnings and errors of its log, in
//! a file of their own. The command opens no network socket and no file of a secret, takes no lock and
//! makes no root. It reads three answers from the socket of the server, and writes one new file.

use std::io::Write as _;
use std::path::PathBuf;

use config::{Bootstrap, RootArgs, Roots, Source};
use serde::Serialize;
use settings::shareable::StandIns;

use super::say;

mod configuration;
mod counters;
mod health;
mod live;
mod versions;

/// The number of the form of the archive, for a reader of it.
const FORMAT: u32 = 1;

/// What the archive says to the person who shares it and to the one who reads it.
const README: &str = "\
This archive describes a Tadoru server for a report of a bug.

READ IT BEFORE YOU SHARE IT. Each file is text. Nothing was sent anywhere.

manifest.json   What is here, and each part that is missing, with the reason.
versions.json   The versions of the command and of the server, the system, the
                memory and the free room.
config.json     The settings of the saved revision, and what the check says of each
                file of the config root.
health.json     The health of the server, with no words of a problem.
counters.txt    The metrics, in the text form of Prometheus.
log-places.json Each place in the source that logged a warning or an error, with a
                count. It holds no text of the log.
log-lines.txt   The text of the newest warnings and errors of the log. It is here only
                where the command had --include-log-text.
revisions.json  The newest changes of the configuration: which settings, and no value.

log-lines.txt is raw text with no stand-ins. It can hold names of accounts, names and
addresses of clients and of other servers, such as a forwarder, names of zones and of
their records, names that clients asked for, paths, and a secret that stands in a wrong
setting. An archive with this file is for you alone. The rest of this text is about the
other files.

A stand-in, such as zone-1 or private4-2, replaces each name and each address of
yours. One name has one stand-in in the whole archive. The label says what it is:
private4 is a private IPv4 address, and public6 is a public IPv6 address. The
numbers have no meaning outside this archive. Passwords, keys, notes, paths and
the names in your block and allow lists are not here. A text that this program
does not know shows as \"other\". A setting that no file sets shows as its default
or as null. A file that did not read has null in place of its settings. The end of a
certificate shows as its day alone.

In manifest.json, \"server\" says whether a connect to the socket of the server
worked: connected, not_connected, or unknown where the command cannot tell. The files
below config.json come from a running server alone, and only where it holds the state root.

In config.json, \"settings\" holds the saved revision: the one that a pointer on the
disk names. In manifest.json, \"same_revision\" says whether the server ran that
revision, and null says that this is not known. Where it is false, a zone that
changed its name can have two stand-ins. Some settings act only after a restart.
Where there is no saved revision, or where it does not read, \"settings\" holds the
files of the config root, and \"from\" says so.

\"config_root\" holds the check of each file as it is on the disk now.
\"same_as_saved\" says whether the saved revision holds the same bytes, and null
says that the two were not compared. The check reads one file at a time, so it
misses a conflict between two files.

Where manifest.json names bootstrap.toml as unreadable, that file did not say where
the state root and the runtime directory are. What this archive says of them can
then be about the default places and not about those of the server.
";

/// A part that the archive lacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Missing {
    part: &'static str,
    why: &'static str,
    /// How many entries of the part are not here.
    #[serde(skip_serializing_if = "Option::is_none")]
    left_out: Option<usize>,
}

impl Missing {
    const fn new(part: &'static str, why: &'static str) -> Self {
        Self {
            part,
            why,
            left_out: None,
        }
    }
}

/// The parts that a running server holds, in the order in which the command asks for them.
const LIVE: [&str; 6] = [
    "server version",
    "counters",
    "log places",
    LINES,
    "health",
    "revisions",
];

/// The part that only `--include-log-text` asks for.
const LINES: &str = "log lines";

/// What `--include-log-text` adds, for the person who asked for it.
const LOG_TEXT: &str = "--include-log-text adds log-lines.txt, the text of the newest warnings and \
    errors of the log. It is raw text with no stand-ins. It can hold names of accounts, names and \
    addresses of clients and of other servers, such as a forwarder, names of zones and of their \
    records, names that clients asked for, paths, and a secret that stands in a wrong setting. Do not \
    share this archive. Share a copy of log-lines.txt with these texts taken out";

#[derive(Serialize)]
struct Manifest<'a> {
    format: u32,
    made_at: i64,
    /// Whether a connect to the socket worked: `connected`, `not_connected`, or `unknown` where the
    /// socket does not say or where it can be that of another server.
    server: &'static str,
    /// Whether the server ran the saved revision, where both are known.
    same_revision: Option<bool>,
    /// Whether the command was asked for the text of the log.
    log_text: bool,
    files: Vec<Held<'a>>,
    missing: &'a [Missing],
}

#[derive(Serialize)]
struct Held<'a> {
    name: &'a str,
    bytes: usize,
}

/// Write the archive to `output`, or to a name with the time in the current directory.
/// `log_text` adds the text of the warnings and errors of the log.
pub fn debug_bundle(
    output: Option<PathBuf>,
    log_text: bool,
    args: &RootArgs,
) -> std::process::ExitCode {
    if log_text {
        warn(format_args!("{LOG_TEXT}"));
    }
    match written(output, log_text, args) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            warn(format_args!("{problem}"));
            std::process::ExitCode::FAILURE
        }
    }
}

/// One line of standard error. The program that read it can be gone, and that changes neither the
/// archive nor the exit code.
fn warn(what: std::fmt::Arguments) {
    let _ = writeln!(std::io::stderr(), "tadoru debug-bundle: {what}");
}

fn written(output: Option<PathBuf>, log_text: bool, args: &RootArgs) -> Result<(), String> {
    // Where the flags name the state root, the owner is known before any file is read.
    let named = Roots::resolve(args, &Bootstrap::default());
    if named.state.source != Source::Default {
        reachable(&named)?;
    }
    // A damaged `bootstrap.toml` can be the bug, so it does not stop the report.
    let read = Bootstrap::read_for_report(&Roots::bootstrap_path(args));
    let damaged = read.as_ref().err().map(ToString::to_string);
    let roots = Roots::resolve(args, &read.unwrap_or_default());
    if let Some(error) = &damaged {
        warn(format_args!("{error}"));
        warn(format_args!(
            "using the state root {} and the runtime directory {} instead, which the flags and the \
             compiled-in defaults give",
            roots.state.path.display(),
            roots.runtime.path.display()
        ));
    }
    reachable(&roots)?;

    let at = state::backup::now();
    let folder = format!("tadoru-debug-{}", state::backup::stamp(at));
    let output = output.unwrap_or_else(|| PathBuf::from(format!("{folder}.tar.gz")));
    let (files, missing) = parts(&roots, damaged.is_some(), log_text, at.value())?;
    state::debug_archive::write(
        &output,
        &[&roots.config.path, &roots.state.path],
        &folder,
        &files,
        at,
    )
    .map_err(|error| error.to_string())?;

    say(format_args!("wrote {}", output.display()));
    for (name, bytes) in &files {
        say(format_args!("  {name}, {} bytes", bytes.len()));
    }
    say(format_args!(
        "the user {} owns the file, and its mode is 0600",
        rustix::process::geteuid()
    ));
    say(format_args!("read it before you share it"));
    let mut err = std::io::stderr().lock();
    for Missing { part, why, .. } in &missing {
        let _ = writeln!(err, "missing: {part} ({why})");
    }
    Ok(())
}

/// Refuse an account that does not own the state root, and roots that are not there. A server that
/// never started has no state root, and the owner of the config root counts then.
fn reachable(roots: &Roots) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;

    let me = rustix::process::geteuid();
    for (kind, root) in [("state", &roots.state.path), ("config", &roots.config.path)] {
        let owner = match std::fs::metadata(root) {
            Ok(found) => found.uid(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("{}: {error}", root.display())),
        };
        if me.is_root() || owner == me.as_raw() {
            return Ok(());
        }
        return Err(format!(
            "the {kind} root {} belongs to the user {owner}, and this command reads it. Run it as \
             that user or as root",
            root.display()
        ));
    }
    Err(format!(
        "there is no config root at {} and no state root at {}. Name them with --data-dir, or with \
         --config-dir and --state-dir",
        roots.config.path.display(),
        roots.state.path.display()
    ))
}

/// The files of the archive, each by its name and its bytes.
type Files = Vec<(&'static str, Vec<u8>)>;

/// The files of the archive in their order, and what is missing. `damaged` says that
/// `bootstrap.toml` did not read.
fn parts(
    roots: &Roots,
    damaged: bool,
    log_text: bool,
    made_at: i64,
) -> Result<(Files, Vec<Missing>), String> {
    // Before the read of the saved revision, so the server is one of the directory that was read.
    let state_root = live::state_root(&roots.state.path);
    let mut missing = Vec::new();
    if damaged {
        missing.push(Missing::new("bootstrap.toml", "unreadable"));
    }
    // One value of stand-ins serves every file. The configuration comes first, because it gives the
    // id and the name of a zone one stand-in, and the server gives one of the two.
    let mut stand_ins = StandIns::default();
    let configuration = configuration::read(roots, &mut stand_ins, &mut missing);
    // The damaged file can name another runtime directory, so the socket of the default one can be
    // that of another server.
    let live = if damaged && roots.runtime.source != Source::Flag {
        live::Live::none("unknown", "not_asked", log_text)
    } else {
        live::read(roots, state_root.as_ref(), log_text, &mut stand_ins)?
    };
    let same_revision = configuration
        .revision()
        .zip(live.revision)
        .map(|(saved, served)| saved == served);
    let mut versions = versions::Versions::read(roots);
    versions.server = live.version;
    let unmeasured = versions.unmeasured();
    missing.extend(unmeasured.map(|part| Missing::new(part, "not_measured")));
    missing.extend(live.missing);
    let mut files = vec![
        ("README.txt", README.as_bytes().to_vec()),
        ("versions.json", json(&versions)?),
        ("config.json", json(&configuration)?),
    ];
    files.extend(live.files);
    let manifest = Manifest {
        format: FORMAT,
        made_at,
        server: live.server,
        same_revision,
        log_text,
        files: files
            .iter()
            .map(|(name, bytes)| Held {
                name,
                bytes: bytes.len(),
            })
            .collect(),
        missing: &missing,
    };
    let manifest = json(&manifest)?;
    files.insert(1, ("manifest.json", manifest));
    Ok((files, missing))
}

/// `value` as lines, because a person reads the file.
fn json(value: &impl Serialize) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
