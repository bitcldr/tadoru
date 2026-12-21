//! `tadoru config validate`: a file checked as a running server would apply it, or read alone,
//! and its outcome in words or as JSON.

use super::config_command::SERVED_FILES;
use super::{
    Answer, ConfigManager, Outcome, Path, PathBuf, Roots, answering, asking, node_of, problem_type,
    running_bytes,
};
use tadoru_core::Revision;

/// Which file a name or a path means.
///
/// An absolute path is a path. A relative one that is not in the current directory is read
/// from the config root, which is what `edit` and `show` already mean by a name. Typing
/// `tadoru config validate server.toml` outside the config root used to answer "No such
/// file or directory" while `tadoru config edit server.toml` worked. Found by the
/// maintainer.
fn found(file: &Path, roots: &Roots) -> Result<PathBuf, String> {
    match std::fs::symlink_metadata(file) {
        Ok(_) => return Ok(file.to_path_buf()),
        // Not there is the one error that means "try the config root". A file that is there and
        // cannot be read has to say so: `exists()` answers false for a permission error too, so
        // the message sent an operator looking for a file they have. Review found that.
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{}: {error}", file.display()));
        }
        Err(_) => {}
    }
    // A relative path is tried in the config root as well. `server.toml` works from
    // anywhere, and a zone is `zones/home-arpa`, so the rule holds for a path with a
    // directory in front of it or the two files of a zone are the exception nobody expects.
    if file.is_relative() {
        // A path that climbs is refused rather than joined. `../../etc/x` under the config root
        // reads a file outside it while the message says the config root, and the name a file is
        // read by decides how it is read. Review found it.
        if file
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        {
            return Err(format!(
                "{} climbs out of the config root at {}. Pass the whole path instead",
                file.display(),
                roots.config.path.display()
            ));
        }
        let in_root = roots.config.path.join(file);
        // The same three answers as above, for the same reason: a file in the config root that
        // cannot be read is not a file that is absent, and saying it is absent sends an operator
        // looking for what they have.
        match std::fs::symlink_metadata(&in_root) {
            Ok(_) => return Ok(in_root),
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {error}", in_root.display()));
            }
            Err(_) => {}
        }
        return Err(format!(
            "{} is neither here nor in the config root at {}",
            file.display(),
            roots.config.path.display()
        ));
    }
    // The operating system's own words for it, which is what somebody typing a path
    // expects to read.
    Err(format!(
        "{}: {}",
        file.display(),
        std::io::Error::from(std::io::ErrorKind::NotFound)
    ))
}

/// Check one file, and change nothing.
///
/// No lock and no state root: this is the one to run in a pipeline before a
/// deployment, and it must work when the server is not installed yet.
///
/// A file that a running server takes over its socket, `server.toml` or `node.toml`, goes to the
/// dry run of that server, which checks it as its save would, against the whole configuration that
/// runs. Every other file, and every file
/// where no server answers, is read alone, as before. The answer says which it was.
///
/// `alone` reads every file alone, whatever runs: `--alone`.
pub(super) fn validate(file: &Path, roots: &Roots, json: bool, alone: bool) -> Outcome {
    let file = match found(file, roots) {
        Ok(file) => file,
        Err(problem) => return Outcome::Failed(problem),
    };
    let name = file.display().to_string();

    // A zone is two files, and neither says anything on its own: the records are read
    // against the apex that `zone.toml` names, and the directory holding them is the zone's
    // identity. So the argument is the zone's directory, and either file alone says which
    // directory to pass instead. `zone.toml` on its own answered "valid" at first, which
    // reported nothing about the records, the pair or the id. Review found that.
    if file.is_dir() {
        let why = if alone {
            Alone::Asked
        } else {
            Alone::NotServed("a zone")
        };
        return report(&name, json, &why, config::zone_root::check_one(&file));
    }
    if file
        .file_name()
        .is_some_and(|held| held == settings::zones::RECORDS || held == settings::zones::META)
    {
        let directory = match file.parent() {
            Some(directory) if !directory.as_os_str().is_empty() => directory.display().to_string(),
            // The file is a bare name, so the directory holding it is the one the operator is in.
            _ => String::from("."),
        };
        let problem = format!("is half a zone. Pass the zone's directory instead: {directory}");
        return refused(&name, json, &problem);
    }

    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) => return Outcome::Failed(format!("{}: {error}", file.display())),
    };

    // A name this build does not check reads as valid otherwise, because nothing looked
    // at it. That is a false pass in a deployment pipeline, which is the place this
    // command is for. Found by review.
    if !settings::checks_file(&file) {
        let known = settings::checked_files().join(" or ");
        let problem = format!("this build checks {known}, and not a file called this");
        if json {
            println!(
                "{{{},\"valid\":false,{}}}",
                json_field("file", &name),
                json_field("problem", &problem)
            );
            // A refusal, with `--json` or without. This answered 0 with `--json` once, so a
            // pipeline that read the exit code passed a file nothing looked at.
            return Outcome::FailedQuietly;
        }
        return Outcome::Failed(format!("{name}: {problem}"));
    }

    let warning = warning_of(&file, &text);
    let why = match check_route_of(&file) {
        _ if alone => Alone::Asked,
        None => Alone::NotServed("this file"),
        Some(route) => match answering(roots) {
            Ok(Some(server)) => match asking(server.check(route, &text)) {
                // The socket admits the server's own user and root. Another user who can reach
                // it gets 401 or 403, which says nothing about the file, so the file is read alone
                // and the answer says that the server did not let this user check (maintainer,
                // 2026-10-25).
                Ok(answer) if matches!(answer.status, 401 | 403) => {
                    Alone::NotLetIn(answer.problem())
                }
                // A server from before the dry run, an old process during an upgrade, answers with
                // the 404 of its fallback or a 405. That says nothing about the file either. The
                // 404 `file-missing` of the check itself is a refusal and goes on. Review found it.
                Ok(answer) if has_no_dry_run(&answer) => Alone::NoDryRun(answer.status),
                Ok(answer) => return checked_by_server(&file, json, &answer, warning.as_deref()),
                // A server that took the connection and gave no answer gave no check, and a
                // check changes nothing, so the file is read alone as with no server at all.
                Err(problem) => Alone::Unasked(problem),
            },
            Ok(None) => Alone::NoServer(roots.runtime.path.join(crate::socket::SOCKET)),
            // A socket this cannot reach, `EACCES` for one: `apply` must stop there, because it
            // would take a lock that a server holds, and `validate` takes no lock.
            Err(problem) => Alone::Unasked(problem),
        },
    };
    let deferred = deferred_check(&file, &why);
    report_deferring(
        &name,
        json,
        &why,
        settings::check_file(&file, &text),
        Said {
            deferred,
            warning: warning.as_deref(),
        },
    )
}

/// The warning that a pass of `file` with `text` gives beside "valid": a `node.toml` that loads
/// and holds a room under the least that a change takes, as the start logs it.
pub(super) fn warning_of(file: &Path, text: &str) -> Option<String> {
    (file.file_name().and_then(std::ffi::OsStr::to_str) == Some(settings::node::FILE))
        .then(|| settings::node::small_room_warning_of(text))
        .flatten()
}

/// The check of one file that `tadoru config apply` and `edit` make with the server stopped,
/// under the claim: `server.toml` against the routes of the `node.toml` that the write pairs it
/// with, that of the generation in force.
/// `tadoru config check` takes no lock and opens no store, so it checks the file alone, as the
/// commands that send a file to a running server do, and the write judges the routes under its
/// lock.
pub(super) fn check_file_stopped(
    manager: &ConfigManager,
    roots: &Roots,
    file: &Path,
    text: &str,
) -> Result<(), String> {
    if file.file_name().and_then(std::ffi::OsStr::to_str) != Some(settings::server::FILE) {
        return settings::check_file(file, text).map_err(|error| error.to_string());
    }
    let node = node_in_force(manager, &roots.config.path)?;
    settings::check_file_routed(file, text, node.routes()).map_err(|error| error.to_string())
}

/// The node settings in force under `manager`: the `node.toml` of the active generation, read as
/// its manifest records it, or the one of the config root where no generation is active, or the
/// defaults where neither is. An active generation whose `node.toml` is gone, or whose bytes are
/// not the recorded ones, is refused, never read as the defaults.
pub(super) fn node_in_force(
    manager: &ConfigManager,
    config_root: &Path,
) -> Result<settings::Node, String> {
    let current = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?;
    let file = config_root.join(settings::node::FILE);
    match (current, file.exists()) {
        (None, false) => Ok(settings::Node::default()),
        _ => node_of(
            running_bytes(manager, settings::node::FILE)?,
            current.map(Revision::value),
            &file,
        ),
    }
}

/// The dry run that checks a file of this name, where a running server serves one.
fn check_route_of(file: &Path) -> Option<&'static str> {
    let name = file.file_name()?;
    // A server from before `POST /api/blocking/check` answers it with the 404 `not-found` of its
    // fallback, and `has_no_dry_run` reads that file alone, with the reason.
    match name.to_str()? {
        settings::server::FILE => Some("/api/server/check"),
        settings::node::FILE => Some("/api/node/check"),
        settings::blocking::FILE => Some("/api/blocking/check"),
        settings::clients::FILE => Some("/api/clients/check"),
        _ => None,
    }
}

/// Why `validate` read a file alone, without a running server.
pub(super) enum Alone {
    /// `--alone` asked for it.
    Asked,
    /// A running server has no dry run of this, which the words name.
    NotServed(&'static str),
    /// Nothing answers on this socket.
    NoServer(PathBuf),
    /// The server could not be asked, with the problem.
    Unasked(String),
    /// The server answered 401 or 403: it does not let this user check, with its problem.
    NotLetIn(String),
    /// The server has no dry run of this file, by the status of its answer.
    NoDryRun(u16),
}

impl Alone {
    /// The reason, as words after "because".
    fn reason(&self) -> String {
        match self {
            Self::NotServed(what) => {
                format!("a running server checks {SERVED_FILES} over its socket, and not {what}")
            }
            Self::NoServer(socket) => format!("no server answers on {}", socket.display()),
            Self::Asked => String::from("--alone asks for that"),
            Self::Unasked(problem) => format!("the running server could not be asked: {problem}"),
            Self::NotLetIn(problem) => {
                format!("the running server did not let this user check it: {problem}")
            }
            Self::NoDryRun(status) => format!(
                "the running server has no dry run of this file: it answered {status}, as a \
                 server from before the dry run does"
            ),
        }
    }
}

/// Whether `answer` says that the server has no dry run at all: the 404 `not-found` of a path
/// it does not serve, or a 405 of a method that the path does not take.
fn has_no_dry_run(answer: &Answer) -> bool {
    answer.status == 405
        || (answer.status == 404 && problem_type(answer).as_deref() == Some("/problems/not-found"))
}

/// Say what the dry run of a running server said about `file`.
fn checked_by_server(file: &Path, json: bool, answer: &Answer, warning: Option<&str>) -> Outcome {
    let mut said = server_said(file, answer);
    if let (Some(warning), Ok(lines)) = (warning, said.text.as_mut()) {
        lines.push(format!("{}: {warning}", file.display()));
        if let Some(fields) = said.document.as_object_mut() {
            fields.insert("warning".into(), warning.into());
        }
    }
    if json {
        println!("{}", said.document);
    }
    match said.text {
        Ok(lines) => {
            if !json {
                for line in lines {
                    println!("{line}");
                }
            }
            Outcome::Done
        }
        Err(_) if json => Outcome::FailedQuietly,
        Err(problem) => Outcome::Failed(problem),
    }
}

/// What the command prints of an answer of the dry run: the document of `--json`, and the lines
/// of a pass or the sentence of a failure for a person.
struct ServerSaid {
    document: serde_json::Value,
    text: Result<Vec<String>, String>,
}

/// What the answer of the dry run says about `file`.
///
/// A 200 with a `CheckedChange` is a pass, with what the save would do. A 4xx is a refusal, as the
/// save would refuse the same request. A 5xx did not check the file: the server is stopping, busy,
/// or the check did not finish. Both fail, and only a refusal says `valid: false`, because a file
/// that nothing checked is not invalid. Review found that. A 2xx without an answer this reads is
/// a failure too: it says nothing about the file.
fn server_said(file: &Path, answer: &Answer) -> ServerSaid {
    let name = file.display().to_string();
    let document = serde_json::from_str::<serde_json::Value>(&answer.body).ok();
    let kind = problem_type(answer);
    if answer.ok() {
        if let Some(checked) = document.filter(serde_json::Value::is_object) {
            return ServerSaid {
                document: passed_json(&name, &checked),
                text: Ok(passed_lines(&name, &checked)),
            };
        }
        let problem = format!(
            "the running server answered {} with no answer of a check this reads, so this \
             cannot say whether the file is valid: {}",
            answer.status,
            answer.body.trim()
        );
        return ServerSaid {
            document: serde_json::json!({
                "file": name,
                "valid": false,
                "checked_by": "server",
                "status": answer.status,
                "problem": problem,
            }),
            text: Err(format!("{name}: {problem}")),
        };
    }

    let problem = answer.problem_about(file);
    if answer.status >= 500 {
        let mut unchecked = serde_json::json!({
            "file": name,
            "checked": false,
            "checked_by": "server",
            "status": answer.status,
            "problem": problem,
        });
        insert_type(&mut unchecked, kind.as_deref());
        return ServerSaid {
            document: unchecked,
            text: Err(format!(
                "The running server did not check {name}: {problem}"
            )),
        };
    }

    let owed = document
        .as_ref()
        .and_then(|document| document.get("results_owed"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let mut refusal = serde_json::json!({
        "file": name,
        "valid": false,
        "checked_by": "server",
        "status": answer.status,
        "problem": problem,
        "results_owed": owed,
    });
    insert_type(&mut refusal, kind.as_deref());
    let mut said = format!("{problem}\nThe running server refused {name} as its save would");
    if owed {
        said.push_str(&format!(". {OWED}"));
    }
    ServerSaid {
        document: refusal,
        text: Err(said),
    }
}

/// `"type"` in `document`, where the problem had one.
fn insert_type(document: &mut serde_json::Value, kind: Option<&str>) {
    if let Some(kind) = kind
        && let Some(fields) = document.as_object_mut()
    {
        fields.insert("type".into(), kind.into());
    }
}

/// What an answer that a zone owes a result means, in the words of the command line.
pub(super) const OWED: &str = "This answer is provisional: a zone owes the result of a change of its \
                    records, and the save settles that first, which can change the answer";

/// What a dry run does not see, in the words of the command line.
pub(super) const UNBOUND: &str = "The check binds no listener, so a port in use, or a port that the server \
                       may not take, is refused only when the change is applied";

/// The lines of a check that the running server passed, from its `CheckedChange`.
pub(super) fn passed_lines(name: &str, checked: &serde_json::Value) -> Vec<String> {
    let revision = checked.get("revision").and_then(serde_json::Value::as_u64);
    let mut lines = vec![match revision {
        Some(revision) => {
            format!("{name}: valid. The running server checked it against revision {revision}")
        }
        None => format!("{name}: valid. The running server checked it"),
    }];
    if checked
        .get("unchanged")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        let at = revision.map_or_else(String::new, |revision| format!(" {revision}"));
        lines.push(
            match checked.get("command").and_then(serde_json::Value::as_str) {
                Some(command) => format!(
                    "Revision{at} holds this change already, as command {command}, so applying it \
                 makes no revision"
                ),
                None => format!("Revision{at} runs this already, so applying it makes no revision"),
            },
        );
    }
    let waiting: Vec<&str> = checked
        .get("waits_for_restart")
        .and_then(serde_json::Value::as_array)
        .map(|names| names.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();
    if !waiting.is_empty() {
        lines.push(format!(
            "Applied, these wait for a restart: {}",
            waiting.join(", ")
        ));
    }
    if checked
        .get("results_owed")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        lines.push(OWED.to_string());
    }
    // Only the two files that name listeners bind one when applied.
    if Path::new(name)
        .file_name()
        .is_some_and(|held| held == settings::server::FILE || held == settings::node::FILE)
    {
        lines.push(UNBOUND.to_string());
    }
    lines
}

/// The JSON of a check that the running server passed: its `CheckedChange`, with the file, that
/// it passed, who checked it, and that no listener was bound.
fn passed_json(name: &str, checked: &serde_json::Value) -> serde_json::Value {
    let mut said = checked.clone();
    if let Some(fields) = said.as_object_mut() {
        fields.insert("file".into(), name.into());
        fields.insert("valid".into(), true.into());
        fields.insert("checked_by".into(), "server".into());
        fields.insert("listeners_bound".into(), false.into());
    }
    said
}

/// Say whether one file or one zone validated alone, where the caller reads it.
///
/// As JSON on standard output for a script, and as a sentence on standard error for a
/// person. Not both, and not `exit` from inside a helper, which review found here.
fn report(
    name: &str,
    json: bool,
    alone: &Alone,
    checked: Result<(), settings::ConfigError>,
) -> Outcome {
    report_deferring(name, json, alone, checked, Said::default())
}

/// What a check of a file read alone says beside "valid": what it left to the write, and a warning
/// about a value that loads.
#[derive(Default)]
pub(super) struct Said<'a> {
    pub(super) deferred: Option<&'a str>,
    pub(super) warning: Option<&'a str>,
}

/// [`report`], with what `said` holds beside "valid": what the check left to the write, in the
/// field `deferred` of `--json`, and a warning, in the field `warning`, each on a line after it.
fn report_deferring(
    name: &str,
    json: bool,
    alone: &Alone,
    checked: Result<(), settings::ConfigError>,
    said: Said<'_>,
) -> Outcome {
    let reason = alone.reason();
    match checked {
        Ok(()) => {
            print!("{}", valid_text(name, json, &reason, &said));
            Outcome::Done
        }
        Err(problem) if json => {
            println!("{}", alone_json(name, &reason, Some(&problem.to_string())));
            Outcome::FailedQuietly
        }
        Err(problem) => Outcome::Failed(format!(
            "{problem}\n{name} was read alone, because {reason}"
        )),
    }
}

/// What a check of `file` with no server to ask leaves to the write, said beside "valid": the
/// routes of the forwarders of `server.toml` through the outbound proxy, which the write holds to
/// the `node.toml` that it pairs the file with. `None` for `--alone`, which asks for the file
/// alone, and for every other file.
pub(super) fn deferred_check(file: &Path, alone: &Alone) -> Option<&'static str> {
    let server = file.file_name().and_then(std::ffi::OsStr::to_str) == Some(settings::server::FILE);
    (server && !matches!(alone, Alone::Asked)).then_some(
        "the routes of the forwarders through the outbound proxy were not checked. The write \
         checks them, against the node.toml of the configuration that it changes",
    )
}

/// What a check of a file read alone prints where it is valid, with what `said` holds.
pub(super) fn valid_text(name: &str, json: bool, reason: &str, said: &Said<'_>) -> String {
    let notes = [("deferred", said.deferred), ("warning", said.warning)];
    if json {
        let document = alone_json(name, reason, None);
        let mut fields = document.trim_end_matches('}').to_string();
        for (field, note) in notes {
            if let Some(note) = note {
                fields.push(',');
                fields.push_str(&json_field(field, note));
            }
        }
        return format!("{fields}}}\n");
    }
    let mut text = format!("{name}: valid. Read alone, because {reason}\n");
    for note in notes.into_iter().filter_map(|(_, note)| note) {
        text.push_str(&format!("{name}: {note}\n"));
    }
    text
}

/// The `--json` document of a file read alone: valid where `problem` is `None`.
fn alone_json(name: &str, reason: &str, problem: Option<&str>) -> String {
    let fields = format!(
        "{},\"checked_by\":\"file\",{}",
        json_field("file", name),
        json_field("read_alone", reason)
    );
    match problem {
        None => format!("{{{fields},\"valid\":true}}"),
        Some(problem) => format!(
            "{{{fields},\"valid\":false,{}}}",
            json_field("problem", problem)
        ),
    }
}

/// Say that the argument itself was wrong, in the shape [`report`] uses.
fn refused(name: &str, json: bool, problem: &str) -> Outcome {
    if json {
        println!(
            "{{{},\"valid\":false,{}}}",
            json_field("file", name),
            json_field("problem", problem)
        );
        return Outcome::FailedQuietly;
    }
    Outcome::Failed(format!("{name}: {problem}"))
}

/// One JSON field, with the escaping JSON asks for.
///
/// Rust's `Debug` for a string is close to JSON and is not JSON: it writes
/// `\u{7f}` where JSON wants `\u007f`. Found by review. A whole serializer for
/// two fields would be a dependency for nothing.
pub(super) fn json_field(name: &str, value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            control if control < ' ' || control == '\u{7f}' => {
                escaped.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => escaped.push(other),
        }
    }
    format!("\"{name}\":\"{escaped}\"")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/config_validate.rs"]
mod tests;
