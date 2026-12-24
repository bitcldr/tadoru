//! The parts that a running server gives through its socket: its version, the counters, the places
//! of the warnings and errors, the health and the newest changes. The text of the warnings and errors
//! comes only where the command is asked for it.

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;

use config::Roots;
use rustix::fs::{Mode, OFlags};
use serde::Serialize;
use serde_json::{Value, json};
use settings::shareable::{SharedSetting, StandIns, shared_change, shared_setting};

use super::configuration::fitted;
use super::{Files, LINES, LIVE, Missing, counters, health, json as lines};
use crate::cli::answering;
use crate::cli::secret::online::{Online, Reached, reach};
use crate::socket::held::Cause;

/// The most bytes of the health, of the places and of the changes, as they are written.
const HEALTH_BYTES: usize = 256 * 1024;
const PLACES_BYTES: usize = 128 * 1024;
const REVISIONS_BYTES: usize = 64 * 1024;
/// The most bytes of the file of the text of the log.
const LINES_BYTES: usize = 1024 * 1024;
/// The most bytes of one answer that the command takes. The largest is the debug report.
const ANSWER_BYTES: usize = 4 * 1024 * 1024;
/// The most settings that wait for a restart, and the changes that the command asks for.
const WAITING: usize = 64;
const REVISIONS: usize = 50;

/// What the server gave.
pub(super) struct Live {
    /// Whether a connect to the socket worked, in the word of the manifest.
    pub(super) server: &'static str,
    pub(super) version: Option<Server>,
    /// The revision that the server ran.
    pub(super) revision: Option<u64>,
    pub(super) files: Files,
    pub(super) missing: Vec<Missing>,
}

/// The build of the server that answered.
#[derive(Debug, Serialize)]
pub(super) struct Server {
    version: String,
    build: Option<String>,
    uptime_seconds: Option<u64>,
    waits_for_restart: Vec<SharedSetting>,
}

/// Why an answer gives nothing, in one word of the manifest.
type Why = &'static str;

/// The state root at `path`, held for the whole run. `None` where no directory is there or it does not
/// open.
pub(super) fn state_root(path: &Path) -> Option<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    rustix::fs::open(path, flags, Mode::empty()).ok()
}

/// Whether `path` still names the directory `held`.
fn names(path: &Path, held: &OwnedFd) -> bool {
    let (Ok(there), Ok(held)) = (rustix::fs::stat(path), rustix::fs::fstat(held)) else {
        return false;
    };
    (there.st_dev, there.st_ino) == (held.st_dev, held.st_ino)
}

/// Ask the server of `state_root` for each part. The configuration came from the path of that root
/// before this, so the path must name the same directory still. A part that does not read never stops
/// the others, and after one request with no answer the command asks nothing more. `log_text` asks for
/// the text of the warnings and errors too.
pub(super) fn read(
    roots: &Roots,
    state_root: Option<&OwnedFd>,
    log_text: bool,
    stand_ins: &mut StandIns,
) -> Result<Live, String> {
    let Some(state_root) = state_root else {
        // With no state root, no server is shown to be the one of it. This connects and asks nothing.
        return Ok(match answering(roots) {
            Ok(None) => Live::none("not_connected", "no_server", log_text),
            _ => Live::none("unknown", "unproven", log_text),
        });
    };
    if !names(&roots.state.path, state_root) {
        return Ok(Live::none("unknown", "other_server", log_text));
    }
    match reached(roots, state_root) {
        Ok(_) => gathered(|path| asked(roots, state_root, path), log_text, stand_ins),
        Err("no_server") => Ok(Live::none("not_connected", "no_server", log_text)),
        Err(why) => Ok(Live::none("unknown", why, log_text)),
    }
}

/// The parts of a server, with `asked` as one request to it.
fn gathered(
    mut asked: impl FnMut(&str) -> Result<Value, Why>,
    log_text: bool,
    stand_ins: &mut StandIns,
) -> Result<Live, String> {
    let mut live = Live {
        server: "connected",
        version: None,
        revision: None,
        files: Vec::new(),
        missing: Vec::new(),
    };
    let [version, counted, placed, _, healthy, revised] = LIVE;
    let report = match log_text {
        true => "/api/debug-report?log_text=true",
        false => "/api/debug-report",
    };
    match asked(report) {
        Ok(report) => {
            live.report(&report, stand_ins)?;
            if log_text {
                live.lines(&report);
            }
        }
        Err(why) => {
            live.lacks(&[version, counted, placed], why);
            if log_text {
                live.lacks(&[LINES], why);
            }
        }
    }
    for (part, path) in [
        (healthy, "/api/health"),
        (revised, "/api/revisions?limit=50"),
    ] {
        // A server that is stuck costs one deadline and not one for each part.
        if live
            .missing
            .iter()
            .any(|missing| missing.why == "no_answer")
        {
            live.lacks(&[part], "no_answer");
            continue;
        }
        match asked(path) {
            Ok(answer) if part == healthy => live.health(&answer, stand_ins)?,
            Ok(answer) => live.revisions(&answer, stand_ins)?,
            Err(why) => live.lacks(&[part], why),
        }
    }
    Ok(live)
}

/// A connection to the server of `state_root`: the process on the socket holds its lock, so no data of
/// another server goes beside the configuration of this one.
fn reached(roots: &Roots, state_root: &OwnedFd) -> Result<Online, Why> {
    let owner = rustix::fs::fstat(state_root)
        .map_err(|_| "unproven")?
        .st_uid;
    match reach(roots, state_root.as_fd(), owner) {
        Reached::Server(server) => Ok(server),
        Reached::Nobody => Err("no_server"),
        Reached::Other(_) | Reached::NotHolder { peer: Some(1..) } => Err("other_server"),
        Reached::NotHolder { .. } | Reached::Unasked(_) => Err("unproven"),
    }
}

/// The word of the manifest for what ended a request.
const fn why_of(cause: Cause) -> Why {
    match cause {
        Cause::Deadline => "no_answer",
        Cause::TooLarge => "too_large",
        Cause::Broken => "broken_off",
    }
}

/// The JSON of `GET path`, or why there is none. Each request has its own connection, whose process
/// is looked at again, and a connection that breaks costs its own part alone.
fn asked(roots: &Roots, state_root: &OwnedFd, path: &str) -> Result<Value, Why> {
    let answer = reached(roots, state_root)?
        .read(path, ANSWER_BYTES)
        .map_err(why_of)?;
    if answer.status != 200 {
        return Err("refused");
    }
    serde_json::from_slice(&answer.body).map_err(|_| "damaged")
}

impl Live {
    /// No part, each for the reason `why`. The text of the log is one where the command was asked for
    /// it.
    pub(super) fn none(server: &'static str, why: Why, log_text: bool) -> Self {
        Self {
            server,
            version: None,
            revision: None,
            files: Vec::new(),
            missing: LIVE
                .into_iter()
                .filter(|part| log_text || *part != LINES)
                .map(|part| Missing::new(part, why))
                .collect(),
        }
    }

    fn lacks(&mut self, parts: &[&'static str], why: Why) {
        self.missing
            .extend(parts.iter().map(|part| Missing::new(part, why)));
    }

    /// The answer of `GET /api/debug-report`.
    fn report(&mut self, report: &Value, stand_ins: &mut StandIns) -> Result<(), String> {
        let [version, counted, placed, ..] = LIVE;
        self.version = version_of(report);
        if self.version.is_none() {
            self.lacks(&[version], "damaged");
        }
        let waiting = report["waits_for_restart"].as_array().map_or(0, Vec::len);
        if waiting > WAITING {
            self.missing.push(Missing {
                left_out: Some(waiting - WAITING),
                ..Missing::new("settings that wait for a restart", "too_large")
            });
        }
        let counters = &report["counters"];
        match (counters["text"].as_str(), counters["cut"].as_bool()) {
            (Some(text), Some(cut)) => {
                let shown = counters::shared(text, stand_ins);
                self.files.push(("counters.txt", shown.text.into_bytes()));
                if shown.left_out > 0 || cut {
                    self.missing.push(Missing {
                        // The server does not say how many it left out.
                        left_out: (!cut).then_some(shown.left_out),
                        ..Missing::new(counted, "too_large")
                    });
                }
            }
            _ if counters.is_null() && self.version.is_some() => {
                self.lacks(&[counted], "not_measured");
            }
            _ => self.lacks(&[counted], "damaged"),
        }
        let places = objects(&report["log_places"]).filter(|places| places.iter().all(is_place));
        let before = number(&report["log_places_left_out"]);
        let (Some(places), Some(before)) = (places, before) else {
            self.lacks(&[placed], "damaged");
            return Ok(());
        };
        let before = usize::try_from(before).unwrap_or(usize::MAX);
        let places = places.iter().map(place_of).collect();
        let (places, left_out) = fitted(placed, places, PLACES_BYTES, before, &mut self.missing);
        let file = json!({
            "since_ms": number(&report["log_since_ms"]),
            "lost": number(&report["log_lost"]),
            "left_out": left_out,
            "places": places,
        });
        self.files.push(("log-places.json", lines(&file)?));
        Ok(())
    }

    /// The text of the log in the answer of `GET /api/debug-report?log_text=true`: the newest lines
    /// that fit, the oldest first, each on one line of the file.
    fn lines(&mut self, report: &Value) {
        let texts = report["log_lines"].as_array();
        let texts = texts.and_then(|texts| texts.iter().map(Value::as_str).collect::<Option<_>>());
        let before = number(&report["log_lines_left_out"]);
        let (Some(texts), Some(before)): (Option<Vec<&str>>, _) = (texts, before) else {
            self.lacks(&[LINES], "damaged");
            return;
        };
        let mut room = LINES_BYTES;
        let mut kept: Vec<_> = texts
            .iter()
            .rev()
            .map(|text| one_line(text))
            .map_while(|line| {
                room = room.checked_sub(line.len())?;
                Some(line)
            })
            .collect();
        kept.reverse();
        let left_out = usize::try_from(before).unwrap_or(usize::MAX);
        let left_out = left_out.saturating_add(texts.len() - kept.len());
        if left_out > 0 {
            self.missing.push(Missing {
                left_out: Some(left_out),
                ..Missing::new(LINES, "too_large")
            });
        }
        self.files
            .push(("log-lines.txt", kept.concat().into_bytes()));
    }

    fn health(&mut self, answer: &Value, stand_ins: &mut StandIns) -> Result<(), String> {
        let [.., part, _] = LIVE;
        if !answer["live"].is_boolean() {
            self.lacks(&[part], "damaged");
            return Ok(());
        }
        self.revision = number(&answer["revision"]);
        let shown = lines(&health::shared(health::HEALTH, answer, stand_ins))?;
        if shown.len() > HEALTH_BYTES {
            self.lacks(&[part], "too_large");
        } else {
            self.files.push(("health.json", shown));
        }
        Ok(())
    }

    fn revisions(&mut self, answer: &Value, stand_ins: &mut StandIns) -> Result<(), String> {
        let [.., part] = LIVE;
        let rows = objects(answer).filter(|rows| rows.iter().all(|row| row["revision"].is_u64()));
        let Some(rows) = rows else {
            self.lacks(&[part], "damaged");
            return Ok(());
        };
        // The health says which one runs. Where it did not come, the one row that runs does.
        if self.revision.is_none() {
            let mut running = rows.iter().filter(|row| row["running"] == json!(true));
            if let (Some(row), None) = (running.next(), running.next()) {
                self.revision = number(&row["revision"]);
            }
        }
        let before = rows.len().saturating_sub(REVISIONS);
        let rows = rows.iter().take(REVISIONS);
        let rows = rows.map(|row| revision_of(row, stand_ins)).collect();
        let (rows, _) = fitted(part, rows, REVISIONS_BYTES, before, &mut self.missing);
        self.files
            .push(("revisions.json", lines(&json!({"revisions": rows}))?));
        Ok(())
    }
}

/// `text` as one line of a file, with its end. A control character shows as its escape, so no text
/// starts a line of its own or changes the terminal of the reader. So do the two separators of Unicode,
/// which start a line in many readers, and the marks that turn the direction of the text, which show
/// one text for another.
fn one_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len() + 1);
    for letter in text.chars() {
        let turns = matches!(
            letter,
            '\u{2028}'..='\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        match letter.is_control() || turns {
            true => line.extend(letter.escape_default()),
            false => line.push(letter),
        }
    }
    line.push('\n');
    line
}

/// The entries of a list of objects.
fn objects(value: &Value) -> Option<&Vec<Value>> {
    let entries = value.as_array()?;
    entries.iter().all(Value::is_object).then_some(entries)
}

fn number(value: &Value) -> Option<u64> {
    value.as_u64()
}

/// The build of the server, or `None` where the answer names no version.
fn version_of(report: &Value) -> Option<Server> {
    let version = report["version"].as_str()?;
    let build = report["build"].as_str();
    let waiting = report["waits_for_restart"].as_array()?;
    Some(Server {
        version: or_other(version, is_version),
        build: build.map(|build| or_other(build, is_build)),
        uptime_seconds: number(&report["uptime_seconds"]),
        waits_for_restart: waiting
            .iter()
            .take(WAITING)
            .filter_map(Value::as_str)
            .map(shared_setting)
            .collect(),
    })
}

/// `text` where it has the form `is`, else `other`. For a constant of the source of the server, which
/// can be of another version than this command, so no list of this command holds it.
fn or_other(text: &str, is: impl Fn(&str) -> bool) -> String {
    String::from(if is(text) { text } else { "other" })
}

/// Three numbers, and the kind and the number of a release before the final one, such as
/// `0.1.0-alpha.1`. An address has four numbers.
fn is_version(text: &str) -> bool {
    let number = |text: &str| {
        (1..=6).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
    };
    let (numbers, early) = match text.split_once('-') {
        Some((numbers, early)) => (numbers, Some(early)),
        None => (text, None),
    };
    let early = early.is_none_or(|early| {
        early
            .split_once('.')
            .is_some_and(|(kind, of)| ["alpha", "beta", "rc"].contains(&kind) && number(of))
    });
    early && numbers.split('.').count() == 3 && numbers.split('.').all(number)
}

/// The hash of a commit, as the build takes it.
fn is_build(text: &str) -> bool {
    let hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    (7..=40).contains(&text.len()) && text.bytes().all(hex)
}

/// The path of a module in a crate of the server.
fn is_target(text: &str) -> bool {
    let segment = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    };
    text.len() <= 128 && crate::logging::of_the_server(text) && text.split("::").all(segment)
}

/// The path of a file of the source of the server.
fn is_source(text: &str) -> bool {
    let of_a_crate = || {
        let (_, inside) = text.strip_prefix("crates/")?.split_once('/')?;
        inside.strip_prefix("src/")
    };
    let inside = text.strip_prefix("tadoru/src/").or_else(of_a_crate);
    text.len() <= 128
        && inside.is_some_and(|inside| inside.ends_with(".rs"))
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-/.".contains(&byte))
        && !text.contains("..")
}

/// Whether `place` has what each place has. A file and a line are there where the build knew them.
fn is_place(place: &Value) -> bool {
    let texts = ["level", "target"]
        .iter()
        .all(|key| place[*key].is_string());
    let numbers = ["count", "first_at_ms", "last_at_ms"];
    texts && numbers.iter().all(|key| place[*key].is_u64())
}

/// One place in the source of the server, with no text of a line.
fn place_of(place: &Value) -> Value {
    let target = place["target"].as_str();
    let file = place["file"].as_str();
    json!({
        "level": place["level"].as_str().map(|level| health::word("LogLevel", level)),
        "target": target.map(|target| or_other(target, is_target)),
        "file": file.map(|file| or_other(file, is_source)),
        "line": number(&place["line"]),
        "count": number(&place["count"]),
        "first_at_ms": number(&place["first_at_ms"]),
        "last_at_ms": number(&place["last_at_ms"]),
    })
}

/// One change of the configuration. The actor, the summary, the command and the words of a refusal
/// stay out.
fn revision_of(row: &Value, stand_ins: &mut StandIns) -> Value {
    let word = |set: &str, key: &str| row[key].as_str().map(|text| health::word(set, text));
    let files = row["changed"]["files"].as_array().map(|files| {
        files
            .iter()
            .map(|file| {
                let settings = file["settings"].as_array();
                let settings = settings.map(|names| names.iter().filter_map(Value::as_str));
                let path = file["file"].as_str().unwrap_or_default();
                let shown = shared_change(path, settings, stand_ins);
                let change = file["change"].as_str().map(|text| health::word("Change", text));
                json!({"change": change, "of": shown, "more_settings": number(&file["more_settings"])})
            })
            .collect::<Vec<_>>()
    });
    json!({
        "revision": number(&row["revision"]),
        "at": number(&row["at"]),
        "origin": word("RevisionOrigin", "origin"),
        "state": word("RevisionState", "state"),
        "running": row["running"].as_bool(),
        "files": files,
        "more_files": number(&row["changed"]["more"]),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
