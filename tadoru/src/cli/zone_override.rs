//! `tadoru zone signing override`: a person ends the hold of a signed name, or its signing, with no
//! proof of the parent zone. The command shows what stands and what the way risks, asks for the apex, and sends back the
//! `ask` of that preview, so the act is refused where something moved in between.
//!
//! While the server runs, it asks the two routes over the socket. With the server stopped, one manager
//! gives the preview and ends a hold, under the lock of the state root. Only a running server ends the
//! signing of a zone, because that changes the zone.

use std::io::{BufRead as _, Write as _};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use config::{AskId, ConfigManager, OfferedWay};
use dns_proto::Name;
use serde_json::Value;
use state::OverrideWay;
use tadoru_core::Clock;
use zone_store::zone_clock::{Reading, Sample};

use super::restore_finished;
use super::zone_catalog::Input;
use super::zone_signing::WAY_OUT;
use crate::cli::witness::actor;
use crate::cli::{Roots, answering, asking, claim, open};
use crate::socket::Running;

/// The way that the person takes: one of the three.
#[derive(Debug, Clone, Copy, clap::Args)]
#[group(required = true, multiple = false)]
pub struct Way {
    /// End the hold and serve the zone signed with its key file.
    #[arg(long)]
    serve: bool,
    /// End the signing of the name and serve the zone with no signature. For a zone that asks for a
    /// signature, the server has to run.
    #[arg(long)]
    leave: bool,
    /// Delete a signed zone whose records do not read, and end its signing. The server has to run.
    #[arg(long)]
    delete_zone: bool,
}

impl Way {
    pub(in crate::cli) const fn of(self) -> OverrideWay {
        match (self.leave, self.delete_zone) {
            (true, _) => OverrideWay::Leave,
            (_, true) => OverrideWay::Delete,
            _ => OverrideWay::Serve,
        }
    }
}

/// The name of `way` in the routes, and its option.
const fn names(way: OverrideWay) -> (&'static str, &'static str) {
    match way {
        OverrideWay::Leave => ("leave", "--leave"),
        OverrideWay::Delete => ("delete", "--delete-zone"),
        OverrideWay::Serve
        | OverrideWay::Resume
        | OverrideWay::Finish
        | OverrideWay::CancelRollover
        | OverrideWay::StateServer
        | OverrideWay::StateParent
        | OverrideWay::StateList => ("serve", "--serve"),
    }
}

/// Why a way is closed that this build cannot carry out.
const NOT_HERE: &str = "this version cannot do this yet";

/// How often a request is sent, and the pause before each later one. The `ask` names the command, so
/// one sent again never acts twice.
const SENDS: usize = 4;
const PAUSE: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 5 });

/// What stands at the name, with what the way risks and its `ask`, or why the way is closed.
struct Shown {
    apex: Name<'static>,
    lines: Vec<String>,
    way: Result<(AskId, String), String>,
}

/// Run the command, and give the line of what it did.
pub(super) fn run(
    roots: &Roots,
    apex: &str,
    way: Way,
    typed: Option<&str>,
    input: impl FnOnce() -> Input,
) -> Result<String, String> {
    let apex = name(apex).ok_or_else(|| format!("{apex} is not a domain name"))?;
    let way = way.of();
    match answering(roots)? {
        Some(server) => {
            let shown = shown_by(&server, &apex, way)?;
            let ask = agreed(shown, way, typed, input())?;
            sent(&server, &apex, way, &ask)
        }
        None => stopped(roots, &apex, way, typed, input),
    }
}

pub(super) fn name(text: &str) -> Option<Name<'static>> {
    Name::from_text(text).map(Name::into_owned)
}

/// Print the preview and make sure that the person means this name.
fn agreed(
    shown: Shown,
    way: OverrideWay,
    typed: Option<&str>,
    mut input: Input,
) -> Result<AskId, String> {
    let Shown {
        apex,
        lines,
        way: offered,
    } = shown;
    let (_, option) = names(way);
    let (words, offered) = match offered {
        Ok((ask, words)) => (format!("\n{option}: {words}"), Ok(ask)),
        Err(reason) => (String::new(), Err(reason)),
    };
    // Nobody takes a way whose risk did not come out.
    writeln!(input.plan, "{}{words}", lines.join("\n"))
        .and_then(|()| input.plan.flush())
        .map_err(|error| {
            format!(
                "nothing was changed, because the lines did not print: standard output: {error}"
            )
        })?;
    let ask = offered
        .map_err(|reason| format!("nothing was changed, because {option} is closed: {reason}"))?;
    typed_apex(&apex, typed, input).map(|_| ask)
}

/// The apex as the person typed it: `typed` of the command line, or a line of the terminal. Any other name is
/// refused.
pub(super) fn typed_apex(
    apex: &Name<'_>,
    typed: Option<&str>,
    mut input: Input,
) -> Result<String, String> {
    let typed = match typed {
        Some(typed) => String::from(typed),
        None if input.terminal => {
            let _ = write!(input.question, "Type the name {apex} to go on: ")
                .and_then(|()| input.question.flush());
            let mut line = String::new();
            let read = input.lines.read_line(&mut line);
            read.map_err(|error| format!("nothing was changed: standard input: {error}"))?;
            line
        }
        None => {
            return Err(format!(
                "nothing was changed. Standard input is not a terminal, so this cannot ask you. Read \
                 the lines above, then add `--confirm` with the name {apex}"
            ));
        }
    };
    match name(typed.trim()).filter(|_| !typed.trim().is_empty()) {
        Some(name) if name == *apex => Ok(typed.trim().to_owned()),
        _ => Err(format!(
            "nothing was changed, because {:?} is not the name {apex}",
            typed.trim()
        )),
    }
}

fn shown_by(server: &Running, apex: &Name<'_>, way: OverrideWay) -> Result<Shown, String> {
    let body = serde_json::json!({ "apex": apex.to_string() }).to_string();
    let answer = asking(server.check(api::signing_override::CHECK_PATH, &body))?;
    if !answer.ok() {
        return Err(answer.problem());
    }
    read(&answer.body, way).ok_or_else(|| {
        format!(
            "the answer has no form that this build reads: {}",
            answer.body
        )
    })
}

fn read(body: &str, way: OverrideWay) -> Option<Shown> {
    let answer: Value = serde_json::from_str(body).ok()?;
    let text = |of: &Value, key: &str| Some(of.get(key)?.as_str()?.to_owned());
    let lines = answer.get("lines")?.as_array()?.iter();
    let ways = answer.get("ways")?.as_array()?;
    let own = ways
        .iter()
        .find(|own| own.get("action").and_then(Value::as_str) == Some(names(way).0));
    let way = match own {
        None => Err(NOT_HERE.to_owned()),
        Some(own) => match text(own, "reason") {
            Some(reason) => Err(reason),
            None => Ok((AskId::from_text(&text(own, "ask")?)?, text(own, "words")?)),
        },
    };
    Some(Shown {
        apex: name(&text(&answer, "apex")?)?,
        lines: lines
            .map(|line| line.as_str().map(str::to_owned))
            .collect::<Option<_>>()?,
        way,
    })
}

/// Take the way. Where the answer is lost, or the server is still at it or cannot say how it ended, the
/// same request goes again and gets the answer of the first one. A server that has no room or no time for
/// the later request says nothing of the first one, so that answer is no end either.
fn sent(
    server: &Running,
    apex: &Name<'_>,
    way: OverrideWay,
    ask: &AskId,
) -> Result<String, String> {
    let body = serde_json::json!({
        "apex": apex.to_string(),
        "action": names(way).0,
        "confirm": apex.to_string(),
        "ask": ask.to_string(),
    })
    .to_string();
    let mut problem = String::new();
    for sends in 0..SENDS {
        if sends > 0 {
            std::thread::sleep(PAUSE);
        }
        let answer = match asking(server.change("POST", api::signing_override::PATH, &body, None)) {
            Ok(answer) => answer,
            Err(error) => {
                problem = error;
                continue;
            }
        };
        let document = serde_json::from_str::<Value>(&answer.body).unwrap_or_default();
        if answer.ok() {
            let said = document.get("answer").and_then(Value::as_str);
            return said.map(|said| format!("{apex}: {said}")).ok_or_else(|| {
                format!(
                    "the server did this, and its answer has no form that this build reads: {}",
                    answer.body
                )
            });
        }
        problem = answer.problem();
        let kind = document
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let says_nothing = answer.status >= 500 || answer.status == 429;
        let is_open = kind.ends_with("/still-writing")
            || kind.ends_with("/outcome-unread")
            || (sends > 0 && (says_nothing || kind.ends_with("/not-settled")));
        if !is_open {
            return Err(problem);
        }
    }
    Err(format!(
        "it is not known if this was done: {problem}. Run the command again, because its first lines say \
         what stands now"
    ))
}

/// The preview and the act with the server stopped. The lock of the state root is held until the end, so
/// no server starts between the two.
fn stopped(
    roots: &Roots,
    apex: &Name<'_>,
    way: OverrideWay,
    typed: Option<&str>,
    input: impl FnOnce() -> Input,
) -> Result<String, String> {
    let owner = Arc::new(claim(roots, WAY_OUT)?);
    restore_finished(roots)?;
    let keys = front::secrets::DnssecFiles::opener(Arc::clone(&owner));
    let manager = config::with_key_files(open(roots)?, keys);
    let (actor, by) = (actor(), super::acting());
    let preview = manager.zones().signing().preview_override(&actor, apex);
    let preview = preview.map_err(|error| error.to_string())?;
    let mut ways = preview.ways.into_iter();
    let shown = Shown {
        apex: preview.apex,
        lines: preview.lines,
        way: match ways.find(|(own, _)| *own == way) {
            Some((_, OfferedWay::Closed { reason })) => Err(reason),
            Some((OverrideWay::Serve | OverrideWay::Leave, OfferedWay::Open { ask, words })) => {
                Ok((ask, words))
            }
            _ => Err(NOT_HERE.to_owned()),
        },
    };
    let ask = agreed(shown, way, typed, input())?;
    let command = config::CommandId::new(format!("cli:override:{ask}"))
        .ok_or_else(|| String::from("could not name the command that records the override"))?;
    let by = (&*actor, &by);
    let (done, next) = match way {
        OverrideWay::Leave => {
            let done = manager.stopped().end_signing(&command, by, apex, &ask);
            (done, "gives what stands at the name")
        }
        _ => {
            let witness = witness_file(&manager)?;
            let clock = || host_clock(witness.as_deref());
            let stopped = manager.stopped();
            let done = stopped.release_hold(&command, by, apex, &ask, &clock);
            (done, "serves the zone")
        }
    };
    let done = done.map_err(|error| error.to_string())?;
    Ok(format!(
        "{apex}: {done}. Start the server, because it {next} from its next start"
    ))
}

/// The file of the time client that the current revision names.
fn witness_file(manager: &ConfigManager) -> Result<Option<std::path::PathBuf>, String> {
    let generations = manager.generations();
    let revision = generations.current().map_err(|error| error.to_string())?;
    let revision = revision.ok_or("there is no configuration yet: nothing has been adopted")?;
    let file = generations.directory(revision).join(settings::node::FILE);
    let node = settings::Node::read_regular(&file).map_err(|error| error.to_string())?;
    Ok(node
        .clock_synchronized_file()
        .map(std::path::Path::to_path_buf))
}

/// The clocks of this host, and the verdict on them. The look for `witness` comes first, because a time
/// client sets the clock before its file appears.
fn host_clock(witness: Option<&std::path::Path>) -> (Sample, Clock) {
    let is_set = witness.is_some_and(|file| file.try_exists().unwrap_or(false));
    let sample = Reading::now();
    (sample, verdict(sample.reading().wall(), is_set))
}

/// The verdict of a start whose grace window ended: a person who runs a command waits for no client.
fn verdict(wall: SystemTime, is_set: bool) -> Clock {
    let gate = crate::clock::gate(Duration::ZERO);
    gate.clock_with(wall, std::time::Instant::now(), is_set)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "tests/zone_override.rs"]
mod tests;
