//! `tadoru blocking`: the switch of blocking, and how long it stays off.

use super::{Roots, Running, Subcommand, answering, asking};

/// What `tadoru blocking` can do.
///
/// The switch is runtime state rather than configuration.
/// It lives in the memory of a running server, so none of these has an offline form: a server
/// that is not running has no switch for a command to reach.
#[derive(Debug, Clone, Subcommand)]
pub enum BlockingCommand {
    /// Turn the switch off, for a while or until an `enable`, and print the three lines of
    /// `status`.
    Disable {
        /// How long to stay off, as a number and a unit: `10m`, `2h`, `600s`. Off until an
        /// `enable` with nothing said here. Bounded to 24 hours.
        duration: Option<String>,
    },
    /// Turn the switch on again, and print the three lines of `status`. This may not turn blocking
    /// on: while the setting `enabled` of `blocking.toml` is false, blocking stays off, and the
    /// third line says so.
    Enable,
    /// Print three lines: the switch and how much longer it is off, the setting `enabled` of
    /// `blocking.toml`, and whether blocking is in force.
    Status,
}

/// Turn blocking off for a while, or on again, on a server that is running.
///
/// No offline path, unlike every other command in this file: the switch is runtime state with
/// no file behind it, so a server that is not running has nothing for this to reach.
pub fn blocking(command: BlockingCommand, roots: &Roots) -> std::process::ExitCode {
    let outcome = match answering(roots) {
        Ok(Some(server)) => blocking_online(&server, command),
        Ok(None) => Err(String::from(
            "no server is answering on this runtime directory, and the switch has no file to \
             read or write without one",
        )),
        Err(problem) => Err(problem),
    };
    match outcome {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("tadoru blocking: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn blocking_online(server: &Running, command: BlockingCommand) -> Result<(), String> {
    let body = match command {
        BlockingCommand::Disable { duration } => {
            let seconds = duration.as_deref().map(parse_duration).transpose()?;
            match seconds {
                Some(seconds) => format!(r#"{{"disabled": true, "seconds": {seconds}}}"#),
                None => String::from(r#"{"disabled": true}"#),
            }
        }
        BlockingCommand::Enable => String::from(r#"{"disabled": false}"#),
        BlockingCommand::Status => {
            let answer = asking(server.read("/api/blocking/state"))?;
            if !answer.ok() {
                return Err(answer.problem());
            }
            return say_switch(&answer.body, Changed::Nothing);
        }
    };
    let answer = asking(server.change("PUT", "/api/blocking/state", &body, None))?;
    if !answer.ok() {
        return Err(answer.problem());
    }
    say_switch(&answer.body, Changed::Switch)
}

/// A number and a unit, as seconds: `10m` is 600, `2h` is 7200, `600s` is 600.
///
/// One letter, so a caller who means minutes cannot silently mean seconds. The bound on how
/// long a timed disable runs is the server's, and this only turns words into seconds for it to
/// test.
fn parse_duration(text: &str) -> Result<u64, String> {
    let bad = || {
        format!(
            "{text} is not a duration. Write a number and a unit, one of s, m or h: 10m, 2h or \
             600s"
        )
    };
    let (count, scale) = match text.strip_suffix('s') {
        Some(count) => (count, 1),
        None => match text.strip_suffix('m') {
            Some(count) => (count, 60),
            None => match text.strip_suffix('h') {
                Some(count) => (count, 3600),
                None => return Err(bad()),
            },
        },
    };
    let count: u64 = count.parse().map_err(|_| bad())?;
    // Checked, because the multiplication is where a large number goes wrong rather than where
    // it is read. `5124095576030432h` panicked in a debug build, and in a release build it
    // wrapped to 3584 seconds and the server accepted it. Found by review.
    count.checked_mul(scale).ok_or_else(|| {
        format!("{text} is longer than any disable this server takes. The most is 24 hours")
    })
}

/// What the switch is doing, from the server's own JSON.
fn say_switch(body: &str, changed: Changed) -> Result<(), String> {
    let said = switch_said(body);
    print!("{}", said.lines);
    match (said.refused, changed) {
        (None, _) => Ok(()),
        (Some(refused), Changed::Switch) => Err(format!(
            "the server took the change of the switch, but its answer cannot be read: {refused}"
        )),
        (Some(refused), Changed::Nothing) => Err(refused),
    }
}

/// Whether the request before an answer of `/api/blocking/state` changed the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Changed {
    /// A `PUT` of `disable` or `enable`, which the server took before it answered.
    Switch,
    /// The read of `status`.
    Nothing,
}

/// What `tadoru blocking` prints for an answer of `/api/blocking/state`, and what it refuses.
#[derive(Debug, PartialEq, Eq)]
struct SwitchSaid {
    /// The lines that this build could read, one per state, each ending in a newline.
    lines: String,
    /// The part of the answer that this build does not understand, which the command prints last
    /// and exits non-zero for.
    refused: Option<String>,
}

/// What `tadoru blocking` prints for an answer of `/api/blocking/state`: three lines, for the
/// switch, the setting `enabled` of `blocking.toml`, and blocking in force. Where blocking is not
/// in force, the third line says what keeps it off, so an enable while the setting is false says
/// that the setting does.
///
/// The lines that this build can read come first, and the refusal of the rest after them, so an
/// answer with an unknown word of `in_force` still shows the switch and the setting.
///
/// An answer with neither `enabled` nor `in_force` comes from a server of an older build, which
/// runs until its restart after an upgrade. It reports the switch alone, and the lines say so.
fn switch_said(body: &str) -> SwitchSaid {
    let mut said = SwitchSaid {
        lines: String::new(),
        refused: None,
    };
    let answered: serde_json::Value = match serde_json::from_str(body) {
        Ok(answered) => answered,
        Err(error) => {
            said.refused = Some(format!(
                "the server's answer is not the switch's state: {error}"
            ));
            return said;
        }
    };
    // An answer this build does not recognize is refused rather than read as `on`. Printing
    // "blocking is on" for a word nobody understood is the wrong direction for a switch whose
    // whole job is to be loud about being off. Found by review.
    let not_understood = |what: &str, value: Option<&serde_json::Value>| {
        let value = value.map_or_else(
            || String::from("nothing"),
            |value| match value {
                serde_json::Value::String(word) => word.clone(),
                other => other.to_string(),
            },
        );
        Some(format!(
            "the server says {what} is {value}, which this build does not understand"
        ))
    };
    let switch_off = match answered["state"].as_str() {
        Some("off") => {
            said.lines
                .push_str(&match answered["remaining_seconds"].as_u64() {
                    Some(seconds) => {
                        format!(
                            "the switch is off, for {} more\n",
                            duration_as_words(seconds)
                        )
                    }
                    None => String::from("the switch is off, until an enable\n"),
                });
            true
        }
        Some("on") => {
            said.lines.push_str("the switch is on\n");
            false
        }
        _ => {
            said.refused = not_understood("the switch", answered.get("state"));
            return said;
        }
    };
    let enabled = match (answered.get("enabled"), answered.get("in_force")) {
        (None, None) => {
            said.lines.push_str(
                "the server runs an older build, which reports the switch and not the setting \
                 enabled of blocking.toml\n",
            );
            return said;
        }
        (Some(serde_json::Value::Bool(enabled)), _) => *enabled,
        (enabled, _) => {
            said.refused = not_understood("the setting enabled", enabled);
            return said;
        }
    };
    said.lines.push_str(match enabled {
        true => "the setting enabled of blocking.toml is true\n",
        false => "the setting enabled of blocking.toml is false, which turns blocking off\n",
    });
    let in_force = match answered.get("in_force").and_then(serde_json::Value::as_str) {
        Some("on") => "blocking is on\n",
        Some("off") => match (switch_off, enabled) {
            (true, true) => "blocking is off, because the switch is off\n",
            (false, false) => {
                "blocking is off, because the setting enabled of blocking.toml is false\n"
            }
            (true, false) => {
                "blocking is off, because the switch is off and the setting enabled of \
                 blocking.toml is false\n"
            }
            (false, true) => "blocking is off\n",
        },
        _ => {
            said.refused = not_understood("blocking in force", answered.get("in_force"));
            return said;
        }
    };
    said.lines.push_str(in_force);
    said
}

/// Seconds as a person reads them, rounded to the unit that keeps one decimal meaningful.
fn duration_as_words(seconds: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    match seconds {
        under_minute if under_minute < 60 => format!("{under_minute} seconds"),
        under_hour if under_hour < 3600 => format!("{:.1} minutes", under_hour as f64 / 60.0),
        other => format!("{:.1} hours", other as f64 / 3600.0),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/blocking.rs"]
mod tests;
