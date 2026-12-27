//! `tadoru audit`: who changed what, when and from where, from a running server.

use std::io::{ErrorKind, Write};

use serde_json::Value;

use super::blocklist_status::when;
use super::dig::shown;
use super::tsig::percent_encoded;
use super::{Answer, Roots, answering, asking, unix_time};

#[cfg(test)]
#[path = "tests/audit.rs"]
mod tests;

/// The rows of one page.
const PAGE: usize = 500;

/// `tadoru audit`: which entries, and in which form.
#[derive(Debug, Clone, clap::Args)]
pub struct AuditArgs {
    /// How far back, as a number and a unit: `s`, `m`, `h` or `d`, as in `12h` or `30d`.
    #[arg(long, value_name = "TIME", default_value = "7d", value_parser = seconds_of)]
    since: u64,
    /// The entries of this account alone: its name at the time of the entry, or its identifier.
    #[arg(long, value_name = "NAME")]
    actor: Option<String>,
    /// Each entry as one line of JSON, as the API gives it.
    #[arg(long)]
    json: bool,
}

/// Print the entries, newest first.
pub fn audit(args: &AuditArgs, roots: &Roots) -> std::process::ExitCode {
    let printed = answering(roots).and_then(|server| {
        let server = server.ok_or_else(|| {
            format!(
                "no server is answering on {}. The server reads the audit, so start it first",
                roots.runtime.path.display()
            )
        })?;
        let mut ask = |route: &str| asking(server.read(route));
        print(args, unix_time(), &mut ask, &mut std::io::stdout().lock())
    });
    match printed {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("tadoru: {}", shown(&problem));
            std::process::ExitCode::FAILURE
        }
    }
}

/// Ask for one page after the other and write each one as it comes. A reader that closed the pipe, such as
/// `head`, ends it with no error.
fn print(
    args: &AuditArgs,
    now: i64,
    ask: &mut dyn FnMut(&str) -> Result<Answer, String>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let since = i64::try_from(args.since).unwrap_or(i64::MAX);
    let from = now.saturating_sub(since).max(0);
    let mut asked = format!("/api/audit?limit={PAGE}&from={from}");
    if let Some(actor) = &args.actor {
        asked.push_str("&actor=");
        asked.push_str(&percent_encoded(actor));
    }
    let mut route = asked.clone();
    let mut any = false;
    loop {
        let answer = ask(&route)?;
        if !answer.ok() {
            return Err(answer.problem());
        }
        let page: Value = serde_json::from_str(&answer.body)
            .map_err(|error| format!("the answer is not JSON that this build reads: {error}"))?;
        let Some(rows) = page.get("rows").and_then(Value::as_array) else {
            return Err(String::from("the answer holds no list of entries"));
        };
        for row in rows {
            any = true;
            let line = match args.json {
                true => row.to_string(),
                false => line_of(row),
            };
            match writeln!(out, "{line}") {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::BrokenPipe => return Ok(()),
                Err(error) => return Err(format!("the output does not take the entries: {error}")),
            }
        }
        match page.get("next").and_then(Value::as_str) {
            Some(next) => route = format!("{asked}&before={}", percent_encoded(next)),
            None => break,
        }
    }
    if !any && !args.json {
        eprintln!("the audit has no such entry in this time");
    }
    Ok(())
}

/// One entry as a line: when, who, from where, what, and how it ended where it is not done.
fn line_of(row: &Value) -> String {
    let text = |name: &str| {
        let text = row.get(name).and_then(Value::as_str);
        text.filter(|text| !text.is_empty()).map(shown)
    };
    let at = row.get("at").and_then(Value::as_i64).unwrap_or_default();
    let who = text("actor_name").or_else(|| text("actor"));
    let mut line = format!("{}  {}", when(at), who.as_deref().unwrap_or("unknown"));
    if let Some(client) = text("client") {
        line.push_str(&format!(" from {client}"));
    }
    if let Some(how) = text("how") {
        line.push_str(&format!(" ({how})"));
    }
    line.push_str(&format!(
        "  {}",
        text("action").as_deref().unwrap_or("unknown")
    ));
    if let Some(revision) = row.get("revision").and_then(Value::as_u64) {
        line.push_str(&format!(" revision {revision}"));
    }
    if let Some(object) = text("object") {
        line.push_str(&format!(" {object}"));
    }
    if let Some(name) = text("name") {
        line.push_str(&format!(" ({name})"));
    }
    if let Some(detail) = text("detail") {
        line.push_str(&format!(": {detail}"));
    }
    if let Some(was) = text("was") {
        line.push_str(&format!(", before: {was}"));
    }
    match text("outcome").as_deref() {
        Some("done") | None => {}
        Some("started") => line.push_str("  [began, and the end is not known]"),
        Some("failed") => match text("problem") {
            Some(problem) => line.push_str(&format!("  [failed: {problem}]")),
            None => line.push_str("  [failed]"),
        },
        Some(other) => line.push_str(&format!("  [{other}]")),
    }
    line
}

/// A number and a unit, as seconds: `7d` is 604800.
fn seconds_of(text: &str) -> Result<u64, String> {
    let bad = || {
        format!("{text} is not a time. Write a number and a unit, one of s, m, h or d: 12h or 30d")
    };
    let unit = text.chars().last().ok_or_else(bad)?;
    let scale = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        _ => return Err(bad()),
    };
    let count = text.strip_suffix(unit).unwrap_or_default();
    if !count.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bad());
    }
    let count: u64 = count.parse().map_err(|_| bad())?;
    count.checked_mul(scale).ok_or_else(bad)
}
