//! `tadoru zone catalog release`: the release of the plan of a secondary catalog zone that waits for
//! the operator. The command reads the zone, shows the plan, asks, and sends the digest of that
//! plan, or sends a digest that the operator names at once.

use std::io::{BufRead, Write};

use super::zone_server;
use crate::cli::{Roots, asking, problem_type};

/// What a `zone catalog` command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum ZoneCatalogCommand {
    /// Release the plan of a secondary catalog zone that waits for you, such as a plan that
    /// removes more than half of its members.
    ///
    /// It reads the zone, prints the plan that waits with its digest, and asks before it sends the
    /// release. With `--digest` it sends that digest at once, and reads and asks nothing. The
    /// server applies the plan of that digest alone, so a plan that changed in between is refused,
    /// and a release sent twice cannot apply two plans. It needs the server running.
    Release {
        /// The secondary catalog zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// The digest of the plan to release, as the read of the zone prints it: 64 hex digits.
        #[arg(long, value_name = "HEX")]
        digest: Option<String>,
    },
}

/// Where the confirm of a release reads its answer: whether that input is a terminal, and its
/// lines, and where it writes the plan and the question. A test gives its own, so no test reads the
/// standard input of its process.
pub struct Input {
    pub terminal: bool,
    pub lines: Box<dyn BufRead>,
    /// Where the plan goes: standard output.
    pub plan: Box<dyn Write>,
    /// Where the question goes: standard error, so a plan sent to a file still shows the question.
    pub question: Box<dyn Write>,
}

impl Input {
    /// The standard input of the process, with the plan on standard output and the question on
    /// standard error.
    pub fn stdin() -> Self {
        let stdin = std::io::stdin();
        Self {
            terminal: std::io::IsTerminal::is_terminal(&stdin),
            lines: Box::new(stdin.lock()),
            plan: Box::new(std::io::stdout()),
            question: Box::new(std::io::stderr()),
        }
    }
}

/// A plan that waits, as `catalog.held` of the read of the zone gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Plan {
    reason: String,
    serial: u64,
    digest: String,
    adds: u64,
    removes: u64,
    changes: u64,
    members: u64,
}

impl Plan {
    /// The plan of `held`, or `None` where a field is missing or the digest is not 64 hex digits.
    pub(super) fn of(held: &serde_json::Value) -> Option<Self> {
        let count = |key: &str| held.get(key)?.as_u64();
        let digest = held.get("digest")?.as_str()?;
        Some(Self {
            reason: held.get("reason")?.as_str()?.to_owned(),
            serial: count("serial")?,
            digest: is_digest(digest).then(|| digest.to_owned())?,
            adds: count("adds")?,
            removes: count("removes")?,
            changes: count("changes")?,
            members: count("members")?,
        })
    }

    /// The three lines of the plan of catalog zone `id`: why it waits, its counts and its digest.
    pub(super) fn lines(&self, id: &zone::ZoneId) -> String {
        let why = match self.reason.as_str() {
            "removals" => {
                String::from("it removes at least 3 of its members and more than half of them")
            }
            "changed-elsewhere" => {
                String::from("the members in force differ from those that its last sync wrote")
            }
            other => format!("of {other}"),
        };
        format!(
            "catalog zone {id} holds a plan that waits for you, because {why}\nserial {}: {} to \
             add, {} to remove, {} to change, of {} members in force\ndigest {}",
            self.serial, self.adds, self.removes, self.changes, self.members, self.digest
        )
    }
}

/// Whether `text` is 64 hex digits, in either case: the form of the digest of a plan.
pub(super) fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// `zone catalog release`: with `digest`, its release at once. Without, the read of the zone, its
/// plan, the confirm on `input`, and the release of the digest of that plan. The text to print, or
/// why nothing was released or what is not known.
pub(super) fn release_zone(
    roots: &Roots,
    zone: &str,
    digest: Option<&str>,
    input: impl FnOnce() -> Input,
) -> Result<String, String> {
    let id = super::zone_id(zone)?;
    if let Some(digest) = digest
        && !is_digest(digest)
    {
        return Err(format!(
            "--digest {digest} is not 64 hex digits. Nothing was sent. `tadoru zone catalog \
             release {id}` prints the digest of the plan that waits"
        ));
    }
    let server = zone_server(roots, "catalog release")?;
    let digest = match digest {
        Some(digest) => digest.to_owned(),
        None => match waiting(&server, &id)? {
            Waiting::Nothing(said) => return Ok(said),
            Waiting::Plan(plan) => {
                let mut input = input();
                // A reader that went away is no failure of the release: the question still asks.
                let _ =
                    writeln!(input.plan, "{}", plan.lines(&id)).and_then(|()| input.plan.flush());
                confirm(&id, &plan, input)?;
                plan.digest
            }
        },
    };
    released(&server, &id, &digest)
}

/// What the read of a secondary catalog zone found.
enum Waiting {
    /// No plan waits, with the line that says so.
    Nothing(String),
    Plan(Plan),
}

/// The plan of zone `id` that waits, from `GET /api/zones/{id}`.
fn waiting(server: &crate::socket::Running, id: &zone::ZoneId) -> Result<Waiting, String> {
    let answer = asking(server.read(&format!("/api/zones/{id}")))?;
    if !answer.ok() {
        let said = answer.problem();
        return Err(match answer.status {
            404 => format!("{said}. `tadoru zone list` shows the zones of the running server"),
            _ => said,
        });
    }
    let unread = || format!("the read of zone {id} names a plan that this build does not read");
    let row: serde_json::Value = serde_json::from_str(&answer.body).map_err(|_| unread())?;
    let kind = row.get("kind").and_then(serde_json::Value::as_str);
    if kind != Some("secondary_catalog") {
        return Err(format!(
            "zone {id} is a {} zone, and only a secondary catalog zone has a plan of members to \
             release. Nothing was sent",
            kind.unwrap_or("nameless")
        ));
    }
    let catalog = row
        .get("catalog")
        .filter(|catalog| catalog.is_object())
        .ok_or_else(unread)?;
    match catalog.get("held").ok_or_else(unread)? {
        serde_json::Value::Null => {
            let state = catalog
                .get("state")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            let reason = catalog
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .map(|reason| format!(": {reason}"))
                .unwrap_or_default();
            Ok(Waiting::Nothing(format!(
                "no plan of catalog zone {id} waits, so nothing was released. Its state is \
                 {state}{reason}"
            )))
        }
        held => Plan::of(held).map(Waiting::Plan).ok_or_else(unread),
    }
}

/// Ask on `input` whether to release `plan`, whose lines are printed. A yes is `y` or `yes`. An
/// input that is not a terminal is not asked: a script names the digest with `--digest`.
fn confirm(id: &zone::ZoneId, plan: &Plan, mut input: Input) -> Result<(), String> {
    if !input.terminal {
        return Err(format!(
            "standard input is not a terminal, so this cannot ask you, and nothing was released. \
             To release the plan above, run `tadoru zone catalog release {id} --digest {}`",
            plan.digest
        ));
    }
    let _ = write!(
        input.question,
        "release this plan of catalog zone {id}? [y/N] "
    )
    .and_then(|()| input.question.flush());
    match confirmed(&mut input.lines) {
        true => Ok(()),
        false => Err(format!(
            "nothing was released. `tadoru zone catalog release {id}` reads the plan again"
        )),
    }
}

/// Whether the next line of `lines` says yes: `y` or `yes`, in any case, with spaces around it.
/// An empty line, the end of the input and a line that does not read are no.
pub(super) fn confirmed(lines: &mut dyn BufRead) -> bool {
    let mut line = String::new();
    match lines.read_line(&mut line) {
        Ok(_) => matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
        Err(_) => false,
    }
}

/// `POST /api/zones/{id}/catalog/release` with `digest`, and what the answer says.
fn released(
    server: &crate::socket::Running,
    id: &zone::ZoneId,
    digest: &str,
) -> Result<String, String> {
    let body = serde_json::json!({"digest": digest}).to_string();
    let answer = asking(server.change(
        "POST",
        &format!("/api/zones/{id}/catalog/release"),
        &body,
        None,
    ))
    .map_err(|error| lost(id, &error))?;
    if !answer.ok() {
        return Err(release_refused(&answer, id));
    }
    let sync = serde_json::from_str::<serde_json::Value>(&answer.body)
        .ok()
        .and_then(|body| body.get("last_sync").cloned())
        .unwrap_or_default();
    let count = |key: &str| sync.get(key).and_then(serde_json::Value::as_u64);
    match (
        count("revision"),
        count("added"),
        count("removed"),
        count("changed"),
    ) {
        (Some(revision), Some(added), Some(removed), Some(changed)) => Ok(format!(
            "released the plan of catalog zone {id} as revision {revision}: {added} added, \
             {removed} removed, {changed} changed"
        )),
        _ => Err(format!(
            "the server answered {} and named no revision, so this cannot say what the release \
             did. `tadoru zone catalog release {id}` shows whether a plan still waits",
            answer.status
        )),
    }
}

/// The words of a release whose answer did not come, as `error` says, and what to run next.
pub(super) fn lost(id: &zone::ZoneId, error: &str) -> String {
    format!(
        "{error}. A release names one digest, so running this again cannot apply a plan twice: \
         `tadoru zone catalog release {id}` shows whether the plan still waits"
    )
}

/// What `zone catalog release` says where the server refused the release of zone `id`: the words
/// of the server, with the plan of now where it moved, the wait where the server names one, and
/// the read to run where the outcome is not known.
pub(super) fn release_refused(answer: &crate::socket::Answer, id: &zone::ZoneId) -> String {
    let said = answer.problem();
    let wait = match answer.retry_after {
        Some(1) => String::from(". Try again in 1 second"),
        Some(seconds) => format!(". Try again in {seconds} seconds"),
        None => String::new(),
    };
    match problem_type(answer).as_deref() {
        Some("/problems/catalog-moved") => {
            let held = serde_json::from_str::<serde_json::Value>(&answer.body)
                .ok()
                .and_then(|body| body.get("held").cloned());
            match held.as_ref().and_then(Plan::of) {
                Some(plan) => format!(
                    "{said}. The plan that waits now:\n{}\nRun `tadoru zone catalog release {id}` \
                     to read it and confirm it",
                    plan.lines(id)
                ),
                None if held.as_ref().is_some_and(serde_json::Value::is_null) => {
                    format!("{said}. No plan waits now")
                }
                None => format!(
                    "{said}. `tadoru zone catalog release {id}` reads the plan that waits now"
                ),
            }
        }
        Some("/problems/catalog-paced" | "/problems/refresh-busy") => format!("{said}{wait}"),
        Some("/problems/catalog-release-unknown") => format!(
            "{said}. `tadoru zone catalog release {id}` reads the zone again and shows whether a \
             plan still waits. A release names one digest, so sending it again cannot apply \
             another plan"
        ),
        _ => said,
    }
}
