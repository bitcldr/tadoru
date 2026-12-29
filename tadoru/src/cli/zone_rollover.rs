//! `tadoru zone signing rollover`: a person starts the change of a key of a zone, chooses which key stays,
//! and says what no look can prove. Each command asks the running server over the socket, because only that
//! server makes signatures and asks the other servers. With the server stopped, a command changes nothing.
//!
//! [`shown`] has the lines of the change for `zone signing show`.

use std::io::Write as _;
use std::net::SocketAddr;

use serde_json::{Value, json};
use zone::ZoneId;

use super::zone_catalog::Input;
use super::zone_signing::online as shown_by;
use super::{zone_id, zone_key, zone_override};
use crate::cli::zone_change::{Gave, Waits, named, tries};
use crate::cli::{Roots, answering, asking, problem_type, random_key};
use crate::socket::Running;

pub(super) mod shown;

use shown::{look_words, role_words};

/// What a `zone signing rollover` command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum ZoneRolloverCommand {
    /// Start the change of a key: the server makes a new key beside the old one, and no key goes yet.
    ///
    /// The command asks nothing. Do not give the new DS record to the parent zone before `tadoru zone
    /// signing show` says so. This version refuses it, because it cannot sign zones yet.
    Start {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// The key that changes.
        #[arg(long, value_enum)]
        role: Role,
    },
    /// Choose that the new key stays, and that the change goes on to its end.
    Finish {
        #[command(flatten)]
        choice: Choice,
    },
    /// Choose that the old key stays, and that the new key goes.
    Cancel {
        #[command(flatten)]
        choice: Choice,
    },
    /// Say what the server cannot see, where `tadoru zone signing show` offers it.
    ///
    /// The command prints what you say and what to look at first. Then it asks you to type the name of
    /// the zone. Nothing changes before that.
    Confirm {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        #[command(flatten)]
        fact: Fact,
        /// The apex of the zone, such as `example.org`. Without a terminal, the command needs it.
        #[arg(long, value_name = "APEX")]
        confirm: Option<String>,
    },
}

/// The role of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Role {
    /// The key that signs the keys, in a zone with two keys. The parent zone names it.
    Ksk,
    /// The one key of a zone. The parent zone names it.
    Csk,
    /// The key that signs the records, in a zone with two keys.
    Zsk,
}

impl Role {
    const fn word(self) -> &'static str {
        match self {
            Self::Ksk => "ksk",
            Self::Csk => "csk",
            Self::Zsk => "zsk",
        }
    }
}

/// The zone of a choice, and whether the same choice starts the waits again.
#[derive(Debug, Clone, clap::Args)]
pub struct Choice {
    /// The zone, by the name of its directory under `zones/`.
    #[arg(value_name = "ZONE")]
    zone: String,
    /// Where this is the choice already, start each wait of this step again from zero, and take away what
    /// was said about this step.
    #[arg(long)]
    again: bool,
}

/// What a person says: one of the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::Args)]
#[group(required = true, multiple = false)]
pub struct Fact {
    /// The server at this address has the zone of this step, although it gives this server no answer.
    #[arg(long, value_name = "ADDR:PORT")]
    server: Option<SocketAddr>,
    /// The parent zone has the DS record of the key that stays, and none of the other key.
    #[arg(long)]
    parent: bool,
}

/// Run `what`. It gives the name of the command and what to print, or why it did nothing.
pub(super) fn run(
    roots: impl FnOnce() -> Result<Roots, String>,
    what: ZoneRolloverCommand,
    input: impl FnOnce() -> Input,
) -> (&'static str, Result<String, String>) {
    let name = match what {
        ZoneRolloverCommand::Start { .. } => "signing rollover start",
        ZoneRolloverCommand::Finish { .. } => "signing rollover finish",
        ZoneRolloverCommand::Cancel { .. } => "signing rollover cancel",
        ZoneRolloverCommand::Confirm { .. } => "signing rollover confirm",
    };
    let mut note = |note: &str| eprintln!("tadoru zone {name}: {note}");
    let is_open = match what {
        ZoneRolloverCommand::Start { .. } => zone_key::is_open(),
        _ => Ok(()),
    };
    let said = is_open
        .and_then(|()| roots())
        .and_then(|roots| asked(&roots, what, Waits::RUN, input, &mut note));
    (name, said)
}

fn asked(
    roots: &Roots,
    what: ZoneRolloverCommand,
    waits: Waits,
    input: impl FnOnce() -> Input,
    note: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let zone = match &what {
        ZoneRolloverCommand::Start { zone, .. } | ZoneRolloverCommand::Confirm { zone, .. } => zone,
        ZoneRolloverCommand::Finish { choice } | ZoneRolloverCommand::Cancel { choice } => {
            &choice.zone
        }
    };
    let id = zone_id(zone)?;
    let server = answering(roots)?.ok_or(
        "nothing was changed, because the server does not run. Only the running server changes a key of a \
         signed zone. Start the server, then run this again",
    )?;
    let asks = Asks {
        server: &server,
        id: &id,
        waits,
    };
    match what {
        ZoneRolloverCommand::Start { role, .. } => asks.start(role, note),
        ZoneRolloverCommand::Finish { choice } => asks.choose("finish", choice.again, note),
        ZoneRolloverCommand::Cancel { choice } => asks.choose("cancel", choice.again, note),
        ZoneRolloverCommand::Confirm { fact, confirm, .. } => {
            asks.confirm(fact, confirm.as_deref(), input, note)
        }
    }
}

/// What stands below the answer of a choice or a statement.
const NEXT_LOOK: &str = "The server looks at the zone again within an hour. After that,";

/// The server and the zone that a command asks about.
struct Asks<'a> {
    server: &'a Running,
    id: &'a ZoneId,
    waits: Waits,
}

impl Asks<'_> {
    fn shown(&self) -> Result<Value, String> {
        shown_by(self.server, self.id).map_err(|why| format!("nothing was changed: {why}"))
    }

    fn start(&self, role: Role, note: &mut dyn FnMut(&str)) -> Result<String, String> {
        let (id, shown) = (self.id, self.shown()?);
        if shown.get("rollover").is_some() {
            return Err(format!(
                "nothing was changed, because a key of the zone {id} changes already. {}",
                look_at(id)
            ));
        }
        let mark = text(&shown, "key_file").ok_or_else(|| {
            format!(
                "nothing was changed, because the server reads no key file of the zone {id}. {}",
                look_at(id)
            )
        })?;
        let body = json!({"role": role.word(), "key_file": mark});
        let done = self.sent("", &body, note)?;
        let said = started(id, &shown, role, &done).ok_or_else(|| self.unread(&done))?;
        zone_key::ended(id, said, done.get("problem").is_none())
    }

    fn choose(
        &self,
        word: &str,
        again: bool,
        note: &mut dyn FnMut(&str),
    ) -> Result<String, String> {
        let rolls = self.rollover()?;
        if again {
            note(
                "each wait of this step starts again from zero, and what was said about this step goes",
            );
        }
        let body = json!({"seen": self.seen(&rolls)?, "again": again});
        self.told(&format!("/{word}"), &body, note)
    }

    fn confirm(
        &self,
        fact: Fact,
        typed: Option<&str>,
        input: impl FnOnce() -> Input,
        note: &mut dyn FnMut(&str),
    ) -> Result<String, String> {
        let id = self.id;
        let shown = self.shown()?;
        let rolls = self.rollover_of(&shown)?;
        let seen = self.seen(rolls)?;
        let offered = rolls.get("facts").and_then(Value::as_array);
        let offered = offered.and_then(|all| all.iter().find(|one| fact.is(one)));
        let Some(offered) = offered else {
            let why = look_words(rolls).unwrap_or("The last look did not leave that open");
            return Err(format!(
                "nothing was changed, because the server does not ask for this now. {why}. {}",
                look_at(id)
            ));
        };
        let apex = text(&shown, "name").and_then(zone_override::name);
        let (Some(apex), Some(words)) = (apex, text(offered, "words")) else {
            return Err(format!(
                "nothing was changed, because the answer has no form that this build reads: {shown}"
            ));
        };
        let mut body = json!({"seen": seen, "fact": fact.word()});
        for field in ["server", "names_servers"] {
            if let Some(value) = offered.get(field) {
                body[field] = value.clone();
            }
        }
        let mut input = input();
        // Nobody says what did not come out.
        writeln!(input.plan, "zone {id} ({apex}): {words}")
            .and_then(|()| input.plan.flush())
            .map_err(|error| {
                format!(
                    "nothing was changed, because the lines did not print: standard output: {error}"
                )
            })?;
        body["confirm"] = json!(zone_override::typed_apex(&apex, typed, input)?);
        self.told("/confirm", &body, note)
    }

    /// The change of a key that runs in the zone.
    fn rollover(&self) -> Result<Value, String> {
        self.rollover_of(&self.shown()?).cloned()
    }

    fn rollover_of<'a>(&self, shown: &'a Value) -> Result<&'a Value, String> {
        shown.get("rollover").ok_or_else(|| {
            format!(
                "nothing was changed, because no key of the zone {} changes now",
                self.id
            )
        })
    }

    /// The mark of the step, which goes back with each word about it.
    fn seen<'a>(&self, rolls: &'a Value) -> Result<&'a str, String> {
        text(rolls, "seen").ok_or_else(|| {
            format!(
                "nothing was changed, because the server cannot read how far the change of the key of the \
                 zone {} is. The log of the server says why",
                self.id
            )
        })
    }

    /// [`Asks::sent`] for a request whose answer is one sentence.
    fn told(&self, path: &str, body: &Value, note: &mut dyn FnMut(&str)) -> Result<String, String> {
        let done = self.sent(path, body, note)?;
        let said = text(&done, "said").ok_or_else(|| self.unread(&done))?;
        let id = self.id;
        Ok(format!(
            "zone {id}: {said}\n{NEXT_LOOK} `tadoru zone signing show {id}` says what comes next"
        ))
    }

    /// Send `body` to `path` below the route of the change. Each try of a run has the same key, so one run
    /// changes one thing at most. `note` gets a line for each try that is sent again.
    fn sent(&self, path: &str, body: &Value, note: &mut dyn FnMut(&str)) -> Result<Value, String> {
        let route = format!("/api/zones/{}/signing/rollover{path}", self.id);
        let (body, key) = (body.to_string(), random_key("zone-signing-rollover")?);
        let (answer, lost) = tries(
            self.waits,
            note,
            "Sending it again with the same key, which answers what a try that landed got",
            || {
                asking(
                    self.server
                        .change_keyed_bytes("POST", &route, body.as_bytes(), None, &key),
                )
                .and_then(zone_key::settled)
            },
            true,
        )
        .map_err(|gave| self.gave_up(&gave))?;
        if answer.ok() {
            return serde_json::from_str(&answer.body)
                .map_err(|_| self.unread(&Value::String(answer.body)));
        }
        let problem = answer.problem();
        Err(match problem_type(&answer).as_deref() {
            // The words of these say themselves that the outcome is open.
            Some(
                "/problems/already-refused"
                | "/problems/outcome-unknown"
                | "/problems/signing-unknown",
            ) => self.not_known(&problem),
            _ if answer.status >= 500 => format!(
                "{}. The log of the server says why",
                self.not_known(&named(&answer))
            ),
            _ if lost => self.not_known(&named(&answer)),
            _ => format!("nothing was changed: {problem}"),
        })
    }

    /// The end of a run with no settled answer. Where the outcome is open, the words of the server are about
    /// its last try alone, and they can say that nothing changed. So only the status and the type show.
    fn gave_up(&self, gave: &Gave) -> String {
        let waits = gave.wait.map_or_else(String::new, |seconds| {
            format!(
                ". It asks for {seconds} seconds before the next try, which is more than this run waits"
            )
        });
        match gave.landed {
            true => self.not_known(&format!("{}{waits}", gave.named)),
            false => format!(
                "nothing was changed: {}{waits}. Run this again later",
                gave.last
            ),
        }
    }

    fn not_known(&self, last: &str) -> String {
        format!(
            "it is not known if the change came. {}. The last try: {last}",
            look_at(self.id)
        )
    }

    fn unread(&self, body: &Value) -> String {
        format!(
            "the server did this, and its answer has no form that this build reads: {body}. {}",
            look_at(self.id)
        )
    }
}

impl Fact {
    const fn word(self) -> &'static str {
        match self.server {
            Some(_) => "server_is_current",
            None => "parent_names_staying_key",
        }
    }

    /// Whether `offered` of the read is about this.
    fn is(self, offered: &Value) -> bool {
        let server = text(offered, "server").map(str::parse::<SocketAddr>);
        text(offered, "fact") == Some(self.word())
            && match self.server {
                Some(asked) => server == Some(Ok(asked)),
                None => true,
            }
    }
}

fn look_at(id: &ZoneId) -> String {
    format!("Run `tadoru zone signing show {id}`, which says what stands now")
}

fn text<'a>(of: &'a Value, key: &str) -> Option<&'a str> {
    of.get(key)?.as_str()
}

fn time(of: &Value, key: &str) -> Option<String> {
    of.get(key)?.as_i64().map(super::when)
}

/// The text of a start that ran, where `shown` is the zone before it.
fn started(id: &ZoneId, shown: &Value, role: Role, done: &Value) -> Option<String> {
    let mut said = format!(
        "zone {id}: the change of its {} runs. The new key is {}, {}",
        role_words(role.word()),
        done.get("tag")?.as_u64()?,
        text(done, "algorithm")?
    );
    if let Some(serial) = done.get("serial") {
        said.push_str(&format!("\nserial {serial} is the first one with it"));
    }
    if let Some(ds) = done.get("ds") {
        // A record right after a start is never ready, whatever a later server calls its state.
        said.push_str(&format!(
            "\nDS record of the new key, state wait:\n  {} IN DS {}",
            text(shown, "name")?,
            text(ds, "record")?
        ));
    }
    said.push_str(&format!("\n{}", text(done, "words")?));
    if let Some(problem) = text(done, "problem") {
        said.push_str(&format!("\n{problem}"));
    }
    Some(said)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "tests/zone_rollover.rs"]
mod tests;
