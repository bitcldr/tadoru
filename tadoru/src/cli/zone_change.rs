//! `tadoru zone change`: the record route over the socket (ADR-095 Decision 11).
//!
//! The command reads the version of the records, sends the change with that version as `If-Match`
//! and a random key of its own as `Idempotency-Key`, and says what each line did. Every try of one
//! run sends the same key, body and `If-Match`, so a try after one that landed gets the answer of
//! that one. A new run makes a new key.

use super::{Roots, asking, problem_type, random_key, records_refused, say, zone_id, zone_server};
use crate::socket::{Answer, Running};

/// How many times one run sends its change, or reads the version, the first try included.
const CHANGE_TRIES: usize = 4;

/// How long a run waits between two tries.
#[derive(Clone, Copy)]
pub(super) struct Waits {
    /// The least wait, also where the server names none.
    pub(super) floor: std::time::Duration,
    /// The most wait. Where the server asks for more, the run stops and says so.
    pub(super) cap: std::time::Duration,
}

impl Waits {
    /// One to ten seconds.
    pub(super) const RUN: Self = Self {
        floor: std::time::Duration::from_secs(1),
        cap: std::time::Duration::from_secs(10),
    };
}

/// The five lists of the body of the record route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum List {
    Add,
    Remove,
    SetTtl,
    TurnOff,
    TurnOn,
}

impl List {
    /// In the order that the report lists them.
    const ALL: [Self; 5] = [
        Self::Add,
        Self::Remove,
        Self::SetTtl,
        Self::TurnOff,
        Self::TurnOn,
    ];

    /// The name of the list in the body and in the answer.
    const fn name(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::SetTtl => "set_ttl",
            Self::TurnOff => "turn_off",
            Self::TurnOn => "turn_on",
        }
    }

    /// The option that gives the lines of the list.
    const fn option(self) -> &'static str {
        match self {
            Self::Add => "--add",
            Self::Remove => "--remove",
            Self::SetTtl => "--ttl",
            Self::TurnOff => "--off",
            Self::TurnOn => "--on",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|list| list.name() == name)
    }
}

/// What a run changes: the five lists of the body, each in the order given.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Edits {
    add: Vec<String>,
    remove: Vec<String>,
    turn_off: Vec<String>,
    turn_on: Vec<String>,
    set_ttl: Vec<(String, String, u32)>,
}

impl Edits {
    /// The edits of the options. `ttl` holds three words for each `--ttl`: owner, type, seconds.
    /// This refuses a run with no edit, and a lifetime that is no number in range.
    pub(super) fn from_options(
        add: Vec<String>,
        remove: Vec<String>,
        turn_off: Vec<String>,
        turn_on: Vec<String>,
        ttl: &[String],
    ) -> Result<Self, String> {
        let set_ttl = ttl
            .as_chunks::<3>()
            .0
            .iter()
            .map(|[owner, kind, seconds]| {
                seconds
                    .parse::<u32>()
                    .ok()
                    .filter(|seconds| dns_proto::Ttl::new(*seconds).is_some())
                    .map(|seconds| (owner.clone(), kind.clone(), seconds))
                    .ok_or_else(|| {
                        format!(
                            "--ttl {owner} {kind} {seconds}: the lifetime is a number of seconds \
                             from 0 to {}",
                            dns_proto::Ttl::MAX
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if add.is_empty()
            && remove.is_empty()
            && turn_off.is_empty()
            && turn_on.is_empty()
            && set_ttl.is_empty()
        {
            return Err(String::from(
                "nothing to change. Give --add, --remove, --off, --on or --ttl, as often as you \
                 need",
            ));
        }
        Ok(Self {
            add,
            remove,
            turn_off,
            turn_on,
            set_ttl,
        })
    }

    /// The lines of one list as the operator gave them.
    fn lines(&self, list: List) -> Vec<String> {
        match list {
            List::Add => self.add.clone(),
            List::Remove => self.remove.clone(),
            List::TurnOff => self.turn_off.clone(),
            List::TurnOn => self.turn_on.clone(),
            List::SetTtl => self
                .set_ttl
                .iter()
                .map(|(owner, kind, ttl)| format!("{owner} {kind} {ttl}"))
                .collect(),
        }
    }

    /// The body of the record route. A list with no line is left out, as the route reads it.
    pub(super) fn body(&self) -> String {
        let mut body = serde_json::Map::new();
        for list in List::ALL {
            let value = match list {
                List::SetTtl => serde_json::json!(
                    self.set_ttl
                        .iter()
                        .map(|(owner, kind, ttl)| {
                            serde_json::json!({"owner": owner, "type": kind, "ttl": ttl})
                        })
                        .collect::<Vec<_>>()
                ),
                other => serde_json::json!(self.lines(other)),
            };
            if !self.lines(list).is_empty() {
                body.insert(list.name().into(), value);
            }
        }
        serde_json::Value::Object(body).to_string()
    }
}

/// `zone change`: read the version, send the change against it under a key of this run.
pub(super) fn zone_change(roots: &Roots, zone: &str, edits: &Edits) -> Result<(), String> {
    let id = zone_id(zone)?;
    let server = zone_server(roots, "change")?;
    let lines = run(&server, &id, edits, Waits::RUN, &mut |note| {
        eprintln!("tadoru zone change: {note}");
    })?;
    for line in lines {
        say(format_args!("{line}"));
    }
    Ok(())
}

/// One run: the read, then the change. `report` gets each note about a try that is sent again.
/// The lines to print come back; the key is in none of them.
pub(super) fn run(
    server: &Running,
    id: &zone::ZoneId,
    edits: &Edits,
    waits: Waits,
    report: &mut dyn FnMut(&str),
) -> Result<Vec<String>, String> {
    let read_route = format!("/api/zones/{id}/records?limit=1");
    let (read, _) = tries(
        waits,
        report,
        "Reading it again",
        || asking(server.read(&read_route)),
        false,
    )
    .map_err(|gave| {
        format!(
            "{}. Nothing was changed, because this only read",
            gave.words(id, "the read of the version")
        )
    })?;
    if !read.ok() {
        return Err(records_refused(server, &read, id));
    }
    let Some(version) = read.tag else {
        return Err(format!(
            "the server did not say which version of the records of zone {id} it read, so this \
             cannot send the change against it"
        ));
    };
    let key = random_key("zone-change")?;
    let route = format!("/api/zones/{id}/records");
    let body = edits.body();
    let (answer, lost) = tries(
        waits,
        report,
        "Sending it again with the same key, which answers what a try that landed got",
        || asking(server.change_keyed("POST", &route, &body, Some(&version), &key)),
        true,
    )
    .map_err(|gave| gave.words(id, "the change"))?;
    if !answer.ok() {
        return Err(change_refused(&answer, id, lost));
    }
    changed(&answer, edits, id)
}

/// Why a run stopped sending.
struct Gave {
    /// The words of the last try.
    last: String,
    /// Whether the change can have landed: a try lost its answer, a 500 came, or a 503 names
    /// this run's own change.
    landed: bool,
    /// The seconds that the server asks for, where that is more than the run waits.
    wait: Option<u64>,
}

impl Gave {
    fn words(&self, id: &zone::ZoneId, what: &str) -> String {
        let outcome = match (self.landed, what) {
            (true, _) => format!(
                "The change can have landed. `tadoru zone records {id}` shows what the zone \
                 serves. A line acts only where the zone differs from it, so a run again is safe"
            ),
            (false, "the change") => String::from("The server kept nothing of this run"),
            (false, _) => String::from("The server kept nothing"),
        };
        match self.wait {
            Some(seconds) => format!(
                "the server asks for {seconds} seconds before it takes {what}, which is more \
                 than this run waits. {outcome}. Run this again after that time. The last \
                 answer: {}",
                self.last
            ),
            None => format!(
                "the server gave no settled answer to {what} in {CHANGE_TRIES} tries. \
                 {outcome}. The last answer: {}",
                self.last
            ),
        }
    }
}

/// What one try tells the run.
enum Verdict {
    /// An answer to keep.
    Settled(Answer),
    /// An answer to ask for again, or a lost one: its words, and the wait that the server named.
    Again(String, Option<u64>),
}

/// The kind of a problem document: its `rule`, or the end of its `type`.
fn kind_of(answer: &Answer) -> Option<String> {
    let document: serde_json::Value = serde_json::from_str(&answer.body).ok()?;
    match document.get("rule").and_then(serde_json::Value::as_str) {
        Some(rule) => Some(rule.to_owned()),
        None => problem_type(answer).map(|kind| kind.trim_start_matches("/problems/").to_owned()),
    }
}

/// Judge one try. `landed` becomes true where the change can have landed whatever the answer.
fn judge(result: Result<Answer, String>, landed: &mut bool) -> Verdict {
    match result {
        Err(lost) => {
            *landed = true;
            Verdict::Again(lost, None)
        }
        Ok(answer) if answer.status == 503 => {
            // The 503 of a change under this key, or of a start that owes it, is this run's own.
            if matches!(
                kind_of(&answer).as_deref(),
                Some("still-writing" | "recovery-owed")
            ) {
                *landed = true;
            }
            Verdict::Again(answer.problem(), answer.retry_after)
        }
        Ok(answer) if answer.status == 500 => {
            *landed = true;
            // A 500 that no row keeps can come after the change landed, and a try with the same
            // key finds the truth. A stored 500 says the same on every try.
            match kind_of(&answer).as_deref() {
                Some("internal" | "row-unread" | "start-refused") => {
                    Verdict::Again(answer.problem(), answer.retry_after)
                }
                _ => Verdict::Settled(answer),
            }
        }
        Ok(answer) => Verdict::Settled(answer),
    }
}

/// Try `once` up to [`CHANGE_TRIES`] times. A 503, a 500 that no row keeps and a lost answer ask
/// for another try. The wait is what the server names, from the floor to the cap. Where it names
/// more, the run stops. The answer comes back with whether the change can have landed.
fn tries(
    waits: Waits,
    report: &mut dyn FnMut(&str),
    again: &str,
    mut once: impl FnMut() -> Result<Answer, String>,
    keyed: bool,
) -> Result<(Answer, bool), Gave> {
    let mut landed = false;
    let mut last = String::new();
    for attempt in 0..CHANGE_TRIES {
        match judge(once(), &mut landed) {
            Verdict::Settled(answer) => return Ok((answer, landed && keyed)),
            Verdict::Again(words, asked) => {
                last = words;
                // The cap comes before the budget, so a long wait on the last try still shows.
                let asked = asked.map(std::time::Duration::from_secs);
                if asked.is_some_and(|asked| asked > waits.cap) {
                    return Err(Gave {
                        last,
                        landed: landed && keyed,
                        wait: asked.map(|asked| asked.as_secs()),
                    });
                }
                if attempt + 1 == CHANGE_TRIES {
                    break;
                }
                report(&format!("{last}. {again}"));
                std::thread::sleep(asked.unwrap_or_default().max(waits.floor));
            }
        }
    }
    Err(Gave {
        last,
        landed: landed && keyed,
        wait: None,
    })
}

/// What a refusal of the route says, in the words of the server with the line that caused it, and
/// what to do next. `lost` says that an earlier try of this run lost its answer.
pub(super) fn change_refused(answer: &Answer, id: &zone::ZoneId, lost: bool) -> String {
    let mut said = format!(
        "the running server answers {}: {}",
        answer.status,
        answer.problem()
    );
    let document: Option<serde_json::Value> = serde_json::from_str(&answer.body).ok();
    let field = |name: &str| document.as_ref()?.get(name);
    let place = field("list")
        .and_then(serde_json::Value::as_str)
        .zip(field("index").and_then(serde_json::Value::as_u64));
    if let Some((list, index)) = place {
        let option = List::from_name(list)
            .map_or_else(|| format!("{list} list"), |list| list.option().to_owned());
        said.push_str(&format!(". It is line {} of {option}", index + 1));
        if let Some(excerpt) = field("excerpt").and_then(serde_json::Value::as_str) {
            said.push_str(&format!(": {excerpt}"));
        }
    }
    if let Some(rule) = field("rule").and_then(serde_json::Value::as_str) {
        said.push_str(&format!(" (rule {rule})"));
    }
    let landed = format!(
        "The change can have landed. `tadoru zone records {id}` shows what the zone serves. A \
         line acts only where the zone differs from it, so a run again is safe"
    );
    let note = match (answer.status, problem_type(answer).as_deref()) {
        (500, _) => landed,
        _ if lost => landed,
        (409, Some("/problems/version-moved")) => format!(
            "The records of zone {id} moved after this read them, and nothing of this run \
             landed. Run it again, which reads them again"
        ),
        (409, _) => String::from("Nothing of this run landed"),
        (404, _) => String::from(
            "Nothing of this run landed. `tadoru zone list` shows the zones of the running \
             server",
        ),
        (422, _) if place.is_some() => {
            String::from("Nothing changed. Correct the line, then run it again")
        }
        (422, _) => String::from("Nothing changed"),
        (429, _) => match answer.retry_after {
            Some(seconds) => format!("Too many changes. Run it again in {seconds} seconds"),
            None => String::from("Too many changes. Run it again later"),
        },
        _ => String::new(),
    };
    match note.is_empty() {
        true => said,
        false => format!("{said}. {note}"),
    }
}

/// The lines to print for a change that the server took: what it did, the serial, and each line
/// that was in effect already. An answer that does not read is no success, because this cannot
/// say whether the change landed.
pub(super) fn changed(
    answer: &Answer,
    edits: &Edits,
    id: &zone::ZoneId,
) -> Result<Vec<String>, String> {
    let unread = || {
        format!(
            "the server answered {} and said nothing this build reads about the result, so this \
             cannot say whether the change landed. `tadoru zone records {id}` shows what the \
             zone serves: {}",
            answer.status,
            answer.body.trim()
        )
    };
    let document: serde_json::Value = serde_json::from_str(&answer.body).map_err(|_| unread())?;
    let result = document
        .get("result")
        .and_then(serde_json::Value::as_str)
        .filter(|result| matches!(*result, "applied" | "unchanged"))
        .ok_or_else(unread)?;
    let serial = document
        .get("serial")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(unread)?;
    let mut acted = 0;
    let mut in_effect = Vec::new();
    for list in List::ALL {
        let lines = edits.lines(list);
        let outcomes = document
            .get("outcomes")
            .and_then(|outcomes| outcomes.get(list.name()))
            .and_then(serde_json::Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        if outcomes.len() != lines.len() {
            return Err(unread());
        }
        for (line, outcome) in lines.iter().zip(outcomes) {
            match outcome.as_str() {
                Some("applied") => acted += 1,
                Some("in_effect") => in_effect.push(format!("{} {line}", list.option())),
                _ => return Err(unread()),
            }
        }
    }
    // The result and the outcomes must agree: a change that acted is `applied`, and one that did
    // not is `unchanged`.
    if (result == "applied") != (acted > 0) {
        return Err(unread());
    }
    let mut report = vec![match result {
        "applied" => format!(
            "zone {id}: {} acted, {} in effect already. The serial is {serial}",
            plural(acted),
            in_effect.len()
        ),
        _ => format!("zone {id}: every line is in effect already. The serial stays {serial}"),
    }];
    report.extend(
        in_effect
            .into_iter()
            .map(|line| format!("in effect already: {line}")),
    );
    Ok(report)
}

/// `1 line`, or `N lines`.
fn plural(count: usize) -> String {
    match count {
        1 => String::from("1 line"),
        _ => format!("{count} lines"),
    }
}
