//! `tadoru zone change`: the record route over the socket, with the sets to
//! replace and the notes of records.
//!
//! The command reads the version of the records, sends the change with that version as `If-Match`
//! and a random key of its own as `Idempotency-Key`, and says what each line did. Every try of one
//! run sends the same key, body and `If-Match`, so a try after one that landed gets the answer of
//! that one. A new run makes a new key.

use super::zone_command::{records_refused, zone_id, zone_server};
use super::{Roots, asking, problem_type, random_key, say};
use crate::socket::{Answer, Running};

/// How many times one run sends its change, or reads the version, the first try included.
pub(super) const CHANGE_TRIES: usize = 4;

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

/// The seven lists of the body of the record route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum List {
    Add,
    Remove,
    SetTtl,
    TurnOff,
    TurnOn,
    Replace,
    Notes,
}

impl List {
    /// In the order that the report lists them.
    const ALL: [Self; 7] = [
        Self::Add,
        Self::Remove,
        Self::SetTtl,
        Self::TurnOff,
        Self::TurnOn,
        Self::Replace,
        Self::Notes,
    ];

    /// The name of the list in the body and in the answer.
    const fn name(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::SetTtl => "set_ttl",
            Self::TurnOff => "turn_off",
            Self::TurnOn => "turn_on",
            Self::Replace => "replace",
            Self::Notes => "notes",
        }
    }

    /// The option that gives the lines of the list. A note has no option of its own, because up to
    /// four options make it, so the words of a note name its record instead (`item_place`).
    const fn option(self) -> &'static str {
        match self {
            Self::Add => "--add",
            Self::Remove => "--remove",
            Self::SetTtl => "--ttl",
            Self::TurnOff => "--off",
            Self::TurnOn => "--on",
            Self::Replace => "--replace",
            Self::Notes => "the notes",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|list| list.name() == name)
    }
}

/// What a note does to one field of its record: the route leaves out a field that it keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Field<T> {
    Keep,
    Clear,
    Set(T),
}

impl<T: Clone + Into<serde_json::Value>> Field<T> {
    /// The member of the field in the body, where the note gives one.
    fn member(&self) -> Option<serde_json::Value> {
        match self {
            Self::Keep => None,
            Self::Clear => Some(serde_json::Value::Null),
            Self::Set(value) => Some(value.clone().into()),
        }
    }
}

/// The note of one record: its comment and its expiry time, from the options that name it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Note {
    record: String,
    comment: Field<String>,
    expires_at: Field<u64>,
}

/// The options of a run, as the command line gives them, each in the order given.
#[derive(Debug, Default)]
pub(super) struct Options {
    pub(super) add: Vec<String>,
    pub(super) remove: Vec<String>,
    pub(super) turn_off: Vec<String>,
    pub(super) turn_on: Vec<String>,
    /// Three words for each `--ttl`: owner, type, seconds.
    pub(super) ttl: Vec<String>,
    /// Two words for each `--replace`: owner, type.
    pub(super) replace: Vec<String>,
    /// Two words for each `--comment`: record, text.
    pub(super) comment: Vec<String>,
    pub(super) no_comment: Vec<String>,
    /// Two words for each `--expires`: record, time.
    pub(super) expires: Vec<String>,
    pub(super) no_expires: Vec<String>,
}

/// An expiry time as the command line takes it: seconds since 1970, or a time of RFC 3339 in UTC
/// with whole seconds, such as `2099-01-01T00:00:00Z`.
pub(super) fn expiry_time(text: &str) -> Option<u64> {
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text.parse().ok();
    }
    let bytes = text.as_bytes();
    let shaped = bytes.len() == 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'Z';
    if !shaped {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<i64> {
        let part = text.get(from..to)?;
        part.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = tadoru_core::retry::days_from_civil(number(0, 4)?, number(5, 7)?, number(8, 10)?)?;
    let seconds = days.checked_mul(86_400)? + hour * 3600 + minute * 60 + second;
    u64::try_from(seconds).ok()
}

/// What one note option gives to one field of the note of its record.
enum Given {
    Comment(Field<String>),
    ExpiresAt(Field<u64>),
}

/// The notes of the options, one for each record text. The notes come in the order of the option
/// that first names each record, taking every `--comment`, then every `--no-comment`, `--expires`
/// and `--no-expires`, each in the order given. Two options that set one field of one note are
/// refused, with both named.
fn notes_of(options: &Options) -> Result<Vec<Note>, String> {
    // Each note, with the options that set its comment and its expiry time so far.
    let mut notes: Vec<(Note, Option<&str>, Option<&str>)> = Vec::new();
    let mut give = |record: &str, option: &'static str, given: Given| -> Result<(), String> {
        let at = match notes.iter().position(|(note, ..)| note.record == record) {
            Some(at) => at,
            None => {
                let note = Note {
                    record: record.to_owned(),
                    comment: Field::Keep,
                    expires_at: Field::Keep,
                };
                notes.push((note, None, None));
                notes.len() - 1
            }
        };
        let (note, comment_by, expires_by) = &mut notes[at];
        let (by, what) = match given {
            Given::Comment(_) => (comment_by, "comment"),
            Given::ExpiresAt(_) => (expires_by, "expiry time"),
        };
        if let Some(first) = by {
            return Err(format!(
                "{first} and {option} both say what the {what} of {record} becomes. Give one"
            ));
        }
        *by = Some(option);
        match given {
            Given::Comment(field) => note.comment = field,
            Given::ExpiresAt(field) => note.expires_at = field,
        }
        Ok(())
    };
    for [record, text] in options.comment.as_chunks::<2>().0 {
        give(
            record,
            "--comment",
            Given::Comment(Field::Set(text.clone())),
        )?;
    }
    for record in &options.no_comment {
        give(record, "--no-comment", Given::Comment(Field::Clear))?;
    }
    for [record, time] in options.expires.as_chunks::<2>().0 {
        let seconds = expiry_time(time).ok_or_else(|| {
            format!(
                "--expires {record} {time}: the time is seconds since 1970, or a time in UTC \
                 such as 2099-01-01T00:00:00Z"
            )
        })?;
        give(record, "--expires", Given::ExpiresAt(Field::Set(seconds)))?;
    }
    for record in &options.no_expires {
        give(record, "--no-expires", Given::ExpiresAt(Field::Clear))?;
    }
    Ok(notes.into_iter().map(|(note, ..)| note).collect())
}

/// What a run changes: the seven lists of the body, each in the order given.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Edits {
    add: Vec<String>,
    remove: Vec<String>,
    turn_off: Vec<String>,
    turn_on: Vec<String>,
    set_ttl: Vec<(String, String, u32)>,
    replace: Vec<(String, String)>,
    notes: Vec<Note>,
}

impl Edits {
    /// The edits of the options. This refuses a run with no edit, a lifetime that is no number in
    /// range, an expiry time that does not read, and two options that say two things of one field
    /// of one record. The options of one record make one note, as the route takes it.
    pub(super) fn from_options(options: Options) -> Result<Self, String> {
        let set_ttl = options
            .ttl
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
        let replace = options
            .replace
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[owner, kind]| (owner.clone(), kind.clone()))
            .collect();
        let notes = notes_of(&options)?;
        let edits = Self {
            add: options.add,
            remove: options.remove,
            turn_off: options.turn_off,
            turn_on: options.turn_on,
            set_ttl,
            replace,
            notes,
        };
        if List::ALL.iter().all(|list| edits.lines(*list).is_empty()) {
            return Err(String::from(
                "nothing to change. Give --add, --remove, --off, --on, --ttl, --replace, \
                 --comment, --no-comment, --expires or --no-expires, as often as you need",
            ));
        }
        Ok(edits)
    }

    /// The lines of one list as the operator gave them. A note is its record, with no comment
    /// quoted.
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
            List::Replace => self
                .replace
                .iter()
                .map(|(owner, kind)| format!("{owner} {kind}"))
                .collect(),
            List::Notes => self.notes.iter().map(|note| note.record.clone()).collect(),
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
                List::Replace => serde_json::json!(
                    self.replace
                        .iter()
                        .map(|(owner, kind)| serde_json::json!({"owner": owner, "type": kind}))
                        .collect::<Vec<_>>()
                ),
                List::Notes => serde_json::json!(
                    self.notes
                        .iter()
                        .map(|note| {
                            let mut item = serde_json::Map::new();
                            item.insert("record".into(), note.record.clone().into());
                            if let Some(comment) = note.comment.member() {
                                item.insert("comment".into(), comment);
                            }
                            if let Some(time) = note.expires_at.member() {
                                item.insert("expires_at".into(), time);
                            }
                            serde_json::Value::Object(item)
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
    let route = format!("/api/zones/{id}/records");
    let (answer, lost) = sent(
        server,
        id,
        &route,
        &edits.body(),
        "zone-change",
        waits,
        report,
    )?;
    if !answer.ok() {
        return Err(change_refused(&answer, id, lost));
    }
    changed(&answer, edits, id)
}

/// The steps that a change and a merge share: the read of the version of the records, then
/// `body` sent to `route` with `POST`, that version as `If-Match` and a key of this run made from
/// `prefix`. The answer comes back with whether a try lost its answer, so the change can have
/// landed whatever the answer says.
pub(super) fn sent(
    server: &Running,
    id: &zone::ZoneId,
    route: &str,
    body: &str,
    prefix: &str,
    waits: Waits,
    report: &mut dyn FnMut(&str),
) -> Result<(Answer, bool), String> {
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
    let key = random_key(prefix)?;
    tries(
        waits,
        report,
        "Sending it again with the same key, which answers what a try that landed got",
        || asking(server.change_keyed("POST", route, body, Some(&version), &key)),
        true,
    )
    .map_err(|gave| gave.words(id, "the change"))
}

/// Why a run stopped sending. `tadoru blocklist import` reads it too.
pub(super) struct Gave {
    /// The words of the last try.
    pub(super) last: String,
    /// The status and the type of the last answer, with no words of the server, or why there was none. The words
    /// are about the last try alone, so they can say that nothing changed where an earlier one did.
    pub(super) named: String,
    /// Whether the change can have landed: a try lost its answer, a 500 came, or a 503 does not say
    /// that it wrote nothing.
    pub(super) landed: bool,
    /// The seconds that the server asks for, where that is more than the run waits.
    pub(super) wait: Option<u64>,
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
    /// An answer to ask for again, or a lost one: its words, its name, and the wait that the server named.
    Again {
        words: String,
        named: String,
        asked: Option<u64>,
    },
}

/// The kind of a problem document: its `rule`, or the end of its `type`.
fn kind_of(answer: &Answer) -> Option<String> {
    let document: serde_json::Value = serde_json::from_str(&answer.body).ok()?;
    match document.get("rule").and_then(serde_json::Value::as_str) {
        Some(rule) => Some(rule.to_owned()),
        None => problem_type(answer).map(|kind| kind.trim_start_matches("/problems/").to_owned()),
    }
}

/// Whether a 503 of this type says that its try wrote nothing. A 503 with no type is the bound of the
/// request, and the write behind it can go on. Each other type can be about this run's own change.
pub(super) fn wrote_nothing(answer: &Answer) -> bool {
    matches!(
        kind_of(answer).as_deref(),
        Some(
            "accounts-busy"
                | "audit-full"
                | "busy"
                | "configuration-moving"
                | "ids-taken"
                | "out-of-time"
                | "stopping"
                | "too-many-changes"
                | "unavailable"
        )
    )
}

/// An answer by its status and its type alone.
pub(super) fn named(answer: &Answer) -> String {
    let status = answer.status;
    match kind_of(answer) {
        Some(kind) => format!("the server answered {status} `{kind}`"),
        None => format!("the server answered {status} and gave no reason"),
    }
}

/// The verdict on an answer to ask for again.
fn again(answer: &Answer) -> Verdict {
    let named = named(answer);
    Verdict::Again {
        words: Some(answer.problem())
            .filter(|words| !words.is_empty())
            .unwrap_or_else(|| named.clone()),
        named,
        asked: answer.retry_after,
    }
}

/// Judge one try. `landed` becomes true where the change can have landed whatever the answer.
fn judge(result: Result<Answer, String>, landed: &mut bool) -> Verdict {
    match result {
        Err(lost) => {
            *landed = true;
            Verdict::Again {
                named: lost.clone(),
                words: lost,
                asked: None,
            }
        }
        Ok(answer) if answer.status == 503 => {
            if !wrote_nothing(&answer) {
                *landed = true;
            }
            again(&answer)
        }
        Ok(answer) if answer.status == 500 => {
            *landed = true;
            // A 500 that no row keeps can come after the change landed, and a try with the same
            // key finds the truth. A stored 500 says the same on every try.
            match kind_of(&answer).as_deref() {
                Some("internal" | "outcome-unread" | "row-unread" | "start-refused") => {
                    again(&answer)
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
pub(super) fn tries(
    waits: Waits,
    report: &mut dyn FnMut(&str),
    again: &str,
    mut once: impl FnMut() -> Result<Answer, String>,
    keyed: bool,
) -> Result<(Answer, bool), Gave> {
    let mut landed = false;
    let (mut last, mut last_named) = (String::new(), String::new());
    for attempt in 0..CHANGE_TRIES {
        match judge(once(), &mut landed) {
            Verdict::Settled(answer) => return Ok((answer, landed && keyed)),
            Verdict::Again {
                words,
                named,
                asked,
            } => {
                (last, last_named) = (words, named);
                // The cap comes before the budget, so a long wait on the last try still shows.
                let asked = asked.map(std::time::Duration::from_secs);
                if asked.is_some_and(|asked| asked > waits.cap) {
                    return Err(Gave {
                        last,
                        named: last_named,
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
        named: last_named,
        landed: landed && keyed,
        wait: None,
    })
}

/// Where a refused item of the body is, in the words of the command line: `line 2 of --off`, with
/// the excerpt of the server. A note has no line of its own, because up to four options make it,
/// so its place is `the note of <record>`, from the excerpt.
fn item_place(list: &str, index: u64, excerpt: Option<&str>) -> String {
    match (List::from_name(list), excerpt) {
        (Some(List::Notes), Some(excerpt)) => format!("the note of {}", noted_record(excerpt)),
        (Some(List::Notes), None) => String::from("a note"),
        (known, excerpt) => {
            let option =
                known.map_or_else(|| format!("{list} list"), |list| list.option().to_owned());
            match excerpt {
                Some(excerpt) => format!("line {} of {option}: {excerpt}", index + 1),
                None => format!("line {} of {option}", index + 1),
            }
        }
    }
}

/// The record of the excerpt of a note. The server writes a note that reads as
/// `<record> comment=<keep|clear|set> expires_at=<keep|clear|seconds>`, and a note that does not
/// read as its record alone.
fn noted_record(excerpt: &str) -> &str {
    let Some((record, fields)) = excerpt.rsplit_once(" comment=") else {
        return excerpt;
    };
    let read = fields
        .split_once(" expires_at=")
        .is_some_and(|(comment, time)| {
            matches!(comment, "keep" | "clear" | "set")
                && (matches!(time, "keep" | "clear") || time.parse::<u64>().is_ok())
        });
    match read {
        true => record,
        false => excerpt,
    }
}

/// What a refusal of the route says, in the words of the server with the line that caused it, and
/// what to do next. `lost` says that an earlier try of this run lost its answer.
pub(super) fn change_refused(answer: &Answer, id: &zone::ZoneId, lost: bool) -> String {
    refused(answer, id, lost, None)
}

/// [`change_refused`] for a change or a merge. `file` names the file of a merge, so a refusal at
/// a line of it, of the list `file`, names that line.
pub(super) fn refused(
    answer: &Answer,
    id: &zone::ZoneId,
    lost: bool,
    file: Option<&str>,
) -> String {
    let mut said = format!(
        "the running server answers {}: {}",
        answer.status,
        answer.problem()
    );
    let document: Option<serde_json::Value> = serde_json::from_str(&answer.body).ok();
    let field = |name: &str| document.as_ref()?.get(name);
    let excerpt = field("excerpt").and_then(serde_json::Value::as_str);
    let number = |name: &str| field(name).and_then(serde_json::Value::as_u64);
    let place = match (field("list").and_then(serde_json::Value::as_str), file) {
        (Some("file"), Some(file)) => number("line").map(|line| match excerpt {
            Some(excerpt) => format!("line {line} of {file}: {excerpt}"),
            None => format!("line {line} of {file}"),
        }),
        (Some(list), _) => number("index").map(|index| item_place(list, index, excerpt)),
        _ => None,
    };
    if let Some(place) = &place {
        said.push_str(&format!(". It is {place}"));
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
                Some("in_effect") => in_effect.push(match list {
                    List::Notes => format!("the note of {line}"),
                    _ => format!("{} {line}", list.option()),
                }),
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
