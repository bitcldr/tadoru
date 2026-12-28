//! `tadoru zone convert` (to a primary, a stub or a secondary) and `tadoru zone refresh`: change
//! the kind of a zone of the running server, and ask a stub zone that learns its servers to
//! refresh now.

use super::super::zone_change::{Gave, Waits, tries};
use super::super::{Roots, asking, problem_type, random_key, say};
use super::{zone_id, zone_server};
use crate::cli::blocklist_status::when;
use crate::cli::config_validate::OWED;

/// The kind that a convert gives a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ConvertKind {
    /// A primary zone, with a `records.zone` of its own.
    Primary,
    /// A stub zone, which learns its servers from primaries or holds a list of them.
    Stub,
    /// A secondary zone, which holds a copy of the zone that it transfers from its primaries.
    Secondary,
}

impl ConvertKind {
    fn word(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Stub => "stub",
            Self::Secondary => "secondary",
        }
    }
}

/// What the options of `zone convert` ask for, besides the zone.
#[derive(Debug, Clone)]
pub struct Convert {
    pub kind: ConvertKind,
    pub name_server: Option<String>,
    pub addresses: Vec<std::net::IpAddr>,
    pub serial: Option<String>,
    pub primaries: Vec<String>,
    pub servers: Vec<String>,
    pub id: Option<String>,
}

/// One `--server NAME[=ADDRESS,ADDRESS]` as the object of `NewStubServer`.
fn stub_server(text: &str) -> Result<serde_json::Value, String> {
    let (name, addresses) = match text.split_once('=') {
        Some((name, addresses)) => (name, Some(addresses)),
        None => (text, None),
    };
    if name.is_empty() {
        return Err(format!(
            "--server {text:?} names no server: write NAME, or NAME=ADDRESS,ADDRESS"
        ));
    }
    let mut server = serde_json::json!({ "name": name });
    if let Some(addresses) = addresses {
        let parsed = addresses
            .split(',')
            .map(|address| {
                address
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| format!("--server {text:?}: {address:?} is not an address"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        server["addresses"] = serde_json::json!(parsed);
    }
    Ok(server)
}

/// The body of a convert, with the keys that the options gave. The server decides which keys a
/// kind takes, so a key of the other kind goes with the rest and is refused there. A secondary is
/// the one kind that this refuses before it sends, as `zone create` does: it needs a primary and
/// takes no key of the records of a primary or of a list of servers.
pub(in crate::cli) fn convert_body(convert: &Convert) -> Result<String, String> {
    if convert.kind == ConvertKind::Secondary {
        secondary_checked(convert)?;
    }
    let mut body = serde_json::json!({ "kind": convert.kind.word() });
    if let Some(name_server) = &convert.name_server {
        body["name_server"] = serde_json::json!(name_server);
    }
    if !convert.addresses.is_empty() {
        body["addresses"] = serde_json::json!(convert.addresses);
    }
    if let Some(serial) = &convert.serial {
        body["serial"] = serde_json::json!(serial);
    }
    if !convert.primaries.is_empty() {
        body["primaries"] = serde_json::json!(convert.primaries);
    }
    if !convert.servers.is_empty() {
        let servers = convert
            .servers
            .iter()
            .map(|text| stub_server(text))
            .collect::<Result<Vec<_>, _>>()?;
        body["servers"] = serde_json::json!(servers);
    }
    if let Some(id) = &convert.id {
        body["id"] = serde_json::json!(zone_id(id)?.as_str());
    }
    Ok(body.to_string())
}

/// The options of a convert to a secondary: it copies the zone from its primaries, so it needs
/// one, and it holds no records of its own to make.
fn secondary_checked(convert: &Convert) -> Result<(), String> {
    if convert.primaries.is_empty() {
        return Err(String::from(
            "--kind secondary needs --primary ADDRESS, once for each primary to copy the zone from",
        ));
    }
    if convert.name_server.is_some() || !convert.addresses.is_empty() || convert.serial.is_some() {
        return Err(String::from(
            "--name-server, --address and --serial make the records of a primary, and a secondary \
             copies its records: leave them out with --kind secondary",
        ));
    }
    if !convert.servers.is_empty() {
        return Err(String::from(
            "--server is the list of a static stub: leave it out with --kind secondary, and give \
             --primary",
        ));
    }
    Ok(())
}

/// `zone convert`: read the zone, then `POST /api/zones/{id}/convert` over the socket against the
/// entity tag of that read, under a key of this run. A 503, a lost answer and a 500 that no row
/// keeps go again with the same key, so a try after one that landed gets its answer. With `check`
/// it is the dry run at `/convert/check`, which reads nothing, takes no key and changes nothing.
pub(in crate::cli) fn convert_zone(
    roots: &Roots,
    zone: &str,
    convert: &Convert,
    check: bool,
) -> Result<(), String> {
    let id = zone_id(zone)?;
    let body = convert_body(convert)?;
    let server = zone_server(roots, "convert")?;
    let said = run(
        &server,
        &id,
        convert,
        &body,
        check,
        Waits::RUN,
        &mut |note| eprintln!("tadoru zone convert: {note}"),
    )?;
    say(format_args!("{said}"));
    Ok(())
}

/// One run of `zone convert`: the lines to print. `report` gets each note about a try that goes
/// again.
pub(in crate::cli) fn run(
    server: &crate::socket::Running,
    id: &zone::ZoneId,
    convert: &Convert,
    body: &str,
    check: bool,
    waits: Waits,
    report: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let route = format!("/api/zones/{id}/convert");
    let moved = convert.id.as_deref().is_some_and(|new| new != id.as_str());
    if check {
        let answer = asking(server.check(&format!("{route}/check"), body))?;
        if !answer.ok() {
            return Err(convert_refused(&answer, id, moved, Sent::Check));
        }
        return checked_said(id, convert.kind, &answer.body);
    }
    let read_route = format!("/api/zones/{id}");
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
            gave_words(&gave, id, "the read of the zone")
        )
    })?;
    if !read.ok() {
        return Err(convert_refused(&read, id, moved, Sent::Convert));
    }
    let Some(tag) = read.tag.as_deref() else {
        return Err(format!(
            "the server gave no entity tag with its read of zone {id}, so this cannot send the \
             convert against it"
        ));
    };
    let key = random_key("zone-convert")?;
    let (answer, lost) = tries(
        waits,
        report,
        "Sending it again with the same key, which answers what a try that landed got",
        || asking(server.change_keyed("POST", &route, body, Some(tag), &key)),
        true,
    )
    .map_err(|gave| gave_words(&gave, id, "the convert"))?;
    if !answer.ok() {
        return Err(convert_refused(
            &answer,
            id,
            moved,
            if lost { Sent::Lost } else { Sent::Convert },
        ));
    }
    converted_said(id, convert.kind, &answer.body)
}

/// Why a run stopped sending, in words: the last answer, and whether the convert can have landed.
fn gave_words(gave: &Gave, id: &zone::ZoneId, what: &str) -> String {
    let outcome = if gave.landed {
        format!(
            "The convert can have landed. `tadoru zone list` shows the kind of the zone, and \
             `GET /api/zones/{id}` shows its stub source"
        )
    } else {
        String::from("The server kept nothing of this run")
    };
    match gave.wait {
        Some(seconds) => format!(
            "the server asks for {seconds} seconds before it takes {what}, which is more than \
             this run waits. {outcome}. Run this again after that time. The last answer: {}",
            gave.last
        ),
        None => format!(
            "the server gave no settled answer to {what} in {} tries. {outcome}. The last \
             answer: {}",
            super::super::zone_change::CHANGE_TRIES,
            gave.last
        ),
    }
}

/// What a refusal answers: a check, a convert, or a convert after a try that can have landed: one
/// that lost its answer, a 500, or a 503 that does not say that it wrote nothing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum Sent {
    Check,
    Convert,
    Lost,
}

/// What `zone convert` says where the server refused: its words, and a note where a convert sent
/// before, whose answer was lost, can have landed. `moved` is whether the convert names a new id.
pub(in crate::cli) fn convert_refused(
    answer: &crate::socket::Answer,
    id: &zone::ZoneId,
    moved: bool,
    sent: Sent,
) -> String {
    let said = answer.problem();
    let mut notes = Vec::new();
    match (problem_type(answer).as_deref(), answer.status) {
        (Some("/problems/same-kind"), _) => notes.push(format!(
            "A convert of zone {id} sent before can have landed: `tadoru zone list` shows a \
             primary, a stub or a secondary, and `GET /api/zones/{id}` shows the source of a \
             stub, static or learned, as `stub.source`"
        )),
        (Some("/problems/zone-exists"), _) if moved => notes.push(format!(
            "A convert of zone {id} to the new id sent before can have landed: `tadoru zone \
             list` shows the zones"
        )),
        (_, 404) if moved => notes.push(format!(
            "A convert of zone {id} to the new id sent before can have landed: `tadoru zone \
             list` shows the zones"
        )),
        (Some("/problems/zone-unloaded"), _) => notes.push(format!(
            "Nothing was changed. Run this again after zone {id} loads its first copy, which \
             `tadoru zone list` shows as a state other than unloaded"
        )),
        (Some("/problems/stale-revision"), _) => notes.push(format!(
            "The configuration moved after this read zone {id}. Run this again, which reads the \
             zone again"
        )),
        (Some("/problems/configuration-moving"), _) if sent == Sent::Check => notes.push(
            String::from("Nothing was checked. Running this again checks again"),
        ),
        _ => {}
    }
    if sent == Sent::Lost && notes.is_empty() {
        notes.push(format!(
            "{}, so the convert can have landed: `tadoru zone list` shows whether it did",
            if answer.status == 500 {
                "The server answered 500"
            } else {
                "An earlier try of this run got no settled answer"
            }
        ));
    }
    let owed = serde_json::from_str::<serde_json::Value>(&answer.body)
        .ok()
        .and_then(|document| document.get("results_owed")?.as_bool())
        .unwrap_or(false);
    if sent == Sent::Check && owed {
        notes.push(OWED.to_owned());
    }
    match notes.is_empty() {
        true => said,
        false => format!("{said}. {}", notes.join(". ")),
    }
}

fn list_of(value: &serde_json::Value, key: &str) -> String {
    let keys: Vec<&str> = value
        .get(key)
        .and_then(serde_json::Value::as_array)
        .map(|keys| keys.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();
    if keys.is_empty() {
        String::from("none")
    } else {
        keys.join(", ")
    }
}

fn zone_after(id: &zone::ZoneId, document: &serde_json::Value) -> String {
    match document.get("zone").and_then(serde_json::Value::as_str) {
        Some(after) if after != id.as_str() => format!("{id} as {after}"),
        _ => id.to_string(),
    }
}

fn unreadable(what: &str, body: &str) -> String {
    format!(
        "the server answered a {what} that this cannot read. `tadoru zone list` shows the zones \
         as they stand: {}",
        body.trim()
    )
}

/// The lines of an answer of a convert that landed.
pub(in crate::cli) fn converted_said(
    id: &zone::ZoneId,
    kind: ConvertKind,
    body: &str,
) -> Result<String, String> {
    let document: serde_json::Value =
        serde_json::from_str(body).map_err(|_| unreadable("convert", body))?;
    let (Some(revision), Some(command)) = (
        document.get("revision").and_then(serde_json::Value::as_u64),
        document.get("command").and_then(serde_json::Value::as_str),
    ) else {
        return Err(unreadable("convert", body));
    };
    Ok(format!(
        "converted zone {} to a {} as revision {revision}\ncommand: {command}\ncarried: {}\ndropped: {}",
        zone_after(id, &document),
        kind.word(),
        list_of(&document, "carried"),
        list_of(&document, "dropped"),
    ))
}

/// The lines of an answer of a check of a convert.
pub(in crate::cli) fn checked_said(
    id: &zone::ZoneId,
    kind: ConvertKind,
    body: &str,
) -> Result<String, String> {
    let document: serde_json::Value =
        serde_json::from_str(body).map_err(|_| unreadable("check", body))?;
    let mut lines = Vec::new();
    if document
        .get("unchanged")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        let command = document
            .get("command")
            .and_then(serde_json::Value::as_str)
            .map(|command| format!(", as command {command}"))
            .unwrap_or_default();
        let revision = document
            .get("revision")
            .and_then(serde_json::Value::as_u64)
            .map(|revision| format!(" at revision {revision}"))
            .unwrap_or_default();
        lines.push(format!(
            "the convert of zone {} would change nothing: it landed already{command}{revision}",
            zone_after(id, &document)
        ));
    } else {
        lines.push(format!(
            "zone {} can be converted to a {}. Nothing was changed",
            zone_after(id, &document),
            kind.word()
        ));
    }
    lines.push(format!("carried: {}", list_of(&document, "carried")));
    lines.push(format!("dropped: {}", list_of(&document, "dropped")));
    if document
        .get("results_owed")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        lines.push(String::from(
            "this answer is provisional: a zone owes a result of a change of records, which the \
             convert settles first",
        ));
    }
    Ok(lines.join("\n"))
}

/// `zone refresh`: `POST /api/zones/{id}/refresh` with an empty object, which the route takes
/// without a key or a revision. It asks a stub zone that learns its servers to refresh now, and
/// prints what the server did with the ask.
pub(in crate::cli) fn refresh_zone(roots: &Roots, zone: &str) -> Result<(), String> {
    let id = zone_id(zone)?;
    let server = zone_server(roots, "refresh")?;
    let answer = asking(server.change("POST", &format!("/api/zones/{id}/refresh"), "{}", None))?;
    if !answer.ok() {
        return Err(refresh_refused(&answer, &id));
    }
    say(format_args!("{}", refreshed_said(&id, &answer.body)?));
    Ok(())
}

/// What `zone refresh` says where the server refused: its words, and a note for a zone with
/// nothing to refresh. A static stub can become a stub that learns its servers, and a primary
/// holds its own records and needs no refresh.
pub(in crate::cli) fn refresh_refused(answer: &crate::socket::Answer, id: &zone::ZoneId) -> String {
    let said = answer.problem();
    match problem_type(answer).as_deref() {
        Some("/problems/zone-kind") if said.contains("static stub") => format!(
            "{said}. `tadoru zone convert {id} --kind stub --primary ADDRESS` makes it a stub \
             that learns its servers, and drops its list of servers"
        ),
        Some("/problems/zone-kind") => {
            format!("{said}. A primary holds its own records, so it needs no refresh")
        }
        Some("/problems/zone-pending" | "/problems/refresh-busy") => {
            format!("{said}. Nothing started: run this again in a moment")
        }
        _ => said,
    }
}

/// The lines of an answer of an ask to refresh.
pub(in crate::cli) fn refreshed_said(id: &zone::ZoneId, body: &str) -> Result<String, String> {
    let document: serde_json::Value =
        serde_json::from_str(body).map_err(|_| unreadable("refresh", body))?;
    let flag = |key: &str| document.get(key).and_then(serde_json::Value::as_bool);
    let (Some(started), Some(running), Some(queued)) =
        (flag("started"), flag("running"), flag("queued"))
    else {
        return Err(unreadable("refresh", body));
    };
    let first = if started {
        format!("asked zone {id} to refresh: a refresh started")
    } else if queued {
        format!("asked zone {id} to refresh: all places are taken, so it waits for a free one")
    } else if running {
        format!("asked zone {id} to refresh: a refresh runs already, and this started nothing")
    } else {
        format!(
            "asked zone {id} to refresh: nothing started, because the last try is under a minute old"
        )
    };
    let mut lines = vec![
        first,
        format!("started: {started}"),
        format!("running: {running}"),
        format!("queued: {queued}"),
    ];
    if let Some(next) = document
        .get("next_refresh_at")
        .and_then(serde_json::Value::as_i64)
    {
        lines.push(format!("next refresh at: {}", when(next)));
    }
    Ok(lines.join("\n"))
}
