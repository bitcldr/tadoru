//! `tadoru zone signing on`, `off` and `import` while the server runs: `PUT` on the signing of the zone,
//! `PATCH` on the zone and `POST` on its key import, over the socket. The server makes the key and the
//! signatures, and it judges what stands at the zone.

use hyper::Method;
use serde_json::{Value, json};
use zeroize::Zeroizing;
use zone::ZoneId;

use super::{DenialKind, KeyAlgorithm, Settings, held_steps};
use crate::cli::asking;
use crate::cli::secret::online::Online;
use crate::cli::zone_change::{Gave, Waits, named, tries, wrote_nothing};
use crate::cli::zone_command::zone_signing::{lines, online as shown};
use crate::cli::{random_key, revision_of, revision_of_tag};
use crate::socket::held::{ANSWER_LIMIT, Answered, Unanswered};
use crate::socket::{Answer, Running};

/// The word of `algorithm` in the routes.
const fn word_of(algorithm: KeyAlgorithm) -> &'static str {
    match algorithm {
        KeyAlgorithm::Ecdsap256sha256 => "ecdsap256sha256",
        KeyAlgorithm::Ed25519 => "ed25519",
        KeyAlgorithm::Rsasha256 => "rsasha256",
    }
}

/// The settings as the route takes them. One that is not asked is absent, so it stays as it is.
fn body(asks: Settings) -> String {
    let mut body = json!({"enabled": true, "new_key": asks.new_key});
    if let Some(algorithm) = asks.algorithm {
        body["algorithm"] = json!(word_of(algorithm));
    }
    if let Some(denial) = asks.denial {
        body["denial"] = json!(match denial {
            DenialKind::Nsec => "nsec",
            DenialKind::Nsec3 => "nsec3",
        });
    }
    if let Some(days) = asks.signature_days {
        body["signature_days"] = json!(days);
    }
    if let Some(mark) = asks.old_ds_is_gone {
        body["old_ds_is_gone"] = json!(mark.to_string());
    }
    body.to_string()
}

/// What one try got. A change that is not at its end is a lost answer: the same request goes again with the
/// same key, and no later answer says that nothing changed.
pub(in crate::cli) fn settled(answer: Answer) -> Result<Answer, String> {
    let kind = crate::cli::problem_type(&answer);
    match answer.status == 409 && kind.as_deref() == Some("/problems/not-settled") {
        true => Err(named(&answer)),
        false => Ok(answer),
    }
}

/// Turn the signing of the zone on. Each try of a run has the same key, so one run makes one key at most.
/// `report` gets a line for each try that is sent again.
pub(super) fn on(
    server: &Running,
    id: &ZoneId,
    asks: Settings,
    waits: Waits,
    report: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let (route, body) = (format!("/api/zones/{id}/signing"), body(asks));
    let key = random_key("zone-signing-on")?;
    let (answer, lost) = tries(
        waits,
        report,
        "Sending it again with the same key, which answers what a try that landed got",
        || {
            asking(server.change_keyed_bytes("PUT", &route, body.as_bytes(), None, &key))
                .and_then(settled)
        },
        true,
    )
    .map_err(|gave| no_answer(id, &gave))?;
    if !answer.ok() {
        return Err(refused(id, &answer, lost));
    }
    let answers = asks.old_ds_is_gone.is_some();
    let (first, is_whole) = said(id, &answer.body, answers)?;
    // The read changes nothing, so its failure is no failure of the change.
    let now = shown(server, id).ok();
    let said = match now.and_then(|now| Some((next(&now, answers)?, lines(&now)?))) {
        Some((next, lines)) => format!("{first}\n{}{next}", lines.join("\n")),
        None => format!(
            "{first}\nThe signing of the zone did not read. Run `tadoru zone signing show {id}`"
        ),
    };
    super::ended(id, said, is_whole)
}

/// Turn the signing of the zone off: `PATCH /api/zones/{id}` with `signing.enabled` against the revision of a
/// read, so a change that landed in between is not written over. It sends no key and sends once, as `zone
/// disable` does: a change that changes nothing then spends no revision, and the answer says that nothing changed.
pub(super) fn off(server: &Running, id: &ZoneId) -> Result<String, String> {
    let route = format!("/api/zones/{id}");
    let read = asking(server.read(&route))?;
    if !read.ok() {
        return Err(format!("nothing changed: {}", read.problem()));
    }
    let Some(before) = read.tag else {
        return Err(format!(
            "nothing changed: the server gave no entity tag with its read of zone {id}, so this cannot send \
             the change against it"
        ));
    };
    let not_known = || {
        format!(
            "It is not known if the signing is off. Run `tadoru zone signing show {id}`, which says what \
             stands now"
        )
    };
    let body = json!({"signing.enabled": false}).to_string();
    let answer = asking(server.change("PATCH", &route, &body, Some(&before)))
        .map_err(|why| format!("{why}. {}", not_known()))?;
    if !answer.ok() {
        return Err(refused_off(&answer, not_known));
    }
    let Some(revision) = revision_of(&answer.body) else {
        return Err(format!(
            "the server answered {} and said nothing about a revision. {}",
            answer.status,
            not_known()
        ));
    };
    let first = match revision_of_tag(&before).is_some_and(|before| revision <= before) {
        true => format!("zone {id}: the signing is off already, and this run changed nothing"),
        false => format!("zone {id}: the signing is off, as revision {revision}"),
    };
    // The read changes nothing, so its failure is no failure of the change.
    let now = shown(server, id).ok();
    Ok(match now.and_then(|now| lines(&now)) {
        Some(lines) => format!("{first}\n{}\n", lines.join("\n")),
        None => format!(
            "{first}\nThe signing of the zone did not read. Run `tadoru zone signing show {id}`\n"
        ),
    })
}

/// A refusal of [`off`]. It says that nothing changed only where the answer shows that.
fn refused_off(answer: &Answer, not_known: impl Fn() -> String) -> String {
    let kind = crate::cli::problem_type(answer);
    let is_open = match kind.as_deref() {
        Some(
            "/problems/not-settled"
            | "/problems/unfinished"
            | "/problems/already-refused"
            | "/problems/outcome-unknown",
        ) => true,
        _ => answer.status == 500 || (answer.status == 503 && !wrote_nothing(answer)),
    };
    match is_open {
        true => format!("{}. {}", named(answer), not_known()),
        false => format!("nothing changed: {}", answer.problem()),
    }
}

fn not_known(id: &ZoneId) -> String {
    format!(
        "It is not known if the change came. Run `tadoru zone signing show {id}`, which says what stands now. \
         Do not run this command again before that. A new run is another change, and with --new-key it can \
         make one more key"
    )
}

/// The end of a run with no settled answer. Where the outcome is open, the words of the server are about its last
/// try alone, and they can ask for a new request, so only the status and the type of that answer show.
fn no_answer(id: &ZoneId, gave: &Gave) -> String {
    let waits = gave.wait.map_or_else(String::new, |seconds| {
        format!(
            ". It asks for {seconds} seconds before the next try, which is more than this run waits"
        )
    });
    match gave.landed {
        true => format!("{}. The last try: {}{waits}", not_known(id), gave.named),
        false => format!(
            "the server gave no settled answer: {}{waits}. Nothing changed. Run this again later",
            gave.last
        ),
    }
}

/// A refusal. Where an earlier try of this run left the outcome open, or this one did, its words do not show, as
/// in [`no_answer`]. A change that failed after its key came has its own words, which say so.
fn refused(id: &ZoneId, answer: &Answer, lost: bool) -> String {
    let kind = crate::cli::problem_type(answer);
    let problem = answer.problem();
    match kind.as_deref() {
        Some("/problems/already-refused" | "/problems/outcome-unknown") => {
            format!("{problem}. {}", not_known(id))
        }
        _ if answer.status == 500 => format!(
            "{}. The last try: {}. The log of the server says why",
            not_known(id),
            named(answer)
        ),
        _ if lost => format!("{}. The last try: {}", not_known(id), named(answer)),
        _ => format!("nothing of this change was made: {problem}"),
    }
}

/// The line on the change that ran, and whether all of it came, or why the key is not in its place.
/// `answers` says that the change had the answer for the old DS records, which the server keeps.
fn said(id: &ZoneId, body: &str, answers: bool) -> Result<(String, bool), String> {
    let unread = || {
        format!(
            "the server did this, and its answer has no form that this build reads: {body}. {}",
            not_known(id)
        )
    };
    let done = serde_json::from_str::<Value>(body).map_err(|_| unread())?;
    let text = |of: &Value, name: &str| of.get(name).and_then(Value::as_str).map(str::to_owned);
    let key = done.get("key").ok_or_else(unread)?;
    let problem = text(&done, "problem");
    let revision = done.get("revision").and_then(Value::as_u64);
    let mut said = match text(key, "outcome").as_deref() {
        Some("made") => {
            let tag = key.get("tag").and_then(Value::as_u64).ok_or_else(unread)?;
            super::in_place(id, tag, text(key, "retired").as_deref())
        }
        Some("in_place_before") if revision.is_none() && problem.is_none() && answers => {
            format!(
                "zone {id}: the settings and the key were in their place, and the server took your answer \
                 for the old DS records. It signs the zone at its next renewal"
            )
        }
        Some("in_place_before") if revision.is_none() && problem.is_none() => {
            format!(
                "zone {id}: the settings and the key are in their place already, so nothing changed"
            )
        }
        Some("in_place_before") => format!("zone {id}: the key that was in its place stays"),
        Some("not_in_place") => {
            let why = problem.unwrap_or_else(|| String::from("the server gave no reason"));
            return Err(format!(
                "{why}. The settings of the signing can be in force. Run `tadoru zone signing show {id}`, \
                 which says what stands now"
            ));
        }
        // A word of a later server is no success that this build knows.
        _ => {
            let why = problem.unwrap_or_else(|| String::from("the server gave no reason"));
            return Err(format!(
                "{why}. The settings of the signing can be in force. {}",
                not_known(id)
            ));
        }
    };
    if let Some(revision) = revision {
        said.push_str(&format!(
            "\nThe settings are in force as revision {revision}"
        ));
    }
    let is_whole = problem.is_none();
    if let Some(problem) = problem {
        said.push_str(&format!("\n{problem}"));
    }
    Ok((said, is_whole))
}

/// What the person does next, with a line of its own, or nothing where the lines above say it. The server can
/// take the answer for the old DS records before it signs the zone, so with `answers` a line says which it is.
fn next(now: &Value, answers: bool) -> Option<String> {
    let apex = now.get("name")?.as_str()?;
    Some(match now.get("state")?.as_str()? {
        "held" => format!("\n{}", held_steps(apex, true)),
        "signed" if answers => String::from("\nThe zone is signed now"),
        _ if answers => String::from(
            "\nThe zone is not signed yet. Do not add a DS record to the parent zone while the state of that \
             record is wait",
        ),
        _ => String::new(),
    })
}

/// The answer of a request on the connection of `server`.
fn answer_of(answered: Answered) -> Answer {
    Answer {
        status: answered.status,
        tag: None,
        retry_after: answered.retry_after,
        body: String::from_utf8_lossy(&answered.body).into_owned(),
    }
}

fn why_unanswered(unanswered: Unanswered) -> String {
    match unanswered {
        Unanswered::NotSent(why) | Unanswered::MayHaveLeft(why) => why,
    }
}

/// [`shown`] over the connection of `server`.
fn shown_over(server: &mut Online, id: &ZoneId) -> Result<Value, String> {
    let route = format!("/api/zones/{id}/signing");
    let answered = server.ask(Method::GET, &route, None, ANSWER_LIMIT);
    let answer = answer_of(answered.map_err(why_unanswered)?);
    if !answer.ok() {
        return Err(answer.problem());
    }
    serde_json::from_str(&answer.body)
        .map_err(|error| format!("the answer of the server is not JSON this build reads: {error}"))
}

/// Give the zone the key that `key` reads, over the socket. `connect` gives a connection to a process
/// that it judged to be the server of the state root. The key is read after that process showed the
/// signing of the zone, and it goes over that connection. Each later connection is judged again. Each
/// try of a run has the same key of its command, so one run imports once.
pub(super) fn import(
    connect: &mut dyn FnMut() -> Result<Online, String>,
    id: &ZoneId,
    algorithm: Option<KeyAlgorithm>,
    key: impl FnOnce() -> Result<Zeroizing<Vec<u8>>, String>,
    waits: Waits,
    report: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let unread = |why| format!("nothing changed: {why}. Nothing was read from the key");
    let mut server = connect().map_err(unread)?;
    shown_over(&mut server, id).map_err(unread)?;
    let mut kept = Some(server);
    let octets = key()?;
    let mut route = format!("/api/zones/{id}/signing/keys/import");
    if let Some(algorithm) = algorithm {
        route.push_str(&format!("?algorithm={}", word_of(algorithm)));
    }
    let command = random_key("zone-signing-import")?;
    let mut is_unsure = false;
    let (answer, lost) = tries(
        waits,
        report,
        "Sending it again with the same key of the command, which answers what a try that landed got",
        || {
            let send = |server: &mut Online| {
                server.post_file(&route, octets.clone(), &command, ANSWER_LIMIT)
            };
            // The connection that was judged before the key was read. The server can have closed it
            // since then, and nothing went over it then.
            let first = match kept.take().map(|mut server| send(&mut server)) {
                Some(Err(Unanswered::NotSent(_))) | None => None,
                Some(sent) => Some(sent),
            };
            let sent = match first {
                Some(sent) => sent,
                None => connect().map(|mut server| send(&mut server))?,
            };
            let got = sent
                .map(answer_of)
                .map_err(why_unanswered)
                .and_then(settled)
                // An earlier try of this run can hold the one place of the imports.
                .and_then(|answer| match is_unsure && answer.status == 429 {
                    true => Err(named(&answer)),
                    false => Ok(answer),
                });
            // A `503` that wrote nothing leaves no doubt of its own. A doubt of an earlier try stays.
            is_unsure |= got.as_ref().map_or(true, |answer| {
                answer.status >= 500 && !(answer.status == 503 && wrote_nothing(answer))
            });
            got
        },
        true,
    )
    .map_err(|gave| no_answer_of_import(id, &gave))?;
    drop(octets);
    if !answer.ok() {
        return Err(refused_import(id, &answer, lost));
    }
    let (first, is_whole) = imported(id, &answer.body)?;
    let first = match lost {
        true => format!(
            "A try of this run got no answer, so this is the result of the command of this run. It is \
             not the state of now, which follows.\n{first}"
        ),
        false => first,
    };
    let now = connect().and_then(|mut server| shown_over(&mut server, id));
    let said = match now
        .ok()
        .and_then(|now| Some((next(&now, false)?, lines(&now)?)))
    {
        Some((next, lines)) => format!("{first}\n{}{next}", lines.join("\n")),
        None => format!(
            "{first}\nThe signing of the zone did not read. Run `tadoru zone signing show {id}`"
        ),
    };
    super::ended(id, said, is_whole)
}

fn import_not_known(id: &ZoneId) -> String {
    format!(
        "It is not known if the key came into its place. Keep your key file until the import is done. Run \
         `tadoru zone signing show {id}`, which says what stands now"
    )
}

/// [`no_answer`] for an import.
fn no_answer_of_import(id: &ZoneId, gave: &Gave) -> String {
    match gave.landed {
        true => format!("{}. The last try: {}", import_not_known(id), gave.named),
        false => format!(
            "the server gave no settled answer: {}. Nothing changed. Run this again later",
            gave.last
        ),
    }
}

/// [`refused`] for an import.
fn refused_import(id: &ZoneId, answer: &Answer, lost: bool) -> String {
    let kind = crate::cli::problem_type(answer);
    let problem = answer.problem();
    match kind.as_deref() {
        Some("/problems/already-refused") => format!("{problem}. {}", import_not_known(id)),
        _ if answer.status == 500 => format!(
            "{}. The last try: {}. The log of the server says why",
            import_not_known(id),
            named(answer)
        ),
        _ if lost => format!("{}. The last try: {}", import_not_known(id), named(answer)),
        _ => format!("nothing changed: {problem}"),
    }
}

/// [`said`] for an import.
fn imported(id: &ZoneId, body: &str) -> Result<(String, bool), String> {
    let unread = || {
        format!(
            "the server did this, and its answer has no form that this build reads: {body}. {}",
            import_not_known(id)
        )
    };
    let done = serde_json::from_str::<Value>(body).map_err(|_| unread())?;
    let key = done.get("key").ok_or_else(unread)?;
    let problem = done.get("problem").and_then(Value::as_str);
    let mut said = match key.get("outcome").and_then(Value::as_str) {
        Some("made") => {
            let tag = key.get("tag").and_then(Value::as_u64).ok_or_else(unread)?;
            super::in_place(id, tag, key.get("retired").and_then(Value::as_str))
        }
        Some("in_place_before") if problem.is_none() => {
            format!("zone {id}: this key is in its place already, so nothing changed")
        }
        Some("in_place_before") => format!("zone {id}: the key that was in its place stays"),
        Some("not_in_place") => {
            let why = problem.unwrap_or("the server gave no reason");
            return Err(format!(
                "{why}. Keep your key file, and run `tadoru zone signing show {id}`, which says what \
                 stands now"
            ));
        }
        _ => {
            let why = problem.unwrap_or("the server gave no reason");
            return Err(format!("{why}. {}", import_not_known(id)));
        }
    };
    if let Some(problem) = problem {
        said.push_str(&format!("\n{problem}"));
    }
    Ok((said, problem.is_none()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "../tests/zone_key/online.rs"]
mod tests;
