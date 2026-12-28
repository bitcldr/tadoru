//! `tadoru zone signing on` while the server runs: `PUT` on the signing of the zone, over the socket. The
//! server makes the key and the signatures, and it judges what stands at the zone.

use serde_json::{Value, json};
use zone::ZoneId;

use super::{DenialKind, KeyAlgorithm, Settings, held_steps};
use crate::cli::asking;
use crate::cli::random_key;
use crate::cli::zone_change::{Gave, Waits, tries};
use crate::cli::zone_command::zone_signing::{lines, online as shown};
use crate::socket::{Answer, Running};

/// The settings as the route takes them. One that is not asked is absent, so it stays as it is.
fn body(asks: Settings) -> String {
    let mut body = json!({"enabled": true, "new_key": asks.new_key});
    if let Some(algorithm) = asks.algorithm {
        body["algorithm"] = json!(match algorithm {
            KeyAlgorithm::Ecdsap256sha256 => "ecdsap256sha256",
            KeyAlgorithm::Ed25519 => "ed25519",
            KeyAlgorithm::Rsasha256 => "rsasha256",
        });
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
    body.to_string()
}

/// Turn the signing of the zone on. Where the answer is lost, or the server is still at it, the same request
/// goes again with the same key, so one run makes one key at most. `report` gets a line for each such try.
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
        || asking(server.change_keyed_bytes("PUT", &route, body.as_bytes(), None, &key)),
        true,
    )
    .map_err(|gave| no_answer(id, &gave))?;
    if !answer.ok() {
        return Err(refused(id, &answer, lost));
    }
    let first = said(id, &answer.body)?;
    // The read changes nothing, so its failure is no failure of the change.
    let now = shown(server, id).ok();
    Ok(
        match now.and_then(|now| Some((next(&now)?, lines(&now)?))) {
            Some((next, lines)) => format!("{first}\n{}{next}", lines.join("\n")),
            None => format!(
                "{first}\nThe signing of the zone did not read. Run `tadoru zone signing show {id}`"
            ),
        },
    )
}

fn not_known(id: &ZoneId) -> String {
    format!(
        "It is not known if the change came. Run `tadoru zone signing show {id}`, which says what stands now"
    )
}

fn no_answer(id: &ZoneId, gave: &Gave) -> String {
    let outcome = match gave.landed {
        true => not_known(id),
        false => String::from("Nothing changed. Run this again later"),
    };
    format!(
        "the server gave no settled answer: {}. {outcome}",
        gave.last
    )
}

/// A refusal. Where an earlier try of this run lost its answer, where the change is not at its end, and
/// where it failed after its key came, something of it can be there all the same.
fn refused(id: &ZoneId, answer: &Answer, lost: bool) -> String {
    let document = serde_json::from_str::<Value>(&answer.body).unwrap_or_default();
    let kind = document.get("type").and_then(Value::as_str);
    let is_open = kind
        .is_some_and(|kind| kind.ends_with("/not-settled") || kind.ends_with("/already-refused"));
    let problem = answer.problem();
    match lost || is_open || answer.status == 500 {
        true => format!("{problem}. {}", not_known(id)),
        false => format!("nothing of this change was made: {problem}"),
    }
}

/// The line on the change that ran, or why the key is not in its place.
fn said(id: &ZoneId, body: &str) -> Result<String, String> {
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
        Some("in_place_before") if revision.is_none() && problem.is_none() => {
            format!(
                "zone {id}: the settings and the key are in their place already, so nothing changed"
            )
        }
        Some("in_place_before") => format!("zone {id}: the key that was in its place stays"),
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
    if let Some(problem) = problem {
        said.push_str(&format!("\n{problem}"));
    }
    Ok(said)
}

/// What the person does next, with a line of its own, or nothing where the lines above say it.
fn next(now: &Value) -> Option<String> {
    let apex = now.get("name")?.as_str()?;
    Some(match now.get("state")?.as_str()? {
        "held" => format!("\n{}", held_steps(apex, true)),
        _ => String::new(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "../tests/zone_key/online.rs"]
mod tests;
