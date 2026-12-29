//! The change of a key of a zone, as `tadoru zone signing show` prints it for a person. What to do at the
//! parent zone keeps the order and the conditions of the server, because another order can make the zone fail.

use serde_json::Value;

use super::{text, time};
use crate::cli::zone_command::zone_signing::{origin_words, span};

/// Whether `answer` has a change of a key that the parent zone names. The lines of that change alone say what
/// to do at the parent zone then.
pub(in crate::cli) fn is_of_parent(answer: &Value) -> bool {
    let rolls = answer.get("rollover");
    rolls.is_some_and(|rolls| text(rolls, "role") != Some("zsk"))
}

/// The lines on the change of a key in the read `answer` of a zone, with none where no key changes. `None`
/// where a field that is always there is missing.
pub(in crate::cli) fn lines(answer: &Value) -> Option<Vec<String>> {
    let Some(rolls) = answer.get("rollover") else {
        return Some(Vec::new());
    };
    let (id, apex) = (text(answer, "zone")?, text(answer, "name")?);
    let mut lines = vec![
        format!(
            "change of the {}: {}",
            role_words(text(rolls, "role")?),
            stage_words(text(rolls, "stage")?)
        ),
        goal_line(rolls),
    ];
    if let Some(next) = text(rolls, "next") {
        lines.push(format!(
            "  next: {}",
            next_words(next, id, is_of_parent(answer))
        ));
    }
    if rolls.get("failing")?.as_bool()? {
        lines.push(String::from(
            "  the step is due, and its last tries failed. The log of the server says why",
        ));
    }
    let no_look = look_words(rolls);
    if let Some(words) = no_look {
        lines.push(match is_of_parent(answer) {
            true => format!("  {words}. Change nothing at the parent zone before such a look"),
            false => format!("  {words}"),
        });
    }
    let rows = |key: &str| {
        rolls
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    for wait in rows("waits") {
        lines.push(wait_line(wait)?);
    }
    lines.extend(missing_lines(rolls)?);
    // A person acts on these, so they need a look of now, whatever else a later server gives.
    let is_of_now = no_look.is_none();
    for fact in rows("facts").filter(|_| is_of_now) {
        lines.extend(fact_line(fact, id));
    }
    if let Some(edits) = rolls.get("parent_edits").filter(|_| is_of_now) {
        lines.extend(edit_lines(edits, apex, leaving(answer, rolls))?);
    }
    if let Some(at) = time(rolls, "looked_at") {
        lines.push(format!("  the last look at this step ended at {at}"));
    }
    Some(lines)
}

fn goal_line(rolls: &Value) -> String {
    let stays = match text(rolls, "goal") {
        Some("finish") => "the new key stays",
        Some("cancel") => "the old key stays",
        Some(other) => other,
        None if rolls.get("seen").is_none() => {
            return String::from(
                "  the server cannot read how far this is, so nobody can change it. The log of the server \
                 says why",
            );
        }
        None => return String::from("  nobody chose which key stays"),
    };
    match time(rolls, "goal_since") {
        Some(since) => format!("  choice: {stays}, since {since}"),
        None => format!("  choice: {stays}"),
    }
}

/// Why no look says what to do now, or `None` where one does. A word that this build does not know is as none.
pub(super) fn look_words(rolls: &Value) -> Option<&'static str> {
    match text(rolls, "look") {
        Some("now") => None,
        Some("stopped") => Some(
            "The task that looks at the servers ended, so no look comes before the next start of the server. \
             The log of the server says why",
        ),
        _ => Some(
            "There is no look of now at this step. While the server serves the zone signed, it looks once an hour",
        ),
    }
}

fn wait_line(wait: &Value) -> Option<String> {
    let seconds = |key: &str| wait.get(key)?.as_u64().map(span);
    let is = |key: &str| wait.get(key)?.as_bool();
    let what = match text(wait, "kind")? {
        "dnskey" => "old copies of the DNSKEY records must leave each cache (dnskey)",
        "signature" => "old signatures must leave each cache (signature)",
        "ds" => "the DS record of the key that goes must leave each cache (ds)",
        "old_key" => {
            "each server must have the old key for long enough, before the parent zone changes (old_key)"
        }
        other => other,
    };
    let how = match (is("over")?, is("running")?) {
        (true, _) => String::from("over"),
        (_, runs) => format!(
            "{} of {} are over, and the time {}",
            seconds("proved_seconds")?,
            seconds("needed_seconds")?,
            if runs { "counts" } else { "stands still" }
        ),
    };
    Some(format!("  wait: {what}: {how}"))
}

/// Who did not confirm the step at the last look, one on each line.
fn missing_lines(rolls: &Value) -> Option<Vec<String>> {
    let mut lines = Vec::new();
    for one in rolls
        .get("missing")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let side = match text(one, "of")? {
            "zone" => "the servers of the zone",
            "parent" => "the servers of the parent zone",
            other => other,
        };
        let who = match (text(one, "server"), text(one, "origin")) {
            (Some(server), Some(origin)) => format!("{server}, {}", origin_words(origin)),
            (Some(server), None) => format!("{server}, of {side}"),
            (None, _) => String::from(side),
        };
        lines.push(format!(
            "    {who}: {}",
            missing_words(text(one, "reason")?)
        ));
    }
    let count = |key: &str| rolls.get(key).and_then(Value::as_u64);
    if let Some(hidden) = count("hidden") {
        lines.push(format!(
            "    {hidden} more did not confirm. Their addresses are left out, because your account cannot \
             view the setting that names them, or because no setting names them now"
        ));
    }
    if let Some(more) = count("more") {
        lines.push(format!(
            "    {more} more did not confirm than this list can hold"
        ));
    }
    if !lines.is_empty() {
        lines.insert(0, String::from("  did not confirm at the last look:"));
    }
    Some(lines)
}

/// What a person can say now. A fact that this build does not know is left out, because it has no command.
fn fact_line(fact: &Value, id: &str) -> Option<String> {
    let (what, option) = match (text(fact, "fact")?, text(fact, "server")) {
        ("server_is_current", Some(server)) => (
            format!("the server {server} is current"),
            format!("--server {server}"),
        ),
        ("parent_names_staying_key", _) => (
            String::from("the parent zone names the key that stays alone"),
            String::from("--parent"),
        ),
        _ => return None,
    };
    Some(match time(fact, "stated_at") {
        Some(at) => format!("  a person said at {at} that {what}. The next look counts it"),
        None => format!(
            "  if {what}, and the server cannot see it, you can say so: `tadoru zone signing rollover \
             confirm {id} {option}`"
        ),
    })
}

/// The tag of the key that goes, by the choice.
fn leaving(answer: &Value, rolls: &Value) -> Option<u64> {
    let state = match text(rolls, "goal")? {
        "finish" => "active",
        "cancel" => "incoming",
        _ => return None,
    };
    let mut keys = answer.get("keys")?.as_array()?.iter();
    let role = text(rolls, "role");
    let key = keys.find(|key| text(key, "role") == role && text(key, "state") == Some(state));
    key?.get("tag")?.as_u64()
}

/// What to change at the parent zone, in the order of the server.
fn edit_lines(edits: &Value, apex: &str, leaving: Option<u64>) -> Option<Vec<String>> {
    let mut lines = vec![String::from(
        "  to do at the parent zone, in this order. Read this list again right before you change the parent:",
    )];
    if !edits.get("parent_seen")?.as_bool()? {
        lines.push(String::from(
            "    no server of the parent zone answered, so it can be right already. Look at its DS records \
             first",
        ));
    }
    let by_hand = edits.get("look_at_set")?.as_bool()?;
    let mut number = 0;
    for step in edits.get("steps")?.as_array()? {
        number += 1;
        let withdraws = match text(step, "action")? {
            "add" => false,
            "withdraw" => true,
            _ => {
                lines.push(format!(
                    "    {number}. this build does not know this step, so stop here. The console shows it"
                ));
                return Some(lines);
            }
        };
        if withdraws && by_hand {
            lines.extend(hand_lines(number, apex, text(step, "only_after")?, leaving));
            return Some(lines);
        }
        lines.push(match (withdraws, text(step, "only_after")) {
            (false, _) => format!("    {number}. add this DS record:"),
            (true, Some(first)) => format!(
                "    {number}. wait until each server of the parent zone shows the DS record `{first}`. Then \
                 take out in one change:"
            ),
            // An order with no condition is none that this build can stand for.
            (true, None) => return None,
        });
        for record in step.get("records")?.as_array()? {
            lines.push(format!("       {apex} IN DS {}", record.as_str()?));
        }
    }
    if let Some(first) = text(edits, "look_at_types") {
        number += 1;
        lines.push(format!(
            "    {number}. look at the DS records at each server of the parent zone. This server cannot \
             compute each digest type there. If a record of such a type has to go, wait until each server of \
             the parent zone shows the DS record `{first}`. Then take out all records of that type in one \
             change"
        ));
    }
    Some(lines)
}

/// The steps by hand, in place of each step that takes a record out: a record can be there that the server did
/// not see, and a resolver can be left with that one alone.
fn hand_lines(number: u64, apex: &str, first: &str, leaving: Option<u64>) -> Vec<String> {
    let key = leaving.map_or_else(
        || String::from("the key that goes"),
        |tag| format!("the key {tag}, which goes"),
    );
    vec![
        format!(
            "    {number}. the last look did not judge the DS records at each server of the parent zone, so \
             look at them yourself. Take nothing out before each server shows this record:"
        ),
        format!("       {apex} IN DS {first}"),
        format!(
            "    {}. look at each digest type other than the one of that record. If such a type has a record \
             of {key}, of no key of the zone, or one that you cannot compute, take out all records of that \
             type in one change",
            number + 1
        ),
        format!(
            "    {}. last, take out each record of {key}, in the digest type of that record. Leave that \
             record itself there",
            number + 2
        ),
    ]
}

pub(super) fn role_words(role: &str) -> &str {
    match role {
        "ksk" => "KSK",
        "csk" => "CSK",
        "zsk" => "ZSK",
        other => other,
    }
}

fn stage_words(stage: &str) -> &str {
    match stage {
        "published" => "the new key is in the zone and signs nothing yet",
        "replaced" => "the new key signs, and the old one is still in the zone",
        "doubled" => "the old key and the new key both sign",
        other => other,
    }
}

fn next_words(next: &str, id: &str, is_of_parent: bool) -> String {
    match next {
        "version" => String::from("the first version of the zone with the keys of this step"),
        "goal" => format!(
            "choose which key stays. `tadoru zone signing rollover finish {id}` keeps the new key, and \
             `tadoru zone signing rollover cancel {id}` keeps the old one"
        ),
        "waits" if is_of_parent => String::from("wait, and change nothing at the parent zone"),
        "waits" => String::from("wait. Nothing changes at the parent zone"),
        "parent" => String::from("change the parent zone, as the lines below say"),
        "last_step" => String::from(
            "each wait is over, and the server takes the step at one of its next looks",
        ),
        other => other.to_owned(),
    }
}

fn missing_words(reason: &str) -> &str {
    match reason {
        "server_list" => "the server does not know each name server (server_list)",
        "not_ended" => "the look did not end (not_ended)",
        "silent" => "no answer (silent)",
        "unjudged" => "an answer is missing, or the look could not judge it (unjudged)",
        "changing" => "two versions of the zone in one look (changing)",
        "behind" => "an older version of the zone (behind)",
        "other_signer" => "signatures of other keys than those that must sign (other_signer)",
        "other_keys" => "other keys than the zone has (other_keys)",
        "names_neither" => {
            "no DS record of the key that stays that a resolver can use (names_neither)"
        }
        "unread_digest" => {
            "a DS record with a digest type that this server cannot compute (unread_digest)"
        }
        "too_many" => "more DS records than any zone has (too_many)",
        "names_leaving" => "a DS record of the key that goes (names_leaving)",
        other => other,
    }
}
