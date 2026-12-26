//! `tadoru zone signing show`: the signing of one zone, from the running server over the socket, or
//! from the files with the server stopped. Both ways give one answer, the one of the route, and one
//! function prints it.

use std::sync::Arc;

use serde_json::Value;

use super::{restore_finished, zone_id};
use crate::cli::{Roots, answering, asking, claim};

/// What a `zone signing` command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum ZoneSigningCommand {
    /// Print the signing of a zone: its state, its public keys and the DS records for the parent
    /// zone.
    ///
    /// It prints no private key and changes nothing. Do not add a DS record while its state is
    /// `wait`. While the server runs, it asks the server over the socket. With the server stopped,
    /// the command takes the lock of the state root and reads the files.
    Show {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// Print the answer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// End the hold of a signed name with no proof of its parent zone.
    ///
    /// The command prints what stands at the name and what the way risks. Then it asks you to type the
    /// name. Nothing changes before that. The audit keeps what you saw. While the server runs, it asks
    /// the server over the socket. With the server stopped, the command takes the lock of the state
    /// root, and `--serve` takes only a signed version that is there already.
    Override {
        /// The apex of the zone, such as `example.org`.
        #[arg(value_name = "APEX")]
        apex: String,
        #[command(flatten)]
        way: super::zone_override::Way,
        /// The apex again. Without a terminal, the command needs it.
        #[arg(long, value_name = "APEX")]
        confirm: Option<String>,
    },
}

/// What the command says where nothing answers on the socket and another command holds the state root.
pub(super) const WAY_OUT: &str = "Nothing answers on the socket, so another command holds it. Wait for that \
                       command to finish, then run this again";

/// The text of `zone signing show`.
pub(super) fn show(roots: &Roots, zone: &str, json: bool) -> Result<String, String> {
    let id = zone_id(zone)?;
    let answer = match answering(roots)? {
        Some(server) => online(&server, &id)?,
        None => stopped(roots, &id)?,
    };
    match json {
        true => Ok(format!("{answer}\n")),
        false => lines(&answer)
            .map(|lines| format!("{}\n", lines.join("\n")))
            .ok_or_else(|| format!("the answer has no form that this build reads: {answer}")),
    }
}

fn online(server: &crate::socket::Running, id: &zone::ZoneId) -> Result<Value, String> {
    let answer = asking(server.read(&format!("/api/zones/{id}/signing")))?;
    if !answer.ok() {
        return Err(answer.problem());
    }
    serde_json::from_str(&answer.body)
        .map_err(|error| format!("the answer of the server is not JSON this build reads: {error}"))
}

/// The answer with the server stopped, from a state root that this opens to read alone.
fn stopped(roots: &Roots, id: &zone::ZoneId) -> Result<Value, String> {
    let owner = Arc::new(claim(roots, WAY_OUT)?);
    restore_finished(roots)?;
    let keys = front::secrets::DnssecFiles::opener(Arc::clone(&owner));
    let shown =
        config::shown_with_no_server(roots, id, &owner, keys).map_err(|error| error.to_string())?;
    serde_json::to_value(api::zone_signing::ZoneSigning::of(id, &shown))
        .map_err(|error| error.to_string())
}

/// The lines for a person, or `None` where a field that is always there is missing. A code that this
/// build does not know, such as one of a later server, prints as it is, but for the state of a DS record:
/// one that this build does not know is `wait`.
fn lines(answer: &Value) -> Option<Vec<String>> {
    let text = |of: &Value, key: &str| Some(of.get(key)?.as_str()?.to_owned());
    let (id, apex, state) = (
        text(answer, "zone")?,
        text(answer, "name")?,
        text(answer, "state")?,
    );
    let mut lines = vec![format!("zone {id} ({apex}): {}", state_words(&state))];
    if let Some(stop) = text(answer, "stop") {
        lines.push(format!("why: {}", stop_words(&stop)));
    }
    if let Some(hold) = answer.get("hold") {
        lines.push(format!(
            "held since {}, by a {}. Its key file: {}",
            super::when(hold.get("since")?.as_i64()?),
            text(hold, "by")?,
            text(hold, "key_file")?
        ));
    }
    if let (Some(serial), Some(source)) = (answer.get("serial"), answer.get("source_serial")) {
        lines.push(format!("serial {serial}, and its source has {source}"));
    }
    if let Some(end) = answer.get("signatures_end") {
        lines.push(format!(
            "the first signature ends at {}",
            super::when(end.as_i64()?)
        ));
    }
    if let Some(renewal) = answer.get("renewal") {
        lines.push(match renewal.get("due_at") {
            Some(due) => format!("new signatures are due at {}", super::when(due.as_i64()?)),
            None => String::from("the server can make no new signatures in this state of the zone"),
        });
        if let Some(fault) = text(renewal, "fault") {
            lines.push(format!(
                "the last try gave no signatures: {}. The log of the server has the reason",
                renewal_words(&fault)
            ));
        }
    }
    if let Some(fault) = text(answer, "key_fault") {
        lines.push(format!(
            "the key file gives no key: {}",
            fault_words(&fault)
        ));
    }
    for key in answer.get("keys")?.as_array()? {
        lines.push(format!(
            "key {}: {}, {}, {}",
            key.get("tag")?,
            text(key, "algorithm")?,
            text(key, "role")?,
            text(key, "state")?
        ));
        lines.push(format!("  {apex} IN DNSKEY {}", text(key, "dnskey")?));
    }
    let records = answer.get("ds")?.as_array()?;
    for ds in records {
        // This build knows no other state, and a later one gives no leave to add the record.
        text(ds, "state")?;
        lines.push(String::from("DS record for the parent zone, state wait:"));
        lines.push(format!("  {apex} IN DS {}", text(ds, "record")?));
    }
    if !records.is_empty() {
        lines.push(String::from(WAIT));
    }
    for warning in answer.get("warnings")?.as_array()? {
        let code = text(warning, "code")?;
        lines.push(format!(
            "warning: {}",
            warning_words(&code, warning, answer)
        ));
    }
    Some(lines)
}

/// What stands below the DS records while no record can go to the parent zone.
const WAIT: &str = "Do not add a DS record to the parent zone yet. Each server of the zone must have \
                    the signed zone first, and old answers must leave each cache. If you add the \
                    record too early, resolvers that check signatures refuse the zone. If the parent \
                    zone has this DS record already, leave it there.";

fn state_words(code: &str) -> &str {
    match code {
        "not_signed" => "not signed, and no key of it reads",
        "key_ready" => "not signed, and its key is in its place",
        "waits" => "waits for its signature, so it answers nothing",
        "stopped" => "stopped, so it answers nothing",
        "held" => "held, so it answers nothing until a person acts",
        other => other,
    }
}

fn stop_words(code: &str) -> &str {
    match code {
        "signing_held" => "the name of the zone is held (signing_held)",
        "signed_before" => {
            "the name was served signed, and no signed zone is there now (signed_before)"
        }
        "signing_lost" => {
            "nothing says which names were served signed (signing_lost). `tadoru zone list` and the \
             log have the reason"
        }
        "signing_owed" => "a step of the signing did not end (signing_owed)",
        "signing_files" => {
            "a file of a signed version is in the way (signing_files). `tadoru zone list` and the \
             log have the reason"
        }
        "waits_for_signature" => "no signature was made yet (waits_for_signature)",
        "not_served" => "no server serves the zone now (not_served). Start the server",
        "other" => {
            "something else than the signing stops the zone (other). `tadoru zone list` has the reason"
        }
        other => other,
    }
}

fn renewal_words(fault: &str) -> &str {
    match fault {
        "clock" => "the clock of the host allows none",
        "no_key" => "the zone has no key file",
        "key_unreadable" => "its key file does not read",
        "key_changed" => "its key file is not the one that signed last",
        "no_room" => "the server has no room for the new version",
        "disk" => "a read or a write in the state root failed",
        "not_settled" => "a change of the signing did not end",
        "busy" => "there were too many changes at once",
        "file_lost" => "the file of the new version was lost",
        other => other,
    }
}

fn fault_words(code: &str) -> &str {
    match code {
        "unreadable" => "it was not read (unreadable). Look at the disk, then run this again",
        "refused" => "the file or its directory has the wrong kind, owner, mode or name (refused)",
        "damaged" => "it is damaged (damaged)",
        "later_form" => "a later build wrote it (later_form)",
        "other_zone" => "it is the key file of another zone (other_zone)",
        other => other,
    }
}

fn warning_words(code: &str, warning: &Value, answer: &Value) -> String {
    let days = |key: &str| {
        let seconds = warning.get(key).and_then(Value::as_u64).unwrap_or_default();
        // Tenths of a day, rounded down.
        let tenths = seconds / 8_640;
        match tenths % 10 {
            0 => format!("{}", tenths / 10),
            part => format!("{}.{part}", tenths / 10),
        }
    };
    match code {
        "facts_unknown" => String::from(
            "nothing says which names were served signed or are held, so this one can be",
        ),
        "no_proof_of_time" => String::from(
            "this host has no proof of its time. After each start, no wait ends before you run \
             `tadoru zone clock resume`",
        ),
        "expire_too_long" => format!(
            "the EXPIRE of the SOA record is {} days. A secondary with no contact can then serve \
             signatures that ended. Use at most {} days",
            days("expire"),
            days("at_most")
        ),
        "retired_keys" => format!(
            "old key files of the zone stay on the disk with no end: {}. No backup has them",
            answer.get("retired_keys").unwrap_or(&Value::Null)
        ),
        "other_key_file" => String::from(
            "the key file of the zone is not there or is not the one that signed last, so the server \
             makes no new signed version. Put back that key file before the signatures end",
        ),
        "other_policy" => String::from(
            "the table [signing] of the zone asks for other keys than its key file has, so the server \
             makes no new signed version. Put the table back before the signatures end",
        ),
        other => other.to_owned(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "tests/zone_signing.rs"]
mod tests;
