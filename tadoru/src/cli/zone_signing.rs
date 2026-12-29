//! The commands of `tadoru zone signing`, and `show` itself: the signing of one zone, from the running
//! server over the socket, or from the files with the server stopped. Both ways give one answer, the one
//! of the route, and one function prints it.

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;
use state::Owner;

use super::zone_catalog::Input;
use super::{restore_finished, zone_id, zone_key, zone_override, zone_rollover};
use crate::cli::{Roots, answering, asking, claim};

/// What a `zone signing` command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum ZoneSigningCommand {
    /// Print the signing of a zone: its state, its public keys and the DS records for the parent
    /// zone.
    ///
    /// It prints no private key and changes nothing. Do not add a DS record to the parent zone while
    /// its state is `wait`. Add it when the state is `add now`. While the server runs, it asks the server over the socket. With the server stopped,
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
    /// Give a zone a private key of your own. This version refuses it, because it cannot sign zones yet.
    ///
    /// While the server runs, the command sends the key to it over the socket. With the server stopped, it
    /// takes the lock of the state root before it reads the key. The key is one PKCS #8 file with no
    /// encryption, in PEM or DER. A key file that is in its place already stays under another name. Delete
    /// your copy of the key after the import. A signed zone keeps its key, so the command refuses it.
    Import {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// The file with the private key, or `-` for standard input. A terminal is refused.
        #[arg(long, value_name = "FILE")]
        key_file: PathBuf,
        /// The algorithm of the key. Without it, the one that the zone asks for, else ECDSA P-256.
        #[arg(long, value_enum)]
        algorithm: Option<zone_key::KeyAlgorithm>,
    },
    /// Turn the signing of a zone on. This version refuses it, because it cannot sign zones yet.
    ///
    /// The change makes the key of the zone where it has none. The server must run, because it makes the
    /// signatures. A setting that you leave out stays as it is. A key file that is in its place stays, but
    /// with `--new-key` the zone gets another key. A held name takes a new key with the server running or
    /// stopped. Its table `[signing]` must have the settings that you ask for, and its hold stays until
    /// `tadoru zone signing override`.
    On {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        #[command(flatten)]
        settings: zone_key::Settings,
    },
    /// Turn the signing of a zone off.
    ///
    /// The server must run, because it has the evidence for the end of the signing. A resolver that still has
    /// the DS record refuses an unsigned answer, so remove that record at the parent zone first. The server
    /// refuses the command until the wait for it is over, and says what is missing. It asks the server over
    /// the socket.
    Off {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
    },
    /// Change a key of a signed zone: start it, choose which key stays, and say what the server cannot see.
    ///
    /// The server must run, because it makes the signatures and asks the other servers. `tadoru zone signing
    /// show` says how far the change is and what to do at the parent zone.
    Rollover {
        #[command(subcommand)]
        what: zone_rollover::ZoneRolloverCommand,
    },
}

/// Run `what`. It gives the name of the command and what to print, or why it did nothing.
pub(super) fn run(
    roots: impl FnOnce() -> Result<Roots, String>,
    what: ZoneSigningCommand,
    input: impl FnOnce() -> Input,
) -> (&'static str, Result<String, String>) {
    use std::os::fd::AsFd as _;
    match what {
        ZoneSigningCommand::Show { zone, json } => (
            "signing show",
            roots().and_then(|roots| show(&roots, &zone, json)),
        ),
        ZoneSigningCommand::Override { apex, way, confirm } => (
            "signing override",
            roots().and_then(|roots| {
                zone_override::run(&roots, &apex, way, confirm.as_deref(), input)
            }),
        ),
        ZoneSigningCommand::Import {
            zone,
            key_file,
            algorithm,
        } => (
            "signing import",
            // The gate comes before the roots, whose read can fail for a reason of its own.
            zone_key::is_open()
                .and_then(|()| roots())
                .and_then(|roots| {
                    let (stdin, mut notes) = (std::io::stdin(), std::io::stderr());
                    let input = stdin.as_fd();
                    zone_key::import(&roots, &zone, &key_file, algorithm, input, &mut notes)
                }),
        ),
        ZoneSigningCommand::On { zone, settings } => (
            "signing on",
            zone_key::is_open()
                .and_then(|()| roots())
                .and_then(|roots| zone_key::on(&roots, &zone, settings)),
        ),
        // No look at what the build can sign: the command makes no key and no signature.
        ZoneSigningCommand::Off { zone } => (
            "signing off",
            roots().and_then(|roots| zone_key::off(&roots, &zone)),
        ),
        ZoneSigningCommand::Rollover { what } => zone_rollover::run(roots, what, input),
    }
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

/// What the running server says of the signing of the zone.
pub(super) fn online(server: &crate::socket::Running, id: &zone::ZoneId) -> Result<Value, String> {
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
    shown_of(roots, id, &owner)
}

/// [`stopped`], under the lock that `owner` holds.
pub(super) fn shown_of(
    roots: &Roots,
    id: &zone::ZoneId,
    owner: &Arc<Owner>,
) -> Result<Value, String> {
    let keys = front::secrets::DnssecFiles::opener(Arc::clone(owner));
    let shown =
        config::shown_with_no_server(roots, id, owner, keys).map_err(|error| error.to_string())?;
    serde_json::to_value(api::zone_signing::ZoneSigning::of(id, &shown))
        .map_err(|error| error.to_string())
}

/// The lines for a person, or `None` where a field that is always there is missing. A code that this
/// build does not know, such as one of a later server, prints as it is, but for the state of a DS record:
/// one that this build does not know is `wait`.
pub(super) fn lines(answer: &Value) -> Option<Vec<String>> {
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
    let mut can_go = true;
    for ds in records {
        // A state of a later server gives no leave to add the record.
        let is_ready = text(ds, "state")? == "add_now";
        can_go &= is_ready;
        let state = if is_ready { "add now" } else { "wait" };
        lines.push(format!("DS record for the parent zone, state {state}:"));
        lines.push(format!("  {apex} IN DS {}", text(ds, "record")?));
        if let Some(wait) = ds.get("wait").filter(|_| !is_ready) {
            lines.push(format!("  missing: {}", wait_words(wait)?));
            if let Some(look) = wait.get("last_look") {
                lines.extend(look_lines(look)?);
            }
        }
    }
    if !records.is_empty() {
        lines.push(String::from(match can_go {
            // The change of the key can ask for an edit while each record here waits.
            _ if zone_rollover::shown::is_of_parent(answer) => KEY_CHANGES,
            true => ADD_NOW,
            false => WAIT,
        }));
    }
    lines.extend(zone_rollover::shown::lines(answer)?);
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

/// What stands below the DS records while a key that the parent zone names changes.
const KEY_CHANGES: &str = "While this key changes, the lines on the change alone say what to do at the \
                           parent zone. Do nothing else there.";

/// What stands below a DS record that can go to the parent zone.
const ADD_NOW: &str = "Add the DS record to the parent zone now, for example at your registrar. If the \
                       parent zone has it already, leave it there. The server does not know the TTLs \
                       that the zone had before it was signed. If you lowered a TTL of more than 4 days \
                       right before that, wait first until that TTL is over. A private name, such as \
                       one below internal or home.arpa, has no public parent zone, so nobody has to \
                       do anything at a parent. Give the record to the resolvers that check the zone, \
                       as a trust anchor.";

/// What is missing before a DS record can go to the parent zone, with what to do where a person can
/// do something.
fn wait_words(wait: &Value) -> Option<String> {
    let reason = wait.get("reason")?.as_str()?;
    let time = |key: &str| wait.get(key).and_then(Value::as_u64).map(span);
    let times = || {
        let (proved, needed) = (time("proved_seconds")?, time("needed_seconds")?);
        Some(format!("{proved} of {needed} are over"))
    };
    Some(String::from(match reason {
        "facts_unknown" => {
            "the server cannot read how far the record is (facts_unknown). Read the log of the server"
        }
        "not_served" => {
            "the zone gives no signed answer now (not_served). First let the server sign and serve it"
        }
        "other_key_file" => {
            "the key file is not the one that signed last (other_key_file). Put that key file back"
        }
        "key_change" => "a change of a key of the zone runs (key_change)",
        "parent_routed" => {
            "a forward or a stub zone covers the parent zone, so the server does not ask the parent \
             zone and cannot say when the record can go (parent_routed). This is not a fault. For a \
             private name, nobody has to do anything at a parent"
        }
        "servers" => {
            let over = match times() {
                Some(times) => format!(" {times}, and the time stands still."),
                None => String::new(),
            };
            return Some(format!(
                "the last look did not show that each server of the zone has the signed zone \
                 (servers).{over} Make sure that each name server of the zone answers this host and \
                 has the newest version. A name that no parent zone delegates stays in this state"
            ));
        }
        "server_list" => {
            "the server does not know the address of each name server that the parent zone names \
             (server_list). Make sure that each name there has an address. This can last 7 days more"
        }
        "other_key" => {
            "what was proved is about another key (other_key). The wait for this key did not begin yet"
        }
        "caches" => {
            return Some(format!(
                "each server of the zone has the signed zone, and old answers must leave each cache \
                 (caches). {}. The time counts only while each server shows the signed zone",
                times()?
            ));
        }
        other => other,
    }))
}

/// The servers that did not confirm at the last look, one on each line.
fn look_lines(look: &Value) -> Option<Vec<String>> {
    let at = super::when(look.get("at")?.as_i64()?);
    let mut lines = vec![format!("  last look at {at}:")];
    let unconfirmed = look.get("unconfirmed")?.as_array()?;
    for one in unconfirmed {
        let text = |key: &str| one.get(key)?.as_str();
        lines.push(format!(
            "    {}, {}: {}",
            text("server")?,
            origin_words(text("origin")?),
            doubt_words(text("reason")?)
        ));
    }
    if let Some(withheld) = look.get("withheld") {
        lines.push(format!(
            "    {withheld} more did not confirm. Their addresses are left out, because your account \
             cannot view the setting that names them, or because no setting names them now"
        ));
    }
    let (more, whole) = (look.get("more")?.as_bool()?, look.get("whole")?.as_bool()?);
    if more {
        lines.push(String::from(
            "    more servers did not confirm than this list can hold",
        ));
    }
    if !whole {
        lines.push(String::from(
            "    the look could not know, ask or judge each server, for example because the clock of \
             this host was not confirmed",
        ));
    }
    if unconfirmed.is_empty() && look.get("withheld").is_none() && !more && whole {
        lines.push(String::from(
            "    each server confirmed at that look, and the next look decides",
        ));
    }
    Some(lines)
}

pub(super) fn origin_words(code: &str) -> &str {
    match code {
        "delegation" => "named by the parent zone",
        "ns" => "named by an NS record of the zone",
        "notify" => "named by a notify list",
        "history" => "named by the parent zone in the last days",
        other => other,
    }
}

fn doubt_words(code: &str) -> &str {
    match code {
        "silent" => "no answer, or one that does not validate (silent)",
        "changing" => "two versions of the zone in one look (changing)",
        "behind" => "an older version of the zone (behind)",
        "other_signer" => "signatures of another key (other_signer)",
        "other_keys" => "other keys than the zone has, or none (other_keys)",
        other => other,
    }
}

/// `seconds` as whole days and hours, rounded down.
pub(super) fn span(seconds: u64) -> String {
    let hours = seconds / 3_600;
    format!("{} days and {} hours", hours / 24, hours % 24)
}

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
            "this host has no proof of its time, so no wait ends before you run `tadoru zone clock \
             resume`. Each start of the server needs it again",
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
        "backup_needs_passphrase" => {
            String::from("the server holds a key file of the zone, so a backup needs a passphrase")
        }
        other => other.to_owned(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "tests/zone_signing.rs"]
mod tests;
