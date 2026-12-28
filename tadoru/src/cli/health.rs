//! `tadoru health`: what the health route says, as one line or as its JSON.

use super::{Roots, answering, asking};

/// Say whether the server on this runtime directory is serving.
///
/// The exit code is the interface, because a supervisor reads a code rather than a line.
/// Zero where the socket answers and the
/// server is serving a revision. Non-zero where nothing answers, where the socket is missing, or
/// where the answer says no revision is current.
///
/// Some things in that answer do not fail it. `last_failure` is the newest change that was
/// refused, and it stays there after the server recovers, so a command that failed on it would
/// report a server as unhealthy for ever because of one bad edit last week. A blocklist serving no
/// rules does not either: the server keeps answering, and the source keeps whatever it held. Nor
/// do the clock and the zones that take no update, because the rest of the server answers. Nor
/// does a listener whose sockets do not hold the device of their name: this command says whether
/// the server answers, and a restart is a choice of its own, which fails while the device is still
/// missing.
pub fn health(roots: &Roots, json: bool) -> std::process::ExitCode {
    match healthy(roots, json) {
        Ok(line) => {
            println!("{line}");
            std::process::ExitCode::SUCCESS
        }
        Err(problem) => {
            eprintln!("tadoru: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The line to print, or what to say instead.
fn healthy(roots: &Roots, json: bool) -> Result<String, String> {
    let Some(server) = answering(roots)? else {
        return Err(format!(
            "no server is answering on {}. It looked for {}, which a running server holds",
            roots.runtime.path.display(),
            crate::socket::SOCKET
        ));
    };
    let answer = asking(server.read("/api/health"))?;
    if !answer.ok() {
        return Err(format!(
            "the server answered {} for its own health: {}",
            answer.status,
            answer.problem()
        ));
    }
    let health: serde_json::Value = serde_json::from_str(&answer.body)
        .map_err(|error| format!("the health answer is not JSON this build reads: {error}"))?;
    let revision = health.get("revision").and_then(serde_json::Value::as_u64);
    // Zero means nothing is published, which is a server that answers this endpoint and no query.
    // No build reaches it: the socket is bound after the first generation is current, so a server
    // that answers at all is serving one. Review pointed that out, and the guard stays rather than
    // becoming an assumption written nowhere. What this command really proves is that the socket
    // answers, which is the only liveness a server can honestly report about itself.
    match revision {
        Some(revision) if revision > 0 => {}
        _ => {
            return Err(String::from(
                "the server is answering and serving no revision, so it holds no configuration \
                 yet. A start that refused its generation looks like this, and the log says why",
            ));
        }
    }
    if json {
        return Ok(answer.body);
    }
    Ok(health_line(revision.unwrap_or_default(), &health))
}

/// The words of the reasons that this build knows. A later server can send another, which
/// the line shows as `other`, as the schema asks of a client. A test holds the
/// list to the enum of the API.
const OFF_WORDS: [&str; 22] = [
    "not_linux",
    "no_store_id",
    "place_unread",
    "place_unwritten",
    "place_unrecorded",
    "unfit",
    "unreachable",
    "not_memory",
    "ramfs",
    "unbounded",
    "one_directory",
    "open_path",
    "directory",
    "store_file",
    "no_room",
    "moved",
    "unopenable",
    "unmeasured",
    "no_thread",
    "panicked",
    "below_least",
    "busy",
];

/// What the flow of the query log reports, in the order of `docs/server/cli.md`: `full` for a log
/// that lacks room, `unmeasured` for one that cannot measure its room, `writes stopped` for a log
/// that takes no row until a restart, `damaged` for damage that its starts or reads found, `counts
/// wait` for a seal of the counts that waits, `counts stopped` for counts that write nothing,
/// `counts from` the oldest month that the counts reach in memory, and `redaction waits`,
/// `redaction stopped` and `redaction restarted N times` for the job of a redaction.
fn flow_parts(telemetry: &serde_json::Value, said: &mut String) {
    let words: [(&str, &str); 8] = [
        ("full", "full"),
        // A store in memory that cannot measure its room writes no row either.
        ("unmeasured", "unmeasured"),
        // A log whose writes stopped takes no row until a restart.
        ("writes_stopped", "writes stopped"),
        // Damage that a start or a read found: `--json` names each file.
        ("damaged", "damaged"),
        // While a seal waits, every question drops.
        ("rollups_waits", "counts wait"),
        ("rollups_stopped", "counts stopped"),
        ("redaction_waits", "redaction waits"),
        // The reads answer 503 until a restart.
        ("redaction_stopped", "redaction stopped"),
    ];
    for (field, word) in words {
        let more = field == "damaged" && telemetry.get("damaged_more").is_some();
        if telemetry.get(field).is_some() || more {
            said.push_str(&format!(", query log {word}"));
        }
        // The month of the counts comes after their stop, as both speak of the counts.
        if field == "rollups_stopped"
            && let Some(month) = telemetry
                .get("rollups_from")
                .and_then(serde_json::Value::as_str)
                .filter(|month| is_month(month))
        {
            said.push_str(&format!(", query log counts from {month}"));
        }
    }
    if let Some(restarts) = telemetry
        .get("redaction_restarts")
        .and_then(serde_json::Value::as_u64)
    {
        said.push_str(&format!(", query log redaction restarted {restarts} times"));
    }
}

/// Whether `text` is a month as `YYYY-MM`, so a word of a later server never reaches the line.
fn is_month(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 7
        && bytes[4] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(at, byte)| at == 4 || byte.is_ascii_digit())
}

/// What the line says of the place of the query log after its state: `in memory` for a log that
/// runs there, the reason word of a log that is off, then what its flow reports in any state
/// ([`flow_parts`]), and the directory of an old copy. None of them changes the exit code.
fn telemetry_parts(state: &str, telemetry: Option<&serde_json::Value>) -> String {
    let Some(telemetry) = telemetry else {
        return String::new();
    };
    let word = |value: &serde_json::Value, key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let known = |word: String, known: &[&str]| match known.contains(&word.as_str()) {
        true => word,
        false => String::from("other"),
    };
    let mut said = String::new();
    match (state, telemetry.get("off")) {
        ("off", Some(off)) => {
            if let Some(reason) = word(off, "reason") {
                said.push_str(&format!(": {}", known(reason, &OFF_WORDS)));
            }
        }
        ("ready", _) => {
            match telemetry
                .get("effective")
                .and_then(|effective| word(effective, "storage"))
                .map(|storage| known(storage, &["disk", "memory"]))
                .as_deref()
            {
                Some("memory") => said.push_str(" in memory"),
                Some("other") => said.push_str(" in other storage"),
                _ => {}
            }
        }
        _ => {}
    }
    // In every state: a start can wait for room, or find damage, before the log is ready.
    flow_parts(telemetry, &mut said);
    if let Some(old_copy) = telemetry.get("old_copy") {
        match (
            word(old_copy, "state").map(|state| known(state, &["unknown", "left", "unread"])),
            word(old_copy, "directory"),
        ) {
            (Some(state), Some(directory)) if state == "left" => {
                said.push_str(&format!(", an old copy of the query log at {directory}"));
            }
            (Some(state), _) if state == "other" => {
                said.push_str(", an old copy of the query log: other");
            }
            _ => {}
        }
    }
    said
}

/// The one line, from what the endpoint holds rather than from anything this invents.
///
/// The clock gets a part only where the grace policy applies. A clock that a time client set, or
/// one used as it reads after the window, is the normal case, and the line says nothing about it.
/// The exit code does not follow the clock: a restart does not set a clock, so a supervisor that
/// restarts over it restarts for ever.
fn health_line(revision: u64, health: &serde_json::Value) -> String {
    let mut said = format!("ok, revision {revision}");
    if let Some(lists) = health.get("blocking") {
        let count = |name: &str| lists.get(name).and_then(serde_json::Value::as_u64);
        if let (Some(serving), Some(sources)) = (count("serving"), count("sources")) {
            said.push_str(&format!(", {serving} of {sources} blocklists serving"));
        }
    }
    // The query log, after the blocklists. The line says all three states, so a start that waits
    // on a migration reads as that and not as a log that is missing.
    if let Some(state) = health.get("query_log").and_then(serde_json::Value::as_str) {
        said.push_str(&format!(", query log {state}"));
        said.push_str(&telemetry_parts(state, health.get("telemetry")));
    }
    let clock = health
        .get("clock")
        .and_then(|clock| clock.get("state"))
        .and_then(serde_json::Value::as_str);
    match clock {
        Some("unconfirmed") => {
            said.push_str(", clock unconfirmed: time servers answer unvalidated");
        }
        Some("wrong") => {
            said.push_str(", clock wrong: signed names fail, and time servers answer unvalidated");
        }
        _ => {}
    }
    // Each zone that takes no dynamic update as its journal says, counted by what it answers. The
    // `zones` list of `--json` names each one with its reason.
    if let Some(zones) = health.get("zones").and_then(serde_json::Value::as_array) {
        let count = |state: &str| {
            zones
                .iter()
                .filter(|zone| zone.get("state").and_then(serde_json::Value::as_str) == Some(state))
                .count()
        };
        let zones_of = |count: usize| match count {
            1 => String::from("1 zone"),
            more => format!("{more} zones"),
        };
        match count("off") {
            0 => {}
            off => said.push_str(&format!(", {} turned off", zones_of(off))),
        }
        match count("stopped") {
            0 => {}
            stopped => said.push_str(&format!(", {} stopped", zones_of(stopped))),
        }
        match count("at_files") {
            0 => {}
            at_files => said.push_str(&format!(
                ", {} serving files and taking no update",
                zones_of(at_files)
            )),
        }
        match count("unsettled") {
            0 => {}
            unsettled => said.push_str(&format!(
                ", {} unsettled and taking no update",
                zones_of(unsettled)
            )),
        }
        match count("zonemd_off") {
            0 => {}
            unchecked => said.push_str(&format!(
                ", {} with a signed copy that nothing checked",
                zones_of(unchecked)
            )),
        }
        match count("signatures_end_soon") {
            0 => {}
            soon => said.push_str(&format!(
                ", {} with a signed copy whose signatures end soon",
                zones_of(soon)
            )),
        }
        match count("signatures_ended") {
            0 => {}
            ended => said.push_str(&format!(
                ", {} with a signed copy whose signatures ended",
                zones_of(ended)
            )),
        }
        for (state, words) in SIGNING_STATES {
            match count(state) {
                0 => {}
                found => said.push_str(&format!(", {} {words}", zones_of(found))),
            }
        }
        // A frozen zone answers as before, and one frozen for more than a day carries a note,
        // because a freeze that was forgotten refuses every update of a DHCP server. A zone in
        // another state that is frozen too carries the note in that entry, so it counts here too.
        let long = zones
            .iter()
            .filter(|zone| zone.get("note").is_some())
            .count();
        let frozen = zones
            .iter()
            .filter(|zone| {
                zone.get("state").and_then(serde_json::Value::as_str) == Some("frozen")
                    || zone.get("note").is_some()
            })
            .count();
        match (frozen, long) {
            (0, _) => {}
            (frozen, 0) => said.push_str(&format!(", {} frozen", zones_of(frozen))),
            (frozen, long) => said.push_str(&format!(
                ", {} frozen, {long} for more than a day",
                zones_of(frozen)
            )),
        }
    }
    match health
        .get("withheld_names")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len)
    {
        0 => {}
        1 => said.push_str(", 1 name held back with no zone turned on there"),
        more => said.push_str(&format!(
            ", {more} names held back with no zone turned on there"
        )),
    }
    if health.get("signing_clock").is_some() {
        said.push_str(", the signing waits for a proof of the time");
    }
    said.push_str(&device_part(health));
    if let Some(expiry) = health.get("expiry") {
        said.push_str(&expiry_part(expiry));
    }
    said.push_str(&self_signed_part(health));
    if health.get("last_failure").is_some() {
        said.push_str(", and a past change was refused");
    }
    if health.get("blocking_disabled").is_some() {
        said.push_str(", with blocking off");
    }
    said
}

/// The states of a zone that this server signs, with the words of the line after the count.
const SIGNING_STATES: [(&str, &str); 8] = [
    ("zone_signatures_ended", "whose own signatures ended"),
    (
        "signatures_from_the_future",
        "with signatures that begin later",
    ),
    ("renewal_failing", "late with new signatures"),
    ("not_renewed", "whose signatures nothing renews"),
    (
        "expire_too_long",
        "with an EXPIRE too long for the signatures",
    ),
    (
        "no_room_for_rollover",
        "with no room for a change of the key",
    ),
    ("rollover_waits", "whose ZSK waits for its change"),
    ("key_change_waits", "whose change of a key needs a person"),
];

/// The states of `listener_devices` that the line knows. A later server can send another, which
/// the line counts apart. A test holds the list to the enum of the API.
const DEVICE_WORDS: [&str; 3] = ["gone", "made_again", "renamed"];

/// The parts of the line for `listener_devices` of the health report: the listeners with sockets on
/// an index that no device has, which take no query on those sockets, the listeners whose device
/// has another name, and the listeners in a state that this build does not know. A listener with
/// sockets in several states counts once in each part that applies. None of them changes the exit
/// code.
fn device_part(health: &serde_json::Value) -> String {
    let Some(listeners) = health
        .get("listener_devices")
        .and_then(serde_json::Value::as_array)
    else {
        return String::new();
    };
    let count = |applies: &dyn Fn(&str) -> bool| {
        listeners
            .iter()
            .filter(|listener| {
                listener
                    .get("states")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|states| {
                        states.iter().any(|state| {
                            applies(
                                state
                                    .get("state")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or_default(),
                            )
                        })
                    })
            })
            .count()
    };
    let listeners_of = |count: usize| match count {
        1 => String::from("1 listener"),
        more => format!("{more} listeners"),
    };
    let mut said = String::new();
    match count(&|word| word == "gone" || word == "made_again") {
        0 => {}
        lost => said.push_str(&format!(
            ", {} with sockets on a device index that no device has now",
            listeners_of(lost)
        )),
    }
    match count(&|word| word == "renamed") {
        0 => {}
        renamed => said.push_str(&format!(
            ", {} whose device has another name now",
            listeners_of(renamed)
        )),
    }
    match count(&|word| !DEVICE_WORDS.contains(&word)) {
        0 => {}
        other => said.push_str(&format!(
            ", {} in another device state",
            listeners_of(other)
        )),
    }
    said
}

/// The part of the line for a certificate that the server made, with its state and its two
/// fingerprints, which the operator compares with what a browser or a client shows. The state comes
/// with them, so a renewal that waits or failed shows beside the fingerprints of the certificate
/// that still serves. Before the first certificate serves, the part gives the state alone, so a
/// first activation that waits or failed shows on the line. Such a certificate is the one whose
/// file is `pki/self-signed/current`. Empty where there is none.
fn self_signed_part(health: &serde_json::Value) -> String {
    let Some(certificates) = health
        .get("certificates")
        .and_then(serde_json::Value::as_array)
    else {
        return String::new();
    };
    certificates
        .iter()
        .filter_map(|certificate| {
            let text = |value: Option<&serde_json::Value>| {
                value.and_then(serde_json::Value::as_str).map(str::to_owned)
            };
            let fingerprints = certificate.get("fingerprints");
            if fingerprints.is_none()
                && text(certificate.get("file")).as_deref() != Some(tadoru_core::SELF_SIGNED_FILE)
            {
                return None;
            }
            let state = text(certificate.get("state")).unwrap_or_else(|| String::from("unknown"));
            let leaf = fingerprints.and_then(|found| text(found.get("certificate_sha256")));
            let key = fingerprints.and_then(|found| text(found.get("public_key_sha256")));
            Some(match (leaf, key) {
                (Some(leaf), Some(key)) => {
                    format!(", self-signed certificate {state}, SHA-256 {leaf}, key SHA-256 {key}")
                }
                _ => format!(", self-signed certificate {state}, and none serves yet"),
            })
        })
        .collect()
}

/// The parts of the line for `expiry` of the health report: the zone clock, the gate, and the zones
/// whose expiry sweep a check refused or that failed.
fn expiry_part(expiry: &serde_json::Value) -> String {
    let word = |value: Option<&serde_json::Value>, key: &str| {
        value
            .and_then(|value| value.get(key))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let mut said = String::new();
    let clock = expiry.get("clock");
    match (
        word(clock, "state").as_deref(),
        word(clock, "ends").as_deref(),
    ) {
        (Some("held"), Some("quiet")) => said.push_str(", zone clock held for a quiet hour"),
        (Some("held"), _) => said.push_str(", zone clock held until the resume"),
        (Some("outage"), _) => {
            said.push_str(", zone clock in the outage of the stop: records of it wait");
        }
        (Some("broken"), _) => said.push_str(", zone clock broken until a restart"),
        (Some("ended"), _) => said.push_str(", expiry sweep ended until a restart"),
        (Some("stopped"), _) => said.push_str(", zone clock stopped"),
        (Some("unsampled"), _) => said.push_str(", host clocks gave no coherent reading"),
        _ => {}
    }
    // The fix of the step comes first: a resume on a mount that refuses the sync of a directory
    // fails again.
    if let Some(step) = word(clock, "unwritten") {
        let fix = match step.as_str() {
            "directory-sync" | "aside-sync" => {
                "put the state root on a file system that syncs a directory"
            }
            _ => "make sure that the state root takes writes",
        };
        said.push_str(&format!(
            ", aging.clock not written ({step}): {fix}, then run `tadoru zone clock resume`"
        ));
    }
    if let Some(gate) = word(Some(expiry), "gate") {
        said.push_str(&format!(", record expiry held by the clock gate ({gate})"));
    }
    let zones = expiry
        .get("zones")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let count = |reasons: &[&str]| {
        zones
            .iter()
            .filter(|zone| {
                zone.get("blocked")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|blocked| reasons.contains(&blocked))
            })
            .count()
    };
    let zones_of = |count: usize| match count {
        1 => String::from("1 zone"),
        more => format!("{more} zones"),
    };
    match count(&["rule", "cross-file"]) {
        0 => {}
        refused => said.push_str(&format!(
            ", {} with a refused expiry sweep",
            zones_of(refused)
        )),
    }
    match count(&["failed"]) {
        0 => {}
        failed => said.push_str(&format!(
            ", {} with a failed expiry sweep",
            zones_of(failed)
        )),
    }
    said
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/health.rs"]
mod tests;
