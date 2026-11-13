//! `tadoru zone import --merge`: a zone file merged into a zone that exists, through the merge
//! route over the socket (11.01 task 26b, ADR-334 point 10).
//!
//! The command reads the version of the records, sends the text of the file with that version as
//! `If-Match` and a random key of its own as `Idempotency-Key`, and prints the counts of the
//! answer. Every try of one run sends the same key, text and `If-Match`, as `zone change` does, so
//! a try after one that landed gets the answer of that one.

use super::zone_change::{self as change, Waits};
use super::{Roots, answering, bounded_to, say, zone_id};
use crate::socket::{Answer, Running};

/// The most that the merge route reads of a body: 1 MiB.
pub(super) const MAX_MERGE_BYTES: u64 = 1 << 20;

/// `zone import --merge`: merge the file `from`, or standard input for `-`, into zone `zone`.
/// With `replace_sets`, each set that the file names ends as the file states it.
pub(super) fn zone_merge(
    roots: &Roots,
    zone: &str,
    replace_sets: bool,
    from: &str,
) -> Result<(), String> {
    let id = zone_id(zone)?;
    // Before the file is read, so a stopped server costs no read of standard input.
    let Some(server) = answering(roots)? else {
        return Err(format!(
            "no server is answering on {}, and a merge goes through the journal of zone {id}, \
             which only the running server writes. Nothing was imported. Start the server, then \
             run this again, or give --replace for a file that holds every record of the zone",
            roots.runtime.path.join(crate::socket::SOCKET).display()
        ));
    };
    let text = text_of(from)?;
    let lines = run(
        &server,
        &id,
        &text,
        replace_sets,
        from,
        Waits::RUN,
        &mut |note| eprintln!("tadoru zone import: {note}"),
    )?;
    for line in lines {
        say(format_args!("{line}"));
    }
    Ok(())
}

/// The text of the file `from`, or of standard input for `-`, up to the bound of the route.
fn text_of(from: &str) -> Result<String, String> {
    let body = match from {
        "-" => bounded_to(
            &mut std::io::stdin().lock(),
            "standard input",
            MAX_MERGE_BYTES,
        )?,
        path => {
            let mut file = std::fs::File::open(std::path::Path::new(path))
                .map_err(|error| format!("{path}: {error}"))?;
            bounded_to(&mut file, path, MAX_MERGE_BYTES)?
        }
    };
    String::from_utf8(body).map_err(|_| format!("{from} is not text, so it is no zone file"))
}

/// One run: the read of the version, then the merge. `report` gets each note about a try that is
/// sent again. The lines to print come back, and the key is in none of them. Every line names the
/// file `from` as the operator gave it, and `-` as standard input.
pub(super) fn run(
    server: &Running,
    id: &zone::ZoneId,
    text: &str,
    replace_sets: bool,
    from: &str,
    waits: Waits,
    report: &mut dyn FnMut(&str),
) -> Result<Vec<String>, String> {
    let from = match from {
        "-" => "standard input",
        path => path,
    };
    let route = format!("/api/zones/{id}/records/import?replace={replace_sets}");
    let (answer, lost) = change::sent(server, id, &route, text, "zone-merge", waits, report)?;
    if !answer.ok() {
        return Err(change::refused(&answer, id, lost, Some(from)));
    }
    merged(&answer, id, from)
}

/// The words of a merge that the server took: the counts of its answer. An answer that does not
/// read in full is no success, because this cannot say what landed.
pub(super) fn merged(
    answer: &Answer,
    id: &zone::ZoneId,
    from: &str,
) -> Result<Vec<String>, String> {
    let unread = || {
        format!(
            "the server answered {} and said nothing this build reads about the result, so this \
             cannot say whether the merge landed. `tadoru zone records {id}` shows what the zone \
             serves: {}",
            answer.status,
            answer.body.trim()
        )
    };
    let document: serde_json::Value = serde_json::from_str(&answer.body).map_err(|_| unread())?;
    let count = |name: &str| document.get(name).and_then(serde_json::Value::as_u64);
    let (Some(serial), Some(added), Some(removed), Some(in_effect), Some(skipped)) = (
        count("serial"),
        count("added"),
        count("removed"),
        count("in_effect"),
        count("skipped"),
    ) else {
        return Err(unread());
    };
    let line = match document.get("result").and_then(serde_json::Value::as_str) {
        Some("applied") => format!(
            "zone {id}: {added} added, {removed} removed, {in_effect} in effect already, \
             {skipped} skipped. The serial is {serial}"
        ),
        Some("unchanged") => format!(
            "zone {id}: every record of {from} is in effect already, {skipped} skipped. The \
             serial stays {serial}"
        ),
        _ => return Err(unread()),
    };
    Ok(vec![line])
}
