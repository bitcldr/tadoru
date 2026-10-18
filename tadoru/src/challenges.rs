//! The end of `tadoru restore` for the records of DNS-01 challenges (ADR-082,
//! `09-authoritative-zones/09-acme-dns01.md`).
//!
//! An archive holds `pki/acme/challenges.toml` with the rest of `pki/`, and the ledger, and no
//! journal. The two can disagree after a restore, because each is the copy of its own moment. So
//! the restore holds them to each other: a held add that no line names gets a line, and the task
//! removes its record or finds it gone. A line that no held add of the same record names cannot
//! prove a removal, so it goes, and its record is listed. So is each other TXT record at the owner
//! of a name of `acme_names` that no line names, such as one that a checkpoint wrote. Such a record
//! can be the operator's or another ACME client's, so the list says to check each one and deletes
//! none.

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;

use acme::store::{ChallengeLine, Store};

/// What the end of a restore did with the records of DNS-01.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reconciled {
    /// The lines given to held adds that no line named.
    pub added: Vec<ChallengeLine>,
    /// The lines dropped: no held add of the same record names them, or another line took it.
    pub dropped: Vec<ChallengeLine>,
    /// The held adds whose record the ledger does not keep in words, which get no line.
    pub wordless: Vec<String>,
    /// The TXT records that a challenge can have left, each once.
    pub candidates: Vec<Candidate>,
}

/// A TXT record that a challenge can have left in a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub zone: String,
    pub owner: String,
    /// The data of the record as a zone file writes it, with its quotes and escapes.
    pub text: String,
}

impl Candidate {
    /// What makes two candidates one record: the zone, the owner in lower case, and the data.
    fn key(&self) -> (String, String, String) {
        (self.zone.clone(), lowered(&self.owner), self.text.clone())
    }
}

/// Hold the lines of `challenges.toml` under `state_root` and the held adds of `control` to each
/// other, write the lines that stay, and list the candidates against `snapshot`, the restored
/// configuration. A line stays where a held add has its id and the same record, one line for each
/// add. A second run finds nothing more to do, so a restore that stops after this can run again.
pub(crate) fn reconcile(
    state_root: &Path,
    control: &state::ControlStore,
    snapshot: &config::Unserved,
) -> Result<Reconciled, String> {
    let store = Store::new(state_root);
    let lines = store
        .challenges()
        .map_err(|error| format!("the lines of the DNS-01 challenges cannot be read: {error}"))?;
    let held = control
        .held_adds()
        .map_err(|error| format!("the held DNS-01 records cannot be read: {error}"))?;
    // Each held add with its record in words, and whether it is activated: only an activated add
    // proves a removal, so only its line hides its record from the candidates. The recovery of a
    // start can settle any other as failed, and its record then has no line that removes it.
    let mut unmatched: Vec<(&config::CommandId, &state::AcmeTxt, bool)> = Vec::new();
    let mut wordless = Vec::new();
    for add in &held {
        match &add.record {
            Some(record) => unmatched.push((
                &add.id,
                record,
                add.state == tadoru_core::CommandState::Activated,
            )),
            None => wordless.push(add.id.as_str().to_owned()),
        }
    }
    let (mut kept, mut dropped, mut proving) = (Vec::new(), Vec::new(), Vec::new());
    for line in lines {
        let matched = unmatched.iter().position(|(id, record, _)| {
            id.as_str() == line.add
                && record.zone == line.zone
                && lowered(&record.owner) == lowered(&line.owner)
                && record.value == line.value
        });
        match matched {
            Some(at) => {
                if unmatched.remove(at).2 {
                    proving.push(line.clone());
                }
                kept.push(line);
            }
            None => dropped.push(line),
        }
    }
    let mut added = Vec::new();
    for (id, record, activated) in unmatched {
        let line = ChallengeLine {
            name: None,
            zone: record.zone.clone(),
            owner: record.owner.clone(),
            value: record.value.clone(),
            placement: None,
            add: id.as_str().to_owned(),
            removal: None,
        };
        if activated {
            proving.push(line.clone());
        }
        added.push(line);
    }
    if !added.is_empty() || !dropped.is_empty() {
        let lines: Vec<ChallengeLine> = kept.iter().chain(&added).cloned().collect();
        store.write_challenges(&lines).map_err(|error| {
            format!("the lines of the DNS-01 challenges cannot be written: {error}")
        })?;
    }
    let lined: HashSet<(String, String, String)> = proving
        .iter()
        .map(|line| {
            (
                line.zone.clone(),
                lowered(&line.owner),
                text_of(&line.value),
            )
        })
        .collect();
    let mut candidates: Vec<Candidate> = dropped
        .iter()
        .map(|line| Candidate {
            zone: line.zone.clone(),
            owner: line.owner.clone(),
            text: text_of(&line.value),
        })
        .collect();
    candidates.extend(
        standing(snapshot)?
            .into_iter()
            .filter(|found| !lined.contains(&found.key())),
    );
    candidates.sort_by_key(Candidate::key);
    candidates.dedup_by_key(|candidate| candidate.key());
    Ok(Reconciled {
        added,
        dropped,
        wordless,
        candidates,
    })
}

/// Each TXT record at the owner of a name of `acme_names`, whatever the challenge: the place of
/// the record of a dns-01 challenge, as the preflight places it.
fn standing(snapshot: &config::Unserved) -> Result<Vec<Candidate>, String> {
    let Some(acme) = snapshot.node.acme() else {
        return Ok(Vec::new());
    };
    let zones = snapshot
        .zones
        .clone()
        .check()
        .map_err(|error| format!("the restored zones cannot be read: {error}"))?;
    let mut found = Vec::new();
    for name in acme.names() {
        // A name that does not place is the business of the preflight of the next start.
        let Ok((zone, owner)) = config::cross_file::dns01_place(
            &snapshot.server,
            &zones,
            name,
            config::cross_file::Routes::NotAsked,
        ) else {
            continue;
        };
        if let zone::Found::Data(set) = zone.look_up(&owner, dns_proto::RecordType::TXT) {
            found.extend(set.iter().map(|record| Candidate {
                zone: zone.id().as_str().to_owned(),
                owner: owner.to_string(),
                text: record.rdata.to_string(),
            }));
        }
    }
    Ok(found)
}

/// The value of a line as a zone file writes TXT data of it, in strings of 255 octets at most.
fn text_of(value: &str) -> String {
    let mut data = Vec::with_capacity(value.len() + value.len() / 255 + 1);
    for chunk in value.as_bytes().chunks(255) {
        // A chunk holds 255 octets at most, so its length fits.
        data.push(u8::try_from(chunk.len()).unwrap_or(u8::MAX));
        data.extend_from_slice(chunk);
    }
    if value.is_empty() {
        data.push(0);
    }
    match dns_proto::TxtData::new(&data) {
        Some(text) => dns_proto::RData::Txt(text).to_string(),
        None => format!("{value:?}"),
    }
}

/// An owner in lower case, so a line and a record compare whatever the case of either.
fn lowered(owner: &str) -> String {
    owner.to_ascii_lowercase()
}

/// Say what [`reconcile`] did, for the operator who runs the restore, into `out`.
pub(crate) fn report(reconciled: &Reconciled, out: &mut dyn Write) -> std::io::Result<()> {
    if !reconciled.added.is_empty() {
        writeln!(
            out,
            "{} records of DNS-01 challenges got a line in pki/acme/challenges.toml, so the \
             server removes them",
            reconciled.added.len()
        )?;
    }
    if !reconciled.dropped.is_empty() {
        writeln!(
            out,
            "{} lines of pki/acme/challenges.toml went, because no held add of the restored \
             ledger names their record",
            reconciled.dropped.len()
        )?;
    }
    for id in &reconciled.wordless {
        writeln!(
            out,
            "the add {id} of the restored ledger holds no record in words, so it got no line. \
             Look for its record among the TXT records below"
        )?;
    }
    if reconciled.candidates.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "these TXT records can be left from a DNS-01 challenge. Check each one, and delete it \
         only where you know that nothing else uses it:"
    )?;
    for candidate in &reconciled.candidates {
        writeln!(
            out,
            "  {} TXT {} in zone {}",
            candidate.owner, candidate.text, candidate.zone
        )?;
    }
    Ok(())
}
