//! The start after the store of the serial witness lost the facts of the signing.
//!
//! Nothing says then which apexes this server served signed, and an unsigned answer of such a zone
//! fails at each resolver that validates. So the start holds each apex that can be one before it
//! publishes anything: each zone with a signing policy, and each apex that a key file names, also a
//! prepared one. The
//! mark of the loss goes in the transaction of the holds.
//!
//! Where one key file does not say its apex, any primary can be the zone of it. Then the mark stays,
//! and no primary answers in this process ([`Protected::with_open`]). The next start judges again.

use std::collections::BTreeMap;
use std::sync::Arc;

use dns_proto::Name;
use signer::{KeyFileError, KeyFileVerdict};
use state::{HoldCause, HoldWord, NewHold, SerialWitness, SigningBasis, SigningRows};
use tadoru_core::UnixSeconds;
use zone::ZoneId;

use super::guard::{Candidate, Protected, metas};
use super::next_keys::NEXT;
use crate::command::witness::apex_key;
use crate::command::{ConfigManager, KeyFileFault, WitnessStartError};

/// The directory of the key files of the signed zones, below the state root.
pub(super) const KEYS_DIR: &str = "secrets/dnssec";

/// Whose start opens the witness, for the rule of the lost facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum OpenedBy {
    /// The server. Where nobody handed the key files in, `knows_keys` says whether that means that
    /// there are none, as in a test that starts a manager alone, or that nothing says so.
    Server { knows_keys: bool },
    /// The process of a restore, which answers no client. The mark stays for the next start.
    Restore,
}

/// What says which apexes this server can have served signed.
#[derive(Debug, Default)]
struct Evidence {
    /// Each apex in lowercased wire form with the word of its hold.
    apexes: BTreeMap<Vec<u8>, HoldWord>,
    /// Each source that did not say its apexes, with why and with the way out.
    open: Vec<String>,
}

impl Evidence {
    /// A zone with a signing policy. A hold of its key file stays.
    fn policy(&mut self, apex: &Name<'_>) {
        self.apexes.entry(apex_key(apex)).or_insert(HoldWord::None);
    }

    /// The apex of a key file. Nothing says any more whether an archive brought it, so its hold has the
    /// word of one that did.
    fn key_file(&mut self, apex: &Name<'_>) {
        self.apexes.insert(apex_key(apex), HoldWord::Archive);
    }

    /// The list of the directories, or the key file `at` of a zone, did not say an apex.
    fn fault(&mut self, at: Option<(&ZoneId, &str)>, fault: KeyFileFault) {
        self.open.push(said(at, fault));
    }

    /// The running generation did not say which zones ask for a signature.
    fn generation(&mut self, problem: impl std::fmt::Display) {
        self.open.push(format!(
            "the running generation does not say which zones are signed ({problem}). The way \
             out: restore from a backup"
        ));
    }

    /// Why nothing says each name, for the reason of each primary: the first place, and how many
    /// others there are. The log has a line for each.
    fn reason(&self) -> Option<Arc<str>> {
        let first = self.open.first()?;
        Some(match self.open.len() - 1 {
            0 => Arc::from(first.as_str()),
            1 => Arc::from(format!("{first}. The log names 1 more place")),
            more => Arc::from(format!("{first}. The log names {more} more places")),
        })
    }
}

/// What a move of a key file risks. It ends each way out that has it.
const LAST_STEP: &str = "If no good copy is left, you can give the file another name with the server \
     stopped. The zone of that file can then answer with no signature, and a resolver that validates \
     refuses such an answer while the parent holds the DS record of the zone. So first remove the DS \
     record at the parent. Then wait 7 days from the moment when each server of the parent zone no \
     longer has it, or the TTL of the record and 3 days where that is longer. Or leave the zone \
     turned off, and let no other zone and no forward answer for its names";

/// Where the list of the key files, or the key file `at` of a zone, gave `fault`, and the way out. A good
/// copy of a file comes first, and a move of a file last.
fn said(at: Option<(&ZoneId, &str)>, fault: KeyFileFault) -> String {
    use tadoru_core::SecretFault::{
        DirectoryLink, DirectoryNotADirectory, DirectoryUnread, DirectoryWrongMode,
        DirectoryWrongOwner, Link,
    };
    // The walk goes through each directory above, and a fault does not say which one it is of.
    let zone = at.map(|(zone, _)| zone);
    let directories = zone.map_or_else(
        || format!("secrets/ or {KEYS_DIR}/"),
        |zone| format!("secrets/, {KEYS_DIR}/ or {KEYS_DIR}/{zone}/"),
    );
    let file = at.map_or("keys.toml", |(_, file)| file);
    let place = at.map_or_else(
        || format!("{KEYS_DIR}/"),
        |(zone, file)| format!("{KEYS_DIR}/{zone}/{file}"),
    );
    let again = |step: &str| format!("{step}, and start again");
    let (at, way_out, last) = match fault {
        // Another directory in the place of the link would hold no keys, and the evidence is lost.
        KeyFileFault::Refused(DirectoryLink) => (
            directories,
            again(
                "put the directory that the link names in the place of the link, with all that it \
                 holds, with the mode 0700, and with the user of the server as its owner",
            ),
            false,
        ),
        KeyFileFault::Refused(Link) => (
            place,
            again(
                "put the file that the link names in the place of the link, with the mode 0600, \
                 and with the user of the server as its owner",
            ),
            false,
        ),
        KeyFileFault::Refused(
            DirectoryNotADirectory | DirectoryUnread | DirectoryWrongMode | DirectoryWrongOwner,
        ) => (
            directories,
            again("make it a directory of the mode 0700 that the user of the server owns"),
            false,
        ),
        KeyFileFault::Refused(_) => (
            place,
            again("make it a regular file of the mode 0600 that the user of the server owns"),
            false,
        ),
        KeyFileFault::Linked => (
            place,
            again(&format!("keep {file} as its only name")),
            false,
        ),
        KeyFileFault::Spelling => (
            zone.map_or(place, |zone| format!("{KEYS_DIR}/{zone}/")),
            again("give the directory its name in lower case"),
            false,
        ),
        KeyFileFault::TooManyNames => (
            place,
            format!(
                "it can hold at most {} names, so move each name that is no directory of keys out \
                 of it, and start again. If nothing there can be moved, restore from a backup",
                KeyFileFault::MOST_NAMES
            ),
            false,
        ),
        KeyFileFault::Step {
            step: KeyFileFault::ROOT_MOVED,
            ..
        } => (
            String::from("the state root"),
            again("put the state root back at its path"),
            false,
        ),
        KeyFileFault::Step { .. } => (
            // A step can fail at the file and at each directory above it.
            match zone {
                Some(zone) => {
                    format!("the state root, secrets/, {KEYS_DIR}/, {KEYS_DIR}/{zone}/ or {place}")
                }
                None => format!("the state root, {directories}"),
            },
            again("correct the cause that the error names"),
            false,
        ),
        KeyFileFault::Content(KeyFileError::Unread(_)) => (
            place,
            again("correct the cause that the error names"),
            false,
        ),
        KeyFileFault::Content(KeyFileError::Version) => (
            place,
            again("start the build that wrote the file, or put back a copy that this build reads"),
            true,
        ),
        _ => (place, again("put a good copy of the file back"), true),
    };
    let said = format!("{at} does not say which zone was signed ({fault}). The way out: {way_out}");
    match last {
        true => format!("{said}. {LAST_STEP}"),
        false => said,
    }
}

impl ConfigManager {
    /// Hold each apex that can have been served signed, where the store `store` with `rows` lost the
    /// facts of the signing. It runs before the recovery, and so before anything is activated or
    /// published. It gives why the primaries answer nothing in this process, or `None`.
    ///
    /// A store with its facts costs nothing here: no file is read, and nothing below `secrets/`.
    ///
    /// # Errors
    ///
    /// [`WitnessStartError::Signing`] where the write of the holds failed. The mark stands then.
    pub(in crate::command) fn hold_lost_facts(
        &self,
        store: &SerialWitness,
        rows: &SigningRows,
        opened_by: OpenedBy,
        now: UnixSeconds,
    ) -> Result<Option<Arc<str>>, WitnessStartError> {
        if rows.lost.is_none() || opened_by == OpenedBy::Restore {
            return Ok(None);
        }
        let mut evidence = Evidence::default();
        let active = self.policies(&mut evidence);
        self.key_file_apexes(&mut evidence, opened_by);
        let reason = evidence.reason();
        let Evidence { apexes, open } = evidence;
        let count = apexes.len();
        let holds: Vec<NewHold> = apexes
            .into_iter()
            .map(|(apex, word)| NewHold { apex, word })
            .collect();
        let basis = SigningBasis {
            restore: rows.last_restore,
            lost: rows.lost,
            active,
        };
        // Only the write that knows each apex takes the mark away.
        let cause = match open.is_empty() {
            true => HoldCause::LostFacts,
            false => HoldCause::KeyFile,
        };
        if cause == HoldCause::LostFacts || !holds.is_empty() {
            store
                .hold(&holds, cause, &basis, now)
                .map_err(WitnessStartError::Signing)?;
        }
        if count > 0 {
            tracing::warn!(
                count,
                "the facts of the signing are lost, so the start holds each name that can have \
                 been served signed"
            );
        }
        for problem in &open {
            tracing::error!(
                problem,
                "the facts of the signing are lost, and one place does not say which names were \
                 served signed, so no primary zone gives an answer until a start that reads it"
            );
        }
        Ok(reason)
    }

    /// The names that `rows` protects, for a command with the server stopped. Where the facts of the
    /// signing are lost, the next start holds the name of each key file, so they are here too. Where
    /// a key file does not say its name, [`Protected::open`] has each such file with its way out,
    /// because no log of a command names them. It writes nothing. A zone with a policy says that
    /// itself.
    pub(in crate::command) fn protected_after_loss(&self, rows: &SigningRows) -> Protected {
        self.after_loss(rows, |evidence| {
            (!evidence.open.is_empty()).then(|| Arc::from(evidence.open.join(". ")))
        })
    }

    /// The names that `rows` and the key files protect, with the words of `open` for the files that
    /// do not say their name.
    fn after_loss(
        &self,
        rows: &SigningRows,
        open: impl FnOnce(&Evidence) -> Option<Arc<str>>,
    ) -> Protected {
        let protected = Protected::of(rows);
        if rows.lost.is_none() {
            return protected;
        }
        let mut evidence = Evidence::default();
        self.key_file_apexes(&mut evidence, OpenedBy::Server { knows_keys: false });
        let open = open(&evidence);
        protected
            .with_held(evidence.apexes.into_keys())
            .with_open(open)
    }

    /// [`ConfigManager::protected_after_loss`], with `zone` held too where it has a policy: what the
    /// next start knows before it publishes `zone`, in the words of that start.
    pub(in crate::command) fn protected_at_next_start(
        &self,
        rows: &SigningRows,
        zone: &zone::Zone,
    ) -> Protected {
        let held = rows.lost.is_some() && Candidate::Zone(zone).is_signed();
        self.after_loss(rows, Evidence::reason)
            .with_held(held.then(|| apex_key(zone.apex())))
    }

    /// Add each zone of the running generation that asks for a signature to `evidence`, and give the
    /// revision that runs.
    fn policies(&self, evidence: &mut Evidence) -> Option<u64> {
        let running = match self.generations.current() {
            Ok(running) => running?,
            Err(error) => {
                evidence.generation(error);
                return None;
            }
        };
        let active = Some(running.value());
        let record = match self.recorded_generation(running) {
            Ok(Some(record)) => record,
            Ok(None) => {
                evidence.generation(format!("revision {running} has no record that reads"));
                return active;
            }
            Err(error) => {
                evidence.generation(error);
                return active;
            }
        };
        for (meta, _) in metas(record.manifest.iter().map(|entry| &entry.path)) {
            let recorded = record.manifest.iter().find(|entry| entry.path == *meta);
            let Some(recorded) = recorded else { continue };
            let text = match self.meta_text(running, meta, recorded.digest) {
                Ok(text) => text,
                Err(unread) => {
                    evidence.generation(unread);
                    continue;
                }
            };
            // What the file declares, also where this build refuses to sign: the validation of the
            // configuration ends such a start later, and the names are held then.
            match settings::zones::declared_signed(&text, meta) {
                Ok(Some(apex)) => evidence.policy(&apex),
                Ok(None) => {}
                Err(error) => evidence.generation(error),
            }
        }
        active
    }

    /// Add the apex of each key file to `evidence`. The id of its directory says nothing, because a
    /// later zone can have that id and another name.
    fn key_file_apexes(&self, evidence: &mut Evidence, opened_by: OpenedBy) {
        let opened = match &self.key_files {
            Some(open) => open(),
            None if opened_by == (OpenedBy::Server { knows_keys: true }) => return,
            None => Err(KeyFileFault::Step {
                step: "opening the key files of the signed zones",
                code: None,
            }),
        };
        let listed = opened.and_then(|files| Ok((files.zones()?, files)));
        let (zones, files) = match listed {
            Ok(listed) => listed,
            Err(fault) => return evidence.fault(None, fault),
        };
        for zone in zones {
            match files.apex(&zone) {
                Ok(Some(apex)) => evidence.key_file(&apex),
                Ok(None) => {}
                Err(fault) => evidence.fault(Some((&zone, "keys.toml")), fault),
            }
            // It can be the only file left of an apex, and the sweep deletes it once nothing holds
            // that name. One that is damaged is no key, and nothing deletes it.
            match files.read_next(&zone) {
                Ok(Some(next)) => evidence.key_file(next.apex()),
                Ok(None) => {}
                Err(fault) if fault.verdict() == KeyFileVerdict::Damaged => {}
                Err(fault) => evidence.fault(Some((&zone, NEXT)), fault),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(in crate::command) mod tests;
