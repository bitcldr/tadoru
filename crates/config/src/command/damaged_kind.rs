//! What a zone of the running revision is, where the `zone.toml` of that revision does not read.
//!
//! A rollback asks it: it is the way out of a damaged revision, and it must not take over the
//! journal under the id of a stub. Each answer here is a proof from the record of the running
//! revision, which is in the ledger and not in the damaged directory. An older revision counts
//! only where it holds the same bytes, because the zone can have changed its kind since.

use std::path::{Path, PathBuf};

use super::hand_edit::{A_STUB, Running, kind_of_meta, rolled_back_stub};
use super::stopped::remake::hex;
use super::{ConfigManager, read_recorded};
use crate::generation::{ConfigGeneration, FileEntry, KEEP};

/// What the proofs say of a zone whose own `zone.toml` does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Told {
    /// It is no stub.
    Primary,
    /// It is a stub.
    Stub,
    /// Nothing says it. `why` is the reason that the revisions do not list, where they do not.
    Nobody { why: Option<String> },
}

impl Told {
    /// The words of the refusal of a rollback that changes zone `id`, where the running revision
    /// of `running` holds a `zone.toml` of it that does not read for the reason `unread`, and
    /// `trace` of a journal is under its id. For a zone that is no primary by the proofs. `frozen`
    /// says that the journal ends in a freeze, which refuses the drop of the zone too, so the words
    /// name no drop then.
    pub(super) fn refused(
        &self,
        running: &ConfigGeneration,
        id: &zone::ZoneId,
        unread: &str,
        trace: &str,
        frozen: bool,
    ) -> String {
        let unlisted = match self {
            Self::Nobody { why } => why,
            Self::Primary | Self::Stub => {
                let how = format!(
                    "this rollback changes it, and its zone.toml of the running revision does not \
                     read ({unread})"
                );
                return rolled_back_stub(id, A_STUB, &how, trace);
            }
        };
        let looked = match unlisted {
            None => String::from("No kept revision tells"),
            Some(why) => format!("The kept revisions do not list ({why}), so none tells"),
        };
        let refused = format!(
            "zone {id} holds a journal (found: {trace}), and its zone.toml of the running \
             revision does not read ({unread}). {looked} whether the zone is a primary or a stub, \
             and a rollback of a stub must not take that journal over, so this rollback does not \
             change the zone. To let the server tell the kind, {}, then roll back again",
            way_by_hand(running, id)
        );
        match frozen {
            true => refused,
            false => format!(
                "{refused}. Or roll back first to a revision that does not hold the zone, then \
                 roll back to this one: the journal stays. The first rollback makes one more \
                 revision, and the server keeps {KEEP} before the one that runs. If this one is \
                 the oldest that is kept, the first rollback deletes it, so only the way by \
                 hand is safe"
            ),
        }
    }
}

impl ConfigManager {
    /// What zone `id` is in the running revision that `running` records, without its `zone.toml`.
    /// The proofs, the cheap one first:
    ///
    /// 1. `running` marks a journal of the zone, or lists the zone as one with no mark. A revision
    ///    does so for the zones that it serves from their records alone, and a stub is not one.
    /// 2. A kept revision holds the same `zone.toml`, by the digest in both records.
    /// 3. A kept revision holds the same `records.zone`, and its own `zone.toml` reads. A stub
    ///    takes no SOA record and no `$INCLUDE` line there, and a primary needs an SOA record, so
    ///    one text never serves both.
    ///
    /// Each file is read as the record of its revision holds it. A revision with no record, or
    /// whose file does not read, is passed over.
    pub(super) fn kind_told(&self, running: &ConfigGeneration, id: &zone::ZoneId) -> Told {
        let named = |listed: &str| listed == id.as_str();
        if running.journals.iter().any(|marks| named(&marks.zone))
            || running.unmarked.iter().any(|listed| named(listed))
        {
            return Told::Primary;
        }
        let revisions = match self.generations.revisions_strict() {
            Ok(revisions) => revisions,
            Err(error) => {
                return Told::Nobody {
                    why: Some(error.to_string()),
                };
            }
        };
        let (meta, records) = (
            file_of_zone(id, settings::zones::META),
            file_of_zone(id, settings::zones::RECORDS),
        );
        for revision in revisions.into_iter().rev() {
            let Ok(Some(older)) = self.recorded_generation(revision) else {
                continue;
            };
            let same = |path: &Path| {
                entry(running, path)
                    .zip(entry(&older, path))
                    .is_some_and(|(now, then)| now.digest == then.digest)
            };
            if !same(&meta) && !same(&records) {
                continue;
            }
            let read = entry(&older, &meta)
                .and_then(|entry| read_recorded(&self.generations.directory(revision), entry).ok());
            match read.map(|bytes| kind_of_meta(&bytes)) {
                Some(Running::Primary) => return Told::Primary,
                Some(Running::Stub) => return Told::Stub,
                Some(Running::Unread(_)) | None => {}
            }
        }
        Told::Nobody { why: None }
    }
}

/// The words of the refusal of a rollback that changes the frozen zone `id`, which `told` says is a
/// primary or tells nothing of, where the running revision of `running` holds a `zone.toml` of it
/// that does not read for the reason `unread`. A thaw reads that file too, so the words name it
/// first. No thaw takes a stub, so they name none where nothing tells the kind.
pub(super) fn frozen_unread(
    running: &ConfigGeneration,
    id: &zone::ZoneId,
    unread: &str,
    told: &Told,
) -> String {
    let by_hand = way_by_hand(running, id);
    let frozen = format!(
        "zone {id} is frozen, and this rollback changes its files. Its zone.toml of the running \
         revision does not read ({unread})"
    );
    match told {
        Told::Nobody { .. } => format!(
            "{frozen}, and nothing tells whether the zone is a primary or a stub. To let the \
             server tell it, {by_hand}, then roll back again"
        ),
        Told::Primary | Told::Stub => format!(
            "{frozen}, so no thaw takes the zone yet. First {by_hand}. Then thaw the zone with \
             tadoru zone thaw {id}, and roll back"
        ),
    }
}

/// The way out by hand of a `zone.toml` of zone `id` that does not read in the running revision of
/// `running`, as a command to the operator.
fn way_by_hand(running: &ConfigGeneration, id: &zone::ZoneId) -> String {
    let revision = running.revision;
    let meta = file_of_zone(id, settings::zones::META);
    match entry(running, &meta) {
        Some(entry) => format!(
            "put the right file back at generations/{revision}/{} of the state root: its SHA-256 \
             is {}",
            meta.display(),
            hex(&entry.digest)
        ),
        None => format!(
            "move generations/{revision}/zones/{id} of the state root away: the record of \
             revision {revision} names no such zone"
        ),
    }
}

/// The path of the file `name` of zone `id` inside a revision.
fn file_of_zone(id: &zone::ZoneId, name: &str) -> PathBuf {
    Path::new(crate::ZONES_DIR).join(id.as_str()).join(name)
}

/// What the record `generation` holds of the file at `path`.
fn entry<'g>(generation: &'g ConfigGeneration, path: &Path) -> Option<&'g FileEntry> {
    generation.manifest.iter().find(|entry| entry.path == path)
}
