//! The check of the escapes of a new text of a zone file: the refusal of a backslash right before a
//! CRLF line end, and of a backslash at the very end that escapes nothing. The names of this module
//! say "escapes", not "dangling", so that both rules fit them.
//!
//! Every build before these rules read such a backslash with no word, so a file that runs can hold
//! one. The reader of a zone takes it with a warning, and the start, a rollback, a restore and the
//! recovery of a staged generation read through that reader. A command that brings a new text
//! meets the checks here instead:
//!
//! - each `.zone` file that it writes, read by its zone or not yet, by lexical passes over its
//!   lines that an earlier error does not stop ([`refuse_escapes`]);
//! - each `.zone` file that a written file makes its zone read for the first time
//!   ([`ConfigManager::check_newly_read`]).
//!
//! A `.zone` file that the command does not write and that the running generation already reads
//! keeps its warning, and blocks no edit of another file.

use std::collections::BTreeSet;
use std::path::Path;

use super::{CommandError, ConfigManager, Payload};
use crate::generation::ConfigGeneration;
use settings::zones::{Part, Placement};

#[cfg(test)]
thread_local! {
    /// Whether this thread skips the check ([`uncheck_escapes`]).
    static ESCAPES_UNCHECKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Skip the check on this thread until [`check_escapes_again`]. A test of what a build before
/// this check staged reaches that state through a command that the check refuses.
#[cfg(test)]
pub(crate) fn uncheck_escapes() {
    ESCAPES_UNCHECKED.with(|unchecked| unchecked.set(true));
}

/// Check again on this thread, after [`uncheck_escapes`].
#[cfg(test)]
pub(crate) fn check_escapes_again() {
    ESCAPES_UNCHECKED.with(|unchecked| unchecked.set(false));
}

#[cfg(test)]
thread_local! {
    /// How many zones of the running generation [`ConfigManager::check_newly_read`] read on this
    /// thread, so a test holds it to one read for each zone.
    pub(crate) static PARENT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Each `.zone` file of a zone that `payload` writes, with the zone, the name of the file in the
/// zone's directory, and its new text: a `ReplaceFile` or a `CreateFile`, alone, in a batch, or in
/// the files of a thaw. A path that is not a file of a zone is the refusal of the check of the set.
fn written_zone_files<'a>(payload: &'a Payload, out: &mut Vec<(zone::ZoneId, String, &'a str)>) {
    match payload {
        Payload::ReplaceFile { path, content } | Payload::CreateFile { path, content } => {
            let file = match settings::zones::placement_of(path) {
                Ok(Placement::Part(id, Part::Records)) => (id, settings::zones::RECORDS.to_owned()),
                Ok(Placement::Part(id, Part::Included(name))) => (id, name),
                _ => return,
            };
            out.push((file.0, file.1, content));
        }
        Payload::Batch(members) => {
            for member in members {
                written_zone_files(member, out);
            }
        }
        Payload::Thaw { files, .. } => {
            for member in files {
                written_zone_files(member, out);
            }
        }
        Payload::ConvertZone(convert) => {
            if let Some(records) = &convert.records {
                let zone = convert.arrives_at().clone();
                out.push((zone, settings::zones::RECORDS.to_owned(), records));
            }
        }
        // None of these writes the text of a file of a zone that it brings. A rollback and an
        // adoption put back text that a generation or a start already held, and a checkpoint
        // writes the zone as the server serves it. Every variant is named, so a new one meets this
        // `match`.
        // Bytes never go to a file of a zone: `apply_payload` refuses them there.
        Payload::DeleteFile { .. }
        | Payload::ReplaceBytes { .. }
        | Payload::CreateBytes { .. }
        | Payload::Set { .. }
        | Payload::Unset { .. }
        | Payload::Rollback { .. }
        | Payload::Checkpoint { .. }
        | Payload::Adopt
        | Payload::ZoneUpdate { .. }
        | Payload::AcmeRecord(_)
        | Payload::RecordChange(_)
        | Payload::SerialMove { .. }
        | Payload::RecordExpiry { .. }
        | Payload::CatalogSync { .. } => {}
    }
}

/// Refuse `payload` where a `.zone` file that it writes has a backslash right before a CRLF line
/// end, or ends in a backslash that escapes nothing. The file
/// need not be read by its zone: a file that no `$INCLUDE` reads yet is a new text too. The
/// refusal names the file and the line, under the config root `root`.
pub(super) fn refuse_escapes(payload: &Payload, root: &Path) -> Result<(), CommandError> {
    #[cfg(test)]
    if ESCAPES_UNCHECKED.with(std::cell::Cell::get) {
        return Ok(());
    }
    let mut written = Vec::new();
    written_zone_files(payload, &mut written);
    for (id, file, text) in written {
        zone::Zone::check_new_text(&id, &file, text).map_err(|error| {
            let path = root.join(crate::ZONES_DIR).join(id.as_str()).join(&file);
            CommandError::Invalid(settings::zones::refused(&path, &error).from_its_file())
        })?;
    }
    Ok(())
}

/// [`refuse_escapes`] of each payload of `files`: the files that the operator wrote for a thaw,
/// before its bump rewrites `records.zone`.
pub(super) fn refuse_escapes_of(files: &[Payload], root: &Path) -> Result<(), CommandError> {
    files
        .iter()
        .try_for_each(|payload| refuse_escapes(payload, root))
}

impl ConfigManager {
    /// Refuse a backslash right before a CRLF line end, or at the very end, of a `.zone` file that
    /// `payload` makes its zone read for the first time, such as through a new `$INCLUDE` line.
    /// `checked` is the
    /// set that the command makes, and `parent` the record of the running generation.
    ///
    /// Only a zone whose `.zone` files the payload writes can read a new file, and the files that
    /// the payload writes passed [`refuse_escapes`]. A file that it does not write has the bytes of
    /// the running generation, and its escapes come from those bytes alone. So the file is old
    /// where the reading of the zone in the running generation warns of an escape for it, and new
    /// otherwise: where that zone is not there, does not read, or no record of the running
    /// generation does. That reading is made once for each zone, the first time a warning needs it,
    /// and logs nothing: a zone of 64 files that end so would read and log 63 times otherwise.
    pub(super) fn check_newly_read(
        &self,
        payload: &Payload,
        checked: &settings::Unserved,
        parent: Option<&ConfigGeneration>,
    ) -> Result<(), CommandError> {
        #[cfg(test)]
        if ESCAPES_UNCHECKED.with(std::cell::Cell::get) {
            return Ok(());
        }
        let mut written = Vec::new();
        written_zone_files(payload, &mut written);
        let written: BTreeSet<(zone::ZoneId, String)> = written
            .into_iter()
            .map(|(id, file, _)| (id, file))
            .collect();
        let root = &self.roots.config.path;
        for zone in checked.zones.iter() {
            let id = zone.id();
            if zone.origin() != zone::Origin::Operator
                || !written.iter().any(|(written, _)| written == id)
            {
                continue;
            }
            let mut before: Option<BTreeSet<String>> = None;
            for warning in zone.warnings() {
                let (file, line, problem) = match warning {
                    zone::ZoneWarning::EscapedCrlf { file, line, .. } => {
                        (file, line, zone::Problem::EscapedLineEnd)
                    }
                    zone::ZoneWarning::DanglingEscape { file, line, .. } => {
                        (file, line, zone::Problem::DanglingEscape)
                    }
                    _ => continue,
                };
                if written.contains(&(id.clone(), file.clone())) {
                    continue;
                }
                let before = before.get_or_insert_with(|| self.escapes_before(parent, id));
                if before.contains(file) {
                    continue;
                }
                let error = zone::ZoneError::Line {
                    id: id.clone(),
                    file: file.clone(),
                    line: *line,
                    problem,
                };
                let path = root.join(crate::ZONES_DIR).join(id.as_str()).join(file);
                return Err(CommandError::Invalid(
                    settings::zones::refused(&path, &error).from_its_file(),
                ));
            }
        }
        Ok(())
    }

    /// The files of zone `id` that the reading of the running generation `parent` warns of an
    /// escape for, a backslash right before a CRLF line end or at the very end, so that the
    /// generation read them. None where the zone is
    /// not there, does not read, or no record of the generation does.
    fn escapes_before(
        &self,
        parent: Option<&ConfigGeneration>,
        id: &zone::ZoneId,
    ) -> BTreeSet<String> {
        #[cfg(test)]
        PARENT_READS.with(|reads| reads.set(reads.get() + 1));
        let root = &self.roots.config.path;
        let Some(files) = parent.and_then(|parent| self.zone_files_in(parent, id).ok()) else {
            return BTreeSet::new();
        };
        let Ok(parts) = settings::zones::parts_in_set(root, &files, id) else {
            return BTreeSet::new();
        };
        let Ok(before) = settings::zones::one_quietly(root, id, &parts) else {
            return BTreeSet::new();
        };
        before
            .warnings()
            .iter()
            .filter_map(|warning| match warning {
                zone::ZoneWarning::EscapedCrlf { file, .. }
                | zone::ZoneWarning::DanglingEscape { file, .. } => Some(file.clone()),
                _ => None,
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
