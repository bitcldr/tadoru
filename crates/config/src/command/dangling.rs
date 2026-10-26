//! The refusal of a backslash at the very end of a new text of a zone file (ADR-173,
//! `09-authoritative-zones/04-zone-files.md`).
//!
//! Every build before this one dropped such a backslash with no word, so a file that runs can hold
//! one. The reader of a zone takes it with a warning, and the start, a rollback, a restore and the
//! recovery of a staged generation read through that reader. A command that brings a new text
//! meets the check here instead: each `.zone` file that it writes, read by its zone or not yet, by
//! a lexical pass over its last line that an earlier error does not stop
//! ([`refuse_dangling_text`]).
//!
//! A `.zone` file that the command does not write and that the running generation already reads
//! keeps its warning, and blocks no edit of another file.

use std::path::Path;

use super::{CommandError, Payload};
use crate::zones::{Part, Placement};

/// Each `.zone` file of a zone that `payload` writes, with the zone, the name of the file in the
/// zone's directory, and its new text: a `ReplaceFile` or a `CreateFile`, alone, in a batch, or in
/// the files of a thaw. A path that is not a file of a zone is the refusal of the check of the set.
fn written_zone_files<'a>(payload: &'a Payload, out: &mut Vec<(zone::ZoneId, String, &'a str)>) {
    match payload {
        Payload::ReplaceFile { path, content } | Payload::CreateFile { path, content } => {
            let file = match crate::zones::placement_of(path) {
                Ok(Placement::Part(id, Part::Records)) => (id, crate::zones::RECORDS.to_owned()),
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
        // None of these writes the text of a file of a zone that it brings. A rollback and an
        // adoption put back text that a generation or a start already held, and a checkpoint
        // writes the zone as the server serves it. Every variant is named, so a new one meets this
        // `match`.
        Payload::DeleteFile { .. }
        | Payload::Set { .. }
        | Payload::Unset { .. }
        | Payload::Rollback { .. }
        | Payload::Checkpoint { .. }
        | Payload::Adopt
        | Payload::ZoneUpdate { .. }
        | Payload::AcmeRecord(_)
        | Payload::RecordChange(_) => {}
    }
}

/// Refuse `payload` where a `.zone` file that it writes ends in a backslash that escapes nothing
/// (ADR-173 point 3). The file need not be read by its zone: a file that no `$INCLUDE` reads yet is
/// a new text too. The refusal names the file and the line, under the config root `root`.
pub(super) fn refuse_dangling_text(payload: &Payload, root: &Path) -> Result<(), CommandError> {
    let mut written = Vec::new();
    written_zone_files(payload, &mut written);
    for (id, file, text) in written {
        zone::Zone::check_new_text(&id, &file, text).map_err(|error| {
            let path = root.join(crate::zones::DIR).join(id.as_str()).join(&file);
            CommandError::Invalid(crate::zones::refused(&path, &error))
        })?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
