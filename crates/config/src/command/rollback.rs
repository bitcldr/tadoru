//! The serial of each zone that a rollback puts back (`09-authoritative-zones/08-zone-defaults.md`).
//!
//! A rollback puts back the files of an older revision, and with them the serial of each zone in
//! that revision. A secondary that took a later serial keeps the zone it has, because the serial it
//! sees is not ahead of its own (RFC 1982). So the rollback moves the serial of each zone that it
//! puts back behind a serial that the zone serves now: by the scheme of the zone in the revision
//! put back, to the serial after the served one that is ahead of the others. Only the SOA line of
//! `records.zone` changes, as for `thaw --serial-bump`. Where that text cannot take the serial in
//! place, the file is the export of the zone, with a warning: the canonical fallback of
//! `05-dynamic-updates.md`. That is a text that an `$INCLUDE` line splits, and a text that ends in
//! a backslash that escapes nothing, which the export writes without it, with the same records
//! (ADR-173).
//!
//! The served serials are those that a secondary can hold now: the serial of the zone in the live
//! snapshot, whatever revision it serves, a stopped zone with the SOA of its files; the serial of
//! the files of the running revision, read zone by zone and each file as the record of the revision
//! holds it; and the serial after the last whole transaction of the journal of the zone, where the
//! record of the running revision marks that journal. A rollback is the way out of a revision that
//! does not read, so a serial never refuses one: what does not read gives no serial, and where
//! nothing reads, the serial put back stays.
//!
//! Where the process holds the serial witness (ADR-194 Decision 7, task 10 of
//! `12-zone-replication/01-serial-witness.md`), the serial of the row of the apex put back joins the
//! served serials. So a zone that the running revision does not hold, such as one deleted since,
//! and a zone whose journal a cut or a remake replaced, count from the row: case B closes. The four
//! cases that kept a serial with a warning stop the zone instead, until the process ends: no serial
//! ahead of every served one, a next serial that is not ahead of each, an apex that changed under
//! the id, and a text that cannot take the serial. The serve gate of the generation judges every
//! other zone against its row. A zone whose row stops it keeps that stop.
//!
//! Where the process holds no witness, as the command line with the server stopped, those cases
//! keep the serial put back, with a warning, and the next start judges each zone against its row.

use std::collections::BTreeSet;
use std::path::Path;

use super::ConfigManager;
use super::witness::{PutBackRow, STOP_WAITS, reason_word, restart_way_out};
use crate::generation::{ConfigGeneration, FileSet};
use crate::zones::Rewritten;

/// What a rollback logs of the serial of one zone, once its generation is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SerialNote {
    /// The serial moved to `serial`, and `records.zone` is the export of the zone, because its
    /// text cannot take the serial in place: an `$INCLUDE` line splits it, or it ends in a
    /// backslash that escapes nothing. The layout of the file is not kept.
    Whole { zone: zone::ZoneId, serial: u32 },
    /// The apex of the zone changed under its id since the revision put back, so nothing holds the
    /// serial that the apex put back served. The serial `serial` stays.
    OtherApex { zone: zone::ZoneId, serial: u32 },
    /// No serial is ahead of every one of `served` by RFC 1982, so the serial `serial` stays.
    NoOrder {
        zone: zone::ZoneId,
        serial: u32,
        served: Vec<u32>,
    },
    /// Neither the text of `records.zone` nor the export of the zone takes the serial `next`, or
    /// the text with it does not fit the bounds of one file and of the set, so the serial `serial`
    /// stays.
    Unwritten {
        zone: zone::ZoneId,
        serial: u32,
        next: u32,
    },
    /// The serial moved from `from` to `to` past the serial `witness` of the row of the apex, for
    /// the reason of the judgment of the zone put back against that row.
    PastRow {
        zone: zone::ZoneId,
        apex: String,
        from: u32,
        to: u32,
        witness: u32,
        reason: zone::MoveReason,
    },
}

/// What a rollback does with the serials of the zones that it puts back.
#[derive(Debug, Default)]
pub(super) struct PutBackSerials {
    /// What to log of the serials, once the generation is active.
    pub(super) notes: Vec<SerialNote>,
    /// Each zone that the rollback stops until the process ends, with the reason, where the
    /// process holds the witness. The serve gate does not judge these.
    pub(super) stops: Vec<(zone::ZoneId, String)>,
}

impl SerialNote {
    /// Write the note to the log, as a warning.
    pub(super) fn log(&self) {
        match self {
            Self::Whole { zone, serial } => tracing::warn!(
                zone = %zone,
                serial,
                "the rollback moved the serial of the zone and wrote its records.zone whole, \
                 because its text cannot take the new serial in place, as where an $INCLUDE line \
                 splits it or where it ends in a backslash that escapes nothing, so the layout of \
                 the file was not kept"
            ),
            Self::OtherApex { zone, serial } => tracing::warn!(
                zone = %zone,
                serial,
                "the rollback puts the zone back at its serial: its apex changed since, so \
                 nothing holds the serial that it served, and a secondary that holds a later one \
                 keeps the zone it has"
            ),
            Self::NoOrder {
                zone,
                serial,
                served,
            } => tracing::warn!(
                zone = %zone,
                serial,
                ?served,
                "the rollback puts the zone back at its serial: no serial is ahead of every \
                 serial that the zone serves by RFC 1982, so a secondary can keep the zone it has"
            ),
            Self::Unwritten { zone, serial, next } => tracing::warn!(
                zone = %zone,
                serial,
                next,
                "the rollback puts the zone back at its serial: the new serial cannot be written \
                 into its records.zone, so a secondary can keep the zone it has. Raise the serial \
                 in the SOA record"
            ),
            Self::PastRow {
                zone,
                apex,
                from,
                to,
                witness,
                reason,
            } => tracing::warn!(
                zone = %zone,
                apex = %apex,
                from,
                to,
                witness,
                reason = reason_word(*reason),
                "moved the serial of a zone past the serial it served"
            ),
        }
    }
}

impl ConfigManager {
    /// `files`, the file set of the revision that a rollback puts back over the running revision
    /// `current`, with the serial of each zone moved forward from the serials that it serves now,
    /// by its scheme, at the time `now`, and what to log and to stop of the serials.
    pub(super) fn rollback_serials(
        &self,
        mut files: FileSet,
        current: Option<u64>,
        now: i64,
    ) -> (FileSet, PutBackSerials) {
        let root = &self.roots.config.path;
        // A set whose `server.toml` does not read is the check of the set's to refuse.
        let (Some(running), Some(defaults)) = (current, scheme_of(root, &files)) else {
            return (files, PutBackSerials::default());
        };
        let record = self.recorded_generation(running).ok().flatten();
        let snapshot = self.live.as_ref().map(|live| live.snapshot());
        let at = std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(
                u64::try_from(now).unwrap_or(0),
            ))
            .unwrap_or(std::time::UNIX_EPOCH);
        let ids: BTreeSet<zone::ZoneId> = files
            .keys()
            .filter_map(|path| match crate::zones::placement_of(path) {
                Ok(crate::zones::Placement::Part(id, _)) => Some(id),
                _ => None,
            })
            .collect();
        let mut put_back = PutBackSerials::default();
        let mut moved = Vec::new();
        let mut bounds = Bounds::of(&files);
        for id in ids {
            // A zone that does not read, and a stub, are the check of the set's to refuse.
            let Ok(parts) = crate::zones::parts_in_set(root, &files, &id) else {
                continue;
            };
            let Ok(target) = crate::zones::one(root, &id, &parts) else {
                continue;
            };
            // The row of the apex put back. A zone whose row stops it keeps that stop, which the
            // gate does not judge past (WR-P08). Its text still moves past the serials that it
            // served, with the notes of phase 09, so the way out of the stop of its row never
            // serves the serial put back behind them (WR-A01).
            let (held, row) = match self.put_back_row(&target) {
                PutBackRow::Stopped | PutBackRow::Untracked => (false, None),
                PutBackRow::NoRow => (true, None),
                PutBackRow::Row(row) => (true, Some(row)),
            };
            let witness = row.as_ref().map(|row| row.serial);
            let mut stop = |case: String| {
                put_back.stops.push((
                    id.clone(),
                    format!(
                        "{STOP_WAITS}: {case}, so the zone serves nothing until the server \
                         restarts. {}",
                        restart_way_out(witness)
                    ),
                ));
            };
            let apex = record
                .as_ref()
                .and_then(|record| self.running_apex(record, &id));
            // A journal of a zone whose apex does not read is of no known zone.
            let head = match apex {
                Some(Apex::Unread) => None,
                _ => record
                    .as_ref()
                    .and_then(|record| self.marked_head(record, &id)),
            };
            let served = Served {
                live: snapshot.as_ref().and_then(|snapshot| {
                    snapshot
                        .zones
                        .iter()
                        .find(|zone| zone.id() == &id && zone.origin() == zone::Origin::Operator)
                }),
                files: record
                    .as_ref()
                    .and_then(|record| self.running_zone(record, &id)),
                apex,
                head,
                witness,
            };
            let (restored, serials) = (target.soa().serial, served.serials());
            if let Some(other) = served.other_apex(target.apex()) {
                match held {
                    true => stop(format!(
                        "the rollback puts zone {id} back at {}, and the running revision \
                         serves it at {other}, so the serials that it served there do not count \
                         for {}",
                        target.apex(),
                        target.apex()
                    )),
                    false => put_back.notes.push(SerialNote::OtherApex {
                        zone: id,
                        serial: restored,
                    }),
                }
                continue;
            }
            let scheme = target.overrides().serial().unwrap_or(defaults);
            // The serial put back stays at the served serial ahead of the others only with the
            // records served there. Where that serial is the one of the row, the digest of the
            // row says (R2.2.1 of the plan of task 10).
            let same = || match &row {
                Some(row) if row.serial == restored => {
                    row.digest == Some(target.digest().octets())
                        && row.digest_version == zone::ContentDigest::VERSION
                }
                _ => served
                    .records()
                    .is_some_and(|zone| crate::zones::same_records(&target, zone)),
            };
            // The serial after `last` by the scheme, where it lies inside the bound from the first
            // serial of the row, and else `last` plus 1, as a move past a row takes it
            // (`Witnessed::move_past`, WR-A02).
            let next = |last: u32| {
                let next = scheme.next(last, at);
                match &row {
                    Some(row) if !zone::is_inside_bound(next, row.first) => last.wrapping_add(1),
                    _ => next,
                }
            };
            match step(restored, &serials, same, next) {
                Step::Keep => {}
                Step::NoOrder => match held {
                    true => stop(format!(
                        "the rollback puts zone {id} back at serial {restored}, and no serial is \
                         ahead of every serial that it served ({}) by RFC 1982",
                        listed(&serials)
                    )),
                    false => put_back.notes.push(SerialNote::NoOrder {
                        zone: id,
                        serial: restored,
                        served: serials,
                    }),
                },
                Step::Move(next) => match moved_text(root, &id, &parts, next).filter(|moved| {
                    let (Rewritten::Kept(text) | Rewritten::Whole(text)) = moved;
                    bounds.take(&records_of(&id), text, &files)
                }) {
                    Some(text) => {
                        // The move crosses the row where the serial put back is not ahead of
                        // it, and the row is a good row of the apex here, so its reason is the
                        // order of the two serials (WR-C01).
                        if let Some(row) = &row
                            && !zone::is_ahead(restored, row.serial)
                        {
                            put_back.notes.push(SerialNote::PastRow {
                                zone: id.clone(),
                                apex: target.apex().to_string(),
                                from: restored,
                                to: next,
                                witness: row.serial,
                                reason: reason_past(restored, row),
                            });
                        }
                        let text = match text {
                            Rewritten::Kept(text) => text,
                            Rewritten::Whole(text) => {
                                put_back.notes.push(SerialNote::Whole {
                                    zone: id.clone(),
                                    serial: next,
                                });
                                text
                            }
                        };
                        moved.push((id, text));
                    }
                    None => match held {
                        true => stop(format!(
                            "the rollback cannot write serial {next} into the records.zone of \
                             zone {id}: neither its text nor the export of the zone takes it \
                             inside the bounds of one file and of the whole configuration"
                        )),
                        false => put_back.notes.push(SerialNote::Unwritten {
                            zone: id,
                            serial: restored,
                            next,
                        }),
                    },
                },
            }
        }
        for (id, text) in moved {
            let path = records_of(&id);
            let scope = super::scope_of(&path);
            files.insert(path, (text.into_bytes(), scope));
        }
        (files, put_back)
    }

    /// Zone `id` at the files of the running revision that `record` holds, each file read as the
    /// record holds it, or `None` where the revision does not hold the zone or its files do not
    /// read. One zone at a time, so a damaged file of the revision hides no other zone.
    fn running_zone(&self, record: &ConfigGeneration, id: &zone::ZoneId) -> Option<zone::Zone> {
        let root = &self.roots.config.path;
        let files = self.zone_files_in(record, id).ok()?;
        let parts = crate::zones::parts_in_set(root, &files, id).ok()?;
        parts.meta.as_ref()?;
        crate::zones::one(root, id, &parts).ok()
    }

    /// The apex in the `zone.toml` of zone `id` in the running revision that `record` holds, read
    /// alone against the record, so a damaged `records.zone` still gives it. `None` where the
    /// revision does not hold the zone.
    fn running_apex(&self, record: &ConfigGeneration, id: &zone::ZoneId) -> Option<Apex> {
        let meta = Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META);
        let entry = record.manifest.iter().find(|entry| entry.path == meta)?;
        let directory = self.generations.directory(record.revision);
        let read = super::read_recorded(&directory, entry)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|text| toml::from_str::<crate::raw::Zone>(&text).ok())
            .and_then(|raw| crate::zones::validate_meta(&raw, &meta).ok());
        Some(read.map_or(Apex::Unread, |meta| Apex::Read(meta.apex().clone())))
    }

    /// The serial after the last whole transaction of the journal of zone `id`, where `record`,
    /// the record of the running revision, marks that journal. A journal that it does not mark,
    /// such as the kept journal of a zone made again, or one that a cut or a remake replaced since,
    /// holds no serial of the zone that runs. The journal is read up to its first frame that does
    /// not read, so a torn or damaged end hides no whole transaction before it.
    fn marked_head(&self, record: &ConfigGeneration, id: &zone::ZoneId) -> Option<u32> {
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == id.as_str())
            .filter(|_| !record.unmarked.iter().any(|listed| listed == id.as_str()))?;
        let path = self
            .roots
            .state
            .path
            .join(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::journal::FILE);
        let reading = zone::journal::outline(&std::fs::read(path).ok()?).ok()?;
        if reading.header.zone != *id || reading.header.id.octets() != marks.head.journal {
            return None;
        }
        reading.frames.last().map(|frame| frame.serial_after)
    }
}

/// What the running revision serves of one zone, as far as it reads.
struct Served<'a> {
    /// The zone in the live snapshot, which answers now, or which a stop left with the SOA of its
    /// files.
    live: Option<&'a zone::Zone>,
    /// The zone at the files of the running revision.
    files: Option<zone::Zone>,
    /// The apex in the `zone.toml` of the running revision, where it holds the zone.
    apex: Option<Apex>,
    /// The serial after the last whole transaction of the journal that the running revision marks.
    head: Option<u32>,
    /// The serial of the row of the apex put back, where the process holds the witness.
    witness: Option<u32>,
}

impl Served<'_> {
    /// Each serial that a secondary can hold now.
    fn serials(&self) -> Vec<u32> {
        self.live
            .into_iter()
            .chain(self.files.as_ref())
            .map(|zone| zone.soa().serial)
            .chain(self.head)
            .chain(self.witness)
            .collect()
    }

    /// The first apex of the live zone, the zone at the files and the `zone.toml` of the running
    /// revision, where they read, that is not `apex`, or `None` where they are all at `apex`. The
    /// journal that the running revision marks is the journal of its zone, so it has that apex,
    /// and it counts only where that apex reads. The row of the apex put back is keyed by that
    /// apex, so it never counts here.
    fn other_apex(&self, apex: &dns_proto::Name<'_>) -> Option<String> {
        let meta = match &self.apex {
            Some(Apex::Read(name)) => Some(name),
            _ => None,
        };
        self.live
            .into_iter()
            .chain(self.files.as_ref())
            .map(zone::Zone::apex)
            .chain(meta)
            .find(|one| *one != apex)
            .map(ToString::to_string)
    }

    /// The records that the zone serves now: those of the live snapshot where it answers, and else
    /// those of its files where no transaction of its journal moved past them. A stopped zone holds
    /// no record.
    fn records(&self) -> Option<&zone::Zone> {
        match self.live.filter(|zone| zone.stopped().is_none()) {
            Some(zone) => Some(zone),
            None => self
                .files
                .as_ref()
                .filter(|zone| self.head.is_none_or(|head| head == zone.soa().serial)),
        }
    }
}

/// The apex in the `zone.toml` of a zone of the running revision.
enum Apex {
    Read(dns_proto::Name<'static>),
    /// The file does not read against its record, or holds no apex that reads.
    Unread,
}

/// Why the serial `restored` moves past the good row `row` of its apex, where it is not ahead of
/// it: the reasons of `Witnessed::judge`, whatever room the row has left. At the serial of the row
/// the records differ, or the row holds an older version of the digest, since the same digest
/// keeps the serial.
fn reason_past(restored: u32, row: &state::WitnessRow) -> zone::MoveReason {
    if restored == row.serial {
        match row.digest.is_some() && row.digest_version != zone::ContentDigest::VERSION {
            true => zone::MoveReason::DigestVersion,
            false => zone::MoveReason::SameSerialOtherRecords,
        }
    } else if zone::is_ahead(row.serial, restored) {
        zone::MoveReason::Behind
    } else {
        zone::MoveReason::Undefined
    }
}

/// The serials `served`, for the text of a stop.
fn listed(served: &[u32]) -> String {
    served
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The path of the `records.zone` of zone `id` in a file set.
fn records_of(id: &zone::ZoneId) -> std::path::PathBuf {
    Path::new(crate::zones::DIR)
        .join(id.as_str())
        .join(crate::zones::RECORDS)
}

#[cfg(test)]
thread_local! {
    /// The bounds of one file and of the set on this thread, where a test lowers them.
    pub(in crate::command) static LOWERED: std::cell::Cell<Option<(u64, u64)>> = const { std::cell::Cell::new(None) };
}

/// The size of a file set as a rollback moves serials in it, held to the bounds that the check of
/// a set holds it to (`super::set_within_bounds`), so a moved serial never makes the set refused.
struct Bounds {
    total: u64,
}

impl Bounds {
    fn of(files: &FileSet) -> Self {
        let total = files
            .values()
            .map(|(bytes, _)| u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .fold(0, u64::saturating_add);
        Self { total }
    }

    /// Whether `text` in place of the file at `path` of `files` fits one file and the set, as
    /// counted so far. Where it does, the set counts it.
    fn take(&mut self, path: &Path, text: &str, files: &FileSet) -> bool {
        let length = |bytes: usize| u64::try_from(bytes).unwrap_or(u64::MAX);
        let old = files.get(path).map_or(0, |(bytes, _)| length(bytes.len()));
        let (file, set) = (crate::max_bytes_of(path), super::MAX_TOTAL_BYTES);
        #[cfg(test)]
        let (file, set) = LOWERED.with(std::cell::Cell::get).unwrap_or((file, set));
        let total = self
            .total
            .saturating_sub(old)
            .saturating_add(length(text.len()));
        let fits = length(text.len()) <= file && total <= set;
        if fits {
            self.total = total;
        }
        fits
    }
}

/// What a rollback does with the serial of one zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The serial put back stays.
    Keep,
    /// The serial moves to this one.
    Move(u32),
    /// No serial is ahead of every served one.
    NoOrder,
}

/// The step for the serial `restored` that a rollback puts back, against the serials `served`
/// that a secondary can hold now. `same` says whether the records put back are the records served,
/// and `next` gives the serial after one by the scheme of the zone.
///
/// A serial ahead of every served one stays, and so does the served serial ahead of the others
/// where the records are the same. Otherwise the serial moves to the one after that served serial,
/// where the result is ahead of every served one. Where no served serial is ahead of the others, or
/// the result is not ahead of each, as a step to exactly 2^31 past the lowest, no serial is right
/// for every secondary, and nothing moves. RFC 1982 orders no two serials 2^31 apart.
fn step(
    restored: u32,
    served: &[u32],
    same: impl FnOnce() -> bool,
    next: impl FnOnce(u32) -> u32,
) -> Step {
    if served.iter().all(|&one| zone::is_ahead(restored, one)) {
        return Step::Keep;
    }
    let ahead_of_the_others = |one: u32| {
        served
            .iter()
            .all(|&other| other == one || zone::is_ahead(one, other))
    };
    let Some(&last) = served.iter().find(|&&one| ahead_of_the_others(one)) else {
        return Step::NoOrder;
    };
    if restored == last && same() {
        return Step::Keep;
    }
    let serial = next(last);
    match served.iter().all(|&one| zone::is_ahead(serial, one)) {
        true => Step::Move(serial),
        false => Step::NoOrder,
    }
}

/// The serial scheme of `[zones]` in the `server.toml` of `files`, or `None` where it does not
/// read. `root` is only what a refusal names.
fn scheme_of(root: &Path, files: &FileSet) -> Option<zone::SerialScheme> {
    let (bytes, _) = files.get(Path::new(crate::server::FILE))?;
    let raw: crate::raw::Server = toml::from_str(std::str::from_utf8(bytes).ok()?).ok()?;
    crate::server::Server::validate(raw, &root.join(crate::server::FILE))
        .ok()
        .map(|server| server.zone_defaults().serial())
}

/// The `records.zone` of zone `id`, whose files are `parts`, with its serial moved to `serial`:
/// the text with only the serial changed ([`super::thaw::serial_moved`]), and else the export of
/// the zone with the serial moved, where it reads back as the zone. The second is the canonical
/// fallback of `05-dynamic-updates.md`, for a text that an `$INCLUDE` line splits or that ends in a
/// backslash that escapes nothing. `None` where neither is.
pub(super) fn moved_text(
    root: &Path,
    id: &zone::ZoneId,
    parts: &crate::zones::Parts<'_>,
    serial: u32,
) -> Option<Rewritten> {
    let (read, document) = crate::zones::document_of(root, id, parts).ok()?;
    match super::thaw::serial_moved(&read, &document, serial) {
        Ok(text) => text.map(Rewritten::Kept),
        Err(zone::Rewrite::Canonical) => {
            let mut whole = parts.clone();
            whole.records = Some(read.export().into());
            let (exported, document) = crate::zones::document_of(root, id, &whole).ok()?;
            if !crate::zones::same_records(&exported, &read) {
                return None;
            }
            let text = super::thaw::serial_moved(&exported, &document, serial).ok()??;
            whole.records = Some(text.as_str().into());
            crate::zones::one(root, id, &whole)
                .ok()
                .filter(|zone| zone.soa().serial == serial)?;
            Some(Rewritten::Whole(text))
        }
    }
}

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use super::super::tests::{id, manager};
    use super::super::{Command, Payload};
    use super::{SerialNote, Step, step};
    use crate::live::Live;

    /// The records of `static-test` at serial `serial`, with `extra` lines after them.
    fn records_at(serial: u32, extra: &str) -> String {
        format!(
            "$TTL 300\n\
             @  IN SOA ns.static.test. admin.static.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.static.test.\n\
             ns IN A   192.0.2.1\n{extra}"
        )
    }

    fn zone_file(name: &str) -> PathBuf {
        PathBuf::from(format!("zones/static-test/{name}"))
    }

    fn submit(manager: &super::ConfigManager, name: &str, payload: Payload, now: i64) -> u64 {
        manager
            .submit(
                Command {
                    id: id(name),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload,
                },
                now,
            )
            .unwrap()
            .revision
    }

    const OLD: &str = "; kept by hand\nold IN A 192.0.2.7\n";
    const NEW: &str = "; kept by hand\nold IN A 192.0.2.7\nnew IN A 192.0.2.8\n";
    const SPLIT: &str = "$INCLUDE hosts.zone\n";
    const META: &str = "name = \"static.test\"\nkind = \"primary\"\nserial = \"increment\"\n";

    /// A zone with no update policy and `meta` for its `zone.toml`, at the serial `first` with
    /// `old` as revision `made`, then at `later` with `then`. An `$INCLUDE` line reads `hosts.zone`.
    /// Gives the two revisions.
    fn two_revisions(
        manager: &super::ConfigManager,
        meta: &str,
        (first, old): (u32, &str),
        (later, then): (u32, &str),
    ) -> (u64, u64) {
        let file = |name: &str, content: String| Payload::CreateFile {
            path: zone_file(name),
            content,
        };
        let made = submit(
            manager,
            "made",
            Payload::Batch(vec![
                file("zone.toml", meta.into()),
                file("records.zone", records_at(first, old)),
                file("hosts.zone", "host IN A 192.0.2.9\n".into()),
            ]),
            200,
        );
        let edited = Payload::ReplaceFile {
            path: zone_file("records.zone"),
            content: records_at(later, then),
        };
        (made, submit(manager, "edited", edited, 210))
    }

    /// The text of the file `name` of `static-test` in revision `revision`.
    fn file_of(manager: &super::ConfigManager, revision: u64, name: &str) -> String {
        String::from_utf8(
            manager.files_of(revision).unwrap()[&zone_file(name)]
                .0
                .clone(),
        )
        .unwrap()
    }

    /// The notes of a rollback of `manager` to `to` at the time `now`, as it would make them.
    fn notes_of(manager: &super::ConfigManager, to: u64, now: i64) -> Vec<SerialNote> {
        let current = manager.generations.current().unwrap();
        let files = manager.files_of(to).unwrap();
        manager.rollback_serials(files, current, now).1.notes
    }

    /// A rollback of `manager` to `to` at 300, and the `records.zone` that it writes.
    fn rolled_back(manager: &super::ConfigManager, to: u64) -> String {
        let back = submit(manager, "back", Payload::Rollback { to }, 300);
        file_of(manager, back, "records.zone")
    }

    /// A rollback to files at serial 7 of a zone that serves 500 moves the serial to the one after
    /// 500 by the scheme of the zone, and keeps the rest of the text byte for byte, though a file
    /// of the running revision is damaged: the files of the zone are read one by one against the
    /// record. Review of the record route found the serial going back (RC1-016), and review found
    /// the files of the running revision read with no check.
    #[test]
    fn a_rollback_moves_the_serial_forward_from_the_served_one() {
        let (_dir, manager) = manager();
        let (made, edited) = two_revisions(&manager, META, (7, OLD), (500, NEW));
        std::fs::write(
            manager.generations.directory(edited).join("server.toml"),
            "# not what was recorded\n",
        )
        .unwrap();
        assert_eq!(rolled_back(&manager, made), records_at(501, OLD));
    }

    /// The scheme of the zone gives the serial: under `date`, the date of the rollback, which is
    /// ahead of 500.
    #[test]
    fn a_rollback_moves_the_serial_by_the_scheme_of_the_zone() {
        let (_dir, manager) = manager();
        let meta = META.replace("increment", "date");
        let (made, _) = two_revisions(&manager, &meta, (7, OLD), (500, NEW));
        let at = 1_792_454_400; // 2026-10-20 00:00:00 UTC
        let back = submit(&manager, "back", Payload::Rollback { to: made }, at);
        assert_eq!(
            file_of(&manager, back, "records.zone"),
            records_at(2_026_102_000, OLD)
        );
    }

    /// A rollback to files whose serial is ahead of the served one keeps it as written.
    #[test]
    fn a_rollback_to_a_serial_ahead_keeps_it() {
        let (_dir, manager) = manager();
        let (made, _) = two_revisions(&manager, META, (7, OLD), (5, NEW));
        assert_eq!(rolled_back(&manager, made), records_at(7, OLD));
    }

    /// Serial 0 is a serial like any other: a zone that serves 0, after a wrap, and that a rollback
    /// puts back at 4294967295, which is behind 0, moves to 1. Review found 0 read as no serial.
    #[test]
    fn a_rollback_moves_past_a_served_serial_of_zero() {
        let (_dir, manager) = manager();
        let (made, _) = two_revisions(&manager, META, (u32::MAX, OLD), (0, NEW));
        assert_eq!(rolled_back(&manager, made), records_at(1, OLD));
    }

    /// The serial that the live snapshot serves counts, whatever revision it serves: a server that
    /// serves the zone at 520 under an older revision, as after a hook of a commit failed, while
    /// the files of the revision that runs say 500, goes past 520. Review found a snapshot of
    /// another revision passed over.
    #[test]
    fn a_rollback_moves_past_the_serial_that_the_server_serves() {
        let (_dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        let (made, at_520) = two_revisions(&manager, META, (7, OLD), (520, NEW));
        let at_500 = Payload::ReplaceFile {
            path: zone_file("records.zone"),
            content: records_at(500, OLD),
        };
        submit(&manager, "at-500", at_500, 220);
        let unserved = manager.snapshot_of(at_520).unwrap();
        let mut snapshot = (*live.snapshot()).clone();
        snapshot.revision = at_520;
        snapshot.zones =
            Arc::new(crate::zones::check(&manager.roots.config.path, unserved.zones).unwrap());
        live.publish(snapshot);
        assert_eq!(rolled_back(&manager, made), records_at(521, OLD));
    }

    /// A zone that the running revision lists as unmarked gives no serial of its journal, as a
    /// journal that it does not mark gives none. A journal of a zone whose `zone.toml` does not
    /// read is of no known zone, and gives none either. Review found the list untested.
    #[cfg(debug_assertions)]
    #[test]
    fn a_journal_of_an_unmarked_or_unknown_zone_holds_no_serial() {
        let (_dir, manager, made, at_files, head) = three_updates();
        assert_eq!(serial_back(&manager, made), head.wrapping_add(1), "marked");
        let running = manager.generations.current().unwrap().unwrap();
        let mut record = manager.recorded_generation(running).unwrap().unwrap();
        record.unmarked.push(example().as_str().to_string());
        let unmarked = (record.to_bytes().unwrap(), i64::try_from(running).unwrap());
        let sql = "UPDATE commands SET generation = ?1 WHERE revision = ?2";
        manager
            .control
            .lock_for_tests()
            .execute(sql, unmarked)
            .unwrap();
        assert_eq!(serial_back(&manager, made), at_files, "unmarked");

        let (_dir, manager, made, at_files, _) = three_updates();
        let running = manager.generations.current().unwrap().unwrap();
        let directory = manager.generations.directory(running);
        for name in ["zone.toml", "records.zone"] {
            let path = directory.join("zones/example-test").join(name);
            std::fs::remove_file(&path).unwrap();
            std::fs::write(path, "not what was recorded\n").unwrap();
        }
        assert_eq!(serial_back(&manager, made), at_files, "no apex");
    }

    /// A rollback to the served serial with other records moves the serial, because a secondary
    /// that holds the served serial keeps its records. With the same records, the serial stays.
    /// Review found it kept with other records, with no warning.
    #[test]
    fn a_rollback_to_the_served_serial_moves_it_where_the_records_differ() {
        let (_dir, other) = manager();
        let (made, _) = two_revisions(&other, META, (7, OLD), (7, NEW));
        assert_eq!(rolled_back(&other, made), records_at(8, OLD));
        let (_dir, same) = manager();
        let comment = "; edited by hand\nold IN A 192.0.2.7\n";
        let (made, _) = two_revisions(&same, META, (7, OLD), (7, comment));
        assert_eq!(notes_of(&same, made, 300), []);
        assert_eq!(rolled_back(&same, made), records_at(7, OLD));
    }

    /// A rollback to a `records.zone` that ends in a backslash that escapes nothing, which a first
    /// boot adopted, is taken (ADR-173). Where its serial moves, the text cannot take the serial in
    /// place, so the rollback writes the export of the zone: the backslash goes, the records stay,
    /// and the note of the rollback says why without naming `$INCLUDE` alone (BSP-006).
    #[test]
    fn a_rollback_writes_a_text_that_ends_in_a_lone_backslash_whole() {
        let (_dir, manager) = manager();
        let root = manager.roots.config.path.join("zones/static-test");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("zone.toml"), META).unwrap();
        let ended = records_at(7, "note IN TXT a\\");
        std::fs::write(root.join("records.zone"), &ended).unwrap();
        assert_eq!(
            manager.adopt(100).unwrap(),
            Some(1),
            "a first boot takes it"
        );
        let edited = Payload::ReplaceFile {
            path: zone_file("records.zone"),
            content: records_at(500, "note IN TXT a\n"),
        };
        submit(&manager, "edited", edited, 210);
        let zone = zone::ZoneId::new("static-test").unwrap();
        assert_eq!(
            notes_of(&manager, 1, 300),
            [SerialNote::Whole {
                zone: zone.clone(),
                serial: 501
            }]
        );
        let back = submit(&manager, "back", Payload::Rollback { to: 1 }, 300);
        let written = file_of(&manager, back, "records.zone");
        assert_eq!(
            zone::Zone::check_new_text(&zone, "records.zone", &written),
            Ok(())
        );
        let (restored, before) = (
            manager.snapshot_of(back).unwrap(),
            manager.snapshot_of(1).unwrap(),
        );
        let (restored, before) = (
            restored.zones.iter().next().unwrap(),
            before.zones.iter().next().unwrap(),
        );
        assert_eq!(restored.soa().serial, 501);
        assert_eq!(restored.records(), before.records());
        assert!(restored.warnings().is_empty(), "{:?}", restored.warnings());
        assert!(!before.warnings().is_empty(), "the revision put back warns");
    }

    /// A rollback to a `records.zone` with a backslash right before a CRLF line end, which a first
    /// boot adopted, is taken (ADR-174). Where its serial moves, the text takes the serial in place
    /// and the backslash is written as `\013`, so the comment, the layout and the records stay, with
    /// the CR in the word, and the zone warns no more. No note says that it was written whole
    /// (review ECP-001).
    #[test]
    fn a_rollback_writes_a_backslash_before_a_crlf_line_end_as_a_decimal_escape() {
        let (_dir, manager) = manager();
        let root = manager.roots.config.path.join("zones/static-test");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("zone.toml"), META).unwrap();
        let escaped = records_at(7, "; kept by hand\nnote IN TXT a\\\r\n");
        std::fs::write(root.join("records.zone"), &escaped).unwrap();
        assert_eq!(
            manager.adopt(100).unwrap(),
            Some(1),
            "a first boot takes it"
        );
        let edited = Payload::ReplaceFile {
            path: zone_file("records.zone"),
            content: records_at(500, "; kept by hand\nnote IN TXT a\\013\n"),
        };
        submit(&manager, "edited", edited, 210);
        assert_eq!(notes_of(&manager, 1, 300), []);
        let back = submit(&manager, "back", Payload::Rollback { to: 1 }, 300);
        assert_eq!(
            file_of(&manager, back, "records.zone"),
            records_at(501, "; kept by hand\nnote IN TXT a\\013\r\n")
        );
        let (restored, before) = (
            manager.snapshot_of(back).unwrap(),
            manager.snapshot_of(1).unwrap(),
        );
        let (restored, before) = (
            restored.zones.iter().next().unwrap(),
            before.zones.iter().next().unwrap(),
        );
        assert_eq!(restored.soa().serial, 501);
        assert_eq!(restored.records(), before.records());
        assert!(restored.warnings().is_empty(), "{:?}", restored.warnings());
        assert!(!before.warnings().is_empty(), "the revision put back warns");
    }

    /// A zone whose `records.zone` an `$INCLUDE` line splits takes the export of the zone with the
    /// serial moved, and a warning, as `05-dynamic-updates.md` says. At the served serial with the
    /// same records, it is written as it is. Review found such a rollback refused, though a
    /// rollback is the way out of a bad revision.
    #[test]
    fn a_rollback_of_a_split_zone_writes_it_whole() {
        let (_dir, manager) = manager();
        let (made, _) = two_revisions(&manager, META, (7, SPLIT), (500, SPLIT));
        let zone = zone::ZoneId::new("static-test").unwrap();
        assert_eq!(
            notes_of(&manager, made, 300),
            [SerialNote::Whole {
                zone: zone.clone(),
                serial: 501
            }]
        );
        // An export past the bound of one file is not written, and the serial stays. Review found
        // the export of a zone that its includes split taking the set past its bounds.
        let current = manager.generations.current().unwrap();
        let (moved, _) = manager.rollback_serials(manager.files_of(made).unwrap(), current, 300);
        let export = u64::try_from(moved[&zone_file("records.zone")].0.len()).unwrap();
        super::LOWERED.with(|lowered| lowered.set(Some((export - 1, u64::MAX))));
        let notes = notes_of(&manager, made, 300);
        super::LOWERED.with(|lowered| lowered.set(None));
        let unwritten = SerialNote::Unwritten {
            zone,
            serial: 7,
            next: 501,
        };
        assert_eq!(notes, [unwritten]);
        let back = submit(&manager, "back", Payload::Rollback { to: made }, 300);
        assert!(!file_of(&manager, back, "records.zone").contains("$INCLUDE"));
        let (restored, before) = (
            manager.snapshot_of(back).unwrap(),
            manager.snapshot_of(made).unwrap(),
        );
        let (restored, before) = (
            restored.zones.iter().next().unwrap(),
            before.zones.iter().next().unwrap(),
        );
        assert_eq!(restored.soa().serial, 501);
        assert_eq!(restored.records(), before.records());

        let (_dir, same) = super::super::tests::manager();
        let comment = format!("; edited by hand\n{SPLIT}");
        let (made, _) = two_revisions(&same, META, (7, SPLIT), (7, &comment));
        assert_eq!(notes_of(&same, made, 300), []);
        assert_eq!(rolled_back(&same, made), records_at(7, SPLIT));
    }

    /// A zone whose apex changed under its id since the revision put back keeps its serial, with a
    /// warning: nothing holds what the old apex served. Review found the serial of the new apex
    /// compared with it.
    #[test]
    fn a_rollback_over_another_apex_keeps_the_serial() {
        let (_dir, manager) = manager();
        let (made, _) = two_revisions(&manager, META, (7, OLD), (5, NEW));
        let renamed = Payload::Batch(vec![
            Payload::ReplaceFile {
                path: zone_file("zone.toml"),
                content: META.replace("static.test", "other.test"),
            },
            Payload::ReplaceFile {
                path: zone_file("records.zone"),
                content: records_at(500, "").replace("static.test", "other.test"),
            },
        ]);
        submit(&manager, "renamed", renamed, 220);
        let zone = zone::ZoneId::new("static-test").unwrap();
        assert_eq!(
            notes_of(&manager, made, 300),
            [SerialNote::OtherApex { zone, serial: 7 }]
        );
        assert_eq!(rolled_back(&manager, made), records_at(7, OLD));
    }

    /// The apex comes from the `zone.toml` of the running revision on its own, so a damaged
    /// `records.zone` there still shows an apex that changed. Review found it read as the apex of
    /// the target.
    #[test]
    fn a_rollback_over_another_apex_with_damaged_records_keeps_the_serial() {
        let (_dir, manager) = manager();
        let (made, _) = two_revisions(&manager, META, (7, OLD), (5, NEW));
        let renamed = Payload::Batch(vec![
            Payload::ReplaceFile {
                path: zone_file("zone.toml"),
                content: META.replace("static.test", "other.test"),
            },
            Payload::ReplaceFile {
                path: zone_file("records.zone"),
                content: records_at(500, "").replace("static.test", "other.test"),
            },
        ]);
        let running = submit(&manager, "renamed", renamed, 220);
        let records = manager
            .generations
            .directory(running)
            .join(zone_file("records.zone"));
        // A new file, rather than new bytes in the file that a generation can share as a link.
        std::fs::remove_file(&records).unwrap();
        std::fs::write(records, "not what was recorded\n").unwrap();
        let zone = zone::ZoneId::new("static-test").unwrap();
        assert_eq!(
            notes_of(&manager, made, 300),
            [SerialNote::OtherApex { zone, serial: 7 }]
        );
    }

    /// A stopped zone keeps the SOA of its files, and its serial counts: a server that holds the
    /// zone stopped at 520, while the files of the revision that runs say 500, goes past 520.
    /// Review found a stopped zone read as no serial.
    #[test]
    fn a_rollback_moves_past_the_serial_of_a_stopped_zone() {
        let (_dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        let (made, at_520) = two_revisions(&manager, META, (7, OLD), (520, NEW));
        let at_500 = Payload::ReplaceFile {
            path: zone_file("records.zone"),
            content: records_at(500, OLD),
        };
        submit(&manager, "at-500", at_500, 220);
        let unserved = manager.snapshot_of(at_520).unwrap();
        let zones = crate::zones::check(&manager.roots.config.path, unserved.zones).unwrap();
        let stop = (zone::ZoneId::new("static-test").unwrap(), "stopped".into());
        let mut snapshot = (*live.snapshot()).clone();
        snapshot.revision = at_520;
        snapshot.zones = Arc::new(zones.with_stopped(&[stop]));
        live.publish(snapshot);
        assert_eq!(rolled_back(&manager, made), records_at(521, OLD));
    }

    /// A dynamic zone after three updates past its files, a revision after them, and a manager
    /// with no server, as after a stop. Gives the first revision, and the serials of the zone at
    /// its files, 1, and at the head of its journal, 4.
    fn three_updates() -> (tempfile::TempDir, super::ConfigManager, u64, u32, u32) {
        use super::super::updates::tests::{add, command, serving};
        let (dir, manager, _live) = serving();
        let made = manager.generations.current().unwrap().unwrap();
        for n in 0..3 {
            let update = command(&format!("u{n}"), add(&format!("h{n}"), 1));
            manager.submit_update(update, 200 + n).unwrap();
        }
        let note = Payload::CreateFile {
            path: PathBuf::from("notes/a.md"),
            content: "# a note\n".into(),
        };
        let running = submit(&manager, "note", note, 300);
        let at_files = example_serial(&manager, &manager.files_of(running).unwrap());
        let record = manager.recorded_generation(running).unwrap().unwrap();
        let head = manager.marked_head(&record, &example()).expect("a journal");
        // The files are at serial 1 and each update moves the serial by one, so the head is the
        // serial after the third update, and not the serial before it.
        assert_eq!(
            (at_files, head),
            (1, 4),
            "the serial after the last whole frame"
        );
        drop(manager);
        let manager = super::ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
        manager.recover(310).unwrap();
        (dir, manager, made, at_files, head)
    }

    fn example() -> zone::ZoneId {
        zone::ZoneId::new("example-test").unwrap()
    }

    /// The serial of `example-test` in `files`.
    fn example_serial(manager: &super::ConfigManager, files: &crate::generation::FileSet) -> u32 {
        let root = &manager.roots.config.path;
        let parts = crate::zones::parts_in_set(root, files, &example()).unwrap();
        let zone = crate::zones::one(root, &example(), &parts).unwrap();
        zone.soa().serial
    }

    /// The serial of `example-test` that a rollback of `manager` to `to` writes.
    fn serial_back(manager: &super::ConfigManager, to: u64) -> u32 {
        let current = manager.generations.current().unwrap();
        let files = manager.files_of(to).unwrap();
        example_serial(manager, &manager.rollback_serials(files, current, 400).0)
    }

    /// With no server, a dynamic zone is read at its files and at the head of its journal: after
    /// three updates past the files, a rollback to the files of the zone moves the serial past the
    /// head of the journal, not past the files alone.
    #[test]
    fn a_rollback_of_a_dynamic_zone_goes_past_the_head_of_its_journal() {
        let (_dir, manager, made, _, head) = three_updates();
        let back = submit(&manager, "back", Payload::Rollback { to: made }, 400);
        let restored = example_serial(&manager, &manager.files_of(back).unwrap());
        assert_eq!(restored, head.wrapping_add(1));
    }

    /// A torn end of the journal hides no whole transaction before it, and neither does a damaged
    /// file of the zone in the running revision: the serial goes past the last whole transaction.
    /// Review found a journal that does not end whole read as no serial.
    #[test]
    fn a_torn_journal_still_gives_its_last_whole_transaction() {
        use super::super::updates::tests::journal;
        let (dir, manager, made, _, head) = three_updates();
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        bytes.extend_from_slice(&[0, 0, 1]);
        std::fs::write(journal(&dir), bytes).unwrap();
        let running = manager.generations.current().unwrap().unwrap();
        let records = Path::new("zones/example-test/records.zone");
        let records = manager.generations.directory(running).join(records);
        // A new file, rather than new bytes in the file that a generation can share as a link.
        std::fs::remove_file(&records).unwrap();
        std::fs::write(records, "not what was recorded\n").unwrap();
        assert_eq!(serial_back(&manager, made), head.wrapping_add(1));
    }

    /// A journal that the running revision does not mark holds no serial of the zone that runs,
    /// such as the kept journal of a zone made again. The files alone count, and the files put
    /// back hold the same records at the same serial, so the serial stays. Review found any
    /// journal under the id counted.
    #[cfg(debug_assertions)]
    #[test]
    fn a_journal_that_the_running_revision_does_not_mark_holds_no_serial() {
        let (_dir, manager, made, at_files, head) = three_updates();
        let running = manager.generations.current().unwrap().unwrap();
        let mut record = manager.recorded_generation(running).unwrap().unwrap();
        for marks in &mut record.journals {
            marks.head.journal = [7; 16];
        }
        let record = (record.to_bytes().unwrap(), i64::try_from(running).unwrap());
        let sql = "UPDATE commands SET generation = ?1 WHERE revision = ?2";
        manager
            .control
            .lock_for_tests()
            .execute(sql, record)
            .unwrap();
        let restored = serial_back(&manager, made);
        assert_eq!(restored, at_files, "not past {head}");
    }

    /// A moved serial that would take a file past its bound, or the set past its bound, is not
    /// written: the serial stays, with a warning, so the rollback is not refused. Review found
    /// the bounds of the set not counted.
    #[test]
    fn a_rollback_keeps_a_serial_whose_text_does_not_fit() {
        let unwritten = |manager: &super::ConfigManager, made: u64, bounds: (u64, u64)| {
            super::LOWERED.with(|lowered| lowered.set(Some(bounds)));
            let notes = notes_of(manager, made, 300);
            super::LOWERED.with(|lowered| lowered.set(None));
            notes
        };
        let (_dir, manager) = manager();
        let (made, _) = two_revisions(&manager, META, (7, OLD), (500, NEW));
        let moved = u64::try_from(records_at(501, OLD).len()).unwrap();
        let total: u64 = manager
            .files_of(made)
            .unwrap()
            .values()
            .map(|(bytes, _)| bytes.len() as u64)
            .sum();
        let zone = zone::ZoneId::new("static-test").unwrap();
        let kept = [SerialNote::Unwritten {
            zone,
            serial: 7,
            next: 501,
        }];
        assert_eq!(unwritten(&manager, made, (moved - 1, u64::MAX)), kept);
        assert_eq!(unwritten(&manager, made, (u64::MAX, total)), kept);
        assert_eq!(unwritten(&manager, made, (moved, total + 2)), []);
    }

    /// A warning of a serial is in the log before the generation is active, so a crash after the
    /// flip, which the recovery finishes with no warning, keeps it. Review found it logged after.
    #[test]
    fn a_crash_after_the_flip_keeps_the_warning_of_a_serial() {
        let (_dir, manager) = manager();
        let (made, _) = two_revisions(&manager, META, (7, SPLIT), (500, SPLIT));
        let logged = crate::zones::tests::logged(|| {
            super::super::CRASH_BEFORE
                .with(|crash| crash.set(Some(super::super::CrashBefore::UnmovedWarning)));
            let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                submit(&manager, "back", Payload::Rollback { to: made }, 300)
            }));
            super::super::CRASH_BEFORE.with(|crash| crash.set(None));
            assert!(crashed.is_err());
        });
        assert!(logged.contains("wrote its records.zone whole"), "{logged}");
    }

    /// The step at the edges of the order of RFC 1982, and the rule of each step on the draws of a
    /// seeded generator: a serial that moves is ahead of every served serial, a serial that stays
    /// is ahead of each or the served one with the same records, and no order means that no
    /// served serial is ahead of the others or that the next one is not ahead of each.
    #[test]
    fn a_step_moves_ahead_of_every_served_serial() {
        let increment = |serial: u32| serial.wrapping_add(1);
        assert_eq!(step(7, &[], || false, increment), Step::Keep);
        assert_eq!(step(7, &[500], || false, increment), Step::Move(501));
        assert_eq!(step(500, &[500], || true, increment), Step::Keep);
        assert_eq!(step(500, &[500], || false, increment), Step::Move(501));
        assert_eq!(step(u32::MAX, &[0], || false, increment), Step::Move(1));
        assert_eq!(step(5, &[500, 520], || false, increment), Step::Move(521));
        assert_eq!(step(5, &[0, 1 << 31], || false, increment), Step::NoOrder);
        // The step from 2^31 - 1 lands at 2^31, which is no order with 0.
        let half = (1 << 31) - 1;
        assert_eq!(step(5, &[0, half], || false, increment), Step::NoOrder);
        let mut seed: u64 = 0x5eed_f00d_cafe_7a15;
        let mut draw = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let edges = [0, 1, half, 1 << 31, (1 << 31) + 1, u32::MAX];
            let low = u32::try_from(seed >> 32).unwrap();
            match seed % 4 {
                0 => edges[usize::try_from(low).unwrap() % edges.len()],
                1 => 500u32.wrapping_add(low % 64),
                _ => low,
            }
        };
        for round in 0..200_000 {
            let restored = draw();
            let served: Vec<u32> = (0..round % 4).map(|_| draw()).collect();
            let same = round % 3 == 0;
            let jump = draw();
            let next = |last: u32| match jump % 2 == 0 && zone::is_ahead(jump, last) {
                true => jump,
                false => last.wrapping_add(1),
            };
            let ahead_of_all = |serial: u32| served.iter().all(|&one| zone::is_ahead(serial, one));
            let last = served.iter().copied().find(|&one| {
                served
                    .iter()
                    .all(|&other| other == one || zone::is_ahead(one, other))
            });
            match step(restored, &served, || same, next) {
                Step::Move(serial) => {
                    assert!(ahead_of_all(serial), "{restored} {served:?} {serial}");
                    assert!(!ahead_of_all(restored), "{restored} {served:?}");
                }
                Step::Keep => assert!(
                    ahead_of_all(restored) || (same && last == Some(restored)),
                    "{restored} {served:?}"
                ),
                Step::NoOrder => assert!(
                    !ahead_of_all(restored) && last.is_none_or(|last| !ahead_of_all(next(last))),
                    "{restored} {served:?}"
                ),
            }
        }
    }
}
