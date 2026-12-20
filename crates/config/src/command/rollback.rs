//! The serial of each zone that a rollback puts back.
//!
//! A rollback puts back the files of an older revision, and with them the serial of each zone in
//! that revision. A secondary that took a later serial keeps the zone it has, because the serial it
//! sees is not ahead of its own (RFC 1982). So the rollback moves the serial of each zone that it
//! puts back behind a serial that the zone serves now: by the scheme of the zone in the revision
//! put back, to the serial after the served one that is ahead of the others. Only the SOA line of
//! `records.zone` changes, as for `thaw --serial-bump`. Where that text cannot take the serial in
//! place, the file is the export of the zone, with a warning: the canonical fallback. That is a
//! text that an `$INCLUDE` line splits, and a text that ends in a backslash that escapes nothing,
//! which the export writes without it, with the same records.
//!
//! The served serials are those that a secondary can hold now: the serial of the zone in the live
//! snapshot, whatever revision it serves, a stopped zone with the SOA of its files; the serial of
//! the files of the running revision, read zone by zone and each file as the record of the revision
//! holds it; and the serial after the last whole transaction of the journal of the zone, where the
//! record of the running revision marks that journal. A rollback is the way out of a revision that
//! does not read, so a serial never refuses one: what does not read gives no serial, and where
//! nothing reads, the serial put back stays.
//!
//! Where the process holds no serial witness, as a command of the command line with the server
//! stopped, some cases need what nothing here holds, and the serial put back stays: a zone that the
//! running revision does not hold, such as one deleted since, and a zone whose apex changed under
//! its id, with a warning. The next start judges each zone against the witness.
//!
//! Where the process holds the witness, the rollback counts from the row of the apex that it puts
//! back. The served serials are then those of that apex, whatever the id of the zone that serves it
//! now, and the row is one of them. Where the row is ahead of each, or equal, it speaks for every
//! serial that the apex served: the serial put back stays, and the serve gate of the generation
//! moves it past the row, once. Where a served serial is ahead of the row, such as the SOA of the
//! files of a zone that a stop holds, the rollback counts past them all. An update writes its
//! serial into the row, so an update of a zone deleted since, of any id, counts through the row.
//! The journal that such a zone kept names its id alone, not which zone of that id wrote it, so it
//! does not count.

use std::collections::BTreeSet;
use std::path::Path;

use dns_proto::Serial;

use super::ConfigManager;
use super::witness::{Unmovable, unmoved_why};
use crate::generation::{ConfigGeneration, FileSet};
use settings::zones::Rewritten;

/// What a rollback logs of the serial of one zone, once its generation is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SerialNote {
    /// The serial moved to `serial`, and `records.zone` is the export of the zone, because its
    /// text cannot take the serial in place: an `$INCLUDE` line splits it, or it ends in a
    /// backslash that escapes nothing. The layout of the file is not kept.
    Whole { zone: zone::ZoneId, serial: Serial },
    /// The apex of the zone changed under its id since the revision put back, so nothing holds the
    /// serial that the apex put back served. The serial `serial` stays.
    OtherApex { zone: zone::ZoneId, serial: Serial },
    /// No serial is ahead of every one of `served` by RFC 1982, so the serial `serial` stays.
    NoOrder {
        zone: zone::ZoneId,
        serial: Serial,
        served: Vec<Serial>,
    },
    /// Neither the text of `records.zone` nor the export of the zone takes the serial `next`, or
    /// the text with it does not fit the bounds of one file and of the set, so the serial `serial`
    /// stays.
    Unwritten {
        zone: zone::ZoneId,
        serial: Serial,
        next: Serial,
    },
}

impl SerialNote {
    /// Write the note to the log, as a warning.
    pub(super) fn log(&self) {
        match self {
            Self::Whole { zone, serial } => tracing::warn!(
                zone = %zone,
                serial = serial.value(),
                "the rollback moved the serial of the zone and wrote its records.zone whole, \
                 because its text cannot take the new serial in place, as where an $INCLUDE line \
                 splits it or where it ends in a backslash that escapes nothing, so the layout of \
                 the file was not kept"
            ),
            Self::OtherApex { zone, serial } => tracing::warn!(
                zone = %zone,
                serial = serial.value(),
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
                serial = serial.value(),
                ?served,
                "the rollback puts the zone back at its serial: no serial is ahead of every \
                 serial that the zone serves by RFC 1982, so a secondary can keep the zone it has"
            ),
            Self::Unwritten { zone, serial, next } => tracing::warn!(
                zone = %zone,
                serial = serial.value(),
                next = next.value(),
                "the rollback puts the zone back at its serial: the new serial cannot be written \
                 into its records.zone, so a secondary can keep the zone it has. Raise the serial \
                 in the SOA record"
            ),
        }
    }
}

impl ConfigManager {
    /// `files`, the file set of the revision that a rollback puts back over the running revision
    /// `current`, with the serial of each zone moved forward from the serials that it serves now,
    /// by its scheme, at the time `now`, what to log of the serials, and, where the process holds
    /// the serial witness, each zone that the rollback stops with the reason, because no serial
    /// can be chosen or its text cannot take it.
    pub(super) fn rollback_serials(
        &self,
        mut files: FileSet,
        current: Option<u64>,
        now: i64,
    ) -> (FileSet, Vec<SerialNote>, Vec<(zone::ZoneId, String)>) {
        let root = &self.roots.config.path;
        // A set whose `server.toml` does not read is the check of the set's to refuse.
        let (Some(running), Some(defaults)) = (current, scheme_of(root, &files)) else {
            return (files, Vec::new(), Vec::new());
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
            .filter_map(|path| match settings::zones::placement_of(path) {
                Ok(settings::zones::Placement::Part(id, _)) => Some(id),
                _ => None,
            })
            .collect();
        let mut notes = Vec::new();
        let mut stops = Vec::new();
        let mut moved = Vec::new();
        let mut bounds = Bounds::of(&files);
        // The apex of each zone of the running revision, read once where the process holds the
        // witness.
        let mut running_apexes: Option<Vec<(zone::ZoneId, dns_proto::Name<'static>)>> = None;
        for id in ids {
            // A zone that does not read, and a stub, are the check of the set's to refuse.
            let Ok(parts) = settings::zones::parts_in_set(root, &files, &id) else {
                continue;
            };
            let Ok(target) = settings::zones::one(root, &id, &parts) else {
                continue;
            };
            // A secondary with no copy holds no serial to put back.
            let Some(restored) = target.held_soa().map(|soa| soa.serial) else {
                continue;
            };
            let scheme = target.overrides().serial().unwrap_or(defaults);
            // With the serial witness, the rollback counts from the row of the apex that it puts
            // back, and from what every zone serves at that apex now, whatever its id. With none,
            // from what this zone serves now.
            let row = self.witness_row_serials(target.apex());
            let witnessed = row.is_some();
            let (serials, decided) = match row {
                Some(row) => {
                    let running = running_apexes.get_or_insert_with(|| {
                        record
                            .as_ref()
                            .map(|record| self.running_apexes(record))
                            .unwrap_or_default()
                    });
                    let at_apex = AtApex::of(
                        self,
                        record.as_ref(),
                        snapshot.as_ref().map(|snapshot| &snapshot.zones),
                        running,
                        target.apex(),
                    );
                    let serials = at_apex.serials();
                    let same = || {
                        at_apex
                            .records_at(restored)
                            .is_some_and(|zone| settings::zones::same_records(&target, zone))
                    };
                    let next = |last: Serial| next_inside(scheme.next(last, at), last, row);
                    let decided =
                        step_with_row(restored, &serials, row.map(|(_, last)| last), same, next);
                    (serials, decided)
                }
                None => {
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
                            snapshot.zones.iter().find(|zone| {
                                zone.id() == &id && zone.origin() == zone::Origin::Operator
                            })
                        }),
                        files: record
                            .as_ref()
                            .and_then(|record| self.running_zone(record, &id)),
                        apex,
                        head,
                    };
                    if !served.at(target.apex()) {
                        notes.push(SerialNote::OtherApex {
                            zone: id,
                            serial: restored,
                        });
                        continue;
                    }
                    let serials = served.serials();
                    let same = || {
                        served
                            .records()
                            .is_some_and(|zone| settings::zones::same_records(&target, zone))
                    };
                    let decided = step(restored, &serials, same, |last| scheme.next(last, at));
                    (serials, decided)
                }
            };
            match decided {
                Step::Keep => {}
                // With the witness, a rollback that cannot choose a serial stops its zone, which a
                // restart lifts: the start judges the zone against the row alone. With none, it
                // warns, as a rollback did before the witness.
                Step::NoOrder if witnessed => stops.push((
                    id.clone(),
                    no_order_reason(&id, target.apex(), restored, &serials),
                )),
                Step::NoOrder => notes.push(SerialNote::NoOrder {
                    zone: id,
                    serial: restored,
                    served: serials,
                }),
                Step::Move(next) => {
                    let text = moved_text(root, &id, &parts, next)
                        .ok_or(Unmovable::InPlace)
                        .and_then(|moved| {
                            let (Rewritten::Kept(text) | Rewritten::Whole(text)) = &moved;
                            bounds.take(&records_of(&id), text, &files)?;
                            Ok(moved)
                        });
                    match text {
                        Ok(Rewritten::Kept(text)) => moved.push((id, text)),
                        Ok(Rewritten::Whole(text)) => {
                            notes.push(SerialNote::Whole {
                                zone: id.clone(),
                                serial: next,
                            });
                            moved.push((id, text));
                        }
                        Err(why) if witnessed => stops.push((
                            id.clone(),
                            unwritten_reason(&id, target.apex(), restored, why, next),
                        )),
                        Err(_) => notes.push(SerialNote::Unwritten {
                            zone: id,
                            serial: restored,
                            next,
                        }),
                    }
                }
            }
        }
        for (id, text) in moved {
            let path = records_of(&id);
            let scope = super::scope_of(&path);
            files.insert(path, (text.into_bytes(), scope));
        }
        (files, notes, stops)
    }

    /// Zone `id` at the files of the running revision that `record` holds, each file read as the
    /// record holds it, or `None` where the revision does not hold the zone or its files do not
    /// read. One zone at a time, so a damaged file of the revision hides no other zone.
    fn running_zone(&self, record: &ConfigGeneration, id: &zone::ZoneId) -> Option<zone::Zone> {
        let root = &self.roots.config.path;
        let files = self.zone_files_in(record, id).ok()?;
        let parts = settings::zones::parts_in_set(root, &files, id).ok()?;
        parts.meta.as_ref()?;
        settings::zones::one(root, id, &parts).ok()
    }

    /// The apex in the `zone.toml` of zone `id` in the running revision that `record` holds, read
    /// alone against the record, so a damaged `records.zone` still gives it. `None` where the
    /// revision does not hold the zone.
    fn running_apex(&self, record: &ConfigGeneration, id: &zone::ZoneId) -> Option<Apex> {
        let meta = Path::new(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::META);
        let entry = record.manifest.iter().find(|entry| entry.path == meta)?;
        let directory = self.generations.directory(record.revision);
        let read = super::read_recorded(&directory, entry)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|text| toml::from_str::<settings::raw::Zone>(&text).ok())
            .and_then(|raw| settings::zones::validate_meta(&raw, &meta).ok());
        Some(read.map_or(Apex::Unread, |meta| Apex::Read(meta.apex().clone())))
    }

    /// The apex of each zone of the running revision that `record` holds, from its `zone.toml`
    /// alone, read against the record. A zone whose `zone.toml` does not read has no known apex.
    fn running_apexes(
        &self,
        record: &ConfigGeneration,
    ) -> Vec<(zone::ZoneId, dns_proto::Name<'static>)> {
        record
            .manifest
            .iter()
            .filter_map(|entry| match settings::zones::placement_of(&entry.path) {
                Ok(settings::zones::Placement::Part(id, _))
                    if entry.path.file_name()
                        == Some(std::ffi::OsStr::new(settings::zones::META)) =>
                {
                    Some(id)
                }
                _ => None,
            })
            .filter_map(|id| match self.running_apex(record, &id) {
                Some(Apex::Read(apex)) => Some((id, apex)),
                _ => None,
            })
            .collect()
    }

    /// The serial after the last whole transaction of the journal of zone `id`, where `record`,
    /// the record of the running revision, marks that journal. A journal that it does not mark,
    /// such as the kept journal of a zone made again, or one that a cut or a remake replaced since,
    /// holds no serial of the zone that runs. The journal is read up to its first frame that does
    /// not read, so a torn or damaged end hides no whole transaction before it.
    fn marked_head(&self, record: &ConfigGeneration, id: &zone::ZoneId) -> Option<Serial> {
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == id.as_str())
            .filter(|_| !record.unmarked.iter().any(|listed| listed == id.as_str()))?;
        // Held, so a link, a named pipe or a socket at the place gives no head, and nothing there
        // makes the rollback wait.
        let bytes = zone_store::journal::held::read(&self.roots.state.path, id).ok()??;
        let reading = zone::journal::outline(&bytes).ok()?;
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
    head: Option<Serial>,
}

impl Served<'_> {
    /// Each serial that a secondary can hold now.
    fn serials(&self) -> Vec<Serial> {
        self.live
            .into_iter()
            .chain(self.files.as_ref())
            .filter_map(|zone| zone.held_soa().map(|soa| soa.serial))
            .chain(self.head)
            .collect()
    }

    /// Whether the live zone, the zone at the files and the `zone.toml` of the running revision,
    /// where they read, are at `apex`. The journal that the running revision marks is the journal
    /// of its zone, so it has that apex, and it counts only where that apex reads.
    fn at(&self, apex: &dns_proto::Name<'_>) -> bool {
        let meta = match &self.apex {
            Some(Apex::Read(name)) => Some(name),
            _ => None,
        };
        self.live
            .into_iter()
            .chain(self.files.as_ref())
            .map(zone::Zone::apex)
            .chain(meta)
            .all(|one| one == apex)
    }

    /// The records that the zone serves now: those of the live snapshot where it answers, and else
    /// those of its files where no transaction of its journal moved past them. A stopped zone holds
    /// no record, and nor does a zone with no copy. The second is a guard: [`Served::serials`]
    /// already drops a zone with no copy, so no rollback asks for its records today.
    fn records(&self) -> Option<&zone::Zone> {
        match self.live.filter(|zone| zone.stopped().is_none()) {
            Some(zone) => Some(zone),
            None => self.files.as_ref().filter(|zone| {
                zone.held_soa()
                    .is_some_and(|soa| self.head.is_none_or(|head| head == soa.serial))
            }),
        }
    }
}

/// What every zone serves now at one apex, whatever its id: each zone of the live snapshot at the
/// apex, a stopped one with the SOA of its files, and each zone of the running revision whose
/// `zone.toml` names the apex, at its files, with the serial after the last whole transaction of
/// its marked journal. A rollback that puts an apex back counts past each of them.
struct AtApex<'a> {
    live: Vec<&'a zone::Zone>,
    /// The zone at the files of the running revision, where they read, and the serial of its
    /// marked journal.
    running: Vec<(Option<zone::Zone>, Option<Serial>)>,
}

impl<'a> AtApex<'a> {
    fn of(
        manager: &ConfigManager,
        record: Option<&ConfigGeneration>,
        live: Option<&'a std::sync::Arc<zone::Zones>>,
        running: &[(zone::ZoneId, dns_proto::Name<'static>)],
        apex: &dns_proto::Name<'_>,
    ) -> Self {
        let live = live
            .map(|zones| {
                zones
                    .iter()
                    .filter(|zone| zone.origin() == zone::Origin::Operator && zone.apex() == apex)
                    .collect()
            })
            .unwrap_or_default();
        let running = record
            .map(|record| {
                running
                    .iter()
                    .filter(|(_, at)| at == apex)
                    .map(|(id, _)| {
                        let files = manager
                            .running_zone(record, id)
                            .filter(|zone| zone.apex() == apex);
                        (files, manager.marked_head(record, id))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self { live, running }
    }

    /// Each serial that a secondary of the apex can hold now.
    fn serials(&self) -> Vec<Serial> {
        self.live
            .iter()
            .filter_map(|zone| zone.held_soa().map(|soa| soa.serial))
            .chain(self.running.iter().flat_map(|(files, head)| {
                files
                    .as_ref()
                    .and_then(|zone| zone.held_soa().map(|soa| soa.serial))
                    .into_iter()
                    .chain(*head)
            }))
            .collect()
    }

    /// The records that the apex serves now at `serial`: a live zone that answers at it, and else
    /// a zone at its files at it, where no transaction of its journal moved past them.
    fn records_at(&self, serial: Serial) -> Option<&zone::Zone> {
        self.live
            .iter()
            .copied()
            .find(|zone| {
                zone.stopped().is_none() && zone.held_soa().is_some_and(|soa| soa.serial == serial)
            })
            .or_else(|| {
                self.running.iter().find_map(|(files, head)| {
                    files.as_ref().filter(|zone| {
                        zone.held_soa().is_some_and(|soa| soa.serial == serial)
                            && head.is_none_or(|head| head == serial)
                    })
                })
            })
    }
}

/// The apex in the `zone.toml` of a zone of the running revision.
enum Apex {
    Read(dns_proto::Name<'static>),
    /// The file does not read against its record, or holds no apex that reads.
    Unread,
}

/// The path of the `records.zone` of zone `id` in a file set.
fn records_of(id: &zone::ZoneId) -> std::path::PathBuf {
    Path::new(crate::ZONES_DIR)
        .join(id.as_str())
        .join(settings::zones::RECORDS)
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
    /// counted so far. Where it does, the set counts it. Where it does not, the bound that it
    /// passes.
    fn take(&mut self, path: &Path, text: &str, files: &FileSet) -> Result<(), Unmovable> {
        let length = |bytes: usize| u64::try_from(bytes).unwrap_or(u64::MAX);
        let old = files.get(path).map_or(0, |(bytes, _)| length(bytes.len()));
        let (file, set) = (settings::max_bytes_of(path), super::MAX_TOTAL_BYTES);
        #[cfg(test)]
        let (file, set) = LOWERED.with(std::cell::Cell::get).unwrap_or((file, set));
        let total = self
            .total
            .saturating_sub(old)
            .saturating_add(length(text.len()));
        if length(text.len()) > file {
            return Err(Unmovable::File(file));
        }
        if total > set {
            return Err(Unmovable::Set(set));
        }
        self.total = total;
        Ok(())
    }
}

/// What a rollback does with the serial of one zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The serial put back stays.
    Keep,
    /// The serial moves to this one.
    Move(Serial),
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
    restored: Serial,
    served: &[Serial],
    same: impl FnOnce() -> bool,
    next: impl FnOnce(Serial) -> Serial,
) -> Step {
    if served.iter().all(|&one| restored.is_ahead_of(one)) {
        return Step::Keep;
    }
    let ahead_of_the_others = |one: Serial| {
        served
            .iter()
            .all(|&other| other == one || one.is_ahead_of(other))
    };
    let Some(&last) = served.iter().find(|&&one| ahead_of_the_others(one)) else {
        return Step::NoOrder;
    };
    if restored == last && same() {
        return Step::Keep;
    }
    let serial = next(last);
    match served.iter().all(|&one| serial.is_ahead_of(one)) {
        true => Step::Move(serial),
        false => Step::NoOrder,
    }
}

/// What a restart does for a zone that a rollback stops, for the way out of each stop.
const RESTART: &str = "A restart lifts the stop: its start judges the zone against the serial \
                       witness alone, and moves its serial past it";

/// The reason of the stop of zone `id` at `apex`, put back at serial `restored`, where no serial is
/// ahead of each of `served`, the serials that the apex served or holds now, row included.
fn no_order_reason(
    id: &zone::ZoneId,
    apex: &dns_proto::Name<'_>,
    restored: Serial,
    served: &[Serial],
) -> String {
    format!(
        "{}: the rollback puts zone {id} back at serial {restored}, and no serial is ahead of \
         every serial that {apex} served or holds now ({served:?}) by RFC 1982, so the zone \
         serves nothing. {RESTART}",
        super::witness::STOP_WAITS
    )
}

/// The reason of the stop of zone `id` at `apex`, put back at serial `restored`, whose text cannot
/// take the serial `next`, for `why`.
fn unwritten_reason(
    id: &zone::ZoneId,
    apex: &dns_proto::Name<'_>,
    restored: Serial,
    why: Unmovable,
    next: Serial,
) -> String {
    format!(
        "{}: the rollback puts zone {id} back at serial {restored}, behind a serial that {apex} \
         served or holds now, and {}, then restart the server. {RESTART}",
        super::witness::STOP_WAITS,
        unmoved_why(why, next)
    )
}

/// [`step`] where the serial witness holds the row `row`, the last serial of the apex put back,
/// beside the serials `served` that the apex serves now. Where the row is ahead of each, or equal,
/// it speaks for every serial that the apex served: the serial put back stays, and the serve gate
/// of the generation judges it against the row, and moves it once. Else the row is one
/// more served serial, and the step counts past them all.
fn step_with_row(
    restored: Serial,
    served: &[Serial],
    row: Option<Serial>,
    same: impl FnOnce() -> bool,
    next: impl FnOnce(Serial) -> Serial,
) -> Step {
    if let Some(last) = row
        && served
            .iter()
            .all(|&one| one == last || last.is_ahead_of(one))
    {
        return Step::Keep;
    }
    let mut all = served.to_vec();
    all.extend(row);
    step(restored, &all, same, next)
}

/// The serial `next` after `last` by the scheme, held to the bound from the first serial of `row`
/// as the judgment holds a move: `last` plus 1 where `next` passes the bound and `last` plus 1
/// does not, as where the clock of `unixtime` or `date` jumps.
fn next_inside(next: Serial, last: Serial, row: Option<(Serial, Serial)>) -> Serial {
    match row {
        Some((first, _))
            if !zone::is_inside_bound(next, first)
                && zone::is_inside_bound(last.plus(1), first) =>
        {
            last.plus(1)
        }
        _ => next,
    }
}

/// The serial scheme of `[zones]` in the `server.toml` of `files`, or `None` where it does not
/// read. `root` is only what a refusal names. A generation of the history, with the routes of its
/// forwarders left to the check of its set: no route changes a serial scheme.
fn scheme_of(root: &Path, files: &FileSet) -> Option<zone::SerialScheme> {
    let (bytes, _) = files.get(Path::new(settings::server::FILE))?;
    let raw: settings::raw::Server = toml::from_str(std::str::from_utf8(bytes).ok()?).ok()?;
    settings::server::Server::validate_deferred(
        raw,
        &root.join(settings::server::FILE),
        settings::cross_file::Judged::History,
    )
    .ok()
    .map(|server| server.zone_defaults().serial())
}

/// The `records.zone` of zone `id`, whose files are `parts`, with its serial moved to `serial`: the
/// text with only the serial changed ([`super::zone_files::thaw::serial_moved`]), and else the export of the
/// zone with the serial moved, where it reads back as the zone. The second is the canonical
/// fallback, for a text that an `$INCLUDE` line splits or that ends in a backslash that escapes
/// nothing. `None` where neither is.
pub(super) fn moved_text(
    root: &Path,
    id: &zone::ZoneId,
    parts: &settings::zones::Parts<'_>,
    serial: Serial,
) -> Option<Rewritten> {
    let (read, document) = settings::zones::document_of(root, id, parts).ok()?;
    match super::zone_files::thaw::serial_moved(&read, &document, serial) {
        Ok(text) => text.map(Rewritten::Kept),
        Err(zone::Rewrite::Canonical) => {
            let mut whole = parts.clone();
            whole.records = Some(read.export().into());
            let (exported, document) = settings::zones::document_of(root, id, &whole).ok()?;
            if !settings::zones::same_records(&exported, &read) {
                return None;
            }
            let text =
                super::zone_files::thaw::serial_moved(&exported, &document, serial).ok()??;
            whole.records = Some(text.as_str().into());
            settings::zones::one(root, id, &whole)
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

    use dns_proto::Serial;

    use super::super::tests::{id, manager};
    use super::super::{Command, Payload};
    use super::{SerialNote, Step, next_inside, step, step_with_row};
    use settings::live::Live;

    /// The records of `static-test` at serial `serial`, with `extra` lines after them.
    fn records_at(serial: u32, extra: &str) -> String {
        format!(
            "$TTL 300\n\
             @  IN SOA ns.static.test. admin.static.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.static.test.\n\
             ns IN A   192.0.2.1\n{extra}"
        )
    }

    /// The serial scheme of a generation is read beside a named forwarder, whose route is the
    /// set's to judge. Break: read the
    /// `server.toml` with `Server::validate`, whose direct routes refuse the named entry.
    #[test]
    fn the_scheme_reads_beside_a_named_forwarder() {
        for forwarders in ["", "forwarders = [\"tls://dns.example\"]\n"] {
            let text = format!("{forwarders}[zones]\nserial = \"date\"\n");
            let mut files = crate::generation::FileSet::new();
            files.insert(
                PathBuf::from("server.toml"),
                (text.into_bytes(), crate::generation::Scope::Shared),
            );
            assert_eq!(
                super::scheme_of(Path::new("/c"), &files),
                Some(zone::SerialScheme::Date),
                "{forwarders}"
            );
        }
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

    /// A zone made a secondary and rolled back to its primary at 3000000000, with no row of the
    /// witness, keeps 3000000000 and gives no note: the secondary holds no copy, so it serves no
    /// serial that the rollback must move past. Break: the serials that the zone serves now read
    /// from the SOA of each, which takes the stand-in 0 of the secondary, ahead of 3000000000.
    #[test]
    fn a_rollback_from_a_secondary_keeps_the_serial_of_its_files() {
        let (_dir, manager) = manager();
        let file = |name: &str, content: String| Payload::CreateFile {
            path: zone_file(name),
            content,
        };
        let made = submit(
            &manager,
            "made",
            Payload::Batch(vec![
                file("zone.toml", META.into()),
                file("records.zone", records_at(3_000_000_000, OLD)),
            ]),
            200,
        );
        let secondary = Payload::Batch(vec![
            Payload::ReplaceFile {
                path: zone_file("zone.toml"),
                content: String::from(
                    "name = \"static.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
                ),
            },
            Payload::DeleteFile {
                path: zone_file("records.zone"),
            },
        ]);
        submit(&manager, "secondary", secondary, 210);
        assert_eq!(notes_of(&manager, made, 300), []);
        assert_eq!(rolled_back(&manager, made), records_at(3_000_000_000, OLD));
    }

    /// A rollback to a revision where the zone is a secondary with no copy, over its primary at
    /// 500, gives no note and writes it no `records.zone`: the secondary holds no serial to put
    /// back. Break: the skip of a target with no SOA of its own taken out, which judges its
    /// stand-in 0 behind 500 and notes a serial that it cannot write.
    #[test]
    fn a_rollback_to_a_secondary_notes_no_serial() {
        let (_dir, manager) = manager();
        let made = submit(
            &manager,
            "made",
            Payload::CreateFile {
                path: zone_file("zone.toml"),
                content: String::from(
                    "name = \"static.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
                ),
            },
            200,
        );
        let primary = Payload::Batch(vec![
            Payload::ReplaceFile {
                path: zone_file("zone.toml"),
                content: META.into(),
            },
            Payload::CreateFile {
                path: zone_file("records.zone"),
                content: records_at(500, OLD),
            },
        ]);
        submit(&manager, "primary", primary, 210);
        assert_eq!(notes_of(&manager, made, 300), []);
        let back = submit(&manager, "back", Payload::Rollback { to: made }, 300);
        let files = manager.files_of(back).unwrap();
        assert!(!files.contains_key(&zone_file("records.zone")));
    }

    /// The notes of a rollback of `manager` to `to` at the time `now`, as it would make them.
    fn notes_of(manager: &super::ConfigManager, to: u64, now: i64) -> Vec<SerialNote> {
        let current = manager.generations.current().unwrap();
        let files = manager.files_of(to).unwrap();
        manager.rollback_serials(files, current, now).1
    }

    /// A rollback of `manager` to `to` at 300, and the `records.zone` that it writes.
    fn rolled_back(manager: &super::ConfigManager, to: u64) -> String {
        let back = submit(manager, "back", Payload::Rollback { to }, 300);
        file_of(manager, back, "records.zone")
    }

    /// A rollback to files at serial 7 of a zone that serves 500 moves the serial to the one after
    /// 500 by the scheme of the zone, and keeps the rest of the text byte for byte, though a file
    /// of the running revision is damaged: the files of the zone are read one by one against the
    /// record. Review of the record route found the serial going back, and review found the files
    /// of the running revision read with no check.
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
            Arc::new(settings::zones::check(&manager.roots.config.path, unserved.zones).unwrap());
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
    /// boot adopted, is taken. Where its serial moves, the text cannot take the serial in place, so
    /// the rollback writes the export of the zone: the backslash goes, the records stay, and the
    /// note of the rollback says why without naming `$INCLUDE` alone.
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
                serial: dns_proto::Serial::new(501)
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
    /// boot adopted, is taken. Where its serial moves, the text takes the serial in place and the
    /// backslash is written as `\013`, so the comment, the layout and the records stay, with the CR
    /// in the word, and the zone warns no more. No note says that it was written whole.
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
    /// serial moved, and a warning. At the served serial with the same records, it is written as it
    /// is. Review found such a rollback refused, though a rollback is the way out of a bad
    /// revision.
    #[test]
    fn a_rollback_of_a_split_zone_writes_it_whole() {
        let (_dir, manager) = manager();
        let (made, _) = two_revisions(&manager, META, (7, SPLIT), (500, SPLIT));
        let zone = zone::ZoneId::new("static-test").unwrap();
        assert_eq!(
            notes_of(&manager, made, 300),
            [SerialNote::Whole {
                zone: zone.clone(),
                serial: dns_proto::Serial::new(501)
            }]
        );
        // An export past the bound of one file is not written, and the serial stays. Review found
        // the export of a zone that its includes split taking the set past its bounds.
        let current = manager.generations.current().unwrap();
        let (moved, ..) = manager.rollback_serials(manager.files_of(made).unwrap(), current, 300);
        let export = u64::try_from(moved[&zone_file("records.zone")].0.len()).unwrap();
        super::LOWERED.with(|lowered| lowered.set(Some((export - 1, u64::MAX))));
        let notes = notes_of(&manager, made, 300);
        super::LOWERED.with(|lowered| lowered.set(None));
        let unwritten = SerialNote::Unwritten {
            zone,
            serial: dns_proto::Serial::new(7),
            next: dns_proto::Serial::new(501),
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
            [SerialNote::OtherApex {
                zone,
                serial: dns_proto::Serial::new(7)
            }]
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
            [SerialNote::OtherApex {
                zone,
                serial: dns_proto::Serial::new(7)
            }]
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
        let zones = settings::zones::check(&manager.roots.config.path, unserved.zones).unwrap();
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
        use crate::command::journal::updates::tests::{add, command, serving};
        let (dir, manager, _live) = serving();
        let made = manager.generations.current().unwrap().unwrap();
        for n in 0..3 {
            let update = command(&format!("u{n}"), add(&format!("h{n}"), 1));
            manager.zones().submit_update(update, 200 + n).unwrap();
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
            (1, dns_proto::Serial::new(4)),
            "the serial after the last whole frame"
        );
        drop(manager);
        let manager = super::ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
        manager.recover(310).unwrap();
        (dir, manager, made, at_files, head.value())
    }

    /// The head that a rollback reads of a journal, read held: a pipe, a link or a socket at the
    /// journal gives no head, as a journal that does not read, and the read does not wait on the
    /// pipe. The control: the journal back in its place gives its head.
    /// Break run: `marked_head` reads the journal by its path, and the pipe waits past the
    /// deadline.
    #[test]
    fn a_rollback_reads_no_head_from_a_journal_place_that_is_not_read() {
        use crate::command::journal::updates::tests::held_reads::{
            PLACES, put_at, within_deadline,
        };
        let (dir, manager, _, _, head) = three_updates();
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        let path = crate::command::journal::updates::tests::journal(&dir);
        let bytes = std::fs::read(&path).unwrap();
        let mut held = Some((manager, record));
        let mut read = || {
            let (manager, record) = held.take().unwrap();
            let (back, read) = within_deadline("the read of a rollback", move || {
                let read = manager.marked_head(&record, &example());
                ((manager, record), read.map(Serial::value))
            });
            held = Some(back);
            read
        };
        for place in PLACES {
            let _socket = put_at(&path, place, &bytes);
            assert_eq!(read(), None, "{place:?}");
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(read(), Some(head));
    }

    fn example() -> zone::ZoneId {
        zone::ZoneId::new("example-test").unwrap()
    }

    /// The serial of `example-test` in `files`.
    fn example_serial(manager: &super::ConfigManager, files: &crate::generation::FileSet) -> u32 {
        let root = &manager.roots.config.path;
        let parts = settings::zones::parts_in_set(root, files, &example()).unwrap();
        let zone = settings::zones::one(root, &example(), &parts).unwrap();
        zone.soa().serial.value()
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
        use crate::command::journal::updates::tests::journal;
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
            serial: dns_proto::Serial::new(7),
            next: dns_proto::Serial::new(501),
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
        let logged = crate::testing::logged(|| {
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
        let increment = |serial: Serial| serial.plus(1);
        assert_eq!(step(Serial::new(7), &[], || false, increment), Step::Keep);
        assert_eq!(
            step(Serial::new(7), &[Serial::new(500)], || false, increment),
            Step::Move(Serial::new(501))
        );
        assert_eq!(
            step(Serial::new(500), &[Serial::new(500)], || true, increment),
            Step::Keep
        );
        assert_eq!(
            step(Serial::new(500), &[Serial::new(500)], || false, increment),
            Step::Move(Serial::new(501))
        );
        assert_eq!(
            step(
                Serial::new(u32::MAX),
                &[Serial::new(0)],
                || false,
                increment
            ),
            Step::Move(Serial::new(1))
        );
        assert_eq!(
            step(
                Serial::new(5),
                &[Serial::new(500), Serial::new(520)],
                || false,
                increment
            ),
            Step::Move(Serial::new(521))
        );
        assert_eq!(
            step(
                Serial::new(5),
                &[Serial::new(0), Serial::new(1 << 31)],
                || false,
                increment
            ),
            Step::NoOrder
        );
        // The step from 2^31 - 1 lands at 2^31, which is no order with 0.
        let half = (1 << 31) - 1;
        assert_eq!(
            step(
                Serial::new(5),
                &[Serial::new(0), Serial::new(half)],
                || false,
                increment
            ),
            Step::NoOrder
        );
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
            let restored = Serial::new(draw());
            let served: Vec<Serial> = (0..round % 4).map(|_| Serial::new(draw())).collect();
            let same = round % 3 == 0;
            let jump = Serial::new(draw());
            let next = |last: Serial| match jump.value().is_multiple_of(2) && jump.is_ahead_of(last)
            {
                true => jump,
                false => last.plus(1),
            };
            let ahead_of_all = |serial: Serial| served.iter().all(|&one| serial.is_ahead_of(one));
            let last = served.iter().copied().find(|&one| {
                served
                    .iter()
                    .all(|&other| other == one || one.is_ahead_of(other))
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

    /// The step with the row of the serial witness, written by hand. A row ahead of every served
    /// serial, or equal, leaves the serial put back to the gate. A served serial ahead of the row
    /// is counted past, the row too. With no row, the step that a rollback took before the witness.
    /// The fall back of a move to the serial after the last one where the scheme passes the bound
    /// from F.
    #[test]
    fn a_step_with_the_row_counts_from_it() {
        let increment = |serial: Serial| serial.plus(1);
        assert_eq!(
            step_with_row(
                Serial::new(30),
                &[Serial::new(40), Serial::new(41)],
                Some(Serial::new(41)),
                || false,
                increment
            ),
            Step::Keep
        );
        assert_eq!(
            step_with_row(
                Serial::new(30),
                &[],
                Some(Serial::new(40)),
                || false,
                increment
            ),
            Step::Keep
        );
        assert_eq!(
            step_with_row(
                Serial::new(30),
                &[Serial::new(41)],
                Some(Serial::new(40)),
                || false,
                increment
            ),
            Step::Move(Serial::new(42))
        );
        assert_eq!(
            step_with_row(
                Serial::new(30),
                &[Serial::new(41)],
                None,
                || false,
                increment
            ),
            Step::Move(Serial::new(42))
        );
        assert_eq!(
            step_with_row(Serial::new(30), &[], None, || false, increment),
            Step::Keep
        );
        // A served serial 2^31 from the row: no order.
        assert_eq!(
            step_with_row(
                Serial::new(5),
                &[Serial::new(1000 + (1 << 31))],
                Some(Serial::new(1000)),
                || false,
                increment
            ),
            Step::NoOrder
        );
        // A served serial 2^31 - 1 ahead of the row: its next serial is no order with the row.
        assert_eq!(
            step_with_row(
                Serial::new(5),
                &[Serial::new(999 + (1 << 31))],
                Some(Serial::new(1000)),
                || false,
                increment
            ),
            Step::NoOrder
        );
        assert_eq!(
            next_inside(
                Serial::new(4_000_000_000),
                Serial::new(1000),
                Some((Serial::new(990), Serial::new(1000)))
            ),
            1001
        );
        assert_eq!(
            next_inside(
                Serial::new(1500),
                Serial::new(1000),
                Some((Serial::new(990), Serial::new(1000)))
            ),
            1500
        );
        assert_eq!(
            next_inside(Serial::new(4_000_000_000), Serial::new(1000), None),
            4_000_000_000
        );
    }

    /// Over a seeded sample: a serial that a step with the row moves to is ahead of each served
    /// serial and of the row, and a row ahead of or equal to each served serial keeps the serial
    /// put back for the gate.
    #[test]
    fn a_step_with_the_row_moves_ahead_of_it_and_of_every_served_serial() {
        let half = (1u32 << 31) - 1;
        let mut seed: u64 = 0x7a15_cafe_f00d_5eed;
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
        let mut moved = 0usize;
        for round in 0..200_000 {
            let restored = Serial::new(draw());
            let served: Vec<Serial> = (0..round % 4).map(|_| Serial::new(draw())).collect();
            let row = Serial::new(draw());
            let speaks = served.iter().all(|&one| one == row || row.is_ahead_of(one));
            match step_with_row(restored, &served, Some(row), || false, |last| last.plus(1)) {
                Step::Move(serial) => {
                    assert!(!speaks, "{restored} {served:?} {row}");
                    assert!(serial.is_ahead_of(row), "{restored} {served:?} {row}");
                    assert!(
                        served.iter().all(|&one| serial.is_ahead_of(one)),
                        "{restored} {served:?} {row}"
                    );
                    moved += 1;
                }
                Step::Keep if speaks => {}
                Step::Keep => assert!(
                    restored.is_ahead_of(row)
                        && served.iter().all(|&one| restored.is_ahead_of(one)),
                    "{restored} {served:?} {row}"
                ),
                Step::NoOrder => assert!(!speaks, "{restored} {served:?} {row}"),
            }
        }
        assert!(moved > 1_000, "{moved}");
    }
}
