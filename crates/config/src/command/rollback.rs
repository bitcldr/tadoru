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
//! its id, with a warning. The next start judges each zone against the witness. The start cannot move
//! the serial of a zone that the revision lists as unmarked, so the serve gate of the generation
//! judges that one with the server stopped too (`witness/offline.rs`).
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
use tadoru_core::Revision;

use dns_proto::Serial;

use super::ConfigManager;
use super::witness::{Unmovable, unmoved_why};
use crate::generation::{ConfigGeneration, FileSet};
use settings::zones::Rewritten;

/// What a rollback says of the serial of one zone, once its generation is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SerialNote {
    /// The serial moved from `from` to `to`. The answer of the command holds it, and no log line.
    Moved {
        zone: zone::ZoneId,
        from: Serial,
        to: Serial,
    },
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
    /// Write the note to the log, as a warning. A move is no warning.
    pub(super) fn log(&self) {
        match self {
            Self::Moved { .. } => {}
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
    /// by its scheme, at the time `now`, what to say of the serials, and, where the process holds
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
        let record = self
            .recorded_generation(Revision::new(running))
            .ok()
            .flatten();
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
                    if text.is_ok() {
                        notes.push(SerialNote::Moved {
                            zone: id.clone(),
                            from: restored,
                            to: next,
                        });
                    }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
