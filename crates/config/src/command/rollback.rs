//! The serial of each zone that a rollback puts back (`09-authoritative-zones/08-zone-defaults.md`).
//!
//! A rollback puts back the files of an older revision, and with them the serial of each zone in
//! that revision. A secondary that took a later serial keeps the zone it has, because the serial it
//! sees is not ahead of its own (RFC 1982). So the rollback moves the serial of each zone that it
//! puts back behind a serial that the zone serves now: by the scheme of the zone in the revision
//! put back, to the serial after the served one that is ahead of the others. Only the SOA line of
//! `records.zone` changes, as for `thaw --serial-bump`.
//!
//! The served serials are those that a secondary can hold now: the serial of the zone in the live
//! snapshot, whatever revision it serves, and the serial of the files of the running revision,
//! read zone by zone and each file as the record of the revision holds it. A rollback is the way
//! out of a revision that does not read, so a serial never refuses one: what does not read gives no
//! serial, and where nothing reads, the serial put back stays.
//!
//! A zone that the running revision does not hold, such as one deleted since, keeps the serial put
//! back: nothing holds the serial that it served. That waits for a durable record of the last
//! serial that a zone served.

use std::collections::BTreeSet;
use std::path::Path;

use super::ConfigManager;
use crate::generation::{ConfigGeneration, FileSet};

/// What a rollback logs of the serial of one zone, once its generation is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SerialNote {
    /// No serial is ahead of every one of `served` by RFC 1982, so the serial `serial` stays.
    NoOrder {
        zone: zone::ZoneId,
        serial: u32,
        served: Vec<u32>,
    },
    /// The text of `records.zone` does not take the serial `next`, as where an `$INCLUDE` line
    /// splits it, or the text with it does not fit the bounds of one file and of the set, so the
    /// serial `serial` stays.
    Unwritten {
        zone: zone::ZoneId,
        serial: u32,
        next: u32,
    },
}

impl SerialNote {
    /// Write the note to the log, as a warning.
    pub(super) fn log(&self) {
        match self {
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
        }
    }
}

impl ConfigManager {
    /// `files`, the file set of the revision that a rollback puts back over the running revision
    /// `current`, with the serial of each zone moved forward from the serials that it serves now,
    /// by its scheme, at the time `now`, and what to log of the serials.
    pub(super) fn rollback_serials(
        &self,
        mut files: FileSet,
        current: Option<u64>,
        now: i64,
    ) -> (FileSet, Vec<SerialNote>) {
        let root = &self.roots.config.path;
        // A set whose `server.toml` does not read is the check of the set's to refuse.
        let (Some(running), Some(defaults)) = (current, scheme_of(root, &files)) else {
            return (files, Vec::new());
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
        let mut notes = Vec::new();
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
            let served = Served {
                live: snapshot.as_ref().and_then(|snapshot| {
                    snapshot.zones.iter().find(|zone| {
                        zone.id() == &id
                            && zone.origin() == zone::Origin::Operator
                            && zone.stopped().is_none()
                    })
                }),
                files: record
                    .as_ref()
                    .and_then(|record| self.running_zone(record, &id)),
            };
            let (restored, serials) = (target.soa().serial, served.serials());
            let scheme = target.overrides().serial().unwrap_or(defaults);
            let same = || {
                served
                    .records()
                    .is_some_and(|zone| crate::zones::same_records(&target, zone))
            };
            match step(restored, &serials, same, |last| scheme.next(last, at)) {
                Step::Keep => {}
                Step::NoOrder => notes.push(SerialNote::NoOrder {
                    zone: id,
                    serial: restored,
                    served: serials,
                }),
                Step::Move(next) => match moved_text(root, &id, &parts, next)
                    .filter(|text| bounds.take(&records_of(&id), text, &files))
                {
                    Some(text) => moved.push((id, text)),
                    None => notes.push(SerialNote::Unwritten {
                        zone: id,
                        serial: restored,
                        next,
                    }),
                },
            }
        }
        for (id, text) in moved {
            let path = records_of(&id);
            let scope = super::scope_of(&path);
            files.insert(path, (text.into_bytes(), scope));
        }
        (files, notes)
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
}

/// What the running revision serves of one zone, as far as it reads.
struct Served<'a> {
    /// The zone in the live snapshot, which answers now, where it is not stopped.
    live: Option<&'a zone::Zone>,
    /// The zone at the files of the running revision.
    files: Option<zone::Zone>,
}

impl Served<'_> {
    /// Each serial that a secondary can hold now.
    fn serials(&self) -> Vec<u32> {
        self.live
            .into_iter()
            .chain(self.files.as_ref())
            .map(|zone| zone.soa().serial)
            .collect()
    }

    /// The records that the zone serves now: those of the live snapshot, and else those of its
    /// files.
    fn records(&self) -> Option<&zone::Zone> {
        self.live.or(self.files.as_ref())
    }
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
    static LOWERED: std::cell::Cell<Option<(u64, u64)>> = const { std::cell::Cell::new(None) };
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

/// The `records.zone` of zone `id`, whose files are `parts`, with only its serial moved to
/// `serial` ([`super::thaw::serial_moved`]), or `None` where the text does not take it.
fn moved_text(
    root: &Path,
    id: &zone::ZoneId,
    parts: &crate::zones::Parts<'_>,
    serial: u32,
) -> Option<String> {
    let (read, document) = crate::zones::document_of(root, id, parts).ok()?;
    super::thaw::serial_moved(&read, &document, serial)
        .ok()
        .flatten()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;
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

    /// A rollback never refuses for a serial: a zone whose `records.zone` does not take the new
    /// serial, here because an `$INCLUDE` line splits it, keeps its serial, with a warning. Review
    /// found such a rollback refused, though a rollback is the way out of a bad revision.
    #[test]
    fn a_rollback_of_a_text_that_takes_no_serial_keeps_it() {
        let (_dir, manager) = manager();
        let (made, _) = two_revisions(&manager, META, (7, SPLIT), (500, SPLIT));
        let zone = zone::ZoneId::new("static-test").unwrap();
        assert_eq!(
            notes_of(&manager, made, 300),
            [SerialNote::Unwritten {
                zone,
                serial: 7,
                next: 501
            }]
        );
        assert_eq!(rolled_back(&manager, made), records_at(7, SPLIT));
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
        assert!(
            logged.contains("the new serial cannot be written"),
            "{logged}"
        );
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
