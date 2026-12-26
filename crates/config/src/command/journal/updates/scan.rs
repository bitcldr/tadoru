//! The scan of the zone directories for the commands that wait, from their journals.

use std::collections::HashSet;

use state::JournalPlace;
use zone::ZoneId;
use zone_store::journal::FILE;
use zone_store::journal::held::{self, Name};
use zone_store::journal::lost::FileReading;

use super::{Judge, Scan};

/// Where each wanted command stands in the journals of the zones, by the digest of its id. Every
/// whole transaction before a short last frame counts.
///
/// The directory of the zones and the one above it are synced once, and each journal and its
/// directory before it is read: a frame that the last run wrote and did not sync can be in the
/// cache and not on the disk, and the ledger must not record a place the disk does not hold.
/// Review found the scan trusting the cache. What could not be read is in `Scan::unread`, so the
/// commands that wait are not decided. Each journal opens through held directories, with no link
/// followed and only where it is a regular file, as the writer of the journal opens it: a zone
/// directory that is a link, and a link, a named pipe or a socket at the journal, leave the zone
/// unread, and nothing at the place makes the start wait.
///
/// `judge` gives the reason that the scan of a zone is incomplete, or none, from what its file
/// holds: missing, a header cut short, or a journal of the zone with no damage and its end. A
/// journal that is behind what the ledger knows is not a torn append, but a journal that lost a
/// transaction, and `judge` names it. Review found a short frame taken as torn whatever the ledger
/// held. `expected` names the zones whose directory is judged as a missing file where it is absent.
/// A link whose target is missing makes the scan incomplete, in place of the zones, a zone or a
/// journal, because the target can come back.
pub(in crate::command) fn journaled_commands(
    zones_dir: &std::path::Path,
    wanted: &HashSet<[u8; 16]>,
    judge: &Judge<'_>,
    expected: &std::collections::BTreeSet<String>,
) -> Scan {
    let mut scan = Scan::default();
    let unlisted = |scan: &mut Scan, path: &std::path::Path, error: &dyn std::fmt::Display| {
        tracing::error!(path = %path.display(), %error, "the zones cannot be read whole");
        scan.unlisted = true;
    };
    // A zone with no directory is judged as a missing file.
    let absent = |scan: &mut Scan, zone: &String| {
        if let Some(why) = judge(zone, FileReading::Missing, &[]) {
            tracing::error!(zone, %why, "the scan of a zone with no directory is incomplete");
            scan.unread.insert(zone.clone());
        }
    };
    // A name that is there, a link to nothing included.
    let present = |path: &std::path::Path| std::fs::symlink_metadata(path).is_ok();
    let entries = match std::fs::read_dir(zones_dir) {
        Ok(entries) => entries,
        // `present` follows every link above the last name, so a state root that is gone or is a
        // link to nothing reads here as no zones. Where it was gone before the marks were read, the
        // store of the generations, which is under the same state root, could not be read either,
        // and the marks are unknown.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !present(zones_dir) => {
            for zone in expected {
                absent(&mut scan, zone);
            }
            return scan;
        }
        Err(error) => {
            unlisted(&mut scan, zones_dir, &error);
            return scan;
        }
    };
    // Opened with no wait, so something that is no directory there does not hold the start.
    let synced = held::open_directory(zones_dir)
        .and_then(|directory| directory.sync_all())
        .and_then(|()| match zones_dir.parent() {
            Some(parent) => held::open_directory(parent)?.sync_all(),
            None => Ok(()),
        });
    if let Err(error) = synced {
        unlisted(&mut scan, zones_dir, &error);
        return scan;
    }
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                unlisted(&mut scan, zones_dir, &error);
                continue;
            }
        };
        let directory = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        // A zone is a directory, or a link to one. A file beside them, such as one an editor
        // left, is not one. But a name that is not a directory, in place of a zone that is
        // judged, and a link to nothing make a journal that does not read: the
        // directory can come back with the journal. An entry whose kind cannot be read can be
        // any zone.
        match std::fs::metadata(&directory) {
            Ok(kind) if kind.is_dir() => {}
            Ok(_) if !expected.contains(&name) => continue,
            Ok(_) => {
                tracing::error!(
                    zone = name,
                    "a name that is not a directory stands in place of a zone"
                );
                seen.insert(name.clone());
                scan.unread.insert(name);
                continue;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && (expected.contains(&name) || ZoneId::new(&name).is_ok()) =>
            {
                tracing::error!(zone = name, "a link to nothing stands in place of a zone");
                seen.insert(name.clone());
                scan.unread.insert(name);
                continue;
            }
            Err(error) => {
                unlisted(&mut scan, &directory, &error);
                continue;
            }
        }
        seen.insert(name.clone());
        let path = directory.join(FILE);
        let mut unread = |why: &dyn std::fmt::Display| {
            tracing::error!(path = %path.display(), %why, "a journal cannot be read at the start");
            scan.unread.insert(name.clone());
        };
        // A directory whose name is no zone id holds no journal that this server wrote: anything
        // at its journal leaves the scan incomplete, unopened.
        let Ok(id) = ZoneId::new(&name) else {
            match present(&path) {
                true => unread(&"the name of its directory is no zone id"),
                false => {
                    if let Some(why) = judge(&name, FileReading::Missing, &[]) {
                        unread(&why);
                    }
                }
            }
            continue;
        };
        let held = match held::reader(zones_dir, &id, Name::Journal) {
            Ok(Some(held)) => held,
            Ok(None) => {
                if let Some(why) = judge(&name, FileReading::Missing, &[]) {
                    unread(&why);
                }
                continue;
            }
            Err(error) => {
                unread(&format_args!("{error}. {}", error.way_out()));
                continue;
            }
        };
        let bytes = match held.sync().and_then(|()| held.take()) {
            Ok((_, bytes)) => bytes,
            Err(error) => {
                unread(&error);
                continue;
            }
        };
        let reading = match zone::journal::outline(&bytes) {
            Ok(reading) => reading,
            // A create syncs its header before any append, so a header cut short of a journal
            // that the ledger does not record in place holds no transaction. The judge says
            // whether it is damage instead.
            Err(zone::journal::HeaderError::Short) => {
                if let Some(why) = judge(&name, FileReading::HeaderCutShort, &[]) {
                    unread(&why);
                }
                continue;
            }
            Err(error) => {
                unread(&error);
                continue;
            }
        };
        if reading.header.zone.as_str() != name {
            unread(&format!("the header names zone {}", reading.header.zone));
            continue;
        }
        // Damage can hide a whole frame after it, which an operator's cut or repair decides. A
        // short last frame is a torn append, which no answer depended on where the ledger holds no
        // witness of it.
        if let zone::journal::End::Damaged { .. } = reading.end {
            unread(&"the journal is damaged after its header");
            continue;
        }
        let journal = reading.header.id.octets();
        let last = reading.sequence();
        let file = FileReading::Holds {
            header: &reading.header,
            end: last,
        };
        if let Some(why) = judge(&name, file, &reading.frames) {
            unread(&why);
            continue;
        }
        // The ledger holds a sequence as an integer of SQLite, so a place past it is a journal
        // made by hand, which an operator decides.
        if i64::try_from(last).is_err() {
            unread(&"a sequence past what the ledger records");
            continue;
        }
        let read = JournalPlace {
            journal,
            sequence: last,
        };
        scan.journals.insert(name.clone(), read);
        for frame in &reading.frames {
            if wanted.contains(&frame.command) {
                if frame.kind != zone::journal::Kind::Freeze {
                    scan.changing.insert(frame.command);
                }
                scan.places.entry(frame.command).or_default().push((
                    name.clone(),
                    JournalPlace {
                        journal,
                        sequence: frame.sequence,
                    },
                ));
            }
        }
    }
    for zone in expected.difference(&seen) {
        absent(&mut scan, zone);
    }
    for places in scan.places.values_mut() {
        places.sort_by_key(|(_, place)| (place.journal, place.sequence));
        places.dedup();
    }
    scan
}
