//! The copy of each secondary zone of the running revision, as the commands of the witness read
//! it with the server stopped.
//!
//! A command reads `secondary.zone` as the next start reads it: by the rules of a copy, with the
//! ZONEMD verdict of the start, and with the values of its `zone.toml`. It moves no file aside and
//! deletes none, so the start still finds what it finds today. A copy that the start would not
//! serve, such as one that does not read or one that its verification shows damaged, is no copy
//! for a command either. The expire of a copy is the one that the load and the start count: the
//! EXPIRE of its SOA after the clamps, or the time from its transfer to the deadline that its load
//! set, where that is longer.

use std::net::SocketAddr;
use std::path::Path;

use dns_proto::Name;
use zone::ZoneId;
use zone::copy::Copy;

use crate::command::ConfigManager;
use crate::command::copies::start::{Verdict, verdict};
use crate::command::copies::{expire_of, seconds_until, served_zone};
use crate::live::Snapshot;
use crate::zonemd_check::{Verification, judged};
use crate::zones::{SecondaryZone, ZonemdPolicy};

/// A secondary zone of the running revision, with its copy on the disk as the next start reads it.
#[derive(Debug)]
pub(in crate::command) struct SecondaryAtHead {
    pub id: ZoneId,
    pub apex: Name<'static>,
    /// Whether `zone.toml` turns the zone on.
    pub enabled: bool,
    /// The primaries of its `zone.toml`, for the words of a way out. Empty where its settings do
    /// not read.
    pub primaries: Vec<SocketAddr>,
    /// Its copy, or why it has none that the start would serve, as words that follow "secondary
    /// zone <id>".
    pub copy: Result<CopyAtHead, String>,
}

/// The copy of a secondary as a command reads it.
#[derive(Debug)]
pub(in crate::command) struct CopyAtHead {
    /// The zone of the copy, with the values of its `zone.toml`.
    pub zone: zone::Zone,
    /// E, the expire that the load and the start count for the copy, in seconds.
    pub expire: u32,
}

impl ConfigManager {
    /// Each secondary zone of the revision of `snapshot` whose apex is `only`, or every one where
    /// `only` is `None`, in the order of the ids, with its copy read from the state root and judged
    /// at `now` as the start judges it. It writes nothing.
    pub(in crate::command) fn secondaries_at_head(
        &self,
        snapshot: &Snapshot,
        only: Option<&[u8]>,
        now: i64,
    ) -> Vec<SecondaryAtHead> {
        let mut ids: Vec<&ZoneId> = snapshot.secondaries.iter().collect();
        ids.sort();
        let mut found = Vec::new();
        for id in ids {
            let Some(served) = served_zone(snapshot, id) else {
                continue;
            };
            if only.is_some_and(|only| super::super::apex_of(served) != only) {
                continue;
            }
            let settings = match self.secondary_of(snapshot, id) {
                Ok(Some(secondary)) => Ok(secondary),
                Ok(None) => Err(String::from("has no definition in the running revision")),
                Err(error) => Err(format!("has settings that do not read: {error}")),
            };
            let primaries = settings
                .as_ref()
                .map(|secondary| secondary.primaries().iter().copied().collect())
                .unwrap_or_default();
            let copy = settings.and_then(|secondary| {
                copy_at_head(&self.roots.state.path, &secondary, served, now)
            });
            found.push(SecondaryAtHead {
                id: id.clone(),
                apex: served.apex().clone(),
                enabled: served.enabled(),
                primaries,
                copy,
            });
        }
        found
    }
}

/// The copy of `secondary`, whose zone the revision serves as `served`, read from `state_root` and
/// judged at `now` by the ZONEMD verdict of the start, or why the start would serve none.
fn copy_at_head(
    state_root: &Path,
    secondary: &SecondaryZone,
    served: &zone::Zone,
    now: i64,
) -> Result<CopyAtHead, String> {
    let read =
        zone_store::secondary_copies::read_at_start(state_root, secondary.id(), served.apex());
    let stored = match read {
        Ok(Some(stored)) => stored,
        Ok(None) => return Err(String::from("holds no copy on the disk")),
        Err(unread) => return Err(format!("holds a copy that does not read: {unread}")),
    };
    let header = stored.header();
    let (transferred, expires, mark) = (header.transferred(), header.expires(), header.mark());
    let policy = secondary.zonemd();
    if policy != ZonemdPolicy::Off {
        let copy = stored.copy();
        let serial = copy.zone().soa().serial;
        let checked = judged(
            policy,
            Verification::of(copy),
            serial,
            super::super::system_time(now),
        );
        if verdict(mark, &checked.verification.outcome, checked.judged) == Verdict::Damaged {
            return Err(format!(
                "holds a copy at serial {serial} that fails its ZONEMD verification, though its \
                 load verified it, so the disk changed it, and the next start moves it aside to {}",
                zone_store::secondary_copies::DAMAGED
            ));
        }
    }
    let copy: Copy = stored.into_copy().with_values_of(served);
    let expire = expire_of(secondary, copy.zone()).max(seconds_until(transferred, expires));
    Ok(CopyAtHead {
        zone: copy.into_zone(),
        expire,
    })
}

/// The words of the way out of a secondary with no copy at the apex `apex`, whose primaries are
/// `primaries`: a `raise` to the serial that its primary serves, with the largest EXPIRE.
pub(in crate::command) fn raise_way(apex: &str, primaries: &[SocketAddr]) -> String {
    let read = match primaries.first() {
        Some(primary) => format!("`dig soa @{} {apex}`", primary.ip()),
        None => format!("`dig soa @<primary> {apex}`"),
    };
    format!(
        "Run `tadoru zone witness raise {apex} <serial> --max-expire <seconds>` with the serial that \
         its primary serves now, read with {read}. As <seconds>, give the largest SOA EXPIRE that a \
         secondary of this node can hold for {apex}: the EXPIRE of that SOA, or the refresh plus \
         the retry of this node where that is longer"
    )
}

/// The secondary zones of the generation in `generation`, the directory of a revision, by the
/// `zone.toml` of each zone that says `kind = "secondary"` or `kind = "secondary_catalog"`, each
/// with its apex. Each zone opens through held directories with no link followed, and a
/// `zone.toml` that does not read is no secondary. `None` where the directory of the generation
/// or of its zones does not read.
pub(in crate::command) fn secondaries_in_generation(
    generation: &Path,
) -> Option<Vec<(ZoneId, Name<'static>)>> {
    let top = crate::walk::Directory::root(generation).ok()?;
    let zones = match top.open(std::ffi::OsStr::new(crate::zones::DIR)) {
        Ok(zones) => zones,
        Err(crate::walk::Refused::Missing(_)) => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut found = Vec::new();
    for name in zones.names().ok()? {
        let Some(id) = name
            .ok()
            .and_then(|name| name.to_str().and_then(|name| ZoneId::new(name).ok()))
        else {
            continue;
        };
        let meta = Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META);
        let Some(bytes) = zones
            .open(std::ffi::OsStr::new(id.as_str()))
            .and_then(|zone| {
                zone.read_file(
                    std::ffi::OsStr::new(crate::zones::META),
                    crate::max_bytes_of(&meta),
                )
            })
            .ok()
        else {
            continue;
        };
        if let Some(apex) = secondary_apex(&bytes) {
            found.push((id, apex));
        }
    }
    Some(found)
}

/// The apex of the `zone.toml` with the bytes `meta`, where it says `kind = "secondary"` or
/// `kind = "secondary_catalog"`, a kind whose copy comes from its primaries, and names a zone.
fn secondary_apex(meta: &[u8]) -> Option<Name<'static>> {
    let table = std::str::from_utf8(meta)
        .ok()?
        .parse::<toml::Table>()
        .ok()?;
    if !matches!(
        table.get("kind")?.as_str()?,
        crate::zones::SECONDARY | crate::zones::SECONDARY_CATALOG
    ) {
        return None;
    }
    Name::from_text(table.get("name")?.as_str()?)
}
