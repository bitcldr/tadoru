//! The zone that the configuration has at one apex, and what its records are, read with nothing
//! written. The answer is the same with a running and with a stopped server.
//!
//! It asks the files of the generation and the journal of this one zone, and never the published
//! set: that set leaves out a zone that is turned off, and holds a zone with a stop without its
//! records.

use std::path::Path;
use std::sync::Arc;

use dns_proto::Name;
use settings::file_set::FileSet;
use settings::zones::{Declared, META};
use sha2::{Digest as _, Sha256};
use tadoru_core::Revision;
use zone::journal::{Damage, End, outline};
use zone::{Zone, ZoneId};
use zone_store::journal::chain::Chain;
use zone_store::journal::held::{self, Unread};
use zone_store::journal::lost::{FileReading, Known, lost};
use zone_store::signed_zones::Which;

use super::guard::{Kind, metas};
use super::preview::hooks;
use super::run::{JournalPlace, SourceKey};
use crate::command::ConfigManager;
use crate::command::journal::updates::{AtFilesReason, Head, ReadFor, Stop, ZoneRecord};
use crate::generation::ConfigGeneration;

/// The zone of an apex, by its `zone.toml`.
pub(super) type NamedZone = (ZoneId, Declared);

/// The journals of a zone, where something knows them.
type KnownChain = Option<(Chain, Vec<state::ZoneJournal>)>;

/// What the records of a zone are.
#[derive(Debug, Clone)]
pub(super) enum Records {
    /// The zone is turned off, so nothing read them.
    Off,
    /// The zone is no primary, so its records do not come from its files and a journal.
    NotPrimary,
    /// They read, with the journal. `frozen` says whether a freeze stands.
    Read {
        zone: Arc<Zone>,
        frozen: bool,
        /// What the records were made from. Two reads with an equal one gave the same records.
        key: SourceKey,
        /// The place in the journal, where one was replayed.
        head: Option<Head>,
    },
    /// They can be whole, but nothing sure says what they are. The text has the step of a person.
    InDoubt(String),
    /// Proven: the journal of this zone is damaged, or it is not in its directory and the ledger knows
    /// transactions of it.
    Damaged(String),
    /// A read failed. The next one can work.
    NotRead(String),
}

/// What the records were when a person saw them. The act on them compares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum Found {
    /// The digest of the records.
    Read([u8; 32]),
    Damaged(String),
    /// No zone, or one whose records no act needs.
    Nothing,
}

/// The device, the inode, the length, and the times of the content and of the inode. A move away and
/// back changes the last one.
pub(super) type FileMark = (u64, u64, u64, [i64; 4]);

/// What names the file or the directory at `path` now, or `None` where none is there.
fn mark_of(path: &Path) -> Option<FileMark> {
    use std::os::unix::fs::MetadataExt;
    let at = std::fs::symlink_metadata(path).ok()?;
    let times = [at.mtime(), at.mtime_nsec(), at.ctime(), at.ctime_nsec()];
    Some((at.dev(), at.ino(), at.len(), times))
}

/// The digest of the files of one zone in `revision`, whose other files never change.
fn digest_of(revision: Revision, files: &FileSet) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(revision.value().to_be_bytes());
    for (path, (octets, _)) in files {
        for part in [path.as_os_str().as_encoded_bytes(), octets] {
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(part);
        }
    }
    hasher.finalize().into()
}

impl Records {
    pub(super) fn zone(&self) -> Option<&Zone> {
        match self {
            Self::Read { zone, .. } => Some(zone),
            _ => None,
        }
    }

    /// It reads each record, so a caller under the lock asks its turn for the digest instead.
    pub(super) fn found(&self) -> Found {
        match self {
            Self::Read { zone, .. } => Found::Read(zone.digest().octets()),
            Self::Damaged(reason) => Found::Damaged(reason.clone()),
            Self::Off | Self::NotPrimary | Self::InDoubt(_) | Self::NotRead(_) => Found::Nothing,
        }
    }
}

impl ConfigManager {
    /// The zone of `revision` at `apex`, also where it is turned off. Where two zones have the name,
    /// the one that is turned on counts.
    ///
    /// # Errors
    ///
    /// Why nothing says it: the record of the revision or a `zone.toml` of it does not read.
    pub(super) fn named_at(
        &self,
        apex: &Name<'_>,
        revision: Revision,
    ) -> Result<Option<NamedZone>, String> {
        let record = self.record_at(revision)?;
        let mut found: Option<NamedZone> = None;
        for entry in &record.manifest {
            let Some((_, id)) = metas(std::iter::once(&entry.path)).next() else {
                continue;
            };
            let read = self.meta_in(revision, &entry.path, entry.digest);
            let declared =
                read.map_err(|unread| format!("{} does not read: {unread}", entry.path.display()))?;
            let is_better = found.as_ref().is_none_or(|(_, held)| !held.enabled);
            if declared.apex == *apex && is_better {
                found = Some((id, declared));
            }
        }
        Ok(found)
    }

    /// The records of the zone `named` of `revision`. An act on what a person saw calls it again,
    /// under the lock of the applier.
    pub(super) fn records_of(&self, named: &NamedZone, revision: Revision) -> Records {
        let (id, declared) = named;
        if declared.kind != Kind::Primary {
            return Records::NotPrimary;
        }
        if !declared.enabled {
            return Records::Off;
        }
        match self.zone_at_files(id, revision) {
            Ok(read) => self.with_journal(read),
            Err(reason) => Records::NotRead(reason),
        }
    }

    /// What stands at each place that a preview of the zone `id` reads: the two directories, the
    /// journal and the two files of a signed version. The directory of the zone counts by its device
    /// and its inode alone, because this server writes a new version into it while no lock is held. A
    /// move of it changes the times of the directory above, and each file in it has its own mark.
    pub(super) fn marks_of(&self, id: &ZoneId) -> [Option<FileMark>; 5] {
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        let zone = zones.join(id.as_str());
        let [committed, next] =
            [Which::Committed, Which::Next].map(|which| zone.join(which.name()));
        let mut marks =
            [zones, zone, self.journal_path(id), committed, next].map(|at| mark_of(&at));
        if let [_, Some((_, _, length, times)), ..] = &mut marks {
            (*length, *times) = (0, [0; 4]);
        }
        marks
    }

    fn record_at(&self, revision: Revision) -> Result<ConfigGeneration, String> {
        let record = self.recorded_generation(revision);
        let record = record.map_err(|error| error.to_string())?;
        record.ok_or_else(|| format!("revision {revision} has no record"))
    }

    /// The zone `id` as its files of `revision` give it, with the digest of those files.
    fn zone_at_files(
        &self,
        id: &ZoneId,
        revision: Revision,
    ) -> Result<(ConfigGeneration, Zone, [u8; 32]), String> {
        let record = self.record_at(revision)?;
        let files = self.zone_files_in(&record, id);
        let files = files.map_err(|error| error.to_string())?;
        // The summary of a refusal quotes no value of a file.
        let zone = settings::zones::zone_of(&self.generations.directory(revision), &files, id)
            .map_err(|error| error.logged().to_string())?
            .ok_or_else(|| format!("revision {revision} has no file {META} of {id}"))?;
        Ok((record, zone, digest_of(revision, &files)))
    }

    /// The zone `files` of `record` with its journal, as the next start reads it. `digest` is the one
    /// of its files.
    fn with_journal(&self, (record, files, digest): (ConfigGeneration, Zone, [u8; 32])) -> Records {
        let record = &record;
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        let id = files.id();
        let recorded = ZoneRecord::in_generation(record, id);
        let revision = record.revision.value();
        let read = match self.replay_one(&zones, &files, recorded, revision, ReadFor::Generation) {
            Ok(read) => read,
            Err(Stop::Failed(reason) | Stop::Unread(reason)) => return Records::NotRead(reason),
            Err(Stop::Differs(reason)) => {
                return Records::InDoubt(format!(
                    "{reason}. Start the server again, which reads the journal again"
                ));
            }
            Err(Stop::Journal(reason)) => return self.proof_of(record, id, reason),
        };
        if let Some(reason @ AtFilesReason::LedgerUnread) = read.at_files {
            return Records::NotRead(reason.to_string());
        }
        let (gone, journal) = (read.journal_gone(), read.read_journal());
        if let Some(doubt) = self.doubt_of_reading(id, gone, journal, ReadFor::Generation) {
            return Records::InDoubt(doubt.reason(id));
        }
        let frozen = read.frozen();
        let (zone, head) = match read.into_headed() {
            Some((zone, head)) => (zone, Some(head)),
            None => (files, None),
        };
        let journal = match head {
            None => Some(None),
            Some(Head::At { place, history, .. }) => Some(Some((place, history))),
            Some(_) => None,
        };
        let key = match journal {
            Some(place) => {
                let mut hasher = Sha256::new();
                hasher.update(digest);
                if let Some((place, _)) = place {
                    hasher.update(place.journal);
                }
                SourceKey::Files {
                    zone: zone.id().clone(),
                    files: hasher.finalize().into(),
                    journal: place.map(|(place, history)| JournalPlace {
                        sequence: place.sequence,
                        history,
                    }),
                }
            }
            None => SourceKey::Content(zone.source_digest().octets()),
        };
        Records::Read {
            zone: Arc::new(zone.with_frozen(frozen)),
            frozen: frozen.is_some(),
            key,
            head,
        }
    }

    /// What the stop of the zone `id` for its journal proves, with the `reason` of the stop. A person
    /// can delete a zone only on a proof, so this looks at the place again and each other cause is a
    /// doubt: a link, a directory that is gone, or a file that is whole, that names another zone or
    /// another journal than the ledger, or that a later build can have written.
    fn proof_of(&self, record: &ConfigGeneration, id: &ZoneId, reason: String) -> Records {
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        let zone = zones.join(id.as_str());
        let octets = match hooks::proof_read(id).and_then(|()| held::read_in(&zones, id)) {
            Ok(octets) => octets,
            Err(unread) => {
                let why = format!("{unread}. {}", unread.way_out());
                return match unread {
                    Unread::Changed(_) | Unread::NoRoom { .. } | Unread::Io { .. } => {
                        Records::NotRead(why)
                    }
                    Unread::Link(_)
                    | Unread::NotRegular(_)
                    | Unread::DirectoryLink(_)
                    | Unread::NotDirectory(_) => Records::InDoubt(why),
                };
            }
        };
        let chain = match self.chain_of_record(record, id) {
            Ok(chain) => chain,
            Err(error) => return Records::NotRead(error.to_string()),
        };
        if let Some(octets) = octets {
            let read = outline(&octets).ok().filter(|read| {
                let known = chain.as_ref().map(|(chain, _)| chain.current());
                read.header.zone == *id
                    && known.is_none_or(|known| known == read.header.id.octets())
            });
            return match read.map(|read| read.end) {
                // The checksum holds, so no octet of the frame is damaged.
                Some(End::Damaged {
                    why: Damage::Fields,
                    ..
                }) => Records::InDoubt(format!(
                    "{reason}. A later build can have written it. Start the build that wrote it, or \
                     put the journal there from a backup, and ask again"
                )),
                Some(End::Damaged { .. }) => Records::Damaged(reason),
                _ => Records::InDoubt(format!(
                    "{reason}. The file is not proven to be a damaged journal of this zone. Put the \
                     journal of this zone there from a backup, and ask again. If you have none, stop \
                     the server, move the file out of {} and keep it, and ask again",
                    zone.display()
                )),
            };
        }
        if let Some(gone) = [&zones, &zone].into_iter().find(|at| mark_of(at).is_none()) {
            return Records::InDoubt(format!(
                "the directory {} is not there, and the journal can be whole in it. Put the directory \
                 back, or mount its disk, and ask again",
                gone.display()
            ));
        }
        match self.knows_more_than_files(record, id, chain) {
            Ok(true) => Records::Damaged(reason),
            Ok(false) => Records::InDoubt(format!(
                "{reason}. Put the journal there from a backup, and ask again"
            )),
            Err(error) => Records::NotRead(error.to_string()),
        }
    }

    /// The journals of the zone `id` that the ledger and the marks of `record` know, with no file read.
    fn chain_of_record(
        &self,
        record: &ConfigGeneration,
        id: &ZoneId,
    ) -> Result<KnownChain, state::StoreError> {
        let ZoneRecord { marks, listed, .. } = ZoneRecord::in_generation(record, id);
        self.chain_of_zone(id, record.revision, marks, listed, None)
    }

    /// Whether something knows a transaction of the zone `id` that its files do not hold, where its
    /// journal is missing.
    fn knows_more_than_files(
        &self,
        record: &ConfigGeneration,
        id: &ZoneId,
        chain: KnownChain,
    ) -> Result<bool, state::StoreError> {
        let Some((chain, journals)) = chain else {
            return Ok(false);
        };
        let marks = ZoneRecord::in_generation(record, id).marks;
        let pairs = self.known_pairs(id, &chain, &journals, marks)?;
        // A command that waits can have written, which proves nothing.
        let known = Known {
            in_place: false,
            waiting: false,
        };
        Ok(lost(&chain, FileReading::Missing, pairs, known).is_some())
    }
}
