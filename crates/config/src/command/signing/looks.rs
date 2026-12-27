//! What a look at the servers of the signed zones starts from, and what it writes.
//!
//! The task of the looks asks the network with no lock of this crate. So each write compares what
//! its read gave: the zone at the apex, the key file, the last restore, the row that says since when
//! the apex is served signed, what names the servers of the zone, and the revision of a wait. A save
//! that keeps all of these does not make what the servers showed false, so the version can be
//! another one.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use dns_proto::{Name, RData, RecordType};
use signer::KeyFile;
use state::{ParentLook, RunningWait, SigningServer, SigningWait, StoreError};
use tadoru_core::{Revision, UnixSeconds};
use zone::{Found, Zone, ZoneId};

use super::guard::Candidate;
use crate::command::applying::Purpose;
use crate::command::handles::SigningHandle;
use crate::command::witness::apex_key;

/// A signed zone as a look takes it. All of it is of one moment.
#[derive(Debug)]
pub struct SignedZone {
    pub zone: ZoneId,
    pub apex: Name<'static>,
    /// The version in force.
    pub version: Arc<Zone>,
    pub file: KeyFile,
    /// Since when the apex is served signed.
    pub since: UnixSeconds,
    /// The largest TTL of a DS set that any parent server showed, `None` where none was seen.
    pub largest_ds_ttl: Option<u32>,
    /// The NOTIFY targets of the zone.
    pub targets: Vec<SocketAddr>,
    /// The last restore, which a wait that runs is compared with.
    pub restore: Option<[u8; 16]>,
    /// The key with which the first DS wait ended.
    pub ready: Option<[u8; 32]>,
    pub waits: Vec<SigningWait>,
    /// The wait since a server did not fit the list of the apex.
    pub lost: Option<RunningWait>,
    /// The servers that a parent named.
    pub servers: Vec<SigningServer>,
}

/// What the read of the looks gave.
#[derive(Debug, Default)]
pub struct LookRead {
    /// Each zone that a look can ask about.
    pub zones: Vec<SignedZone>,
    /// Each served signed zone that is left out because its key file is not there to read.
    pub faults: Vec<(ZoneId, LookKeyFault)>,
}

/// Why the key file of one zone gives no look. It names no path and holds no part of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LookKeyFault {
    #[error("the zone has no key file")]
    Missing,
    #[error("the key file of the zone cannot be read")]
    Unreadable,
}

/// Why the read of the looks gave nothing at all.
#[derive(Debug, thiserror::Error)]
pub enum LookUnread {
    #[error("the server is stopping, or a change is not settled")]
    Shut,
    #[error("the key files cannot be opened")]
    KeyFiles,
    #[error("the serial witness is not there, or it is behind its store")]
    Witness,
    #[error("the facts of the signing are lost")]
    FactsLost,
    #[error(transparent)]
    Store(StoreError),
}

/// One write of what a look saw. Each one is the method of the witness with the same name.
#[derive(Debug, Clone, Copy)]
pub enum LookWrite<'a> {
    SawParent {
        ds_ttl: Option<u32>,
        named: &'a [SocketAddr],
        begun: RunningWait,
        cut: bool,
    },
    KeepServer {
        server: SocketAddr,
        read: RunningWait,
        wait: Option<RunningWait>,
    },
    KeepLost {
        read: RunningWait,
        wait: Option<RunningWait>,
    },
    PutWait {
        wait: &'a SigningWait,
        expect: Option<&'a SigningWait>,
        ds_ttl: Option<u32>,
    },
    EndWait {
        expect: &'a SigningWait,
        ready: Option<[u8; 32]>,
        at: UnixSeconds,
    },
    WithdrawReady {
        key: [u8; 32],
        wait: &'a SigningWait,
        expect: Option<&'a SigningWait>,
    },
    DropReady {
        key: [u8; 32],
    },
}

/// Why a write of a look did not end.
#[derive(Debug, thiserror::Error)]
pub enum LookNotWritten {
    /// The zone is not signed or served any more, or something that the write compares with the
    /// read is another one. Nothing is written, and the next look starts again.
    #[error("the signing of the zone changed while the look ran")]
    Changed,
    /// The store failed. The failure can come after the commit, so the caller reads again.
    #[error(transparent)]
    Store(StoreError),
}

impl From<StoreError> for LookNotWritten {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::SigningStale { .. } => Self::Changed,
            error => Self::Store(error),
        }
    }
}

impl SigningHandle<'_> {
    /// Each zone that is served signed and that a look can ask about: it is served now, no hold
    /// stands on its name, the version that it serves is that of its witness row, and its key file
    /// is the one that signed. It takes no lock where no zone has a policy.
    ///
    /// It waits for the lock of the applier, and holds it while it reads, so the version and the key
    /// file of a zone are of one moment.
    ///
    /// # Errors
    ///
    /// [`LookUnread`]. An empty list with no error says that no zone can be asked about now.
    pub fn zones_to_look_at(self) -> Result<LookRead, LookUnread> {
        let manager = self.manager;
        let Some(live) = &manager.live else {
            return Ok(LookRead::default());
        };
        let is_signed = |zone: &Zone| Candidate::Zone(zone).is_signed();
        if !live.snapshot().zones.iter().any(is_signed) {
            return Ok(LookRead::default());
        }
        let _applying = manager
            .hold_for(Purpose::Read)
            .map_err(|_| LookUnread::Shut)?;
        let files = manager.key_files.as_ref().ok_or(LookUnread::KeyFiles)?;
        let files = files().map_err(|_| LookUnread::KeyFiles)?;
        let published = live.snapshot();
        let (rows, of_rows) = {
            let held = manager.witness_lock();
            let held = held.as_ref().filter(|held| !held.is_behind());
            let held = held.ok_or(LookUnread::Witness)?;
            let rows = held.on_signing(None, |store, _| store.read_all());
            let rows = rows.map_err(LookUnread::Store)?.signing;
            let of_rows: Vec<_> = (published.zones.iter())
                .filter(|zone| is_signed(zone))
                .filter_map(|zone| published.zones.at_apex(zone.apex()))
                .filter_map(|zone| {
                    let row = held.row_at(&apex_key(zone.apex()))?;
                    Some((Arc::clone(zone), row.serial, row.digest))
                })
                .collect();
            (rows, of_rows)
        };
        if rows.lost.is_some() {
            return Err(LookUnread::FactsLost);
        }
        let defaults = published.server.zone_defaults();
        let restore = rows.last_restore.map(state::RestoreId::octets);
        let mut read = LookRead::default();
        for (zone, serial, digest) in of_rows {
            let apex = apex_key(zone.apex());
            let Some(served) = rows.served_signed.iter().find(|row| row.apex == apex) else {
                continue;
            };
            let is_held = rows.holds.iter().any(|hold| hold.apex == apex);
            if is_held || zone.stopped().is_some() {
                continue;
            }
            // The digest walks the zone, so it comes after each cheaper reason to leave it out.
            let is_of_row = zone.signed().is_some()
                && serial == zone.served_soa().serial
                && digest == Some(zone.digest().octets());
            if !is_of_row {
                continue;
            }
            let file = match files.read(zone.id(), zone.apex()) {
                Ok(Some(file)) => file,
                Ok(None) => {
                    read.faults.push((zone.id().clone(), LookKeyFault::Missing));
                    continue;
                }
                Err(_) => {
                    let fault = LookKeyFault::Unreadable;
                    read.faults.push((zone.id().clone(), fault));
                    continue;
                }
            };
            if served.key != Some(*file.identity().octets()) {
                continue;
            }
            let parent = rows.parents.iter().find(|row| row.apex == apex);
            let of_apex = |row: &&SigningServer| row.apex == apex;
            read.zones.push(SignedZone {
                zone: zone.id().clone(),
                apex: zone.apex().clone(),
                file,
                since: served.since,
                largest_ds_ttl: parent.and_then(|row| row.largest_ds_ttl),
                targets: settings::notify::targets_of(&zone, defaults)
                    .targets()
                    .to_vec(),
                restore,
                ready: served.ds_ready.map(|ready| ready.key),
                waits: (rows.waits.iter())
                    .filter(|wait| wait.apex == apex)
                    .cloned()
                    .collect(),
                lost: parent.and_then(|row| row.lost),
                servers: rows.servers.iter().filter(of_apex).cloned().collect(),
                version: zone,
            });
        }
        Ok(read)
    }

    /// Write `write` of the look that started from `seen`, and give the revision of a wait where the
    /// write made one.
    ///
    /// # Errors
    ///
    /// [`LookNotWritten`].
    pub fn write_look(
        self,
        seen: &SignedZone,
        write: LookWrite<'_>,
    ) -> Result<Option<u64>, LookNotWritten> {
        let manager = self.manager;
        let _applying = manager
            .hold_for(Purpose::Write)
            .map_err(|_| LookNotWritten::Changed)?;
        let live = manager.live.as_ref().ok_or(LookNotWritten::Changed)?;
        let published = live.snapshot();
        let apex = apex_key(&seen.apex);
        let zone = published.zones.at_apex(&seen.apex).filter(|zone| {
            *zone.id() == seen.zone && Candidate::Zone(zone).is_signed() && zone.stopped().is_none()
        });
        let zone = zone.ok_or(LookNotWritten::Changed)?;
        let targets = settings::notify::targets_of(zone, published.server.zone_defaults());
        let same_list =
            Arc::ptr_eq(zone, &seen.version) || names_of(zone) == names_of(&seen.version);
        if !same_list || !same_set(targets.targets(), &seen.targets) || !is_of_apex(&write, &apex) {
            return Err(LookNotWritten::Changed);
        }
        let files = manager.key_files.as_ref().and_then(|open| open().ok());
        let current = files.and_then(|files| files.current(&seen.zone).ok().flatten());
        if current != Some(seen.file.identity()) {
            return Err(LookNotWritten::Changed);
        }
        let active = manager.generations.current();
        let active = active.map_err(|_| LookNotWritten::Changed)?;
        let held = manager.witness_lock();
        let held = held.as_ref().filter(|held| !held.is_behind());
        let held = held.ok_or(LookNotWritten::Changed)?;
        let written = held.on_signing(active.map(Revision::value), |store, basis| {
            if basis.restore.map(state::RestoreId::octets) != seen.restore {
                return Err(StoreError::SigningStale {
                    what: "last restore",
                });
            }
            let rows = store.read_all()?.signing;
            let served = rows.served_signed.iter().find(|row| row.apex == apex);
            let is_held = rows.holds.iter().any(|hold| hold.apex == apex);
            if is_held || served.is_none_or(|row| row.since != seen.since) {
                return Err(StoreError::SigningStale {
                    what: "served zone",
                });
            }
            match write {
                LookWrite::SawParent {
                    ds_ttl,
                    named,
                    begun,
                    cut,
                } => {
                    let look = ParentLook {
                        apex: &apex,
                        ds_ttl,
                        named,
                        begun,
                        cut,
                    };
                    store.saw_parent(basis, &look).map(|()| None)
                }
                LookWrite::KeepServer { server, read, wait } => store
                    .keep_server(basis, &apex, server, read, wait)
                    .map(|()| None),
                LookWrite::KeepLost { read, wait } => {
                    store.keep_lost(basis, &apex, read, wait).map(|()| None)
                }
                LookWrite::PutWait {
                    wait,
                    expect,
                    ds_ttl,
                } => store.put_wait(basis, wait, expect, ds_ttl).map(Some),
                LookWrite::EndWait { expect, ready, at } => {
                    store.end_wait(basis, expect, ready, at).map(|()| None)
                }
                LookWrite::WithdrawReady { key, wait, expect } => {
                    store.withdraw_ready(basis, key, wait, expect)
                }
                LookWrite::DropReady { key } => store.drop_ready(basis, &apex, key).map(|_| None),
            }
        })?;
        Ok(written)
    }
}

/// Whether each wait that `write` carries is of `apex`. The other writes carry no apex.
fn is_of_apex(write: &LookWrite<'_>, apex: &[u8]) -> bool {
    let waits = match *write {
        LookWrite::PutWait { wait, expect, .. } | LookWrite::WithdrawReady { wait, expect, .. } => {
            [Some(wait), expect]
        }
        LookWrite::EndWait { expect, .. } => [Some(expect), None],
        LookWrite::SawParent { .. }
        | LookWrite::KeepServer { .. }
        | LookWrite::KeepLost { .. }
        | LookWrite::DropReady { .. } => [None, None],
    };
    waits.into_iter().flatten().all(|wait| wait.apex == apex)
}

/// Each name server that the apex of `zone` names, with the addresses that the zone holds for a
/// name at or below its apex, in order.
fn names_of(zone: &Zone) -> Vec<(Name<'static>, Vec<IpAddr>)> {
    let Found::Data(set) = zone.look_up(zone.apex(), RecordType::NS) else {
        return Vec::new();
    };
    let mut names: Vec<(Name<'static>, Vec<IpAddr>)> = (set.iter())
        .filter_map(|record| match &record.rdata {
            RData::Ns(name) => Some(name),
            _ => None,
        })
        .map(|name| {
            let own = name.is_subdomain_of(zone.apex());
            let records = own.then(|| zone.held_at(name)).into_iter().flatten();
            let mut addresses: Vec<IpAddr> = records
                .filter_map(|record| match record.rdata {
                    RData::A(address) => Some(IpAddr::V4(address)),
                    RData::Aaaa(address) => Some(IpAddr::V6(address)),
                    _ => None,
                })
                .collect();
            addresses.sort_unstable();
            (name.clone(), addresses)
        })
        .collect();
    names.sort_by_cached_key(|(name, _)| apex_key(name));
    names
}

/// Whether two lists of targets name the same servers.
fn same_set(now: &[SocketAddr], then: &[SocketAddr]) -> bool {
    now.iter().all(|one| then.contains(one)) && then.iter().all(|one| now.contains(one))
}
