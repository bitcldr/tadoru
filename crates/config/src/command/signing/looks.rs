//! What a look at the servers of the signed zones starts from, and what it writes.
//!
//! The task of the looks asks the network with no lock of this crate. So each write compares what
//! its read gave: the apex, the key file, the last restore and the revision of a wait. A save that
//! keeps the key file does not make what the servers showed false, so the version can be another
//! one.

use std::net::SocketAddr;
use std::sync::Arc;

use dns_proto::Name;
use signer::KeyFile;
use state::{ParentLook, RunningWait, SigningServer, SigningWait, StoreError};
use tadoru_core::{Revision, UnixSeconds};
use zone::{Zone, ZoneId};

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

/// Why a look wrote nothing.
#[derive(Debug, thiserror::Error)]
pub enum LookNotWritten {
    /// The zone is not signed any more, or its key file, the last restore or what the look read
    /// changed. The next look starts again.
    #[error("the signing of the zone changed while the look ran")]
    Changed,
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
    /// Each zone that is served signed and that a look can ask about: it has a signing policy and
    /// no stop, no hold stands on its name, and its key file is the one that signed. It reads no file
    /// and takes no lock where no zone has a policy.
    ///
    /// It waits for the lock of the applier, and holds it while it reads, so the version and the key
    /// file of a zone are of one moment.
    pub fn zones_to_look_at(self) -> Vec<SignedZone> {
        let manager = self.manager;
        let Some(live) = &manager.live else {
            return Vec::new();
        };
        let is_signed = |zone: &Zone| Candidate::Zone(zone).is_signed();
        if !live.snapshot().zones.iter().any(is_signed) {
            return Vec::new();
        }
        let Ok(_applying) = manager.hold_for(Purpose::Read) else {
            return Vec::new();
        };
        let Some(files) = manager.key_files.as_ref().and_then(|open| open().ok()) else {
            return Vec::new();
        };
        let held = manager.witness_lock();
        let Some(held) = held.as_ref().filter(|held| !held.is_behind()) else {
            return Vec::new();
        };
        let Ok(rows) = held.on_signing(None, |store, _| store.read_all()) else {
            return Vec::new();
        };
        let rows = rows.signing;
        if rows.lost.is_some() {
            return Vec::new();
        }
        let published = live.snapshot();
        let defaults = published.server.zone_defaults();
        let restore = rows.last_restore.map(state::RestoreId::octets);
        let signed = published.zones.iter().filter(|zone| is_signed(zone));
        let looked = signed.filter_map(|zone| {
            let zone = published.zones.at_apex(zone.apex())?;
            let apex = apex_key(zone.apex());
            let served = rows.served_signed.iter().find(|row| row.apex == apex)?;
            let is_held = rows.holds.iter().any(|hold| hold.apex == apex);
            if is_held || zone.explicit_stop().is_some() {
                return None;
            }
            let file = files.read(zone.id(), zone.apex()).ok().flatten()?;
            if served.key != Some(*file.identity().octets()) {
                return None;
            }
            let lost = rows.parents.iter().find(|row| row.apex == apex);
            let of_apex = |row: &&SigningServer| row.apex == apex;
            Some(SignedZone {
                zone: zone.id().clone(),
                apex: zone.apex().clone(),
                version: Arc::clone(zone),
                file,
                targets: settings::notify::targets_of(zone, defaults)
                    .targets()
                    .to_vec(),
                restore,
                ready: served.ds_ready.map(|ready| ready.key),
                waits: (rows.waits.iter())
                    .filter(|wait| wait.apex == apex)
                    .cloned()
                    .collect(),
                lost: lost.and_then(|row| row.lost),
                servers: rows.servers.iter().filter(of_apex).cloned().collect(),
            })
        });
        looked.collect()
    }

    /// Write `write` of the look that started from `seen`, and give the revision of a wait where the
    /// write made one.
    ///
    /// # Errors
    ///
    /// [`LookNotWritten`]. Nothing is written then.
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
        let zone = published.zones.at_apex(&seen.apex);
        if !zone.is_some_and(|zone| Candidate::Zone(zone).is_signed()) {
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
        let apex = apex_key(&seen.apex);
        let written = held.on_signing(active.map(Revision::value), |store, basis| {
            if basis.restore.map(state::RestoreId::octets) != seen.restore {
                return Err(StoreError::SigningStale {
                    what: "last restore",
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
