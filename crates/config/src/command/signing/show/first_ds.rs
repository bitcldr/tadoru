//! Whether the DS record of a signed zone can go to its parent, by what the looks stored.
//!
//! A look judges the servers of the zone and writes what it proved. This reads those rows and judges
//! nothing again: no clock and no answer of a server can make a record ready here.

use dns_proto::Name;
use signer::{KeyFile, KeyRole, StoredKey, first_ds_key};
use state::{SigningRows, WaitKind};

use crate::command::ConfigManager;
use crate::command::witness::apex_key;

/// How far a DS record of the parent is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsState {
    /// The record must not go to the parent yet.
    Wait(DsWait),
    /// Each server showed the key set that this key signed, and then the whole wait went by. The
    /// record stays in this state after the parent has it.
    AddNow,
}

/// What is missing before a DS record can go to the parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsWait {
    /// The facts of the signing are lost or do not read, so nothing says how far the record is.
    FactsUnknown,
    /// The zone serves no signed version now.
    NotServed,
    /// The key file is not the one that signed last, so nothing that was proved is about its key.
    OtherKeyFile,
    /// A change of a key runs, and it says itself what the parent needs.
    KeyChange,
    /// A `[[forward]]` or a stub covers the parent, so no look asks the parent, and no wait can end.
    ParentRouted,
    /// The last look did not show that each server has the key set of the zone, or no look ran yet.
    /// The times are those of the wait, where one is begun.
    Servers(Option<DsTimes>),
    /// The list of the servers of the zone is not whole: a server that the parent named is not known.
    ServerList,
    /// What was proved is about another key, and nothing is proved yet for this one.
    OtherKey,
    /// The last look showed the key set on each server, and old answers still have to leave each cache.
    Caches(DsTimes),
}

/// How far a wait is, in seconds, as the last look wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DsTimes {
    pub proved: u64,
    pub needed: u64,
}

/// The state of the DS record of `file`, the key file of the zone at `apex`, by `rows`.
/// `is_routed` says that a route of the operator covers the parent.
pub(super) fn stored(
    file: &KeyFile,
    apex: &Name<'_>,
    rows: &SigningRows,
    is_routed: bool,
) -> DsState {
    let apex = apex_key(apex);
    let served = rows.served_signed.iter().find(|row| row.apex == apex);
    let Some(served) = served.filter(|_| rows.lost.is_none()) else {
        return DsState::Wait(DsWait::FactsUnknown);
    };
    let identity = Some(*file.identity().octets());
    if served.key != identity {
        return DsState::Wait(DsWait::OtherKeyFile);
    }
    let is_zsk = |key: &&StoredKey| key.key().role() == KeyRole::Zsk;
    let zsks = file.keys().iter().filter(is_zsk).count();
    // What is stored is about one key, and this state is for the record of each of the two.
    if file.keys().len() - zsks > 1 {
        return DsState::Wait(DsWait::KeyChange);
    }
    let Ok(key) = first_ds_key(file) else {
        return DsState::Wait(DsWait::KeyChange);
    };
    let ready = served.ds_ready.map(|ready| ready.key);
    if ready == Some(key) {
        return DsState::AddNow;
    }
    if zsks > 1 {
        // The row of a wait is of this change, and the first wait begins after it.
        return DsState::Wait(DsWait::KeyChange);
    }
    // A wait of before a restore, or of another key file, has no effect.
    let wait = rows.waits.iter().find(|wait| {
        wait.apex == apex
            && wait.kind == WaitKind::Dnskey
            && wait.restore == rows.last_restore
            && wait.key_identity == identity
    });
    let is_cut = || {
        let mut parents = rows.parents.iter();
        parents.any(|parent| parent.apex == apex && parent.lost.is_some())
    };
    DsState::Wait(match wait {
        // The first wait has no goal.
        Some(wait) if wait.goal != 0 => DsWait::KeyChange,
        _ if is_routed => DsWait::ParentRouted,
        // No look confirms while the mark stands, so it comes before a wait that runs.
        _ if is_cut() => DsWait::ServerList,
        Some(wait) => {
            let needed = wait.needed_ms.div_ceil(1_000);
            let times = DsTimes {
                proved: (wait.proved_ms / 1_000).min(needed),
                needed,
            };
            // A look that does not confirm writes no boot, so the time stands still.
            match wait.boot_id == [0; 16] {
                true => DsWait::Servers(Some(times)),
                false => DsWait::Caches(times),
            }
        }
        None if ready.is_some() => DsWait::OtherKey,
        None => DsWait::Servers(None),
    })
}

impl ConfigManager {
    /// Whether a `[[forward]]` or a stub that is on covers the parent of `apex`. The operator then
    /// says who holds the zone above, and the looks do not ask the public tree. A route at the apex
    /// alone is refused with the settings.
    pub(super) fn routes_the_parent_of(&self, apex: &Name<'_>) -> bool {
        let Some((live, parent)) = self.live.as_ref().zip(apex.parent()) else {
            return false;
        };
        let published = live.snapshot();
        published.server.forwards().for_name(&parent).is_some()
            || published.stubs.covering(&parent).is_some()
    }

    /// The rows of the signing as the store has them now, or `None` where they do not read. What the
    /// open witness holds is not enough, because the write of a look does not read it again.
    pub(super) fn signing_rows(&self) -> Option<Box<SigningRows>> {
        let held = self.witness_lock();
        let held = held.as_ref().filter(|held| !held.is_behind())?;
        match held.on_signing(None, |store, _| store.read_all()) {
            Ok(rows) => Some(rows.signing),
            Err(error) => {
                let problem = error.to_string();
                tracing::warn!(
                    problem,
                    "the serial witness does not say how far the DS record of a zone is"
                );
                None
            }
        }
    }
}
