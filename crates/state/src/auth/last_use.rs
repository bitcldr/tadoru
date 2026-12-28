//! When each token and each session last proved a caller.
//!
//! A write for each request wears out the card of a small computer, and a console asks every few
//! seconds. So the process keeps the time in memory, and one transaction writes the changed ones: once
//! an hour, and at a stop. After a crash the stored time can be an hour too old.
//!
//! The map holds the credentials that proved a caller since the last write, one entry for each, and at
//! most [`KEPT`] of them. The value is one of this node.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rusqlite::params;
use tadoru_core::UnixSeconds;

use super::{AccountCredential, AuthStore};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

/// The most credentials whose last use waits for a write. Past it, the use of one that does not wait
/// yet is not kept, so its stored time stays the older one until a write made room. Each entry is an id
/// and a time, so this bounds the map at about a megabyte.
const KEPT: usize = 10_000;

/// The last use of each credential that the store does not hold yet.
#[derive(Debug, Default)]
pub(super) struct LastUses(Mutex<HashMap<AccountCredential, UnixSeconds>>);

impl LastUses {
    fn locked(&self) -> MutexGuard<'_, HashMap<AccountCredential, UnixSeconds>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Put `at` for `credential`, where it waits already or `uses` has room.
fn keep(
    uses: &mut HashMap<AccountCredential, UnixSeconds>,
    credential: AccountCredential,
    at: UnixSeconds,
) {
    if uses.len() < KEPT || uses.contains_key(&credential) {
        uses.insert(credential, at);
    }
}

impl AuthStore {
    /// Keep that `credential` proved a caller at `at`. It writes nothing, and it never waits for the
    /// store. A caller asks only after the proof won, so a guess adds no entry. The map has a bound
    /// ([`KEPT`]).
    pub fn note_use(&self, credential: AccountCredential, at: UnixSeconds) {
        keep(&mut self.uses.locked(), credential, at);
    }

    /// The last use of `credential` that the store does not hold yet.
    pub fn unwritten_use(&self, credential: &AccountCredential) -> Option<UnixSeconds> {
        self.uses.locked().get(credential).copied()
    }

    /// Write the last uses that wait, in one transaction, and say how many rows took one. A
    /// credential that is revoked or ended has no row, and its time goes. With nothing to write, it
    /// opens no transaction.
    ///
    /// # Errors
    ///
    /// The errors of the store. The times then wait for the next write.
    pub fn write_last_uses(&self) -> Result<usize, StoreError> {
        let waiting = std::mem::take(&mut *self.uses.locked());
        if waiting.is_empty() {
            return Ok(0);
        }
        let written = self.write(
            |transaction| {
                let failed =
                    |error: rusqlite::Error| StoreError::failed("writing the last uses", &error);
                let mut token = transaction
                    .prepare("UPDATE tokens SET last_used_at = ?2 WHERE id = ?1")
                    .map_err(failed)?;
                let mut session = transaction
                    .prepare("UPDATE sessions SET last_used_at = ?2 WHERE id = ?1")
                    .map_err(failed)?;
                let mut rows = 0;
                for (credential, at) in &waiting {
                    let (statement, id) = match credential {
                        AccountCredential::Token(id) => (&mut token, id),
                        AccountCredential::Session(id) => (&mut session, id),
                    };
                    rows += statement.execute(params![id, at.value()]).map_err(failed)?;
                }
                Ok(rows)
            },
            |_| false,
        );
        if written.is_err() {
            let mut uses = self.uses.locked();
            // A use since the take is the newer one.
            for (credential, at) in waiting {
                let at = uses.get(&credential).copied().unwrap_or(at);
                keep(&mut uses, credential, at);
            }
        }
        written
    }
}
