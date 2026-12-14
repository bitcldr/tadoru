//! The keys of TSIG that the server serves, and the changes of the key file that the secret task
//! makes.
//!
//! [`TsigServed`] holds what the start read and each commit put in place since: the set that the
//! query path reads, the file behind it, the fault of the health, and the replay book. The secret
//! task alone stores into it, one change at a time, after the rename that commits the file. A
//! file that does not read gives no key at all, which fails closed, and the start goes on.

use std::sync::Arc;

use arc_swap::ArcSwap;
use dns_proto::Name;
use tadoru_core::tsig::Replays;
use tadoru_core::{TsigAlgorithm, TsigFileFault, TsigKeyProblem, TsigKeys, TsigNotAdded};
use zeroize::Zeroizing;

use super::{FileKey, Held, KeyFile, MadeSecret, NotMade, Opened, TsigFile};
use crate::secrets::files::{Failed, Files, Outcome};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::secrets::tsig::served";

/// What the server serves of the keys of TSIG.
///
/// Each part is read through its own pointer, so a change reaches the next request with no lock on
/// the query path. A request in flight keeps the key that it loaded.
#[derive(Clone)]
pub struct TsigServed {
    /// The set that the query path, the NOTIFY task and the refresh task read.
    keys: Arc<ArcSwap<TsigKeys>>,
    /// What the file holds, for the list of the keys and the base of the next write.
    held: Arc<ArcSwap<Held>>,
    /// The fault of the file, for the health. `None` where it reads or is absent.
    fault: Arc<ArcSwap<Option<TsigFileFault>>>,
    /// The MACs of the signed transfers and updates that passed.
    replays: Arc<Replays>,
}

impl TsigServed {
    /// Read the key file at a start, under the owner lock: the temporary file of a stopped write
    /// removed, a file that does not read warned about, and an empty replay book. Nothing here
    /// stops the start.
    pub fn open(files: &Files) -> Self {
        let Opened {
            held,
            removed,
            left,
        } = files.tsig().open();
        if removed {
            tracing::info!(target: TARGET, "removed the temporary file of a write of the TSIG key file that stopped");
        }
        if let Some(failed) = left {
            tracing::warn!(target: TARGET, error = %failed, "the temporary file of a write of the TSIG key file that stopped stays; the next write removes it");
        }
        if let Held::Unreadable(fault) = &held {
            tracing::warn!(target: TARGET, fault = fault.word(), "the TSIG key file does not read, so the server holds no TSIG key: {fault}");
        }
        let served = Self::of(held);
        served.count();
        served
    }

    /// Set the gauge of the keys to the set that this handle serves. The start, each change, a
    /// read again and a write whose result is not known set it, after the set that it counts. The
    /// stand-in handle that the secret task holds before it takes this one sets nothing, so it
    /// does not hide the keys of the start.
    fn count(&self) {
        let count = u32::try_from(self.keys.load().len()).unwrap_or(u32::MAX);
        metrics::gauge!(pipeline::telemetry::TSIG_KEYS).set(f64::from(count));
    }

    /// A handle that serves `held`, with an empty replay book.
    pub(crate) fn of(held: Held) -> Self {
        let served = Self {
            keys: Arc::default(),
            held: Arc::new(ArcSwap::from_pointee(Held::Unset)),
            fault: Arc::default(),
            replays: Arc::default(),
        };
        served.publish(held);
        served
    }

    /// The set of the keys, for the query path, the NOTIFY task and the refresh task.
    pub fn keys(&self) -> Arc<ArcSwap<TsigKeys>> {
        Arc::clone(&self.keys)
    }

    /// The replay book, for the check of a request.
    pub fn replays(&self) -> Arc<Replays> {
        Arc::clone(&self.replays)
    }

    /// The fault of the key file, for the health.
    pub fn health(&self) -> Arc<ArcSwap<Option<TsigFileFault>>> {
        Arc::clone(&self.fault)
    }

    /// What the file holds now, for a list of the keys. No part of it gives an octet of a secret.
    pub fn held(&self) -> Arc<Held> {
        self.held.load_full()
    }

    /// Put in place what the disk holds: the set first, so the next request meets it, then the
    /// book, which lets go of each key that left, then the file and the fault.
    ///
    /// The book follows the set, so no request judged under the new set enters under a name
    /// that left. A request judged under the old set can still enter after it, and its entry
    /// leaves at the end of its window.
    ///
    /// A file that does not read leaves the book as it is. Its keys can still be on the disk, and
    /// the read that gives them back would then meet a book with no entry of them, which lets a
    /// replay in again inside its window. A set with no key serves no request, so the entries let
    /// nothing in meanwhile.
    fn publish(&self, held: Held) {
        let keys = Arc::new(match &held {
            Held::Set(file) => file.keys(),
            Held::Unset | Held::Unreadable(_) => TsigKeys::new(),
        });
        let fault = match &held {
            Held::Unreadable(fault) => Some(*fault),
            Held::Unset | Held::Set(_) => None,
        };
        self.keys.store(Arc::clone(&keys));
        if fault.is_none() {
            self.replays.retain(&keys);
        }
        self.held.store(Arc::new(held));
        self.fault.store(Arc::new(fault));
    }

    /// A write ended where nothing knows what the disk holds: no key serves until the next change
    /// reads the disk again.
    fn unsettle(&self) {
        self.publish(Held::Unreadable(TsigFileFault::Unsettled));
        self.count();
    }
}

/// A key that a change adds.
#[derive(Debug)]
pub struct NewKey {
    pub name: Name<'static>,
    pub algorithm: TsigAlgorithm,
    pub secret: KeySecret,
}

/// The secret of a key that a change adds.
pub enum KeySecret {
    /// The octets that the request gave, wiped at their drop.
    Given(Zeroizing<Vec<u8>>),
    /// None: the server makes one.
    Make,
}

impl std::fmt::Debug for KeySecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Given(octets) => write!(formatter, "Given({} octets)", octets.len()),
            Self::Make => formatter.write_str("Make"),
        }
    }
}

/// A key that a change added. `durable` is false where the sync after the rename failed, so a
/// crash can still lose the key.
#[derive(Debug)]
pub struct KeyAdded {
    /// In lower case.
    pub name: Name<'static>,
    pub algorithm: TsigAlgorithm,
    pub secret_octets: usize,
    pub made: bool,
    pub created_at: u64,
    /// The secret that the server made, for the one answer that holds it.
    pub secret: Option<MadeSecret>,
    pub durable: bool,
}

/// A key that a change removed.
#[derive(Debug, PartialEq, Eq)]
pub struct KeyRemoved {
    pub durable: bool,
}

/// Why a change of the keys did not happen, or is not known to have happened. Each holds a word, a
/// step or a code of the system, never an octet of a secret.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyFailure {
    /// The name or the secret breaks a rule of a key.
    Key(TsigKeyProblem),
    /// The server makes no secret for this algorithm.
    Old(TsigAlgorithm),
    /// The file holds a key of that name, in some case.
    Exists,
    /// The file holds the most keys that it takes.
    Full,
    /// The file holds no key of that name.
    NotHeld,
    /// The key file does not read, so a write would replace keys that the server cannot see.
    Unreadable(TsigFileFault),
    /// A step before the commit failed, and the keys of before stand.
    Unwritten(Failed),
    /// A step failed where a look could not tell whether the change took. No key serves until
    /// the next change reads the disk again.
    Unknown(Failed),
    /// The task took the change and ended before it answered, so whether the change took is not
    /// known.
    Lost,
    /// The task stopped before it took the change.
    Stopping,
}

/// The work of a change, on the blocking thread of the secret task.
pub(crate) struct Changes<'a> {
    pub(crate) file: &'a TsigFile,
    pub(crate) served: &'a TsigServed,
}

impl Changes<'_> {
    /// Add `new`, created at `now`, seconds since the Unix epoch.
    pub(crate) fn add(&self, new: NewKey, now: u64) -> Result<KeyAdded, KeyFailure> {
        let mut next = self.base()?;
        let NewKey {
            name,
            algorithm,
            secret,
        } = new;
        let (key, made) = match secret {
            KeySecret::Given(octets) => (
                FileKey::new(&name, algorithm, &octets, now, false).map_err(KeyFailure::Key)?,
                None,
            ),
            KeySecret::Make => {
                let (key, made) =
                    FileKey::make(&name, algorithm, now).map_err(|refused| match refused {
                        NotMade::Old(algorithm) => KeyFailure::Old(algorithm),
                        NotMade::Key(problem) => KeyFailure::Key(problem),
                    })?;
                (key, Some(made))
            }
        };
        let added = KeyAdded {
            name: key.name().clone(),
            algorithm: key.algorithm(),
            secret_octets: key.secret_octets(),
            made: key.made(),
            created_at: key.created_at(),
            secret: made,
            durable: false,
        };
        next.add(key).map_err(|refused| match refused {
            TsigNotAdded::Duplicate => KeyFailure::Exists,
            TsigNotAdded::TooMany => KeyFailure::Full,
        })?;
        let durable = self.commit(next)?;
        Ok(KeyAdded { durable, ..added })
    }

    /// Remove the key of `name`, in any case.
    pub(crate) fn remove(&self, name: &Name<'_>) -> Result<KeyRemoved, KeyFailure> {
        let mut next = self.base()?;
        next.remove(name).ok_or(KeyFailure::NotHeld)?;
        let durable = self.commit(next)?;
        Ok(KeyRemoved { durable })
    }

    /// The keys that the next file starts from. A file that does not read, with any word, is
    /// read again first, so a fix by hand takes the next write, and a write never replaces keys
    /// that the server cannot see.
    fn base(&self) -> Result<KeyFile, KeyFailure> {
        if matches!(*self.served.held(), Held::Unreadable(_)) {
            self.served.publish(self.file.read());
            self.served.count();
        }
        match &*self.served.held() {
            Held::Set(file) => Ok(file.copy()),
            Held::Unset => Ok(KeyFile::new()),
            Held::Unreadable(fault) => Err(KeyFailure::Unreadable(*fault)),
        }
    }

    /// Write `next` and put it in place where the rename took. The answer says whether the sync
    /// after it passed.
    fn commit(&self, next: KeyFile) -> Result<bool, KeyFailure> {
        match self.file.write(&next) {
            Outcome::Committed { synced, .. } => {
                self.served.publish(Held::Set(next));
                self.served.count();
                if let Err(failed) = synced {
                    tracing::warn!(target: TARGET, error = %failed, "a change of the TSIG keys is in place, and the sync after it failed, so a crash can still lose it");
                }
                Ok(synced.is_ok())
            }
            Outcome::Uncommitted(failed) => Err(KeyFailure::Unwritten(failed)),
            Outcome::Unknown(failed) => {
                self.served.unsettle();
                Err(KeyFailure::Unknown(failed))
            }
        }
    }

    /// A change that ended without its answer, such as by a panic: nothing tells how far it went.
    pub(crate) fn ended(&self) {
        self.served.unsettle();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
