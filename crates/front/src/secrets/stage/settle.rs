//! The settle of a stage: the decision, by its rows in order, and its acts, under the lock of the
//! applier.

use std::path::Path;
use std::sync::Arc;

use config::command::{Facts, Pointer, Row};
use tadoru_core::{NodeSecret, Revision, Secret, SecretFault};

use rustix::fs::AtFlags;

use super::{Looked, OnDisk, RECORD, Stage, Staging, Transaction, failed};
use crate::secrets::files::Held;
use crate::secrets::files::{Staged, Step};
use crate::secrets::{Failed, Files, SecretBook};
/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::secrets::stage::settle";

/// Which password opens the file in force, as rows 8 and 9 of the decision ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Opens {
    Stage,
    InPlace,
    Neither,
    /// The path no longer names the file that the live pair tried, by its device and inode. It is
    /// not opened under the locks.
    Moved,
}

/// Why a stage stays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Kept {
    /// A file of the stage does not read: the words name it and its fault.
    Unreadable(Arc<str>),
    /// The pointer did not verify or sync, or the ledger did not read.
    Disk(String),
    /// A server serves another revision than the pointer.
    Serving,
    /// The command is still `received` or `staged`, so it can still land.
    Landing,
    /// The command is in force with its file, and neither password opens the file.
    NeitherOpens,
    /// The path names another file than the one that the live pair tried. The next start judges
    /// the file at the path.
    Moved,
}

/// Why a stage went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Removed {
    /// Its command never landed, or was refused.
    NotLanded,
    /// Its command landed, and a power cut brought back the pointer of before.
    OldPointer,
    /// Its command landed, and a later revision took its file out.
    Superseded,
    /// The file in force opens with the password in place alone: it changed by hand.
    FileChanged,
}

/// What the decision of a settle chose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Nothing,
    /// Row 0: sync `node/` again after the record of a promote went.
    SyncUnlinked,
    /// Row 1: a spent stage. Finish the syncs of its promote.
    FinishSpent,
    Keep(Kept),
    Remove(Removed),
    /// Row 8: promote, for the revision of the pointer.
    Promote(Revision),
}

/// The decision of a settle, by its rows in order: the first row that holds decides. `opens` reads
/// the file in force with the stage first, for rows 8 to 10 alone.
pub(crate) fn decide(
    found: &OnDisk,
    book: &Staging,
    facts: &Facts,
    opens: impl FnOnce(&Path, &Secret) -> Opens,
) -> Decision {
    if let Staging::Promoting {
        unlinked_unsynced: true,
        ..
    } = book
    {
        return Decision::SyncUnlinked;
    }
    let (record, value) = match found {
        OnDisk::None => return Decision::Nothing,
        OnDisk::Spent { .. } => return Decision::FinishSpent,
        OnDisk::Unreadable(words) => return Decision::Keep(Kept::Unreadable(Arc::clone(words))),
        OnDisk::Stage { record, value } => (record, value),
    };
    let pointer = match &facts.pointer {
        Pointer::Synced(revision) => *revision,
        Pointer::Unsynced { problem, .. } | Pointer::Unread(problem) => {
            return Decision::Keep(Kept::Disk(problem.clone()));
        }
        Pointer::None => Revision::default(),
    };
    let landed = match &facts.row {
        Row::Unread(problem) => return Decision::Keep(Kept::Disk(problem.clone())),
        _ if facts.serving_other.is_some() => return Decision::Keep(Kept::Serving),
        Row::Received | Row::Staged => return Decision::Keep(Kept::Landing),
        Row::None | Row::Failed | Row::NotAsked => {
            return Decision::Remove(Removed::NotLanded);
        }
        Row::Activated(landed) => *landed,
    };
    if pointer < landed {
        return Decision::Remove(Removed::OldPointer);
    }
    if facts.pkcs12_file.as_deref() != Some(record.path.as_path()) {
        return Decision::Remove(Removed::Superseded);
    }
    match opens(&record.path, value) {
        Opens::Stage => Decision::Promote(pointer),
        Opens::InPlace => Decision::Remove(Removed::FileChanged),
        Opens::Neither => Decision::Keep(Kept::NeitherOpens),
        Opens::Moved => Decision::Keep(Kept::Moved),
    }
}

/// What a settle did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// No stage was there, or an unfinished promote is now finished.
    Nothing,
    /// The staged password is in place and synced, for the revision of the pointer.
    Promoted(Revision),
    Removed(Removed),
    Kept(Kept),
    /// A step of the disk failed after the decision. The book holds what the disk can hold, and the
    /// next settle reads the disk again.
    Uncertain(Failed),
}

impl Settled {
    /// The line of an operator for what a settle at a start or by the timer did.
    pub(crate) fn log(&self) {
        match self {
            Self::Nothing => {}
            Self::Promoted(revision) => {
                tracing::info!(target: TARGET, revision = revision.value(), "the staged password of tls_pkcs12_file is in place, for revision {revision}")
            }
            Self::Removed(removed) => {
                tracing::info!(target: TARGET, reason = removed.word(), "removed the staged password of tls_pkcs12_file: {}", removed.words())
            }
            Self::Kept(kept) => {
                tracing::warn!(target: TARGET, "the staged password of tls_pkcs12_file stays, because {}", kept.words())
            }
            Self::Uncertain(failed) => {
                tracing::warn!(target: TARGET, error = %failed, "the settle of the staged password of tls_pkcs12_file did not finish; the next settle reads the disk again")
            }
        }
    }
}

impl Removed {
    fn word(self) -> &'static str {
        match self {
            Self::NotLanded => "not_landed",
            Self::OldPointer => "old_pointer",
            Self::Superseded => "superseded",
            Self::FileChanged => "file_changed",
        }
    }

    fn words(self) -> &'static str {
        match self {
            Self::NotLanded => "its change did not land",
            Self::OldPointer => "the old pointer came back",
            Self::Superseded => "a later revision took its file out",
            Self::FileChanged => "the file changed and opens with the password in place",
        }
    }
}

impl Kept {
    /// Why the stage stays, in words that name no value.
    pub(crate) fn words(&self) -> String {
        match self {
            Self::Unreadable(words) => format!("a file of it does not read: {words}"),
            Self::Disk(problem) => {
                format!("the pointer or the ledger did not read or sync: {problem}")
            }
            Self::Serving => String::from("the server serves another revision than the pointer"),
            Self::Landing => String::from("its change can still land"),
            Self::NeitherOpens => String::from(
                "its change is in force and neither the staged password nor the password in place \
                 opens the file",
            ),
            Self::Moved => String::from(
                "its change is in force and the file at its path is no longer the file that the \
                 change tried",
            ),
        }
    }
}

impl Kept {
    /// What a running server does about a stage that it keeps for this reason, for a change that
    /// must wait: the words of the reason, then the way on.
    pub(crate) fn pending(&self) -> String {
        let way_on = match self {
            Self::Unreadable(_) => {
                "Fix the file that it names. The server settles the stage at its next try"
            }
            Self::Disk(_) | Self::Serving => "The server tries again every 30 seconds",
            Self::Landing => "A restart of the server finishes the change, and settles the stage",
            Self::NeitherOpens => {
                "Put a file at its path that one of them opens, or write alone the password that \
                 opens the file in force"
            }
            Self::Moved => {
                "A restart of the server judges the file at the path, and settles the stage"
            }
        };
        format!(
            "the staged password of tls_pkcs12_file stays, because {}. {way_on}",
            self.words()
        )
    }
}

impl Files {
    /// Remove each value of no record, best effort, with one sync after.
    pub(crate) fn remove_leftovers(&self, names: &[String]) -> Result<(), Failed> {
        if names.is_empty() {
            return Ok(());
        }
        let walk = self.walked()?;
        for name in names {
            self.unlink(&walk, name, Step::Remove)?;
        }
        self.sync(&walk.leaf, Step::SyncNode)
    }

    /// Rename the value of `transaction` over the password. `Ok` where the rename took, also where
    /// it gave an error and a look proves that it took. `Err` with `Some(false)` where it did not
    /// take, and `None` where the look could not tell.
    pub(crate) fn promote_rename(
        &self,
        transaction: Transaction,
    ) -> Result<(), (Failed, Option<bool>)> {
        let walk = self.walked().map_err(|failed| (failed, Some(false)))?;
        let name = transaction.value_name();
        let staged = rustix::fs::statat(&walk.leaf, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|errno| (failed(Step::Promote, errno), Some(false)))?;
        #[allow(clippy::unnecessary_cast)]
        let staged = Staged {
            device: staged.st_dev as u64,
            inode: staged.st_ino as u64,
            changed_at: None,
        };
        let renamed = self.before(Step::Promote).and_then(|()| {
            rustix::fs::renameat(
                &walk.leaf,
                name.as_str(),
                &walk.leaf,
                NodeSecret::TlsPkcs12Password.name(),
            )
            .map_err(|errno| failed(Step::Promote, errno))?;
            self.after(Step::Promote)
        });
        match renamed {
            Ok(()) => Ok(()),
            Err(error) => match self.took(&walk, NodeSecret::TlsPkcs12Password.name(), &staged) {
                Ok(true) => Ok(()),
                Ok(false) => Err((error, Some(false))),
                Err(_) => Err((error, None)),
            },
        }
    }

    /// The rest of a promote whose rename took: the sync of `node/`, `secrets/` and the state root,
    /// then the removal of the record and the sync of `node/` after it. `Err` with `true` where
    /// the record is gone and that last sync failed.
    pub(crate) fn promote_finish(&self) -> Result<(), (Failed, bool)> {
        let walk = self.walked().map_err(|failed| (failed, false))?;
        self.sync_chain(&walk).map_err(|failed| (failed, false))?;
        self.unlink(&walk, RECORD, Step::UnlinkRecord)
            .map_err(|failed| (failed, false))?;
        self.sync(&walk.leaf, Step::SyncUnlinked)
            .map_err(|failed| (failed, true))
    }

    /// The sync of `node/` after a record went, again.
    pub(crate) fn sync_unlinked(&self) -> Result<(), Failed> {
        let walk = self.walked()?;
        self.sync(&walk.leaf, Step::SyncUnlinked)
    }
}

/// What a settle reads and writes: the files, the book, and the gate of the reads of a PKCS #12
/// file where listeners run.
pub(crate) struct Settling<'a> {
    pub(crate) files: &'a Files,
    pub(crate) book: &'a SecretBook,
    pub(crate) listeners: Option<&'a crate::listeners::Listeners>,
}

impl Settling<'_> {
    /// Settle the stage under the lock of the applier of `manager`. The caller holds `prune.lock`
    /// exclusive as `held`, or knows that no backup can hold it.
    ///
    /// # Errors
    ///
    /// Where the applier is closed, and [`config::CommandError::NotSettled`] while a change of
    /// signed zones bars every other writer. The stage was not acted on then, and it stays.
    pub(crate) fn settle(
        &self,
        manager: &config::ConfigManager,
        held: Option<&state::prune_lock::PruneLock>,
    ) -> Result<Settled, config::CommandError> {
        let looked = self.files.look_stage();
        let command = looked.record().map(|record| record.command.clone());
        config::command::Transactions::of(manager).settle(command.as_ref(), None, held, |facts| {
            self.act(&looked, facts)
        })
    }

    /// Decide on `facts`, and act, under the lock.
    fn act(&self, looked: &Looked, facts: &Facts) -> Settled {
        if let Err(failed) = self.files.remove_leftovers(&looked.leftovers) {
            tracing::warn!(target: TARGET, error = %failed, "a staged password of no record stays; the next settle removes it");
        }
        let book = self.book.load();
        let in_place = &book.entry(NodeSecret::TlsPkcs12Password).held;
        // The live pair of this stage still holds the descriptor of the file that it tried.
        let pinned = match (&book.staging, &looked.found) {
            (Staging::Staged(stage), OnDisk::Stage { record, .. }) if stage.record == *record => {
                stage.pinned.clone()
            }
            _ => None,
        };
        let mut judged = None;
        let decision = decide(&looked.found, &book.staging, facts, |path, value| {
            let (opens, identity) = self.opens(path, value, in_place, pinned.as_deref());
            judged = identity;
            opens
        });
        #[cfg(test)]
        tests::before_the_act();
        // A promote replaces the password in place, and a removal of row 9 deletes the stage: each
        // acts on what the read of the file found. Right before it, under the lock that the settle
        // holds, the path must still name the file that the read judged, or the stage stays.
        let decision = match (&decision, &looked.found) {
            (
                Decision::Promote(_) | Decision::Remove(Removed::FileChanged),
                OnDisk::Stage { record, .. },
            ) if !crate::certificates::still_judged(&record.path, judged) => {
                Decision::Keep(Kept::Moved)
            }
            _ => decision,
        };
        match decision {
            Decision::Nothing => {
                if book.staging.kept() {
                    self.book.publish_staging(None, Staging::None);
                }
                Settled::Nothing
            }
            Decision::SyncUnlinked => match self.files.sync_unlinked() {
                Ok(()) => {
                    self.book.publish_staging(None, Staging::None);
                    Settled::Nothing
                }
                Err(failed) => Settled::Uncertain(failed),
            },
            Decision::FinishSpent => self.finish_spent(looked, &book.staging),
            Decision::Keep(kept) => {
                let activated_at = match facts.row {
                    Row::Activated(revision) => Some(revision),
                    _ => None,
                };
                self.book
                    .publish_staging(None, kept_staging(&looked.found, activated_at, pinned));
                Settled::Kept(kept)
            }
            Decision::Remove(removed) => self.remove(looked, removed),
            Decision::Promote(revision) => self.promote(looked, revision),
        }
    }

    /// Whether the stage, then the password in place, opens the file at `path`, on one read of it.
    /// Where the path still names the file of `pinned`, the descriptor of the live pair, that
    /// descriptor is read. Else the path is opened with no wait and judged before any read.
    fn opens(
        &self,
        path: &Path,
        value: &Secret,
        in_place: &Held,
        pinned: Option<&crate::certificates::Pinned>,
    ) -> (Opens, crate::certificates::FileJudged) {
        let then = crate::certificates::Password::of(in_place);
        if let Some(tried) = pinned
            && crate::certificates::identity_at(path) != Some(tried.identity)
        {
            return (Opens::Moved, None);
        }
        match (self.listeners, pinned) {
            (Some(listeners), Some(pinned)) => listeners.pkcs12_opens_pinned(pinned, value, then),
            (None, Some(pinned)) => crate::certificates::pinned_opens(pinned, value, then),
            (Some(listeners), None) => listeners.pkcs12_opens(path, value, then),
            (None, None) => crate::certificates::pkcs12_opens(path, value, then),
        }
    }

    fn remove(&self, looked: &Looked, removed: Removed) -> Settled {
        let OnDisk::Stage { record, .. } = &looked.found else {
            return Settled::Nothing;
        };
        match self.files.remove_stage(record.transaction) {
            Ok(()) => {
                self.book.publish_staging(None, Staging::None);
                Settled::Removed(removed)
            }
            Err(failed) => {
                // Half removed, or not at all: no read takes it, and the next settle reads the disk.
                let words = Arc::from("a removal of the stage did not finish");
                self.book.publish_staging(None, Staging::Unreadable(words));
                Settled::Uncertain(failed)
            }
        }
    }

    fn promote(&self, looked: &Looked, revision: Revision) -> Settled {
        let OnDisk::Stage { record, value } = &looked.found else {
            return Settled::Nothing;
        };
        let activated = Staging::Staged(Arc::new(Stage {
            value: value.clone(),
            record: record.clone(),
            activated_at: Some(revision),
            pinned: None,
        }));
        self.book.publish_staging(None, activated);
        match self.files.promote_rename(record.transaction) {
            Ok(()) => crate::secrets::holds::held_for_tests("TADORU_TEST_HOLD_PROMOTE_RENAMED"),
            Err((failed, Some(false))) => return Settled::Uncertain(failed),
            Err((failed, _)) => {
                // Whether the password is the new one is not known: no read takes either.
                let unsettled = Held::Unreadable(SecretFault::Unsettled);
                self.book.publish_staging(Some(unsettled), Staging::None);
                return Settled::Uncertain(failed);
            }
        }
        let placed = Held::Set {
            value: value.clone(),
            changed_at: Some(std::time::SystemTime::now()),
        };
        let promoting = |unlinked_unsynced| Staging::Promoting {
            path: record.path.clone(),
            unlinked_unsynced,
        };
        self.book.publish_staging(Some(placed), promoting(false));
        match self.files.promote_finish() {
            Ok(()) => {
                self.book.publish_staging(None, Staging::None);
                Settled::Promoted(revision)
            }
            Err((failed, unlinked)) => {
                self.book.publish_staging(None, promoting(unlinked));
                Settled::Uncertain(failed)
            }
        }
    }

    /// Row 1: the value is the password now. Hold it in place, and finish the syncs.
    fn finish_spent(&self, looked: &Looked, book: &Staging) -> Settled {
        let OnDisk::Spent { record } = &looked.found else {
            return Settled::Nothing;
        };
        let promoting = |unlinked_unsynced| Staging::Promoting {
            path: record.path.clone(),
            unlinked_unsynced,
        };
        let held = match book {
            Staging::Promoting { .. } => None,
            _ => Some(self.files.read(NodeSecret::TlsPkcs12Password)),
        };
        self.book.publish_staging(held, promoting(false));
        match self.files.promote_finish() {
            Ok(()) => {
                self.book.publish_staging(None, Staging::None);
                Settled::Nothing
            }
            Err((failed, unlinked)) => {
                self.book.publish_staging(None, promoting(unlinked));
                Settled::Uncertain(failed)
            }
        }
    }
}

/// The book of a stage that a settle keeps. The descriptor of the live pair stays with it, so a
/// later settle of this process still reads that file, or keeps the stage.
fn kept_staging(
    found: &OnDisk,
    activated_at: Option<Revision>,
    pinned: Option<Arc<crate::certificates::Pinned>>,
) -> Staging {
    match found {
        OnDisk::Stage { record, value } => Staging::Staged(Arc::new(Stage {
            value: value.clone(),
            record: record.clone(),
            activated_at,
            pinned,
        })),
        found => Staging::of(found),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
