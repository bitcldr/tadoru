//! The holds of a start.
//!
//! The parent of a name that was served signed can hold a DS record for its keys. So where the set of a
//! start has no signed zone there, or its key file is not the one that signed last, the name is held
//! before anything of the set is served. An adoption passes over the guard, so it can bring such a set.

use std::path::PathBuf;

use dns_proto::Name;
use signer::{KeyFileError, KeyFileId};
use state::{HoldCause, HoldWord, NewHold, StoreError};
use tadoru_core::{Revision, UnixSeconds};
use zone::{SigningPolicy, ZoneId};

use super::guard::{Kind, Named, Protected, metas};
use super::key_read::{KeyRead, Reads};
use crate::command::applying::Purpose;
use crate::command::handles::SigningHandle;
use crate::command::witness::{apex_key, apex_shown};
use crate::command::{CommandError, ConfigManager, KeyFileFault, Locked};
use crate::generation::FileSet;

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// What a start does with a name that was served signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtStart {
    /// The zone is there and signed with the key file that signed last, or it is turned off.
    Stays,
    /// It is signed with that key file, and its table asks for other keys. It serves on.
    TableDiffers,
    /// Nothing reads of its key file, so nothing says that another one is there. It serves on.
    NoKey(KeyRead),
    Hold(HoldWord),
}

/// The word of a hold where `read` is what the key file says and `served` signed last.
fn word_of(read: KeyRead, served: Option<KeyFileId>) -> HoldWord {
    match read {
        KeyRead::Reads(keys) if served == Some(keys.identity) => HoldWord::Node,
        KeyRead::Reads(_) => HoldWord::Archive,
        KeyRead::NotOpen | KeyRead::Missing | KeyRead::Fault(_) => HoldWord::None,
    }
}

/// What a start does with a name where a zone with `policy` is on, whose key file gives `read`. The key
/// file `served` signed last.
fn judge(read: KeyRead, served: Option<KeyFileId>, policy: &SigningPolicy) -> AtStart {
    let agrees = |keys: Reads| match keys.agrees(policy) {
        true => AtStart::Stays,
        false => AtStart::TableDiffers,
    };
    match read {
        KeyRead::Reads(keys) if served.is_none_or(|served| served == keys.identity) => agrees(keys),
        KeyRead::Reads(_) => AtStart::Hold(word_of(read, served)),
        KeyRead::Fault(KeyFileFault::Content(KeyFileError::OtherApex)) => {
            AtStart::Hold(HoldWord::None)
        }
        KeyRead::NotOpen | KeyRead::Missing | KeyRead::Fault(_) => AtStart::NoKey(read),
    }
}

impl SigningHandle<'_> {
    /// Hold each name that was served signed and that the running generation does not serve signed with
    /// the same key file. The start calls it after the recovery and before it publishes anything. With
    /// no pointer there is nothing to judge, and the first generation does it itself.
    ///
    /// # Errors
    ///
    /// The server is stopping, or the pointer does not read. A hold that the store does not take stands
    /// for as long as the process runs, and it is no error.
    pub fn hold_at_start(self, now: UnixSeconds) -> Result<(), CommandError> {
        let applying = self.manager.hold_for(Purpose::Recovery)?;
        let locked = applying.locked();
        // A server that served no name signed reads nothing more.
        let held = locked.witness_lock().as_ref().map(|held| held.protected());
        if held.is_none_or(|names| names.served_names().next().is_none()) {
            return Ok(());
        }
        let Some(running) = self
            .manager
            .generations
            .current()
            .map_err(CommandError::Invalid)?
        else {
            return Ok(());
        };
        locked.hold_changed_names(Some(running), now, |locked| locked.zones_of(running));
        Ok(())
    }
}

/// What the files of a set say of its zones.
#[derive(Debug, Default)]
struct Found {
    zones: Vec<(ZoneId, Named)>,
    /// Why some `zone.toml` does not say its zone, so any name can be the one of that zone.
    unread: Option<String>,
}

impl Found {
    fn of(each: impl Iterator<Item = Result<(ZoneId, Named), String>>) -> Self {
        let mut found = Self::default();
        for one in each {
            match one {
                Ok(zone) => found.zones.push(zone),
                Err(problem) => found.unread = Some(problem),
            }
        }
        found
    }
}

impl ConfigManager {
    /// What each `zone.toml` of the generation `running` says.
    fn zones_of(&self, running: Revision) -> Found {
        let unread = |problem: String| Found {
            zones: Vec::new(),
            unread: Some(problem),
        };
        let record = match self.recorded_generation(running) {
            Ok(Some(record)) => record,
            Ok(None) => return unread(format!("revision {running} has no record that reads")),
            Err(error) => return unread(error.to_string()),
        };
        let entries = record.manifest.iter();
        Found::of(entries.filter_map(|entry| {
            let (meta, id) = metas(std::iter::once(&entry.path)).next()?;
            let named = self.meta_in(running, meta, entry.digest);
            Some(
                named
                    .map(|named| (id, named))
                    .map_err(|error| error.to_string()),
            )
        }))
    }
}

impl Locked<'_> {
    /// [`SigningHandle::hold_at_start`] for the zones of `files`, which this call is about to make the
    /// first generation or an adopted one. `active` is the revision that the pointer names now.
    pub(in crate::command) fn hold_for_adoption(
        &self,
        files: &FileSet,
        active: Option<Revision>,
        now: UnixSeconds,
    ) {
        self.hold_changed_names(active, now, |locked| {
            let named = |(meta, id): (&PathBuf, ZoneId)| {
                let named = locked.named_in(files, meta);
                named
                    .map(|named| (id, named))
                    .ok_or_else(|| format!("{} does not read", meta.display()))
            };
            Found::of(metas(files.keys()).map(named))
        });
    }

    /// Hold each name for which [`Locked::hold_of`] asks it. `zones` gives the zones of the set, and a
    /// server that served no name signed does not ask for them.
    fn hold_changed_names(
        &self,
        active: Option<Revision>,
        now: UnixSeconds,
        zones: impl FnOnce(&Self) -> Found,
    ) {
        let Some(protected) = self.witness_lock().as_ref().map(|held| held.protected()) else {
            return;
        };
        let mut served = protected.served_names().peekable();
        if served.peek().is_none() {
            return;
        }
        let found = zones(self);
        if let Some(problem) = &found.unread {
            tracing::error!(
                problem,
                "a zone.toml does not say its zone, so this start holds no name that has no zone in \
                 the other files. Where the file does not read again in this start, such \
                 a name gives no answer. Else it serves its last signed version, and no key but the one of \
                 that version signs it again. The next start looks again"
            );
        }
        let holds: Vec<NewHold> = served
            .filter_map(|apex| self.hold_of(apex, &protected, &found))
            .collect();
        self.hold_all(active, &holds, now);
    }

    /// The hold that the name `apex` needs before a set of `zones` is served, or `None`. It logs what
    /// a person has to correct at a name that serves on.
    fn hold_of(&self, apex: &[u8], protected: &Protected, found: &Found) -> Option<NewHold> {
        let (name, _) = Name::parse(apex, 0).ok()?;
        let served = protected.served_key(&name);
        let at_name = || {
            found
                .zones
                .iter()
                .filter(|(_, named)| apex_key(&named.apex) == apex)
        };
        let signed = at_name().find_map(|(id, named)| {
            let policy = named
                .policy
                .as_ref()
                .filter(|_| named.kind == Kind::Primary)?;
            Some((id, policy, named.enabled))
        });
        let shown = apex_shown(apex);
        let word = match signed {
            // The save that turns it on asks for the key file that signed last.
            Some((_, _, false)) => return None,
            Some((id, policy, true)) => match judge(self.key_read(id, &name), served, policy) {
                AtStart::Stays => return None,
                AtStart::TableDiffers => {
                    tracing::warn!(
                        zone = id.as_str(),
                        apex = shown,
                        "the table signing of the zone asks for other keys than its key file has, so \
                         the server makes no new signed version. The zone serves the last one only \
                         where its records did not change, and until its signatures end. Put the \
                         table back as it was"
                    );
                    return None;
                }
                AtStart::NoKey(read) => {
                    tracing::warn!(
                        zone = id.as_str(),
                        apex = shown,
                        problem = no_key(read),
                        "the key file of the zone does not read, so the server makes no new signed \
                         version. The zone serves the last one only where its records did not \
                         change, and until its signatures end. Put the key file back"
                    );
                    return None;
                }
                AtStart::Hold(word) => word,
            },
            // The file that does not read can be the one of the zone at this name. A name has one zone, so
            // a zone that is there says that the other file is none of it. If the file reads later in this
            // start, the zone serves its last version, which has the keys that the parent knows.
            None if found.unread.is_some() && at_name().next().is_none() => return None,
            None => {
                // The key file is under the id of the zone that was signed, which the row can say.
                let row = self
                    .witness_lock()
                    .as_ref()
                    .and_then(|held| ZoneId::new(held.row_at(apex)?.zone_id.as_deref()?).ok());
                let ids = at_name().map(|(id, _)| id.clone()).chain(row);
                let words = ids.map(|id| word_of(self.key_read(&id, &name), served));
                let rank = |word: &HoldWord| match word {
                    HoldWord::Node => 2,
                    HoldWord::Archive => 1,
                    HoldWord::None => 0,
                };
                words.max_by_key(rank).unwrap_or(HoldWord::None)
            }
        };
        tracing::error!(
            apex = shown,
            key_file = word.word(),
            "the name was served signed, and the set of this start does not serve it signed with the \
             same key file. So the server holds it, and it gives no answer"
        );
        Some(NewHold {
            apex: apex.to_vec(),
            word,
        })
    }

    /// Hold each name of `holds`, in this process first and then in the store. A write can be on the
    /// disk though it failed, and the read after it can fail too. So each name stays held in this
    /// process until a read of the store shows its hold, and a start writes one that is missing again.
    fn hold_all(&self, active: Option<Revision>, holds: &[NewHold], now: UnixSeconds) {
        if holds.is_empty() {
            return;
        }
        if let Some(held) = self.witness_lock().as_mut() {
            held.hold_for_this_run(holds.iter().map(|hold| hold.apex.clone()));
        }
        let written: Result<(), StoreError> = self.on_store(active, |store, basis| {
            store.hold(holds, HoldCause::KeyFile, basis, now)
        });
        if let Err(error) = written {
            let problem = error.to_string();
            tracing::error!(
                problem,
                count = holds.len(),
                "the serial witness did not take the holds of this start, so they stand for as long \
                 as this process runs, and the next start writes them again"
            );
        }
    }
}

/// Why nothing of a key file reads.
fn no_key(read: KeyRead) -> String {
    match read {
        KeyRead::Missing => String::from("it is not there"),
        KeyRead::Fault(fault) => fault.to_string(),
        KeyRead::NotOpen | KeyRead::Reads(_) => {
            String::from("this process has no way to the key files")
        }
    }
}
