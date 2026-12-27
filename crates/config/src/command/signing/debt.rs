//! What an end of signing leaves: the old files of a zone, and the last sentence for the ledger.
//!
//! The rows of the store say all of it, so nothing is kept in memory, and a stop of the server loses
//! nothing. The zone serves with no signature while its old files are still there. Only a new signature
//! at the name, and a change of its keys, wait for them.

use std::collections::BTreeMap;
use std::sync::Arc;

use dns_proto::Name;
use signer::KeyFileId;
use state::{
    CLEANUP_CANCELLED, Cleanup, DebtEnd, DecisionHead, DecisionKind, DecisionResult, MAX_TEXT,
    SerialWitness, SignedFact, SigningDecision, SigningRows, SigningTarget, StoredTarget,
    TargetState,
};
use tadoru_core::{CommandId, UnixSeconds};
use zone::ZoneId;
use zone::signed_file::FailureClass;
use zone_store::signed_zones::{PlaceError, SignedUnread, Which, read_header};

use super::guard::Protected;
use super::lost::KEYS_DIR;
use super::next_keys::{self, Ended, NextFile};
use super::owed::{BETWEEN, RESTORED};
use super::renew::{End, NotRenewed, refused, waits};
use super::walk::Waits;
use crate::command::witness::apex_key;
use crate::command::{KeyFileFault, KeyRetirement, KeyStand, Locked, RetiredName};

/// Whether each cleanup of a change that was made is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Files {
    Open,
    Over,
}

/// A name whose old files are still there.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Left {
    /// The change that ended its signing.
    command: CommandId,
    /// The zone that it had. Its files have their place by this id and not by the name.
    zone: Option<String>,
}

/// What the ends of signing still have to do, by the rows of the store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::command) struct Owed {
    /// Each name whose old files are still there.
    files: BTreeMap<Vec<u8>, Left>,
    /// Each change of a generation that has no zone to bring to its end any more. Two can name one
    /// apex, so they are beside the files and not in them.
    results: BTreeMap<CommandId, Files>,
}

impl Owed {
    /// Whether old files are still there of the name `apex`, or of the zone `id` at any name.
    pub(super) fn has_files(&self, apex: &[u8], id: &str) -> bool {
        self.files.contains_key(apex)
            || (self.files.values()).any(|left| left.zone.as_deref() == Some(id))
    }

    /// Whether a later try has something to do. A record that `is_told` names has nothing left to say.
    pub(super) fn is_open(&self, is_told: impl Fn(&CommandId) -> bool) -> bool {
        !self.files.is_empty() || self.results.keys().any(|command| !is_told(command))
    }
}

/// What `rows` say of the ends of signing, at a start and after each write.
pub(super) fn entries(rows: &SigningRows) -> Owed {
    let mut owed = Owed::default();
    for line in &rows.targets {
        if line.state == TargetState::Done && line.cleanup == Cleanup::Left {
            let left = Left {
                command: line.command.clone(),
                zone: line.zone_id.clone(),
            };
            owed.files.insert(line.apex.clone(), left);
        }
    }
    for head in &rows.decisions {
        let is_open = (rows.targets.iter())
            .any(|line| line.command == head.command && line.state == TargetState::Owed);
        let has_words = matches!(
            head.kind,
            DecisionKind::Generation { .. } | DecisionKind::Leave
        );
        if !has_words || is_open {
            continue;
        }
        let files = match head.end {
            Some(_) => Files::Over,
            None => Files::Open,
        };
        owed.results.insert(head.command.clone(), files);
    }
    owed
}

/// Whether the clean-up of a zone whose signing ended can delete the signed versions at its place.
enum Versions {
    Nothing,
    /// They are of its name, or they can serve nobody.
    Own,
    /// At least one is of another name, or no file that this build knows, for this reason.
    Stay(String),
}

/// What one signed version says of itself.
pub(super) enum VersionFile {
    Nothing,
    /// Its header is whole, and it has this name.
    Of(Name<'static>),
    /// It is damaged, or behind a mount. It can serve nobody, and it proves no name.
    Nobodys,
    /// This build cannot read whose it is, for this reason.
    Unknown(String),
}

/// What the sentence of a zone whose signing ended says after its id.
pub(super) const ENDED: &str = " ended its signing";

/// The path of the key file of the zone `id`, below the state directory.
fn key_path(id: &str) -> String {
    format!("{KEYS_DIR}/{id}/keys.toml")
}

/// What the ledger says of a zone of a change that was made, or `None` for one with nothing to say.
fn said_of(
    StoredTarget {
        target,
        state,
        cleanup,
        problem,
    }: &StoredTarget,
    is_void: bool,
) -> Option<String> {
    let zone = target.zone_or_empty();
    if *state == TargetState::Failed && !is_void {
        let problem = problem.as_deref().unwrap_or("no reason is recorded");
        return Some(format!("zone {zone}: {problem}"));
    }
    if *state != TargetState::Done || target.fact != SignedFact::End {
        return None;
    }
    let path = key_path(zone);
    let retired = target.retired_name.as_deref();
    let of_key = match (cleanup, retired) {
        (Cleanup::Left, _) => String::from("Its key file is not retired yet"),
        (Cleanup::Done, Some(name)) => {
            format!("Its key file has the name {KEYS_DIR}/{zone}/{name}")
        }
        (Cleanup::Done, None) => String::from("It had no key file"),
        (Cleanup::Missing, _) => format!("Key file missing: {path} was not there"),
        // A cut after the rename leaves the file with its retired name, and the restore can have put
        // another file at the first one. So this says where it can be.
        (Cleanup::Stays, Some(name)) if target.key_note.as_deref() == Some(CLEANUP_CANCELLED) => {
            format!(
                "A restore cancelled the cleanup of the zone. Its key file can be at {path} or have the \
                 name {name}, and nothing signs with it again"
            )
        }
        (Cleanup::Stays, _) => format!(
            "Its key file stays at {path}: {}",
            target
                .key_note
                .as_deref()
                .unwrap_or("no reason is recorded")
        ),
        // An earlier build wrote this for a cleanup that a restore cancelled.
        (Cleanup::None, Some(name)) if is_void => format!(
            "A restore cancelled the cleanup of the zone. Its key file can be at {path} or have the \
             name {name}"
        ),
        (Cleanup::None, _) => return Some(format!("zone {zone}{ENDED}")),
    };
    Some(format!("zone {zone}{ENDED}. {of_key}"))
}

/// The last sentence of `decision`, which was made, as the row of its command holds it: a zone that
/// failed comes before each cleanup, and what the ledger has no room for is cut off.
///
/// A zone that is cut off reads as done. So of those that failed, the one that gets a new key file comes
/// first: a change has one at most, and `has_key_of` and `is_done_for` are asked for that zone alone. For
/// any other zone the text of a cut list is not enough.
pub(super) fn sentence_of(decision: &SigningDecision) -> Option<String> {
    let end = decision.head.end.as_ref();
    let is_void = end.is_some_and(|end| end.result == DecisionResult::Void);
    let first = is_void.then(|| String::from(RESTORED));
    let (mut failed, others): (Vec<_>, Vec<_>) =
        (decision.targets.iter()).partition(|stored| stored.state == TargetState::Failed);
    let has_new_key = |target: &SigningTarget| {
        target.key_after.is_some() && target.key_after != target.key_before
    };
    failed.sort_by_key(|stored| !has_new_key(&stored.target));
    let said = failed.into_iter().chain(others);
    let said = said.filter_map(|stored| said_of(stored, is_void));
    let said: Vec<String> = first.into_iter().chain(said).collect();
    let mut sentence = said.join(BETWEEN);
    sentence.truncate(sentence.floor_char_boundary(MAX_TEXT));
    (!sentence.is_empty()).then_some(sentence)
}

impl Locked<'_> {
    /// Take away the old files of each name whose signing ended, and give the ledger each result that
    /// it does not have yet. A change that an owner still brings to its end is left to that owner.
    /// What fails is tried again later, and no other zone waits for it. It returns no error, so a file that
    /// stays never keeps an open write of a zone, such as a freeze, from its end.
    pub(super) fn pay_debts(&self, now: UnixSeconds) {
        let owed = || Some(self.protected_names()?.owed().clone());
        let is_told = |command: &CommandId| self.renewal_marks.is_told(command);
        let Some(Owed { files, .. }) = owed().filter(|owed| owed.is_open(is_told)) else {
            return;
        };
        let held = self.owner().held();
        // The end of a hold first gives the clients what stands there, and it needs its record for that.
        let leaves = self.unsettled().leaves();
        let is_free = |command: &CommandId| {
            !held.iter().any(|(own, _)| own == command)
                && !leaves.iter().any(|(_, own)| own == command)
        };
        for (apex, Left { command, .. }) in files.iter().filter(|(_, left)| is_free(&left.command))
        {
            if let Err(Waits(problem)) = self.pay(apex, command, now) {
                tracing::warn!(
                    command = command.as_str(),
                    problem,
                    "the old files of a zone whose signing ended are still there. The zone serves, \
                     and the server tries again by itself"
                );
            }
        }
        let results = owed().unwrap_or_default().results.into_iter();
        for (command, files) in results.filter(|(own, _)| is_free(own) && !is_told(own)) {
            if files == Files::Over
                && let Err(Waits(problem)) = self.tell(&command, now)
            {
                tracing::warn!(
                    command = command.as_str(),
                    problem,
                    "the ledger does not have the last sentence of an end of signing. The server tries \
                     again by itself"
                );
            }
        }
    }

    /// Take away the old files of the zone of `command` at `apex`: its signed versions first, and then
    /// its key file, which gets its retired name.
    ///
    /// The store is asked before any file, because a restore can have ended the cleanup and brought
    /// other files to the same place. The running generation is asked before each one too: the files of
    /// a signature at another name have the same place.
    fn pay(&self, apex: &[u8], command: &CommandId, now: UnixSeconds) -> Result<(), Waits> {
        let restore = self.protected_names().and_then(|facts| facts.stands().0);
        let Some(decision) = self.decision_of(command)? else {
            return Ok(());
        };
        let own = |stored: &&StoredTarget| {
            stored.target.apex == apex
                && stored.state == TargetState::Done
                && stored.cleanup == Cleanup::Left
        };
        let Some(StoredTarget { target, .. }) = decision.targets.iter().find(own) else {
            return Ok(());
        };
        if decision.head.restore != restore || decision.head.end.is_some() {
            return Ok(());
        }
        let id = target.zone_id.as_deref().map(ZoneId::new);
        let Some(Ok(id)) = id else {
            return Err(Waits(String::from(
                "the record of the change names no zone",
            )));
        };
        self.is_not_in_use(&id, apex)?;
        match self.version_files(&id, apex)? {
            Versions::Stay(why) => tracing::warn!(
                zone = id.as_str(),
                why,
                "the signed versions at the place of a zone whose signing ended stay, because nothing \
                 says that they are its own"
            ),
            Versions::Nothing | Versions::Own => {
                zone_store::signed_zones::remove(&self.roots.state.path, &id)
                    .map_err(|error| Waits(format!("zone {id}: {error}")))?;
            }
        }
        self.is_not_in_use(&id, apex)?;
        let end = self.key_debt(&id, target)?;
        self.renewal_marks.key_file_changed();
        let active = self.generations.current()?;
        self.on_store(active, |store, basis| {
            store.clean(command, apex, &end, basis, now)
        })?;
        tracing::info!(
            zone = id.as_str(),
            command = command.as_str(),
            "took away the old files of a zone whose signing ended"
        );
        Ok(())
    }

    /// Whose the signed versions at the place of the zone `id` are, by a look at the header of each one. A
    /// damaged one can serve nobody, so it counts as one of `apex`.
    ///
    /// # Errors
    ///
    /// A read that says nothing, which a later look can do.
    fn version_files(&self, id: &ZoneId, apex: &[u8]) -> Result<Versions, Waits> {
        let mut found = Versions::Nothing;
        for which in [Which::Next, Which::Committed] {
            match self.version_file(id, which)? {
                VersionFile::Nothing => {}
                VersionFile::Of(name) if apex_key(&name) == apex => found = Versions::Own,
                VersionFile::Of(name) => {
                    let which = which.name();
                    return Ok(Versions::Stay(format!("{which} is a version of {name}")));
                }
                VersionFile::Nobodys => found = Versions::Own,
                VersionFile::Unknown(why) => return Ok(Versions::Stay(why)),
            }
        }
        Ok(found)
    }

    /// What the signed version `which` of the zone `id` says of itself.
    ///
    /// # Errors
    ///
    /// A read that says nothing, which a later look can do.
    pub(super) fn version_file(&self, id: &ZoneId, which: Which) -> Result<VersionFile, Waits> {
        Ok(match read_header(&self.roots.state.path, id, which) {
            Ok(None) => VersionFile::Nothing,
            Ok(Some(header)) => VersionFile::Of(header.apex().clone()),
            Err(SignedUnread::Place(place)) => match place {
                // The delete crosses no mount either, and it says if there is anything to delete.
                PlaceError::MountPoint(_) | PlaceError::NoBeneath(_) => VersionFile::Nobodys,
                PlaceError::Link(_)
                | PlaceError::NotRegular(_)
                | PlaceError::Directory(_)
                | PlaceError::DirectoryLink(_)
                | PlaceError::NotDirectory(_) => VersionFile::Unknown(place.to_string()),
                place => return Err(Waits(format!("zone {id}: {place}"))),
            },
            Err(unread) => match unread.class() {
                FailureClass::Damaged => VersionFile::Nobodys,
                // Nothing in it tells this build whose it is.
                FailureClass::Foreign => VersionFile::Unknown(unread.to_string()),
                FailureClass::Temporary => return Err(Waits(format!("zone {id}: {unread}"))),
            },
        })
    }

    /// Whether no signature at another name than `apex` has the files of the zone `id`.
    fn is_not_in_use(&self, id: &ZoneId, apex: &[u8]) -> Result<(), Waits> {
        match self.signs_elsewhere(id, apex) {
            Ok(false) => Ok(()),
            Ok(true) => Err(Waits(format!(
                "zone {id} is signed at another name now, so its files are not the old ones"
            ))),
            Err(problem) => Err(Waits(format!("zone {id}: {problem}"))),
        }
    }

    /// Give the key file of `target` its retired name, and say what became of it. A look at
    /// the prepared file beside it comes first. No record names that file, so it stays, and the log says it.
    fn key_debt(&self, id: &ZoneId, target: &SigningTarget) -> Result<DebtEnd, Waits> {
        if let Some(why) = &target.key_note {
            return Ok(DebtEnd::Stays(why.clone()));
        }
        let stays = |why: String| Ok(DebtEnd::Stays(why));
        let retires = target.key_before.zip(target.retired_name.as_deref());
        let retires = match retires.map(|(identity, name)| (identity, RetiredName::new(name))) {
            Some((_, None)) => return stays(String::from("the record names no retired key file")),
            Some((identity, Some(name))) => Some((identity, name)),
            None => None,
        };
        let Some(open) = &self.key_files else {
            return Err(Waits(String::from(
                "nothing opens the key files in this process",
            )));
        };
        let files = open()?;
        if let Some(facts) = self.protected_names() {
            let ended = Ended {
                from: retires
                    .as_ref()
                    .map(|(own, _)| KeyFileId::from_octets(*own)),
                to: None,
            };
            match next_keys::drop_next(&*files, &facts, id, Some(ended))? {
                NextFile::Gone => {}
                stays @ NextFile::Stays(_) => next_keys::say(id, Ok(stays)),
            }
        }
        let Some((identity, name)) = retires else {
            return Ok(DebtEnd::NoFile);
        };
        match files.retire(id, KeyFileId::from_octets(identity), &name) {
            KeyRetirement::Done => Ok(DebtEnd::Retired(identity)),
            KeyRetirement::Missing => Ok(DebtEnd::Missing),
            KeyRetirement::Unknown(fault)
            | KeyRetirement::NotRetired(fault @ KeyFileFault::Step { .. }) => {
                Err(Waits(format!("zone {id}: {fault}")))
            }
            KeyRetirement::NotRetired(fault) => stays(fault.to_string()),
        }
    }

    /// Whether the record of `decision` stays although each of its results is told: it alone says that
    /// the key file at its place is the one of an ended signing, and a later signature must not take
    /// that key again.
    pub(super) fn is_kept(&self, decision: &SigningDecision) -> bool {
        decision
            .targets
            .iter()
            .filter(|stored| stored.cleanup == Cleanup::Stays)
            .any(|stored| !self.lets_go(&stored.target).unwrap_or(false))
    }

    /// Whether nothing asks any more for the word that the key file of `target` stays: a new key of
    /// this server is in its place, or it is proven to be gone or another file. A record with no
    /// identity cannot tell another file. A read that fails proves nothing, and neither does what a
    /// power cut can take back.
    fn lets_go(&self, target: &SigningTarget) -> Result<bool, KeyFileFault> {
        let (Some(Ok(id)), Some(open)) =
            (target.zone_id.as_deref().map(ZoneId::new), &self.key_files)
        else {
            return Ok(false);
        };
        let files = open()?;
        let Some(there) = files.current(&id)? else {
            // No file has the identity of zeros, for a record that names none.
            let before = KeyFileId::from_octets(target.key_before.unwrap_or_default());
            return Ok(files.confirm(&id, None, before)? == KeyStand::From);
        };
        let is_other = (target.key_before).is_some_and(|before| before != *there.octets());
        let is_served = || {
            let served = self.said_name(&id).ok().zip(self.protected_names());
            served.is_some_and(|(named, facts)| facts.served_key(&named.apex) == Some(there))
        };
        Ok((is_other || is_served()) && files.confirm(&id, None, there)? == KeyStand::To)
    }

    /// Name the key file of each record with no identity at a zone for which `decision` put a new key file
    /// in place, before that change is forgotten. The record then says that the new one is another one,
    /// also where no version with its key was ever served. A change that failed after the rename of its
    /// file counts too.
    ///
    /// # Errors
    ///
    /// A read, a sync or a write that failed. The records stay, and the caller asks again.
    pub(super) fn name_ended_keys(&self, decision: &SigningDecision) -> Result<(), Waits> {
        for StoredTarget { target, .. } in &decision.targets {
            let is_new = target.key_after != target.key_before && target.fact != SignedFact::End;
            let (Some(after), true, Some(Ok(id))) = (
                target.key_after.map(KeyFileId::from_octets),
                is_new,
                target.zone_id.as_deref().map(ZoneId::new),
            ) else {
                continue;
            };
            let unnamed = self.kept_at(&id)?.into_iter();
            let mut unnamed = unnamed
                .filter(|(_, kept)| kept.key_before.is_none())
                .peekable();
            let (Some(_), Some(open)) = (unnamed.peek(), &self.key_files) else {
                continue;
            };
            match open().and_then(|files| files.confirm(&id, None, after)) {
                Ok(KeyStand::To) => {}
                Ok(_) => continue,
                Err(fault) if next_keys::is_temporary(fault) => {
                    return Err(Waits(format!("zone {id}: {fault}")));
                }
                // It is not known to be the new one, so it counts as the one of the ended signing.
                Err(fault) => {
                    tracing::warn!(
                        zone = id.as_str(),
                        fault = fault.to_string(),
                        "the new key file of an ended change is not known to be at its place"
                    );
                    continue;
                }
            }
            // The file that the new one replaced. No file has the identity of zeros.
            let before = target.key_before.unwrap_or_default();
            let active = self.generations.current()?;
            for (command, kept) in unnamed {
                self.on_store(active, |store, basis| {
                    store.name_key(&command, &kept.apex, before, basis)
                })?;
            }
            self.renewal_marks.key_file_changed();
        }
        Ok(())
    }

    /// Whether the server is stopped and this process does not hold the serial witness, so its rows come
    /// from a read of the file.
    fn reads_the_file(&self) -> bool {
        self.live.is_none() && self.protected_names().is_none()
    }

    /// The rows of the serial witness, with the server stopped too.
    fn names_to_read(&self) -> Option<Arc<Protected>> {
        match self.reads_the_file() {
            true => self.protected_if_known(),
            false => self.protected_names(),
        }
    }

    /// Each target of an ended signing whose key file stays at the place of the zone `id`.
    fn kept_at(&self, id: &ZoneId) -> Result<Vec<(CommandId, SigningTarget)>, Waits> {
        let Some(facts) = self.names_to_read() else {
            return Err(Waits(String::from(
                "the rows of the serial witness are not known",
            )));
        };
        let mut kept = Vec::new();
        let ends = |head: &&DecisionHead| head.kind != DecisionKind::Keys;
        for head in facts.decisions().iter().filter(ends) {
            let decision = match self.reads_the_file() {
                true => SerialWitness::look_decision(&self.roots.state.path, &head.command)?,
                false => self.decision_of(&head.command)?,
            };
            let targets = decision.into_iter().flat_map(|decision| decision.targets);
            let own = targets.filter(|stored| {
                stored.cleanup == Cleanup::Stays
                    && stored.target.zone_id.as_deref() == Some(id.as_str())
            });
            kept.extend(own.map(|stored| (head.command.clone(), stored.target)));
        }
        Ok(kept)
    }

    /// Refuse the key file `key`, which stands at the place of the zone `id` at `apex`, where it is the
    /// one of an ended signing. Each step that signs with a key of the disk asks here. Nothing says
    /// which key the parent named since, and a person was told that this one is out of use.
    ///
    /// A record with no identity counts for each file at the id, until this server put a new one there.
    /// The key with which the name is served now is never one of them.
    ///
    /// # Errors
    ///
    /// That refusal, and a wait where the records do not read.
    pub(in crate::command::signing) fn refuse_ended_key(
        &self,
        (id, apex): (&ZoneId, &Name<'_>),
        key: KeyFileId,
    ) -> Result<(), End> {
        let Some(facts) = self.names_to_read() else {
            return waits("the rows of the serial witness are not known");
        };
        if facts.served_key(apex) == Some(key) {
            return Ok(());
        }
        let kept = self.kept_at(id).or_else(|Waits(why)| waits(why))?;
        let is_own = |before: [u8; 32]| before == *key.octets();
        if kept
            .iter()
            .any(|(_, kept)| kept.key_before.is_none_or(is_own))
        {
            let path = key_path(id.as_str());
            return refused(NotRenewed::File(format!(
                "its key file {path} is the one of a signing that ended, so nothing signs with it \
                 again. Stop the server, move the file out of the state directory, and keep it. \
                 Then start the server and give the zone a new key"
            )));
        }
        Ok(())
    }
}
