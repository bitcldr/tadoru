//! The new key file of a zone that comes with a change of the configuration, such as the first
//! `[signing]` table of the zone. One decision holds the revision, the version of each zone and the
//! new key file, so a cut leaves all of it or nothing.

use std::cell::RefCell;

use super::*;
use crate::command::Command;
use crate::command::signing::generation::Changing;
use crate::command::signing::owed::{has_key_of, is_done_for};

/// The keys that a change of the configuration brings for one zone.
pub(in crate::command) struct BroughtKeys<'a> {
    pub(in crate::command) zone: ZoneId,
    /// As in [`NewKeys`].
    pub(in crate::command) kind: KeysKind,
    /// As in [`NewKeys`].
    pub(in crate::command) what: &'a str,
    /// As in [`NewKeys`].
    pub(in crate::command) retires: Option<KeyFileId>,
    /// As in [`NewKeys`].
    pub(in crate::command) old_ds: Option<OldDsGone>,
    /// As in [`NewKeys`].
    pub(in crate::command) asks: &'a dyn Fn() -> Result<(), CommandError>,
    /// As in [`NewKeys`], after the guard passed the new files. A save asks it before it has its row,
    /// and once more after it.
    pub(in crate::command) judge: &'a mut dyn FnMut(&KeyBase<'_>) -> Result<(), CommandError>,
    /// As in [`NewKeys`].
    pub(in crate::command) make: &'a mut dyn FnMut(&KeyBase<'_>) -> Result<KeyFile, CommandError>,
}

/// What a change of the configuration with a new key file made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct KeysSaved {
    pub(in crate::command) revision: Revision,
    /// The new key file and the version that it signed first. It has no serial where the key file came
    /// and the version did not. `None` where the key file did not come, or where a restore ended the
    /// change and nothing says it. `problem` says why.
    pub(in crate::command) keys: Option<KeysChanged>,
    /// Why a zone of the change does not serve its new version, where the revision runs all the same.
    /// It can be another zone than the one of the keys.
    pub(in crate::command) problem: Option<String>,
}

/// The keys that a turn has for one zone of its change. It is a trait because [`Bringing`] is invariant
/// over the lifetime of the calls of its caller, and a [`Turn`] lives shorter than that.
pub(in crate::command) trait Brings {
    fn zone(&self) -> &ZoneId;

    /// The key file that leaves, where one gets a retired name.
    fn retires(&self) -> Option<KeyFileId>;

    /// The new file for `base`: the same one in each turn while the base stands.
    ///
    /// # Errors
    ///
    /// The refusal of the caller.
    fn file(&self, base: &KeyBase<'_>) -> Result<Arc<KeyFile>, CommandError>;

    /// What the person asked for, for the row of the command.
    fn asked(&self) -> (KeysKind, &str);
}

/// [`BroughtKeys`] with the file that the first turn made.
struct Bringing<'a>(ZoneId, Option<KeyFileId>, (KeysKind, &'a str), Making<'a>);

type Making<'a> = RefCell<(BroughtKeys<'a>, KeptFile)>;

impl Brings for Bringing<'_> {
    fn zone(&self) -> &ZoneId {
        &self.0
    }

    fn retires(&self) -> Option<KeyFileId> {
        self.1
    }

    fn file(&self, base: &KeyBase<'_>) -> Result<Arc<KeyFile>, CommandError> {
        let (ask, kept) = &mut *self.3.borrow_mut();
        (ask.judge)(base)?;
        kept.of(base, &mut *ask.make)
    }

    fn asked(&self) -> (KeysKind, &str) {
        self.2
    }
}

/// The new key file of a zone whose version a change makes.
#[derive(Debug)]
pub(in crate::command) struct Brought {
    file: Arc<KeyFile>,
    from: Option<KeyFileId>,
    retired: Option<RetiredName>,
}

impl Brought {
    pub(in crate::command::signing) fn file(&self) -> &Arc<KeyFile> {
        &self.file
    }

    /// The key file of before, and the name under which it stays where the change retires it.
    pub(in crate::command::signing) fn before(&self) -> (Option<KeyFileId>, Option<String>) {
        let retired = self.retired.as_ref();
        (self.from, retired.map(|name| String::from(name.as_str())))
    }
}

/// Whether `error` is the answer that the ledger holds for `command`.
pub(in crate::command::signing) fn is_answer_of(error: &CommandError, command: &CommandId) -> bool {
    match error {
        CommandError::AlreadyApplied(applied) => applied.id == *command,
        CommandError::AlreadyFailed { id, .. }
        | CommandError::Unfinished { id, .. }
        | CommandError::NotARevision { id } => id == command,
        _ => false,
    }
}

/// How the words of [`says_of`] start.
pub(in crate::command::signing) const SIGNING_OF: &str = "for the signing of zone ";

/// The words of the row of a save that asks for `what` at `zone`. No other save has a row in this form.
pub(in crate::command::signing) fn says_of(zone: &ZoneId, what: &str) -> String {
    format!("{SIGNING_OF}{zone}: {what}")
}

impl ConfigManager {
    /// Apply `command` as [`ConfigManager::submit`] does, with a new key file for one of its zones.
    /// The zone gets a new signed version by the change. A repeat of the command gets the answer of its
    /// first run.
    ///
    /// # Errors
    ///
    /// Those of [`ConfigManager::submit`], and a refusal of the new keys. The change does not run then,
    /// but for [`CommandError::NotSettled`]. Its prepared files can still wait for their delete, and no
    /// other generation is taken until they went.
    pub(in crate::command) fn save_with_keys(
        &self,
        command: &Command,
        keys: BroughtKeys<'_>,
        now: UnixSeconds,
    ) -> Result<KeysSaved, CommandError> {
        let (zone, asked, asks) = (keys.zone.clone(), (keys.kind, keys.what), keys.asks);
        let old_ds = keys.old_ds.clone();
        let kept = RefCell::new((keys, KeptFile::default()));
        let retires = kept.borrow().0.retires;
        let brings = Bringing(zone.clone(), retires, asked, kept);
        self.in_turns_with(&brings, |guard, turn| {
            turn.says(says_of(&zone, asked.1));
            old_ds.iter().cloned().for_each(|gone| turn.answers(gone));
            let mut tried = match self.hold_asked_with(guard, command, Again::Never) {
                Ok(tried) => tried,
                // Another change can be open, and a repeat gets its answer all the same.
                Err(error) => {
                    let error = self.right_or(asks, error);
                    return match is_answer_of(&error, &command.id) {
                        true => self
                            .saved_keys(command, &zone, asked)?
                            .unwrap_or(Err(error)),
                        false => Err(error),
                    };
                }
            };
            asks()?;
            if let Some(answer) = self.saved_keys(command, &zone, asked)? {
                return answer;
            }
            self.apply_turn(
                tried.generation()?,
                command.clone(),
                Again::Never,
                now.value(),
                turn,
            )?;
            self.saved_keys(command, &zone, asked)?
                .unwrap_or(Err(CommandError::NotSettled {
                    command: command.id.clone(),
                }))
        })
    }

    /// The answer of the ledger to `command`, or `None` for a new one.
    ///
    /// # Errors
    ///
    /// The word of `command` does not allow what its first run did.
    fn saved_keys(
        &self,
        command: &Command,
        zone: &ZoneId,
        asked: (KeysKind, &str),
    ) -> Result<Option<Result<KeysSaved, CommandError>>, CommandError> {
        let Some(row) = self.control.answer_of(&command.id, Again::Never)? else {
            return Ok(None);
        };
        let rollback = crate::command::is_rollback(&command.payload);
        self.ask_stored(&command.authority, &row, rollback)?;
        // A change that was refused before its keys were made says nothing of them.
        if row.state == CommandState::Failed && KeysRow::of(&row).is_none() {
            return Ok(Some(Err(crate::command::repeat_answer(row))));
        }
        let Some(keys) = self.receipt_of((&command.id, zone, asked), Receipt::Save)? else {
            return Ok(None);
        };
        Ok(Some(keys.and_then(|keys| match row.revision {
            Some(revision) => Ok(KeysSaved {
                revision,
                keys: match has_key_of(row.problem.as_deref(), zone) {
                    Some(true) if is_done_for(row.problem.as_deref(), zone) => Some(keys),
                    Some(true) => Some(KeysChanged {
                        serial: None,
                        ..keys
                    }),
                    Some(false) | None => None,
                },
                problem: row.problem,
            }),
            None => Err(CommandError::NotARevision { id: row.id }),
        })))
    }
}

impl Locked<'_> {
    /// Refuse a change that brings keys for a zone that gets no version of it.
    ///
    /// # Errors
    ///
    /// That refusal.
    pub(in crate::command) fn refuse_unused_keys(
        &self,
        changing: &Changing<'_>,
        turn: &Turn<'_>,
    ) -> Result<(), CommandError> {
        match turn.brings().map(Brings::zone) {
            Some(id) if !changing.signs(id) => {
                Err(self.keys_refused(id, "the change gives the zone no signed version"))
            }
            _ => Ok(()),
        }
    }

    /// The new key file for `zone`, which asks for a signature by its new files, where the turn brings
    /// one. It writes nothing of the change. A prepared key file that nothing needs goes first.
    ///
    /// # Errors
    ///
    /// The refusal of the caller, or of what stands at the key file.
    pub(in crate::command::signing) fn brought(
        &self,
        zone: &Zone,
        turn: &Turn<'_>,
    ) -> Result<Option<Brought>, CommandError> {
        let Some(brings) = turn.brings().filter(|brings| brings.zone() == zone.id()) else {
            return Ok(None);
        };
        let (id, apex) = (zone.id(), zone.apex());
        let refused = |end| self.keys_stay(id, end);
        let protected = {
            let held = self.witness_lock();
            let held = held.as_ref().filter(|held| !held.is_behind());
            held.map(|held| held.protected())
        };
        let Some(protected) = protected.filter(|facts| facts.knows_each_name()) else {
            return Err(refused(End::Refused(NotRenewed::NotSettled)));
        };
        if !protected.is_settled(apex) {
            return Err(refused(End::Refused(NotRenewed::NotSettled)));
        }
        let files = self.key_files_open().map_err(refused)?;
        let place = self.in_place((id, apex), &*files, brings.retires(), &protected);
        let place = place.map_err(refused)?;
        let leaves = place.retired.as_ref().and(place.from);
        let revision = files
            .next_revision(id, apex, leaves)
            .map_err(|fault| refused(fault_of(fault)))?;
        let file = brings.file(&KeyBase {
            apex,
            revision,
            from: place.from,
            current: place.current.as_ref(),
        })?;
        if file.apex() != apex || file.revision() != revision {
            return Err(self.keys_refused(id, "the new key file is not one of this change"));
        }
        takes_no_key((id, place.current.as_ref()), place.retired.as_ref(), &file)
            .map_err(refused)?;
        Ok(Some(Brought {
            file,
            from: place.from,
            retired: place.retired,
        }))
    }

    /// The part of the row of the command that says which key file `zone` gets, with the version
    /// `serial` that it signs.
    ///
    /// # Errors
    ///
    /// Where a DS record can name no key of the file.
    pub(in crate::command::signing) fn row_of_brought(
        &self,
        zone: &Zone,
        brought: &Brought,
        serial: u32,
        turn: &Turn<'_>,
    ) -> Result<Option<KeysRow>, CommandError> {
        let Some(brings) = turn.brings() else {
            return Ok(None);
        };
        let done = KeysChanged {
            key: brought.file.identity(),
            serial: Some(serial),
        };
        let zones = (zone, brought.retired.as_ref());
        match row_of(brings.asked(), zones, &brought.file, &done) {
            Some(row) => Ok(Some(row)),
            None => {
                Err(self.keys_refused(zone.id(), "a DS record can name no key of the new key file"))
            }
        }
    }

    /// Prepare the key file of `brought` for `zone` beside the one in place.
    pub(in crate::command::signing) fn prepare_brought(
        &self,
        zone: &Zone,
        brought: &Brought,
    ) -> Result<(), End> {
        let files = self.key_files_open()?;
        let (id, apex) = (zone.id(), zone.apex());
        let prepared = files.prepare(id, apex, brought.from, &brought.file);
        match prepared.map_err(fault_of)? == brought.file.identity() {
            true => Ok(()),
            false => waits("the prepared key file is not the one of this change"),
        }
    }
}
