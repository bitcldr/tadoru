//! A name that leaves the signed state by a generation: its permission, what its target says, and what
//! becomes of its key file.
//!
//! The guard judges the permission, and the plan of the same save uses it. No other path makes one, so
//! no zone leaves by an answer from before: a hold, a generation or a restore can have come since.

use std::marker::PhantomData;

use dns_proto::Name;
use settings::error::ConfigError;
use signer::{KeyFileError, KeyFileId, KeyFileVerdict};
use state::{
    BaseRow, Frames, JournalEnd, NewRow, Permission, SignedFact, SigningHold, SigningTarget,
    TargetRow,
};
use tadoru_core::{CommandId, Revision};
use zone::ZoneId;

use super::ds_gone::Judged;
use super::guard::meta_of;
use super::key_look::says_nothing;
use super::lost::KEYS_DIR;
use super::preview::KeySeen;
use super::renew::End;
use super::transition::Way;
use crate::command::witness::apex_key;
use crate::command::{CommandError, KeyFileFault, Locked, RetiredName};

/// Why a key file of a later form stays.
pub(super) const LATER_FORM: &str = "a later version of the server made it";

/// One permission, for one use: this command ends the signing of this name, on this hold and this
/// generation. It lives no longer than the lock under which it was judged.
pub(in crate::command) struct Granted<'a> {
    command: CommandId,
    apex: Name<'static>,
    hold: Option<SigningHold>,
    active: Revision,
    permission: Permission,
    /// The key file that has to be there, where a person saw it.
    key: Option<KeySeen>,
    /// What the looks judged, where they permit it. The decision asks it again.
    judged: Option<Judged>,
    lock: PhantomData<&'a ()>,
}

impl Granted<'_> {
    /// This permission for the key file `key` alone, which a person saw. No file is one of them.
    pub(super) fn on_key(self, key: KeySeen) -> Self {
        Self {
            key: Some(key),
            ..self
        }
    }

    /// Whether `key` is the key file that the person saw, where this is a permission for one alone.
    fn is_for_key(&self, key: &KeyEnd) -> bool {
        let seen = self.key.as_ref();
        seen.is_none_or(|seen| *seen == key.found().map(Ok))
    }

    pub(super) fn command(&self) -> &CommandId {
        &self.command
    }

    /// The target that ends the signing of `apex` with no zone that changes, over the row `base`, where
    /// this is the permission for that name, the hold `hold` and the generation `active`. `files` is the
    /// zone whose old files go, and what becomes of its key file. `None` where it is not.
    pub(super) fn leaves_held(
        self,
        apex: &Name<'_>,
        (hold, active): (Option<&SigningHold>, Revision),
        base: Option<BaseRow>,
        files: Option<(ZoneId, KeyEnd)>,
    ) -> Option<SigningTarget> {
        if self.apex != *apex || self.hold.as_ref() != hold || self.active != active {
            return None;
        }
        let (zone, key) = files.unzip();
        let key = key.unwrap_or(KeyEnd::NoFile);
        if !self.is_for_key(&key) {
            return None;
        }
        let (key_before, retired_name, key_note) = key.parts();
        Some(SigningTarget {
            apex: apex_key(apex),
            zone_id: zone.map(|id| id.as_str().to_owned()),
            base,
            row: TargetRow::Stays,
            fact: SignedFact::End,
            ends_hold: hold.map(|hold| hold.restore),
            source: None,
            key_before,
            key_after: None,
            frames: None,
            end: None,
            permission: Some(self.permission),
            retired_name,
            key_note,
            rollover: None,
        })
    }

    /// This permission of the looks, which rests on `judged`.
    pub(super) fn on_judged(self, judged: Judged) -> Self {
        Self {
            judged: Some(judged),
            ..self
        }
    }
}

/// A name that a generation takes out of the signed state.
pub(in crate::command) struct Leaving<'a> {
    granted: Granted<'a>,
    apex: Name<'static>,
    /// The zone of before. Its signed files and its key file are under this id.
    id: ZoneId,
    /// The same zone stays at the name and serves with no signature.
    goes_on: bool,
}

impl std::fmt::Debug for Leaving<'_> {
    /// Without the permission, whose text comes from outside.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Leaving")
            .field("apex", &self.apex)
            .field("id", &self.id)
            .field("goes_on", &self.goes_on)
            .finish_non_exhaustive()
    }
}

/// The version that a zone serves right after its signing ended.
#[derive(Debug, Clone)]
pub(in crate::command) struct Unsigned {
    pub(in crate::command) zone: ZoneId,
    pub(in crate::command) row: NewRow,
    /// The digest of its source.
    pub(in crate::command) source: [u8; 32],
    /// The transactions that move its serial, for a zone whose journal has more than its files. Nothing
    /// is in the journal before the change is made.
    pub(in crate::command) added: Option<(Frames, JournalEnd)>,
}

/// What the record of the change says of the key file of a zone that leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum KeyEnd {
    Retire(KeyFileId, RetiredName),
    NoFile,
    /// It can be the key of something else, so it stays, with why.
    Stays(KeyFileId, String),
}

impl KeyEnd {
    /// The key file that was at the place.
    const fn found(&self) -> Option<KeyFileId> {
        match self {
            Self::Retire(identity, _) | Self::Stays(identity, _) => Some(*identity),
            Self::NoFile => None,
        }
    }

    /// The identity of the key file, its retired name, and why it stays.
    fn parts(self) -> (Option<[u8; 32]>, Option<String>, Option<String>) {
        match self {
            Self::Retire(identity, name) => (
                Some(*identity.octets()),
                Some(name.as_str().to_owned()),
                None,
            ),
            Self::NoFile => (None, None, None),
            Self::Stays(_, why) => (None, None, Some(why)),
        }
    }
}

impl<'a> Leaving<'a> {
    pub(super) fn new(granted: Granted<'a>, id: ZoneId, apex: Name<'static>, way: &Way) -> Self {
        Self {
            granted,
            apex,
            id,
            goes_on: *way == Way::Off,
        }
    }

    pub(super) fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    pub(super) fn id(&self) -> &ZoneId {
        &self.id
    }

    /// What the looks judged, where they permit the end.
    pub(super) fn judged(&self) -> Option<&Judged> {
        self.granted.judged.as_ref()
    }

    /// The zone that stays at the name and serves with no signature.
    pub(super) fn goes_on(&self) -> Option<&ZoneId> {
        self.goes_on.then_some(&self.id)
    }

    /// The target of this name in the decision of `command`, over the row `base`, where the permission
    /// is one for this command, this name, the hold that stands, the generation that runs and the key
    /// file `key`. `None` where it is not.
    fn target(
        self,
        (command, hold, active): (&CommandId, Option<&SigningHold>, Option<Revision>),
        base: Option<BaseRow>,
        unsigned: Option<&Unsigned>,
        key: KeyEnd,
    ) -> Option<SigningTarget> {
        if !self.granted.is_for_key(&key) {
            return None;
        }
        let Granted {
            command: of,
            apex,
            hold: held,
            active: ran,
            permission,
            key: _,
            judged: _,
            lock: _,
        } = self.granted;
        if of != *command || apex != self.apex || held.as_ref() != hold || Some(ran) != active {
            return None;
        }
        let (key_before, retired_name, key_note) = key.parts();
        let (frames, end) = unsigned.and_then(|one| one.added.clone()).unzip();
        Some(SigningTarget {
            apex: apex_key(&self.apex),
            zone_id: Some(self.id.as_str().to_owned()),
            base,
            row: unsigned.map_or(TargetRow::Stays, |one| TargetRow::Unsigned(one.row)),
            fact: SignedFact::End,
            ends_hold: hold.map(|hold| hold.restore),
            source: unsigned.map(|one| one.source),
            key_before,
            key_after: None,
            frames,
            end,
            permission: Some(permission),
            retired_name,
            key_note,
            rollover: None,
        })
    }
}

impl Locked<'_> {
    /// The permission of `command` to end the signing of `apex`, on the hold and the generation that
    /// stand now.
    pub(super) fn grant<'s>(
        &'s self,
        apex: &Name<'static>,
        (command, active): (&CommandId, Revision),
        hold: Option<SigningHold>,
        permission: Permission,
    ) -> Granted<'s> {
        Granted {
            command: command.clone(),
            apex: apex.clone(),
            hold,
            active,
            permission,
            key: None,
            judged: None,
            lock: PhantomData,
        }
    }

    /// The target of the name of `leaving`, which `command` takes out of the signed state while
    /// `active` runs. `unsigned` is what its zone serves after that, where one stays.
    ///
    /// # Errors
    ///
    /// A key file that nothing says enough of, and a permission for something else.
    pub(super) fn leaving_target(
        &self,
        leaving: Leaving<'_>,
        (command, active): (&CommandId, Option<Revision>),
        base: Option<BaseRow>,
        unsigned: Option<&Unsigned>,
    ) -> Result<SigningTarget, CommandError> {
        let key = self.key_end(&leaving.id, &leaving.apex)?;
        let held = self.witness_lock().as_ref().map(|held| held.protected());
        let hold = held.and_then(|facts| facts.hold(&leaving.apex));
        let id = leaving.id.clone();
        let target = leaving.target((command, hold.as_ref(), active), base, unsigned, key);
        target.ok_or_else(|| {
            let changed = "what permits the end of its signing is not for what stands now. Send the \
                           change again";
            self.unsigned(&id, End::Waits(String::from(changed)))
        })
    }

    /// What becomes of the key file of the zone `id` at `apex`, whose signing ends. It moves nothing.
    ///
    /// # Errors
    ///
    /// A file that nothing says enough of. The change is then refused, because a record with a wrong
    /// word of the key file would leave a key that no one looks for.
    pub(super) fn key_end(&self, id: &ZoneId, apex: &Name<'_>) -> Result<KeyEnd, CommandError> {
        let Some(open) = &self.key_files else {
            let closed = "this command cannot read its key file. Start the server first";
            return Err(self.unsigned(id, End::Waits(String::from(closed))));
        };
        let refused = |fault| self.key_file_stops(id, apex, fault);
        let files = open().map_err(refused)?;
        let Some(look) = files.look(id, apex).map_err(refused)? else {
            return Ok(KeyEnd::NoFile);
        };
        let identity = look.identity;
        match look.keys {
            Ok(_) => {}
            Err(KeyFileError::Version) => {
                return Ok(KeyEnd::Stays(identity, String::from(LATER_FORM)));
            }
            Err(KeyFileError::OtherApex) => {
                let of = look.apex.map(|of| of.to_string());
                let of = of.unwrap_or_else(|| String::from("another zone"));
                return Ok(KeyEnd::Stays(identity, format!("it is a key of {of}")));
            }
            // No build reads it as a key, or this one cannot load it. The new name loses nothing.
            Err(error)
                if matches!(error, KeyFileError::Key(_))
                    || KeyFileVerdict::of(&Err(error)) == KeyFileVerdict::Damaged => {}
            Err(error) => return Err(refused(error.into())),
        }
        match files.retired_name(id, apex, identity) {
            Ok(name) => Ok(KeyEnd::Retire(identity, name)),
            Err(KeyFileFault::Content(KeyFileError::Version)) => {
                Ok(KeyEnd::Stays(identity, String::from(LATER_FORM)))
            }
            Err(fault) => Err(refused(fault)),
        }
    }

    /// The refusal of an end of signing for the key file of the zone `id`.
    fn key_file_stops(&self, id: &ZoneId, apex: &Name<'_>, fault: KeyFileFault) -> CommandError {
        let path = format!("{KEYS_DIR}/{id}/keys.toml");
        if says_nothing(fault) {
            let why = format!("its key file {path} does not say what it is ({fault}). Try again");
            return self.unsigned(id, End::Waits(why));
        }
        CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path.join(meta_of(id)),
            "signing",
            format!(
                "belongs to zone {id} at {apex}, whose signing cannot end while its key file {path} \
                 is refused: {fault}. Correct the file. Or run this in the state directory, and keep \
                 the file: mv -n {path} {path}.kept"
            ),
        ))
    }
}
