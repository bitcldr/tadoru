//! The import of a key that a person brings. A zone that asks for signing is signed with it, a held name
//! gets the key file alone, and in a zone with no signing policy the key file waits for one.
//!
//! The key comes in its own type, which gives its private octets to the key file alone. No refusal, row
//! or log line has an octet of the input. The row of the change names the public key.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

use dns_proto::{Dnskey, Name};
use sha2::{Digest, Sha256};
use signer::{
    Import, ImportError, KeyFile, KeyFileId, KeyMode, KeyRole, RolloverState, SigningAlgorithm,
};
use state::{KeysKind, KeysRow, Outcome, Recorded};
use tadoru_core::{Again, CommandId, UnixSeconds};
use zone::{PolicyAlgorithm, ZoneId};

use super::guard::meta_of;
use super::keys::brought::says_of;
use super::on::{Asked, KeyOutcome, SignOnError, Start, TurnedOn};
use super::show::word_of;
use super::stands::{InPlace, Stands};
use super::version::algorithm_of;
use crate::command::applying::Purpose;
use crate::command::handles::{SigningHandle, StoppedHandle};
use crate::command::touched::in_time;
use crate::command::witness::hex;
use crate::command::{By, Command, CommandError, ConfigManager, Payload};

/// A private key for the zone `zone`, as one key that signs everything. It has no `Debug`, because it has
/// the key.
pub struct KeyImport {
    pub zone: ZoneId,
    pub key: Import,
    /// The algorithm of the key. `None` is the one that the zone asks for.
    pub algorithm: Option<SigningAlgorithm>,
    /// Whether the caller can retire the key file in place and change the keys of a held name.
    pub may_replace: bool,
    /// The leave for the first write, where a request waits for this import.
    pub first_write: Option<FirstWrite>,
}

/// The leave of one import for its first write. The request that waits for the import takes it back when its
/// time is over, and a write that began goes on to its end. So the answer of that request is true.
#[derive(Debug, Clone)]
pub struct FirstWrite(Arc<Leave>);

#[derive(Debug)]
struct Leave {
    until: Instant,
    state: AtomicU8,
}

const OPEN: u8 = 0;
const BEGAN: u8 = 1;
const TAKEN_BACK: u8 = 2;

impl FirstWrite {
    /// A leave to begin before `until`.
    #[must_use]
    pub fn until(until: Instant) -> Self {
        Self(Arc::new(Leave {
            until,
            state: AtomicU8::new(OPEN),
        }))
    }

    /// Take the leave back. `false` says that the write began already.
    pub fn take_back(&self) -> bool {
        self.moves_to(TAKEN_BACK)
    }

    /// Whether the write can begin now, and it has begun then. The work of the import asks it under the
    /// lock of the applier, right before its first write.
    #[must_use]
    pub fn begins(&self) -> bool {
        if Instant::now() >= self.0.until {
            self.take_back();
        }
        self.moves_to(BEGAN)
    }

    fn moves_to(&self, state: u8) -> bool {
        match self
            .0
            .state
            .compare_exchange(OPEN, state, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => true,
            Err(now) => now == state,
        }
    }
}

/// What an import did. A repeat of its command gets the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyImported {
    /// [`KeyOutcome::Made`] is for the key that came into place.
    pub key: KeyOutcome,
    /// Why the key is not in place, or why something of the zone does not serve.
    pub problem: Option<String>,
}

/// What an import does, by what stands at the zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Way {
    /// The key is in place already, in this file.
    Nothing { file: Option<KeyFileId> },
    /// The key comes for the name `apex`, and this key file leaves. It waits for a policy where `is_alone`
    /// says so.
    Comes {
        apex: Name<'static>,
        retires: Option<KeyFileId>,
        is_alone: bool,
    },
}

/// The public half of an import.
pub(super) struct Brought {
    pub(super) public: Dnskey<'static>,
    pub(super) algorithm: SigningAlgorithm,
    pub(super) may_replace: bool,
}

impl SigningHandle<'_> {
    /// Give the zone of `import` the key that a person brings. A zone that waits for its first version
    /// gets that version by the change. A held name, and a zone that asks for no signing, get the key file
    /// alone. A repeat with the same `id` and the same key gets the answer of the first run.
    ///
    /// # Errors
    ///
    /// [`SignOnError`], with nothing left of the change, but for [`CommandError::NotSettled`]: that
    /// change goes on, and a repeat of the command gets its answer. After a [`CommandError::Storage`] the
    /// key can be in its place too.
    pub fn import_key(
        &self,
        id: &CommandId,
        by: &By,
        import: KeyImport,
    ) -> Result<KeyImported, SignOnError> {
        if !settings::zones::signing_is_open() {
            return Err(SignOnError::NotOpen);
        }
        if self.manager.live.is_none() {
            return Err(SignOnError::NeedsServer);
        }
        self.manager.import_key(id, by, import).map(imported)
    }
}

impl StoppedHandle<'_> {
    /// [`SigningHandle::import_key`] with the server stopped. It makes no signature, so a zone that waits
    /// for its first version is refused. Where an earlier change of the zone is not at its end, the import
    /// is refused too, because only a start ends that. The caller holds the lock of the state root.
    ///
    /// # Errors
    ///
    /// [`SignOnError`], as with the running server. A change that is left open goes on at the next start.
    pub fn import_key(
        &self,
        id: &CommandId,
        by: &By,
        import: KeyImport,
    ) -> Result<KeyImported, SignOnError> {
        if !settings::zones::signing_is_open() {
            return Err(SignOnError::NotOpen);
        }
        if self.manager.live.is_some() {
            return Err(SignOnError::HasServer);
        }
        self.manager.import_key(id, by, import).map(imported)
    }
}

fn imported(done: TurnedOn) -> KeyImported {
    KeyImported {
        key: done.key,
        problem: done.problem,
    }
}

impl ConfigManager {
    fn import_key(
        &self,
        id: &CommandId,
        by: &By,
        import: KeyImport,
    ) -> Result<TurnedOn, SignOnError> {
        let KeyImport {
            zone,
            key,
            algorithm,
            may_replace,
            first_write,
        } = import;
        // Nothing runs it. It names the file of the zone, for the right and for the look at a freeze.
        let payload = Payload::Set {
            path: meta_of(&zone),
            setting: String::from("signing.enabled"),
            value: String::from("true"),
        };
        let command = Command {
            id: id.clone(),
            origin: by.0.clone(),
            authority: by.1.clone(),
            acting: by.2.clone(),
            revision: None,
            payload,
        };
        let algorithm = self.before_load(&command, by, &zone, algorithm)?;
        // With no lock, because the load of an RSA key makes a signature.
        let loaded = key.key(algorithm, KeyRole::Csk, RolloverState::Active);
        let key = loaded.map_err(|fault| SignOnError::NoImport { algorithm, fault })?;
        let brought = Brought {
            public: key.key().dnskey().clone(),
            algorithm,
            may_replace,
        };
        let words = format!(
            "{} {}",
            says_import_of(algorithm),
            says_public(&brought.public)
        );
        let asked = Asked {
            command: &command,
            by,
            zone: &zone,
            question: (KeysKind::Import, &words),
        };
        let look = || self.way_of_import(&zone, &brought, &command.payload);
        let way = match self.starts(&asked, |locked| {
            let way = look()?;
            if let Way::Nothing { file } = way {
                if let Some(file) = file {
                    // The key of an ended signing is in place and signs nothing.
                    let apex = self.declares(&zone)?.declared.apex;
                    let asked = locked.refuse_ended_key((&zone, &apex), file);
                    asked.map_err(|end| self.keys_stay(&zone, end))?;
                }
                if first_write.as_ref().is_some_and(|leave| !leave.begins()) {
                    return Err(CommandError::TooLate.into());
                }
                // Under this lock, or a repeat after another key came would bring this one again.
                self.keep_unchanged(&asked)?;
            }
            Ok(way)
        })? {
            Start::Answered(answer) => return answer,
            Start::Goes(way) => way,
        };
        let &Way::Comes {
            retires, is_alone, ..
        } = &way
        else {
            return Ok(TurnedOn {
                revision: None,
                key: KeyOutcome::InPlaceBefore,
                problem: None,
            });
        };
        let moved = RefCell::new(None);
        let mut key = Some(key);
        let done = self.key_alone(
            &asked,
            (retires, is_alone, None),
            first_write.as_ref(),
            &mut || self.still(&zone, &way, look(), &moved),
            &mut |base| {
                // The first base took the key into its file, and no copy of it is there.
                let Some(key) = key.take() else {
                    *moved.borrow_mut() = Some(SignOnError::Moved(zone.clone()));
                    return Err(self.not_on(&zone, String::from("is not changed")));
                };
                KeyFile::new(base.revision, base.apex, algorithm, KeyMode::Csk, vec![key])
                    .map_err(|error| self.not_on(&zone, format!("does not get this key: {error}")))
            },
        );
        self.ends(&asked, done, moved)
    }

    /// What is asked before the key loads: the right of `by`, and whether the zone can take a key at all.
    /// It gives the algorithm of the key: `named`, or the one of the row for a repeat of `command`, or
    /// the one that `zone` asks for.
    fn before_load(
        &self,
        command: &Command,
        by: &By,
        zone: &ZoneId,
        named: Option<SigningAlgorithm>,
    ) -> Result<SigningAlgorithm, SignOnError> {
        let _applying = self
            .hold_for(Purpose::Command)
            .map_err(CommandError::from)?;
        self.ask_names(command)?;
        self.ask_zone_held(by, zone)?;
        let row = self.control.answer_of(&command.id, Again::Never)?;
        // The row of another command or of another zone says nothing here.
        if let Some(of_row) = row.and_then(|row| algorithm_of_row(&row, zone)) {
            return Ok(named.unwrap_or(of_row));
        }
        let now = self.declares(zone)?.declared;
        let asks = now.policy.map(|policy| algorithm_of(policy.algorithm()));
        if asks.is_none() {
            let protected = self.protected();
            if !protected.knows_each_name() {
                return Err(SignOnError::FactsLost(zone.clone()));
            }
            if protected.is_held(&now.apex) {
                return Err(SignOnError::HeldImport(zone.clone()));
            }
        }
        Ok(named.or(asks).unwrap_or(SigningAlgorithm::EcdsaP256Sha256))
    }

    /// Record that the change which `asked` names found all in place. The caller holds the lock of the
    /// applier since that look.
    pub(super) fn keep_unchanged(&self, asked: &Asked<'_>) -> Result<(), CommandError> {
        let (command, zone) = (asked.command, asked.zone);
        in_time(&command.authority)?;
        let recorded = self.control.record_unchanged(
            &command.id,
            &command.origin,
            &command.acting,
            &says_in_place(zone, asked.question.1),
            zone.as_str(),
            UnixSeconds::new(self.wall_now()),
        )?;
        match recorded {
            Outcome::Recorded(()) => Ok(()),
            // The lock is held since the look at the ledger, so only another process wrote it.
            Outcome::AlreadyRecorded(row) => Err(CommandError::Unfinished {
                id: row.id,
                state: row.state,
            }),
        }
    }

    /// What the import of `brought` into the zone `id` is now. `payload` names the file of the zone.
    ///
    /// The caller holds the lock of the applier.
    pub(super) fn way_of_import(
        &self,
        id: &ZoneId,
        brought: &Brought,
        payload: &Payload,
    ) -> Result<Way, SignOnError> {
        let now = self.declares(id)?;
        let Stands {
            is_held,
            served_key,
            place,
            ..
        } = self.stands(id, &now, payload)?;
        let apex = &now.declared.apex;
        let policy = now.declared.policy.as_ref();
        if policy.is_none() && is_held {
            return Err(SignOnError::HeldImport(id.clone()));
        }
        let split = policy.filter(|policy| policy.split_keys());
        // With no policy each algorithm fits. Turning signing on compares it with the one that is asked.
        let wants = policy.map(|policy| algorithm_of(policy.algorithm()));
        if let Some(wants) = wants.filter(|wants| *wants != brought.algorithm) {
            return Err(SignOnError::OtherImport {
                zone: id.clone(),
                has: brought.algorithm,
                wants,
            });
        }
        let is_signed = !is_held && self.protected().was_served_signed(apex);
        let in_place = place.identity();
        // Before the answer for a key that is in place, or the caller takes that for a signed zone.
        if self.live.is_none() && !is_held && !is_signed && policy.is_some() && split.is_none() {
            return Err(SignOnError::NeedsSignature(id.clone()));
        }
        if let InPlace::Reads(_, Some(public)) = &place
            && *public == brought.public
            && (!is_signed || served_key == in_place)
        {
            return Ok(Way::Nothing { file: in_place });
        }
        if is_signed {
            // Where its own key file went or is another one, a rollover is not the way out.
            return Err(match in_place == served_key {
                true => SignOnError::IsSigned(id.clone()),
                false => SignOnError::OtherKeyFile(id.clone()),
            });
        }
        if is_held && served_key.is_some() && in_place == served_key {
            return Err(SignOnError::HeldOwnKey {
                zone: id.clone(),
                apex: apex.clone(),
            });
        }
        if let Some(split) = split {
            return Err(match split.algorithm() {
                PolicyAlgorithm::RsaSha256 => SignOnError::NoRsaPair(id.clone()),
                _ => SignOnError::SplitKeys {
                    zone: id.clone(),
                    is_held,
                },
            });
        }
        if !is_held && policy.is_some() {
            // A key that waits signs nothing. The change that turns signing on asks.
            self.has_no_open_end(id, apex)?;
        }
        if let InPlace::Refused(fault) = place {
            return Err(SignOnError::KeyRefused {
                zone: id.clone(),
                fault,
            });
        }
        if (is_held || in_place.is_some()) && !brought.may_replace {
            return Err(SignOnError::NeedsAdmin(id.clone()));
        }
        Ok(Way::Comes {
            apex: apex.clone(),
            retires: in_place,
            is_alone: policy.is_none(),
        })
    }
}

/// The public key in words, by its digest.
pub(super) fn says_public(key: &Dnskey<'_>) -> String {
    format!(
        "SHA-256 of the public key {}",
        hex(&Sha256::digest(key.public_key()))
    )
}

/// The words of an import, up to its key.
fn says_import_of(algorithm: SigningAlgorithm) -> String {
    format!("import of a key: algorithm {},", word_of(algorithm))
}

/// The words of the row of a change that asks for `what` and found its key in place. No other row has them.
pub(super) fn says_in_place(zone: &ZoneId, what: &str) -> String {
    format!("{}, which was in place already", says_of(zone, what))
}

const ALGORITHMS: [SigningAlgorithm; 3] = [
    SigningAlgorithm::EcdsaP256Sha256,
    SigningAlgorithm::Ed25519,
    SigningAlgorithm::RsaSha256,
];

/// The algorithm with the number `value` of the DNSKEY record.
pub(super) fn algorithm_of_value(value: u8) -> Option<SigningAlgorithm> {
    let mut known = ALGORITHMS.into_iter();
    known.find(|known| known.algorithm().value() == value)
}

/// The algorithm of the key that the command of `row` brought, where it is an import into `zone`.
fn algorithm_of_row(row: &Recorded, zone: &ZoneId) -> Option<SigningAlgorithm> {
    let keys = KeysRow::of(row);
    ALGORITHMS.into_iter().find(|known| match &keys {
        Some(keys) => {
            keys.kind == KeysKind::Import
                && keys.zone == zone.as_str()
                && keys.algorithm == known.algorithm().value()
        }
        None => {
            row.revision.is_none()
                && row
                    .summary
                    .starts_with(&says_of(zone, &says_import_of(*known)))
        }
    })
}

/// What a refusal of a key of `algorithm` says of the form of its file.
pub(super) const fn own_part(algorithm: SigningAlgorithm) -> &'static str {
    match algorithm {
        SigningAlgorithm::EcdsaP256Sha256 => {
            ". The file of such a key needs its public part inside: openssl ec -in old.pem | openssl \
             pkcs8 -topk8 -nocrypt -out key.pem"
        }
        SigningAlgorithm::Ed25519 | SigningAlgorithm::RsaSha256 => "",
    }
}

/// The words of a refusal of a key of `algorithm`.
pub(super) fn says_no_import(algorithm: SigningAlgorithm, fault: &ImportError) -> String {
    let own = own_part(algorithm);
    format!(
        "this is no key of {} ({fault}). If it is a key of another algorithm, name it with \
         --algorithm{own}",
        word_of(algorithm)
    )
}
