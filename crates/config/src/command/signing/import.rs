//! The import of a key that a person brings, into a zone that asks for signing or whose name is held.
//!
//! The key comes in its own type, which gives its private octets to the key file alone. No refusal, row
//! or log line has an octet of the input. The row of the change names the public key.

use std::cell::RefCell;

use dns_proto::Dnskey;
use sha2::{Digest, Sha256};
use signer::{
    Import, ImportError, KeyFile, KeyFileId, KeyMode, KeyRole, RolloverState, SigningAlgorithm,
};
use state::{KeysKind, KeysRow};
use tadoru_core::{Again, CommandId};
use zone::ZoneId;

use super::guard::meta_of;
use super::on::{Asked, KeyOutcome, SignOnError, Start, TurnedOn};
use super::show::word_of;
use super::stands::{InPlace, Stands};
use super::version::algorithm_of;
use crate::command::applying::Purpose;
use crate::command::handles::SigningHandle;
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// The key is in place already, in this file.
    Nothing { file: Option<KeyFileId> },
    /// The key comes, and this key file leaves.
    Comes { retires: Option<KeyFileId> },
}

/// The public half of an import.
struct Brought {
    public: Dnskey<'static>,
    algorithm: SigningAlgorithm,
    may_replace: bool,
}

impl SigningHandle<'_> {
    /// Give the zone of `import` the key that a person brings. A zone that waits for its first version
    /// gets that version by the change, and a held name gets the key file alone. A repeat with the same
    /// `id` and the same key gets the answer of the first run.
    ///
    /// # Errors
    ///
    /// [`SignOnError`], with nothing left of the change, but for [`CommandError::NotSettled`]: that
    /// change goes on, and a repeat of the command gets its answer.
    pub fn import_key(
        &self,
        id: &CommandId,
        by: &By,
        import: KeyImport,
    ) -> Result<KeyImported, SignOnError> {
        if !settings::zones::signing_is_open() {
            return Err(SignOnError::NotOpen);
        }
        let done = self.manager.import_key(id, by, import)?;
        Ok(KeyImported {
            key: done.key,
            problem: done.problem,
        })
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
        let algorithm = match algorithm {
            Some(algorithm) => algorithm,
            None => self.algorithm_of_import(&command, by, &zone)?,
        };
        // With no lock, because the load of an RSA key makes a signature.
        let loaded = key.key(algorithm, KeyRole::Csk, RolloverState::Active);
        let key = loaded.map_err(|fault| SignOnError::NoImport { algorithm, fault })?;
        let brought = Brought {
            public: key.key().dnskey().clone(),
            algorithm,
            may_replace,
        };
        let words = format!(
            "import of a key: algorithm {}, SHA-256 of the public key {}",
            word_of(algorithm),
            hex(&Sha256::digest(brought.public.public_key())),
        );
        let asked = Asked {
            command: &command,
            zone: &zone,
            question: (KeysKind::Import, &words),
        };
        let look = || self.way_of_import(&zone, &brought, &command.payload);
        let way = match self.starts(&asked, by, |locked| {
            let way = look()?;
            if let Way::Nothing { file: Some(file) } = way {
                // The key of an ended signing is in place and signs nothing.
                let apex = self.declares(&zone)?.declared.apex;
                let asked = locked.refuse_ended_key((&zone, &apex), file);
                asked.map_err(|end| self.keys_stay(&zone, end))?;
            }
            Ok(way)
        })? {
            Start::Answered(answer) => return answer,
            Start::Goes(way) => way,
        };
        let Way::Comes { retires } = way else {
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
            retires,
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

    /// The algorithm of an import that names none: the one of the row, for a repeat of `command`, else the
    /// one that `zone` asks for.
    fn algorithm_of_import(
        &self,
        command: &Command,
        by: &By,
        zone: &ZoneId,
    ) -> Result<SigningAlgorithm, SignOnError> {
        let _applying = self
            .hold_for(Purpose::Command)
            .map_err(CommandError::from)?;
        self.ask_names(command)?;
        self.ask_zone_held(by, zone)?;
        let row = self.control.answer_of(&command.id, Again::Never)?;
        let of_row = row.as_ref().and_then(KeysRow::of).and_then(|keys| {
            [
                SigningAlgorithm::EcdsaP256Sha256,
                SigningAlgorithm::Ed25519,
                SigningAlgorithm::RsaSha256,
            ]
            .into_iter()
            .find(|known| known.algorithm().value() == keys.algorithm)
        });
        if let Some(algorithm) = of_row {
            return Ok(algorithm);
        }
        let policy = self.declares(zone)?.declared.policy;
        Ok(policy.map_or(SigningAlgorithm::EcdsaP256Sha256, |policy| {
            algorithm_of(policy.algorithm())
        }))
    }

    /// What the import of `brought` into the zone `id` is now. `payload` names the file of the zone.
    ///
    /// The caller holds the lock of the applier.
    fn way_of_import(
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
        let Some(policy) = now.declared.policy else {
            return Err(match is_held {
                true => SignOnError::HeldImport(id.clone()),
                false => SignOnError::NotAsked(id.clone()),
            });
        };
        if policy.split_keys() {
            return Err(SignOnError::SplitKeys(id.clone()));
        }
        let wants = algorithm_of(policy.algorithm());
        if wants != brought.algorithm {
            return Err(SignOnError::OtherImport {
                zone: id.clone(),
                has: brought.algorithm,
                wants,
            });
        }
        let is_signed = !is_held && self.protected().was_served_signed(apex);
        let in_place = place.identity();
        if let InPlace::Reads(_, Some(public)) = &place
            && *public == brought.public
            && (!is_signed || served_key == in_place)
        {
            return Ok(Way::Nothing { file: in_place });
        }
        if is_signed {
            return Err(SignOnError::IsSigned(id.clone()));
        }
        if is_held {
            if served_key.is_some() && in_place == served_key {
                return Err(SignOnError::HeldOwnKey {
                    zone: id.clone(),
                    apex: apex.clone(),
                });
            }
        } else {
            self.has_no_open_end(apex)?;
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
        Ok(Way::Comes { retires: in_place })
    }
}

/// The words of a refusal of a key of `algorithm`.
pub(super) fn says_no_import(algorithm: SigningAlgorithm, fault: &ImportError) -> String {
    let own = match algorithm {
        SigningAlgorithm::EcdsaP256Sha256 => {
            ". The file of such a key needs its public part inside: openssl ec -in old.pem | openssl \
             pkcs8 -topk8 -nocrypt -out key.pem"
        }
        SigningAlgorithm::Ed25519 | SigningAlgorithm::RsaSha256 => "",
    };
    format!(
        "this is no key of {} ({fault}). If it is a key of another algorithm, name it with \
         --algorithm{own}",
        word_of(algorithm)
    )
}
