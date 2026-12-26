//! What a person has to know of the signing of one zone: its keys, the DS records for the parent,
//! what serves, and what needs a look. It writes nothing, signs nothing and asks no clock.

use dns_proto::{Dnskey, Ds, Name, Serial};
use signer::{DsError, KeyFile, KeyRole, RolloverState, SigningAlgorithm};
use state::SigningHold;
use tadoru_core::Clock;
use zone::{Origin, ZoneId};

#[cfg(doc)]
use crate::command::KeyFiles;
use crate::command::handles::SigningHandle;
use crate::command::{ConfigManager, KeyFileFault, RetiredFiles};

/// The signing of one zone. It has the public part of each key and nothing else of a key file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningShown {
    pub apex: Name<'static>,
    pub state: ShownState,
    /// The keys of `keys.toml`, in the order of the file. It is empty where no file is there, and
    /// where `key_fault` says why the file gives none.
    pub keys: Vec<PublicKey>,
    pub key_fault: Option<KeyFileFault>,
    /// The DS record of each key that the parent can name.
    pub ds: Vec<(Ds<'static>, DsState)>,
    /// The hold of the name. With [`SignWarning::FactsUnknown`], `None` does not say that none is there.
    pub hold: Option<SigningHold>,
    /// The served serial and the one of the source, where a signed version serves.
    pub serials: Option<(Serial, Serial)>,
    /// The retired key files, or why nothing lists them.
    pub retired: Result<RetiredFiles, KeyFileFault>,
    pub warnings: Vec<SignWarning>,
}

/// The public part of a key and its place in a rollover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub dnskey: Dnskey<'static>,
    pub algorithm: SigningAlgorithm,
    pub role: KeyRole,
    pub state: RolloverState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShownState {
    /// The zone asks for no signature and has no key that reads.
    NotSigned,
    /// The key is in its place, and the zone asks for no signature.
    KeyReady,
    /// The zone asks for a signature and serves none, with the reason.
    Waits(String),
    /// The zone asks for no signature and answers nothing, with the reason.
    Stopped(String),
    Signed,
    /// The name is held, whatever else is true of the zone.
    Held,
}

/// How far a DS record of the parent is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsState {
    /// Nothing proved yet that each server and each cache has the signed zone, so the record must
    /// not go to the parent.
    Wait,
}

/// What does not stop the signing and needs a look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignWarning {
    /// Nothing says which names were served signed or are held, so this one can be.
    FactsUnknown,
    /// The host has no proof of its time, so no wait ends after a start before a person says so.
    NoProofOfTime,
    /// With no contact, a secondary can serve signatures that ended. Both are in seconds.
    ExpireTooLong { expire: u32, at_most: u32 },
    /// A retired key file stays on the disk with no end, and no backup has it.
    RetiredKeys,
}

/// Why the signing of a zone is not shown.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShowError {
    #[error("nothing says which name the zone {zone} has: {problem}")]
    NoZone { zone: ZoneId, problem: String },
    #[error("the key files are not open")]
    NotOpen,
    #[error(transparent)]
    Ds(#[from] DsError),
}

/// The reason of a zone that asks for a signature and that no set of this process holds.
const NOT_SERVED: &str = "the server does not serve the zone now";

/// What the zone is, apart from its keys.
struct Facts {
    apex: Name<'static>,
    policy: Option<zone::SigningPolicy>,
    /// `None` where no set of this process holds the zone.
    served: Option<Served>,
}

struct Served {
    stopped: Option<String>,
    is_signed: bool,
    serials: (Serial, Serial),
    expire: u32,
}

impl SigningHandle<'_> {
    /// The signing of the zone `id`, where `gate` is what the server knows of its time. With the
    /// server stopped, the generations say the name of the zone, and the caller holds the lock of
    /// the state root.
    ///
    /// The caller excludes each other writer of the key files, as [`KeyFiles`] asks. Else a change of
    /// keys can be between its two renames, and the answer has no key and no reason.
    ///
    /// # Errors
    ///
    /// [`ShowError`]. Key files that do not open, read or list are none, because the rest of the answer
    /// says what a person needs then.
    pub fn shown(&self, id: &ZoneId, gate: Clock) -> Result<SigningShown, ShowError> {
        let facts = self.manager.facts_of(id)?;
        let open = self.manager.key_files.as_ref().ok_or(ShowError::NotOpen)?;
        let (read, retired) = match open() {
            Ok(files) => (files.read(id, &facts.apex), files.retired(id)),
            Err(fault) => (Err(fault), Err(fault)),
        };
        let (file, key_fault) = match read {
            Ok(file) => (file, None),
            Err(fault) => (None, Some(fault)),
        };
        let protected = self.manager.protected_if_known();
        let is_known = protected
            .as_ref()
            .is_some_and(|names| names.knows_each_name());
        let hold = protected.and_then(|names| names.hold(&facts.apex));
        let keys = file.as_ref().map(KeyFile::keys).unwrap_or_default();
        let ds = keys
            .iter()
            .filter(|key| key.can_have_a_ds())
            .map(|key| Ok((key.key().ds(&facts.apex)?, DsState::Wait)))
            .collect::<Result<_, DsError>>()?;
        let state = state_of(&facts, hold.is_some(), !keys.is_empty());
        let served = facts.served.as_ref();
        Ok(SigningShown {
            serials: served
                .filter(|served| served.is_signed && served.stopped.is_none())
                .map(|served| served.serials),
            keys: keys
                .iter()
                .map(|key| PublicKey {
                    dnskey: key.key().dnskey().clone(),
                    algorithm: key.key().algorithm(),
                    role: key.key().role(),
                    state: key.state(),
                })
                .collect(),
            warnings: warnings(&facts, is_known, &retired, gate),
            apex: facts.apex,
            state,
            key_fault,
            ds,
            hold,
            retired,
        })
    }
}

fn state_of(facts: &Facts, is_held: bool, has_key: bool) -> ShownState {
    if is_held {
        return ShownState::Held;
    }
    let stopped = facts
        .served
        .as_ref()
        .and_then(|served| served.stopped.clone());
    if facts.policy.is_none() {
        return match (stopped, has_key) {
            (Some(reason), _) => ShownState::Stopped(reason),
            (None, true) => ShownState::KeyReady,
            (None, false) => ShownState::NotSigned,
        };
    }
    match (&facts.served, stopped) {
        (None, _) => ShownState::Waits(NOT_SERVED.to_owned()),
        (Some(_), Some(reason)) => ShownState::Waits(reason),
        (Some(_), None) => ShownState::Signed,
    }
}

fn warnings(
    facts: &Facts,
    is_known: bool,
    retired: &Result<RetiredFiles, KeyFileFault>,
    gate: Clock,
) -> Vec<SignWarning> {
    let mut warnings = Vec::new();
    if !is_known {
        warnings.push(SignWarning::FactsUnknown);
    }
    if gate == Clock::Assumed {
        warnings.push(SignWarning::NoProofOfTime);
    }
    if let (Some(policy), Some(served)) = (&facts.policy, &facts.served) {
        let (expire, at_most) = (served.expire, longest_expire(policy.signature_days()));
        if expire > at_most {
            warnings.push(SignWarning::ExpireTooLong { expire, at_most });
        }
    }
    if retired.as_ref().is_ok_and(|retired| retired.total > 0) {
        warnings.push(SignWarning::RetiredKeys);
    }
    warnings
}

/// The longest EXPIRE, in seconds, with which a secondary drops its copy before a signature of it
/// ends. A renewal comes at half the life of a signature, and one day is for its retries and the lag
/// of the secondary.
fn longest_expire(signature_days: u16) -> u32 {
    const DAY: u32 = 86_400;
    (u32::from(signature_days) * DAY / 2).saturating_sub(DAY)
}

impl ConfigManager {
    /// The zone `id` as this process serves it, else as the generations name it.
    fn facts_of(&self, id: &ZoneId) -> Result<Facts, ShowError> {
        let snapshot = self.live.as_ref().map(|live| live.snapshot());
        let served = snapshot.as_ref().and_then(|snapshot| {
            let mut zones = snapshot.zones.iter();
            zones.find(|zone| zone.origin() == Origin::Operator && zone.id() == id)
        });
        if let Some(zone) = served {
            return Ok(Facts {
                apex: zone.apex().clone(),
                policy: zone.overrides().signing().cloned(),
                served: Some(Served {
                    stopped: zone.stopped().map(str::to_owned),
                    is_signed: zone.signed().is_some(),
                    serials: (zone.served_soa().serial, zone.soa().serial),
                    expire: zone.soa().expire,
                }),
            });
        }
        let settings::zones::Declared { apex, policy, .. } =
            self.said_name(id).map_err(|problem| ShowError::NoZone {
                zone: id.clone(),
                problem,
            })?;
        Ok(Facts {
            apex,
            policy,
            served: None,
        })
    }
}

// The tests make their keys with `key_file_for_tests`, which a release build has not.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
mod tests;
