//! What stands at a zone and at its key file before a change brings the zone a key.

use std::sync::Arc;

use dns_proto::{Dnskey, Name};
use settings::Snapshot;
use settings::zones::{Declared, SigningKind};

use signer::{KeyFileId, KeyFileVerdict};
use tadoru_core::Revision;
use zone::ZoneId;

use super::first::OldDsWay;
use super::guard::meta_of;
use super::key_read::Reads;
use super::on::SignOnError;
use super::renew::shared;
use crate::command::witness::apex_key;
use crate::command::{CommandError, ConfigManager, KeyFileFault, KeyFiles, Payload};

/// What stands at the key file of a zone.
pub(super) enum InPlace {
    Missing,
    /// The file, and its public key where it has exactly one.
    Reads(Reads, Option<Dnskey<'static>>),
    /// Its octets are damaged for good, and they have this identity.
    Damaged(KeyFileFault, KeyFileId),
    Refused(KeyFileFault),
}

impl InPlace {
    pub(super) fn of(files: &dyn KeyFiles, id: &ZoneId, apex: &Name<'_>) -> Self {
        match files.read(id, apex) {
            Ok(None) => Self::Missing,
            Ok(Some(file)) => {
                let public = match file.keys() {
                    [only] => Some(only.key().dnskey().clone()),
                    _ => None,
                };
                Self::Reads(Reads::of(&file), public)
            }
            Err(fault) if fault.verdict() == KeyFileVerdict::Damaged => match files.current(id) {
                Ok(Some(identity)) => Self::Damaged(fault, identity),
                // Such as a file that is too large to have an identity.
                Ok(None) | Err(_) => Self::Refused(fault),
            },
            Err(fault) => Self::Refused(fault),
        }
    }

    pub(super) fn identity(&self) -> Option<KeyFileId> {
        match self {
            Self::Reads(reads, _) => Some(reads.identity),
            Self::Damaged(_, identity) => Some(*identity),
            Self::Missing | Self::Refused(_) => None,
        }
    }
}

/// The `zone.toml` of a zone in the running revision.
pub(super) struct Declares {
    pub(super) text: String,
    pub(super) declared: Declared,
    revision: Revision,
    /// What the clients have. `None` with the server stopped.
    served: Option<Arc<Snapshot>>,
}

/// What stands at a zone that a change can bring a key.
pub(super) struct Stands {
    pub(super) is_held: bool,
    /// The key file of the last signed version that this server served.
    pub(super) served_key: Option<KeyFileId>,
    pub(super) place: InPlace,
    pub(super) files: Box<dyn KeyFiles>,
}

impl ConfigManager {
    /// The `zone.toml` of `id` as it runs, for a primary zone that is on.
    pub(super) fn declares(&self, id: &ZoneId) -> Result<Declares, SignOnError> {
        let no_zone = |problem: &str| SignOnError::NoZone {
            zone: id.clone(),
            problem: String::from(problem),
        };
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let revision = current.ok_or_else(|| no_zone("no configuration was adopted yet"))?;
        let served = self.live.as_ref().map(|live| live.snapshot());
        if served
            .as_ref()
            .is_some_and(|served| served.revision != revision)
        {
            return Err(SignOnError::NotSettled(id.clone()));
        }
        let text = self
            .running_text(revision, &meta_of(id))
            .ok_or_else(|| no_zone("the running configuration has no such zone"))?;
        let declared = self.declared_in(id, &text)?;
        if declared.kind != SigningKind::Primary {
            return Err(SignOnError::NeverSigned(id.clone()));
        }
        if !declared.enabled {
            return Err(SignOnError::Off(id.clone()));
        }
        Ok(Declares {
            text,
            declared,
            revision,
            served,
        })
    }

    /// What `text` as the `zone.toml` of `id` says of its signing.
    pub(super) fn declared_in(&self, id: &ZoneId, text: &str) -> Result<Declared, CommandError> {
        let meta = self.roots.config.path.join(meta_of(id));
        settings::zones::signing_in(text, &meta).map_err(CommandError::Invalid)
    }

    /// What stands at the zone `id`, which `now` declares, where its key can change. `payload` names the
    /// files of the change for the look at a frozen zone.
    ///
    /// The caller holds the lock of the applier.
    pub(super) fn stands(
        &self,
        id: &ZoneId,
        now: &Declares,
        payload: &Payload,
    ) -> Result<Stands, SignOnError> {
        if self.live.is_some() {
            self.check_frozen_touched(payload, Some(now.revision))?;
        }
        let apex = &now.declared.apex;
        let protected = self.protected();
        if !protected.knows_each_name() {
            return Err(SignOnError::FactsLost(id.clone()));
        }
        let is_held = protected.is_held(apex);
        if protected.is_changing(apex) || !(is_held || protected.is_settled(apex)) {
            return Err(SignOnError::NotSettled(id.clone()));
        }
        if self.live.is_none() {
            // No replay ran here, so the look above would wait for one. This reads the journal itself.
            self.zone_of_a_start(id, apex, now.revision)?;
        }
        let served = now.served.as_ref().and_then(|served| shared(served, id));
        let stop = served.and_then(|zone| zone.explicit_stop());
        if let Some(reason) = stop.filter(|_| !is_held) {
            return Err(SignOnError::Stopped {
                zone: id.clone(),
                reason: String::from(reason),
            });
        }
        let not_open = KeyFileFault::Step {
            step: "no key files are there for this process",
            code: None,
        };
        let open = self.key_files.as_ref();
        let open = open.ok_or(SignOnError::NoKeyFiles(not_open))?;
        let files = open().map_err(SignOnError::NoKeyFiles)?;
        Ok(Stands {
            is_held,
            served_key: protected.served_key(apex),
            place: InPlace::of(&*files, id, apex),
            files,
        })
    }

    /// Refuses an import into the zone `id` at `apex`, which waits for its first signature, where the
    /// signing of that name ended before and nothing cleared that end.
    pub(super) fn has_no_open_end(
        &self,
        id: &ZoneId,
        apex: &Name<'static>,
    ) -> Result<(), SignOnError> {
        match self.control.open_ends(&apex_key(apex))? {
            None => Ok(()),
            Some(ends) => Err(SignOnError::OldDs {
                zone: id.clone(),
                apex: apex.clone(),
                ends,
                way: OldDsWay::ImportFirst,
            }),
        }
    }
}
