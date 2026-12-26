//! What `keys.toml` of a zone says to the guard of a change and to a start. It has no key in it.

use dns_proto::Name;
use signer::{KeyFile, KeyFileId, KeyFileVerdict, KeyMode, SigningAlgorithm};
use zone::{SigningPolicy, ZoneId};

use super::version::fits;
use crate::command::{ConfigManager, KeyFileFault};

/// One read of the key file of a zone. Each way to have no key stays apart, because only a file that
/// is not there, or that is proven damaged, says that the next key can be another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyRead {
    /// This process has no way to the key files.
    NotOpen,
    Missing,
    Fault(KeyFileFault),
    Reads(Reads),
}

/// What a key file says that reads whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Reads {
    pub(super) identity: KeyFileId,
    pub(super) algorithm: SigningAlgorithm,
    pub(super) mode: KeyMode,
}

impl Reads {
    pub(super) fn of(file: &KeyFile) -> Self {
        Self {
            identity: file.identity(),
            algorithm: file.algorithm(),
            mode: file.mode(),
        }
    }

    /// Whether a zone with `policy` can be signed with these keys.
    pub(super) fn agrees(self, policy: &SigningPolicy) -> bool {
        fits(self.algorithm, self.mode, policy).is_ok()
    }
}

impl KeyRead {
    /// Whether nothing can be read of a key any more, so the next key file is a new one.
    pub(super) fn is_lost(self) -> bool {
        match self {
            Self::Missing => true,
            Self::Fault(fault) => fault.verdict() == KeyFileVerdict::Damaged,
            Self::NotOpen | Self::Reads(_) => false,
        }
    }
}

impl ConfigManager {
    /// Read the key file of the zone `id` at `apex`.
    pub(super) fn key_read(&self, id: &ZoneId, apex: &Name<'_>) -> KeyRead {
        let Some(open) = &self.key_files else {
            return KeyRead::NotOpen;
        };
        match open().and_then(|files| files.read(id, apex)) {
            Ok(Some(file)) => KeyRead::Reads(Reads::of(&file)),
            Ok(None) => KeyRead::Missing,
            Err(fault) => KeyRead::Fault(fault),
        }
    }
}
