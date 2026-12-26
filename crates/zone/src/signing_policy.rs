//! What the `[signing]` table of a primary asks for, and the zone that waits for its signature.
//!
//! A zone with a [`SigningPolicy`] and no signed form ([`Zone::signed`]) never answers from its
//! source. It is stopped with the reason [`Zone::WAITS_FOR_SIGNATURE`], and it keeps its records,
//! so a replay and a signature still read them. Those two ask [`Zone::explicit_stop`], the stop
//! that somebody set. Every other reader asks [`Zone::stopped`].

use std::sync::Arc;

use crate::signed_file::Denial;
use crate::{Overrides, Zone};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The algorithm of the keys that a zone asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyAlgorithm {
    /// ECDSA over P-256 with SHA-256, number 13.
    #[default]
    EcdsaP256Sha256,
    /// Ed25519, number 15.
    Ed25519,
    /// RSA with SHA-256, number 8, for a key that was made elsewhere.
    RsaSha256,
}

/// The values of the `[signing]` table of a zone that is signed, with each default filled in, so
/// two builds with another default hold two policies. A zone with no table, or with one that says
/// `enabled = false`, has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningPolicy {
    algorithm: PolicyAlgorithm,
    denial: Denial,
    signature_days: u16,
    split_keys: bool,
}

impl SigningPolicy {
    /// How many days a signature holds, where the zone names no number.
    pub const SIGNATURE_DAYS: u16 = 30;

    /// The policy of these values, which `settings` checks before it makes one.
    pub fn new(
        algorithm: PolicyAlgorithm,
        denial: Denial,
        signature_days: u16,
        split_keys: bool,
    ) -> Self {
        Self {
            algorithm,
            denial,
            signature_days,
            split_keys,
        }
    }

    pub fn algorithm(&self) -> PolicyAlgorithm {
        self.algorithm
    }

    pub fn denial(&self) -> Denial {
        self.denial
    }

    /// How many days a signature holds.
    pub fn signature_days(&self) -> u16 {
        self.signature_days
    }

    /// Whether the zone has two keys, one that signs the zone and one that signs the keys.
    pub fn split_keys(&self) -> bool {
        self.split_keys
    }
}

impl Overrides {
    /// These values for a catalog zone, whose records this server builds and never signs.
    pub(crate) fn of_catalog(self) -> Self {
        Self {
            is_catalog: true,
            ..self
        }
    }

    /// These values in the place of `old`. The file of a zone does not say whether its records are
    /// those of a catalog zone, so that mark stays.
    pub(crate) fn after(self, old: &Self) -> Self {
        Self {
            is_catalog: self.is_catalog || old.is_catalog,
            ..self
        }
    }

    /// Whether the zone is a catalog zone, whose records this server builds.
    pub fn is_catalog(&self) -> bool {
        self.is_catalog
    }

    /// These values with the `[signing]` table of the zone's `zone.toml`, or with `None` where the
    /// zone is not signed.
    #[must_use]
    pub fn with_signing(self, signing: Option<SigningPolicy>) -> Self {
        Self {
            signing: signing.map(Arc::new),
            ..self
        }
    }

    /// What the zone asks of its signature, or `None` for a zone that is not signed.
    pub fn signing(&self) -> Option<&SigningPolicy> {
        self.signing.as_deref()
    }
}

impl Zone {
    /// This zone with the values of its `zone.toml` that win over `[zones]`.
    pub fn with_overrides(mut self, overrides: Overrides) -> Self {
        self.overrides = overrides.after(&self.overrides);
        self
    }

    /// The reason of the stop of a zone with a [`SigningPolicy`] and no signed form.
    pub const WAITS_FOR_SIGNATURE: &str = "waits-for-signature";

    /// The stop that a caller set, such as the one of a replay, and never the wait for a
    /// signature. A replay and a signature refuse a zone by this one, because each of them runs
    /// on a zone that waits.
    pub fn explicit_stop(&self) -> Option<&str> {
        self.stopped.as_deref()
    }

    /// The reason of the wait, where the zone asks for a signature and holds none.
    pub(crate) fn signature_wait(&self) -> Option<&'static str> {
        (self.overrides.signing.is_some() && self.signed.is_none())
            .then_some(Self::WAITS_FOR_SIGNATURE)
    }
}
