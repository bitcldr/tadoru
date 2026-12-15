//! A TSIG key, and the set of the keys of the server.

use std::collections::BTreeMap;
use std::sync::Arc;

use dns_proto::{LowercaseName, Name};
use zeroize::Zeroizing;

use super::algorithm::TsigAlgorithm;
use super::mac::TsigHmac;
use crate::secret::REDACTED;

/// A key: its name, its algorithm and its secret.
///
/// The secret prints as `<redacted>` and is wiped at the drop, as [`crate::Secret`] is. No method
/// gives its octets: [`Self::hmac`] keys an HMAC with them.
pub struct TsigKey {
    /// In lower case, which is how the key is kept and compared.
    name: Name<'static>,
    algorithm: TsigAlgorithm,
    secret: Zeroizing<Box<[u8]>>,
}

/// Why a key cannot be made. The words name no octet of the secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TsigKeyProblem {
    #[error("a key name cannot be the root")]
    Root,
    #[error("a key name takes at most 128 octets in wire format, and this one has {octets}")]
    NameTooLong { octets: usize },
    #[error("a secret takes at least 16 octets, and this one has {octets}")]
    SecretTooShort { octets: usize },
    #[error("a secret takes at most 512 octets, and this one has {octets}")]
    SecretTooLong { octets: usize },
}

impl TsigKey {
    /// The longest key name, in octets of wire format. So a signed NOTIFY with no SOA hint always
    /// fits in 512 octets. A request can carry a longer name, which no key has.
    pub const NAME_MAX: usize = 128;

    /// The longest TSIG record that this server appends to an answer or to a message of a
    /// stream: a key name of [`Self::NAME_MAX`] octets in full, the 10 fixed octets of a record,
    /// and 97 octets of data. That data is the algorithm name `hmac-sha512-256` (17 octets), a MAC
    /// of 64 octets, which a request of that key can carry, and the 16 fixed octets. A transfer can
    /// be signed by any key, so a check of a zone that holds no key keeps this much room.
    pub const TRAILER_MAX: usize = 235;

    /// The shortest secret, 128 bits. An old peer with a secret of 16 octets can keep it.
    pub const SECRET_MIN: usize = 16;

    /// The longest secret. HMAC hashes a secret longer than its block first (RFC 2104), so more
    /// adds nothing.
    pub const SECRET_MAX: usize = 512;

    /// A key of `name`, `algorithm` and the octets of `secret`, which it copies into a buffer that
    /// it wipes at its drop. The buffer of the caller stays the caller's to wipe.
    ///
    /// The name is kept in lower case.
    pub fn new(
        name: &Name<'_>,
        algorithm: TsigAlgorithm,
        secret: &[u8],
    ) -> Result<Self, TsigKeyProblem> {
        if name.is_root() {
            return Err(TsigKeyProblem::Root);
        }
        if name.wire_len() > Self::NAME_MAX {
            return Err(TsigKeyProblem::NameTooLong {
                octets: name.wire_len(),
            });
        }
        if secret.len() < Self::SECRET_MIN {
            return Err(TsigKeyProblem::SecretTooShort {
                octets: secret.len(),
            });
        }
        if secret.len() > Self::SECRET_MAX {
            return Err(TsigKeyProblem::SecretTooLong {
                octets: secret.len(),
            });
        }
        Ok(Self {
            name: lower_case(name),
            algorithm,
            // An allocation of the exact length, so no growth or shrink frees a copy unwiped.
            secret: Zeroizing::new(Box::from(secret)),
        })
    }

    /// The name, in lower case.
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    pub fn algorithm(&self) -> TsigAlgorithm {
        self.algorithm
    }

    /// A new HMAC keyed by the secret, for one message.
    pub fn hmac(&self) -> TsigHmac {
        TsigHmac::keyed(self.algorithm, &self.secret)
    }
}

/// `name` with its ASCII letters in lower case.
///
/// The fold changes only `A` to `Z`, and a length byte is 63 at most, so the octets still read as
/// a name. Where they did not, the name stays as it came: every compare of a key name folds case
/// itself, so only the text that a list shows would keep its case.
pub(super) fn lower_case(name: &Name<'_>) -> Name<'static> {
    let folded = LowercaseName::of(name);
    folded
        .suffixes()
        .next()
        .and_then(|whole| Name::parse(whole.bytes(), 0).ok())
        .map_or_else(
            || name.clone().into_owned(),
            |(lower, _)| lower.into_owned(),
        )
}

impl std::fmt::Debug for TsigKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TsigKey")
            .field("name", &format_args!("{}", self.name))
            .field("algorithm", &self.algorithm)
            .field("secret", &format_args!("{REDACTED}"))
            .finish()
    }
}

/// The keys of the server, by the lower case form of their names.
///
/// One name has one key, whatever its case, so one name never has two algorithms (RFC 8945
/// section 10). The set is read through one handle that a change replaces whole, so a clone of a
/// set shares its keys.
#[derive(Clone, Debug, Default)]
pub struct TsigKeys {
    /// By the wire octets of the name in lower case. Ordered, so a list comes out the same each
    /// time.
    keys: BTreeMap<Box<[u8]>, Arc<TsigKey>>,
}

/// Why a key does not go into a set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TsigNotAdded {
    #[error("a key of that name is in the set already, in some case")]
    Duplicate,
    #[error("the set holds 256 keys, the most that it takes")]
    TooMany,
}

impl TsigKeys {
    /// The most keys of a set.
    pub const MAX: usize = 256;

    /// A set with no key.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a key, where no key of the set has its name in any case and the set has room.
    pub fn add(&mut self, key: TsigKey) -> Result<(), TsigNotAdded> {
        let folded = fold(&key.name);
        if self.keys.contains_key(folded.as_ref()) {
            return Err(TsigNotAdded::Duplicate);
        }
        if self.keys.len() >= Self::MAX {
            return Err(TsigNotAdded::TooMany);
        }
        self.keys.insert(folded, Arc::new(key));
        Ok(())
    }

    /// The key of a name, in any case.
    pub fn get(&self, name: &Name<'_>) -> Option<&Arc<TsigKey>> {
        let folded = LowercaseName::of(name);
        let whole = folded.suffixes().next()?;
        self.keys.get(whole.bytes())
    }

    /// Take out the key of a name, in any case.
    pub fn remove(&mut self, name: &Name<'_>) -> Option<Arc<TsigKey>> {
        let folded = LowercaseName::of(name);
        let whole = folded.suffixes().next()?;
        self.keys.remove(whole.bytes())
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Every key, in the order of the wire octets of their names in lower case.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<TsigKey>> {
        self.keys.values()
    }
}

/// The wire octets of `name` in lower case, the key of the map.
fn fold(name: &Name<'_>) -> Box<[u8]> {
    let mut octets = Box::<[u8]>::from(name.wire());
    octets.make_ascii_lowercase();
    octets
}
