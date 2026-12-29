//! The keys of the provider (RFC 7517), bound to the issuer whose metadata named them.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tadoru_core::login_provider::Issuer;

use crate::ANSWER_MAX;
use crate::json::{Json, JsonProblem, Members};
use crate::metadata::Metadata;
use crate::signature::{Algorithm, PublicKey};

/// The most keys of a set, those that cannot be used too.
const KEYS_MAX: usize = 64;

/// The most octets of the name of a key.
pub(crate) const KID_MAX: usize = 256;

/// The bits of an RSA modulus.
const RSA_BITS: std::ops::RangeInclusive<usize> = 2048..=4096;

/// The largest RSA exponent that the crypto library takes.
const RSA_EXPONENT_MAX: u64 = (1 << 33) - 1;

/// Why the answer with the keys is refused as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeySetProblem {
    #[error("the keys have more than 256 KiB")]
    TooLong,
    #[error("the keys do not read: {0}")]
    Json(JsonProblem),
    #[error("the answer holds no list of keys")]
    NoList,
    #[error("the provider has more than 64 keys")]
    TooMany,
}

/// Why one key of a set checks no signature. The other keys of the set still do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyProblem {
    #[error("it is no JSON object")]
    NotObject,
    #[error("its kid is no text of at most 256 octets")]
    Kid,
    #[error("its kind is none of RSA, EC and OKP")]
    Kind,
    #[error("its curve is not the one of ES256 or of Ed25519")]
    Curve,
    #[error("it is not for signatures")]
    Use,
    #[error("it is for another algorithm")]
    Algorithm,
    #[error("a number of it is missing or is not base64url")]
    Encoding,
    #[error("a number of it does not have 32 octets")]
    Length,
    #[error("its modulus starts with a zero octet, which RFC 7518 forbids")]
    LeadingZero,
    #[error("its modulus has less than 2,048 bits or more than 4,096")]
    ModulusSize,
    #[error("its exponent is even, or is not from 3 to 2^33 - 1")]
    Exponent,
}

/// One key of a set, by its name.
#[derive(Clone)]
struct Entry {
    kid: Option<String>,
    key: Result<PublicKey, KeyProblem>,
}

/// The keys of one issuer. A token is checked against them only where it is expected from that
/// issuer.
#[derive(Clone)]
pub struct KeySet {
    issuer: Issuer,
    entries: Vec<Entry>,
}

/// The number of the keys and not their names, which are text of the provider.
impl fmt::Debug for KeySet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeySet")
            .field("issuer", &self.issuer)
            .field("keys", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Why a set has no key for a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoKey {
    Unknown,
    Unusable(KeyProblem),
    Mismatch,
    Ambiguous,
}

impl KeySet {
    /// Read the keys that came from the `jwks_uri` of `metadata`.
    ///
    /// A key that cannot be used stays in the set with its reason, and takes no other key down: a
    /// provider publishes keys for encryption beside those for signatures.
    pub fn read(metadata: &Metadata, body: &[u8]) -> Result<Self, KeySetProblem> {
        if body.len() > ANSWER_MAX {
            return Err(KeySetProblem::TooLong);
        }
        let Json::Object(members) = Json::read(body).map_err(KeySetProblem::Json)? else {
            return Err(KeySetProblem::NoList);
        };
        let keys = members
            .get("keys")
            .and_then(Json::list)
            .ok_or(KeySetProblem::NoList)?;
        if keys.len() > KEYS_MAX {
            return Err(KeySetProblem::TooMany);
        }
        Ok(Self {
            issuer: metadata.issuer().clone(),
            entries: keys.iter().map(Entry::read).collect(),
        })
    }

    /// Whether one key of the set can check a signature.
    pub(crate) fn has_usable(&self) -> bool {
        self.entries.iter().any(|entry| entry.key.is_ok())
    }

    /// The issuer whose keys these are.
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// Each key with its name, or why it cannot be used.
    #[cfg(any(test, fuzzing))]
    pub(crate) fn entries(
        &self,
    ) -> impl Iterator<Item = (Option<&str>, &Result<PublicKey, KeyProblem>)> {
        self.entries
            .iter()
            .map(|entry| (entry.kid.as_deref(), &entry.key))
    }

    /// The one key that a token with this `kid` and this algorithm is checked with. Never a second
    /// one to try after it.
    ///
    /// The same `kid` can stand at keys of different kinds (RFC 7517 section 4.5). A token with no
    /// `kid` has a key where the set has one alone of the kind (OpenID Connect Core section 10.1).
    pub(crate) fn find(
        &self,
        kid: Option<&str>,
        algorithm: Algorithm,
    ) -> Result<&PublicKey, NoKey> {
        let named = || {
            self.entries
                .iter()
                .filter(|entry| kid.is_none() || entry.kid.as_deref() == kid)
        };
        // A key of this name that cannot be used can be the one that the provider means, so beside
        // a good one it leaves the choice open.
        let mut beside = named();
        let unclear = kid.is_some() && beside.any(|entry| entry.key.is_err());
        let mut fitting = named()
            .filter_map(|entry| entry.key.as_ref().ok())
            .filter(|key| key.algorithm() == algorithm);
        if let Some(key) = fitting.next() {
            return match fitting.next() {
                None if !unclear => Ok(key),
                _ => Err(NoKey::Ambiguous),
            };
        }
        if kid.is_none() || named().next().is_none() {
            return Err(NoKey::Unknown);
        }
        let unusable = named().find_map(|entry| entry.key.as_ref().err());
        Err(unusable.map_or(NoKey::Mismatch, |problem| NoKey::Unusable(*problem)))
    }
}

impl Entry {
    fn read(value: &Json) -> Self {
        let refused = |problem| Self {
            kid: None,
            key: Err(problem),
        };
        let Json::Object(members) = value else {
            return refused(KeyProblem::NotObject);
        };
        let kid = match members.get("kid") {
            None => None,
            Some(Json::Text(kid)) if kid.len() <= KID_MAX => Some(kid.clone()),
            Some(_) => return refused(KeyProblem::Kid),
        };
        Self {
            kid,
            key: read_key(members),
        }
    }
}

fn read_key(members: &Members) -> Result<PublicKey, KeyProblem> {
    let word = |name| members.get(name).and_then(Json::text);
    let (algorithm, curve) = match word("kty") {
        Some("RSA") => (Algorithm::Rs256, None),
        Some("EC") => (Algorithm::Es256, Some("P-256")),
        Some("OKP") => (Algorithm::Ed25519, Some("Ed25519")),
        _ => return Err(KeyProblem::Kind),
    };
    if curve.is_some() && word("crv") != curve {
        return Err(KeyProblem::Curve);
    }
    let for_signatures = members.get("use").is_none_or(|to| to.text() == Some("sig"))
        && members.get("key_ops").is_none_or(|operations| {
            operations
                .texts()
                .is_some_and(|words| words.contains(&"verify"))
        });
    if !for_signatures {
        return Err(KeyProblem::Use);
    }
    if members
        .get("alg")
        .is_some_and(|named| named.text().and_then(Algorithm::of) != Some(algorithm))
    {
        return Err(KeyProblem::Algorithm);
    }
    let octets = |name| {
        word(name)
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
            .ok_or(KeyProblem::Encoding)
    };
    let number = |name| <[u8; 32]>::try_from(octets(name)?).map_err(|_| KeyProblem::Length);
    match algorithm {
        Algorithm::Rs256 => rsa(octets("n")?, octets("e")?),
        Algorithm::Es256 => {
            let mut point = [4; 65];
            point[1..33].copy_from_slice(&number("x")?);
            point[33..].copy_from_slice(&number("y")?);
            Ok(PublicKey::P256(point))
        }
        Algorithm::Ed25519 => Ok(PublicKey::Ed25519(number("x")?)),
    }
}

fn rsa(modulus: Vec<u8>, exponent: Vec<u8>) -> Result<PublicKey, KeyProblem> {
    let Some(first) = modulus.first() else {
        return Err(KeyProblem::ModulusSize);
    };
    if *first == 0 {
        return Err(KeyProblem::LeadingZero);
    }
    let bits = modulus.len() * 8 - first.leading_zeros() as usize;
    if !RSA_BITS.contains(&bits) {
        return Err(KeyProblem::ModulusSize);
    }
    let value = match exponent.first() {
        None | Some(0) => None,
        Some(_) => exponent.iter().try_fold(0u64, |value, octet| {
            value.checked_mul(256)?.checked_add(u64::from(*octet))
        }),
    };
    if !value.is_some_and(|value| (3..=RSA_EXPONENT_MAX).contains(&value) && value % 2 == 1) {
        return Err(KeyProblem::Exponent);
    }
    Ok(PublicKey::Rsa {
        modulus: modulus.into(),
        exponent: exponent.into(),
    })
}
