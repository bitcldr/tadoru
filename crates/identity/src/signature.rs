//! The one file that calls the crypto library: the public keys of a provider, the check of a
//! signature with one, and the hash of the PKCE verifier.

use ring::digest;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};

/// The algorithms of a signature that this server takes. The list is fixed, and the word of a token
/// only picks from it (RFC 8725 section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Algorithm {
    Rs256,
    Es256,
    /// Ed25519. RFC 8037 names it `EdDSA`, and RFC 9864 replaces that name with `Ed25519`.
    Ed25519,
}

impl Algorithm {
    /// The algorithm of the word in `alg`, which is compared with its case.
    pub(crate) fn of(word: &str) -> Option<Self> {
        match word {
            "RS256" => Some(Self::Rs256),
            "ES256" => Some(Self::Es256),
            "EdDSA" | "Ed25519" => Some(Self::Ed25519),
            _ => None,
        }
    }

    /// Whether the word names an algorithm whose secret both sides know. It is only for the text of a
    /// refusal.
    pub(crate) fn shared_secret(word: &str) -> bool {
        matches!(word, "HS256" | "HS384" | "HS512")
    }
}

/// The SHA-256 of `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hash = [0; 32];
    hash.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    hash
}

/// A public key, in the form that the crypto call takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PublicKey {
    Rsa {
        modulus: Box<[u8]>,
        exponent: Box<[u8]>,
    },
    /// 0x04, then x, then y.
    P256([u8; 65]),
    Ed25519([u8; 32]),
}

impl PublicKey {
    /// The one algorithm of a key of this kind. That of an Ed25519 key has two names.
    pub(crate) fn algorithm(&self) -> Algorithm {
        match self {
            Self::Rsa { .. } => Algorithm::Rs256,
            Self::P256(_) => Algorithm::Es256,
            Self::Ed25519(_) => Algorithm::Ed25519,
        }
    }

    /// Whether `signed` is this key's signature over `data`. A point that is not on its curve
    /// checks nothing.
    pub(crate) fn verify(&self, data: &[u8], signed: &[u8]) -> bool {
        let checked = match self {
            Self::Rsa { modulus, exponent } => RsaPublicKeyComponents {
                n: modulus,
                e: exponent,
            }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA256, data, signed),
            Self::P256(point) => UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(data, signed),
            Self::Ed25519(key) => {
                UnparsedPublicKey::new(&signature::ED25519, key).verify(data, signed)
            }
        };
        checked.is_ok()
    }
}
