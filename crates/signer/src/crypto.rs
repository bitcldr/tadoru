//! The one file that calls the crypto library: it loads and makes keys, signs, checks a signature
//! of a key that it holds, and computes digests. A change of the library is a change of this file,
//! and a test holds that.
//!
//! ring wipes nothing. A loaded [`Pair`], the values of a signature in progress and the document of
//! a new key stay in freed memory until something overwrites them. ring lends no access to change
//! them.

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ED25519, EcdsaKeyPair,
    Ed25519KeyPair, KeyPair, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair,
    UnparsedPublicKey, VerificationAlgorithm,
};
use ring::{digest, rsa};
use zeroize::Zeroizing;

use crate::error::{KeyError, SignError};
use crate::key::{DsDigest, NewKeyAlgorithm, SigningAlgorithm};
use crate::pkcs8::Pkcs8;

/// The sizes of an RSA modulus that this server signs with, in bits. ring also loads keys that are
/// one bit short of each.
const RSA_BITS: [usize; 3] = [2048, 3072, 4096];

/// What the trial signature of an RSA key covers. No signed set starts like this, because the first
/// two octets of one are a record type and the third is an algorithm.
const TRIAL: &[u8] = b"trial signature of a key at its load";

/// A private key that is ready to sign.
pub(crate) enum Pair {
    Rsa(RsaKeyPair),
    EcdsaP256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

impl Pair {
    /// Loads a PKCS #8 file as a key of `algorithm`.
    ///
    /// ring compares the public part with the private part where the file holds one, and a P-256
    /// file must hold one. An Ed25519 file of version 1 holds none, and openssl writes that
    /// version.
    pub(crate) fn load(algorithm: SigningAlgorithm, key: &Pkcs8) -> Result<Self, KeyError> {
        match algorithm {
            SigningAlgorithm::RsaSha256 => rsa(key.octets()),
            SigningAlgorithm::EcdsaP256Sha256 => EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                key.octets(),
                &SystemRandom::new(),
            )
            .map(Self::EcdsaP256)
            .map_err(|_| KeyError::NotLoaded),
            SigningAlgorithm::Ed25519 => Ed25519KeyPair::from_pkcs8_maybe_unchecked(key.octets())
                .map(Self::Ed25519)
                .map_err(|_| KeyError::NotLoaded),
        }
    }

    /// The signature over `octets`, in the form of an RRSIG: PKCS #1 v1.5 as long as the modulus
    /// (RFC 5702 section 3.1), `r` then `s` (RFC 6605 section 4), or the 64 octets of RFC 8080
    /// section 4.
    pub(crate) fn sign(&self, octets: &[u8]) -> Result<Vec<u8>, SignError> {
        match self {
            Self::Rsa(pair) => {
                let mut signature = vec![0; pair.public().modulus_len()];
                pair.sign(
                    &RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    octets,
                    &mut signature,
                )
                .map_err(|_| SignError::NotSigned)?;
                Ok(signature)
            }
            Self::EcdsaP256(pair) => pair
                .sign(&SystemRandom::new(), octets)
                .map(|signature| signature.as_ref().to_vec())
                .map_err(|_| SignError::NotSigned),
            Self::Ed25519(pair) => Ok(pair.sign(octets).as_ref().to_vec()),
        }
    }

    /// The octets of each signature of this key.
    pub(crate) fn signature_len(&self) -> usize {
        match self {
            Self::Rsa(pair) => pair.public().modulus_len(),
            Self::EcdsaP256(_) | Self::Ed25519(_) => 64,
        }
    }

    /// Whether `signature` is one of this key over `octets`.
    pub(crate) fn verifies(&self, octets: &[u8], signature: &[u8]) -> bool {
        let by = |algorithm: &'static dyn VerificationAlgorithm, key: &[u8]| {
            UnparsedPublicKey::new(algorithm, key).verify(octets, signature)
        };
        match self {
            Self::Rsa(pair) => {
                components(pair).verify(&RSA_PKCS1_2048_8192_SHA256, octets, signature)
            }
            Self::EcdsaP256(pair) => by(&ECDSA_P256_SHA256_FIXED, pair.public_key().as_ref()),
            Self::Ed25519(pair) => by(&ED25519, pair.public_key().as_ref()),
        }
        .is_ok()
    }

    /// The Public Key field of the DNSKEY record.
    pub(crate) fn public_key(&self) -> Vec<u8> {
        match self {
            // RFC 3110 section 2: the length of the exponent, the exponent, the modulus.
            Self::Rsa(pair) => {
                let rsa::PublicKeyComponents { n, e } = components(pair);
                // ring takes no exponent past 33 bits, so its length fits the short form.
                let mut key = vec![e.len() as u8];
                key.extend(e);
                key.extend(n);
                key
            }
            // ring writes 0x04 before `x` and `y`. RFC 6605 section 4 leaves it out.
            Self::EcdsaP256(pair) => pair.public_key().as_ref().iter().skip(1).copied().collect(),
            Self::Ed25519(pair) => pair.public_key().as_ref().to_vec(),
        }
    }
}

/// Loads an RSA key: two primes, an odd exponent from 65537 to 2^33 - 1, and a size of
/// [`RSA_BITS`].
///
/// ring finds a CRT exponent that does not fit only when it signs, so the load makes one signature
/// and drops it. That proves one thing: ring signed this one message, and the signature fits the
/// public part. A wrong CRT exponent can pass here and fail for other messages. ring does not test
/// that the primes are primes, checks the private exponent `d` in part, and never signs with it. No
/// wrong signature leaves [`Pair::sign`], because ring checks each one.
fn rsa(octets: &[u8]) -> Result<Pair, KeyError> {
    let pair = RsaKeyPair::from_pkcs8(octets).map_err(|_| KeyError::NotLoaded)?;
    if !RSA_BITS.contains(&bits(&components(&pair).n)) {
        return Err(KeyError::RsaSize);
    }
    let pair = Pair::Rsa(pair);
    pair.sign(TRIAL).map_err(|_| KeyError::RsaTrial)?;
    Ok(pair)
}

fn components(pair: &RsaKeyPair) -> rsa::PublicKeyComponents<Vec<u8>> {
    pair.public().into()
}

/// The length in bits of an unsigned number, the most significant octet first.
fn bits(number: &[u8]) -> usize {
    let digits = number.iter().skip_while(|octet| **octet == 0);
    let zeros = digits
        .clone()
        .next()
        .map_or(0, |first| first.leading_zeros());
    digits.count() * 8 - zeros as usize
}

/// A new key from the random numbers of the system.
pub(crate) fn generate(algorithm: NewKeyAlgorithm) -> Result<Pkcs8, KeyError> {
    let random = SystemRandom::new();
    let document = match algorithm {
        NewKeyAlgorithm::EcdsaP256Sha256 => {
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
        }
        NewKeyAlgorithm::Ed25519 => Ed25519KeyPair::generate_pkcs8(&random),
    }
    .map_err(|_| KeyError::NotMade)?;
    let octets = document.as_ref();
    let mut key = Zeroizing::new(Vec::with_capacity(octets.len()));
    key.extend_from_slice(octets);
    Ok(Pkcs8::new(key))
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut octets = [0; 32];
    octets.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    octets
}

/// The digest of a DS record (RFC 4034 section 5.1.4).
pub(crate) fn ds_digest(of: DsDigest, data: &[u8]) -> Vec<u8> {
    let algorithm = match of {
        DsDigest::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        DsDigest::Sha256 => &digest::SHA256,
        DsDigest::Sha384 => &digest::SHA384,
    };
    digest::digest(algorithm, data).as_ref().to_vec()
}
