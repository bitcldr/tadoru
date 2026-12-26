//! The key of a zone, with the records that publish it.

use std::fmt;

use dns_proto::{Algorithm, DigestType, Dnskey, DnskeyFlags, Ds, Name, RData};

use crate::crypto::{self, Pair};
use crate::error::{DsError, KeyError, SignError};
use crate::pkcs8::Pkcs8;

/// The algorithms that this server signs with. A closed set, because each one needs its own code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningAlgorithm {
    /// Number 8, for a key that was made elsewhere.
    RsaSha256,
    /// Number 13.
    EcdsaP256Sha256,
    /// Number 15.
    Ed25519,
}

impl SigningAlgorithm {
    /// The number that DNSKEY, DS and RRSIG carry.
    pub const fn algorithm(self) -> Algorithm {
        match self {
            Self::RsaSha256 => Algorithm::RSASHA256,
            Self::EcdsaP256Sha256 => Algorithm::ECDSAP256SHA256,
            Self::Ed25519 => Algorithm::ED25519,
        }
    }
}

/// The algorithms that this server makes a key for. RSA is not one, because the crypto library
/// makes no RSA key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NewKeyAlgorithm {
    EcdsaP256Sha256,
    Ed25519,
}

impl From<NewKeyAlgorithm> for SigningAlgorithm {
    fn from(algorithm: NewKeyAlgorithm) -> Self {
        match algorithm {
            NewKeyAlgorithm::EcdsaP256Sha256 => Self::EcdsaP256Sha256,
            NewKeyAlgorithm::Ed25519 => Self::Ed25519,
        }
    }
}

/// What a key signs in its zone. The flags of a DNSKEY do not tell a KSK from a CSK, so a caller
/// that stores a key stores its role too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyRole {
    /// The zone signing key: each set but DNSKEY.
    Zsk,
    /// The key signing key: the DNSKEY set. The DS of the parent names it.
    Ksk,
    /// One key for both.
    Csk,
}

impl KeyRole {
    /// Zone Key for each role, and Secure Entry Point for a key that a DS names (RFC 4034 section
    /// 2.1.1).
    const fn flags(self) -> DnskeyFlags {
        match self {
            Self::Zsk => DnskeyFlags::new(256),
            Self::Ksk | Self::Csk => DnskeyFlags::new(257),
        }
    }
}

/// The digest types that this server computes for a DS. Its validator reads the same three.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DsDigest {
    Sha1,
    Sha256,
    Sha384,
}

impl DsDigest {
    pub(crate) const ALL: [Self; 3] = [Self::Sha1, Self::Sha256, Self::Sha384];

    pub(crate) const fn digest_type(self) -> DigestType {
        match self {
            Self::Sha1 => DigestType::SHA1,
            Self::Sha256 => DigestType::SHA256,
            Self::Sha384 => DigestType::SHA384,
        }
    }
}

/// A private key that is ready to sign, with its public part.
///
/// It holds the key for as long as it lives, and the crypto library does not wipe it at the drop.
/// Its `Debug` shows the algorithm, the role and the key tag alone.
pub struct SigningKey {
    pair: Pair,
    algorithm: SigningAlgorithm,
    role: KeyRole,
    dnskey: Dnskey<'static>,
}

impl SigningKey {
    /// Makes a key from the random numbers of the system, and gives the form to store with it.
    pub fn generate(algorithm: NewKeyAlgorithm, role: KeyRole) -> Result<(Self, Pkcs8), KeyError> {
        let stored = crypto::generate(algorithm)?;
        let key = Self::from_pkcs8(algorithm.into(), role, &stored)?;
        Ok((key, stored))
    }

    /// Reads a key of `algorithm`.
    ///
    /// An RSA key has two primes, exactly 2048, 3072 or 4096 bits, and an odd exponent from 65537
    /// to 2^33 - 1. A P-256 key is version 1 of PKCS #8 with the public key inside. An Ed25519 key
    /// is version 1 or 2, and version 2 can have the tag of older versions of ring. The attributes
    /// of a file are not read, so nobody judges them, and they stay in the stored form.
    pub fn from_pkcs8(
        algorithm: SigningAlgorithm,
        role: KeyRole,
        key: &Pkcs8,
    ) -> Result<Self, KeyError> {
        let pair = Pair::load(algorithm, key)?;
        let dnskey = Dnskey::new(
            role.flags(),
            Dnskey::PROTOCOL,
            algorithm.algorithm(),
            pair.public_key(),
        );
        Ok(Self {
            pair,
            algorithm,
            role,
            dnskey,
        })
    }

    /// The Signature field of an RRSIG over `octets`: the fields of the RRSIG without the
    /// signature, then the records in canonical form (RFC 4034 section 3.1.8.1).
    ///
    /// The octets name a key tag and an algorithm. Nothing here compares them with this key, so the
    /// caller takes both from the key that it signs with.
    pub fn sign(&self, octets: &[u8]) -> Result<Vec<u8>, SignError> {
        self.pair.sign(octets)
    }

    /// Whether `signature` is one of this key over `octets`.
    pub(crate) fn made(&self, octets: &[u8], signature: &[u8]) -> bool {
        self.pair.verifies(octets, signature)
    }

    /// The octets of each signature of this key.
    pub(crate) fn signature_len(&self) -> usize {
        self.pair.signature_len()
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }

    pub fn role(&self) -> KeyRole {
        self.role
    }

    /// The DNSKEY data. Two keys of one zone can share a key tag, so this and not the tag says
    /// whether two keys are the same.
    pub fn dnskey(&self) -> &Dnskey<'static> {
        &self.dnskey
    }

    /// The DS data for the parent of the zone `apex`, with SHA-256 (RFC 4509). The IANA registry
    /// of DS digest types allows no new DS with SHA-1 (RFC 9904).
    ///
    /// A ZSK gives none. It does not sign the DNSKEY set, so a DS that names it proves nothing, and
    /// a zone with no other DS is bogus.
    pub fn ds(&self, apex: &Name<'_>) -> Result<Ds<'static>, DsError> {
        let input = self.ds_input(apex)?;
        Ok(self.ds_with(DsDigest::Sha256, &input))
    }

    /// The DS data with each digest type that a validator of this server reads, to compare with what
    /// a parent has. [`Self::ds`] is the one to give out.
    pub(crate) fn ds_of_each_type(&self, apex: &Name<'_>) -> Result<[Ds<'static>; 3], DsError> {
        let input = self.ds_input(apex)?;
        Ok(DsDigest::ALL.map(|digest| self.ds_with(digest, &input)))
    }

    fn ds_with(&self, digest: DsDigest, input: &[u8]) -> Ds<'static> {
        Ds::new(
            self.dnskey.key_tag(),
            self.dnskey.algorithm(),
            digest.digest_type(),
            crypto::ds_digest(digest, input),
        )
    }

    /// What the digest of a DS covers: the owner name and the DNSKEY data.
    fn ds_input(&self, apex: &Name<'_>) -> Result<Vec<u8>, DsError> {
        if self.role == KeyRole::Zsk {
            return Err(DsError::ZoneSigningKey);
        }
        let mut input = Vec::new();
        apex.write_canonical(&mut input);
        RData::Dnskey(self.dnskey.clone())
            .write_canonical(&mut input)
            .map_err(|_| DsError::NotWritten)?;
        Ok(input)
    }
}

/// Written by hand, so a new field shows nothing before someone decides that it can.
impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm)
            .field("role", &self.role)
            .field("key_tag", &self.dnskey.key_tag())
            .finish_non_exhaustive()
    }
}
