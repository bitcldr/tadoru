//! What can fail with a key. No variant carries an octet, a length or a text that came from a key.

/// Why there is no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The crypto library did not load the key, and gives no cause that a caller can read.
    ///
    /// This does not prove that the key is damaged. The load of a P-256 key takes random numbers,
    /// so a good key fails here where the system gives none. A caller that read the key from a file
    /// keeps the file.
    #[error("the crypto library did not load the key")]
    NotLoaded,
    /// The modulus does not have exactly 2048, 3072 or 4096 bits. Only a key that the crypto
    /// library loads gets this far, so most other sizes are [`Self::NotLoaded`].
    #[error("an RSA key must have 2048, 3072 or 4096 bits")]
    RsaSize,
    /// The key loaded, but ring gave no trial signature: its private part does not fit its public
    /// part.
    #[error("the private part of the RSA key does not fit its public part")]
    RsaTrial,
    /// No new key, because the system gave no random numbers.
    #[error("the crypto library made no key")]
    NotMade,
}

/// Why there is no signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// The crypto library gave none, and names no cause. P-256 takes random numbers for each
    /// signature. RSA checks each signature before it gives it out.
    ///
    /// Do not take this for a passing fault. An RSA key with a wrong private part can pass the
    /// trial at its load and still fail here for some inputs, each time.
    #[error("the crypto library gave no signature")]
    NotSigned,
}

/// Why a key gives no DS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DsError {
    /// The key is a ZSK, and a DS names the key that signs the DNSKEY set.
    #[error("a zone signing key has no DS")]
    ZoneSigningKey,
    /// The public part has no wire form. No key of this crate gives this.
    #[error("the public key has no wire form")]
    NotWritten,
}
