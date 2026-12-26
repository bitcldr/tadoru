//! What can fail with a key. No variant carries an octet, a length, a place or a text that came
//! from a key or from an input that can hold one.

use std::io;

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

/// Why no step of a rollover can be judged or done. The keys stay as they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RolloverError {
    /// The key file allows it, and no function here makes it.
    #[error("the zone has two rollovers at once")]
    Two,
    #[error("a rollover of this zone runs already")]
    Runs,
    #[error("no rollover of this zone runs")]
    NoRollover,
    #[error("the new key signs already, so the rollover can only end")]
    TooLate,
    #[error("the zone has no key with this role")]
    OtherRole,
    #[error("the new key has another algorithm than the zone")]
    OtherAlgorithm,
    #[error("the zone has this key already")]
    SameKey,
    /// The caller makes another key.
    #[error("a key of the zone has the key tag of the new key")]
    TagTaken,
    /// Another key file of the zone can have this revision, such as a retired one.
    #[error("the new revision is not above that of the key file")]
    OldRevision,
    /// A rollover that began could not end.
    #[error("the key file has no revisions left for a whole rollover")]
    NoRevisionLeft,
    #[error("the key file is not the one that the step was judged on")]
    OtherFile,
    #[error(transparent)]
    Ds(#[from] DsError),
    #[error(transparent)]
    Set(KeySetError),
}

/// Why a list of keys is not the set of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeySetError {
    #[error("the revision of a key file is 1 to 2^63 - 1")]
    Revision,
    #[error("a zone has 1 to 8 keys")]
    Count,
    #[error("each key of a zone has the algorithm of the zone")]
    Algorithm,
    #[error("a key has a role that the key mode of the zone does not have")]
    Role,
    /// A role needs one active key and takes at most one other. Only a ZSK is outgoing.
    #[error("the states of the keys do not fit together")]
    State,
    #[error("two keys of a zone are the same key")]
    SameKey,
}

/// Why a key file gives no key. [`KeyFileVerdict::of`](crate::KeyFileVerdict::of) says which of these prove
/// damage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyFileError {
    #[error("the key file was not read: {0}")]
    Unread(io::ErrorKind),
    #[error("the key file has a version that this build does not read")]
    Version,
    #[error("the key file is longer than 64 KiB")]
    TooLarge,
    #[error("the key file does not have the form that this server writes")]
    NotTheForm,
    /// Of another zone, or with another spelling of the apex, or damaged there.
    #[error("the key file does not name the apex of this zone in its canonical form")]
    OtherApex,
    #[error("the key file holds no set of keys: {0}")]
    Set(#[from] KeySetError),
    /// This does not prove that the file is damaged, see [`KeyError::NotLoaded`].
    #[error("a key of the key file gives no key: {0}")]
    Key(KeyError),
    #[error("a key of the key file does not have the key tag that stands beside it")]
    Tag,
}

/// Why an input gives no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error("the key was not read: {0}")]
    Unread(io::ErrorKind),
    #[error("a key has at most 4096 octets, and its file at most 8 KiB")]
    TooLarge,
    #[error("the input is not one PKCS #8 key in PEM or DER")]
    NotAKey,
    #[error("the key is encrypted, and only a key with no encryption is taken")]
    Encrypted,
    #[error("the PEM block is not a PRIVATE KEY, the form of PKCS #8 with no encryption")]
    OtherForm,
    #[error("something follows the first key, and only one is taken")]
    MoreThanOne,
    /// Also for a good key of another algorithm.
    #[error("the input gives no key of this algorithm: {0}")]
    Key(KeyError),
}

/// Why a key file was not written.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("the key file is written only to an empty regular file of mode 0600")]
    NotANewFile,
    /// The file can hold a part of the text.
    #[error("the key file was not written")]
    Failed(#[from] io::Error),
}
