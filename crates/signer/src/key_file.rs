//! The private keys of one zone, as one file holds them.

use std::fmt;
use std::fs::File;
use std::io::{self, Seek as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;

use dns_proto::Name;
use zeroize::Zeroizing;

use crate::error::{KeyError, KeyFileError, KeySetError, WriteError};
use crate::key::{KeyRole, NewKeyAlgorithm, SigningAlgorithm, SigningKey};
use crate::key_text::{self, Head};
use crate::pkcs8::Pkcs8;
use crate::{base64, input};

/// Which keys a zone has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyMode {
    /// One key that signs everything.
    Csk,
    /// A key that signs the DNSKEY set, and one that signs the rest.
    KskZsk,
}

impl KeyMode {
    const fn roles(self) -> &'static [KeyRole] {
        match self {
            Self::Csk => &[KeyRole::Csk],
            Self::KskZsk => &[KeyRole::Ksk, KeyRole::Zsk],
        }
    }
}

/// Where a key stands in a rollover. Each key of the file is in the DNSKEY set of the zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RolloverState {
    /// The new key of a rollover. A ZSK signs nothing yet. A KSK and a CSK sign beside the old key.
    Incoming,
    /// The key that signs.
    Active,
    /// The old ZSK of a rollover, which signs nothing more. A KSK and a CSK never have this state,
    /// because they sign until they leave the file.
    Outgoing,
}

/// A key with the form that the file stores.
pub struct StoredKey {
    key: SigningKey,
    stored: Pkcs8,
    state: RolloverState,
}

impl StoredKey {
    /// Makes a key from the random numbers of the system.
    pub fn generate(
        algorithm: NewKeyAlgorithm,
        role: KeyRole,
        state: RolloverState,
    ) -> Result<Self, KeyError> {
        let (key, stored) = SigningKey::generate(algorithm, role)?;
        Ok(Self::of(key, stored, state))
    }

    /// `stored` is the form that `key` was read from.
    pub(crate) fn of(key: SigningKey, stored: Pkcs8, state: RolloverState) -> Self {
        Self { key, stored, state }
    }

    pub fn key(&self) -> &SigningKey {
        &self.key
    }

    pub(crate) fn stored(&self) -> &Pkcs8 {
        &self.stored
    }

    pub fn state(&self) -> RolloverState {
        self.state
    }

    /// The same key in another state. The step of a ZSK rollover changes two keys, and
    /// [`KeyFile::new`] refuses a list in which only one of them changed. So both changes are one
    /// new file.
    pub fn with_state(self, state: RolloverState) -> Self {
        Self { state, ..self }
    }

    /// Whether a DS of the parent can name this key and prove the zone: a KSK or a CSK that signs.
    /// That is the active key and the incoming one. Late in a rollover the parent names the
    /// incoming key alone, so a caller that compares with the parent asks this and not the state.
    pub fn can_have_a_ds(&self) -> bool {
        match (self.key.role(), self.state) {
            (KeyRole::Ksk | KeyRole::Csk, RolloverState::Incoming | RolloverState::Active) => true,
            (KeyRole::Ksk | KeyRole::Csk, RolloverState::Outgoing) | (KeyRole::Zsk, _) => false,
        }
    }
}

/// Written by hand, so a new field shows nothing before someone decides that it can.
impl fmt::Debug for StoredKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredKey")
            .field("key", &self.key)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The identity of a key file: the BLAKE3 digest of all its octets. Two files with one revision and
/// other keys have two identities. It has no key, so it proves which file this is, and not who
/// wrote it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyFileId([u8; 32]);

impl KeyFileId {
    pub const fn from_octets(octets: [u8; 32]) -> Self {
        Self(octets)
    }

    pub const fn octets(&self) -> &[u8; 32] {
        &self.0
    }

    /// The identity of what `from` gives, up to its end, with no look at the keys in it. So it
    /// works where a key does not load, and also for a file that is damaged.
    ///
    /// A file above [`KeyFile::MAX_OCTETS`] has none.
    pub fn read_from(from: &mut dyn io::Read) -> Result<Self, KeyFileError> {
        let octets = input::read(from, KeyFile::MAX_OCTETS).map_err(KeyFileError::Unread)?;
        if octets.len() > KeyFile::MAX_OCTETS {
            // A later form can be longer, and is not damaged.
            key_text::version(&octets)?;
            return Err(KeyFileError::TooLarge);
        }
        Ok(Self::of(&octets))
    }

    /// The hasher keeps a block of its input, so it is wiped. BLAKE3 makes copies on the stack that
    /// nothing wipes.
    fn of(octets: &[u8]) -> Self {
        let mut hasher = Zeroizing::new(blake3::Hasher::new());
        hasher.update(octets);
        Self(*hasher.finalize().as_bytes())
    }
}

/// In hex.
impl fmt::Display for KeyFileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|octet| write!(f, "{octet:02x}"))
    }
}

impl fmt::Debug for KeyFileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyFileId({self})")
    }
}

/// What a restore or a start can say of a key file that it read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyFileVerdict {
    /// The keys are there.
    Readable,
    /// The octets are no key file of this zone in this form. They stay so at the next read.
    Damaged,
    /// The file can be a good one: it was not read, it is of a later build or of another zone, or
    /// the crypto library did not load a key. Leave it where it is, put no other file in its place,
    /// and stop.
    Keep,
}

impl KeyFileVerdict {
    pub fn of(read: &Result<KeyFile, KeyFileError>) -> Self {
        match read {
            Ok(_) => Self::Readable,
            Err(
                KeyFileError::TooLarge
                | KeyFileError::NotTheForm
                | KeyFileError::Set(_)
                | KeyFileError::Tag,
            ) => Self::Damaged,
            Err(
                KeyFileError::Unread(_)
                | KeyFileError::Version
                | KeyFileError::OtherApex
                | KeyFileError::Key(_),
            ) => Self::Keep,
        }
    }
}

/// The keys of one zone, checked as a set. It is the content of a key file.
///
/// No method gives a private octet, and [`Self::write_to`] takes a file alone:
///
/// ```
/// fn write(keys: &signer::KeyFile, file: &std::fs::File) {
///     keys.write_to(file).ok();
/// }
/// ```
///
/// ```compile_fail,E0308
/// fn write(keys: &signer::KeyFile, buffer: &mut Vec<u8>) {
///     keys.write_to(buffer).ok();
/// }
/// ```
///
/// A new content is a new value: take [`Self::into_keys`], change the list, and call [`Self::new`]
/// with the next revision.
pub struct KeyFile {
    revision: u64,
    apex: Name<'static>,
    algorithm: SigningAlgorithm,
    mode: KeyMode,
    keys: Vec<StoredKey>,
    identity: KeyFileId,
}

impl KeyFile {
    pub const MAX_KEYS: usize = 8;
    /// The longest file.
    pub const MAX_OCTETS: usize = 64 * 1024;
    /// The last revision, the largest integer of TOML.
    pub const MAX_REVISION: u64 = i64::MAX as u64;

    /// Checks `keys` as the whole set of the zone `apex`.
    ///
    /// Each key has `algorithm` and a role of `mode`. Each role has one active key and at most one
    /// other. No two keys have one public key. Two keys can share a key tag, so a tag names no key.
    /// `revision` is 1 to [`Self::MAX_REVISION`].
    pub fn new(
        revision: u64,
        apex: &Name<'_>,
        algorithm: SigningAlgorithm,
        mode: KeyMode,
        keys: Vec<StoredKey>,
    ) -> Result<Self, KeySetError> {
        if !(1..=Self::MAX_REVISION).contains(&revision) {
            return Err(KeySetError::Revision);
        }
        judge(mode, keys.iter().map(|key| (key.key.role(), key.state)))?;
        if keys.iter().any(|key| key.key.algorithm() != algorithm) {
            return Err(KeySetError::Algorithm);
        }
        for (at, key) in keys.iter().enumerate() {
            let public = key.key.dnskey().public_key();
            if (keys[..at].iter()).any(|other| other.key.dnskey().public_key() == public) {
                return Err(KeySetError::SameKey);
            }
        }
        let mut file = Self {
            revision,
            apex: apex.clone().into_owned(),
            algorithm,
            mode,
            keys,
            identity: KeyFileId([0; 32]),
        };
        file.identity = KeyFileId::of(&file.text());
        Ok(file)
    }

    /// Reads the file of the zone `apex` up to the end of `from`.
    ///
    /// It takes only the octets that [`Self::write_to`] writes. One fault gives no key at all. The
    /// apex is compared before a key is decoded. [`KeyFileVerdict::of`] says what an error allows.
    pub fn read_from(apex: &Name<'_>, from: &mut dyn io::Read) -> Result<Self, KeyFileError> {
        let octets = input::read(from, Self::MAX_OCTETS).map_err(KeyFileError::Unread)?;
        // Before the size: a later form can be longer, and is not damaged.
        let rest = key_text::version(&octets)?;
        if octets.len() > Self::MAX_OCTETS {
            return Err(KeyFileError::TooLarge);
        }
        let (head, entries) = key_text::read(rest, apex)?;
        judge(
            head.mode,
            entries.iter().map(|entry| (entry.role, entry.state)),
        )?;
        let mut keys = Vec::with_capacity(entries.len());
        for entry in entries {
            let stored = base64::decode(entry.private).map_err(|_| KeyFileError::NotTheForm)?;
            // The role is from the file, because a KSK and a CSK have the same flags.
            let key = SigningKey::from_pkcs8(head.algorithm, entry.role, &stored)
                .map_err(KeyFileError::Key)?;
            if key.dnskey().key_tag() != entry.tag {
                return Err(KeyFileError::Tag);
            }
            keys.push(StoredKey::of(key, stored, entry.state));
        }
        let file = Self::new(head.revision, apex, head.algorithm, head.mode, keys)?;
        // This refuses each other spelling of the same content.
        match *file.text() == *octets {
            true => Ok(file),
            false => Err(KeyFileError::NotTheForm),
        }
    }

    /// The revision in the file of the zone `apex` that `from` gives, for the name of a retired file.
    ///
    /// It reads the head alone, so it works where a key does not load, and also for a file that is
    /// damaged after its apex.
    pub fn revision_of(apex: &Name<'_>, from: &mut dyn io::Read) -> Result<u64, KeyFileError> {
        let octets = input::read(from, Self::MAX_OCTETS).map_err(KeyFileError::Unread)?;
        key_text::revision_of(key_text::version(&octets)?, apex)
    }

    /// The apex of the file that `from` gives, for a caller that knows no zone of it.
    ///
    /// It reads up to the end of the line of the apex and no further. So a file that is damaged
    /// after it, or that does not read after it, still says whose keys it holds.
    pub fn apex_of(from: &mut dyn io::Read) -> Result<Name<'static>, KeyFileError> {
        let octets = input::read_lines(from, key_text::APEX_LINES, key_text::APEX_OCTETS)
            .map_err(KeyFileError::Unread)?;
        key_text::apex_of(key_text::version(&octets)?)
    }

    /// Writes the whole text to `file`, which has the identity [`Self::identity`] then. It does not
    /// sync. This is the one way of a private octet out of this crate.
    ///
    /// The caller makes a new file for this under a name that was free. This call refuses what a
    /// descriptor shows: something other than a regular file, a mode other than 0600, a file with
    /// content, and a place past the start. After an error of the system the file can hold a part
    /// of the text.
    pub fn write_to(&self, mut file: &File) -> Result<(), WriteError> {
        let found = file.metadata()?;
        let mode = found.permissions().mode() & 0o7777;
        if !found.is_file() || mode != 0o600 || found.len() != 0 || file.stream_position()? != 0 {
            return Err(WriteError::NotANewFile);
        }
        file.write_all(&self.text())?;
        Ok(())
    }

    fn text(&self) -> Zeroizing<Vec<u8>> {
        let head = Head {
            revision: self.revision,
            algorithm: self.algorithm,
            mode: self.mode,
        };
        key_text::write(&head, &self.apex, &self.keys)
    }

    pub fn identity(&self) -> KeyFileId {
        self.identity
    }

    /// For the name of a retired file and for people. It proves nothing: a restored file can have
    /// the revision of another one.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }

    pub fn mode(&self) -> KeyMode {
        self.mode
    }

    pub fn keys(&self) -> &[StoredKey] {
        &self.keys
    }

    pub fn into_keys(self) -> Vec<StoredKey> {
        self.keys
    }

    /// Whether this file is of the zone of `other` and has each private key of it, as the same octets.
    /// Where it has not, `other` can be the only copy of a key. A role and a state do not count.
    pub fn has_each_key_of(&self, other: &Self) -> bool {
        let has = |old: &StoredKey| {
            let mut keys = self.keys.iter();
            keys.any(|new| new.stored.octets() == old.stored.octets())
        };
        self.apex == other.apex && other.keys.iter().all(has)
    }
}

/// Written by hand, so a new field shows nothing before someone decides that it can.
impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyFile")
            .field("revision", &self.revision)
            .field("apex", &format_args!("{}", self.apex))
            .field("algorithm", &self.algorithm)
            .field("mode", &self.mode)
            .field("identity", &self.identity)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// The rules on the roles and the states of a set, which need no key.
fn judge(
    mode: KeyMode,
    keys: impl ExactSizeIterator<Item = (KeyRole, RolloverState)> + Clone,
) -> Result<(), KeySetError> {
    if !(1..=KeyFile::MAX_KEYS).contains(&keys.len()) {
        return Err(KeySetError::Count);
    }
    for (role, state) in keys.clone() {
        if !mode.roles().contains(&role) {
            return Err(KeySetError::Role);
        }
        if state == RolloverState::Outgoing && role != KeyRole::Zsk {
            return Err(KeySetError::State);
        }
    }
    for role in mode.roles() {
        let states = keys.clone().filter(|(of, _)| of == role);
        let active = states
            .clone()
            .filter(|(_, state)| *state == RolloverState::Active)
            .count();
        if active != 1 || states.count() > 2 {
            return Err(KeySetError::State);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ALGORITHM: NewKeyAlgorithm = NewKeyAlgorithm::EcdsaP256Sha256;

    fn made(state: RolloverState) -> StoredKey {
        StoredKey::generate(ALGORITHM, KeyRole::Csk, state).unwrap()
    }

    /// The public part of `key`, with the octets of `stored`.
    fn mixed(key: &StoredKey, stored: &StoredKey, state: RolloverState) -> StoredKey {
        let own = SigningKey::from_pkcs8(ALGORITHM.into(), KeyRole::Csk, &key.stored).unwrap();
        let octets = Zeroizing::new(stored.stored.octets().to_vec());
        StoredKey::of(own, Pkcs8::new(octets), state)
    }

    fn file(apex: &str, keys: Vec<StoredKey>) -> KeyFile {
        let apex = Name::from_text(apex).unwrap();
        KeyFile::new(1, &apex, ALGORITHM.into(), KeyMode::Csk, keys).unwrap()
    }

    /// A file has each key of another one only where each private part is there with the same octets, in
    /// a file of the same zone. One more key and another state do not count. A failure here prints no
    /// key.
    /// Breaks: the tag alone is compared. The public part alone is compared. One key of the other file
    /// is enough. The apex is not compared.
    #[test]
    fn a_file_has_each_key_of_another_by_its_private_octets() {
        use RolloverState::{Active, Incoming};
        let (a, b) = (made(Active), made(Active));
        let one = file("a.test", vec![mixed(&a, &a, Active)]);
        let both = |apex| {
            let keys = vec![mixed(&a, &a, Incoming), mixed(&b, &b, Active)];
            file(apex, keys)
        };
        let two = both("a.test");
        assert!(one.has_each_key_of(&one));
        assert!(two.has_each_key_of(&one));
        assert!(!one.has_each_key_of(&two));
        assert!(!file("a.test", vec![mixed(&b, &b, Active)]).has_each_key_of(&one));
        assert!(!both("b.test").has_each_key_of(&one));
        // The same public part, and so the same tag.
        let other = file("a.test", vec![mixed(&a, &b, Active)]);
        assert!(!other.has_each_key_of(&one));
        assert!(!one.has_each_key_of(&other));
    }
}
