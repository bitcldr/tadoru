//! The key file of TSIG, `secrets/tsig/keys.toml` under the state root: its checks, its read into
//! buffers that are wiped, its form, and its write.
//!
//! The walk to the directory and the order of a write are those of `files`, so the key file and
//! the secrets of the node share every durable step and every fault of a test. The secret task,
//! and `tadoru tsig` with the server stopped, is the one writer of the directory, so the file has
//! one fixed temporary name.
//!
//! Nothing here writes a log line or holds a byte of the file in an error: a failure is a
//! [`Failed`] or a [`TsigFileFault`]. The text is parsed once, and its members are read from the
//! parsed table, with no text behind it, so an error of a member holds no copy of the file. What
//! is not wiped: the strings that `toml` makes inside itself while it reads; the error of a text
//! that is not TOML, which holds a copy of the whole file and is dropped unread; the error of a
//! member of the wrong type, which can quote its value; and the buffers of the kernel.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use dns_proto::Name;
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use serde::Deserialize;
use tadoru_core::{
    SecretFault, TsigAlgorithm, TsigFileFault, TsigKey, TsigKeyProblem, TsigKeys, TsigNotAdded,
};
use zeroize::Zeroizing;

use super::files::{Cause, Failed, Files, Found, Leaf, Outcome, Step, Walk, is_link, service};

pub mod routes;
mod served;

pub(crate) use served::Changes;
pub use served::{KeyAdded, KeyFailure, KeyRemoved, KeySecret, NewKey, TsigServed};

/// The name of the key file in `secrets/tsig/`, and of its temporary file.
pub(crate) const NAME: &str = "keys.toml";
pub(crate) const TEMPORARY: &str = ".keys.toml.tmp";

/// The largest key file, in bytes. The largest set, 256 keys of the longest secret and of the
/// longest name in its longest form, every octet written as `\\DDD`, takes about 70 % of it.
pub const LARGEST: usize = 512 * 1024;

const FILE_MODE: u32 = 0o600;

/// The first lines of each file that the server writes.
const HEAD: &str = "# secrets/tsig/keys.toml: written by the server. Do not copy it to another host \
                    in the clear.\nversion = 1\n";

/// The room of the text of one entry around its name and its secret: the keys, the quotes, the
/// algorithm, the 20 digits of a time and `false`.
const ENTRY_ROOM: usize = 128;

/// A key as the file holds it: the key, and what the list of the keys shows of it.
///
/// The secret is wiped at the drop, and only the writer of the file reads its octets. While the
/// server runs, each secret is held here, for the next write, and in its [`TsigKey`], for HMAC.
/// So no crate that holds a `TsigKey` gains a way to read the octets.
pub struct FileKey {
    /// In lower case, as [`TsigKey::new`] keeps it.
    name: Name<'static>,
    algorithm: TsigAlgorithm,
    secret: Zeroizing<Box<[u8]>>,
    created_at: u64,
    made: bool,
}

impl FileKey {
    /// The latest `created_at` that the file holds, the largest integer of TOML.
    pub const LATEST: u64 = i64::MAX.unsigned_abs();

    /// A key by the rules of [`TsigKey::new`], which copies `secret` into a buffer that it wipes
    /// at its drop. `created_at` is in seconds since the Unix epoch, and a later time is kept as
    /// [`Self::LATEST`]. `made` says that the server made the secret.
    pub fn new(
        name: &Name<'_>,
        algorithm: TsigAlgorithm,
        secret: &[u8],
        created_at: u64,
        made: bool,
    ) -> Result<Self, TsigKeyProblem> {
        let checked = TsigKey::new(name, algorithm, secret)?;
        Ok(Self {
            name: checked.name().clone(),
            algorithm,
            // An allocation of the exact length, so no growth or shrink frees a copy unwiped.
            secret: Zeroizing::new(Box::from(secret)),
            created_at: created_at.min(Self::LATEST),
            made,
        })
    }

    /// The name, in lower case.
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    pub fn algorithm(&self) -> TsigAlgorithm {
        self.algorithm
    }

    /// The count of the octets of the secret.
    pub fn secret_octets(&self) -> usize {
        self.secret.len()
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn made(&self) -> bool {
        self.made
    }

    /// A key whose secret the server makes: `output_len` octets of the algorithm from the
    /// generator of the system, as long as the output of the hash, and the base64 of them for the
    /// one answer that holds it. `hmac-sha1` and `hmac-sha1-96` exist for an old peer, so a key of
    /// them takes the secret of that peer, and none is made.
    pub fn make(
        name: &Name<'_>,
        algorithm: TsigAlgorithm,
        created_at: u64,
    ) -> Result<(Self, MadeSecret), NotMade> {
        use rand::Rng as _;

        if matches!(
            algorithm,
            TsigAlgorithm::HmacSha1 | TsigAlgorithm::HmacSha1Trunc96
        ) {
            return Err(NotMade::Old(algorithm));
        }
        let mut octets = Zeroizing::new(vec![0u8; algorithm.output_len()]);
        rand::rng().fill(&mut octets[..]);
        let key = Self::new(name, algorithm, &octets, created_at, true).map_err(NotMade::Key)?;
        // Made at its final size, so no growth frees a part of it unwiped.
        let mut text = Zeroizing::new(String::with_capacity(
            base64::encoded_len(octets.len(), true).unwrap_or(0),
        ));
        STANDARD.encode_string(&octets[..], &mut text);
        Ok((key, MadeSecret(text)))
    }

    /// The key of the set that the server serves.
    fn key(&self) -> Option<TsigKey> {
        TsigKey::new(&self.name, self.algorithm, &self.secret).ok()
    }

    /// Another key with the same fields, and its own buffer of the secret, wiped at its drop.
    fn copy(&self) -> Self {
        Self {
            name: self.name.clone(),
            algorithm: self.algorithm,
            secret: Zeroizing::new(Box::from(&self.secret[..])),
            created_at: self.created_at,
            made: self.made,
        }
    }
}

/// Why the server makes no secret for a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotMade {
    #[error("the server makes no secret for {}, which takes the secret of the old peer", .0.name())]
    Old(TsigAlgorithm),
    #[error(transparent)]
    Key(TsigKeyProblem),
}

/// A secret that the server made, as the base64 of RFC 4648 section 4 with its padding, for the
/// one answer that holds it. It prints as `<redacted>` and is wiped at its drop.
pub struct MadeSecret(Zeroizing<String>);

impl MadeSecret {
    /// The base64 itself. Named so that each call says that a secret leaves the type.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The buffer of the base64, moved out with no copy, for the one answer that holds it.
    pub fn into_text(self) -> Zeroizing<String> {
        self.0
    }
}

impl std::fmt::Debug for MadeSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MadeSecret(<redacted>)")
    }
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileKey")
            .field("name", &format_args!("{}", self.name))
            .field("algorithm", &self.algorithm)
            .field("secret_octets", &self.secret.len())
            .field("created_at", &self.created_at)
            .field("made", &self.made)
            .finish()
    }
}

/// The keys of the file, by the wire octets of their names in lower case, as [`TsigKeys`] orders
/// them. At most [`TsigKeys::MAX`], and one name has one key, whatever its case.
#[derive(Debug, Default)]
pub struct KeyFile {
    keys: BTreeMap<Box<[u8]>, FileKey>,
}

impl KeyFile {
    /// A file with no key.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a key, where no key has its name in any case and the file has room.
    pub fn add(&mut self, key: FileKey) -> Result<(), TsigNotAdded> {
        let folded = fold(&key.name);
        if self.keys.contains_key(&folded) {
            return Err(TsigNotAdded::Duplicate);
        }
        if self.keys.len() >= TsigKeys::MAX {
            return Err(TsigNotAdded::TooMany);
        }
        self.keys.insert(folded, key);
        Ok(())
    }

    /// The key of a name, in any case.
    pub fn get(&self, name: &Name<'_>) -> Option<&FileKey> {
        self.keys.get(&fold(name))
    }

    /// Take out the key of a name, in any case.
    pub fn remove(&mut self, name: &Name<'_>) -> Option<FileKey> {
        self.keys.remove(&fold(name))
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Every key, in the order of the set.
    pub fn iter(&self) -> impl Iterator<Item = &FileKey> {
        self.keys.values()
    }

    /// Another file with the same keys, each with its own buffer of its secret, as the base of
    /// the next write.
    fn copy(&self) -> Self {
        Self {
            keys: self
                .keys
                .iter()
                .map(|(folded, key)| (folded.clone(), key.copy()))
                .collect(),
        }
    }

    /// The set of these keys, which the server serves.
    pub fn keys(&self) -> TsigKeys {
        let mut keys = TsigKeys::new();
        for key in self.keys.values() {
            // Each key passed the checks of the set when it was made, so neither step refuses
            // it. A key that one did refuse would be left out, which fails closed.
            if let Some(key) = key.key() {
                let _ = keys.add(key);
            }
        }
        keys
    }
}

/// The wire octets of `name` in lower case. A length byte is 63 at most, below every letter.
fn fold(name: &Name<'_>) -> Box<[u8]> {
    let mut octets = Box::<[u8]>::from(name.wire());
    octets.make_ascii_lowercase();
    octets
}

/// What the key file holds.
#[derive(Debug)]
pub enum Held {
    /// No file, or no `secrets/` or `secrets/tsig/`: no key, and no fault.
    Unset,
    Set(KeyFile),
    /// The file is there, or may be, and gives no key at all.
    Unreadable(TsigFileFault),
}

/// What a start found.
#[derive(Debug)]
pub struct Opened {
    pub held: Held,
    /// Whether a temporary file that a stopped write left was removed.
    pub removed: bool,
    /// The removal of such a file that failed. The next write removes it, and it is never read.
    pub left: Option<Failed>,
}

/// The key file of one state root, through the walk and the faults of its [`Files`].
#[derive(Clone)]
pub struct TsigFile {
    files: Files,
}

impl Files {
    /// The key file of TSIG of the same state root.
    pub fn tsig(&self) -> TsigFile {
        TsigFile {
            files: self.clone(),
        }
    }
}

impl TsigFile {
    /// What a start reads, after the removal of the temporary file that a stopped write left. A
    /// directory that fails a check gives its word, and nothing is removed from it.
    pub fn open(&self) -> Opened {
        let walk = match self.files.walk(Leaf::Tsig, false) {
            Ok(Found::Walked(walk)) => walk,
            Ok(Found::Missing) => {
                return Opened {
                    held: Held::Unset,
                    removed: false,
                    left: None,
                };
            }
            Err(failed) => {
                return Opened {
                    held: Held::Unreadable(directory_fault(failed)),
                    removed: false,
                    left: None,
                };
            }
        };
        let (removed, left) = match self.files.remove_leftover(&walk, TEMPORARY) {
            Ok(removed) => (removed, None),
            Err(failed) => (false, Some(failed)),
        };
        if removed {
            // Best effort: a removal that a crash undoes leaves a file that the next start removes.
            let _ = state::sync::full(&walk.leaf);
        }
        Opened {
            held: self.read_in(&walk),
            removed,
            left,
        }
    }

    /// Read the file again, as a start does, with no removal.
    pub fn read(&self) -> Held {
        match self.files.walk(Leaf::Tsig, false) {
            Ok(Found::Walked(walk)) => self.read_in(&walk),
            Ok(Found::Missing) => Held::Unset,
            Err(failed) => Held::Unreadable(directory_fault(failed)),
        }
    }

    /// Write `keys` as the whole file: a temporary file of mode 0600, synced, then renamed over
    /// the file, which is the commit, then the sync of `secrets/tsig/`, `secrets/` and the state
    /// root. A missing directory is made with mode 0700. `done` is the time of the change of the
    /// file.
    pub fn write(&self, keys: &KeyFile) -> Outcome<Option<SystemTime>> {
        let text = render(keys);
        self.files.replace(Leaf::Tsig, NAME, TEMPORARY, &text, None)
    }

    fn read_in(&self, walk: &Walk) -> Held {
        match self.bytes_in(walk) {
            Ok(None) => Held::Unset,
            Ok(Some(bytes)) => match parse(&bytes) {
                Ok(keys) => Held::Set(keys),
                Err(fault) => Held::Unreadable(fault),
            },
            Err(fault) => Held::Unreadable(fault),
        }
    }

    /// The bytes of the file. Each check runs on the descriptor that is read, and a file that
    /// fails one is never read.
    fn bytes_in(&self, walk: &Walk) -> Result<Option<Zeroizing<Vec<u8>>>, TsigFileFault> {
        self.files
            .before(Step::Read)
            .map_err(|_| TsigFileFault::Unread)?;
        let descriptor = match rustix::fs::openat(
            &walk.leaf,
            NAME,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(descriptor) => descriptor,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) if is_link(&walk.leaf, NAME) => return Err(TsigFileFault::Link),
            // A socket, or a device with nothing behind it: not a regular file.
            Err(Errno::NXIO) => return Err(TsigFileFault::NotAFile),
            Err(_) => return Err(TsigFileFault::Unread),
        };
        let mut file = File::from(descriptor);
        let metadata = file.metadata().map_err(|_| TsigFileFault::Unread)?;
        judge_file(
            metadata.file_type().is_file(),
            metadata.uid(),
            metadata.mode(),
            metadata.size(),
            service(),
        )?;
        // One allocation of a fixed length, wiped at its drop, so no growth leaves a copy behind.
        // One byte more than the largest file, to see a file that grew after the check.
        let mut bytes = Zeroizing::new(vec![0u8; LARGEST + 1]);
        let mut length = 0;
        while length < bytes.len() {
            match file.read(&mut bytes[length..]) {
                Ok(0) => break,
                Ok(read) => length += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(TsigFileFault::Unread),
            }
        }
        if length > LARGEST {
            return Err(TsigFileFault::TooLarge);
        }
        bytes.truncate(length);
        Ok(Some(bytes))
    }
}

/// The word of a directory that did not walk.
fn directory_fault(failed: Failed) -> TsigFileFault {
    match failed.cause {
        Cause::Judged(SecretFault::DirectoryLink) => TsigFileFault::DirectoryLink,
        Cause::Judged(SecretFault::DirectoryNotADirectory) => TsigFileFault::DirectoryNotADirectory,
        Cause::Judged(SecretFault::DirectoryWrongOwner) => TsigFileFault::DirectoryWrongOwner,
        Cause::Judged(SecretFault::DirectoryWrongMode) => TsigFileFault::DirectoryWrongMode,
        // A code of the system. The walk judges a directory with the four words above alone.
        Cause::Judged(_) | Cause::System(_) => TsigFileFault::DirectoryUnread,
    }
}

/// The rule of the key file: a regular file, of the user that runs the server, of mode 0600, and
/// of at most 512 KiB. An empty file passes here, and has no version.
pub(crate) fn judge_file(
    regular: bool,
    owner: u32,
    mode: u32,
    size: u64,
    service: u32,
) -> Result<(), TsigFileFault> {
    if !regular {
        return Err(TsigFileFault::NotAFile);
    }
    if owner != service {
        return Err(TsigFileFault::WrongOwner);
    }
    if mode & 0o7777 != FILE_MODE {
        return Err(TsigFileFault::WrongMode);
    }
    if size > LARGEST as u64 {
        return Err(TsigFileFault::TooLarge);
    }
    Ok(())
}

/// Whether `version` is the integer 1, read from the parsed table with no copy of it.
fn is_version_one(table: &toml::de::DeTable<'_>) -> bool {
    match table.get("version").map(toml::Spanned::get_ref) {
        Some(toml::de::DeValue::Integer(integer)) => {
            i64::from_str_radix(integer.as_str(), integer.radix()) == Ok(1)
        }
        _ => false,
    }
}

/// Every member of the parsed table, which takes no member that the file does not name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(rename = "version")]
    _version: serde::de::IgnoredAny,
    #[serde(default)]
    key: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    algorithm: String,
    secret: SecretText,
    created_at: u64,
    made: bool,
}

/// The base64 of a secret, read into a buffer that is wiped at its drop.
struct SecretText(Zeroizing<String>);

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visit;
        impl serde::de::Visitor<'_> for Visit {
            type Value = SecretText;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<SecretText, E> {
                // An allocation of the exact length.
                Ok(SecretText(Zeroizing::new(String::from(text))))
            }

            fn visit_string<E: serde::de::Error>(self, text: String) -> Result<SecretText, E> {
                // The buffer moves under the guard, which wipes its whole capacity.
                Ok(SecretText(Zeroizing::new(text)))
            }
        }
        deserializer.deserialize_string(Visit)
    }
}

/// The keys of the text of a file, in the order of the checks: TOML, the version, the members,
/// the count, each entry, and the names. A file with any fault gives no key at all.
fn parse(bytes: &[u8]) -> Result<KeyFile, TsigFileFault> {
    let text = std::str::from_utf8(bytes).map_err(|_| TsigFileFault::NotToml)?;
    let document = members(text)?.map_err(|_| TsigFileFault::BadEntry)?;
    if document.key.len() > TsigKeys::MAX {
        return Err(TsigFileFault::TooMany);
    }
    let mut keys = KeyFile::new();
    for entry in &document.key {
        keys.add(entry.key()?).map_err(|refused| match refused {
            TsigNotAdded::Duplicate => TsigFileFault::Duplicate,
            TsigNotAdded::TooMany => TsigFileFault::TooMany,
        })?;
    }
    Ok(keys)
}

/// The members of a text of version 1, or the error of a member that does not read.
///
/// `toml::from_str` puts the whole text into each error of a member. A deserializer of the parsed
/// table has no text, so such an error holds no copy of a secret.
fn members(text: &str) -> Result<Result<Document, toml::de::Error>, TsigFileFault> {
    let table = toml::de::DeTable::parse(text).map_err(|_| TsigFileFault::NotToml)?;
    if !is_version_one(table.get_ref()) {
        return Err(TsigFileFault::Version);
    }
    Ok(Document::deserialize(toml::de::Deserializer::from(table)))
}

impl Entry {
    fn key(&self) -> Result<FileKey, TsigFileFault> {
        let name = Name::from_text(&self.name).ok_or(TsigFileFault::BadEntry)?;
        let algorithm = TsigAlgorithm::from_name(&self.algorithm).ok_or(TsigFileFault::BadEntry)?;
        let secret = decode(&self.secret.0)?;
        FileKey::new(&name, algorithm, &secret, self.created_at, self.made)
            .map_err(|_| TsigFileFault::BadEntry)
    }
}

/// The octets of the base64 of RFC 4648 section 4, with its padding and no other byte, into a
/// buffer of their bound that is wiped at its drop.
fn decode(text: &str) -> Result<Zeroizing<Vec<u8>>, TsigFileFault> {
    if text.len() > base64::encoded_len(TsigKey::SECRET_MAX, true).unwrap_or(0) {
        return Err(TsigFileFault::BadEntry);
    }
    let mut octets = Zeroizing::new(vec![0u8; base64::decoded_len_estimate(text.len())]);
    let length = STANDARD
        .decode_slice(text.as_bytes(), &mut octets[..])
        .map_err(|_| TsigFileFault::BadEntry)?;
    octets.truncate(length);
    Ok(octets)
}

/// The text of the whole file, in one buffer of its bound that never grows and is wiped at its
/// drop. The base64 of each secret is written straight into it.
fn render(keys: &KeyFile) -> Zeroizing<Vec<u8>> {
    let names: Vec<String> = keys.iter().map(|key| quoted(key.name())).collect();
    let bound = HEAD.len()
        + keys
            .iter()
            .zip(&names)
            .map(|(key, name)| {
                ENTRY_ROOM + name.len() + base64::encoded_len(key.secret.len(), true).unwrap_or(0)
            })
            .sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(bound));
    out.extend_from_slice(HEAD.as_bytes());
    for (key, name) in keys.iter().zip(&names) {
        out.extend_from_slice(b"\n[[key]]\nname = ");
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"\nalgorithm = \"");
        out.extend_from_slice(key.algorithm.name().as_bytes());
        out.extend_from_slice(b"\"\nsecret = \"");
        let start = out.len();
        out.resize(
            start + base64::encoded_len(key.secret.len(), true).unwrap_or(0),
            0,
        );
        // The room is the exact length, so the encoder never refuses it. Where it did, the
        // secret would be empty, and the next read would refuse the file.
        let written = STANDARD
            .encode_slice(&key.secret[..], &mut out[start..])
            .unwrap_or(0);
        out.truncate(start + written);
        out.extend_from_slice(b"\"\ncreated_at = ");
        out.extend_from_slice(key.created_at.to_string().as_bytes());
        out.extend_from_slice(b"\nmade = ");
        out.extend_from_slice(if key.made { b"true\n" } else { b"false\n" });
    }
    debug_assert!(out.len() <= bound, "the buffer of the key file grew");
    out
}

/// A name in presentation form without its last dot, as a TOML basic string. The form of a name
/// is printable ASCII with its own escapes, so only `\` and `"` need one more.
fn quoted(name: &Name<'_>) -> String {
    let mut text = name.to_string();
    if text.len() > 1 {
        text.pop();
    }
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            character if character.is_control() => {
                quoted.push_str(&format!("\\u{:04X}", u32::from(character)));
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
