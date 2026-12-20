//! The keys that a passphrase makes for an archive, and the MAC over its manifest.
//!
//! With a passphrase, a backup runs Argon2id once and records its settings in the manifest.
//! HKDF-SHA256 splits the output into the key that seals each secret and the key of an HMAC-SHA256
//! over the bytes of `manifest.json`, which goes in the next entry, `manifest.mac`. The manifest
//! holds the blake3 of each file, so the MAC covers every file that the archive lists. A restore
//! with the passphrase checks it before it unpacks anything.
//!
//! An archive written before this has no `keys`: one key straight from Argon2id with the settings
//! of [`Cost::BEFORE_KEYS`], and no MAC.

use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{CIPHER, Encryption, MANIFEST, MAX_MANIFEST_BYTES, Manifest, Message};
use crate::error::StoreError;

/// The name of the MAC inside the archive, the entry right after the manifest.
pub const MANIFEST_MAC: &str = "manifest.mac";

/// The names that [`Keys`] carries, so a reader knows what it cannot read.
const KDF: &str = "argon2id";
const SPLIT: &str = "hkdf-sha256";
const MAC: &str = "hmac-sha256";

/// The labels of HKDF-Expand, byte for byte, each for an output of 32 bytes.
const SEAL_LABEL: &[u8] = b"tadoru backup v2 seal";
const MAC_LABEL: &[u8] = b"tadoru backup v2 mac";

/// The most memory and the most passes that a reader takes, before it checks anything: the cost
/// that this build writes. A newer build that writes more is a newer version, which a restore
/// refuses before it reads the settings.
pub const MOST_MEMORY_KIB: u32 = 65_536;
pub const MOST_PASSES: u32 = 3;

/// The least memory that Argon2id takes for one lane.
const LEAST_MEMORY_KIB: u32 = 8;

/// The bounds of the salt, in bytes. A backup writes 32.
const SALT_BYTES: std::ops::RangeInclusive<usize> = 16..=128;

/// The most bytes that the read of the head of an archive takes out of its decompressed stream:
/// the manifest at its limit, and the headers and the MAC around it. A long-name or PAX header
/// past it fails the read rather than filling memory.
pub const HEAD_LIMIT: u64 = MAX_MANIFEST_BYTES + 64 * 1024;

/// A key of 32 bytes, wiped when it drops.
pub(super) type Key = Zeroizing<[u8; 32]>;

/// The MAC in the archive: 32 bytes as lowercase hexadecimal, and nothing else.
const MAC_TEXT: usize = 64;

/// How the key of an archive was made: the settings of Argon2id, and the names of the split and
/// of the MAC. Absent in an archive written before them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Keys {
    pub kdf: String,
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
    pub split: String,
    pub mac: String,
}

impl Keys {
    fn written(cost: Cost) -> Self {
        Self {
            kdf: String::from(KDF),
            memory_kib: cost.memory_kib,
            passes: cost.passes,
            lanes: cost.lanes,
            split: String::from(SPLIT),
            mac: String::from(MAC),
        }
    }

    /// Whether this build takes these settings. It runs nothing, so a refused setting costs no
    /// derivation.
    ///
    /// # Errors
    ///
    /// [`StoreError::Failed`] for a name this build cannot read, or a setting past its bounds.
    pub fn check(&self) -> Result<(), StoreError> {
        self.cost().map(|_| ())
    }

    fn cost(&self) -> Result<Cost, StoreError> {
        for (what, named, known) in [
            ("key function", &self.kdf, KDF),
            ("split", &self.split, SPLIT),
            ("MAC", &self.mac, MAC),
        ] {
            if named != known {
                return Err(refused(format!(
                    "the archive names the {what} {named}, which this build cannot read"
                )));
            }
        }
        for (what, value, least, most) in [
            (
                "memory_kib",
                self.memory_kib,
                LEAST_MEMORY_KIB,
                MOST_MEMORY_KIB,
            ),
            ("passes", self.passes, 1, MOST_PASSES),
            ("lanes", self.lanes, 1, 1),
        ] {
            if !(least..=most).contains(&value) {
                return Err(refused(format!(
                    "the archive asks for {what} {value}, and this build takes {least} to {most}"
                )));
            }
        }
        Ok(Cost {
            memory_kib: self.memory_kib,
            passes: self.passes,
            lanes: self.lanes,
        })
    }
}

/// What a restore checked of an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// The MAC, with the passphrase.
    Mac,
    /// Nothing: the archive has a MAC, and no passphrase was given to check it.
    NoPassphrase,
    /// Nothing: the archive has no MAC.
    NoMac,
}

/// What a restore with a passphrase does with an archive that has no MAC: an archive written by a
/// build before the MAC, or one whose MAC somebody removed with every sealed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithoutMac {
    Refuse,
    /// `tadoru restore --without-mac`. A MAC that is there is checked all the same.
    Accept,
}

/// The settings of one run of Argon2id, version 0x13, with an output of 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Cost {
    pub(super) memory_kib: u32,
    pub(super) passes: u32,
    pub(super) lanes: u32,
}

impl Cost {
    /// What a backup writes.
    pub(super) const ARCHIVE: Cost = Cost {
        memory_kib: 65_536,
        passes: 3,
        lanes: 1,
    };

    /// The settings of an archive with no `keys`, frozen: `Params::DEFAULT` of the crate `argon2`
    /// when every such archive was written, which a later version of the crate may change.
    pub(super) const BEFORE_KEYS: Cost = Cost {
        memory_kib: 19_456,
        passes: 2,
        lanes: 1,
    };

    /// Argon2id over the passphrase, with the ASCII of the hexadecimal salt as its salt, as every
    /// archive has it.
    pub(super) fn run(
        self,
        passphrase: &tadoru_core::Secret,
        salt: &str,
    ) -> Result<Key, StoreError> {
        use argon2::{Algorithm, Argon2, Params, Version};

        hooks::argon2_ran();
        let failed = |error: argon2::Error| {
            StoreError::failed("deriving the archive key", &Message(error.to_string()))
        };
        let params =
            Params::new(self.memory_kib, self.passes, self.lanes, Some(32)).map_err(failed)?;
        let mut key = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase.expose().as_bytes(), salt.as_bytes(), &mut *key)
            .map_err(failed)?;
        Ok(key)
    }
}

/// The points of the keys where a test steps in: the count of the runs of Argon2id, and the cost
/// that a backup writes. Outside the tests, no run is counted and the cost is that of an archive.
#[cfg(test)]
mod hooks {
    use super::Cost;

    thread_local! {
        /// How many times this thread ran Argon2id, for the tests that count the runs.
        pub(in crate::backup) static ARGON2_RUNS: std::cell::Cell<u32> =
            const { std::cell::Cell::new(0) };
        /// The cost that a backup on this thread writes, where a test sets another.
        pub(in crate::backup) static WRITE_COST: std::cell::Cell<Option<Cost>> =
            const { std::cell::Cell::new(None) };
    }

    pub(super) fn argon2_ran() {
        ARGON2_RUNS.with(|runs| runs.set(runs.get() + 1));
    }

    pub(super) fn write_cost() -> Cost {
        WRITE_COST
            .with(std::cell::Cell::get)
            .unwrap_or(Cost::ARCHIVE)
    }
}

#[cfg(not(test))]
mod hooks {
    use super::Cost;

    #[inline(always)]
    pub(super) fn argon2_ran() {}

    #[inline(always)]
    pub(super) fn write_cost() -> Cost {
        Cost::ARCHIVE
    }
}

#[cfg(test)]
pub(super) use hooks::{ARGON2_RUNS, WRITE_COST};

/// The keys that a passphrase makes for one archive.
///
/// The key that seals is wiped when the value drops. The key of the MAC is a `ring::hmac::Key`,
/// whose state ring offers no way to wipe; the bytes it was made from are wiped.
pub(super) struct Sealing {
    /// The key of XChaCha20-Poly1305 for each sealed file.
    pub(super) seal: Key,
    /// The key of the MAC, where the archive has one.
    mac: Option<ring::hmac::Key>,
}

impl Sealing {
    /// The keys of a new archive: a new salt, one run at [`Cost::ARCHIVE`], and the split.
    pub(super) fn fresh(
        passphrase: &tadoru_core::Secret,
    ) -> Result<(Encryption, Self), StoreError> {
        let cost = hooks::write_cost();
        let salt = tadoru_core::Secret::generate(16).expose().to_string();
        let made = cost.run(passphrase, &salt)?;
        let (seal, mac) = split(&made)?;
        let encryption = Encryption {
            cipher: String::from(CIPHER),
            salt,
            keys: Some(Keys::written(cost)),
        };
        Ok((encryption, Self::from_split(seal, &mac)))
    }

    /// The keys of an archive that records them. The checks of the settings come first, so a
    /// refused one runs nothing.
    pub(super) fn of(
        passphrase: &tadoru_core::Secret,
        encryption: &Encryption,
        keys: &Keys,
    ) -> Result<Self, StoreError> {
        check_encryption(encryption)?;
        let cost = keys.cost()?;
        let made = cost.run(passphrase, &encryption.salt)?;
        let (seal, mac) = split(&made)?;
        Ok(Self::from_split(seal, &mac))
    }

    /// The one key of an archive with no `keys`, which has no MAC.
    pub(super) fn before_keys(
        passphrase: &tadoru_core::Secret,
        encryption: &Encryption,
    ) -> Result<Self, StoreError> {
        check_encryption(encryption)?;
        Ok(Self {
            seal: Cost::BEFORE_KEYS.run(passphrase, &encryption.salt)?,
            mac: None,
        })
    }

    fn from_split(seal: Key, mac: &[u8; 32]) -> Self {
        Self {
            seal,
            mac: Some(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, mac)),
        }
    }

    /// The MAC of the bytes of a manifest, as the archive holds it, where these keys have one.
    pub(super) fn sign(&self, text: &[u8]) -> Option<String> {
        let key = self.mac.as_ref()?;
        Some(hex(ring::hmac::sign(key, text).as_ref()))
    }

    /// Check the MAC of `text`, in constant time. One refusal for a wrong passphrase and for a
    /// changed archive, because nothing tells the two apart.
    pub(super) fn verify(&self, text: &[u8], mac: &[u8; 32]) -> Result<(), StoreError> {
        let Some(key) = self.mac.as_ref() else {
            return Err(refused(String::from("these keys make no MAC")));
        };
        ring::hmac::verify(key, text, mac).map_err(|_| {
            refused(String::from(
                "the passphrase is wrong, or the archive changed after it was written: its \
                 manifest does not match its MAC, so nothing in it is restored",
            ))
        })
    }
}

/// The cipher and the salt that every archive with a passphrase records.
fn check_encryption(encryption: &Encryption) -> Result<(), StoreError> {
    if encryption.cipher != CIPHER {
        return Err(refused(format!(
            "the archive names the cipher {}, which this build cannot read",
            encryption.cipher
        )));
    }
    if !SALT_BYTES.contains(&encryption.salt.len()) {
        return Err(refused(format!(
            "the salt of the archive is {} bytes long, and this build takes {} to {}",
            encryption.salt.len(),
            SALT_BYTES.start(),
            SALT_BYTES.end()
        )));
    }
    Ok(())
}

/// HKDF-SHA256 (RFC 5869) over the output of Argon2id, with an empty salt: the key that seals and
/// the key of the MAC, 32 bytes each.
pub(super) fn split(made: &[u8; 32]) -> Result<(Key, Key), StoreError> {
    use ring::hkdf::{HKDF_SHA256, Salt};

    let failed = |_| {
        StoreError::failed(
            "deriving the archive key",
            &Message(String::from("HKDF failed")),
        )
    };
    let prk = Salt::new(HKDF_SHA256, &[]).extract(made);
    let mut seal = Zeroizing::new([0u8; 32]);
    let mut mac = Zeroizing::new([0u8; 32]);
    prk.expand(&[SEAL_LABEL], HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut *seal))
        .map_err(failed)?;
    prk.expand(&[MAC_LABEL], HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut *mac))
        .map_err(failed)?;
    Ok((seal, mac))
}

/// The head of an archive: the bytes of its manifest as the archive holds them, the manifest they
/// hold, and the MAC of the entry after it.
#[derive(Debug)]
pub struct Head {
    pub(super) text: Vec<u8>,
    pub manifest: Manifest,
    pub mac: Option<[u8; 32]>,
}

impl Head {
    /// Read the head of the decompressed stream of an archive, and nothing past it: the manifest,
    /// which comes first as a plain file, and the entry after it, which is the MAC where it is
    /// `manifest.mac`. At most [`HEAD_LIMIT`] bytes, before `tar` reads a header.
    ///
    /// # Errors
    ///
    /// [`StoreError::Failed`] where the stream is not such a head, where the manifest is no
    /// manifest, or where it names keys and no MAC follows, or the reverse.
    pub fn read(tar: impl Read) -> Result<Self, StoreError> {
        let unread = |error: std::io::Error| StoreError::failed("reading the archive", &error);
        let mut reading = tar::Archive::new(tar.take(HEAD_LIMIT));
        let mut entries = reading.entries().map_err(unread)?;
        let first = entries
            .next()
            .ok_or_else(|| refused(String::from("it holds no manifest")))?
            .map_err(unread)?;
        if first.path().map_err(unread)?.as_ref() != Path::new(MANIFEST)
            || !first.header().entry_type().is_file()
        {
            return Err(refused(format!(
                "its first entry is not {MANIFEST} as a plain file, which a backup writes first"
            )));
        }
        // One byte more than the limit, so a manifest that fills it is refused rather than read
        // short and then rejected as broken JSON.
        let mut text = Vec::new();
        first
            .take(MAX_MANIFEST_BYTES + 1)
            .read_to_end(&mut text)
            .map_err(|error| StoreError::failed("reading the manifest", &error))?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES {
            return Err(StoreError::failed(
                "reading the manifest",
                &Message(format!(
                    "it is longer than {MAX_MANIFEST_BYTES} bytes, which is more entries than a \
                     state root has"
                )),
            ));
        }
        let manifest: Manifest = serde_json::from_slice(&text)
            .map_err(|error| StoreError::failed("reading the manifest", &error))?;

        let mac = match entries.next() {
            None => None,
            Some(next) => {
                let next = next.map_err(unread)?;
                if next.path().map_err(unread)?.as_ref() == Path::new(MANIFEST_MAC) {
                    if !next.header().entry_type().is_file() {
                        return Err(refused(format!("{MANIFEST_MAC} is not a plain file")));
                    }
                    let mut read = Vec::new();
                    next.take(MAC_TEXT as u64 + 1)
                        .read_to_end(&mut read)
                        .map_err(unread)?;
                    Some(mac_of(&read)?)
                } else {
                    None
                }
            }
        };
        let keyed = manifest
            .encryption
            .as_ref()
            .is_some_and(|encryption| encryption.keys.is_some());
        match (keyed, mac.is_some()) {
            (true, false) => Err(refused(format!(
                "its manifest names keys and no {MANIFEST_MAC} follows it, so it is damaged or \
                 was changed"
            ))),
            (false, true) => Err(refused(format!(
                "it holds {MANIFEST_MAC} and its manifest names no keys, so it is not one that a \
                 backup writes"
            ))),
            _ => Ok(Self {
                text,
                manifest,
                mac,
            }),
        }
    }
}

/// The 32 bytes of a MAC from its 64 lowercase hexadecimal digits.
fn mac_of(text: &[u8]) -> Result<[u8; 32], StoreError> {
    let malformed = || {
        refused(format!(
            "{MANIFEST_MAC} is not {MAC_TEXT} lowercase hexadecimal digits"
        ))
    };
    if text.len() != MAC_TEXT {
        return Err(malformed());
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut mac = [0u8; 32];
    for (byte, [high, low]) in mac.iter_mut().zip(text.as_chunks::<2>().0) {
        let (Some(high), Some(low)) = (digit(*high), digit(*low)) else {
            return Err(malformed());
        };
        *byte = (high << 4) | low;
    }
    Ok(mac)
}

/// Bytes as lowercase hexadecimal.
pub(super) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

fn refused(why: String) -> StoreError {
    StoreError::failed("checking the archive", &Message(why))
}
