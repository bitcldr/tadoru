//! The reader of a PKCS #12 file: the container of a certificate chain and its key (RFC 7292).
//!
//! The format logic is ours, over the parts of RustCrypto. `der` decodes, the types of `pkcs12`,
//! `pkcs5` and `spki` name the fields, and the KDF of `pkcs12` and `hmac` check the MAC. `pbkdf2`
//! with `aes` and `cbc`, and the KDF of `pkcs12` with `cbc`, `des` and `rc2`, decrypt. This file
//! holds the rules from the PFX to the chain: the PFX in DER (rule 1), its MAC (rules 2 and 3), the
//! safes (rule 4), the schemes and the budget (rules 5 and 7), the bags (rules 4b and 6), and no
//! key under RC2 (rule 8). It decrypts each safe and each key. Then it judges the bags: no bag of
//! another type (rule 11), one key (rule 9), and the chain ordered by the names (rule 10). It hands
//! on the chain and the key. The reader does no IO, and it judges no certificate:
//! `crates/front/src/certificates.rs` does that.
//!
//! **The order.** A preflight reads the values of the MAC, the count and type of each safe, the
//! scheme, salt and iterations of each encrypted safe, and the bags of each plain safe with the
//! scheme of each shrouded key. It checks each one against its rule and against the budget of the
//! KDFs, before any KDF runs. Then the MAC runs. A file that a rule of the preflight refuses costs
//! no KDF. Nothing of the preflight is trusted before the MAC passes. The bags of an encrypted safe
//! and rule 8 come after the MAC, once that safe is decrypted. Rules 11, 9 and 10 come last, in that
//! order, over every bag of the file.
//!
//! **The budget.** It counts the iterations of each call of a KDF, and a key and its IV are two
//! calls. It does not count the blocks of output of a call. A key longer than one digest costs up
//! to two blocks, and HMAC takes two hashes for each iteration. Nor does it count the length of the
//! password, which the secret of a node bounds (`NodeSecret::LARGEST`, 1,024 bytes).
//!
//! **The copies of a key.** The reader decodes the file in place, so a clear key bag stays in the
//! buffer of the caller (which the judge of the key makes of its full size and wipes). Every key
//! that the reader hands out sits in its own buffer that is wiped: a clear key bag copied whole, or
//! a shrouded key decrypted. The reader also wipes the password as a KDF takes it, each derived key
//! and IV, each decrypted safe, and, through the feature `zeroize` of the ciphers, each key
//! schedule and the state of CBC. These are not wiped: the output of the PRF inside `pbkdf2`, which
//! holds the whole key where a count is 1, the state of HMAC and of the KDF of `pkcs12`, and the
//! temporaries of the ciphers on the stack.

use std::num::NonZeroU32;

use ::pkcs12::digest_info::DigestInfo;
use ::pkcs12::kdf::{Pkcs12KeyType, derive_key};
use ::pkcs12::pfx::Version;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockCipherDecrypt, BlockModeDecrypt, InnerIvInit, KeyInit, KeyIvInit};
use der::asn1::{AnyRef, ContextSpecific, ObjectIdentifier, OctetStringRef};
use der::{Decode, Header, Reader, SliceReader, Tag, TagMode, TagNumber, Tagged};
use hmac::{Hmac, Mac};
use pkcs5::pbes2::EncryptionScheme;
use spki::AlgorithmIdentifierRef;
use zeroize::Zeroizing;

mod chain;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

pub use chain::{LeftOut, Opened};

/// The largest file, in bytes. A chain and its key take a few KiB.
pub const MAX_FILE: usize = 64 * 1024;
/// The longest salt of a MAC or of a KDF, in bytes, in every build.
pub const MAX_SALT: usize = 64;
/// The most safes that the authenticated safe holds.
pub const MAX_SAFES: usize = 4;
/// The most bags that one safe holds (rule 6).
pub const MAX_BAGS: usize = 16;

const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const ENCRYPTED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.6");
const SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
const PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
const HMAC_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.7");
const HMAC_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.9");
const AES_128_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2");
const AES_256_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");
const PBE_SHA1_3DES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.3");
const PBE_SHA1_RC2_40: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.6");
const KEY_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.1");
const SHROUDED_KEY_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.2");
const CERT_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.3");
const SAFE_CONTENTS_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.6");
const X509_CERTIFICATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.22.1");

/// The bounds of rule 7: the iterations of one KDF, and of all the KDFs of one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bounds {
    iterations: u32,
    budget: u32,
}

impl Bounds {
    /// The bounds of a file that the server reads.
    const FILE: Self = Self {
        iterations: 100_000,
        budget: 400_000,
    };
    /// The bounds of a fuzz build, so that a target runs fast.
    const FUZZ: Self = Self {
        iterations: 16,
        budget: 64,
    };
    /// The bounds of this build.
    const OF_BUILD: Self = if cfg!(fuzzing) {
        Self::FUZZ
    } else {
        Self::FILE
    };
}

/// The iterations that the KDFs of one file can still spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Budget {
    bounds: Bounds,
    left: u32,
}

impl Budget {
    fn new(bounds: Bounds) -> Self {
        Self {
            bounds,
            left: bounds.budget,
        }
    }

    /// Checks one call of a KDF against the bound of one call and against what is left, and
    /// charges it. It runs before the call, so a refused call never runs.
    fn charge(&mut self, iterations: i128) -> Result<Rounds, Unopened> {
        let rounds = u32::try_from(iterations)
            .ok()
            .and_then(NonZeroU32::new)
            .filter(|rounds| rounds.get() <= self.bounds.iterations)
            .ok_or(Unopened::Iterations {
                iterations,
                bound: self.bounds.iterations,
            })?;
        self.left = self
            .left
            .checked_sub(rounds.get())
            .ok_or(Unopened::OverBudget {
                asked: rounds.get(),
                left: self.left,
                budget: self.bounds.budget,
            })?;
        Ok(Rounds(rounds))
    }
}

/// The iterations of one call of a KDF, which the budget charged. At most 100,000.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rounds(NonZeroU32);

impl Rounds {
    /// The count as the KDF of `pkcs12` takes it. The bound of one call keeps it far below
    /// `i32::MAX`.
    fn as_i32(self) -> i32 {
        i32::try_from(self.0.get()).unwrap_or(i32::MAX)
    }
}

/// Why a PKCS #12 file does not open. No text holds a secret or a byte of the content of the file:
/// only identifiers, tags, lengths and offsets of its structure, and three numbers that say how it is
/// sealed: the iterations of a KDF, the length of the key that PBKDF2 gives, and the version of an
/// encrypted safe.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unopened {
    #[error("it is {size} bytes, and a PKCS #12 file of a certificate is at most {MAX_FILE}")]
    TooLarge { size: usize },
    #[error(
        "it is in BER, with lengths that it does not state. Write it again in DER: \
         openssl pkcs12 -in FILE -nodes | openssl pkcs12 -export -out NEW"
    )]
    Ber,
    #[error("it is not a PKCS #12 file of version 3 in DER ({reason})")]
    Unreadable { reason: String },
    #[error("its contents are signed with a public key, not sealed by a password")]
    NotData,
    #[error("it has no MAC, so nothing proves that the password is the one it was written with")]
    NoMac,
    #[error("its MAC is not HMAC with SHA-1 or SHA-256")]
    MacAlgorithm,
    #[error("its MAC is {length} bytes, which its digest does not give")]
    MacLength { length: usize },
    #[error("it has a salt of {length} bytes, and the bound is {MAX_SALT}")]
    Salt { length: usize },
    #[error("a KDF of the file asks for {iterations} iterations, and the bound is 1 to {bound}")]
    Iterations { iterations: i128, bound: u32 },
    #[error("its KDFs ask for more than {budget} iterations in all")]
    OverBudget { asked: u32, left: u32, budget: u32 },
    #[error("the password does not open the file, or the file changed after it was written")]
    Refused,
    #[error("it holds no safe")]
    NoSafe,
    #[error("it holds {count} safes, and the bound is {MAX_SAFES}")]
    TooManySafes { count: usize },
    #[error("it holds a safe of type {oid}, and a safe is data or encrypted data")]
    SafeType { oid: ObjectIdentifier },
    #[error(
        "a safe or a key is encrypted with {oid}, and the server reads PBES2 with PBKDF2 and \
         AES-CBC, pbeWithSHAAnd3-KeyTripleDES-CBC, or for certificates alone \
         pbeWithSHAAnd40BitRC2-CBC"
    )]
    Scheme { oid: ObjectIdentifier },
    #[error(
        "a safe or a key asks PBKDF2 for a key of {length} bytes, and its cipher takes {takes}"
    )]
    KeyLength { length: i128, takes: u16 },
    #[error("it holds a safe inside a safe")]
    NestedSafe,
    #[error("a safe holds more than {MAX_BAGS} bags")]
    TooManyBags,
    #[error(
        "its key is under RC2-40, which is weak. Write it again: \
         openssl pkcs12 -legacy -in FILE -nodes | openssl pkcs12 -export -out NEW"
    )]
    KeyUnderRc2,
    #[error(
        "the MAC matches the password, but the encrypted content could not be decrypted. A safe \
         or a key can be under a second password, or damaged"
    )]
    Undecrypted,
    #[error(
        "it holds a bag of type {kind}, and a PKCS #12 file of a certificate holds keys and \
         certificates alone"
    )]
    BagType { kind: ObjectIdentifier },
    #[error("it holds a certificate of type {kind}, and the server reads X.509 certificates alone")]
    CertificateType { kind: ObjectIdentifier },
    #[error("it holds no key")]
    NoKey,
    #[error("it holds {count} keys, and a PKCS #12 file of a certificate holds one")]
    ManyKeys { count: usize },
    #[error("it holds no certificate")]
    NoCertificate,
    #[error("its certificate {place} is not an X.509 certificate in DER ({reason})")]
    CertificateUnreadable { place: usize, reason: String },
    #[error("each of its certificates issued another one of them, so none is the leaf")]
    NoLeaf,
    #[error(
        "its certificates {first} and {second} both issued no other one of them, so it has two \
         leaves. Export it again with one certificate and its chain"
    )]
    TwoLeaves { first: usize, second: usize },
    #[error(
        "its certificates {first} and {second} both have the name that issued certificate \
         {issued}, so its chain does not order"
    )]
    OnePlace {
        issued: usize,
        first: usize,
        second: usize,
    },
    #[error("its chain comes back to certificate {at}, so it does not order")]
    Cycle { at: usize },
}

impl Unopened {
    /// The same refusal, with the place where it comes from in its reason.
    fn within(self, place: &str) -> Self {
        match self {
            Self::Unreadable { reason } => Self::Unreadable {
                reason: format!("{place}: {reason}"),
            },
            other => other,
        }
    }

    /// The refusal of an error of `der`. Every decode of the reader goes through it, so a length
    /// that is not stated is `Ber` wherever it is.
    fn of_der(error: der::Error) -> Self {
        match error.kind() {
            der::ErrorKind::IndefiniteLength => Self::Ber,
            _ => Self::Unreadable {
                reason: error.to_string(),
            },
        }
    }
}

/// What a file holds, in file order, each key decrypted, before rules 9 to 11 judge it. It owns
/// every byte, and wipes each key when it drops.
struct Unpacked {
    bags: Vec<Found>,
}

/// A key never reaches a log through `Debug`: the list names the kind of each bag alone.
impl std::fmt::Debug for Unpacked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kinds: Vec<&str> = self
            .bags
            .iter()
            .map(|found| match found.content {
                Content::Key(_) => "key",
                Content::Certificate(_) => "certificate",
                Content::OtherCertificate { .. } => "other certificate",
                Content::Other { .. } => "other",
            })
            .collect();
        f.debug_struct("Unpacked")
            .field("bags", &kinds)
            .finish_non_exhaustive()
    }
}

/// One bag of the file. Its attributes were walked as DER, and no rule reads them, so none is kept.
struct Found {
    content: Content,
}

/// What a bag holds, owned.
enum Content {
    /// The DER of a PKCS #8 `PrivateKeyInfo`: a key bag, or a shrouded key that the reader
    /// decrypted. Wiped when it drops.
    Key(Zeroizing<Vec<u8>>),
    /// The DER of an X.509 certificate.
    Certificate(Vec<u8>),
    /// A certificate of another kind, whose value is not kept.
    OtherCertificate { kind: ObjectIdentifier },
    /// A bag of another type, whose value is not kept.
    Other { kind: ObjectIdentifier },
}

/// One safe of the authenticated safe, in the buffer of the caller.
enum Safe<'a> {
    /// A safe of type data: its bags, checked, which can hold a key in the clear.
    Plain(Vec<Bag<'a>>),
    /// A safe of type encryptedData, with the scheme that the preflight checked.
    Encrypted(Sealed<'a>),
}

/// An encrypted safe: its checked scheme and its ciphertext.
struct Sealed<'a> {
    scheme: Scheme<'a>,
    ciphertext: &'a [u8],
}

/// One bag of a safe, in place and checked.
struct Bag<'a> {
    item: Item<'a>,
}

/// What a bag holds.
enum Item<'a> {
    /// A `keyBag`: the DER of a PKCS #8 `PrivateKeyInfo`, in the clear.
    Key(&'a [u8]),
    /// A `pkcs8ShroudedKeyBag`: its checked scheme, charged, and its ciphertext.
    Shrouded(Sealed<'a>),
    /// A `certBag` of an X.509 certificate: the DER of the certificate.
    Certificate(&'a [u8]),
    /// A `certBag` of another kind, such as SDSI. Its value is not kept.
    OtherCertificate { kind: ObjectIdentifier },
    /// A bag of another type, such as a CRL or a secret. Its value is not kept.
    Other { kind: ObjectIdentifier },
}

/// A scheme of rule 5, with the values that rule 7 checked and the budget charged.
enum Scheme<'a> {
    /// PBES2: one call of PBKDF2, then AES-CBC with the IV of the file.
    Pbes2 {
        prf: Prf,
        cipher: Aes,
        salt: &'a [u8],
        rounds: Rounds,
        iv: &'a [u8; 16],
    },
    /// A scheme of PBES1 of PKCS #12: two calls of its KDF, the key and the IV.
    Pbes1 {
        cipher: Pbes1Cipher,
        salt: &'a [u8],
        rounds: Rounds,
    },
}

/// The pseudorandom function of PBKDF2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prf {
    HmacSha1,
    HmacSha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Aes {
    Aes128,
    Aes256,
}

impl Aes {
    const fn key_length(self) -> u16 {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pbes1Cipher {
    TripleDes,
    Rc2_40,
}

/// The bytes that the KDF of PKCS #12 takes from the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// UTF-16BE with a terminator of two NUL bytes (RFC 7292 appendix B.1).
    Terminated,
    /// No bytes at all: the other form of the empty password, which some exporters write.
    Bare,
}

/// The digest of a MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Digest {
    Sha1,
    Sha256,
}

impl Digest {
    const fn length(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

/// Opens a PKCS #12 file with its password: the empty text where no password is set.
pub fn open(file: &[u8], password: &crate::Password<'_>) -> Result<Opened, Unopened> {
    open_within(file, password, Bounds::OF_BUILD)
}

/// How far one open of a file went: whether its preflight passed, and whether its MAC passed. The
/// oracle of the fuzz target `pkcs12_read` tells a refusal before the MAC from one at it or after
/// it by this, not by the refusal. The server does not read it.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reached {
    /// The preflight passed, so the MAC ran.
    pub preflight: bool,
    /// The MAC passed, so the safes and the keys were decrypted.
    pub mac: bool,
}

/// `open`, with how far it went in `reached`. For the oracle of a fuzz target.
#[doc(hidden)]
pub fn open_noting(
    file: &[u8],
    password: &crate::Password<'_>,
    reached: &mut Reached,
) -> Result<Opened, Unopened> {
    open_noting_within(file, password, Bounds::OF_BUILD, reached)
}

fn open_within(
    file: &[u8],
    password: &crate::Password<'_>,
    bounds: Bounds,
) -> Result<Opened, Unopened> {
    open_noting_within(file, password, bounds, &mut Reached::default())
}

fn open_noting_within(
    file: &[u8],
    password: &crate::Password<'_>,
    bounds: Bounds,
    reached: &mut Reached,
) -> Result<Opened, Unopened> {
    let (unpacked, _, _) = unpack_noting_within(file, password, bounds, reached)?;
    chain::judge(unpacked)
}

/// What a test reads of an unpacked file beside its bags: the form that the MAC took and the
/// budget that is left. It reads as the [`Unpacked`] that it holds.
#[cfg(test)]
struct Noted {
    unpacked: Unpacked,
    form: Form,
    budget: Budget,
}

#[cfg(test)]
impl std::ops::Deref for Noted {
    type Target = Unpacked;

    fn deref(&self) -> &Unpacked {
        &self.unpacked
    }
}

#[cfg(test)]
impl std::fmt::Debug for Noted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.unpacked.fmt(f)
    }
}

/// Rules 1 to 8: the file checked, its MAC, and every safe and key decrypted, in file order.
#[cfg(test)]
fn unpack_within(
    file: &[u8],
    password: &crate::Password<'_>,
    bounds: Bounds,
) -> Result<Noted, Unopened> {
    let (unpacked, form, budget) =
        unpack_noting_within(file, password, bounds, &mut Reached::default())?;
    Ok(Noted {
        unpacked,
        form,
        budget,
    })
}

/// [`unpack_within`], with the form that the MAC took and the budget that is left, which only the
/// tests read, and how far it went in `reached`.
fn unpack_noting_within(
    file: &[u8],
    password: &crate::Password<'_>,
    bounds: Bounds,
    reached: &mut Reached,
) -> Result<(Unpacked, Form, Budget), Unopened> {
    let mut budget = Budget::new(bounds);
    let preflight = preflight(file, &mut budget)?;
    reached.preflight = true;
    let form = check_mac(&preflight, password.text(), &mut budget)?;
    reached.mac = true;
    let password = Password {
        text: password.text(),
        form,
    };
    // Each safe in file order. A decrypted safe lives in a buffer that is wiped at the end of its
    // turn: its bags are checked, its keys charged and then decrypted, while it lives.
    let mut bags = Vec::new();
    for safe in &preflight.safes {
        match safe {
            Safe::Plain(checked) => open_bags(checked, &password, &mut bags)?,
            Safe::Encrypted(sealed) => {
                let contents = decrypt(sealed, &password)?;
                let under_rc2 = matches!(
                    sealed.scheme,
                    Scheme::Pbes1 {
                        cipher: Pbes1Cipher::Rc2_40,
                        ..
                    }
                );
                // The plaintext is walked as DER before any of it is read, and every refusal from
                // the bags of a decrypted safe names the safe.
                read_tree(&contents)
                    .map_err(Unopened::of_der)
                    .and_then(|()| read_bags(&contents))
                    .and_then(|raw| check_bags(raw, under_rc2, &mut budget))
                    .and_then(|checked| open_bags(&checked, &password, &mut bags))
                    .map_err(|refusal| refusal.within("a decrypted safe"))?;
            }
        }
    }
    Ok((Unpacked { bags }, form, budget))
}

/// The password, with the form of the empty one that the MAC took.
struct Password<'p> {
    text: &'p str,
    form: Form,
}

/// The bags of one safe, owned: each clear key copied into a buffer that is wiped, and each
/// shrouded key decrypted into one.
fn open_bags(
    bags: &[Bag<'_>],
    password: &Password<'_>,
    out: &mut Vec<Found>,
) -> Result<(), Unopened> {
    for bag in bags {
        let content = match &bag.item {
            Item::Key(key) if is_one_sequence(key) => Content::Key(Zeroizing::new(key.to_vec())),
            Item::Key(_) => {
                return Err(Unopened::Unreadable {
                    reason: "a key bag that holds no SEQUENCE".to_owned(),
                });
            }
            Item::Shrouded(sealed) => Content::Key(decrypt_key(sealed, password)?),
            Item::Certificate(der) => Content::Certificate(der.to_vec()),
            Item::OtherCertificate { kind } => Content::OtherCertificate { kind: *kind },
            Item::Other { kind } => Content::Other { kind: *kind },
        };
        out.push(Found { content });
    }
    Ok(())
}

/// A shrouded key, decrypted. Its plaintext is one DER SEQUENCE, a PKCS #8 `PrivateKeyInfo`, DER
/// down to its leaves, or it did not decrypt: a padding that holds under a wrong key can leave
/// bytes that are not a key.
fn decrypt_key(
    sealed: &Sealed<'_>,
    password: &Password<'_>,
) -> Result<Zeroizing<Vec<u8>>, Unopened> {
    let key = decrypt(sealed, password)?;
    // Walked as DER down to its leaves before its frame is read.
    if read_tree(&key).is_ok() && is_one_sequence(&key) {
        Ok(key)
    } else {
        Err(Unopened::Undecrypted)
    }
}

/// Whether the bytes are exactly one DER SEQUENCE, as a PKCS #8 `PrivateKeyInfo` is. Its fields are
/// for the judge of the key.
fn is_one_sequence(bytes: &[u8]) -> bool {
    AnyRef::from_der(bytes).is_ok_and(|any| any.tag() == Tag::Sequence)
}

/// The plaintext of a safe or a key, with the scheme that the preflight checked and charged. It
/// lands in a buffer that is wiped, of the exact size of the ciphertext, decrypted in place.
fn decrypt(sealed: &Sealed<'_>, password: &Password<'_>) -> Result<Zeroizing<Vec<u8>>, Unopened> {
    let mut buffer = Zeroizing::new(sealed.ciphertext.to_vec());
    let length = match &sealed.scheme {
        Scheme::Pbes2 {
            prf,
            cipher,
            salt,
            rounds,
            iv,
        } => {
            // PBKDF2 takes the password as its UTF-8 bytes (RFC 8018), with no terminator.
            let mut key = Zeroizing::new([0u8; 32]);
            let key = &mut key[..usize::from(cipher.key_length())];
            pbkdf2(*prf, password.text.as_bytes(), salt, *rounds, key);
            match cipher {
                Aes::Aes128 => cbc_decrypt::<aes::Aes128>(key, iv.as_slice(), &mut buffer),
                Aes::Aes256 => cbc_decrypt::<aes::Aes256>(key, iv.as_slice(), &mut buffer),
            }
        }
        Scheme::Pbes1 {
            cipher,
            salt,
            rounds,
        } => {
            let bytes = password_bytes(password.text, password.form);
            let length = match cipher {
                Pbes1Cipher::TripleDes => 24,
                Pbes1Cipher::Rc2_40 => 5,
            };
            let key = derive(Purpose::Key, Digest::Sha1, &bytes, salt, *rounds, length);
            let iv = derive(Purpose::Iv, Digest::Sha1, &bytes, salt, *rounds, 8);
            match cipher {
                Pbes1Cipher::TripleDes => cbc_decrypt::<des::TdesEde3>(&key, &iv, &mut buffer),
                // `Rc2::new_with_eff_key_len` panics on a key or an effective length outside its
                // range, so it only ever gets the five derived bytes and 40 bits.
                Pbes1Cipher::Rc2_40 => cbc::Decryptor::inner_iv_slice_init(
                    rc2::Rc2::new_with_eff_key_len(&key, 40),
                    &iv,
                )
                .map_err(|_| Unopened::Undecrypted)
                .and_then(|decryptor| padded(decryptor, &mut buffer)),
            }
        }
    }?;
    buffer.truncate(length);
    Ok(buffer)
}

fn cbc_decrypt<C>(key: &[u8], iv: &[u8], buffer: &mut [u8]) -> Result<usize, Unopened>
where
    C: BlockCipherDecrypt + KeyInit,
{
    let decryptor =
        cbc::Decryptor::<C>::new_from_slices(key, iv).map_err(|_| Unopened::Undecrypted)?;
    padded(decryptor, buffer)
}

/// CBC in place, and the length that its PKCS #7 padding leaves. Padding that does not read is
/// `Undecrypted`: the MAC passed, so it comes after the integrity check and leaks no oracle.
fn padded<C>(decryptor: cbc::Decryptor<C>, buffer: &mut [u8]) -> Result<usize, Unopened>
where
    C: BlockCipherDecrypt,
{
    decryptor
        .decrypt_padded::<Pkcs7>(buffer)
        .map(<[u8]>::len)
        .map_err(|_| Unopened::Undecrypted)
}

/// PBKDF2 for the key of a safe or of a shrouded key. Each call goes through here, so a test counts
/// them. The output of the PRF inside `pbkdf2` is not wiped, and with one iteration it holds the
/// whole key.
fn pbkdf2(prf: Prf, password: &[u8], salt: &[u8], rounds: Rounds, key: &mut [u8]) {
    #[cfg(test)]
    tests::trace::record("pbkdf2", key.len(), rounds.0.get());
    match prf {
        Prf::HmacSha1 => ::pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, salt, rounds.0.get(), key),
        Prf::HmacSha256 => {
            ::pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, salt, rounds.0.get(), key)
        }
    }
}

/// What the preflight read and charged, untrusted until the MAC passes.
struct Preflight<'a> {
    /// The content of the authenticated safe, which the MAC covers.
    content: &'a [u8],
    digest: Digest,
    salt: Vec<u8>,
    mac: Vec<u8>,
    /// The first try of the MAC, which the preflight charged.
    rounds: Rounds,
    /// The iterations of the MAC as the file gives them, for the charge of a second try.
    iterations: i128,
    safes: Vec<Safe<'a>>,
}

/// Rules 1 to 7, over every value in the clear, with each KDF charged and none run.
fn preflight<'a>(file: &'a [u8], budget: &mut Budget) -> Result<Preflight<'a>, Unopened> {
    if file.len() > MAX_FILE {
        return Err(Unopened::TooLarge { size: file.len() });
    }
    // Rule 1: the file is DER down to each leaf, before any part of it is read. A leaf that
    // carries DER, an OCTET STRING of contents, is walked in its turn below.
    read_tree(file).map_err(Unopened::of_der)?;
    // A PFX of version 3, with an authenticated safe of type data.
    let (content_type, content, mac_data) = read_pfx(file).map_err(Unopened::of_der)?;
    if content_type != DATA {
        return Err(Unopened::NotData);
    }
    let content = content
        .decode_as::<OctetStringRef<'a>>()
        .map_err(Unopened::of_der)?
        .as_bytes();
    read_tree(content).map_err(Unopened::of_der)?;
    // Rule 2.
    let mac_data = mac_data.ok_or(Unopened::NoMac)?;
    // Rule 3.
    let algorithm = &mac_data.digest.algorithm;
    if algorithm
        .parameters
        .as_ref()
        .is_some_and(|parameters| !parameters.is_null())
    {
        return Err(Unopened::MacAlgorithm);
    }
    let digest = match algorithm.oid {
        SHA1 => Digest::Sha1,
        SHA256 => Digest::Sha256,
        _ => return Err(Unopened::MacAlgorithm),
    };
    let mac = mac_data.digest.digest.as_bytes();
    if mac.len() != digest.length() {
        return Err(Unopened::MacLength { length: mac.len() });
    }
    let salt = mac_data.salt;
    check_salt(salt)?;
    let iterations = mac_data.iterations;
    let rounds = budget.charge(iterations)?;
    // Rule 4, then rules 5 and 7 for each encrypted safe.
    let infos = read_safes(content).map_err(Unopened::of_der)?;
    if infos.is_empty() {
        return Err(Unopened::NoSafe);
    }
    if infos.len() > MAX_SAFES {
        return Err(Unopened::TooManySafes { count: infos.len() });
    }
    let mut safes = Vec::with_capacity(infos.len());
    for (content_type, content) in infos {
        let safe = match content_type {
            // Rules 4b, 6 and 7 for the bags in the clear, the shrouded keys included.
            DATA => {
                let contents = content
                    .decode_as::<OctetStringRef<'a>>()
                    .map_err(Unopened::of_der)?
                    .as_bytes();
                read_tree(contents).map_err(Unopened::of_der)?;
                Safe::Plain(check_bags(read_bags(contents)?, false, budget)?)
            }
            ENCRYPTED_DATA => Safe::Encrypted(seal(content, budget)?),
            oid => return Err(Unopened::SafeType { oid }),
        };
        safes.push(safe);
    }
    Ok(Preflight {
        content,
        digest,
        salt: salt.to_vec(),
        mac: mac.to_vec(),
        rounds,
        iterations,
        safes,
    })
}

/// The PFX, in place: its version, the type and content of its authenticated safe, and its MAC.
fn read_pfx(file: &[u8]) -> der::Result<(ObjectIdentifier, AnyRef<'_>, Option<MacView<'_>>)> {
    let mut reader = SliceReader::new(file)?;
    let pfx = reader.sequence(|pfx| {
        // The enum of `pkcs12` has version 3 alone, so any other version does not decode.
        Version::decode(pfx)?;
        let (content_type, content) = read_content_info(pfx)?;
        let mac_data = if pfx.is_finished() {
            None
        } else {
            Some(read_mac(pfx)?)
        };
        Ok((content_type, content, mac_data))
    })?;
    reader.finish(pfx)
}

/// The `MacData` of RFC 7292, in place.
struct MacView<'a> {
    digest: DigestInfo,
    salt: &'a [u8],
    /// As wide as a count that a file can hold, so that a count past `i32` is refused by its rule.
    iterations: i128,
}

/// The `MacData`, whose count of iterations is 1 where the file leaves it out (its DEFAULT).
fn read_mac<'a, R: Reader<'a>>(reader: &mut R) -> der::Result<MacView<'a>> {
    reader.sequence(|mac| {
        let digest = DigestInfo::decode(mac)?;
        let salt = OctetStringRef::decode(mac)?.as_bytes();
        let iterations = if mac.is_finished() {
            1
        } else {
            i128::decode(mac)?
        };
        Ok(MacView {
            digest,
            salt,
            iterations,
        })
    })
}

/// A `ContentInfo` of RFC 5652, in place: its type and its content of `[0] EXPLICIT`.
fn read_content_info<'a, R: Reader<'a>>(
    reader: &mut R,
) -> der::Result<(ObjectIdentifier, AnyRef<'a>)> {
    reader.sequence(|info| {
        let content_type = ObjectIdentifier::decode(info)?;
        let content = ContextSpecific::<AnyRef<'a>>::decode_explicit(info, TagNumber::N0)?
            .map(|field| field.value)
            .ok_or_else(|| {
                der::Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber::N0,
                }
                .value_error()
            })?;
        Ok((content_type, content))
    })
}

/// The `AuthenticatedSafe`, in place: a sequence of `ContentInfo`.
fn read_safes(content: &[u8]) -> der::Result<Vec<(ObjectIdentifier, AnyRef<'_>)>> {
    let mut reader = SliceReader::new(content)?;
    let safes = reader.sequence(|list| {
        let mut safes = Vec::new();
        while !list.is_finished() {
            safes.push(read_content_info(list)?);
        }
        Ok(safes)
    })?;
    reader.finish(safes)
}

/// An `EncryptedData` of RFC 5652 whose scheme passes rules 5 and 7, with its KDFs charged.
fn seal<'a>(content: AnyRef<'a>, budget: &mut Budget) -> Result<Sealed<'a>, Unopened> {
    // The version, then the `EncryptedContentInfo`. A safe with unprotected attributes, which no
    // exporter writes, does not decode, so its version is 0 (RFC 5652 section 8).
    let (version, content_type, algorithm, ciphertext) = content
        .sequence(|data| {
            let version = i128::decode(data)?;
            data.sequence(|info| {
                let content_type = ObjectIdentifier::decode(info)?;
                let algorithm = AlgorithmIdentifierRef::decode(info)?;
                let ciphertext = info
                    .context_specific::<OctetStringRef<'a>>(TagNumber::N0, TagMode::Implicit)?
                    .ok_or_else(|| der::Tag::OctetString.value_error())?;
                Ok((version, content_type, algorithm, ciphertext.as_bytes()))
            })
        })
        .map_err(Unopened::of_der)?;
    if version != 0 {
        return Err(Unopened::Unreadable {
            reason: format!("an encrypted safe of version {version}, where 0 is the only version"),
        });
    }
    if content_type != DATA {
        return Err(Unopened::SafeType { oid: content_type });
    }
    let scheme = scheme(algorithm, budget)?;
    Ok(Sealed { scheme, ciphertext })
}

/// The scheme of a safe or of a key, against rules 5 and 7, with its KDFs charged. This is the
/// one way to a `Scheme`, so every identifier is checked before `pkcs5` reads a parameter.
fn scheme<'a>(
    algorithm: AlgorithmIdentifierRef<'a>,
    budget: &mut Budget,
) -> Result<Scheme<'a>, Unopened> {
    match algorithm.oid {
        PBES2 => pbes2(algorithm, budget),
        PBE_SHA1_3DES => pbes1(algorithm, Pbes1Cipher::TripleDes, budget),
        PBE_SHA1_RC2_40 => pbes1(algorithm, Pbes1Cipher::Rc2_40, budget),
        oid => Err(Unopened::Scheme { oid }),
    }
}

/// The bags of a safe, in place: `SafeContents` of RFC 7292, a sequence of `SafeBag`. A safe of
/// more than 16 bags is refused, and its bags past the 17th are not read (rule 6).
fn read_bags(contents: &[u8]) -> Result<Vec<RawBag<'_>>, Unopened> {
    let read = |contents| -> der::Result<(Vec<RawBag<'_>>, bool)> {
        let mut reader = SliceReader::new(contents)?;
        let bags = reader.sequence(|list| {
            let mut bags = Vec::new();
            while !list.is_finished() {
                if bags.len() == MAX_BAGS {
                    // The rest is skipped whole, and the safe is refused.
                    list.read_slice(list.remaining_len())?;
                    return Ok((bags, true));
                }
                bags.push(read_bag(list)?);
            }
            Ok((bags, false))
        })?;
        reader.finish(bags)
    };
    match read(contents).map_err(Unopened::of_der)? {
        (_, true) => Err(Unopened::TooManyBags),
        (bags, false) => Ok(bags),
    }
}

/// A `SafeBag`, in place: its type and the DER of its value. Its attributes are walked, not kept.
struct RawBag<'a> {
    id: ObjectIdentifier,
    value: &'a [u8],
}

fn read_bag<'a, R: Reader<'a>>(reader: &mut R) -> der::Result<RawBag<'a>> {
    reader.sequence(|bag| {
        let id = ObjectIdentifier::decode(bag)?;
        let value = explicit_value(bag)?;
        if !bag.is_finished() {
            read_attributes(bag.tlv_bytes()?)?;
        }
        Ok(RawBag { id, value })
    })
}

/// The attributes of a bag, read in place: a SET of `Attribute`, each a SEQUENCE of its type and
/// its SET of values. Each value is walked down to its leaves (`read_tree`), so a length that is
/// not stated is `Ber` at any depth. No rule reads a value.
fn read_attributes(set: &[u8]) -> der::Result<()> {
    let mut reader = SliceReader::new(set)?;
    let header = Header::decode(&mut reader)?;
    if header.tag != Tag::Set {
        return Err(Tag::Set.value_error());
    }
    reader.read_nested(header.length, |attributes| {
        while !attributes.is_finished() {
            attributes.sequence(|attribute| {
                ObjectIdentifier::decode(attribute)?;
                let values = Header::decode(attribute)?;
                if values.tag != Tag::Set {
                    return Err(Tag::Set.value_error());
                }
                attribute.read_nested(values.length, |values| {
                    while !values.is_finished() {
                        read_tree(values.tlv_bytes()?)?;
                    }
                    Ok(())
                })
            })?;
        }
        Ok(())
    })?;
    reader.finish(())
}

/// The deepest nesting of TLVs that the walk reads, from the start of what it walks. A PFX and a
/// safe nest about ten deep, and a friendlyName or a localKeyId is one level.
const MAX_DEPTH: usize = 32;

/// Every TLV of a value, down to its leaves, walked without recursion: the content of a
/// constructed TLV is read as a list of TLVs, to a depth of 32. So a length that is not stated is
/// `Ber`, and a child that runs past its parent does not read, wherever it is. The reader walks the
/// file, then each OCTET STRING that carries DER: the authenticated safe, each safe, each
/// certificate, and after the MAC each decrypted safe and key. So the reads that take a header and
/// skip its content (`tlv_bytes`, `AnyRef`, `explicit_value`) only skip bytes that a walk read.
fn read_tree(value: &[u8]) -> der::Result<()> {
    let mut pending = vec![(value, 0)];
    while let Some((bytes, depth)) = pending.pop() {
        let mut reader = SliceReader::new(bytes)?;
        while !reader.is_finished() {
            let header = Header::decode(&mut reader)?;
            let content = reader.read_slice(header.length)?;
            if header.tag.is_constructed() {
                if depth == MAX_DEPTH {
                    return Err(header.tag.value_error());
                }
                pending.push((content, depth + 1));
            }
        }
    }
    Ok(())
}

/// The DER of the one value inside a `[0] EXPLICIT`, whatever its type.
fn explicit_value<'a, R: Reader<'a>>(reader: &mut R) -> der::Result<&'a [u8]> {
    let header = Header::decode(reader)?;
    let wrapper = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber::N0,
    };
    if header.tag != wrapper {
        return Err(header.tag.value_error());
    }
    reader.read_nested(header.length, |inner| inner.tlv_bytes())
}

/// Rules 4b, 6, 8 and, for each shrouded key, 5 and 7. Every bag of the safe is checked for a safe
/// inside it and for a key under RC2 before the scheme of any of its keys is charged.
fn check_bags<'a>(
    bags: Vec<RawBag<'a>>,
    under_rc2: bool,
    budget: &mut Budget,
) -> Result<Vec<Bag<'a>>, Unopened> {
    for bag in &bags {
        if bag.id == SAFE_CONTENTS_BAG {
            return Err(Unopened::NestedSafe);
        }
        if under_rc2 && (bag.id == KEY_BAG || bag.id == SHROUDED_KEY_BAG) {
            return Err(Unopened::KeyUnderRc2);
        }
    }
    bags.into_iter()
        .map(|bag| {
            let item = match bag.id {
                KEY_BAG => Item::Key(bag.value),
                SHROUDED_KEY_BAG => Item::Shrouded(shrouded(bag.value, budget)?),
                CERT_BAG => certificate(bag.value)?,
                kind => Item::Other { kind },
            };
            Ok(Bag { item })
        })
        .collect()
}

/// An `EncryptedPrivateKeyInfo` of RFC 5958, in place, whose scheme passes rules 5, 6 and 7. RC2
/// never guards a key (rule 6).
fn shrouded<'a>(value: &'a [u8], budget: &mut Budget) -> Result<Sealed<'a>, Unopened> {
    let (algorithm, ciphertext) = in_place(value, |info| {
        Ok((
            AlgorithmIdentifierRef::decode(info)?,
            OctetStringRef::decode(info)?.as_bytes(),
        ))
    })?;
    if algorithm.oid == PBE_SHA1_RC2_40 {
        return Err(Unopened::KeyUnderRc2);
    }
    let scheme = scheme(algorithm, budget)?;
    Ok(Sealed { scheme, ciphertext })
}

/// A `CertBag` of RFC 7292, in place. Its `certValue` is read as an OCTET STRING only for an X.509
/// certificate, so a bag of another kind reaches the chain as a kind to refuse.
fn certificate(value: &[u8]) -> Result<Item<'_>, Unopened> {
    let (kind, cert_value) = in_place(value, |bag| {
        Ok((ObjectIdentifier::decode(bag)?, explicit_value(bag)?))
    })?;
    if kind != X509_CERTIFICATE {
        return Ok(Item::OtherCertificate { kind });
    }
    let der = OctetStringRef::from_der(cert_value).map_err(Unopened::of_der)?;
    // The certificate is DER inside an OCTET STRING, a leaf of the walk of its safe.
    read_tree(der.as_bytes()).map_err(Unopened::of_der)?;
    Ok(Item::Certificate(der.as_bytes()))
}

/// Reads one SEQUENCE that fills `value`, with `fields` over its fields.
fn in_place<'a, T>(
    value: &'a [u8],
    fields: impl FnOnce(&mut der::NestedReader<'_, SliceReader<'a>>) -> der::Result<T>,
) -> Result<T, Unopened> {
    let read = || -> der::Result<T> {
        let mut reader = SliceReader::new(value)?;
        let result = reader.sequence(fields)?;
        reader.finish(result)
    };
    read().map_err(Unopened::of_der)
}

/// PBES2 with PBKDF2, HMAC-SHA-1 or HMAC-SHA-256, and AES-128-CBC or AES-256-CBC. The reader reads
/// the fields of PBKDF2 itself, and checks the identifier of the cipher before `pkcs5` reads its IV,
/// so no PRF and no cipher outside the set reaches a decoder of `pkcs5`.
fn pbes2<'a>(
    algorithm: AlgorithmIdentifierRef<'a>,
    budget: &mut Budget,
) -> Result<Scheme<'a>, Unopened> {
    let parameters = parameters_of(algorithm)?;
    let (kdf, encryption) = parameters
        .sequence(|parameters| {
            Ok((
                AlgorithmIdentifierRef::decode(parameters)?,
                AlgorithmIdentifierRef::decode(parameters)?,
            ))
        })
        .map_err(Unopened::of_der)?;
    if kdf.oid != PBKDF2 {
        return Err(Unopened::Scheme { oid: kdf.oid });
    }
    let cipher = match encryption.oid {
        AES_128_CBC => Aes::Aes128,
        AES_256_CBC => Aes::Aes256,
        oid => return Err(Unopened::Scheme { oid }),
    };
    // PBKDF2-params of RFC 8018 appendix A.2. The count is read as wide as DER writes it, so a
    // count past `u32` is refused by its bound.
    let (salt, iterations, key_length, prf) = parameters_of(kdf)?
        .sequence(|fields| {
            Ok((
                OctetStringRef::decode(fields)?.as_bytes(),
                i128::decode(fields)?,
                Option::<i128>::decode(fields)?,
                Option::<AlgorithmIdentifierRef<'a>>::decode(fields)?,
            ))
        })
        .map_err(Unopened::of_der)?;
    // The PRF is HMAC-SHA-1 where the file leaves it out (its DEFAULT), and it has NULL
    // parameters where it is written.
    let prf = match prf {
        None => Prf::HmacSha1,
        Some(prf)
            if !prf
                .parameters
                .is_some_and(|parameters| parameters.is_null()) =>
        {
            return Err(Unopened::Scheme { oid: prf.oid });
        }
        Some(prf) => match prf.oid {
            HMAC_SHA1 => Prf::HmacSha1,
            HMAC_SHA256 => Prf::HmacSha256,
            oid => return Err(Unopened::Scheme { oid }),
        },
    };
    if let Some(length) = key_length
        && length != i128::from(cipher.key_length())
    {
        return Err(Unopened::KeyLength {
            length,
            takes: cipher.key_length(),
        });
    }
    check_salt(salt)?;
    let iv = match EncryptionScheme::try_from(encryption).map_err(Unopened::of_der)? {
        EncryptionScheme::Aes128Cbc { iv } | EncryptionScheme::Aes256Cbc { iv } => iv,
        _ => {
            return Err(Unopened::Scheme {
                oid: encryption.oid,
            });
        }
    };
    let rounds = budget.charge(iterations)?;
    Ok(Scheme::Pbes2 {
        prf,
        cipher,
        salt,
        rounds,
        iv,
    })
}

/// A scheme of PBES1 of PKCS #12. Its KDF runs twice, for the key and for the IV, so the budget
/// pays twice.
fn pbes1<'a>(
    algorithm: AlgorithmIdentifierRef<'a>,
    cipher: Pbes1Cipher,
    budget: &mut Budget,
) -> Result<Scheme<'a>, Unopened> {
    let parameters = parameters_of(algorithm)?;
    let (salt, iterations) = parameters
        .sequence(|parameters| {
            Ok((
                OctetStringRef::decode(parameters)?.as_bytes(),
                i128::decode(parameters)?,
            ))
        })
        .map_err(Unopened::of_der)?;
    check_salt(salt)?;
    let rounds = budget.charge(iterations)?;
    budget.charge(iterations)?;
    Ok(Scheme::Pbes1 {
        cipher,
        salt,
        rounds,
    })
}

/// The parameters of an algorithm that needs them.
fn parameters_of<'a>(algorithm: AlgorithmIdentifierRef<'a>) -> Result<AnyRef<'a>, Unopened> {
    algorithm.parameters.ok_or_else(|| Unopened::Unreadable {
        reason: format!("the parameters of {} are missing", algorithm.oid),
    })
}

fn check_salt(salt: &[u8]) -> Result<(), Unopened> {
    if salt.len() > MAX_SALT {
        return Err(Unopened::Salt { length: salt.len() });
    }
    Ok(())
}

/// Checks the MAC, in each form that the password has, and charges a second try before it runs.
/// The answer is the form that passed, which every later KDF of PKCS #12 takes.
fn check_mac(
    preflight: &Preflight<'_>,
    password: &str,
    budget: &mut Budget,
) -> Result<Form, Unopened> {
    if mac_passes(
        preflight,
        &password_bytes(password, Form::Terminated),
        preflight.rounds,
    ) {
        return Ok(Form::Terminated);
    }
    if password.is_empty() {
        let rounds = budget.charge(preflight.iterations)?;
        if mac_passes(preflight, &password_bytes(password, Form::Bare), rounds) {
            return Ok(Form::Bare);
        }
    }
    Err(Unopened::Refused)
}

fn mac_passes(preflight: &Preflight<'_>, password: &[u8], rounds: Rounds) -> bool {
    let length = preflight.digest.length();
    let key = derive(
        Purpose::Mac,
        preflight.digest,
        password,
        &preflight.salt,
        rounds,
        length,
    );
    match preflight.digest {
        Digest::Sha1 => verify::<Hmac<sha1::Sha1>>(&key, preflight),
        Digest::Sha256 => verify::<Hmac<sha2::Sha256>>(&key, preflight),
    }
}

/// HMAC over the content, compared in constant time.
fn verify<M: Mac + hmac::digest::KeyInit>(key: &[u8], preflight: &Preflight<'_>) -> bool {
    let Ok(mut mac) = <M as Mac>::new_from_slice(key) else {
        return false;
    };
    mac.update(preflight.content);
    mac.verify_slice(&preflight.mac).is_ok()
}

/// What a call of a KDF derives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// The key of the MAC, with the KDF of PKCS #12.
    Mac,
    /// The key of PBES1, with the KDF of PKCS #12.
    Key,
    /// The IV of PBES1, with the KDF of PKCS #12.
    Iv,
}

/// The KDF of PKCS #12. Each call goes through here, so a test counts them.
fn derive(
    purpose: Purpose,
    digest: Digest,
    password: &[u8],
    salt: &[u8],
    rounds: Rounds,
    length: usize,
) -> Zeroizing<Vec<u8>> {
    let (id, name) = match purpose {
        Purpose::Mac => (Pkcs12KeyType::Mac, "mac"),
        Purpose::Key => (Pkcs12KeyType::EncryptionKey, "key"),
        Purpose::Iv => (Pkcs12KeyType::Iv, "iv"),
    };
    #[cfg(test)]
    tests::trace::record(name, length, rounds.0.get());
    #[cfg(not(test))]
    let _ = name;
    Zeroizing::new(match digest {
        Digest::Sha1 => derive_key::<sha1::Sha1>(password, salt, id, rounds.as_i32(), length),
        Digest::Sha256 => derive_key::<sha2::Sha256>(password, salt, id, rounds.as_i32(), length),
    })
}

/// The password as the KDF of PKCS #12 takes it. The buffer has its final size before the first
/// byte goes in, so it never grows and leaves no copy behind in freed memory.
fn password_bytes(password: &str, form: Form) -> Zeroizing<Vec<u8>> {
    match form {
        Form::Bare => Zeroizing::new(Vec::new()),
        Form::Terminated => {
            // Two bytes for each unit of UTF-16, and the terminator: the last two zeros. The secret
            // of a node is at most 1,024 bytes, far from an overflow.
            let units = password.encode_utf16().count();
            let mut bytes = Zeroizing::new(vec![0; units.saturating_mul(2).saturating_add(2)]);
            for (pair, unit) in bytes
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .zip(password.encode_utf16())
            {
                *pair = unit.to_be_bytes();
            }
            bytes
        }
    }
}
