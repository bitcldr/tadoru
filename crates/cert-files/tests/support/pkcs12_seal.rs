//! The sealer of the fuzz target `pkcs12_inside`: it makes a whole PKCS #12 file of an input, with
//! a MAC that it computes, so that a change of the input passes the MAC and reaches what comes after
//! it: the decryption, the bags and the chain. The target, `tests/regressions.rs` and the seeds of
//! `src/pkcs12/tests/seeds.rs` share this file. It names no item of `cert-files`, so the unit tests
//! of the crate can take it too.
//!
//! An input is one byte that says how to seal, and the rest:
//!
//! - The two low bits name the password: 0 is `secret`, 1 the empty text in the form with its
//!   terminator, 2 the empty text in the bare form, of no bytes, and 3 `another-password`.
//! - Bit 2 names the digest of the MAC: 0 is SHA-256 and 1 SHA-1.
//! - Bits 3 and 4 name the way. Where they are 0, the rest is the authenticated safe as it stands:
//!   the safes and their ciphertexts are those of the input. Where they are 1, 2 or 3, the rest is
//!   the `SafeContents` of one safe, and the sealer encrypts it under PBES2 with PBKDF2,
//!   HMAC-SHA-256 and AES-256-CBC, under `pbeWithSHAAnd3-KeyTripleDES-CBC`, or under
//!   `pbeWithSHAAnd40BitRC2-CBC`. So a change of the rest reaches the bags of a decrypted safe.
//! - The three high bits mean nothing.
//!
//! Each KDF of the sealer takes one iteration, and the salts and the IV are fixed. The KDF of PKCS #12
//! takes the password in the form that the byte names, and PBKDF2 takes its UTF-8 bytes, as the
//! reader does.

use ::pkcs12::kdf::{Pkcs12KeyType, derive_key};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockEncryptMut, InnerIvInit, KeyIvInit};
use der::asn1::ObjectIdentifier;
use hmac::{Hmac, Mac};

const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const ENCRYPTED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.6");
const SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
const PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
const HMAC_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.9");
const AES_256_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");
const PBE_SHA1_3DES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.3");
const PBE_SHA1_RC2_40: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.6");

const MAC_SALT: [u8; 8] = [0x4D; 8];
const SALT: [u8; 8] = [0x53; 8];
const IV: [u8; 16] = [0x49; 16];

/// The password that seals a file, and its form where it is the empty text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Password {
    Secret,
    /// The empty text as UTF-16BE with its terminator: the two NUL bytes.
    Empty,
    /// The empty text as no bytes at all, which the reader tries second.
    EmptyBare,
    Other,
}

impl Password {
    /// The text that opens the file.
    pub fn text(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Empty | Self::EmptyBare => "",
            Self::Other => "another-password",
        }
    }

    /// The bytes that the KDF of PKCS #12 takes, from RFC 7292 appendix B.1.
    fn bytes(self) -> Vec<u8> {
        if self == Self::EmptyBare {
            return Vec::new();
        }
        let mut bytes: Vec<u8> = self
            .text()
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        bytes.extend([0, 0]);
        bytes
    }
}

/// The digest of the MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    Sha256,
    Sha1,
}

/// What the rest of an input is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// The authenticated safe, as it stands.
    Plain,
    /// The bags of one safe, under PBES2 with AES-256-CBC.
    Aes,
    /// The bags of one safe, under `pbeWithSHAAnd3-KeyTripleDES-CBC`.
    TripleDes,
    /// The bags of one safe, under `pbeWithSHAAnd40BitRC2-CBC`, which guards no key (rule 8).
    Rc2,
}

/// How an input is sealed: its first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seal {
    pub password: Password,
    pub digest: Digest,
    pub way: Way,
}

impl Seal {
    fn of(byte: u8) -> Self {
        let password = match byte & 0b11 {
            0 => Password::Secret,
            1 => Password::Empty,
            2 => Password::EmptyBare,
            _ => Password::Other,
        };
        let digest = match byte >> 2 & 1 {
            0 => Digest::Sha256,
            _ => Digest::Sha1,
        };
        let way = match byte >> 3 & 0b11 {
            0 => Way::Plain,
            1 => Way::Aes,
            2 => Way::TripleDes,
            _ => Way::Rc2,
        };
        Self {
            password,
            digest,
            way,
        }
    }

    fn byte(self) -> u8 {
        let password = match self.password {
            Password::Secret => 0,
            Password::Empty => 1,
            Password::EmptyBare => 2,
            Password::Other => 3,
        };
        let digest = match self.digest {
            Digest::Sha256 => 0,
            Digest::Sha1 => 1,
        };
        let way = match self.way {
            Way::Plain => 0,
            Way::Aes => 1,
            Way::TripleDes => 2,
            Way::Rc2 => 3,
        };
        password | digest << 2 | way << 3
    }
}

/// A file that the sealer made, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub file: Vec<u8>,
    pub seal: Seal,
}

/// The input of this seal and this rest.
pub fn input(seal: Seal, rest: &[u8]) -> Vec<u8> {
    [&[seal.byte()][..], rest].concat()
}

/// The file of an input, with its MAC. An empty input has no seal, so it makes no file.
pub fn seal(input: &[u8]) -> Option<Sealed> {
    let (&byte, rest) = input.split_first()?;
    let seal = Seal::of(byte);
    let content = match seal.way {
        Way::Plain => rest.to_vec(),
        way => {
            let (algorithm, ciphertext) = encrypt(way, seal.password, rest)?;
            let info = tlv(
                0x30,
                &[oid(DATA), algorithm, tlv(0x80, &ciphertext)].concat(),
            );
            let data = tlv(0x30, &[vec![0x02, 0x01, 0x00], info].concat());
            let safe = tlv(0x30, &[oid(ENCRYPTED_DATA), tlv(0xA0, &data)].concat());
            tlv(0x30, &safe)
        }
    };
    let (digest_oid, mac) = mac(seal.digest, &seal.password.bytes(), &content)?;
    let algorithm = tlv(0x30, &[oid(digest_oid), vec![0x05, 0x00]].concat());
    let mac_data = tlv(
        0x30,
        &[
            tlv(0x30, &[algorithm, tlv(0x04, &mac)].concat()),
            tlv(0x04, &MAC_SALT),
            vec![0x02, 0x01, 0x01],
        ]
        .concat(),
    );
    let auth_safe = tlv(0x30, &[oid(DATA), tlv(0xA0, &tlv(0x04, &content))].concat());
    let file = tlv(
        0x30,
        &[vec![0x02, 0x01, 0x03], auth_safe, mac_data].concat(),
    );
    Some(Sealed { file, seal })
}

/// The MAC of a content: the KDF of PKCS #12 of one iteration, then HMAC (RFC 7292 appendix B).
fn mac(digest: Digest, password: &[u8], content: &[u8]) -> Option<(ObjectIdentifier, Vec<u8>)> {
    Some(match digest {
        Digest::Sha256 => {
            let key = derive_key::<sha2::Sha256>(password, &MAC_SALT, Pkcs12KeyType::Mac, 1, 32);
            let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&key).ok()?;
            mac.update(content);
            (SHA256, mac.finalize().into_bytes().to_vec())
        }
        Digest::Sha1 => {
            let key = derive_key::<sha1::Sha1>(password, &MAC_SALT, Pkcs12KeyType::Mac, 1, 20);
            let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&key).ok()?;
            mac.update(content);
            (SHA1, mac.finalize().into_bytes().to_vec())
        }
    })
}

/// The DER of the algorithm of `way`, and the ciphertext of `plain` under it.
fn encrypt(way: Way, password: Password, plain: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let pbes1 = |oid_of: ObjectIdentifier| {
        let parameters = tlv(0x30, &[tlv(0x04, &SALT), vec![0x02, 0x01, 0x01]].concat());
        tlv(0x30, &[oid(oid_of), parameters].concat())
    };
    let pbes1_key = |length| {
        derive_key::<sha1::Sha1>(
            &password.bytes(),
            &SALT,
            Pkcs12KeyType::EncryptionKey,
            1,
            length,
        )
    };
    let pbes1_iv = || derive_key::<sha1::Sha1>(&password.bytes(), &SALT, Pkcs12KeyType::Iv, 1, 8);
    match way {
        Way::Plain => None,
        Way::Aes => {
            let mut key = [0; 32];
            ::pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.text().as_bytes(), &SALT, 1, &mut key);
            let encryptor = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &IV).ok()?;
            let prf = tlv(0x30, &[oid(HMAC_SHA256), vec![0x05, 0x00]].concat());
            let fields = tlv(
                0x30,
                &[tlv(0x04, &SALT), vec![0x02, 0x01, 0x01], prf].concat(),
            );
            let kdf = tlv(0x30, &[oid(PBKDF2), fields].concat());
            let cipher = tlv(0x30, &[oid(AES_256_CBC), tlv(0x04, &IV)].concat());
            let parameters = tlv(0x30, &[kdf, cipher].concat());
            let algorithm = tlv(0x30, &[oid(PBES2), parameters].concat());
            Some((algorithm, padded(encryptor, plain)?))
        }
        Way::TripleDes => {
            let encryptor =
                cbc::Encryptor::<des::TdesEde3>::new_from_slices(&pbes1_key(24), &pbes1_iv())
                    .ok()?;
            Some((pbes1(PBE_SHA1_3DES), padded(encryptor, plain)?))
        }
        Way::Rc2 => {
            let cipher = rc2::Rc2::new_with_eff_key_len(&pbes1_key(5), 40);
            let encryptor =
                cbc::Encryptor::<rc2::Rc2>::inner_iv_slice_init(cipher, &pbes1_iv()).ok()?;
            Some((pbes1(PBE_SHA1_RC2_40), padded(encryptor, plain)?))
        }
    }
}

/// CBC with the padding of PKCS #7, which adds one block at most.
fn padded<E: BlockEncryptMut>(encryptor: E, plain: &[u8]) -> Option<Vec<u8>> {
    let mut buffer = plain.to_vec();
    buffer.resize(plain.len() + 16, 0);
    let length = encryptor
        .encrypt_padded_mut::<Pkcs7>(&mut buffer, plain.len())
        .ok()?
        .len();
    buffer.truncate(length);
    Some(buffer)
}

fn oid(oid: ObjectIdentifier) -> Vec<u8> {
    tlv(0x06, oid.as_bytes())
}

/// A TLV of DER, with a length in its short or long form.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    let length = content.len();
    if length < 0x80 {
        bytes.extend(u8::try_from(length).ok());
    } else {
        let octets: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|&byte| byte == 0)
            .collect();
        bytes.extend(u8::try_from(octets.len()).ok().map(|count| 0x80 | count));
        bytes.extend(octets);
    }
    bytes.extend(content);
    bytes
}
