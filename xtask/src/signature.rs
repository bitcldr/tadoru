//! The check of `SHA256SUMS.sig`, the Ed25519 signature of `SHA256SUMS` of a release (RFC 8032). The
//! helper carries the public key of its commit and never sees the private one: the job `sign` of
//! `.github/workflows/release.yml` signs with the OpenSSL of the runner.
//!
//! A public key has the one form that `openssl pkey -pubout` writes: SPKI, as one line of base64
//! between its PEM lines.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use base64::Engine;
use ring::signature::{ED25519, UnparsedPublicKey};
use rustix::fs::{Mode, OFlags};
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::publication::{Digest as Digest256, Expected, ExpectedAsset};

/// The public key that signs the releases of this commit, as `openssl pkey -pubout` writes it.
pub const RELEASE_KEY: &str = include_str!("../../packaging/release-key.pem");

/// The name of the signed list.
const SUMS: &str = "SHA256SUMS";

/// The release asset that holds the signature: its raw bytes.
pub const SIGNATURE: &str = "SHA256SUMS.sig";

/// The most bytes of the list, far above the few lines of a release.
const MAX_SUMS: u64 = 1 << 20;

/// The length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// The DER of an Ed25519 public key (SPKI) before its 32 bytes.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// An Ed25519 public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// Reads the PEM of an SPKI public key. The text says why it refuses.
    pub fn from_pem(text: &str) -> Result<Self, String> {
        pem(text)?
            .strip_prefix(&SPKI_PREFIX)
            .and_then(|key| <[u8; 32]>::try_from(key).ok())
            .map(Self)
            .ok_or_else(|| "it is not an Ed25519 public key".to_owned())
    }

    /// The SHA-256 of the DER of the key, in lower-case hexadecimal, as `openssl pkey -pubin
    /// -outform DER | sha256sum` gives it.
    pub fn fingerprint(&self) -> String {
        let mut der = SPKI_PREFIX.to_vec();
        der.extend_from_slice(&self.0);
        format!("{:x}", Sha256::digest(&der))
    }
}

/// Whether `signature` is a signature of `bytes` by `key`: of the bytes themselves, not of a digest
/// of them.
pub fn check(key: &PublicKey, bytes: &[u8], signature: &[u8]) -> Result<(), Error> {
    UnparsedPublicKey::new(&ED25519, key.0)
        .verify(bytes, signature)
        .map_err(|_| Error::SignatureBad {
            fingerprint: key.fingerprint(),
        })
}

/// The DER between the PEM lines of a public key: three lines, the middle one of base64. The lines
/// end with LF or with CRLF, and the last line has at most one ending.
fn pem(text: &str) -> Result<Vec<u8>, String> {
    let begin = "-----BEGIN PUBLIC KEY-----";
    let end = "-----END PUBLIC KEY-----";
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let body = match (lines.next(), lines.next(), lines.next()) {
        (Some(first), Some(body), Some(last)) if first == begin && last == end => body,
        _ => {
            return Err(format!(
                "it is not one line of base64 between the lines {begin} and {end}"
            ));
        }
    };
    if lines.next().is_some_and(|line| !line.is_empty()) || lines.next().is_some() {
        return Err(format!("it goes on after the line {end}"));
    }
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| "its line between the PEM lines is not base64".to_owned())
}

/// `release check-key`: the fingerprint of the release key, or a refusal where this helper carries
/// none. The release runs it before the job that has the private key.
pub fn check_key() -> Result<String, Error> {
    Ok(pinned_key(RELEASE_KEY)?.fingerprint())
}

fn pinned_key(text: &str) -> Result<PublicKey, Error> {
    PublicKey::from_pem(text).map_err(|detail| Error::ReleaseKeyForm { detail })
}

/// Puts the signature of the file `signature` into `copy`, the private copy of the payload, and adds
/// it to `release`, the assets of that payload, as the last one. It must be a signature of
/// `SHA256SUMS` of the copy, whose SHA-256 is `sums`, by the release key. So a release never goes out
/// unsigned, and never with a signature of another list.
pub fn add_to_release(
    release: Expected,
    signature: &Path,
    copy: &Path,
    sums: &str,
) -> Result<Expected, Error> {
    add_signature(RELEASE_KEY, release, signature, copy, sums)
}

fn add_signature(
    pinned: &str,
    release: Expected,
    signature: &Path,
    copy: &Path,
    sums: &str,
) -> Result<Expected, Error> {
    let pinned = pinned_key(pinned)?;
    let list = read_list(copy, sums)?;
    let bytes = read_file(signature, SIGNATURE_LEN as u64)?;
    check(&pinned, &list, &bytes)?;
    crate::build::write_new(&copy.join(SIGNATURE), &bytes)?;
    release.with(ExpectedAsset {
        name: SIGNATURE.to_owned(),
        digest: Digest256::try_from(format!("sha256:{:x}", Sha256::digest(&bytes)))?,
    })
}

/// `SHA256SUMS` of `payload`, whose SHA-256 must be `sums`.
fn read_list(payload: &Path, sums: &str) -> Result<Vec<u8>, Error> {
    let bytes = read_file(&payload.join(SUMS), MAX_SUMS)?;
    let found = format!("{:x}", Sha256::digest(&bytes));
    if found != sums {
        return Err(Error::PayloadSumsDigest {
            found,
            expected: sums.to_owned(),
        });
    }
    Ok(bytes)
}

fn read_file(path: &Path, max: u64) -> Result<Vec<u8>, Error> {
    read_regular(path, max).map_err(|source| Error::SignatureFile {
        path: path.to_owned(),
        source,
    })
}

/// Opens the regular file `path`, with no link followed and no wait on a pipe, and reads its bytes, at
/// most `max`.
fn read_regular(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > max {
        return Err(std::io::Error::other(format!(
            "it is not a regular file of at most {max} bytes"
        )));
    }
    let mut bytes = Vec::new();
    file.take(max).read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests;
