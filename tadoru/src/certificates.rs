//! The certificate of the TLS listeners, read from the two PEM files that `node.toml` names
//! (`08-encrypted-transports/01-dot.md`, ADR-059), or from its PKCS #12 file
//! (`11-console-parity/07-web-service.md`, ADR-343).
//!
//! This module reads files and judges them. It builds no TLS configuration and opens no
//! socket, because `server` does both and reads no file. One judge, [`judge`], checks the chain
//! and the key of every source: the PEM files, an issuance of ACME and a PKCS #12 file. So rustls
//! and that judge stay the only code that judges a certificate (ADR-061).
//!
//! **The copies of a PKCS #12 key.** The reader of `config::pkcs12` decodes in place, so a clear
//! key bag sits in the buffer that the file is read into. That buffer has its full size,
//! `MAX_FILE` + 1 bytes, before the first read, so it never grows into a new allocation and
//! leaves the old one unwiped, and it is wiped when it drops (review PK12-P-001). The key that the
//! reader hands out is in a buffer of its own that is wiped, and rustls takes it as a borrow. These
//! are not wiped: the key pair that ring builds and signs with, the key pair that `rsa_bits`
//! parses and drops, and the scratch of ring and of the ciphers. The PEM key is read into a plain
//! `Vec`, as before.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use config::TlsFiles;
use config::pkcs12::{LeftOut, MAX_FILE, Unopened};
use rustix::fs::{Mode, OFlags};
use rustls::SignatureAlgorithm;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use tadoru_core::{NodeSecret, Secret, SecretFault};

use crate::secrets::{Book, Held};
use zeroize::Zeroize;

/// The largest file this module reads. A chain of four certificates is under 8 KiB, so a
/// larger file is not a certificate somebody meant.
const LARGEST: u64 = 1 << 20;

/// The mode bits a private key must not have: no group write, nothing for other users.
const KEY_MODE: u32 = 0o027;

/// The mode bits a certificate must not have: no write for the group or for other users.
const CERTIFICATE_MODE: u32 = 0o022;

/// The smallest RSA modulus the server signs with, by RFC 9325 section 4.5.
const RSA_BITS: usize = 2048;

/// The setting that names a PKCS #12 file.
const PKCS12_SETTING: &str = "tls_pkcs12_file";

/// How to set the password of a PKCS #12 file, after a refusal that the password causes. The
/// command goes to a server that runs, and writes the file itself where a start stopped, so it
/// is the way at a start and at a reload alike (review SK-A-005).
const PASSWORD_HINT: &str = ". Set the password with tadoru secret set tls_pkcs12_password, which \
                             asks the server while it runs and writes the file with it stopped";

/// The hint of [`PASSWORD_HINT`] for a refusal of the MAC, which another password can fix.
/// Nothing for the other refusals: where the MAC matched and a safe did not decrypt, the file holds
/// a second password, and another password fails the MAC (review PS-A-007).
fn password_hint(unopened: &Unopened) -> &'static str {
    match unopened {
        Unopened::Refused => PASSWORD_HINT,
        _ => "",
    }
}

/// What the digest of a PKCS #12 file starts with, so it never equals the digest of PEM files.
const PKCS12_TAG: &[u8] = b"pkcs12\0";

/// Why the files of a source cannot serve: the two PEM files, or the PKCS #12 file and its
/// password. Each variant is one refusal of the feature file, and each message names the setting
/// and the file, because the operator edits one of them.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Refusal {
    #[error("node.toml: {setting} names {}, which does not open: {error}", path.display())]
    Unopened {
        setting: &'static str,
        path: PathBuf,
        error: std::io::Error,
    },
    #[error("node.toml: {setting} names {}, which is not a regular file", path.display())]
    NotAFile {
        setting: &'static str,
        path: PathBuf,
    },
    #[error(
        "node.toml: {setting} names {}, which uid {owner} owns. The owner must be root or uid \
         {service}, which runs the server",
        path.display()
    )]
    Owner {
        setting: &'static str,
        path: PathBuf,
        owner: u32,
        service: u32,
    },
    #[error(
        "node.toml: {setting} names {}, with mode {mode:04o}. Remove the bits {forbidden:04o}",
        path.display()
    )]
    Mode {
        setting: &'static str,
        path: PathBuf,
        mode: u32,
        forbidden: u32,
    },
    #[error("node.toml: {setting} names {}, which is larger than 1 MiB", path.display())]
    TooLarge {
        setting: &'static str,
        path: PathBuf,
    },
    #[error("node.toml: {setting} names {}, which is not PEM: {reason}", path.display())]
    NotPem {
        setting: &'static str,
        path: PathBuf,
        reason: String,
    },
    #[error("node.toml: tls_certificate_file names {}, which holds no certificate", path.display())]
    NoCertificate { path: PathBuf },
    #[error("node.toml: tls_private_key_file names {}, which holds no private key", path.display())]
    NoKey { path: PathBuf },
    #[error(
        "node.toml: tls_private_key_file names {}, which holds {count} private keys. It must hold \
         one",
        path.display()
    )]
    ManyKeys { path: PathBuf, count: usize },
    #[error(
        "node.toml: the key in {} is not a kind the server signs with. It takes ECDSA P-256, ECDSA \
         P-384, Ed25519, and RSA of 2048 to 4096 bits",
        path.display()
    )]
    Unsupported { path: PathBuf },
    #[error(
        "node.toml: the key in {} is RSA of {bits} bits. RSA must have at least 2048 bits",
        path.display()
    )]
    ShortRsa { path: PathBuf, bits: usize },
    #[error(
        "node.toml: tls_certificate_file names {}, whose first certificate does not parse: \
         {reason}",
        path.display()
    )]
    BadLeaf { path: PathBuf, reason: String },
    #[error(
        "node.toml: the key in {} is not the key of the first certificate in {}. The first \
         certificate must be the leaf",
        key.display(),
        certificate.display()
    )]
    Mismatch { key: PathBuf, certificate: PathBuf },
    #[error(
        "node.toml: tls_pkcs12_file names {}, which is larger than {MAX_FILE} bytes",
        path.display()
    )]
    Pkcs12TooLarge { path: PathBuf },
    #[error(
        "node.toml: tls_pkcs12_file names {}, and its password \
         secrets/node/tls_pkcs12_password is unreadable: {fault}{PASSWORD_HINT}",
        path.display()
    )]
    SecretUnreadable { path: PathBuf, fault: SecretFault },
    #[error(
        "node.toml: tls_pkcs12_file names {}, which does not open: {unopened}{}",
        path.display(),
        password_hint(unopened)
    )]
    Pkcs12Unopened { path: PathBuf, unopened: Unopened },
    #[error(
        "node.toml: tls_pkcs12_file names {}, {}",
        path.display(),
        judgment.of_pkcs12(*leaf)
    )]
    Pkcs12Judged {
        path: PathBuf,
        /// The place of the leaf among the certificates of the file, from 1.
        leaf: usize,
        judgment: Judgment,
    },
}

impl Refusal {
    /// Whether the password can be the cause: the MAC of a PKCS #12 file, or a safe or a key under
    /// a second password. An unreadable password is not tried, so it is not this.
    pub(crate) fn by_password(&self) -> bool {
        matches!(
            self,
            Self::Pkcs12Unopened {
                unopened: Unopened::Refused | Unopened::Undecrypted,
                ..
            }
        )
    }
}

/// Why the judge refuses a chain and its key, apart from the file they came from. Each caller
/// names its setting and its paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Judgment {
    /// Not a kind of key that ring signs with.
    Unsupported,
    /// RSA under the floor of 2048 bits.
    ShortRsa { bits: usize },
    /// The key is not the key of the leaf.
    Mismatch,
    /// The leaf does not parse.
    BadLeaf { reason: String },
}

impl Judgment {
    /// The end of the sentence of a refusal of a PKCS #12 file whose leaf has place `leaf`.
    fn of_pkcs12(&self, leaf: usize) -> String {
        match self {
            Self::Unsupported => String::from(
                "whose key is not a kind the server signs with. It takes ECDSA P-256, ECDSA \
                 P-384, Ed25519, and RSA of 2048 to 4096 bits",
            ),
            Self::ShortRsa { bits } => {
                format!("whose key is RSA of {bits} bits. RSA must have at least 2048 bits")
            }
            Self::Mismatch => {
                format!("whose key is not the key of its leaf, certificate {leaf} of the file")
            }
            Self::BadLeaf { reason } => {
                format!("whose leaf, certificate {leaf} of the file, does not parse: {reason}")
            }
        }
    }
}

/// What the judge built of a chain and its key.
struct Judged {
    key: CertifiedKey,
    validity: tadoru_core::Validity,
}

/// The password that a read of a PKCS #12 file takes: the secret `tls_pkcs12_password` as the
/// book of the secrets holds it, borrowed.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Password<'a> {
    /// No password is set, so the reader takes the empty text, in both of its forms.
    Unset,
    Set(&'a Secret),
    /// The secret is there, or may be, and is not read. It is no empty password, so the file is
    /// not opened.
    Unreadable(SecretFault),
}

impl<'a> Password<'a> {
    /// The password that the book holds, borrowed from it.
    pub(crate) fn of(held: &'a Held) -> Self {
        match held {
            Held::Unset => Self::Unset,
            Held::Set { value, .. } => Self::Set(value),
            Held::Unreadable(fault) => Self::Unreadable(*fault),
        }
    }
}

/// The files of a source of the certificate that the server reads: the two PEM files, or one
/// PKCS #12 file.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Source<'a> {
    Pem(&'a TlsFiles),
    Pkcs12(&'a Path),
}

impl<'a> Source<'a> {
    /// The source of files that `node` names, or `None` where it names ACME or no source.
    pub(crate) fn of(node: &'a config::Node) -> Option<Self> {
        match node.certificate_source()? {
            config::CertificateSource::Files(files) => Some(Self::Pem(files)),
            config::CertificateSource::Pkcs12(file) => Some(Self::Pkcs12(file)),
            config::CertificateSource::Acme(_) | config::CertificateSource::SelfSigned => None,
        }
    }

    /// Whether this is a PKCS #12 file, whose read takes the gate of one read at a time.
    pub(crate) fn is_pkcs12(self) -> bool {
        matches!(self, Self::Pkcs12(_))
    }

    /// The file that the health report names: the chain of the PEM files, or the PKCS #12 file.
    pub(crate) fn file(self) -> &'a Path {
        match self {
            Self::Pem(files) => files.certificate(),
            Self::Pkcs12(file) => file,
        }
    }
}

/// The key that a handshake signs with, and a digest of the files it came from.
#[derive(Debug)]
pub(crate) struct Loaded {
    pub(crate) key: CertifiedKey,
    /// SHA-256 over the files: the length of the chain, the chain and the key of the two PEM
    /// files, or a tag and the bytes of the one PKCS #12 file. A reload that reads the same
    /// content builds no new TLS
    /// configuration, because a new one has new ticket keys and an empty store of sessions, and
    /// costs every client a full handshake. A digest rather than the text, so the key is not kept twice.
    pub(crate) content: [u8; 32],
    /// When the leaf starts and expires, for the health report and the expiry gauge.
    pub(crate) validity: tadoru_core::Validity,
    /// The certificates of a PKCS #12 file that are not on its chain, which the publish of a new
    /// content logs. Empty for the other sources.
    pub(crate) notes: Vec<LeftOut>,
}

/// Log each note of a PKCS #12 file, once its content serves, after the file that it came from.
pub(crate) fn log_notes(file: &Path, notes: &[LeftOut]) {
    for note in notes {
        tracing::info!(file = %file.display(), %note, "a certificate of the PKCS #12 file does not serve");
    }
}

impl Loaded {
    /// The leaf certificate, the first of the chain. The load refuses a chain with no
    /// certificate, so the empty fallback holds no name and no address, and is never reached.
    pub(crate) fn leaf(&self) -> CertificateDer<'static> {
        self.key
            .cert
            .first()
            .cloned()
            .unwrap_or_else(|| CertificateDer::from(Vec::new()))
    }
}

/// The metadata of one file, after symbolic links, by which the watch of the files knows that it
/// changed: the device, the inode, the size, and the time of the last change
/// (`11-console-parity/07-web-service.md`).
///
/// The time is the change of the inode, `ctime`, rather than of the content, because a `chmod`
/// moves it too, and a mode decides whether the file serves. No program can set it back, as
/// `touch` can set the time of the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    device: u64,
    inode: u64,
    size: u64,
    changed: (i64, i64),
}

impl Stamp {
    /// The stamp of the path now, by `stat`, or `None` where it does not stat.
    fn at(path: &Path) -> Option<Self> {
        std::fs::metadata(path)
            .ok()
            .map(|metadata| Self::of(&metadata))
    }

    fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

/// The stamps of the files of a source, as one look saw them: the certificate and the key of the
/// two PEM files, or the one PKCS #12 file in `certificate`, with no `key`. `None` for a file that
/// did not open, or that a read did not reach because the file before it was refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Observed {
    certificate: Option<Stamp>,
    key: Option<Stamp>,
}

impl Observed {
    /// The metadata of the two PEM paths now, by `stat`, which opens no file and reads no key. A
    /// path that does not stat is `None`.
    pub(crate) fn of(files: &TlsFiles) -> Self {
        Self {
            certificate: Stamp::at(files.certificate()),
            key: Stamp::at(files.private_key()),
        }
    }

    /// The metadata of the paths of `source` now, by `stat`. The PKCS #12 file is in
    /// `certificate`, with no `key`.
    pub(crate) fn of_source(source: Source<'_>) -> Self {
        match source {
            Source::Pem(files) => Self::of(files),
            Source::Pkcs12(file) => Self {
                certificate: Stamp::at(file),
                key: None,
            },
        }
    }
}

/// What one read of the files of a source saw, and what it built of them.
#[derive(Debug)]
pub(crate) struct Seen {
    /// The metadata of the descriptors that the read opened, not of the paths. So a link that
    /// moves during the read is seen as the file that the read took.
    pub(crate) observed: Observed,
    pub(crate) loaded: Result<Loaded, Refusal>,
    /// The generation of the password that the read of a PKCS #12 file took, from the book that
    /// it held. `None` for the PEM files, which read no secret.
    pub(crate) password_generation: Option<u64>,
    /// The number of this read among the reads of a source, which the listeners give, so an older
    /// result never writes over a newer one. 0 until they give it.
    pub(crate) attempt: u64,
}

/// Read both files and build the key that a handshake signs with.
#[cfg(test)]
pub(crate) fn load(files: &TlsFiles) -> Result<Loaded, Refusal> {
    see(files).loaded
}

/// Read both files, build the key that a handshake signs with, and note the metadata of each
/// descriptor that the read opened.
pub(crate) fn see(files: &TlsFiles) -> Seen {
    let mut observed = Observed::default();
    let loaded = load_noting(files, &mut observed);
    Seen {
        observed,
        loaded,
        password_generation: None,
        attempt: 0,
    }
}

/// Read the files of `source` and build the key that a handshake signs with. A PKCS #12 file takes
/// the password `tls_pkcs12_password` of `book`, and the read notes its generation. The caller
/// holds `book` to the end of the read, so the password is borrowed and not copied.
pub(crate) fn see_source(source: Source<'_>, book: &Book) -> Seen {
    match source {
        Source::Pem(files) => see(files),
        Source::Pkcs12(file) => {
            let entry = book.entry(NodeSecret::TlsPkcs12Password);
            let mut seen = see_pkcs12(file, Password::of(&entry.held));
            seen.password_generation = Some(entry.generation);
            seen
        }
    }
}

/// Read both files and build the key, with the stamp of each file that opened in `observed`.
///
/// The files are checked in the order of their refusals: that each opens, its owner and its
/// mode, then its content. So a key that other users can read is refused before its bytes
/// are parsed.
fn load_noting(files: &TlsFiles, observed: &mut Observed) -> Result<Loaded, Refusal> {
    let service = rustix::process::geteuid().as_raw();
    let certificate = Named::new("tls_certificate_file", files.certificate());
    let key = Named::new("tls_private_key_file", files.private_key());
    let chain_text = certificate.read(CERTIFICATE_MODE, service, &mut observed.certificate)?;
    let key_text = key.read(KEY_MODE, service, &mut observed.key)?;

    let chain = CertificateDer::pem_slice_iter(&chain_text)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| certificate.not_pem(error))?;
    if chain.is_empty() {
        return Err(Refusal::NoCertificate {
            path: certificate.path.to_owned(),
        });
    }
    let mut keys = PrivateKeyDer::pem_slice_iter(&key_text)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| key.not_pem(error))?;
    let private_key = match keys.len() {
        0 => {
            return Err(Refusal::NoKey {
                path: key.path.to_owned(),
            });
        }
        1 => keys.remove(0),
        count => {
            return Err(Refusal::ManyKeys {
                path: key.path.to_owned(),
                count,
            });
        }
    };

    let Judged {
        key: certified,
        validity,
    } = judge(chain, &private_key).map_err(|judgment| match judgment {
        Judgment::Unsupported => Refusal::Unsupported {
            path: key.path.to_owned(),
        },
        Judgment::ShortRsa { bits } => Refusal::ShortRsa {
            path: key.path.to_owned(),
            bits,
        },
        Judgment::Mismatch => Refusal::Mismatch {
            key: key.path.to_owned(),
            certificate: certificate.path.to_owned(),
        },
        Judgment::BadLeaf { reason } => Refusal::BadLeaf {
            path: certificate.path.to_owned(),
            reason,
        },
    })?;
    // The length of the chain first, so the same octets split another way between the two
    // files are another content.
    let content = Sha256::new()
        .chain_update((chain_text.len() as u64).to_be_bytes())
        .chain_update(&chain_text)
        .chain_update(&key_text)
        .finalize()
        .into();
    Ok(Loaded {
        key: certified,
        content,
        validity,
        notes: Vec::new(),
    })
}

/// Build the key that a handshake signs with from a certificate an ACME order issued: the chain in
/// PEM, leaf first, and the PKCS #8 key in DER. No file is read, so the publish builds this before
/// it takes the lock of the slots, and writes no file before the check of the source generation
/// (`08-encrypted-transports/06-acme.md`).
///
/// The `acme` store already checked that the leaf is for this key and for the names of the order.
/// The judge of every source checks the pair here too, so a pair that cannot sign never serves.
pub(crate) fn issued(chain_text: &[u8], key_der: &[u8]) -> Result<Loaded, String> {
    let chain = CertificateDer::pem_slice_iter(chain_text)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("the issued chain is not PEM: {error}"))?;
    if chain.is_empty() {
        return Err(String::from("the issued chain holds no certificate"));
    }
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let Judged {
        key: certified,
        validity,
    } = judge(chain, &private_key).map_err(|judgment| match judgment {
        Judgment::Unsupported => String::from("the issued key is not a kind the server signs with"),
        Judgment::ShortRsa { bits } => {
            format!("the issued key is RSA of {bits} bits, and RSA must have at least 2048")
        }
        Judgment::Mismatch => String::from("the issued key is not the key of the leaf"),
        Judgment::BadLeaf { reason } => format!("the issued leaf does not parse: {reason}"),
    })?;
    // The same digest as the files, over the chain and the key, so two issuances compare as the
    // files do.
    let content = Sha256::new()
        .chain_update((chain_text.len() as u64).to_be_bytes())
        .chain_update(chain_text)
        .chain_update(key_der)
        .finalize()
        .into();
    Ok(Loaded {
        key: certified,
        content,
        validity,
        notes: Vec::new(),
    })
}

/// Read the PKCS #12 file at `path` with `password`, build the key that a handshake signs with,
/// and note the metadata of the descriptor that the read opened.
pub(crate) fn see_pkcs12(path: &Path, password: Password<'_>) -> Seen {
    let mut observed = Observed::default();
    let loaded = load_pkcs12(path, password, &mut observed.certificate);
    Seen {
        observed,
        loaded,
        password_generation: None,
        attempt: 0,
    }
}

/// Read the PKCS #12 file at `path` with `password` and build the key, with its stamp in `stamp`.
///
/// The checks run in the order of their refusals. An unreadable password refuses before the file
/// opens, so no empty password is tried in its place. Then the descriptor is judged as a key
/// file: a regular file, owned by root or the service, with no bit of `KEY_MODE`, and at most
/// `MAX_FILE` bytes by its metadata. Then the bytes are read into a [`FileBuffer`], the reader of
/// `config::pkcs12` opens them, and [`judge`] judges the chain and the key.
fn load_pkcs12(
    path: &Path,
    password: Password<'_>,
    stamp: &mut Option<Stamp>,
) -> Result<Loaded, Refusal> {
    let empty;
    let password = match password {
        Password::Set(secret) => secret,
        Password::Unset => {
            empty = Secret::new(String::new());
            &empty
        }
        Password::Unreadable(fault) => {
            return Err(Refusal::SecretUnreadable {
                path: path.to_owned(),
                fault,
            });
        }
    };
    let named = Named::new(PKCS12_SETTING, path);
    let service = rustix::process::geteuid().as_raw();
    let too_large = || Refusal::Pkcs12TooLarge {
        path: path.to_owned(),
    };
    let (file, size) = named.open(KEY_MODE, service, stamp)?;
    #[cfg(test)]
    let _probe = tests::reading(path);
    if size > MAX_FILE as u64 {
        return Err(too_large());
    }
    let mut buffer = FileBuffer::new();
    buffer.fill(&file).map_err(|error| named.unopened(error))?;
    let bytes = buffer.content().ok_or_else(too_large)?;
    let opened =
        config::pkcs12::open(bytes, password).map_err(|unopened| Refusal::Pkcs12Unopened {
            path: path.to_owned(),
            unopened,
        })?;
    let chain = opened
        .chain()
        .iter()
        .map(|der| CertificateDer::from(der.clone()))
        .collect();
    let leaf = opened.places().first().copied().unwrap_or(1);
    // A borrow of the buffer of the reader, which is wiped when `opened` drops at the end of this
    // function. ring builds its own key pair from it (PB-P-007).
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(opened.key()));
    let Judged {
        key: certified,
        validity,
    } = judge(chain, &key).map_err(|judgment| Refusal::Pkcs12Judged {
        path: path.to_owned(),
        leaf,
        judgment,
    })?;
    let content = Sha256::new()
        .chain_update(PKCS12_TAG)
        .chain_update(bytes)
        .finalize()
        .into();
    Ok(Loaded {
        key: certified,
        content,
        validity,
        notes: opened.left_out().to_vec(),
    })
}

/// The buffer that a PKCS #12 file is read into: `MAX_FILE` + 1 bytes, allocated and zeroed before
/// the first read, and wiped when it drops (review PK12-P-001).
///
/// The reader decodes in place, so a clear key bag of the file stays here. A boxed slice cannot
/// grow, so no read moves the bytes into a new allocation and leaves the old one unwiped, as
/// `read_to_end` into a `Vec` can. The byte past `MAX_FILE` tells a file that is too large, also
/// one that grew after its metadata was read.
struct FileBuffer {
    bytes: Box<[u8]>,
    filled: usize,
}

impl FileBuffer {
    fn new() -> Self {
        Self {
            // `vec!` of a value allocates exactly its length, so the box keeps that allocation.
            bytes: vec![0; MAX_FILE + 1].into_boxed_slice(),
            filled: 0,
        }
    }

    /// Read `source` to its end or until the buffer is full, again where a read is interrupted.
    fn fill(&mut self, mut source: impl Read) -> std::io::Result<()> {
        loop {
            let Some(free) = self
                .bytes
                .get_mut(self.filled..)
                .filter(|free| !free.is_empty())
            else {
                return Ok(());
            };
            match source.read(free) {
                Ok(0) => return Ok(()),
                Ok(read) => self.filled = (self.filled + read).min(self.bytes.len()),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// The bytes read, or `None` where the source held more than `MAX_FILE`.
    fn content(&self) -> Option<&[u8]> {
        self.bytes
            .get(..self.filled)
            .filter(|bytes| bytes.len() <= MAX_FILE)
    }
}

impl Drop for FileBuffer {
    fn drop(&mut self) {
        self.bytes.zeroize();
        #[cfg(test)]
        tests::wiped(&self.bytes);
    }
}

/// Judge a chain, the leaf first, and its key, the same way for every source, in this order:
///
/// 1. The key is of a kind that ring signs with. RSA of 1024 bits fails here.
/// 2. An RSA key has at least 2048 bits, counted at the bit (RFC 9325 section 4.5).
/// 3. The key is the key of the leaf, as rustls checks it.
/// 4. The dates of the leaf read.
fn judge(chain: Vec<CertificateDer<'static>>, key: &PrivateKeyDer<'_>) -> Result<Judged, Judgment> {
    let signing =
        rustls::crypto::ring::sign::any_supported_type(key).map_err(|_| Judgment::Unsupported)?;
    if signing.algorithm() == SignatureAlgorithm::RSA {
        let bits = rsa_bits(key).ok_or(Judgment::Unsupported)?;
        if bits < RSA_BITS {
            return Err(Judgment::ShortRsa { bits });
        }
    }
    let certified = CertifiedKey::new(chain, signing);
    certified.keys_match().map_err(|error| match error {
        rustls::Error::InconsistentKeys(_) => Judgment::Mismatch,
        // The chain held a section, and the DER inside it is not a certificate. Review found
        // this case reported as a mismatch, which sends the operator to the wrong file.
        other => Judgment::BadLeaf {
            reason: other.to_string(),
        },
    })?;
    let validity = validity(&certified).map_err(|reason| Judgment::BadLeaf { reason })?;
    Ok(Judged {
        key: certified,
        validity,
    })
}

/// When the leaf starts and expires, its `notBefore` and `notAfter`, read by `x509-parser`
/// (ADR-061). The server parses no DER itself. An expired leaf is not refused: rustls serves it and
/// the client refuses it, and the health report names it.
fn validity(certified: &CertifiedKey) -> Result<tadoru_core::Validity, String> {
    let leaf = certified
        .cert
        .first()
        .ok_or_else(|| String::from("the chain holds no certificate"))?;
    let (_, parsed) =
        x509_parser::parse_x509_certificate(leaf).map_err(|error| error.to_string())?;
    // A time before 1970 reads as the earliest time: a leaf that expired then has expired.
    let time = |seconds: i64| {
        u64::try_from(seconds).map_or(UNIX_EPOCH, |seconds| {
            UNIX_EPOCH + Duration::from_secs(seconds)
        })
    };
    Ok(tadoru_core::Validity {
        not_before: time(parsed.validity().not_before.timestamp()),
        expires: time(parsed.validity().not_after.timestamp()),
    })
}

/// One file of a source, with the setting that names it: one of the two PEM files, or the PKCS
/// #12 file.
struct Named<'a> {
    setting: &'static str,
    path: &'a Path,
}

impl<'a> Named<'a> {
    fn new(setting: &'static str, path: &'a Path) -> Self {
        Self { setting, path }
    }

    /// Open the file, judge the descriptor, and read it.
    ///
    /// The open does not wait for a writer, so a named pipe at the path is refused rather than
    /// waited on.
    /// The checks read the metadata of the descriptor that is read, so a file swapped in
    /// after the check is not the file that is read. A symbolic link is followed, because
    /// certbot names its files that way, and its target is what is judged. `stamp` takes the
    /// metadata of the descriptor once it opens, whatever the checks then say.
    fn read(
        &self,
        forbidden: u32,
        service: u32,
        stamp: &mut Option<Stamp>,
    ) -> Result<Vec<u8>, Refusal> {
        let (file, _) = self.open(forbidden, service, stamp)?;
        let mut text = Vec::new();
        file.take(LARGEST + 1)
            .read_to_end(&mut text)
            .map_err(|error| self.unopened(error))?;
        if text.len() as u64 > LARGEST {
            return Err(Refusal::TooLarge {
                setting: self.setting,
                path: self.path.to_owned(),
            });
        }
        Ok(text)
    }

    /// Open the file and judge its descriptor: a regular file, its owner and its mode. The
    /// answer is the file and its size, from the metadata of the descriptor. `stamp` takes that
    /// metadata once the file opens, whatever the checks then say.
    fn open(
        &self,
        forbidden: u32,
        service: u32,
        stamp: &mut Option<Stamp>,
    ) -> Result<(File, u64), Refusal> {
        let descriptor = rustix::fs::open(
            self.path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| self.unopened(errno.into()))?;
        let file = File::from(descriptor);
        let metadata = file.metadata().map_err(|error| self.unopened(error))?;
        *stamp = Some(Stamp::of(&metadata));
        #[cfg(test)]
        tests::opened(self.setting);
        if !metadata.is_file() {
            return Err(Refusal::NotAFile {
                setting: self.setting,
                path: self.path.to_owned(),
            });
        }
        self.permit(metadata.uid(), metadata.mode(), forbidden, service)?;
        Ok((file, metadata.size()))
    }

    fn unopened(&self, error: std::io::Error) -> Refusal {
        Refusal::Unopened {
            setting: self.setting,
            path: self.path.to_owned(),
            error,
        }
    }

    /// The owner and mode rule of ADR-059, apart from the file so a test can name an owner
    /// that no test process can make.
    fn permit(&self, owner: u32, mode: u32, forbidden: u32, service: u32) -> Result<(), Refusal> {
        if owner != 0 && owner != service {
            return Err(Refusal::Owner {
                setting: self.setting,
                path: self.path.to_owned(),
                owner,
                service,
            });
        }
        if mode & forbidden != 0 {
            return Err(Refusal::Mode {
                setting: self.setting,
                path: self.path.to_owned(),
                mode: mode & 0o7777,
                forbidden: mode & forbidden,
            });
        }
        Ok(())
    }

    fn not_pem(&self, error: rustls::pki_types::pem::Error) -> Refusal {
        Refusal::NotPem {
            setting: self.setting,
            path: self.path.to_owned(),
            reason: error.to_string(),
        }
    }
}

/// The bits of the modulus of an RSA key, from ring. The server parses no DER itself.
///
/// The floor of ring rounds the modulus up to whole octets. So it takes a key of 2047 bits whose
/// two primes have 1024 bits each, and this count holds the floor of RFC 9325 at the bit.
fn rsa_bits(key: &PrivateKeyDer<'_>) -> Option<usize> {
    let pair = match key {
        PrivateKeyDer::Pkcs1(der) => ring::rsa::KeyPair::from_der(der.secret_pkcs1_der()),
        PrivateKeyDer::Pkcs8(der) => ring::rsa::KeyPair::from_pkcs8(der.secret_pkcs8_der()),
        _ => return None,
    }
    .ok()?;
    let components = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(pair.public());
    let first = components.n.iter().position(|octet| *octet != 0)?;
    let significant = components.n.get(first..)?;
    let top = significant.first()?;
    Some(significant.len() * 8 - top.leading_zeros() as usize)
}

/// What the leaf `leaf` gives discovery, in the three parts of
/// `08-encrypted-transports/08-discovery-of-designated-resolvers.md`, or `None` where `report`
/// names no host.
///
/// The verifier that rustls runs answers each name and each address (ADR-065). A leaf that does
/// not parse holds nothing, so every check reads false. Never a refusal: a certificate that holds
/// the address and not the name is correct for a client that found the server by its address.
pub(crate) fn fit(
    leaf: &CertificateDer<'_>,
    report: &tadoru_core::DiscoveryReport,
) -> Option<tadoru_core::CertificateFit> {
    let name = report.name.as_deref()?;
    let parsed = webpki::EndEntityCert::try_from(leaf).ok();
    let holds = |server: &ServerName<'_>| {
        parsed
            .as_ref()
            .is_some_and(|cert| cert.verify_is_valid_for_subject_name(server).is_ok())
    };
    let for_name = ServerName::try_from(name).is_ok_and(|server| holds(&server));
    let answered = report
        .candidates
        .iter()
        .map(|address| (*address, report.local_answer.contains(address)))
        .collect();
    let upgrades = report
        .plain
        .iter()
        .map(|address| {
            // A set names the encrypted listeners on its own plain address alone, and the answer
            // names one set at most. An address it does not name is `none` whatever the
            // certificate holds, because a client that asks there gets no record.
            // The opportunistic profile covers DoT and DoQ alone (RFC 9462 section 4.3), so a set of
            // DoH records whose address the certificate does not hold offers nothing.
            let upgrade = if !report.sets.contains(address) {
                tadoru_core::Upgrade::None
            } else if holds(&ServerName::IpAddress((*address).into())) {
                tadoru_core::Upgrade::Verified
            } else if report.opportunistic.contains(address) {
                tadoru_core::Upgrade::Opportunistic
            } else {
                tadoru_core::Upgrade::None
            };
            (*address, upgrade)
        })
        .collect();
    Some(tadoru_core::CertificateFit {
        for_name,
        answered,
        upgrades,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");

    /// A file that `make.sh` wrote. The script runs once per test run, into a directory that is
    /// read into memory and deleted, because a key in the repository trips the secret scanner.
    pub(crate) fn fixture(name: &str) -> Vec<u8> {
        static MADE: std::sync::OnceLock<std::collections::HashMap<String, Vec<u8>>> =
            std::sync::OnceLock::new();
        let made = MADE.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let output = std::process::Command::new("sh")
                .arg(Path::new(FIXTURES).join("make.sh"))
                .current_dir(dir.path())
                .output()
                .expect("make.sh runs");
            assert!(
                output.status.success(),
                "make.sh needs OpenSSL 3 and python3: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let name = entry.file_name().into_string().unwrap();
                    (name, std::fs::read(entry.path()).unwrap())
                })
                .collect()
        });
        made.get(name)
            .unwrap_or_else(|| panic!("make.sh writes no {name}"))
            .clone()
    }

    /// What a test runs each time a read opens a file of a source, with the setting that names it.
    type Hook = Box<dyn FnMut(&'static str)>;

    thread_local! {
        /// The hook of this thread.
        static ON_OPEN: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) };
    }

    /// Run the hook of this thread for the file of `setting`, which [`Named::open`] calls once the
    /// file opened and before its checks and its read.
    pub(crate) fn opened(setting: &'static str) {
        ON_OPEN.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(setting);
            }
        });
    }

    /// The hook of [`on_open`], which ends when this drops.
    pub(crate) struct OnOpen;

    impl Drop for OnOpen {
        fn drop(&mut self) {
            ON_OPEN.with(|hook| hook.borrow_mut().take());
        }
    }

    /// Run `hook` on this thread each time a read opens a file of a source, with the setting that
    /// names it, until the guard drops. A test moves a file during a read this way.
    pub(crate) fn on_open(hook: impl FnMut(&'static str) + 'static) -> OnOpen {
        ON_OPEN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        OnOpen
    }

    thread_local! {
        /// What each [`FileBuffer`] dropped on this thread held after its wipe: its length, and
        /// whether every byte was 0.
        static WIPED: std::cell::RefCell<Vec<(usize, bool)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Note what a [`FileBuffer`] holds after its wipe, which its drop calls.
    pub(crate) fn wiped(bytes: &[u8]) {
        WIPED.with(|wiped| {
            wiped
                .borrow_mut()
                .push((bytes.len(), bytes.iter().all(|byte| *byte == 0)));
        });
    }

    /// What a test sees of the reads of one PKCS #12 file: how many read at once, at most, and a
    /// hold that keeps each read inside until the test frees it.
    pub(crate) struct Probe {
        inside: std::sync::atomic::AtomicUsize,
        pub(crate) peak: std::sync::atomic::AtomicUsize,
        entered: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
        freed: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    /// The probes by path. A read of another file meets none, so tests that run at once do not
    /// see each other.
    static PROBES: std::sync::Mutex<Vec<(PathBuf, std::sync::Arc<Probe>)>> =
        std::sync::Mutex::new(Vec::new());

    /// Watch the reads of `path`: the answer says when a read entered, and takes one message to
    /// free each read.
    pub(crate) fn probe(
        path: &Path,
    ) -> (
        std::sync::Arc<Probe>,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (said, entered) = std::sync::mpsc::channel();
        let (free, freed) = std::sync::mpsc::channel();
        let probe = std::sync::Arc::new(Probe {
            inside: std::sync::atomic::AtomicUsize::new(0),
            peak: std::sync::atomic::AtomicUsize::new(0),
            entered: std::sync::Mutex::new(said),
            freed: std::sync::Mutex::new(freed),
        });
        PROBES
            .lock()
            .unwrap()
            .push((path.to_owned(), std::sync::Arc::clone(&probe)));
        (probe, entered, free)
    }

    /// One read inside a probe, which leaves when it drops.
    pub(crate) struct Reading(std::sync::Arc<Probe>);

    impl Drop for Reading {
        fn drop(&mut self) {
            self.0
                .inside
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// The read of a PKCS #12 file at `path` enters its probe, where a test made one: it counts,
    /// says so, and waits to be freed, 30 seconds at most.
    pub(crate) fn reading(path: &Path) -> Option<Reading> {
        let probe = PROBES
            .lock()
            .unwrap()
            .iter()
            .find(|(probed, _)| probed == path)
            .map(|(_, probe)| std::sync::Arc::clone(probe))?;
        let inside = probe
            .inside
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        probe
            .peak
            .fetch_max(inside, std::sync::atomic::Ordering::SeqCst);
        let _ = probe.entered.lock().unwrap().send(());
        let _ = probe
            .freed
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(30));
        Some(Reading(probe))
    }

    /// What the buffers dropped on this thread since the last call held after their wipe.
    fn take_wiped() -> Vec<(usize, bool)> {
        WIPED.with(|wiped| std::mem::take(&mut *wiped.borrow_mut()))
    }

    /// Write `text` under `dir` with `mode`. A checkout leaves a key readable by everybody, so
    /// every test places its own copy.
    pub(crate) fn placed(dir: &Path, name: &str, text: &[u8], mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    /// A checked node that names the two files, because only validation builds a `TlsFiles`.
    pub(crate) fn node_with(certificate: &Path, key: &Path) -> config::Node {
        let text = format!(
            "tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            certificate.display().to_string(),
            key.display().to_string()
        );
        let raw: config::raw::Node = toml::from_str(&text).unwrap();
        config::Node::validate(raw, Path::new("node.toml")).unwrap()
    }

    fn files(certificate: &Path, key: &Path) -> TlsFiles {
        node_with(certificate, key).tls_files().unwrap().clone()
    }

    /// Place a chain at 0644 and a key at 0600, the modes certbot leaves, and load them.
    fn loaded(chain: &[u8], key: &[u8]) -> Result<CertifiedKey, Refusal> {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", chain, 0o644);
        let key = placed(dir.path(), "key.pem", key, 0o600);
        load(&files(&chain, &key)).map(|loaded| loaded.key)
    }

    #[test]
    fn each_kind_of_key_the_server_takes_is_read() {
        for (chain, key) in [
            ("p256.crt", "p256.key"),
            ("rsa-2048.crt", "rsa-2048.key"),
            ("rsa-2048.crt", "rsa-2048-pkcs1.key"),
        ] {
            let certified = loaded(&fixture(chain), &fixture(key))
                .unwrap_or_else(|refused| panic!("{chain} and {key}: {refused}"));
            assert_eq!(certified.cert.len(), 2, "{chain} is the leaf and the CA");
        }
    }

    /// The expiry date is read from the leaf. `make.sh` signs for 3650 days, so the leaf expires
    /// about ten years from now.
    #[test]
    fn the_expiry_of_the_leaf_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644);
        let key = placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);
        let expires = load(&files(&chain, &key)).unwrap().validity.expires;
        let left = expires
            .duration_since(std::time::SystemTime::now())
            .expect("the leaf expires in the future");
        let days = left.as_secs() / 86_400;
        assert!((3648..=3650).contains(&days), "{days} days");
    }

    /// Refusal 1: a file that does not open or does not parse.
    #[test]
    fn a_file_that_does_not_open_or_parse_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let key = placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);

        let missing = dir.path().join("missing.pem");
        assert!(matches!(
            load(&files(&missing, &key)),
            Err(Refusal::Unopened {
                setting: "tls_certificate_file",
                ..
            })
        ));
        assert!(matches!(
            load(&files(dir.path(), &key)),
            Err(Refusal::NotAFile {
                setting: "tls_certificate_file",
                ..
            })
        ));
        // A named pipe would block an open that waits for a writer. The preflight must not
        // hang on one.
        let pipe = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap();
        assert!(made.success());
        assert!(matches!(
            load(&files(&pipe, &key)),
            Err(Refusal::NotAFile {
                setting: "tls_certificate_file",
                ..
            })
        ));

        // Base64 that decodes, to bytes that are not a certificate.
        let garbage = b"-----BEGIN CERTIFICATE-----\nAAECAwQF\n-----END CERTIFICATE-----\n";
        assert!(matches!(
            loaded(garbage, &fixture("p256.key")),
            Err(Refusal::BadLeaf { .. })
        ));
        let broken = b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        assert!(matches!(
            loaded(broken, &fixture("p256.key")),
            Err(Refusal::NotPem {
                setting: "tls_certificate_file",
                ..
            })
        ));
        let large = vec![b'#'; usize::try_from(LARGEST).unwrap() + 1];
        assert!(matches!(
            loaded(&large, &fixture("p256.key")),
            Err(Refusal::TooLarge {
                setting: "tls_certificate_file",
                ..
            })
        ));
    }

    /// Refusal 2: a chain with no certificate, or a key file with no key or with two keys.
    #[test]
    fn a_file_without_its_one_item_is_refused() {
        let key = fixture("p256.key");
        let chain = fixture("p256.crt");
        assert!(matches!(
            loaded(&key, &key),
            Err(Refusal::NoCertificate { .. })
        ));
        assert!(matches!(loaded(&chain, &chain), Err(Refusal::NoKey { .. })));
        let two = [key.as_slice(), fixture("rsa-2048.key").as_slice()].concat();
        assert!(matches!(
            loaded(&chain, &two),
            Err(Refusal::ManyKeys { count: 2, .. })
        ));
    }

    /// Refusal 3: a key that is not the key of the leaf, which is the first certificate.
    #[test]
    fn a_key_that_is_not_the_leaf_key_is_refused() {
        assert!(matches!(
            loaded(&fixture("rsa-2048.crt"), &fixture("p256.key")),
            Err(Refusal::Mismatch { .. })
        ));
        // The CA first: the leaf is in the file, but not where a client looks for it.
        let leaf_last = [fixture("ca.crt"), fixture("p256.crt")].concat();
        assert!(matches!(
            loaded(&leaf_last, &fixture("p256.key")),
            Err(Refusal::Mismatch { .. })
        ));
    }

    /// Refusal 4: the mode rule of ADR-059, with group read of the key allowed.
    #[test]
    fn a_file_with_a_loose_mode_is_refused() {
        let modes = |chain: u32, key: u32| {
            let dir = tempfile::tempdir().unwrap();
            let chain = placed(dir.path(), "chain.pem", &fixture("p256.crt"), chain);
            let key = placed(dir.path(), "key.pem", &fixture("p256.key"), key);
            load(&files(&chain, &key))
        };
        assert!(modes(0o644, 0o640).is_ok(), "a group can read the key");
        assert!(modes(0o444, 0o400).is_ok());
        for (key, forbidden) in [(0o644, 0o004), (0o660, 0o020), (0o601, 0o001)] {
            match modes(0o644, key) {
                Err(Refusal::Mode {
                    setting: "tls_private_key_file",
                    mode,
                    forbidden: named,
                    ..
                }) => assert_eq!((mode, named), (key, forbidden)),
                other => panic!("key mode {key:o}: {other:?}"),
            }
        }
        for (chain, forbidden) in [(0o664, 0o020), (0o646, 0o002)] {
            match modes(chain, 0o600) {
                Err(Refusal::Mode {
                    setting: "tls_certificate_file",
                    forbidden: named,
                    ..
                }) => assert_eq!(named, forbidden),
                other => panic!("chain mode {chain:o}: {other:?}"),
            }
        }
        let message = modes(0o644, 0o644).unwrap_err().to_string();
        assert!(message.contains("mode 0644"), "{message}");
    }

    /// Refusal 4, the owner half. No test process can make a file that another uid owns, so
    /// this asks the rule directly.
    #[test]
    fn a_file_that_another_account_owns_is_refused() {
        let named = Named::new("tls_private_key_file", Path::new("/k.pem"));
        assert!(
            matches!(named.permit(0, 0o600, KEY_MODE, 501), Ok(())),
            "root"
        );
        assert!(
            matches!(named.permit(501, 0o600, KEY_MODE, 501), Ok(())),
            "the service"
        );
        assert!(matches!(
            named.permit(1000, 0o600, KEY_MODE, 501),
            Err(Refusal::Owner {
                owner: 1000,
                service: 501,
                ..
            })
        ));
    }

    /// Refusal 5: a key ring refuses, and the RSA floor at the bit.
    #[test]
    fn a_key_ring_refuses_or_a_short_rsa_key_is_refused() {
        assert!(matches!(
            loaded(&fixture("p521.crt"), &fixture("p521.key")),
            Err(Refusal::Unsupported { .. })
        ));
        assert!(matches!(
            loaded(&fixture("rsa-2047.crt"), &fixture("rsa-2047.key")),
            Err(Refusal::ShortRsa { bits: 2047, .. })
        ));
        let key = |name| PrivateKeyDer::from_pem_slice(&fixture(name)).unwrap();
        assert_eq!(rsa_bits(&key("rsa-2048.key")), Some(2048));
        assert_eq!(rsa_bits(&key("rsa-2048-pkcs1.key")), Some(2048));
        assert_eq!(rsa_bits(&key("rsa-2047.key")), Some(2047));
        assert_eq!(rsa_bits(&key("p256.key")), None);
    }

    /// A self-signed leaf for `names`, each a DNS name or an IP address, with its key as PEM.
    fn leaf_for(names: &[&str]) -> (rcgen::Certificate, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        (params.self_signed(&key).unwrap(), key)
    }

    /// The discovery report of a node named `dns.home.arpa`, with plain listeners on 127.0.0.1
    /// and 127.0.0.2, an encrypted listener on 127.0.0.1 alone, and a local answer of 127.0.0.1,
    /// whose set the answer names.
    fn discovery() -> tadoru_core::DiscoveryReport {
        let one: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let two: std::net::IpAddr = "127.0.0.2".parse().unwrap();
        tadoru_core::DiscoveryReport {
            name: Some(String::from("dns.home.arpa")),
            local_answer: vec![one],
            sets: vec![one],
            plain: vec![one, two],
            candidates: vec![one],
            opportunistic: vec![one],
            ..tadoru_core::DiscoveryReport::default()
        }
    }

    /// A leaf that holds 127.0.0.1 gives `verified` there. A leaf that does not gives
    /// `opportunistic` where the answer names a set. An address whose set the answer does not
    /// name is `none`, even where the leaf holds it, because a client that asks there gets no
    /// record.
    #[test]
    fn the_address_in_the_certificate_decides_the_upgrade() {
        let one: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let two: std::net::IpAddr = "127.0.0.2".parse().unwrap();
        let (with, _) = leaf_for(&["dns.home.arpa", "127.0.0.1", "127.0.0.2"]);
        let fitted = fit(with.der(), &discovery()).expect("a report");
        assert!(fitted.for_name);
        assert_eq!(
            fitted.upgrades,
            [
                (one, tadoru_core::Upgrade::Verified),
                (two, tadoru_core::Upgrade::None)
            ]
        );
        assert_eq!(fitted.answered, [(one, true)]);

        let (without, _) = leaf_for(&["dns.home.arpa"]);
        let fitted = fit(without.der(), &discovery()).expect("a report");
        assert!(fitted.for_name);
        assert_eq!(
            fitted.upgrades,
            [
                (one, tadoru_core::Upgrade::Opportunistic),
                (two, tadoru_core::Upgrade::None)
            ]
        );
    }

    /// A trusted certificate that holds 127.0.0.1 and no DNS name is accepted by the load, and its
    /// report says that it is not valid for `tls_server_name`. A client that found the server by
    /// its address checks the address alone (RFC 9462 section 4.2).
    #[test]
    fn a_certificate_of_the_address_alone_is_accepted() {
        let (certificate, key) = leaf_for(&["127.0.0.1"]);
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "a.crt", certificate.pem().as_bytes(), 0o644);
        let key = placed(dir.path(), "a.key", key.serialize_pem().as_bytes(), 0o600);
        let loaded = load(&files(&chain, &key)).expect("a certificate of an address loads");
        let fitted = fit(&loaded.leaf(), &discovery()).expect("a report");
        assert!(!fitted.for_name, "the certificate holds no name");
        assert_eq!(fitted.upgrades[0].1, tadoru_core::Upgrade::Verified);
    }

    /// Each candidate set says whether the local answer gives the name its address.
    #[test]
    fn each_candidate_says_whether_the_name_answers_it() {
        let one: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let two: std::net::IpAddr = "127.0.0.2".parse().unwrap();
        let report = tadoru_core::DiscoveryReport {
            candidates: vec![one, two],
            ..discovery()
        };
        let (leaf, _) = leaf_for(&["dns.home.arpa"]);
        let fitted = fit(leaf.der(), &report).expect("a report");
        assert_eq!(fitted.answered, [(one, true), (two, false)]);
    }

    /// An address with an encrypted listener and a matching certificate is still `none` where the
    /// answer names no set, such as where the local zones give the name no address.
    #[test]
    fn an_address_the_answer_does_not_name_is_none() {
        let one: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let report = tadoru_core::DiscoveryReport {
            local_answer: Vec::new(),
            sets: Vec::new(),
            ..discovery()
        };
        let (leaf, _) = leaf_for(&["dns.home.arpa", "127.0.0.1"]);
        let fitted = fit(leaf.der(), &report).expect("a report");
        assert_eq!(fitted.upgrades[0], (one, tadoru_core::Upgrade::None));
    }

    /// A set of DoH records alone, whose address the certificate does not hold, is `none`: the
    /// opportunistic profile covers DoT and DoQ. The same set reads `verified` where the
    /// certificate holds the address.
    #[test]
    fn a_doh_set_is_opportunistic_for_nobody() {
        let one: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let report = tadoru_core::DiscoveryReport {
            opportunistic: Vec::new(),
            ..discovery()
        };
        let (named, _) = leaf_for(&["dns.home.arpa"]);
        let fitted = fit(named.der(), &report).expect("a report");
        assert_eq!(fitted.upgrades[0], (one, tadoru_core::Upgrade::None));
        let (address, _) = leaf_for(&["dns.home.arpa", "127.0.0.1"]);
        let fitted = fit(address.der(), &report).expect("a report");
        assert_eq!(fitted.upgrades[0], (one, tadoru_core::Upgrade::Verified));
    }

    /// A report that names no host has no certificate part.
    #[test]
    fn no_name_gives_no_certificate_part() {
        let (leaf, _) = leaf_for(&["dns.home.arpa"]);
        assert!(fit(leaf.der(), &tadoru_core::DiscoveryReport::default()).is_none());
    }

    /// A `chmod` moves the stamp of a file, as a new content does, because a mode decides whether
    /// the file serves. The stamp of a file that does not stat is `None`.
    #[test]
    fn a_change_of_mode_moves_the_stamp() {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644);
        let key = placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);
        let named = files(&chain, &key);
        let before = Observed::of(&named);
        assert_eq!(before, Observed::of(&named), "nothing changed");
        // The time of a change counts in ticks of the file system, so the mode changes until the
        // raw time moves, within a bound.
        let raw = || {
            let metadata = std::fs::metadata(&key).unwrap();
            (
                (metadata.ctime(), metadata.ctime_nsec()),
                (metadata.mtime(), metadata.mtime_nsec()),
            )
        };
        let (changed, written) = raw();
        let moved = (0..500).any(|turn| {
            let mode = if turn % 2 == 0 { 0o640 } else { 0o600 };
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
            if raw().0 != changed {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            false
        });
        assert!(
            moved,
            "the file system did not move the ctime of a chmod in 5 seconds"
        );
        assert_eq!(raw().1, written, "a chmod moved the mtime");
        let after = Observed::of(&named);
        assert_eq!(after.certificate, before.certificate);
        assert_ne!(after.key, before.key, "a chmod left the stamp of the key");

        std::fs::remove_file(&key).unwrap();
        assert_eq!(Observed::of(&named).key, None);
    }

    /// The stamps of a read are those of the descriptors it opened. A link that moves once the key
    /// opened leaves the read with the old target, and the stamp says so, while the path now
    /// leads to the new one.
    #[test]
    fn a_read_notes_the_file_that_it_opened() {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644);
        let old = placed(dir.path(), "old.key", &fixture("p256.key"), 0o600);
        let new = placed(dir.path(), "new.key", &fixture("rsa-2048.key"), 0o600);
        let key = dir.path().join("key.pem");
        std::os::unix::fs::symlink(&old, &key).unwrap();
        let named = files(&chain, &key);
        let of_old = Observed::of(&named);

        let link = key.clone();
        let target = new.clone();
        let hook = on_open(move |setting| {
            if setting == "tls_private_key_file" {
                let moved = link.with_extension("moved");
                std::os::unix::fs::symlink(&target, &moved).unwrap();
                std::fs::rename(&moved, &link).unwrap();
            }
        });
        let seen = see(&named);
        drop(hook);

        let took = seen
            .loaded
            .expect("the read took the old key, which matches");
        let old_pair = load(&files(&chain, &old)).unwrap();
        assert_eq!(took.content, old_pair.content);
        assert_eq!(seen.observed, of_old);
        assert_ne!(Observed::of(&named), of_old, "the link did not move");
    }

    /// The password of every PKCS #12 fixture but `p256-empty.p12`.
    fn secret() -> Secret {
        Secret::new("secret")
    }

    /// Place a PKCS #12 fixture at 0600 and read it with `password`.
    fn opened_p12(name: &str, password: Password<'_>) -> Result<Loaded, Refusal> {
        let dir = tempfile::tempdir().unwrap();
        let path = placed(dir.path(), "cert.p12", &fixture(name), 0o600);
        see_pkcs12(&path, password).loaded
    }

    /// The DER of the first certificate of a PEM chain of `make.sh`: the leaf.
    fn leaf_of(chain: &str) -> CertificateDer<'static> {
        CertificateDer::pem_slice_iter(&fixture(chain))
            .next()
            .unwrap()
            .unwrap()
    }

    /// A PKCS #12 file serves its chain, the leaf first, and its key: with the key shrouded, in a
    /// clear key bag, and under the empty password where no password is set.
    /// Break: read a set password as the empty text.
    #[test]
    fn a_pkcs12_file_gives_its_chain_and_its_key() {
        let password = secret();
        for name in ["p256.p12", "p256-keybag.p12"] {
            let loaded = opened_p12(name, Password::Set(&password))
                .unwrap_or_else(|refused| panic!("{name}: {refused}"));
            assert_eq!(loaded.key.cert.len(), 2, "{name}: the leaf and the CA");
            assert_eq!(loaded.leaf(), leaf_of("p256.crt"), "{name}");
        }
        let empty = opened_p12("p256-empty.p12", Password::Unset).expect("the empty password");
        assert_eq!(empty.leaf(), leaf_of("p256.crt"));
        let days = empty
            .validity
            .expires
            .duration_since(std::time::SystemTime::now())
            .unwrap()
            .as_secs()
            / 86_400;
        assert!((3648..=3650).contains(&days), "{days} days");
    }

    /// The digest of a PKCS #12 file is over its bytes with a tag, so it differs from that of the
    /// PEM files of the same pair, and two passwords of one file cannot give two digests.
    /// Break: drop the tag.
    #[test]
    fn the_digest_of_a_pkcs12_file_is_its_own() {
        let password = secret();
        let loaded = opened_p12("p256.p12", Password::Set(&password)).unwrap();
        let expected: [u8; 32] = Sha256::new()
            .chain_update(b"pkcs12\0")
            .chain_update(fixture("p256.p12"))
            .finalize()
            .into();
        assert_eq!(loaded.content, expected);
        let pem = loaded_files("p256.crt", "p256.key");
        assert_ne!(loaded.content, pem.content);
    }

    /// Place a PEM pair of `make.sh` and load it.
    fn loaded_files(chain: &str, key: &str) -> Loaded {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", &fixture(chain), 0o644);
        let key = placed(dir.path(), "key.pem", &fixture(key), 0o600);
        load(&files(&chain, &key)).unwrap()
    }

    /// The judge of the PEM files judges the pair of a PKCS #12 file. RSA of 1024 bits is a kind
    /// ring refuses, before the floor (review PS-P-007). RSA of 2047 bits reaches the floor. A key
    /// that is not the key of the leaf names the place of the leaf in the file. In `mismatch.p12`
    /// the CA is certificate 1 and the leaf certificate 2, so the file order is not the order of
    /// the chain.
    /// Break: delete the floor (`bits < RSA_BITS`), or the check of `keys_match`, or hand the
    /// judge the chain in file order: the CA, whose key is the key of the file, then comes first.
    #[test]
    fn the_judge_refuses_a_pkcs12_pair_as_it_refuses_pem() {
        let password = secret();
        let judged = |name| match opened_p12(name, Password::Set(&password)) {
            Err(Refusal::Pkcs12Judged { leaf, judgment, .. }) => (leaf, judgment),
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(judged("rsa-1024.p12").1, Judgment::Unsupported);
        assert_eq!(judged("rsa-2047.p12").1, Judgment::ShortRsa { bits: 2047 });
        assert_eq!(judged("mismatch.p12"), (2, Judgment::Mismatch));
        let message = opened_p12("mismatch.p12", Password::Set(&password))
            .unwrap_err()
            .to_string();
        assert!(
            message.starts_with("node.toml: tls_pkcs12_file names "),
            "{message}"
        );
        assert!(
            message.ends_with(
                "cert.p12, whose key is not the key of its leaf, certificate 2 of the file"
            ),
            "{message}"
        );
    }

    /// An issuance of ACME goes through the same judge, so it now takes the floor of RSA too. The
    /// ACME account makes keys of P-256, which pass.
    /// Break: route `issued` around the judge.
    #[test]
    fn an_issued_pair_takes_the_floor_of_rsa() {
        let der = |name| match PrivateKeyDer::from_pem_slice(&fixture(name)).unwrap() {
            PrivateKeyDer::Pkcs8(key) => key.secret_pkcs8_der().to_vec(),
            other => panic!("{name} is not PKCS #8: {other:?}"),
        };
        let refused = issued(&fixture("rsa-2047.crt"), &der("rsa-2047.key")).unwrap_err();
        assert_eq!(
            refused,
            "the issued key is RSA of 2047 bits, and RSA must have at least 2048"
        );
        for (chain, key) in [("p256.crt", "p256.key"), ("rsa-2048.crt", "rsa-2048.key")] {
            let loaded = issued(&fixture(chain), &der(key))
                .unwrap_or_else(|refused| panic!("{chain}: {refused}"));
            assert_eq!(loaded.leaf(), leaf_of(chain), "{chain}");
        }
    }

    /// An unreadable password refuses before the file opens, so no empty password is tried in its
    /// place. A password that is not set is the empty one, which a file under `secret` refuses.
    /// Break: read an unreadable password as `Unset`.
    #[test]
    fn an_unreadable_password_opens_no_file() {
        let opens = std::rc::Rc::new(std::cell::Cell::new(0));
        let counted = std::rc::Rc::clone(&opens);
        let hook = on_open(move |_| counted.set(counted.get() + 1));
        let refused = opened_p12("p256.p12", Password::Unreadable(SecretFault::WrongMode));
        let opened_before = opens.get();
        let unset = opened_p12("p256.p12", Password::Unset);
        drop(hook);
        match refused {
            Err(Refusal::SecretUnreadable {
                fault: SecretFault::WrongMode,
                ..
            }) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(opened_before, 0, "an unreadable password opened the file");
        assert_eq!(opens.get(), 1);
        assert!(matches!(
            unset,
            Err(Refusal::Pkcs12Unopened {
                unopened: Unopened::Refused,
                ..
            })
        ));
        let message = opened_p12("p256.p12", Password::Unreadable(SecretFault::WrongMode))
            .unwrap_err()
            .to_string();
        assert!(
            message.contains("secrets/node/tls_pkcs12_password is unreadable"),
            "{message}"
        );
    }

    /// A refusal that the password causes ends with the way to set it, also at a start, when no
    /// API runs. A refusal of the file itself does not.
    /// Break: give the hint to every refusal of the reader, or to none.
    #[test]
    fn a_refusal_of_the_password_says_how_to_set_it() {
        let hint = "Set the password with tadoru secret set tls_pkcs12_password, which asks the \
                    server while it runs and writes the file with it stopped";
        let unset = opened_p12("p256.p12", Password::Unset)
            .unwrap_err()
            .to_string();
        assert!(unset.ends_with(hint), "{unset}");
        let unreadable = opened_p12("p256.p12", Password::Unreadable(SecretFault::WrongMode))
            .unwrap_err()
            .to_string();
        assert!(unreadable.ends_with(hint), "{unreadable}");
        let password = secret();
        let mismatch = opened_p12("mismatch.p12", Password::Set(&password))
            .unwrap_err()
            .to_string();
        assert!(!mismatch.contains("Set the password"), "{mismatch}");
        let dir = tempfile::tempdir().unwrap();
        let large = placed(dir.path(), "large.p12", &[0x30, 0x80, 0, 0], 0o600);
        let ber = see_pkcs12(&large, Password::Set(&password))
            .loaded
            .unwrap_err()
            .to_string();
        assert!(!ber.contains("Set the password"), "{ber}");
        // The MAC passes with `other`, and a safe is under `secret`: another password fails the MAC,
        // so the hint would send the operator the wrong way (review PS-A-007).
        let two = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/config/testdata/pkcs12/two-passwords.p12"
        ))
        .unwrap();
        let placed_two = placed(dir.path(), "two.p12", &two, 0o600);
        let other = Secret::new("other");
        let undecrypted = see_pkcs12(&placed_two, Password::Set(&other))
            .loaded
            .unwrap_err();
        assert!(
            matches!(
                undecrypted,
                Refusal::Pkcs12Unopened {
                    unopened: Unopened::Undecrypted,
                    ..
                }
            ),
            "{undecrypted}"
        );
        assert!(
            !undecrypted.to_string().contains("Set the password"),
            "{undecrypted}"
        );
    }

    /// No refusal and no `Debug` of a read holds a byte of the password.
    /// Break: put the password in the text of `Refusal::Pkcs12Unopened`.
    #[test]
    fn a_refusal_holds_no_password() {
        let marker = Secret::new("marker-zq7-password");
        let refused = opened_p12("p256.p12", Password::Set(&marker)).unwrap_err();
        assert!(matches!(
            refused,
            Refusal::Pkcs12Unopened {
                unopened: Unopened::Refused,
                ..
            }
        ));
        for text in [refused.to_string(), format!("{refused:?}")] {
            assert!(!text.contains("marker-zq7"), "{text}");
        }
        let seen = format!("{:?}", Password::Set(&marker));
        assert!(!seen.contains("marker-zq7"), "{seen}");
    }

    /// A PKCS #12 file holds the key, so it takes the checks of a key file, through its
    /// descriptor: a group can read it, other users cannot, and it is a regular file that does not
    /// block the open.
    /// Break: judge the file with `CERTIFICATE_MODE`, or open it without `NONBLOCK`: the open of
    /// the pipe then waits for a writer, and the test fails at its deadline of 30 seconds.
    #[test]
    fn a_pkcs12_file_takes_the_checks_of_a_key_file() {
        let password = secret();
        let with_mode = |mode| {
            let dir = tempfile::tempdir().unwrap();
            let path = placed(dir.path(), "cert.p12", &fixture("p256.p12"), mode);
            see_pkcs12(&path, Password::Set(&password)).loaded
        };
        let readable = with_mode(0o640).expect("a group can read the file");
        assert_eq!(readable.leaf(), leaf_of("p256.crt"));
        for (mode, forbidden) in [(0o604, 0o004), (0o620, 0o020)] {
            match with_mode(mode) {
                Err(Refusal::Mode {
                    setting: "tls_pkcs12_file",
                    forbidden: named,
                    ..
                }) => assert_eq!(named, forbidden),
                other => panic!("mode {mode:o}: {other:?}"),
            }
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            see_pkcs12(dir.path(), Password::Set(&password)).loaded,
            Err(Refusal::NotAFile {
                setting: "tls_pkcs12_file",
                ..
            })
        ));
        // A named pipe would block an open that waits for a writer. The read runs on a thread of
        // its own, so a read that blocks fails this test after 30 seconds rather than hangs it.
        let pipe = dir.path().join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .unwrap()
                .success()
        );
        let (done, read) = std::sync::mpsc::channel();
        let reading = pipe.clone();
        std::thread::spawn(move || {
            let password = secret();
            let refused = matches!(
                see_pkcs12(&reading, Password::Set(&password)).loaded,
                Err(Refusal::NotAFile {
                    setting: "tls_pkcs12_file",
                    ..
                })
            );
            let _ = done.send(refused);
        });
        let refused = read
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the read of a named pipe did not end in 30 seconds");
        assert!(refused, "a named pipe is not a file");
        assert!(matches!(
            see_pkcs12(&dir.path().join("missing.p12"), Password::Set(&password)).loaded,
            Err(Refusal::Unopened {
                setting: "tls_pkcs12_file",
                ..
            })
        ));
    }

    /// A file larger than `MAX_FILE` by its metadata is refused before any read of its bytes.
    /// Break: drop the check of the size of the metadata, and read into the buffer.
    #[test]
    fn a_pkcs12_file_past_the_bound_is_refused_by_its_size() {
        let password = secret();
        let dir = tempfile::tempdir().unwrap();
        let path = placed(dir.path(), "large.p12", &vec![0x30; MAX_FILE + 1], 0o600);
        take_wiped();
        assert!(matches!(
            see_pkcs12(&path, Password::Set(&password)).loaded,
            Err(Refusal::Pkcs12TooLarge { .. })
        ));
        assert!(
            take_wiped().is_empty(),
            "a buffer was made for a file past the bound"
        );
    }

    /// The stamp of a read is that of the descriptor that it opened. A link whose target moves
    /// once the file opened leaves the read with the old target, which serves, while the path now
    /// leads to a file that the judge refuses.
    /// Break: open the path again for the read, or stamp the path.
    #[test]
    fn a_pkcs12_read_takes_the_file_that_it_opened() {
        let password = secret();
        let dir = tempfile::tempdir().unwrap();
        let old = placed(dir.path(), "old.p12", &fixture("p256.p12"), 0o600);
        let new = placed(dir.path(), "new.p12", &fixture("rsa-2047.p12"), 0o600);
        let path = dir.path().join("cert.p12");
        std::os::unix::fs::symlink(&old, &path).unwrap();
        let of_old = Stamp::of(&std::fs::metadata(&old).unwrap());

        let link = path.clone();
        let hook = on_open(move |setting| {
            if setting == "tls_pkcs12_file" {
                let moved = link.with_extension("moved");
                std::os::unix::fs::symlink(&new, &moved).unwrap();
                std::fs::rename(&moved, &link).unwrap();
            }
        });
        let seen = see_pkcs12(&path, Password::Set(&password));
        drop(hook);

        let took = seen
            .loaded
            .expect("the read took the old file, which serves");
        assert_eq!(took.leaf(), leaf_of("p256.crt"));
        assert_eq!(seen.observed.certificate, Some(of_old));
        assert_eq!(seen.observed.key, None);
        assert!(see_pkcs12(&path, Password::Set(&password)).loaded.is_err());
    }

    /// A source that gives `left` bytes of `0x42`, one at each read, after one read that is
    /// interrupted, unless `interrupted` says it came already.
    struct Trickle {
        left: usize,
        interrupted: bool,
    }

    impl Read for Trickle {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            match (self.left, into.first_mut()) {
                (0, _) | (_, None) => Ok(0),
                (_, Some(first)) => {
                    *first = 0x42;
                    self.left -= 1;
                    Ok(1)
                }
            }
        }
    }

    /// The buffer has its full size, `MAX_FILE` + 1 bytes, before the first read, and the same
    /// allocation after it, through short and interrupted reads (review PK12-P-001). A file of
    /// `MAX_FILE` bytes reads whole. One byte more, or a source that never ends, fills the buffer
    /// and reads as too large.
    /// Break: read with `read_to_end` into a `Vec`, or stop at an interrupted read.
    #[test]
    fn the_buffer_has_its_full_size_and_never_grows() {
        let mut buffer = FileBuffer::new();
        assert_eq!(buffer.bytes.len(), MAX_FILE + 1);
        let before = buffer.bytes.as_ptr();
        buffer
            .fill(Trickle {
                left: 300,
                interrupted: false,
            })
            .unwrap();
        assert_eq!(buffer.bytes.as_ptr(), before);
        assert_eq!(buffer.bytes.len(), MAX_FILE + 1);
        assert_eq!(buffer.content().map(<[u8]>::len), Some(300));

        let mut whole = FileBuffer::new();
        whole.fill(&vec![7; MAX_FILE][..]).unwrap();
        assert_eq!(whole.content().map(<[u8]>::len), Some(MAX_FILE));

        let mut over = FileBuffer::new();
        let before = over.bytes.as_ptr();
        over.fill(&vec![7; MAX_FILE + 1][..]).unwrap();
        assert_eq!(over.content(), None);

        let mut endless = FileBuffer::new();
        endless.fill(std::io::repeat(7)).unwrap();
        assert_eq!(endless.content(), None);
        assert_eq!(over.bytes.as_ptr(), before);
    }

    /// The buffer is wiped when it drops, whole, on each path that holds a clear key: a file whose
    /// key the judge refuses, and a read that fails after the bytes of a key came in.
    /// Break: drop the `zeroize` of the drop.
    #[test]
    fn the_buffer_is_wiped_whole_with_a_clear_key_in_it() {
        let password = secret();
        let file = fixture("mismatch-keybag.p12");
        let key = match PrivateKeyDer::from_pem_slice(&fixture("ca.key")).unwrap() {
            PrivateKeyDer::Pkcs8(key) => key.secret_pkcs8_der().to_vec(),
            other => panic!("ca.key is not PKCS #8: {other:?}"),
        };
        let at = file
            .windows(key.len())
            .position(|window| window == key.as_slice())
            .expect("the file holds the key in the clear");

        take_wiped();
        assert!(matches!(
            opened_p12("mismatch-keybag.p12", Password::Set(&password)),
            Err(Refusal::Pkcs12Judged {
                judgment: Judgment::Mismatch,
                ..
            })
        ));
        assert_eq!(take_wiped(), [(MAX_FILE + 1, true)]);

        /// The bytes of a file up to the end of its key, then an error.
        struct Broken<'a>(&'a [u8]);
        impl Read for Broken<'_> {
            fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Err(std::io::Error::other("the disk went away"));
                }
                let count = self.0.len().min(into.len());
                into[..count].copy_from_slice(&self.0[..count]);
                self.0 = &self.0[count..];
                Ok(count)
            }
        }
        let mut buffer = FileBuffer::new();
        assert!(buffer.fill(Broken(&file[..at + key.len()])).is_err());
        assert!(
            buffer.bytes[at..at + key.len()] == key[..],
            "the key came in"
        );
        drop(buffer);
        assert_eq!(take_wiped(), [(MAX_FILE + 1, true)]);
    }
}
