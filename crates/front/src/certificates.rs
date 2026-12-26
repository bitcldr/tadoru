//! The certificate of the TLS listeners, read from the two PEM files that `node.toml` names,
//! or from its PKCS #12 file.
//!
//! This module reads files and judges them. It builds no TLS configuration and opens no
//! socket, because `server` does both and reads no file. One judge, `judge`, checks the chain
//! and the key of every source: the PEM files, an issuance of ACME and a PKCS #12 file. So rustls
//! and that judge stay the only code that judges a certificate.
//!
//! **The copies of a PKCS #12 key.** The reader of `cert_files::pkcs12` decodes in place, so a
//! clear key bag sits in the buffer that the file is read into. That buffer has its full size,
//! `MAX_FILE` + 1 bytes, before the first read, so it never grows into a new allocation and leaves
//! the old one unwiped, and it is wiped when it drops. The key that the reader hands out is in a
//! buffer of its own that is wiped, and rustls takes it as a borrow. These are not wiped: the key
//! pair that ring builds and signs with, the key pair that `rsa_bits` parses and drops, and the
//! scratch of ring and of the ciphers. The PEM key is read into a plain `Vec`, as before.

use std::fs::File;
use std::io::Read;
use std::os::fd::AsFd as _;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use cert_files::pkcs12::{LeftOut, MAX_FILE, Unopened};
use rustix::fs::{Mode, OFlags};
use rustls::SignatureAlgorithm;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use settings::TlsFiles;
use sha2::{Digest, Sha256};
use tadoru_core::{NodeSecret, Secret, SecretFault};

use crate::secrets::{Book, Held, Opens, Staging};
use tadoru_core::CommandId;
use zeroize::Zeroize;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::certificates";

/// The largest file this module reads. A chain of four certificates is under 8 KiB, so a
/// larger file is not a certificate somebody meant.
const LARGEST: u64 = 1 << 20;

/// How many times a read opens a key that another file replaces during the look at its access
/// control list.
const OPENS: usize = 7;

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
/// is the way at a start and at a reload alike.
const PASSWORD_HINT: &str = ". Set the password with tadoru secret set tls_pkcs12_password, which \
                             asks the server while it runs and writes the file with it stopped";

/// The hint of [`PASSWORD_HINT`] for a refusal of the MAC, which another password can fix.
/// Nothing for the other refusals: where the MAC matched and a safe did not decrypt, the file holds
/// a second password, and another password fails the MAC.
fn password_hint(unopened: &Unopened) -> &'static str {
    match unopened {
        Unopened::Refused => PASSWORD_HINT,
        _ => "",
    }
}

/// What the digest of a PKCS #12 file starts with, so it never equals the digest of PEM files.
const PKCS12_TAG: &[u8] = b"pkcs12\0";

/// Why the files of a source cannot serve: the two PEM files, or the PKCS #12 file and its
/// password. Each variant is one refusal, and each message names the setting and the file, because
/// the operator edits one of them.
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
    /// An access control list of macOS opens a key in the state root, or its volume ignores owners.
    #[error("node.toml: {setting} names a key in the state root. {error}")]
    AccessList {
        setting: &'static str,
        error: state::StoreError,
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
        /// The words of [`pem_fault`], and never those of the parser.
        reason: &'static str,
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
        "node.toml: tls_certificate_file names {}, whose certificate {place} {NOT_X509}",
        path.display()
    )]
    NotACertificate {
        path: PathBuf,
        /// The place of the section among the certificates of the file, from 1.
        place: usize,
    },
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
        /// The place of the leaf among the certificates of the file, from 1. The place in
        /// [`Judgment::NotACertificate`] counts the same way here, not along the chain.
        leaf: usize,
        judgment: Judgment,
    },
    #[error(
        "node.toml: tls_pkcs12_file names {}, and the password of the PKCS #12 file of the last \
         change is not durable yet. Try again in a minute",
        path.display()
    )]
    Pkcs12NotDurable { path: PathBuf },
    #[error(
        "node.toml: tls_pkcs12_file names {}, which is no longer the file whose password was \
         tried. Nothing changed. Send the change again",
        path.display()
    )]
    Pkcs12Moved { path: PathBuf },
}

impl Refusal {
    /// The setting of `node.toml` that names the file of the refusal. A key that does not serve
    /// names the key file, and a key that is not the key of the leaf names the certificate file,
    /// whose first certificate must be the leaf.
    pub(crate) fn setting(&self) -> &'static str {
        match self {
            Self::Unopened { setting, .. }
            | Self::NotAFile { setting, .. }
            | Self::Owner { setting, .. }
            | Self::Mode { setting, .. }
            | Self::AccessList { setting, .. }
            | Self::TooLarge { setting, .. }
            | Self::NotPem { setting, .. } => setting,
            Self::NoCertificate { .. }
            | Self::BadLeaf { .. }
            | Self::NotACertificate { .. }
            | Self::Mismatch { .. } => "tls_certificate_file",
            Self::NoKey { .. }
            | Self::ManyKeys { .. }
            | Self::Unsupported { .. }
            | Self::ShortRsa { .. } => "tls_private_key_file",
            Self::Pkcs12TooLarge { .. }
            | Self::SecretUnreadable { .. }
            | Self::Pkcs12Unopened { .. }
            | Self::Pkcs12Judged { .. }
            | Self::Pkcs12NotDurable { .. }
            | Self::Pkcs12Moved { .. } => PKCS12_SETTING,
        }
    }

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
    /// The certificate at this place of the chain, from 1, is not one.
    NotACertificate { place: usize },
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
            Self::NotACertificate { place } => format!("whose certificate {place} {NOT_X509}"),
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
    pub(crate) fn of(node: &'a settings::Node) -> Option<Self> {
        match node.certificate_source()? {
            settings::CertificateSource::Files(files) => Some(Self::Pem(files)),
            settings::CertificateSource::Pkcs12(file) => Some(Self::Pkcs12(file)),
            settings::CertificateSource::Acme(_) | settings::CertificateSource::SelfSigned => None,
        }
    }

    /// Whether this is a PKCS #12 file, whose read takes the gate of one read at a time.
    pub(crate) fn is_pkcs12(self) -> bool {
        matches!(self, Self::Pkcs12(_))
    }

    /// The setting of the file that the health report names: `tls_certificate_file`, or
    /// `tls_pkcs12_file`.
    pub(crate) fn setting(self) -> &'static str {
        match self {
            Self::Pem(_) => "tls_certificate_file",
            Self::Pkcs12(_) => PKCS12_SETTING,
        }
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
pub struct Loaded {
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
        tracing::info!(target: TARGET, file = %file.display(), %note, "a certificate of the PKCS #12 file does not serve");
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
/// changed: the device, the inode, the size, and the time of the last change.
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

    /// The device and the inode of the file that the stamp names.
    pub(crate) fn identity(&self) -> (u64, u64) {
        (self.device, self.inode)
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
    /// The device and the inode of the certificate file that the read opened.
    pub(crate) fn certificate_identity(&self) -> FileJudged {
        self.certificate.map(|stamp| stamp.identity())
    }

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
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn load(files: &TlsFiles) -> Result<Loaded, Refusal> {
    see(files, None).loaded
}

/// Read both files, build the key that a handshake signs with, and note the metadata of each
/// descriptor that the read opened. A key in the state root `state_root` is judged by its access
/// control list too, on macOS, where the caller gives one.
pub(crate) fn see(files: &TlsFiles, state_root: Option<&Path>) -> Seen {
    let mut observed = Observed::default();
    let loaded = load_noting(files, state_root, &mut observed);
    Seen {
        observed,
        loaded,
        password_generation: None,
        attempt: 0,
    }
}

/// Read the files of `source` and build the key that a handshake signs with. A PKCS #12 file takes
/// the passwords that [`tries_for`] gives for `command`, the command whose save or recovery reads,
/// and the read notes the generation of `tls_pkcs12_password`. The caller holds `book` to the end
/// of the read, so each password is borrowed and not copied. The PEM key is judged in `state_root` as
/// [`see`] does. A PKCS #12 file is not, because one opens on Linux alone.
pub(crate) fn see_source(
    source: Source<'_>,
    book: &Book,
    command: Option<&CommandId>,
    state_root: Option<&Path>,
) -> Seen {
    match source {
        Source::Pem(files) => see(files, state_root),
        Source::Pkcs12(file) => {
            let entry = book.entry(NodeSecret::TlsPkcs12Password);
            let mut seen = match tries_for(book, file, command) {
                Tries::One(password) => see_pkcs12(file, password),
                Tries::Pinned(_, pinned) if identity_at(file) != Some(pinned.identity) => Seen {
                    observed: Observed::default(),
                    loaded: Err(Refusal::Pkcs12Moved {
                        path: file.to_owned(),
                    }),
                    password_generation: None,
                    attempt: 0,
                },
                Tries::Pinned(stage, pinned) => {
                    let mut observed = Observed::default();
                    let loaded =
                        see_pinned(pinned, Password::Set(stage), &mut observed.certificate);
                    Seen {
                        observed,
                        loaded,
                        password_generation: None,
                        attempt: 0,
                    }
                }
                Tries::StageThen(stage, then) => {
                    let mut observed = Observed::default();
                    let loaded = load_pkcs12_any(
                        file,
                        &[Password::Set(stage), then],
                        &mut observed.certificate,
                    );
                    Seen {
                        observed,
                        loaded,
                        password_generation: None,
                        attempt: 0,
                    }
                }
                Tries::NotDurable => Seen {
                    observed: Observed::default(),
                    loaded: Err(Refusal::Pkcs12NotDurable {
                        path: file.to_owned(),
                    }),
                    password_generation: None,
                    attempt: 0,
                },
            };
            seen.password_generation = Some(entry.generation);
            seen
        }
    }
}

/// Which passwords a read of the PKCS #12 file `path` tries, by the stage of the book.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Tries<'a> {
    One(Password<'a>),
    /// The staged password alone, on the descriptor of the file that its try judged. A path whose
    /// file is no longer that one, by its device and inode, is refused, and no read opens it.
    Pinned(&'a Secret, &'a Pinned),
    /// The staged password, then this one, on one read of the file.
    StageThen(&'a Secret, Password<'a>),
    /// A promote is not durable yet, and this read is of another file: refused.
    NotDurable,
}

/// The passwords of a read of `path` in the save or the recovery of `command`, where one runs:
///
/// - the save and the recovery of the command of a stage try the stage alone
/// - once that command is in force, a read of its file tries the stage, then the password in place
/// - while a promote is not durable, a read of another file is refused
/// - every other read tries the password in place alone.
///
/// So the revision of a pair is proven to open with the new password, a revision of another
/// writer that names the new file before the end is refused, and no revision of another file
/// commits on a password that a power cut can still take back.
pub(crate) fn tries_for<'a>(book: &'a Book, path: &Path, command: Option<&CommandId>) -> Tries<'a> {
    let in_place = Password::of(&book.entry(NodeSecret::TlsPkcs12Password).held);
    match &book.staging {
        Staging::Promoting { path: staged, .. } if staged != path => Tries::NotDurable,
        Staging::Staged(stage) if command == Some(&stage.record.command) => {
            match stage.pinned.as_deref() {
                Some(pinned) => Tries::Pinned(&stage.value, pinned),
                None => Tries::One(Password::Set(&stage.value)),
            }
        }
        Staging::Staged(stage) if stage.activated_at.is_some() && stage.record.path == path => {
            Tries::StageThen(&stage.value, in_place)
        }
        _ => Tries::One(in_place),
    }
}

/// A PKCS #12 file that a change names, opened once with no wait and judged a regular file, before
/// any lock. The try, the save of the change and its end read this descriptor, so no read of the
/// live change opens the path again under the locks.
#[derive(Debug)]
pub(crate) struct Pinned {
    file: File,
    path: PathBuf,
    /// The device and the inode of the descriptor.
    pub(crate) identity: (u64, u64),
}

/// Open the PKCS #12 file at `path` with no wait for a writer, and refuse it where it is not a
/// regular file: a pipe, a socket, a device or a directory. The open follows links, as every read
/// of the file does.
pub(crate) fn pkcs12_kind(path: &Path) -> Result<Pinned, Refusal> {
    let mut stamp = None;
    let (file, metadata) = Named::new(PKCS12_SETTING, path).opened(&mut stamp)?;
    Ok(Pinned {
        file,
        path: path.to_owned(),
        identity: (metadata.dev(), metadata.ino()),
    })
}

impl Pinned {
    /// Sync the file, then each directory of its path from the one that holds it up to the root,
    /// so a power cut after the change keeps the bytes that its try judged at the path that its
    /// revision names, new directories of the path included. A file that does not sync fails the
    /// change. A directory that does not open or sync, as one of mode 0710 that the server can
    /// pass and not read, is skipped, and the answer names it with its error, for a warning: the
    /// operator keeps that entry durable. Where the path is a link, its directories are synced,
    /// and not those of the file it names.
    pub(crate) fn make_durable(&self) -> std::io::Result<Vec<(PathBuf, std::io::Error)>> {
        self.file.sync_all()?;
        #[cfg(test)]
        tests::synced(&self.path);
        let mut skipped = Vec::new();
        for directory in self.path.ancestors().skip(1) {
            if directory.as_os_str().is_empty() {
                continue;
            }
            let synced = rustix::fs::open(
                directory,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(std::io::Error::from)
            .and_then(|opened| File::from(opened).sync_all());
            match synced {
                Ok(()) => {
                    #[cfg(test)]
                    tests::synced(directory);
                }
                Err(error) => skipped.push((directory.to_owned(), error)),
            }
        }
        Ok(skipped)
    }
}

/// Whether an open of a file follows a link at its last name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Follow {
    Links,
    NoLink,
}

/// Why [`regular_open`] gave no file.
#[derive(Debug)]
pub enum Unregular {
    /// The path names something that is not a regular file, with its metadata.
    Kind(Box<std::fs::Metadata>),
    Io(std::io::Error),
    /// The read needs the pinned reopen, which is not available here.
    Unpinned,
}

/// Whether [`regular_open`] may fall back to an open by the path where the pinned reopen through
/// `/proc/self/fd` is not available.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pinning {
    /// The read of a PKCS #12 file: with no pinned reopen, the file is not opened.
    Required,
    /// The read of a PEM file, as before the pinned reopen.
    ByPathToo,
}

/// The words of a PKCS #12 file that is not opened, because no pinned reopen is available.
pub const UNPINNED: &str = "the file is not opened, because a PKCS #12 file is read only through \
                            /proc/self/fd of a handle that does no I/O: the PKCS #12 file needs \
                            Linux with /proc mounted";

/// Open the regular file at `path` for reading, with no I/O on anything else at the path. On
/// Linux the path is opened once with `O_PATH`, which does no I/O on the object it names, and
/// that handle is judged by `fstat`: a device, whose driver can block in an open, a FIFO, a socket
/// or a directory is refused there. Then the same object is opened for reading through
/// `/proc/self/fd` of the handle, with `O_NONBLOCK` and `O_NOCTTY`, so a swap of the path between
/// the two steps reaches nothing, and the descriptor is judged again. Where `/proc` is not
/// mounted, and on other systems, a read with [`Pinning::Required`] is refused with
/// [`Unregular::Unpinned`]. With [`Pinning::ByPathToo`] the path is judged by its metadata and
/// then opened, and the descriptor must be the file that was judged.
pub fn regular_open(
    path: &Path,
    follow: Follow,
    pinning: Pinning,
) -> Result<(File, std::fs::Metadata), Unregular> {
    let nofollow = match follow {
        Follow::Links => OFlags::empty(),
        Follow::NoLink => OFlags::NOFOLLOW,
    };
    let reading = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC | nofollow;
    let judged = |file: &File| file.metadata().map_err(Unregular::Io);
    let fallback = |path: &Path| match pinning {
        Pinning::Required => Err(Unregular::Unpinned),
        Pinning::ByPathToo => by_path(path, reading),
    };
    #[cfg(target_os = "linux")]
    let opened = {
        use std::os::fd::AsRawFd as _;
        let handle = rustix::fs::open(
            path,
            OFlags::PATH | OFlags::CLOEXEC | nofollow,
            Mode::empty(),
        )
        .map_err(|errno| Unregular::Io(errno.into()))?;
        let handle = File::from(handle);
        let found = judged(&handle)?;
        if !found.is_file() {
            return Err(Unregular::Kind(Box::new(found)));
        }
        #[cfg(test)]
        tests::handled(path);
        let through = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
        #[cfg(test)]
        let through = tests::proc_of(through);
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        match rustix::fs::open(&through, flags, Mode::empty()) {
            Ok(descriptor) => (File::from(descriptor), found),
            Err(rustix::io::Errno::NOENT) => fallback(path)?,
            Err(errno) => return Err(Unregular::Io(errno.into())),
        }
    };
    #[cfg(not(target_os = "linux"))]
    let opened = fallback(path)?;
    let (file, found) = opened;
    let metadata = judged(&file)?;
    if !metadata.is_file() || (metadata.dev(), metadata.ino()) != (found.dev(), found.ino()) {
        return Err(Unregular::Kind(Box::new(metadata)));
    }
    Ok((file, metadata))
}

/// [`regular_open`] by the path: judged by its metadata, then opened with `flags`.
fn by_path(path: &Path, flags: OFlags) -> Result<(File, std::fs::Metadata), Unregular> {
    let found = match flags.contains(OFlags::NOFOLLOW) {
        true => std::fs::symlink_metadata(path),
        false => std::fs::metadata(path),
    }
    .map_err(Unregular::Io)?;
    if !found.is_file() {
        return Err(Unregular::Kind(Box::new(found)));
    }
    let descriptor = rustix::fs::open(path, flags, Mode::empty())
        .map_err(|errno| Unregular::Io(errno.into()))?;
    Ok((File::from(descriptor), found))
}

/// The device and the inode of the file at `path` by its metadata alone, links followed, with no
/// open. `None` where it does not stat.
pub(crate) fn identity_at(path: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

/// Read the pinned file from its start with `password`, with every check of a read of a PKCS #12
/// file, and build its key. `stamp` takes the metadata of the descriptor.
pub(crate) fn see_pinned(
    pinned: &Pinned,
    password: Password<'_>,
    stamp: &mut Option<Stamp>,
) -> Result<Loaded, Refusal> {
    let path = pinned.path.as_path();
    let secret = resolved(path, password)?;
    let buffer = pinned_read(pinned, stamp)?;
    let bytes = buffer.content().ok_or_else(|| Refusal::Pkcs12TooLarge {
        path: path.to_owned(),
    })?;
    let empty = Secret::new(String::new());
    pkcs12_built(path, bytes, secret.unwrap_or(&empty))
}

/// The bytes of the pinned file from its start, with the checks of the descriptor of a read of a
/// PKCS #12 file.
fn pinned_read(pinned: &Pinned, stamp: &mut Option<Stamp>) -> Result<FileBuffer, Refusal> {
    use std::io::Seek as _;
    let path = pinned.path.as_path();
    let named = Named::new(PKCS12_SETTING, path);
    let mut file = &pinned.file;
    file.rewind().map_err(|error| named.unopened(error))?;
    let metadata = file.metadata().map_err(|error| named.unopened(error))?;
    *stamp = Some(Stamp::of(&metadata));
    let service = rustix::process::geteuid().as_raw();
    named.permit(metadata.uid(), metadata.mode(), KEY_MODE, service)?;
    if metadata.size() > MAX_FILE as u64 {
        return Err(Refusal::Pkcs12TooLarge {
            path: path.to_owned(),
        });
    }
    let mut buffer = FileBuffer::new();
    buffer.fill(file).map_err(|error| named.unopened(error))?;
    Ok(buffer)
}

/// The device and the inode of the file that a read judged, which an act on its answer checks
/// that the path still names.
pub(crate) type FileJudged = Option<(u64, u64)>;

/// [`pkcs12_opens`] on the pinned file of a live change, read from its descriptor.
pub(crate) fn pinned_opens(
    pinned: &Pinned,
    first: &Secret,
    then: Password<'_>,
) -> (Opens, FileJudged) {
    let mut stamp = None;
    let opens = match pinned_read(pinned, &mut stamp) {
        Ok(buffer) => opens_of(&pinned.path, &buffer, first, then),
        Err(_) => Opens::Neither,
    };
    (opens, stamp.map(|stamp| stamp.identity()))
}

/// Which of the two passwords opens the PKCS #12 file at `path`, and serves from it: `first`,
/// then `then`, on one read of the file, with the device and the inode of the file that it read.
pub(crate) fn pkcs12_opens(path: &Path, first: &Secret, then: Password<'_>) -> (Opens, FileJudged) {
    let mut stamp = None;
    let opens = match pkcs12_read(path, None, &mut stamp) {
        Ok(buffer) => opens_of(path, &buffer, first, then),
        Err(_) => Opens::Neither,
    };
    (opens, stamp.map(|stamp| stamp.identity()))
}

/// Whether the path still names the file that a read judged, right before an act on what the
/// read found deletes or replaces a password. A read that judged no file proves nothing.
pub(crate) fn still_judged(path: &Path, judged: FileJudged) -> bool {
    judged.is_some() && identity_at(path) == judged
}

/// Which of `first`, then `then`, opens the bytes of `buffer`, read from the PKCS #12 file at
/// `path`.
fn opens_of(path: &Path, buffer: &FileBuffer, first: &Secret, then: Password<'_>) -> Opens {
    let Some(bytes) = buffer.content() else {
        return Opens::Neither;
    };
    if pkcs12_built(path, bytes, first).is_ok() {
        return Opens::Stage;
    }
    match resolved(path, then) {
        Ok(Some(secret)) if pkcs12_built(path, bytes, secret).is_ok() => Opens::InPlace,
        Ok(None) if pkcs12_built(path, bytes, &Secret::new(String::new())).is_ok() => {
            Opens::InPlace
        }
        _ => Opens::Neither,
    }
}

/// Read both files and build the key, with the stamp of each file that opened in `observed`.
///
/// The files are checked in the order of their refusals: that each opens, its owner and its
/// mode, then its content. So a key that other users can read is refused before its bytes
/// are parsed.
fn load_noting(
    files: &TlsFiles,
    state_root: Option<&Path>,
    observed: &mut Observed,
) -> Result<Loaded, Refusal> {
    let service = rustix::process::geteuid().as_raw();
    let certificate = Named::new("tls_certificate_file", files.certificate());
    let key = Named {
        state_root,
        ..Named::new("tls_private_key_file", files.private_key())
    };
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
        Judgment::NotACertificate { place } => Refusal::NotACertificate {
            path: certificate.path.to_owned(),
            place,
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
/// it takes the lock of the slots, and writes no file before the check of the source generation.
///
/// The `acme` store already checked that the leaf is for this key and for the names of the order.
/// The judge of every source checks the pair here too, so a pair that cannot sign never serves.
///
/// The words of a refusal name the kind of the fault alone, in fixed words. The words of a parser
/// can repeat bytes of the file, such as a whole line or a label, and these words reach the state,
/// the log and the answers of the API.
pub(crate) fn issued(chain_text: &[u8], key_der: &[u8]) -> Result<Loaded, String> {
    let chain = CertificateDer::pem_slice_iter(chain_text)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("the issued chain is not PEM: {}", pem_fault(&error)))?;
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
        Judgment::BadLeaf { .. } => String::from(LEAF_UNPARSED),
        Judgment::NotACertificate { place } => {
            format!("certificate {place} of the issued chain {NOT_X509}")
        }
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

/// The fixed words of a leaf whose DER does not parse as a certificate, with no word of the parser.
pub(crate) const LEAF_UNPARSED: &str = "the leaf does not parse as a certificate";

/// The fixed words of a leaf that holds a certificate whose fields do not read, with no word of the
/// parser.
const LEAF_FIELDS: &str = "a field of it does not read";

/// The end of a refusal of a certificate of the chain that is not one, with no word of the parser.
const NOT_X509: &str = "does not read as an X.509 certificate. The server sends each certificate of \
                        the chain to every client, so nothing else can be there";

/// The kind of a fault of the PEM parser, in fixed words: no part of the error, whose words can
/// hold a line or a label of the file. A line can be the body of a private key, and a refusal of the
/// files goes to the log, the health report and the answers of the API.
pub fn pem_fault(error: &rustls::pki_types::pem::Error) -> &'static str {
    use rustls::pki_types::pem::Error;
    match error {
        Error::MissingSectionEnd { .. } => "a section has no END line",
        Error::IllegalSectionStart { .. } => {
            "a BEGIN line is not five dashes, a label and five dashes"
        }
        Error::Base64Decode(_) => "a section is not base64",
        _ => "it does not read as PEM",
    }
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
/// `cert_files::pkcs12` opens them, and [`judge`] judges the chain and the key.
fn load_pkcs12(
    path: &Path,
    password: Password<'_>,
    stamp: &mut Option<Stamp>,
) -> Result<Loaded, Refusal> {
    load_pkcs12_any(path, &[password], stamp)
}

/// A password of a read, or `None` for the empty one where none is set, or the refusal of an
/// unreadable one.
fn resolved<'a>(path: &Path, password: Password<'a>) -> Result<Option<&'a Secret>, Refusal> {
    match password {
        Password::Set(secret) => Ok(Some(secret)),
        Password::Unset => Ok(None),
        Password::Unreadable(fault) => Err(Refusal::SecretUnreadable {
            path: path.to_owned(),
            fault,
        }),
    }
}

/// [`load_pkcs12`] with each of `passwords` in turn, on one read of the file: the key of the first
/// that opens it. A refusal that no password can cause ends the tries, and the last refusal is
/// the answer. An unreadable first password refuses before the file opens.
fn load_pkcs12_any(
    path: &Path,
    passwords: &[Password<'_>],
    stamp: &mut Option<Stamp>,
) -> Result<Loaded, Refusal> {
    let first = passwords.first().copied().unwrap_or(Password::Unset);
    resolved(path, first)?;
    #[cfg(test)]
    let _probe = tests::reading(path);
    let buffer = pkcs12_read(path, None, stamp)?;
    let bytes = buffer.content().ok_or_else(|| Refusal::Pkcs12TooLarge {
        path: path.to_owned(),
    })?;
    let empty = Secret::new(String::new());
    let mut last = None;
    for password in passwords {
        let built = match resolved(path, *password) {
            Ok(secret) => pkcs12_built(path, bytes, secret.unwrap_or(&empty)),
            Err(refused) => Err(refused),
        };
        match built {
            Ok(loaded) => return Ok(loaded),
            Err(refused) if refused.by_password() || refused_secret(&refused) => {
                last = Some(refused);
            }
            Err(refused) => return Err(refused),
        }
    }
    Err(last.unwrap_or(Refusal::SecretUnreadable {
        path: path.to_owned(),
        fault: SecretFault::Unread,
    }))
}

fn refused_secret(refused: &Refusal) -> bool {
    matches!(refused, Refusal::SecretUnreadable { .. })
}

/// Open the bytes of the PKCS #12 file at `path` with `password`, and build and judge its key.
fn pkcs12_built(path: &Path, bytes: &[u8], password: &Secret) -> Result<Loaded, Refusal> {
    let password = cert_files::Password::new(password.expose());
    let opened =
        cert_files::pkcs12::open(bytes, &password).map_err(|unopened| Refusal::Pkcs12Unopened {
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
    // function. ring builds its own key pair from it.
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(opened.key()));
    let Judged {
        key: certified,
        validity,
    } = judge(chain, &key).map_err(|judgment| Refusal::Pkcs12Judged {
        path: path.to_owned(),
        leaf,
        judgment: match judgment {
            // The chain has an order of its own, and the operator counts along the file.
            Judgment::NotACertificate { place } => Judgment::NotACertificate {
                place: place
                    .checked_sub(1)
                    .and_then(|index| opened.places().get(index))
                    .copied()
                    .unwrap_or(place),
            },
            other => other,
        },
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

/// Open the PKCS #12 file at `path`, judge its descriptor as a key file, and read it into a
/// [`FileBuffer`], whose content is `None` where the file is too large. With `placed`, the owner
/// and the mode judged are those that a restore gives the file, the user that runs it and that
/// mode, not those that the file has now. `stamp` takes the metadata of the descriptor once the
/// file opens.
fn pkcs12_read(
    path: &Path,
    placed: Option<u32>,
    stamp: &mut Option<Stamp>,
) -> Result<FileBuffer, Refusal> {
    let named = Named::new(PKCS12_SETTING, path);
    let service = rustix::process::geteuid().as_raw();
    let (file, metadata) = named.opened(stamp)?;
    let (owner, mode) = placed.map_or((metadata.uid(), metadata.mode()), |mode| (service, mode));
    named.permit(owner, mode, KEY_MODE, service)?;
    if metadata.size() > MAX_FILE as u64 {
        return Err(Refusal::Pkcs12TooLarge {
            path: path.to_owned(),
        });
    }
    let mut buffer = FileBuffer::new();
    buffer.fill(&file).map_err(|error| named.unopened(error))?;
    Ok(buffer)
}

/// The buffer that a PKCS #12 file is read into: `MAX_FILE` + 1 bytes, allocated and zeroed before
/// the first read, and wiped when it drops.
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
/// 5. Each certificate of the chain is one. A handshake sends the whole chain, and rustls reads the
///    leaf alone, so a private key under the label of a certificate would go to every client. The
///    store of ACME asks the same rule.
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
    if let Some(index) = certified
        .cert
        .iter()
        .position(|der| !acme::der::is_certificate(der))
    {
        return Err(Judgment::NotACertificate { place: index + 1 });
    }
    Ok(Judged {
        key: certified,
        validity,
    })
}

/// When the leaf starts and expires, its `notBefore` and `notAfter`, read by `x509-parser`.
/// The server parses no DER itself. An expired leaf is not refused: rustls serves it and
/// the client refuses it, and the health report names it.
fn validity(certified: &CertifiedKey) -> Result<tadoru_core::Validity, String> {
    let leaf = certified
        .cert
        .first()
        .ok_or_else(|| String::from("the chain holds no certificate"))?;
    let (_, parsed) =
        x509_parser::parse_x509_certificate(leaf).map_err(|_| String::from(LEAF_FIELDS))?;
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
    /// The state root, for a key whose access control list is judged where it is in there.
    state_root: Option<&'a Path>,
}

impl<'a> Named<'a> {
    fn new(setting: &'static str, path: &'a Path) -> Self {
        Self {
            setting,
            path,
            state_root: None,
        }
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
        for _ in 0..OPENS {
            let (file, metadata) = self.opened(stamp)?;
            self.permit(metadata.uid(), metadata.mode(), forbidden, service)?;
            if self.listed(&file)? == state::KeyLook::Passes {
                return Ok((file, metadata.size()));
            }
        }
        Err(self.unopened(std::io::Error::other(
            "at each look, the system gave no path that leads to the open file: another file took its \
             name, or its volume gives no path. If nothing replaces the key, move it to another folder",
        )))
    }

    /// Refuse the open key `file` where it is in the state root and its access control list opens
    /// it. The look is at the file that the read then reads.
    fn listed(&self, file: &File) -> Result<state::KeyLook, Refusal> {
        let Some(state_root) = self.state_root else {
            return Ok(state::KeyLook::Passes);
        };
        state::check_key(state_root, file.as_fd()).map_err(|error| Refusal::AccessList {
            setting: self.setting,
            error,
        })
    }

    /// Open the file by [`regular_open`] and check that it is a regular file, with its metadata
    /// from the descriptor. `stamp` takes that metadata, whatever the check then says.
    fn opened(&self, stamp: &mut Option<Stamp>) -> Result<(File, std::fs::Metadata), Refusal> {
        let pinning = match self.setting {
            PKCS12_SETTING => Pinning::Required,
            _ => Pinning::ByPathToo,
        };
        match regular_open(self.path, Follow::Links, pinning) {
            Ok((file, metadata)) => {
                *stamp = Some(Stamp::of(&metadata));
                #[cfg(test)]
                tests::opened(self.setting);
                Ok((file, metadata))
            }
            Err(Unregular::Kind(metadata)) => {
                *stamp = Some(Stamp::of(&metadata));
                Err(Refusal::NotAFile {
                    setting: self.setting,
                    path: self.path.to_owned(),
                })
            }
            Err(Unregular::Io(error)) => Err(self.unopened(error)),
            Err(Unregular::Unpinned) => Err(self.unopened(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                UNPINNED,
            ))),
        }
    }

    fn unopened(&self, error: std::io::Error) -> Refusal {
        Refusal::Unopened {
            setting: self.setting,
            path: self.path.to_owned(),
            error,
        }
    }

    /// The owner and mode rule, apart from the file so a test can name an owner that no test
    /// process can make.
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
            reason: pem_fault(&error),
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

/// What the leaf `leaf` gives discovery, in the three parts of the discovery of designated
/// resolvers, or `None` where `report` names no host.
///
/// The verifier that rustls runs answers each name and each address. A leaf that does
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

mod tried;
pub use tried::{FileFault, FileRead, Tried, pkcs12_tried};

#[cfg(test)]
pub(crate) mod tests;

/// The certificate files of the tests, which the tests of the binary use too. They only add to the
/// crate.
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
