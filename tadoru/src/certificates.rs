//! The certificate of the TLS listeners, read from the two files that `node.toml` names
//! (`08-encrypted-transports/01-dot.md`, ADR-059).
//!
//! This module reads files and judges them. It builds no TLS configuration and opens no
//! socket, because `server` does both and reads no file.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use config::TlsFiles;
use rustix::fs::{Mode, OFlags};
use rustls::SignatureAlgorithm;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};

/// The largest file this module reads. A chain of four certificates is under 8 KiB, so a
/// larger file is not a certificate somebody meant.
const LARGEST: u64 = 1 << 20;

/// The mode bits a private key must not have: no group write, nothing for other users.
const KEY_MODE: u32 = 0o027;

/// The mode bits a certificate must not have: no write for the group or for other users.
const CERTIFICATE_MODE: u32 = 0o022;

/// The smallest RSA modulus the server signs with, by RFC 9325 section 4.5.
const RSA_BITS: usize = 2048;

/// Why the two files cannot serve. Each variant is one refusal of the feature file, and each
/// message names the setting and the file, because the operator edits one of them.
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
}

/// The key that a handshake signs with, and a digest of the two files it came from.
#[derive(Debug)]
pub(crate) struct Loaded {
    pub(crate) key: CertifiedKey,
    /// SHA-256 over both files. A reload that reads the same content builds no new TLS
    /// configuration, because a new one has new ticket keys and an empty store of sessions, and
    /// costs every client a full handshake. A digest rather than the text, so the key is not kept twice.
    pub(crate) content: [u8; 32],
    /// When the leaf starts and expires, for the health report and the expiry gauge.
    pub(crate) validity: tadoru_core::Validity,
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
    fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

/// The stamps of the two files, as one look saw them. `None` for a file that did not open, or
/// that a read did not reach because the file before it was refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code, reason = "the watch of task 3b reads it"))]
pub(crate) struct Observed {
    certificate: Option<Stamp>,
    key: Option<Stamp>,
}

impl Observed {
    /// The metadata of the two paths now, by `stat`, which opens no file and reads no key. A path
    /// that does not stat is `None`.
    #[cfg_attr(not(test), allow(dead_code, reason = "the watch of task 3b calls it"))]
    pub(crate) fn of(files: &TlsFiles) -> Self {
        let stamp = |path: &Path| {
            std::fs::metadata(path)
                .ok()
                .map(|metadata| Stamp::of(&metadata))
        };
        Self {
            certificate: stamp(files.certificate()),
            key: stamp(files.private_key()),
        }
    }
}

/// What one read of the two files saw, and what it built of them.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the watch of task 3b reads `observed`")
)]
pub(crate) struct Seen {
    /// The metadata of the descriptors that the read opened, not of the paths. So a link that
    /// moves during the read is seen as the file that the read took.
    pub(crate) observed: Observed,
    pub(crate) loaded: Result<Loaded, Refusal>,
}

/// Read both files and build the key that a handshake signs with.
pub(crate) fn load(files: &TlsFiles) -> Result<Loaded, Refusal> {
    see(files).loaded
}

/// Read both files, build the key that a handshake signs with, and note the metadata of each
/// descriptor that the read opened.
pub(crate) fn see(files: &TlsFiles) -> Seen {
    let mut observed = Observed::default();
    let loaded = load_noting(files, &mut observed);
    Seen { observed, loaded }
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

    let signing = rustls::crypto::ring::sign::any_supported_type(&private_key).map_err(|_| {
        Refusal::Unsupported {
            path: key.path.to_owned(),
        }
    })?;
    if signing.algorithm() == SignatureAlgorithm::RSA {
        let bits = rsa_bits(&private_key).ok_or_else(|| Refusal::Unsupported {
            path: key.path.to_owned(),
        })?;
        if bits < RSA_BITS {
            return Err(Refusal::ShortRsa {
                path: key.path.to_owned(),
                bits,
            });
        }
    }

    let certified = CertifiedKey::new(chain, signing);
    certified.keys_match().map_err(|error| match error {
        rustls::Error::InconsistentKeys(_) => Refusal::Mismatch {
            key: key.path.to_owned(),
            certificate: certificate.path.to_owned(),
        },
        // The PEM held a section, and the DER inside it is not a certificate. Review found
        // this case reported as a mismatch, which sends the operator to the wrong file.
        other => Refusal::BadLeaf {
            path: certificate.path.to_owned(),
            reason: other.to_string(),
        },
    })?;
    let validity = validity(&certified).map_err(|reason| Refusal::BadLeaf {
        path: certificate.path.to_owned(),
        reason,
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
    })
}

/// Build the key that a handshake signs with from a certificate an ACME order issued: the chain in
/// PEM, leaf first, and the PKCS #8 key in DER. No file is read, so the publish builds this before
/// it takes the lock of the slots, and writes no file before the check of the source generation
/// (`08-encrypted-transports/06-acme.md`).
///
/// The `acme` store already checked that the leaf is for this key and for the names of the order.
/// The check of the key here is the one rustls makes, so a pair that cannot sign never serves.
pub(crate) fn issued(chain_text: &[u8], key_der: &[u8]) -> Result<Loaded, String> {
    let chain = CertificateDer::pem_slice_iter(chain_text)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("the issued chain is not PEM: {error}"))?;
    if chain.is_empty() {
        return Err(String::from("the issued chain holds no certificate"));
    }
    let private_key = PrivateKeyDer::Pkcs8(key_der.to_vec().into());
    let signing = rustls::crypto::ring::sign::any_supported_type(&private_key)
        .map_err(|error| format!("the issued key does not sign: {error}"))?;
    let certified = CertifiedKey::new(chain, signing);
    certified
        .keys_match()
        .map_err(|error| format!("the issued key is not the key of the leaf: {error}"))?;
    let validity = validity(&certified)?;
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

/// One of the two files, with the setting that names it.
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
        let unopened = |error: std::io::Error| Refusal::Unopened {
            setting: self.setting,
            path: self.path.to_owned(),
            error,
        };
        let descriptor = rustix::fs::open(
            self.path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| unopened(errno.into()))?;
        let file = File::from(descriptor);
        let metadata = file.metadata().map_err(unopened)?;
        *stamp = Some(Stamp::of(&metadata));
        #[cfg(test)]
        tests::opened(self.setting);
        if !metadata.is_file() {
            return Err(Refusal::NotAFile {
                setting: self.setting,
                path: self.path.to_owned(),
            });
        }
        self.judge(metadata.uid(), metadata.mode(), forbidden, service)?;

        let mut text = Vec::new();
        file.take(LARGEST + 1)
            .read_to_end(&mut text)
            .map_err(unopened)?;
        if text.len() as u64 > LARGEST {
            return Err(Refusal::TooLarge {
                setting: self.setting,
                path: self.path.to_owned(),
            });
        }
        Ok(text)
    }

    /// The owner and mode rule of ADR-059, apart from the file so a test can name an owner
    /// that no test process can make.
    fn judge(&self, owner: u32, mode: u32, forbidden: u32, service: u32) -> Result<(), Refusal> {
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

    /// What a test runs each time a read opens one of the two files, with the setting that names
    /// it.
    type Hook = Box<dyn FnMut(&'static str)>;

    thread_local! {
        /// The hook of this thread.
        static ON_OPEN: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) };
    }

    /// Run the hook of this thread for the file of `setting`, which [`Named::read`] calls once the
    /// file opened and before it reads a byte.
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

    /// Run `hook` on this thread each time a read opens one of the two files, with the setting
    /// that names it, until the guard drops. A test moves a file during a read this way.
    pub(crate) fn on_open(hook: impl FnMut(&'static str) + 'static) -> OnOpen {
        ON_OPEN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        OnOpen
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
        assert!(named.judge(0, 0o600, KEY_MODE, 501).is_ok(), "root");
        assert!(
            named.judge(501, 0o600, KEY_MODE, 501).is_ok(),
            "the service"
        );
        assert!(matches!(
            named.judge(1000, 0o600, KEY_MODE, 501),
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
}
