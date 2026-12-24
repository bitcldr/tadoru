//! A certificate authority of a test, and the certificates that it signs for the fakes.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    IsCa, KeyPair,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};

/// The name on each certificate that an authority signs, beside `127.0.0.1`.
pub const HOST: &str = "dns.example.test";

/// An authority with a key of its own. A server trusts it only where its trust store holds
/// [`Authority::pem`].
pub struct Authority(CertifiedIssuer<'static, KeyPair>);

impl Authority {
    /// An authority with `name` on its certificate. A client looks an authority up by its name.
    pub fn new(name: &str) -> Self {
        let mut own = CertificateParams::new(Vec::new()).expect("the fields of an authority");
        own.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        own.distinguished_name = DistinguishedName::new();
        own.distinguished_name.push(DnType::CommonName, name);
        let key = KeyPair::generate().expect("a key of the authority");
        Self(CertifiedIssuer::self_signed(own, key).expect("the authority"))
    }

    pub fn pem(&self) -> String {
        self.0.pem()
    }

    /// The roots of a client that trusts this authority alone.
    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.0.der().clone()).expect("a root");
        roots
    }

    /// A new certificate for `127.0.0.1` and [`HOST`], and its key.
    fn leaf(&self) -> (Certificate, KeyPair) {
        let key = KeyPair::generate().expect("a key of the server");
        let leaf = CertificateParams::new(vec![String::from("127.0.0.1"), HOST.to_owned()])
            .and_then(|leaf| leaf.signed_by(&key, &*self.0))
            .expect("the certificate of the server");
        (leaf, key)
    }

    /// The files of a new certificate and its key in `dir`, as `node.toml` names them.
    pub fn files(&self, dir: &Path) -> (PathBuf, PathBuf) {
        let (leaf, key) = self.leaf();
        let (chain, private) = (dir.join("chain.pem"), dir.join("key.pem"));
        std::fs::write(&chain, leaf.pem()).expect("the certificate");
        std::fs::write(&private, key.serialize_pem()).expect("the key");
        // The server refuses a key that other users can read.
        std::fs::set_permissions(&private, Permissions::from_mode(0o600)).expect("a private key");
        (chain, private)
    }

    /// What a TLS server needs that shows a new certificate of this authority.
    pub fn serves(&self) -> Arc<ServerConfig> {
        let (leaf, key) = self.leaf();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the versions of TLS")
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key)
            .expect("the key fits the certificate");
        Arc::new(config)
    }
}
