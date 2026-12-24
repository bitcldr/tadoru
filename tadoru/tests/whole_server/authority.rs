//! A certificate authority of a test, and the certificates that it signs for the fakes.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, IsCa, KeyPair,
};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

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

    /// What a TLS server needs that shows a certificate of this authority for `127.0.0.1`.
    pub fn serves(&self) -> Arc<ServerConfig> {
        let key = KeyPair::generate().expect("a key of the server");
        let leaf = CertificateParams::new(vec![String::from("127.0.0.1")])
            .and_then(|leaf| leaf.signed_by(&key, &*self.0))
            .expect("the certificate of the server");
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
