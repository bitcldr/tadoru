//! The client certificate that a zone shows: the one key of the client identity of the node, fixed
//! when the configuration of the zone is built. A replace builds the configuration again, so its
//! store of sessions starts empty and the next handshake shows the new leaf: a TLS 1.3 resumption
//! shows no certificate, and the primary restores the chain of the session that it resumes.

use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::sign::CertifiedKey;

/// The resolver of a configuration that shows one key.
#[derive(Debug)]
pub(crate) struct OneKey {
    key: Arc<CertifiedKey>,
}

impl OneKey {
    pub(crate) fn new(key: Arc<CertifiedKey>) -> Self {
        Self { key }
    }
}

impl ResolvesClientCert for OneKey {
    /// The key, where it signs with a scheme that the primary takes. Else none: the primary then
    /// refuses the handshake where it needs a certificate, and the try reads its alert.
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.key
            .key
            .choose_scheme(schemes)
            .map(|_| Arc::clone(&self.key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}
