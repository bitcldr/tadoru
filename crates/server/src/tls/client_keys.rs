//! The verifier of the client certificates of DoT and DoQ.
//!
//! A rule of zone transfers names a client by the pin of its key, the SHA-256 digest of the
//! SubjectPublicKeyInfo of its leaf. So the verifier checks no chain, no name and no date, as with
//! a raw public key (RFC 7250): it reads the leaf, and it checks that the client signed the
//! handshake with the key of that leaf. A client that shows a certificate whose key it does not
//! hold fails the handshake, so no client can claim the pin of another.

use std::fmt;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme};

/// The most certificates that a client chain holds: the leaf and three above it. A leaf of an
/// authority comes with one or two.
pub(crate) const CHAIN_CERTIFICATES: usize = 4;

/// The most octets of a client chain, in the form in which rustls stores it in a session and in a
/// ticket: each certificate with its 3 octets of length.
///
/// rustls keeps the chain for the life of the connection, in the value of a session of DoT, and in
/// each of the two tickets that DoQ sends after a full handshake. A QUIC peer takes 16 KiB of
/// CRYPTO data out of order, by the default of quinn (`crypto_buffer_size`), and closes a
/// connection that sends more past a gap. So both tickets must fit in 16,384 octets together. Each
/// takes at most this chain, 332 octets of the rest of the session with a server name of 253, the
/// 16 of the start of its chain, the 44 of the seal of ring, and 49 of the frame of TLS: 7,609 for
/// a chain of 7,168, and 15,218 for the two, which a test holds. The 16 KiB is the default of
/// quinn, which the secondary of this server uses too. RFC 9000 section 7.5 asks a QUIC stack for
/// 4,096 octets alone, so another DoQ stack with a smaller buffer can lose its tickets, or its
/// connection, where datagrams arrive out of order and the chain is above about 1.5 KB. For
/// example, a leaf of ECDSA P-256 is under 700 octets and a certificate of RSA 4096 about 1,500,
/// so a leaf with two certificates of an authority above it often fits, but not every one does.
pub(crate) const CHAIN_OCTETS: usize = 7_168;

/// The verifier of the client certificates of a listener that asks for them.
///
/// It asks every client, names no authority, and takes a client that shows no certificate.
#[derive(Debug)]
pub(crate) struct ClientKeys {
    /// The signature algorithms of the provider of the listener, the ring provider.
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientKeys {
    /// The verifier that checks the signature of a handshake with `algorithms`.
    pub(crate) fn new(algorithms: WebPkiSupportedAlgorithms) -> Self {
        Self { algorithms }
    }
}

/// A client chain past [`CHAIN_CERTIFICATES`] or [`CHAIN_OCTETS`].
#[derive(Debug)]
pub(crate) struct LongChain;

impl fmt::Display for LongChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a client certificate chain of more than {CHAIN_CERTIFICATES} certificates or \
             {CHAIN_OCTETS} octets"
        )
    }
}

impl std::error::Error for LongChain {}

/// Whether the chain of `end_entity` and `intermediates` is within both bounds.
fn chain_fits(end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>]) -> bool {
    let count = 1 + intermediates.len();
    let octets: usize = std::iter::once(end_entity)
        .chain(intermediates)
        .map(|certificate| 3 + certificate.len())
        .sum();
    count <= CHAIN_CERTIFICATES && octets <= CHAIN_OCTETS
}

impl ClientCertVerifier for ClientKeys {
    fn offer_client_auth(&self) -> bool {
        true
    }

    /// A client with no certificate goes on, with no pin.
    fn client_auth_mandatory(&self) -> bool {
        false
    }

    /// No authority, so a client shows the certificate that it has.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    /// The chain is within its bounds and the leaf reads. Nothing else of the certificate counts:
    /// the pin of its key is the identity, and the signature of the handshake proves the key.
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !chain_fits(end_entity, intermediates) {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                rustls::OtherError(std::sync::Arc::new(LongChain)),
            )));
        }
        rustls::server::ParsedCertificate::try_from(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, certificate, signed, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signed, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
