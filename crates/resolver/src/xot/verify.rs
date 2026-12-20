//! The verifier of the certificate of an encrypted primary: by its chain to the roots of the
//! machine, or by the pins of the zone, and in both cases the proof that the primary holds the key
//! of its leaf. Each refusal stays in the cell of the verifier, so the failure of a link reads as
//! its kind on TLS and on QUIC alike: quinn hands only the code of an alert to its caller.

use std::sync::{Arc, Mutex, PoisonError};

use dns_proto::KeyPin;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};

/// Why the verifier refused a handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// No pin of the zone is the pin of the leaf.
    Pin,
    /// The chain, the name, the address or the dates, in the fixed words of the kind.
    Certificate(&'static str),
    /// The primary did not sign the handshake with the key of its leaf.
    KeyNotProved,
}

/// The words of a store of roots that holds none, which the preflight of a revision refuses for a
/// zone with no pins. A zone that the binary builds anyway gets them.
const NO_ROOTS: &str = "the trust store of this machine holds no root";

/// How the verifier checks a certificate.
#[derive(Debug)]
enum Trust {
    /// The chain to the roots, the name or the address, and the dates.
    ByName(Arc<WebPkiServerVerifier>),
    /// A zone with no pin, on a machine with no root.
    NoRoots,
    /// The pin of the leaf, and nothing else of the certificate.
    Pins(Vec<KeyPin>),
}

/// The verifier of one configuration of a zone, with the cell of the first refusal of its last
/// handshake. A resumed handshake asks no verifier, so it leaves the cell empty.
#[derive(Debug)]
pub(crate) struct Judged {
    trust: Trust,
    /// The signature algorithms of the provider of the client, the ring provider.
    algorithms: WebPkiSupportedAlgorithms,
    cell: Mutex<Option<Refusal>>,
    /// The certificates that the verifier checked: one for each full handshake, none for a
    /// resumed one, for a test.
    verified: super::hooks::Count,
}

impl Judged {
    /// The verifier by `pins`, or by the chain to `roots` where the zone names none.
    pub(crate) fn new(
        roots: &Arc<RootCertStore>,
        pins: &[KeyPin],
        provider: &Arc<CryptoProvider>,
    ) -> Self {
        let trust = match pins {
            [] => match WebPkiServerVerifier::builder_with_provider(
                Arc::clone(roots),
                Arc::clone(provider),
            )
            .build()
            {
                Ok(verifier) => Trust::ByName(verifier),
                Err(_) => Trust::NoRoots,
            },
            pins => Trust::Pins(pins.to_vec()),
        };
        Self {
            trust,
            algorithms: provider.signature_verification_algorithms,
            cell: Mutex::new(None),
            verified: Default::default(),
        }
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Option<Refusal>> {
        self.cell.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep `refusal` where the cell holds none yet.
    pub(crate) fn keep(&self, refusal: Refusal) {
        self.held().get_or_insert(refusal);
    }

    /// The full handshakes that asked the verifier, for a test.
    #[cfg(test)]
    pub(crate) fn verified(&self) -> usize {
        self.verified.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The refusal in the cell, which leaves it empty.
    pub(crate) fn take(&self) -> Option<Refusal> {
        self.held().take()
    }

    /// `error`, after the cell kept `refusal`.
    fn refused(
        &self,
        refusal: Refusal,
        error: rustls::Error,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.keep(refusal);
        Err(error)
    }
}

/// The pin of the key of `leaf`: the SHA-256 digest of its SubjectPublicKeyInfo with its outer
/// SEQUENCE, as RFC 7469 takes it, through the parse of webpki that rustls makes of every
/// certificate. `None` where the leaf does not read.
pub fn pin_of(leaf: &CertificateDer<'_>) -> Option<KeyPin> {
    let parsed = rustls::server::ParsedCertificate::try_from(leaf).ok()?;
    let spki = parsed.subject_public_key_info();
    let digest = crate::crypto::digest(dns_proto::DigestType::SHA256, spki.as_ref())?;
    let octets: [u8; KeyPin::LEN] = digest.as_ref().try_into().ok()?;
    Some(KeyPin::new(octets))
}

impl ServerCertVerifier for Judged {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        super::hooks::count(&self.verified);
        match &self.trust {
            Trust::ByName(verifier) => verifier
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .or_else(|error| {
                    let category = crate::connections::certificate_category(&error);
                    self.refused(Refusal::Certificate(category), error)
                }),
            Trust::NoRoots => self.refused(
                Refusal::Certificate(NO_ROOTS),
                rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer),
            ),
            // The leaf alone counts. A pin of a key above it matches nothing, because no chain is
            // checked that would make that key speak for the leaf.
            Trust::Pins(pins) => match pin_of(end_entity) {
                Some(pin) if pins.contains(&pin) => Ok(ServerCertVerified::assertion()),
                Some(_) => self.refused(
                    Refusal::Pin,
                    rustls::Error::InvalidCertificate(
                        CertificateError::ApplicationVerificationFailure,
                    ),
                ),
                None => {
                    let error = rustls::Error::InvalidCertificate(CertificateError::BadEncoding);
                    let category = crate::connections::certificate_category(&error);
                    self.refused(Refusal::Certificate(category), error)
                }
            },
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, certificate, signed, &self.algorithms)
            .inspect_err(|_| self.keep(Refusal::KeyNotProved))
    }

    /// The proof of the key: the primary signed the handshake with the key of its leaf. A failure
    /// here keeps [`Refusal::KeyNotProved`], so it never reads as a bad signature of a chain.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signed, &self.algorithms)
            .inspect_err(|_| self.keep(Refusal::KeyNotProved))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
