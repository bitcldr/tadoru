//! What the binary knows about the certificate of the TLS listeners, for the health report.
//!
//! In `core` for the reason [`AnchorReport`](crate::AnchorReport) is: the binary writes it and
//! the API reads it, and the API does not depend on the binary. See "Health and metrics" in
//! `docs/08-encrypted-transports/01-dot.md` and `06-acme.md`.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// How long before its expiry a certificate from files reads `expires_soon`.
///
/// Half of the 30 days that certbot leaves by default, so a renewal that failed once still shows
/// before the certificate expires.
pub const EXPIRES_SOON: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// Where the certificate comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateOrigin {
    /// A file or two files that `node.toml` names: the two PEM files, or one PKCS #12 file.
    Files,
    /// An ACME authority, through the renewal task.
    Acme,
    /// The server itself, which `tls_self_signed` turns on (`11-console-parity/07-web-service.md`,
    /// ADR-344).
    SelfSigned,
}

/// The file that the health report names for a certificate that the server made, under the state
/// root. The command line knows such a certificate by it, also before its first certificate serves.
pub const SELF_SIGNED_FILE: &str = "pki/self-signed/current";

/// The two SHA-256 digests by which an operator knows a certificate that the server made: over the
/// DER of the leaf, which a browser shows, and over its `SubjectPublicKeyInfo`, which a client of
/// DoT or DoH can pin and which a renewal keeps (ADR-344 point 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprints {
    pub certificate: [u8; 32],
    pub public_key: [u8; 32],
}

/// One certificate that the TLS listeners serve, or wait for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateReport {
    pub origin: CertificateOrigin,
    /// The certificate file that `node.toml` names, `pki/acme/current` for ACME, or
    /// `pki/self-signed/current` for a certificate that the server made.
    pub file: PathBuf,
    /// When the leaf that serves now starts and ends. `None` while the slots wait for their first
    /// certificate: from ACME, or from the first read of a PKCS #12 file.
    pub validity: Option<Validity>,
    /// Why the last reload of the files failed, or why the last ACME order or renewal failed.
    /// `None` where the last attempt worked. The certificate before the failure keeps serving,
    /// where one served.
    pub problem: Option<String>,
    /// The fingerprints of the leaf that serves, for a certificate that the server made. `None`
    /// for the other sources, and before the first certificate.
    pub fingerprints: Option<Fingerprints>,
}

/// The `notBefore` and the `notAfter` of a leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    pub not_before: SystemTime,
    pub expires: SystemTime,
}

/// Where a certificate stands, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateState {
    /// The leaf expired. Every client refuses it.
    Expired,
    /// The last read of the files was refused, so a renewal does not reach the listeners. Before
    /// the first certificate of the files, every handshake fails.
    ReloadFailed,
    /// The last ACME order failed. Before the first certificate, every handshake fails.
    RenewalFailing,
    /// No ACME certificate yet, and no order failed.
    WaitingForAcme,
    /// No certificate from the files yet, and no read of them was refused. A slot waits so for a
    /// PKCS #12 file whose password moved before the commit of its revision, until the next read.
    WaitingForFiles,
    /// The leaf expires soon: inside [`EXPIRES_SOON`] for files, and inside a sixth of its lifetime
    /// for ACME.
    ExpiresSoon,
    Ok,
}

impl CertificateState {
    /// Every state, worst first, for the test of the API that holds each word of its schema to
    /// this type.
    pub const ALL: [Self; 7] = [
        Self::Expired,
        Self::ReloadFailed,
        Self::RenewalFailing,
        Self::WaitingForAcme,
        Self::WaitingForFiles,
        Self::ExpiresSoon,
        Self::Ok,
    ];

    /// The word of the health report.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::ReloadFailed => "reload_failed",
            Self::RenewalFailing => "renewal_failing",
            Self::WaitingForAcme => "waiting_for_acme",
            Self::WaitingForFiles => "waiting_for_files",
            Self::ExpiresSoon => "expires_soon",
            Self::Ok => "ok",
        }
    }
}

impl CertificateReport {
    /// Where the certificate stands at `now`.
    ///
    /// An expired leaf comes before a failure, because clients refuse it now. A failure comes
    /// before an expiry that is near, because it is why the renewal does not arrive.
    ///
    /// An ACME certificate reads `expires_soon` at a sixth of its lifetime rather than at 14 days.
    /// That is half of the margin the renewal task leaves at two thirds, which is the reason
    /// [`EXPIRES_SOON`] gives for files.
    ///
    /// Before the first certificate, a failure reads as it does after one, `reload_failed` for
    /// files and `renewal_failing` for ACME, and the absent validity says that nothing serves
    /// (review PS-Y-003).
    ///
    /// A certificate that the server made reads `renewal_failing` for a problem, before and after
    /// its first certificate: a renewal, a commit or a write of its store that failed or waits. A
    /// slot of it never waits with no problem, so that reads `renewal_failing` too. It reads
    /// `expires_soon` at [`EXPIRES_SOON`], as files do, half of the 30 days at which the server
    /// renews it.
    #[must_use]
    pub fn state(&self, now: SystemTime) -> CertificateState {
        let (failed, waiting) = match self.origin {
            CertificateOrigin::Files => (
                CertificateState::ReloadFailed,
                CertificateState::WaitingForFiles,
            ),
            CertificateOrigin::Acme => (
                CertificateState::RenewalFailing,
                CertificateState::WaitingForAcme,
            ),
            CertificateOrigin::SelfSigned => (
                CertificateState::RenewalFailing,
                CertificateState::RenewalFailing,
            ),
        };
        let Some(validity) = self.validity else {
            return match self.problem {
                Some(_) => failed,
                None => waiting,
            };
        };
        let soon = match self.origin {
            CertificateOrigin::Files | CertificateOrigin::SelfSigned => EXPIRES_SOON,
            CertificateOrigin::Acme => {
                validity
                    .expires
                    .duration_since(validity.not_before)
                    .unwrap_or_default()
                    / 6
            }
        };
        if now >= validity.expires {
            CertificateState::Expired
        } else if self.problem.is_some() {
            failed
        } else if now + soon > validity.expires {
            CertificateState::ExpiresSoon
        } else {
            CertificateState::Ok
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn report(expires_in: i64, problem: Option<&str>) -> (CertificateReport, SystemTime) {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let expires = if expires_in >= 0 {
            now + Duration::from_secs(expires_in.unsigned_abs())
        } else {
            now - Duration::from_secs(expires_in.unsigned_abs())
        };
        (
            CertificateReport {
                origin: CertificateOrigin::Files,
                file: PathBuf::from("/etc/ssl/dns.pem"),
                validity: Some(Validity {
                    not_before: now - Duration::from_secs(60 * 24 * 60 * 60),
                    expires,
                }),
                problem: problem.map(String::from),
                fingerprints: None,
            },
            now,
        )
    }

    /// Each state at its boundary, and the order when two hold at once.
    #[test]
    fn each_state_at_its_boundary() {
        let day = 24 * 60 * 60;
        let state = |expires_in, problem| {
            let (report, now) = report(expires_in, problem);
            report.state(now)
        };
        assert_eq!(state(30 * day, None), CertificateState::Ok);
        assert_eq!(state(14 * day, None), CertificateState::Ok);
        assert_eq!(state(14 * day - 1, None), CertificateState::ExpiresSoon);
        assert_eq!(state(1, None), CertificateState::ExpiresSoon);
        assert_eq!(state(0, None), CertificateState::Expired);
        assert_eq!(state(-day, None), CertificateState::Expired);
        assert_eq!(state(30 * day, Some("x")), CertificateState::ReloadFailed);
        assert_eq!(state(day, Some("x")), CertificateState::ReloadFailed);
        assert_eq!(state(-day, Some("x")), CertificateState::Expired);
    }

    /// An ACME certificate waits, fails, and reads `expires_soon` at a sixth of its lifetime: 15
    /// days of 90.
    #[test]
    fn an_acme_certificate_has_its_own_states() {
        let day = 24 * 60 * 60;
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let acme = |expires_in: u64, problem: Option<&str>| CertificateReport {
            origin: CertificateOrigin::Acme,
            file: PathBuf::from("pki/acme/current"),
            validity: Some(Validity {
                not_before: now + Duration::from_secs(expires_in) - Duration::from_secs(90 * day),
                expires: now + Duration::from_secs(expires_in),
            }),
            problem: problem.map(String::from),
            fingerprints: None,
        };
        let waiting = |problem: Option<&str>| CertificateReport {
            validity: None,
            ..acme(0, problem)
        };
        assert_eq!(waiting(None).state(now), CertificateState::WaitingForAcme);
        assert_eq!(
            waiting(Some("x")).state(now),
            CertificateState::RenewalFailing
        );
        assert_eq!(acme(15 * day, None).state(now), CertificateState::Ok);
        assert_eq!(
            acme(15 * day - 1, None).state(now),
            CertificateState::ExpiresSoon
        );
        assert_eq!(
            acme(30 * day, Some("x")).state(now),
            CertificateState::RenewalFailing
        );
        assert_eq!(acme(0, Some("x")).state(now), CertificateState::Expired);
    }

    /// A slot of files that waits for its first certificate reads `waiting_for_files`, and
    /// `reload_failed` once a read of it was refused: never a state of ACME (PS-Y-003).
    /// Break: return the states of ACME for every report with no validity.
    #[test]
    fn a_files_slot_that_waits_has_the_states_of_files() {
        let (served, now) = report(30 * 24 * 60 * 60, None);
        let waiting = CertificateReport {
            validity: None,
            ..served
        };
        assert_eq!(waiting.state(now), CertificateState::WaitingForFiles);
        assert_eq!(waiting.state(now).label(), "waiting_for_files");
        let refused = CertificateReport {
            problem: Some(String::from("the key is not the key of its leaf")),
            ..waiting
        };
        assert_eq!(refused.state(now), CertificateState::ReloadFailed);
        assert_eq!(refused.state(now).label(), "reload_failed");
    }

    /// A certificate that the server made, through the matrix of its states: `expired` before a
    /// problem, a problem as `renewal_failing` with and without a certificate, `expires_soon` at
    /// 14 days (review SR-P-008). Break: the states of files for it, or a problem before `expired`.
    #[test]
    fn a_self_signed_certificate_has_its_states() {
        let day: i64 = 24 * 60 * 60;
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let made = |expires_in: i64, problem: Option<&str>| CertificateReport {
            origin: CertificateOrigin::SelfSigned,
            file: PathBuf::from("pki/self-signed/current"),
            validity: Some(Validity {
                not_before: now - Duration::from_secs(300 * day.unsigned_abs()),
                expires: match expires_in >= 0 {
                    true => now + Duration::from_secs(expires_in.unsigned_abs()),
                    false => now - Duration::from_secs(expires_in.unsigned_abs()),
                },
            }),
            problem: problem.map(String::from),
            fingerprints: Some(Fingerprints {
                certificate: [1; 32],
                public_key: [2; 32],
            }),
        };
        let none = |problem: Option<&str>| CertificateReport {
            validity: None,
            fingerprints: None,
            ..made(0, problem)
        };
        assert_eq!(made(30 * day, None).state(now), CertificateState::Ok);
        assert_eq!(made(14 * day, None).state(now), CertificateState::Ok);
        assert_eq!(
            made(14 * day - 1, None).state(now),
            CertificateState::ExpiresSoon
        );
        assert_eq!(
            made(30 * day, Some("x")).state(now),
            CertificateState::RenewalFailing
        );
        assert_eq!(made(-1, Some("x")).state(now), CertificateState::Expired);
        assert_eq!(made(0, None).state(now), CertificateState::Expired);
        assert_eq!(none(Some("x")).state(now), CertificateState::RenewalFailing);
        assert_eq!(none(None).state(now), CertificateState::RenewalFailing);
    }
}
