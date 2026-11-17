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
}

/// One certificate that the TLS listeners serve, or wait for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateReport {
    pub origin: CertificateOrigin,
    /// The certificate file that `node.toml` names, or `pki/acme/current` for ACME.
    pub file: PathBuf,
    /// When the leaf that serves now starts and ends. `None` while the slots wait for the first
    /// ACME certificate.
    pub validity: Option<Validity>,
    /// Why the last reload of the files failed, or why the last ACME order or renewal failed.
    /// `None` where the last attempt worked. The certificate before the failure keeps serving.
    pub problem: Option<String>,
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
    /// The last reload failed, so a renewal does not reach the listeners.
    ReloadFailed,
    /// The last ACME order failed. Before the first certificate, every handshake fails.
    RenewalFailing,
    /// No ACME certificate yet, and no order failed.
    WaitingForAcme,
    /// The leaf expires soon: inside [`EXPIRES_SOON`] for files, and inside a sixth of its lifetime
    /// for ACME.
    ExpiresSoon,
    Ok,
}

impl CertificateState {
    /// Every state, worst first, for the test of the API that holds each word of its schema to
    /// this type.
    pub const ALL: [Self; 6] = [
        Self::Expired,
        Self::ReloadFailed,
        Self::RenewalFailing,
        Self::WaitingForAcme,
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
    #[must_use]
    pub fn state(&self, now: SystemTime) -> CertificateState {
        let failed = match self.origin {
            CertificateOrigin::Files => CertificateState::ReloadFailed,
            CertificateOrigin::Acme => CertificateState::RenewalFailing,
        };
        let Some(validity) = self.validity else {
            return match self.problem {
                Some(_) => CertificateState::RenewalFailing,
                None => CertificateState::WaitingForAcme,
            };
        };
        let soon = match self.origin {
            CertificateOrigin::Files => EXPIRES_SOON,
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
}
