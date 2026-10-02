//! What the binary knows about the certificate of the TLS listeners, for the health report.
//!
//! In `core` for the reason [`AnchorReport`](crate::AnchorReport) is: the binary writes it and
//! the API reads it, and the API does not depend on the binary. See "Health and metrics" in
//! `docs/08-encrypted-transports/01-dot.md`.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// How long before its expiry a certificate reads `expires_soon`.
///
/// Half of the 30 days that certbot leaves by default, so a renewal that failed once still shows
/// before the certificate expires.
pub const EXPIRES_SOON: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// One certificate that the TLS listeners serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateReport {
    /// The certificate file that `node.toml` names.
    pub file: PathBuf,
    /// When the leaf that serves now expires.
    pub expires: SystemTime,
    /// Why the last reload of the files failed. `None` where the last read worked. The
    /// certificate before the failure keeps serving.
    pub problem: Option<String>,
}

/// Where a certificate stands, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateState {
    /// The leaf expired. Every client refuses it.
    Expired,
    /// The last reload failed, so a renewal does not reach the listeners.
    ReloadFailed,
    /// The leaf expires inside [`EXPIRES_SOON`].
    ExpiresSoon,
    Ok,
}

impl CertificateState {
    /// The word of the health report.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::ReloadFailed => "reload_failed",
            Self::ExpiresSoon => "expires_soon",
            Self::Ok => "ok",
        }
    }
}

impl CertificateReport {
    /// Where the certificate stands at `now`.
    ///
    /// An expired leaf comes before a failed reload, because clients refuse it now. A failed reload
    /// comes before an expiry that is near, because it is why the renewal does not arrive.
    #[must_use]
    pub fn state(&self, now: SystemTime) -> CertificateState {
        if now >= self.expires {
            CertificateState::Expired
        } else if self.problem.is_some() {
            CertificateState::ReloadFailed
        } else if now + EXPIRES_SOON > self.expires {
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
                file: PathBuf::from("/etc/ssl/dns.pem"),
                expires,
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
}
