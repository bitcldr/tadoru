//! The ZONEMD verification of a copy in a try (RFC 8976), between its build and its load. The
//! verification, its judge under the value of `zonemd`, its report and its metrics live in
//! [`settings::zonemd_check`], which the start shares; a try runs them on a blocking thread beside
//! the build. This module holds what a try alone says: the words of a refusal in `last_try`, and
//! the word of the mark in the line of a load.

use std::fmt;

use dns_proto::Serial;
use resolver::zonemd::ZonemdDistrust;
use zone::copy::{CopyMark, CopyTransferKind, CopyVerification};
use zone::zonemd::{HashAlgorithm, REASON_CLOCK, REASON_PARENT_UNKNOWN};

pub(super) use settings::zonemd_check::{Judged, Verification, judged, pairs_of, refused};

/// A verification of a copy with its judgment, or the report of a copy that was refused before its
/// digest ran.
pub(super) type Verdict = Result<Judged, CopyVerification>;

/// The word of `distrust`, the reason of a copy whose apex DNSSEC does not prove.
pub(super) fn apex_word(distrust: &ZonemdDistrust) -> &'static str {
    match distrust {
        ZonemdDistrust::Keys(_) => "keys",
        ZonemdDistrust::Signature { .. } => "signature",
        ZonemdDistrust::Missing => "missing",
        ZonemdDistrust::Unproved => "unproved",
        ZonemdDistrust::Clock => REASON_CLOCK,
        ZonemdDistrust::Budget(_) => "budget",
    }
}

/// A copy that its verification refused: its serial, the transfer that brought it, the word of
/// its reason and the words of the server about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Refusal {
    pub(super) serial: Serial,
    pub(super) transfer: CopyTransferKind,
    pub(super) reason: &'static str,
    pub(super) detail: String,
}

impl Refusal {
    /// Whether the refusal ends the try: the parent proved nothing, and the copy of another primary
    /// needs its same word. A clock that is not confirmed ends no try, because the signatures of the
    /// next copy can hold at that time.
    pub(super) fn ends(&self) -> bool {
        self.reason == REASON_PARENT_UNKNOWN
    }
}

/// The words that `last_try` holds: `zonemd: digest, the SHA-384 digest of 4,210 records does not
/// match`.
impl fmt::Display for Refusal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "zonemd: {}, {}", self.reason, self.detail)
    }
}

/// The word of `mark` in the line `loaded a copy of a zone`: `verified sha384`, `verified sha512`,
/// `absent`, `unsupported` or `off`.
pub(super) fn mark_word(mark: CopyMark) -> &'static str {
    match mark {
        CopyMark::Verified {
            algorithm: HashAlgorithm::Sha384,
            ..
        } => "verified sha384",
        CopyMark::Verified {
            algorithm: HashAlgorithm::Sha512,
            ..
        } => "verified sha512",
        CopyMark::Absent => "absent",
        CopyMark::Unsupported => "unsupported",
        CopyMark::Off => "off",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use zone::zonemd::Scheme;

    /// The words of a refusal in `last_try`: the word of the reason, then the detail. Break: the
    /// detail before the reason, or no `zonemd:` in front.
    #[test]
    fn the_words_of_a_refusal_name_the_reason_then_the_detail() {
        let refusal = Refusal {
            serial: Serial::new(7),
            transfer: CopyTransferKind::Axfr,
            reason: "digest",
            detail: String::from("the SHA-384 digest of 4,210 records does not match"),
        };
        assert_eq!(
            refusal.to_string(),
            "zonemd: digest, the SHA-384 digest of 4,210 records does not match"
        );
    }

    /// The word of each mark in the line of a load. Break: one word for both algorithms.
    #[test]
    fn the_line_of_a_load_names_the_mark() {
        let verified = |algorithm| CopyMark::Verified {
            scheme: Scheme::Simple,
            algorithm,
        };
        assert_eq!(
            mark_word(verified(HashAlgorithm::Sha384)),
            "verified sha384"
        );
        assert_eq!(
            mark_word(verified(HashAlgorithm::Sha512)),
            "verified sha512"
        );
        assert_eq!(mark_word(CopyMark::Absent), "absent");
        assert_eq!(mark_word(CopyMark::Unsupported), "unsupported");
        assert_eq!(mark_word(CopyMark::Off), "off");
    }
}
