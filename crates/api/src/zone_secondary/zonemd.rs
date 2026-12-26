//! ZONEMD in the read of a secondary zone: the value of `zonemd` that its `zone.toml` writes, and
//! the last verification of a copy, as the refresh task reports it. The words of the outcome and of
//! the reason are those of the one table of the reasons of a refusal, which the log, the metrics and
//! `last_try` share.

use dns_proto::Serial;
use serde::Serialize;
use tadoru_core::UnixSeconds;
use zone::copy::{CopyVerification, VerificationOutcome};

/// What a copy of a secondary zone needs of its ZONEMD record (RFC 8976) to load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZonemdPolicy {
    /// No verification runs, and the copy loads whatever its ZONEMD says.
    Off,
    /// Where the apex of the copy holds a ZONEMD record that this server can check, the copy must
    /// match it. A copy with no such record loads.
    Verify,
    /// The copy must match a ZONEMD record of its apex. A copy with none, or with none that this
    /// server can check, is refused.
    Require,
}

impl From<settings::zones::ZonemdPolicy> for ZonemdPolicy {
    fn from(policy: settings::zones::ZonemdPolicy) -> Self {
        match policy {
            settings::zones::ZonemdPolicy::Off => Self::Off,
            settings::zones::ZonemdPolicy::Verify => Self::Verify,
            settings::zones::ZonemdPolicy::Require => Self::Require,
        }
    }
}

/// The last ZONEMD verification of a copy of a secondary zone, by a try or by the start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ZonemdVerificationRow {
    /// When the verification ran, in seconds since 1970.
    #[schema(value_type = u64)]
    pub at: UnixSeconds,
    /// The serial of the SOA record of the copy that it verified.
    #[serde(with = "settings::serial_number")]
    #[schema(value_type = u32)]
    pub serial: Serial,
    /// What it decided.
    pub outcome: ZonemdVerificationOutcome,
    /// Why the copy was refused. Present with the outcome `refused` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub reason: Option<ZonemdReason>,
    /// The number of the scheme of the ZONEMD record that decided, such as 1 for SIMPLE. Absent
    /// where no record decided, as for a copy with no ZONEMD record.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub scheme: Option<u8>,
    /// The number of the hash algorithm of the ZONEMD record that decided: 1 for SHA-384, 2 for
    /// SHA-512. Absent where no record decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub algorithm: Option<u8>,
    /// Whether DNSSEC proved the apex of the copy: against the DS set that its parent proves for a
    /// secondary zone, and against the trust anchors for the local root. `false` where the parent
    /// proves that the zone is unsigned, for a copy that needs no word of its parent, and at a
    /// start.
    pub dnssec: bool,
    /// The words of the server, such as `the SHA-384 digest of 4,210 records matches`.
    pub detail: String,
}

/// What a ZONEMD verification of a copy decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZonemdVerificationOutcome {
    /// A ZONEMD record that this server can check matched the copy.
    Verified,
    /// The apex holds no ZONEMD record, and `zonemd` `verify` lets the copy load.
    Absent,
    /// Every ZONEMD record of the apex holds a scheme or an algorithm that this server cannot
    /// check, and `zonemd` `verify` lets the copy load.
    Unsupported,
    /// The copy was refused: `reason` says why.
    Refused,
}

/// Why a ZONEMD verification refused a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZonemdReason {
    /// `zonemd` `require`, and the apex holds no ZONEMD record.
    Absent,
    /// `zonemd` `require`, and no ZONEMD record of the apex holds a scheme and an algorithm that
    /// this server can check.
    Unsupported,
    /// The digest of the copy does not match the record.
    Digest,
    /// The serial of the record is not the serial of the SOA record.
    Serial,
    /// The digest has another length than its algorithm gives.
    Length,
    /// Two records hold the same scheme and algorithm.
    Twice,
    /// A ZONEMD record of the apex holds fewer than 6 octets of data.
    Malformed,
    /// The apex holds no SOA record, or two that differ.
    Soa,
    /// The copy holds no key that its parent names in its DS set, or, for a local root, that a
    /// trust anchor of this server matches.
    Keys,
    /// A signature over a set of the apex does not verify.
    Signature,
    /// The signed NSEC or NSEC3 record of the apex names ZONEMD, and the copy holds none.
    Missing,
    /// The copy holds no ZONEMD record, and no signed NSEC or NSEC3 record of its apex proves that
    /// the zone has none.
    Unproved,
    /// The clock of this server is not trusted, so the signatures of the copy cannot be judged.
    Clock,
    /// The check of the signatures of the copy stopped at the work limit of this server.
    Budget,
    /// The parent of a secondary zone did not prove what its DS set is, so nothing says which keys
    /// the copy must hold. `detail` says why.
    #[serde(rename = "parent-unknown")]
    ParentUnknown,
}

impl ZonemdReason {
    /// Every reason, in the order of the table of the reasons of a refusal.
    pub(crate) const ALL: [Self; 15] = [
        Self::Absent,
        Self::Unsupported,
        Self::Digest,
        Self::Serial,
        Self::Length,
        Self::Twice,
        Self::Malformed,
        Self::Soa,
        Self::Keys,
        Self::Signature,
        Self::Missing,
        Self::Unproved,
        Self::Clock,
        Self::Budget,
        Self::ParentUnknown,
    ];

    /// The word of the reason, as the log, the metrics and `last_try` name it.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Unsupported => "unsupported",
            Self::Digest => "digest",
            Self::Serial => "serial",
            Self::Length => "length",
            Self::Twice => "twice",
            Self::Malformed => "malformed",
            Self::Soa => "soa",
            Self::Keys => "keys",
            Self::Signature => "signature",
            Self::Missing => "missing",
            Self::Unproved => "unproved",
            Self::Clock => "clock",
            Self::Budget => "budget",
            Self::ParentUnknown => zone::zonemd::REASON_PARENT_UNKNOWN,
        }
    }

    /// The reason of `word`, or `None` for a word that is none of [`Self::ALL`].
    pub(crate) fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|reason| reason.as_str() == word)
    }
}

/// The row of `verification`.
pub(crate) fn verification_row(verification: &CopyVerification) -> ZonemdVerificationRow {
    let (outcome, reason) = match verification.outcome {
        VerificationOutcome::Verified => (ZonemdVerificationOutcome::Verified, None),
        VerificationOutcome::Absent => (ZonemdVerificationOutcome::Absent, None),
        VerificationOutcome::Unsupported => (ZonemdVerificationOutcome::Unsupported, None),
        VerificationOutcome::Refused { reason } => {
            (ZonemdVerificationOutcome::Refused, ZonemdReason::of(reason))
        }
    };
    ZonemdVerificationRow {
        at: UnixSeconds::of(verification.at),
        serial: verification.serial,
        outcome,
        reason,
        scheme: verification.pair.map(|(scheme, _)| scheme),
        algorithm: verification.pair.map(|(_, algorithm)| algorithm),
        dnssec: verification.dnssec,
        detail: verification.detail.clone(),
    }
}
