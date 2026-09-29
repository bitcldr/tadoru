//! What the anchor task last knew about the root keys, for the `anchors` object of the health
//! report.
//!
//! In `core` because the binary writes it and the API reads it, and the API does not depend on the
//! resolver that tracks the keys. A plain value: the task publishes a new one after each refresh,
//! with one pointer swap. See "What an operator sees" in
//! `docs/07-dnssec-validation/04-trust-anchors.md`.

use std::time::SystemTime;

/// The root keys as the anchor task left them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorReport {
    /// The tags of the keys the validator trusts, the Valid and Missing ones.
    pub trusted: Vec<u16>,
    /// Each key that waits out its hold-down.
    pub pending: Vec<PendingAnchor>,
    /// Whether the last trusted key revoked itself, which deletes the trust point. `trusted` is
    /// then empty.
    pub deleted: bool,
    /// When the last set that a trusted key signed arrived. `None` before the first.
    pub last_success: Option<SystemTime>,
    /// Three refresh intervals after the last success, or after the start where there is none. A
    /// report read after this time is not ok, because the refresh stopped working.
    pub stale_at: SystemTime,
    /// Why the last refresh failed. `None` where it validated, and before the first refresh.
    pub problem: Option<AnchorProblem>,
    /// Whether the start found the state file damaged and set it aside.
    pub damaged: bool,
    /// How many keys the tracker holds in each state, for the `dns_trust_anchor_keys` gauge.
    pub states: AnchorStates,
}

/// How many keys the tracker holds in each of the five states of RFC 5011 section 4 that it keeps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AnchorStates {
    /// AddPend: seen, and waiting out the hold-down.
    pub pending: usize,
    /// Trusted, and in the last set that validated. The trusted keys are the Valid and the
    /// Missing ones.
    pub valid: usize,
    /// Trusted, and absent from the last set that validated.
    pub missing: usize,
    /// Revoked by its own signature, and never trusted again.
    pub revoked: usize,
    /// Revoked, and absent from the set for longer than RemTime. Kept, so the key cannot enter
    /// again.
    pub removed: usize,
}

impl AnchorStates {
    /// Each count with its `state` label, the word the state file uses, in the order of the file.
    #[must_use]
    pub fn labelled(self) -> [(&'static str, usize); 5] {
        [
            ("pending", self.pending),
            ("valid", self.valid),
            ("missing", self.missing),
            ("revoked", self.revoked),
            ("removed", self.removed),
        ]
    }
}

impl AnchorReport {
    /// Whether validation has a root key it can trust at `now`: a key is trusted, and `now` is not
    /// past `stale_at`. A deleted trust point trusts no key, so it is not ok. A damaged file or a
    /// failed refresh alone does not change it. The keys of the build answer for the first, and
    /// the retry for the second.
    #[must_use]
    pub fn ok(&self, now: SystemTime) -> bool {
        !self.trusted.is_empty() && now <= self.stale_at
    }
}

/// One key in AddPend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAnchor {
    /// The key tag.
    pub tag: u16,
    /// The earliest time the key becomes trusted: the last success, plus the part of the hold-down
    /// that is left. The first refresh that validates after it makes the key Valid. A start counts
    /// one refresh interval of a stop at the most, so after a longer stop the first refresh that
    /// validates moves this time later.
    pub trusted_from: SystemTime,
}

/// Why a refresh of the root's key set failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorProblem {
    /// No set came back: no answer, a failure code, or a reply with no DNSKEY record.
    NoKeySet,
    /// A set came back, and no trusted key signed it.
    Unsigned,
    /// The check ran out of its crypto budget before it could decide.
    Budget,
    /// The resolver was at half its capacity, so the task did not ask.
    Skipped,
}

impl AnchorProblem {
    /// The `outcome` label of `dns_trust_anchor_refreshes_total`. A refresh that validated counts
    /// as `validated`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoKeySet => "failed",
            Self::Unsigned => "unvalidated",
            Self::Budget => "budget",
            Self::Skipped => "skipped",
        }
    }

    /// The sentence the health report gives.
    #[must_use]
    pub fn text(self) -> &'static str {
        match self {
            Self::NoKeySet => "no root key set came back",
            Self::Unsigned => "no trusted key signed the root's key set",
            Self::Budget => "the check of the root's key set ran out of its crypto budget",
            Self::Skipped => "the resolver was too busy to ask for the root's key set",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn report(at: SystemTime) -> AnchorReport {
        AnchorReport {
            trusted: vec![20326, 38696],
            pending: Vec::new(),
            deleted: false,
            last_success: Some(at),
            stale_at: at + Duration::from_secs(3 * 86_400),
            problem: None,
            damaged: false,
            states: AnchorStates {
                valid: 2,
                ..AnchorStates::default()
            },
        }
    }

    /// No trusted key and a stale report each make a report not ok, and nothing else does.
    #[test]
    fn ok_follows_its_two_causes() {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_467_200);
        let stale_at = report(at).stale_at;
        assert!(report(at).ok(at));
        assert!(report(at).ok(stale_at));
        assert!(!report(at).ok(stale_at + Duration::from_secs(1)));

        let none = AnchorReport {
            trusted: Vec::new(),
            ..report(at)
        };
        assert!(!none.ok(at));
        let deleted = AnchorReport {
            trusted: Vec::new(),
            deleted: true,
            ..report(at)
        };
        assert!(!deleted.ok(at));

        let failed = AnchorReport {
            problem: Some(AnchorProblem::Unsigned),
            damaged: true,
            ..report(at)
        };
        assert!(failed.ok(at));
    }
}
