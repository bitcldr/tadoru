//! The ZONEMD verification of the copy of a secondary (RFC 8976), which a try of the refresh task
//! and the start share: the verification itself, the judge of its outcome under the value of
//! `zonemd`, the mark that the copy keeps, and the report, the words and the metrics of each
//! verification. It verifies the digest alone, and reads no clock but the time it takes. The
//! DNSSEC part of a copy runs before it in the task that loads the copy: that of a local root, and
//! that of a secondary whose parent names its keys. A start runs none.
//!
//! What a copy needs to load:
//!
//! | Outcome     | `verify`                 | `require`               |
//! | ----------- | ------------------------ | ----------------------- |
//! | Verified    | loads, `verified <s> <a>` | loads, `verified <s> <a>` |
//! | Absent      | loads, `absent`          | refused, `absent`       |
//! | Unsupported | loads, `unsupported`     | refused, `unsupported`  |
//! | Failed      | refused, its reason      | refused, its reason     |
//!
//! Under `off` no verification runs, and the copy loads with the mark `off`. The report
//! says `dnssec: false`, which the caller changes where its DNSSEC part proved the apex.

use std::time::{Duration, SystemTime};

use dns_proto::Serial;
use metrics::{counter, histogram};
use zone::copy::{Copy, CopyMark, CopyVerification, RootRecords, VerificationOutcome};
use zone::zonemd::{REASON_ABSENT, REASON_UNSUPPORTED, ZonemdFailure, ZonemdOutcome};

use crate::zones::ZonemdPolicy;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// What the verification of one copy found, with the records that it read, the time that it
/// took, and whether it computed a digest of the copy.
#[derive(Debug, Clone)]
pub struct Verification {
    pub outcome: ZonemdOutcome,
    pub records: usize,
    pub took: Duration,
    pub hashed: bool,
}

impl Verification {
    /// The verification of `copy`, over the records as its primary sent them. It hashes the copy,
    /// so it runs on a blocking thread.
    pub fn of(copy: &Copy) -> Self {
        let started = std::time::Instant::now();
        let (outcome, hashed) = copy.verify_zonemd_hashing();
        Self {
            outcome,
            records: copy.received().count(),
            took: started.elapsed(),
            hashed,
        }
    }

    /// The verification of the copy of a local root, over the records as its source sent them,
    /// those of its signer included. It hashes the copy, so it runs on a blocking thread or on the
    /// thread of a start.
    pub fn of_root(copy: &RootRecords) -> Self {
        let started = std::time::Instant::now();
        let (outcome, hashed) = copy.verify_zonemd_hashing();
        Self {
            outcome,
            records: copy.received_len(),
            took: started.elapsed(),
            hashed,
        }
    }
}

/// A verification judged under a value of `zonemd`, with its report. It is counted in the metrics
/// already.
#[derive(Debug, Clone)]
pub struct Judged {
    pub verification: Verification,
    /// The mark of the copy, or the word of the reason of its refusal.
    pub judged: Result<CopyMark, &'static str>,
    pub reported: CopyVerification,
}

/// Judge `verification` of the copy at `serial` under `policy`, report it at `at`, and count it in
/// the three metrics. A try runs it on the blocking thread of the verification, so a verification
/// that ends past the time of its try still counts.
pub fn judged(
    policy: ZonemdPolicy,
    verification: Verification,
    serial: Serial,
    at: SystemTime,
) -> Judged {
    let judged = judge(policy, &verification.outcome);
    let reported = report(&verification, judged, serial, at);
    count(&verification, &reported);
    Judged {
        verification,
        judged,
        reported,
    }
}

/// The report of the copy at `serial` that the DNSSEC part refused at `at` for `reason`, or that it
/// proved to hold no ZONEMD where `dnssec` holds. It is counted in the metrics. No digest ran, so
/// no seconds count.
pub fn refused(
    reason: &'static str,
    detail: String,
    dnssec: bool,
    serial: Serial,
    at: SystemTime,
) -> CopyVerification {
    let outcome = VerificationOutcome::Refused { reason };
    count_outcome(outcome);
    CopyVerification {
        at,
        serial,
        outcome,
        pair: None,
        dnssec,
        detail,
    }
}

/// The mark of a copy whose verification found `outcome`, under `policy`, or the word of the reason
/// of its refusal. `policy` is never `off`: under `off` no verification runs.
pub fn judge(policy: ZonemdPolicy, outcome: &ZonemdOutcome) -> Result<CopyMark, &'static str> {
    let required = policy == ZonemdPolicy::Require;
    match outcome {
        ZonemdOutcome::Failed(failure) => Err(failure.reason()),
        ZonemdOutcome::Absent if required => Err(REASON_ABSENT),
        ZonemdOutcome::Unsupported { .. } if required => Err(REASON_UNSUPPORTED),
        outcome => CopyMark::of(outcome).ok_or(REASON_ABSENT),
    }
}

/// The report of `verification` of the copy at `serial`, at `at`, whose judge gave `judged`.
pub fn report(
    verification: &Verification,
    judged: Result<CopyMark, &'static str>,
    serial: Serial,
    at: SystemTime,
) -> CopyVerification {
    let outcome = match (judged, &verification.outcome) {
        (Err(reason), _) => VerificationOutcome::Refused { reason },
        (Ok(_), ZonemdOutcome::Verified { .. }) => VerificationOutcome::Verified,
        (Ok(_), ZonemdOutcome::Unsupported { .. }) => VerificationOutcome::Unsupported,
        (Ok(_), ZonemdOutcome::Absent | ZonemdOutcome::Failed(_)) => VerificationOutcome::Absent,
    };
    CopyVerification {
        at,
        serial,
        outcome,
        pair: pair_of(&verification.outcome),
        dnssec: false,
        detail: detail(verification),
    }
}

/// The numbers of the scheme and of the algorithm of the record that decided `outcome`, where one
/// did.
pub fn pair_of(outcome: &ZonemdOutcome) -> Option<(u8, u8)> {
    match outcome {
        ZonemdOutcome::Verified { scheme, algorithm }
        | ZonemdOutcome::Failed(
            ZonemdFailure::Digest { scheme, algorithm }
            | ZonemdFailure::Twice { scheme, algorithm },
        ) => Some((scheme.value(), algorithm.value())),
        _ => None,
    }
}

/// The words of the server about `verification`, such as `the SHA-384 digest of 4,210 records
/// matches`.
fn detail(verification: &Verification) -> String {
    let records = grouped(verification.records);
    match &verification.outcome {
        ZonemdOutcome::Verified { algorithm, .. } => {
            format!("the {algorithm} digest of {records} records matches")
        }
        ZonemdOutcome::Failed(ZonemdFailure::Digest { algorithm, .. }) => {
            format!("the {algorithm} digest of {records} records does not match")
        }
        ZonemdOutcome::Failed(failure) => failure.to_string(),
        ZonemdOutcome::Absent => String::from("the apex holds no ZONEMD record"),
        ZonemdOutcome::Unsupported { pairs } => format!(
            "the apex holds only ZONEMD records that this server cannot verify, of the pairs {}",
            pairs_of(pairs)
        ),
    }
}

/// The pairs of scheme and algorithm, each as `241/1`, with a comma between them.
pub fn pairs_of(pairs: &[(u8, u8)]) -> String {
    let words: Vec<String> = pairs
        .iter()
        .map(|(scheme, algorithm)| format!("{scheme}/{algorithm}"))
        .collect();
    words.join(", ")
}

/// `count` in decimal with a comma between each group of three digits: `4,210`.
fn grouped(count: usize) -> String {
    let digits = count.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Count `verification`, reported as `reported`, in the three metrics.
fn count(verification: &Verification, reported: &CopyVerification) {
    count_outcome(reported.outcome);
    if verification.hashed {
        histogram!(crate::telemetry::ZONEMD_SECONDS).record(verification.took.as_secs_f64());
    }
}

fn count_outcome(outcome: VerificationOutcome) {
    counter!(crate::telemetry::ZONEMD_VERIFICATIONS, "outcome" => outcome.as_str()).increment(1);
    if let Some(reason) = outcome.reason() {
        counter!(crate::telemetry::ZONEMD_REFUSALS, crate::telemetry::REASON => reason)
            .increment(1);
    }
}
