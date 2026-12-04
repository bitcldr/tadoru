//! The ZONEMD verification of a copy in a try (RFC 8976), between its build and its load: the
//! verification itself, which runs on a blocking thread beside the build, the judge of its outcome
//! under the value of `zonemd`, the mark that the copy keeps, and the report, the words and the
//! metrics of each verification.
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
//! Under `off` no verification runs, and the copy loads with the mark `off`. A secondary runs no
//! DNSSEC part, so its report says `dnssec: false`.

use std::fmt;
use std::time::{Duration, SystemTime};

use config::zones::ZonemdPolicy;
use dns_proto::Serial;
use metrics::{counter, histogram};
use zone::copy::{Copy, CopyMark, CopyTransferKind, CopyVerification, VerificationOutcome};
use zone::zonemd::{
    HashAlgorithm, REASON_ABSENT, REASON_UNSUPPORTED, ZonemdFailure, ZonemdOutcome,
};

/// What the verification of one copy found, with the records that it read, the time that it
/// took, and whether it computed a digest of the copy.
#[derive(Debug, Clone)]
pub(super) struct Verification {
    pub(super) outcome: ZonemdOutcome,
    pub(super) records: usize,
    pub(super) took: Duration,
    pub(super) hashed: bool,
}

impl Verification {
    /// The verification of `copy`, over the records as its primary sent them. It hashes the copy,
    /// so it runs on a blocking thread.
    pub(super) fn of(copy: &Copy) -> Self {
        let started = std::time::Instant::now();
        let (outcome, hashed) = copy.verify_zonemd_hashing();
        Self {
            outcome,
            records: copy.received().count(),
            took: started.elapsed(),
            hashed,
        }
    }
}

/// A verification judged under the value of `zonemd` of its try, with its report. It is counted
/// in the metrics already.
#[derive(Debug, Clone)]
pub(super) struct Judged {
    pub(super) verification: Verification,
    /// The mark of the copy, or the word of the reason of its refusal.
    pub(super) judged: Result<CopyMark, &'static str>,
    pub(super) reported: CopyVerification,
}

/// Judge `verification` of the copy at `serial` under `policy`, report it at `at`, and count it in
/// the three metrics. It runs on the blocking thread of the verification, so a verification that
/// ends past the time of its try still counts.
pub(super) fn judged(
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

/// A copy that its verification refused: its serial, the transfer that brought it, the word of
/// its reason and the words of the server about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Refusal {
    pub(super) serial: Serial,
    pub(super) transfer: CopyTransferKind,
    pub(super) reason: &'static str,
    pub(super) detail: String,
}

/// The words that `last_try` holds: `zonemd: digest, the SHA-384 digest of 4,210 records does not
/// match`.
impl fmt::Display for Refusal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "zonemd: {}, {}", self.reason, self.detail)
    }
}

/// The mark of a copy whose verification found `outcome`, under `policy`, or the word of the reason
/// of its refusal. `policy` is never `off`: under `off` no verification runs.
pub(super) fn judge(
    policy: ZonemdPolicy,
    outcome: &ZonemdOutcome,
) -> Result<CopyMark, &'static str> {
    let required = policy == ZonemdPolicy::Require;
    match outcome {
        ZonemdOutcome::Failed(failure) => Err(failure.reason()),
        ZonemdOutcome::Absent if required => Err(REASON_ABSENT),
        ZonemdOutcome::Unsupported { .. } if required => Err(REASON_UNSUPPORTED),
        outcome => CopyMark::of(outcome).ok_or(REASON_ABSENT),
    }
}

/// The report of `verification` of the copy at `serial`, at `at`, whose judge gave `judged`.
pub(super) fn report(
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
    let pair = match &verification.outcome {
        ZonemdOutcome::Verified { scheme, algorithm }
        | ZonemdOutcome::Failed(
            ZonemdFailure::Digest { scheme, algorithm }
            | ZonemdFailure::Twice { scheme, algorithm },
        ) => Some((scheme.value(), algorithm.value())),
        _ => None,
    };
    CopyVerification {
        at,
        serial,
        outcome,
        pair,
        dnssec: false,
        detail: detail(verification),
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
pub(super) fn pairs_of(pairs: &[(u8, u8)]) -> String {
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
pub(super) fn count(verification: &Verification, reported: &CopyVerification) {
    counter!(config::telemetry::ZONEMD_VERIFICATIONS, "outcome" => reported.outcome.as_str())
        .increment(1);
    if let Some(reason) = reported.outcome.reason() {
        counter!(config::telemetry::ZONEMD_REFUSALS, config::telemetry::REASON => reason)
            .increment(1);
    }
    if verification.hashed {
        histogram!(config::telemetry::ZONEMD_SECONDS).record(verification.took.as_secs_f64());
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

    fn verified(algorithm: HashAlgorithm) -> ZonemdOutcome {
        ZonemdOutcome::Verified {
            scheme: Scheme::Simple,
            algorithm,
        }
    }

    /// Every failure of the verification, one of each reason.
    fn failures() -> Vec<(ZonemdFailure, &'static str)> {
        let pair = (Scheme::Simple, HashAlgorithm::Sha384);
        vec![
            (
                ZonemdFailure::Digest {
                    scheme: pair.0,
                    algorithm: pair.1,
                },
                "digest",
            ),
            (
                ZonemdFailure::Serial {
                    zonemd: Serial::new(1),
                    soa: Serial::new(2),
                },
                "serial",
            ),
            (
                ZonemdFailure::Length {
                    algorithm: pair.1,
                    octets: 47,
                },
                "length",
            ),
            (
                ZonemdFailure::Twice {
                    scheme: pair.0,
                    algorithm: pair.1,
                },
                "twice",
            ),
            (ZonemdFailure::Malformed { octets: 5 }, "malformed"),
            (ZonemdFailure::NoSoa { count: 0 }, "soa"),
        ]
    }

    /// The table of what a copy needs to load, for each outcome under `verify` and `require`, and
    /// the word of each reason of a refusal. Break: `require` judged as `verify`, or a failure
    /// that loads under `verify`.
    #[test]
    fn the_judge_follows_the_table_of_the_setting() {
        let sha384 = CopyMark::Verified {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        };
        let unsupported = ZonemdOutcome::Unsupported {
            pairs: vec![(241, 1)],
        };
        for policy in [ZonemdPolicy::Verify, ZonemdPolicy::Require] {
            assert_eq!(judge(policy, &verified(HashAlgorithm::Sha384)), Ok(sha384));
            for (failure, word) in failures() {
                assert_eq!(judge(policy, &ZonemdOutcome::Failed(failure)), Err(word));
            }
        }
        assert_eq!(
            judge(ZonemdPolicy::Verify, &ZonemdOutcome::Absent),
            Ok(CopyMark::Absent)
        );
        assert_eq!(
            judge(ZonemdPolicy::Verify, &unsupported),
            Ok(CopyMark::Unsupported)
        );
        assert_eq!(
            judge(ZonemdPolicy::Require, &ZonemdOutcome::Absent),
            Err("absent")
        );
        assert_eq!(
            judge(ZonemdPolicy::Require, &unsupported),
            Err("unsupported")
        );
    }

    /// The report holds the outcome, the pair that decided, and the words of the server: the
    /// count of records with a comma, and the words of each failure. Break: the count without its
    /// comma, or the pair of a record that did not decide.
    #[test]
    fn the_report_names_the_outcome_the_pair_and_the_detail() {
        let at = SystemTime::UNIX_EPOCH;
        let serial = Serial::new(7);
        let of = |outcome: ZonemdOutcome, records: usize| Verification {
            outcome,
            records,
            took: Duration::from_millis(3),
            hashed: false,
        };
        let one = of(verified(HashAlgorithm::Sha384), 4210);
        let reported = report(&one, judge(ZonemdPolicy::Verify, &one.outcome), serial, at);
        assert_eq!(reported.outcome, VerificationOutcome::Verified);
        assert_eq!(reported.pair, Some((1, 1)));
        assert_eq!(
            reported.detail,
            "the SHA-384 digest of 4,210 records matches"
        );
        assert!(!reported.dnssec);

        let wrong = of(
            ZonemdOutcome::Failed(ZonemdFailure::Digest {
                scheme: Scheme::Simple,
                algorithm: HashAlgorithm::Sha512,
            }),
            1_234_567,
        );
        let reported = report(
            &wrong,
            judge(ZonemdPolicy::Verify, &wrong.outcome),
            serial,
            at,
        );
        assert_eq!(
            reported.outcome,
            VerificationOutcome::Refused { reason: "digest" }
        );
        assert_eq!(reported.pair, Some((1, 2)));
        assert_eq!(
            reported.detail,
            "the SHA-512 digest of 1,234,567 records does not match"
        );

        let absent = of(ZonemdOutcome::Absent, 12);
        let required = report(
            &absent,
            judge(ZonemdPolicy::Require, &absent.outcome),
            serial,
            at,
        );
        assert_eq!(
            required.outcome,
            VerificationOutcome::Refused { reason: "absent" }
        );
        assert_eq!(required.pair, None);
        let loaded = report(
            &absent,
            judge(ZonemdPolicy::Verify, &absent.outcome),
            serial,
            at,
        );
        assert_eq!(loaded.outcome, VerificationOutcome::Absent);
        assert_eq!(loaded.detail, "the apex holds no ZONEMD record");

        let private = of(
            ZonemdOutcome::Unsupported {
                pairs: vec![(1, 240), (241, 1)],
            },
            12,
        );
        let loaded = report(
            &private,
            judge(ZonemdPolicy::Verify, &private.outcome),
            serial,
            at,
        );
        assert_eq!(loaded.outcome, VerificationOutcome::Unsupported);
        assert!(
            loaded.detail.ends_with("of the pairs 1/240, 241/1"),
            "{}",
            loaded.detail
        );

        for (failure, word) in failures() {
            let failed = of(ZonemdOutcome::Failed(failure.clone()), 12);
            let reported = report(
                &failed,
                judge(ZonemdPolicy::Verify, &failed.outcome),
                serial,
                at,
            );
            assert_eq!(reported.outcome.reason(), Some(word));
            if word != "digest" {
                assert_eq!(reported.detail, failure.to_string());
            }
        }
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1000), "1,000");
        let refusal = Refusal {
            serial,
            transfer: CopyTransferKind::Axfr,
            reason: "digest",
            detail: String::from("the SHA-384 digest of 4,210 records does not match"),
        };
        assert_eq!(
            refusal.to_string(),
            "zonemd: digest, the SHA-384 digest of 4,210 records does not match"
        );
    }

    /// Each verification counts once by its outcome, a refusal counts by its reason, and only a
    /// verification that hashed counts its time. Break: count the time of an absent ZONEMD, or a
    /// refusal under `outcome` alone.
    #[test]
    fn each_verification_counts_in_the_three_metrics() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let at = SystemTime::UNIX_EPOCH;
        metrics::with_local_recorder(&recorder, || {
            for (outcome, policy) in [
                (verified(HashAlgorithm::Sha384), ZonemdPolicy::Verify),
                (ZonemdOutcome::Absent, ZonemdPolicy::Verify),
                (ZonemdOutcome::Absent, ZonemdPolicy::Require),
                (
                    ZonemdOutcome::Failed(ZonemdFailure::Digest {
                        scheme: Scheme::Simple,
                        algorithm: HashAlgorithm::Sha384,
                    }),
                    ZonemdPolicy::Verify,
                ),
                (
                    ZonemdOutcome::Failed(ZonemdFailure::Serial {
                        zonemd: Serial::new(1),
                        soa: Serial::new(2),
                    }),
                    ZonemdPolicy::Verify,
                ),
            ] {
                let hashed = matches!(
                    outcome,
                    ZonemdOutcome::Verified { .. }
                        | ZonemdOutcome::Failed(ZonemdFailure::Digest { .. })
                );
                let verification = Verification {
                    outcome,
                    records: 4,
                    took: Duration::from_millis(2),
                    hashed,
                };
                judged(policy, verification, Serial::new(1), at);
            }
        });
        let text = handle.render();
        for (line, value) in [
            (r#"dns_zonemd_verifications_total{outcome="verified"}"#, 1),
            (r#"dns_zonemd_verifications_total{outcome="absent"}"#, 1),
            (r#"dns_zonemd_verifications_total{outcome="refused"}"#, 3),
            (r#"dns_zonemd_refusals_total{reason="absent"}"#, 1),
            (r#"dns_zonemd_refusals_total{reason="digest"}"#, 1),
            (r#"dns_zonemd_refusals_total{reason="serial"}"#, 1),
            ("dns_zonemd_verification_seconds_count", 2),
        ] {
            assert!(
                text.contains(&format!("{line} {value}\n")),
                "{line}: {text}"
            );
        }
    }

    /// The record of a line `owner ttl IN type data...` whose data has no quoted word.
    fn record(line: &str) -> dns_proto::Record<'static> {
        use dns_proto::text::Word;
        let words: Vec<&str> = line.split_whitespace().collect();
        let [owner, ttl, "IN", rtype, data @ ..] = &words[..] else {
            panic!("{line}");
        };
        let rtype = dns_proto::RecordType::parse(rtype).unwrap();
        let data: Vec<Word> = data.iter().map(|word| Word::new(*word, false)).collect();
        dns_proto::Record::new(
            dns_proto::Name::from_text(owner).unwrap(),
            dns_proto::Class::IN,
            dns_proto::Ttl::new(ttl.parse().unwrap()).unwrap(),
            dns_proto::RData::from_text(rtype, &data, &dns_proto::Name::root()).unwrap(),
        )
    }

    /// A copy whose apex holds a SHA-384 record of a wrong serial, then a SHA-512 record of the
    /// serial of its SOA and a wrong digest, goes through the verifier of the zone: the reason is
    /// `serial`, of the first record in canonical order, and the verification still hashed, so the
    /// histogram counts its time. The control: a copy with the wrong serial alone hashes nothing.
    /// Break: whether it hashed taken from the outcome.
    #[test]
    fn a_verification_that_hashed_counts_its_time_whatever_its_reason() {
        let apex = dns_proto::Name::from_text("copy.test.").unwrap();
        let copy_of = |zonemd: &[String]| {
            let mut records = vec![
                record("copy.test. 300 IN SOA ns.copy.test. admin.copy.test. 7 300 60 7200 300"),
                record("copy.test. 300 IN NS ns.copy.test."),
                record("ns.copy.test. 300 IN A 192.0.2.5"),
            ];
            records.extend(zonemd.iter().map(|line| record(line)));
            Copy::whole(
                zone::ZoneId::new("copy-test").unwrap(),
                apex.clone(),
                records,
            )
            .unwrap()
        };
        let wrong_serial = format!("copy.test. 300 IN ZONEMD 6 1 1 {}", "ab".repeat(48));
        let wrong_digest = format!("copy.test. 300 IN ZONEMD 7 1 2 {}", "cd".repeat(64));
        let mixed = Verification::of(&copy_of(&[wrong_serial.clone(), wrong_digest]));
        assert!(
            matches!(
                mixed.outcome,
                ZonemdOutcome::Failed(ZonemdFailure::Serial { .. })
            ),
            "{mixed:?}"
        );
        assert!(mixed.hashed);
        let alone = Verification::of(&copy_of(&[wrong_serial]));
        assert!(!alone.hashed, "{alone:?}");

        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let at = SystemTime::UNIX_EPOCH;
        metrics::with_local_recorder(&recorder, || {
            let counted = judged(ZonemdPolicy::Verify, mixed, Serial::new(7), at);
            assert_eq!(counted.judged, Err("serial"));
            judged(ZonemdPolicy::Verify, alone, Serial::new(7), at);
        });
        let text = handle.render();
        assert!(
            text.contains("dns_zonemd_verification_seconds_count 1\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_zonemd_refusals_total{reason=\"serial\"} 2\n"),
            "{text}"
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
