//! The tests of the judge, the report, the words and the metrics of a ZONEMD verification.

use super::*;
use zone::zonemd::{HashAlgorithm, Scheme};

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

/// The verification of a copy of the root counts its records, reads the records of its signer, and
/// hashes it. A root with a ZONEMD of its serial and a wrong digest fails as a digest. Break: the
/// count of the records 0.
#[test]
fn the_verification_of_a_root_counts_its_records() {
    let mut records = vec![
        record(
            ". 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 9 1800 900 604800 86400",
        ),
        record(". 518400 IN NS a.root-servers.net."),
        record("a.root-servers.net. 518400 IN A 198.41.0.4"),
    ];
    records.push(record(&format!(
        ". 86400 IN ZONEMD 9 1 1 {}",
        "ab".repeat(48)
    )));
    let root = zone::copy::RootRecords::whole(zone::ZoneId::new("root").unwrap(), records).unwrap();
    let verification = Verification::of_root(&root);
    assert_eq!(verification.records, 4);
    assert!(verification.hashed);
    assert!(
        matches!(
            verification.outcome,
            ZonemdOutcome::Failed(ZonemdFailure::Digest { .. })
        ),
        "{verification:?}"
    );
}
