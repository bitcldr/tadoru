//! The verdict of the start on a copy, by its mark and its ZONEMD verification, against a table
//! written out here: each mark, each kind of outcome, under `verify` and `require`.

use dns_proto::Serial;
use zone::copy::CopyMark;
use zone::zonemd::{HashAlgorithm, Scheme, ZonemdFailure, ZonemdOutcome};

use super::{Verdict, pair_word, verdict};
use settings::zonemd_check::judge;
use settings::zones::ZonemdPolicy;

fn verified(algorithm: HashAlgorithm) -> ZonemdOutcome {
    ZonemdOutcome::Verified {
        scheme: Scheme::Simple,
        algorithm,
    }
}

fn marked(algorithm: HashAlgorithm) -> CopyMark {
    CopyMark::Verified {
        scheme: Scheme::Simple,
        algorithm,
    }
}

/// The outcomes, each with a name for the table.
fn outcomes() -> Vec<(&'static str, ZonemdOutcome)> {
    vec![
        ("sha384", verified(HashAlgorithm::Sha384)),
        ("sha512", verified(HashAlgorithm::Sha512)),
        ("absent", ZonemdOutcome::Absent),
        (
            "unsupported",
            ZonemdOutcome::Unsupported {
                pairs: vec![(241, 1)],
            },
        ),
        (
            "digest",
            ZonemdOutcome::Failed(ZonemdFailure::Digest {
                scheme: Scheme::Simple,
                algorithm: HashAlgorithm::Sha384,
            }),
        ),
        (
            "serial",
            ZonemdOutcome::Failed(ZonemdFailure::Serial {
                zonemd: Serial::new(1),
                soa: Serial::new(2),
            }),
        ),
    ]
}

/// A copy marked `verified 1 1` loads where it verifies by SHA-384 alone. Every other outcome, a
/// verification by SHA-512 among them, is damage, under both values. Break: a verified copy that
/// fails taken as unmarked, which serves it, or the pair of the mark not compared.
#[test]
fn a_copy_marked_verified_needs_the_same_pair() {
    let mark = Some(marked(HashAlgorithm::Sha384));
    for policy in [ZonemdPolicy::Verify, ZonemdPolicy::Require] {
        for (name, outcome) in outcomes() {
            let expected = match name {
                "sha384" => Verdict::Goes,
                _ => Verdict::Damaged,
            };
            let found = verdict(mark, &outcome, judge(policy, &outcome));
            assert_eq!(found, expected, "{policy:?} {name}");
        }
    }
    let mark = Some(marked(HashAlgorithm::Sha512));
    for (name, outcome) in outcomes() {
        let expected = match name {
            "sha512" => Verdict::Goes,
            _ => Verdict::Damaged,
        };
        let found = verdict(mark, &outcome, judge(ZonemdPolicy::Verify, &outcome));
        assert_eq!(found, expected, "sha512 mark, {name}");
    }
}

/// A copy with no mark, or marked `off`, `absent` or `unsupported`, loads where its verification
/// passes under the value in force, and is only doubted where it fails, with the word of the
/// reason: never damage, because no build verified it. Break: an unmarked copy that fails moved
/// aside, `require` judged as `verify`, or a copy that verifies doubted.
#[test]
fn a_copy_that_no_build_verified_is_doubted_and_never_damaged() {
    let table: [(&str, Verdict, Verdict); 6] = [
        ("sha384", Verdict::Goes, Verdict::Goes),
        ("sha512", Verdict::Goes, Verdict::Goes),
        ("absent", Verdict::Goes, Verdict::Doubted("absent")),
        (
            "unsupported",
            Verdict::Goes,
            Verdict::Doubted("unsupported"),
        ),
        (
            "digest",
            Verdict::Doubted("digest"),
            Verdict::Doubted("digest"),
        ),
        (
            "serial",
            Verdict::Doubted("serial"),
            Verdict::Doubted("serial"),
        ),
    ];
    for mark in [
        None,
        Some(CopyMark::Off),
        Some(CopyMark::Absent),
        Some(CopyMark::Unsupported),
    ] {
        for ((name, outcome), (row, under_verify, under_require)) in
            outcomes().into_iter().zip(table)
        {
            assert_eq!(name, row);
            for (policy, expected) in [
                (ZonemdPolicy::Verify, under_verify),
                (ZonemdPolicy::Require, under_require),
            ] {
                let found = verdict(mark, &outcome, judge(policy, &outcome));
                assert_eq!(found, expected, "{mark:?} {policy:?} {name}");
            }
        }
    }
}

/// The pair of a warning reads `1/1`, and `none` where no record decided.
#[test]
fn the_pair_of_a_warning_names_the_numbers() {
    assert_eq!(pair_word(Some((1, 2))), "1/2");
    assert_eq!(pair_word(None), "none");
}
