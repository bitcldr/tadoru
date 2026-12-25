use std::time::Duration;

use super::*;

/// Each reason has a label of its own, because an operator tells a broken chain from a missing
/// signature by it.
#[test]
fn each_reason_has_its_label() {
    let cases = [
        (NoProof::NoSignature, "no-signature"),
        (ProofError::NotSigned.into(), "not-signed"),
        (ProofError::Outside.into(), "outside"),
        (ProofError::Gap.into(), "gap"),
        (ProofError::HashMet.into(), "hash-met"),
    ];
    for (why, label) in cases {
        assert_eq!(why.label(), label);
    }
}

/// The first failure warns, and then the first one a minute after the last line.
#[test]
fn a_warning_comes_once_a_minute() {
    let warnings = ProofWarnings::default();
    let at = |seconds| warnings.epoch + Duration::from_secs(seconds);
    let due: Vec<bool> = [0, 0, 59, 60, 61, 119, 120]
        .into_iter()
        .map(|seconds| warnings.due(at(seconds)))
        .collect();
    assert_eq!(due, [true, false, false, true, false, false, true]);
}
