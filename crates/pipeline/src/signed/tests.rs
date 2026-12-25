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

/// The sets of a name are found in one walk of its records, however many the first set holds.
#[test]
fn the_runs_of_a_name_read_each_record_a_fixed_number_of_times() {
    let records: Vec<u8> = [vec![1; 1_000], vec![2; 1_000]].concat();
    let visits = std::cell::Cell::new(0);
    let lengths: Vec<usize> = super::runs(&records, |record| {
        visits.set(visits.get() + 1);
        *record
    })
    .map(<[u8]>::len)
    .collect();
    assert_eq!(lengths, [1_000, 1_000]);
    assert!(visits.get() <= 2 * records.len(), "{}", visits.get());
}
