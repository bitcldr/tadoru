//! Fuzz the DNSSEC signature check: keys, signatures and sets from a zone nobody here controls.
//!
//! The first four bytes are the time the check runs at, as the 32-bit serial time of RFC 4034, and
//! the rest is a reply. The DNSKEY records of its answer section are the key set, and every key is
//! its own anchor, so a set whose own signature holds becomes the zone's keys. The first other set
//! of the answer section is checked with them. Every revocation the set makes is read too. Each
//! input runs twice, once under each `dnssec_sha1` word, so the SHA-1 algorithms reach the crypto.
//!
//! Besides never panicking, the check holds its bounds (ADR-048): no set spends more than
//! `per_set` crypto calls, and no resolution more than `calls` in all or `failures` that failed.

#![no_main]

use ariadne_core::RecordSet;
use dns_proto::{Message, RData, Record, RecordType};
use libfuzzer_sys::fuzz_target;
use resolver::{CandidateKeys, CryptoBudget, DsMatch, SerialTime, Sha1, Support};

fuzz_target!(|data: &[u8]| {
    let Some((time, bytes)) = data.split_first_chunk::<4>() else {
        return;
    };
    let Ok(reply) = Message::parse(bytes) else {
        return;
    };
    let now = SerialTime::new(u32::from_be_bytes(*time));
    let answers: Vec<Record<'static>> = reply
        .answers
        .iter()
        .map(|record| record.clone().into_owned())
        .collect();

    let Some(keys) = signed_set(&answers, |record| {
        record.record_type() == RecordType::DNSKEY
    }) else {
        return;
    };
    for sha1 in [Sha1::Insecure, Sha1::Validate] {
        let Some(candidates) = CandidateKeys::new(&keys, Support::new(sha1)) else {
            continue;
        };
        let mut budget = CryptoBudget::default();
        let limits = budget.limits();
        check(&keys, candidates, &answers, now, &mut budget);
        // After every path, the early returns included: an overspend in a revocation or in the key
        // set is caught here as well.
        assert!(
            budget.calls() <= limits.calls,
            "the resolution passed calls"
        );
        assert!(
            budget.failures() <= limits.failures,
            "the resolution passed failures"
        );
    }
});

/// Revocations, the key set, and the first other set, each held to `per_set`.
fn check(
    keys: &RecordSet,
    candidates: CandidateKeys,
    answers: &[Record<'static>],
    now: SerialTime,
    budget: &mut CryptoBudget,
) {
    let per_set = budget.limits().per_set;
    let anchors: Vec<_> = keys
        .rdata()
        .iter()
        .filter_map(|rdata| match rdata {
            RData::Dnskey(key) => Some(key.clone()),
            _ => None,
        })
        .collect();
    for anchor in &anchors {
        let before = budget.calls();
        let _ = candidates.revocation(anchor, now, budget);
        assert!(
            budget.calls() - before <= per_set,
            "one revocation passed per_set"
        );
    }

    let DsMatch::Matched(entry) = candidates.match_anchor(&anchors) else {
        return;
    };
    let before = budget.calls();
    let authenticated = entry.authenticate(now, budget);
    assert!(
        budget.calls() - before <= per_set,
        "the key set passed per_set"
    );
    let Ok((zone_keys, _)) = authenticated else {
        return;
    };

    let owner = answers
        .iter()
        .find(|record| !matches!(record.record_type(), RecordType::DNSKEY | RecordType::RRSIG));
    let Some(first) = owner else {
        return;
    };
    let (name, rtype) = (first.name.clone(), first.record_type());
    let Some(set) = signed_set(answers, |record| {
        record.name == name && record.record_type() == rtype
    }) else {
        return;
    };
    let before = budget.calls();
    let _ = zone_keys.verify(&set, now, budget);
    assert!(budget.calls() - before <= per_set, "one set passed per_set");
}

/// The records `wanted` picks, of the owner, class and type of the first, as a set with the
/// signatures over it.
fn signed_set(
    answers: &[Record<'static>],
    wanted: impl Fn(&Record<'static>) -> bool,
) -> Option<RecordSet> {
    let first = answers.iter().find(|record| wanted(record))?;
    let (name, class, rtype) = (first.name.clone(), first.class, first.record_type());
    let records: Vec<Record<'static>> = answers
        .iter()
        .filter(|record| {
            record.name == name && record.class == class && record.record_type() == rtype
        })
        .cloned()
        .collect();
    let signatures: Vec<Record<'static>> = answers
        .iter()
        .filter(|record| {
            record.name == name
                && record.class == class
                && matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == rtype)
        })
        .cloned()
        .collect();
    RecordSet::new(records)?.with_signatures(signatures)
}
