//! Fuzz the planner of denial proofs: NSEC and NSEC3 records from a zone nobody here controls.
//!
//! The low two bits of the first byte choose the claim: 0 is NXDOMAIN, 1 is NODATA, 2 is a wildcard
//! answer, and 3 is an unsigned cut. The rest of the byte says how many labels above the name the
//! wildcard's encloser sits, one at the least. The rest is a reply. Its question names
//! the claim's name and type, and its authority section is the evidence. `plan` never panics,
//! never spends past the hash bound, never names more than three sets, and names no set without a
//! signature of its zone.

#![no_main]

use tadoru_core::{Evidence, RecordSet};
use dns_proto::{Message, RData, Record, RecordType};
use libfuzzer_sys::fuzz_target;
use resolver::CryptoBudget;
use resolver::denial::{Claim, plan};

fuzz_target!(|data: &[u8]| {
    let Some((&control, bytes)) = data.split_first() else {
        return;
    };
    let Ok(reply) = Message::parse(bytes) else {
        return;
    };
    let Some(question) = reply.questions.first() else {
        return;
    };
    let name = question.name.clone().into_owned();
    let mut encloser = name.parent().map(|parent| parent.into_owned());
    for _ in 0..(control >> 2) {
        match encloser.as_ref().and_then(|at| at.parent()) {
            Some(up) => encloser = Some(up.into_owned()),
            None => break,
        }
    }
    let claim = match (control % 4, &encloser) {
        (0, _) => Claim::NoName { name: &name },
        (1, _) => Claim::NoData {
            name: &name,
            qtype: question.qtype,
        },
        (2, Some(encloser)) => Claim::Wildcard {
            name: &name,
            closest_encloser: encloser,
        },
        (2, None) => return,
        _ => Claim::Unsigned { cut: &name },
    };

    let authorities: Vec<Record<'static>> = reply
        .authorities
        .iter()
        .map(|record| record.clone().into_owned())
        .collect();
    let sets: Vec<RecordSet> = groups(&authorities);
    let Some(evidence) = Evidence::new(sets, vec![]) else {
        return;
    };
    let mut budget = CryptoBudget::default();
    let limits = budget.limits();
    if let Ok(plan) = plan(claim, &evidence, &mut budget) {
        assert!(plan.uses().len() <= 3, "{} sets", plan.uses().len());
        let signed = |set: &RecordSet| {
            let mut signatures = set.signatures().iter();
            signatures.any(|rrsig| rrsig.signer_name() == plan.zone())
        };
        assert!(plan.uses().iter().all(|set| signed(set)), "a set of another zone");
    }
    assert!(
        budget.hashes() <= limits.hashes,
        "{} hashes",
        budget.hashes()
    );
    assert_eq!(budget.calls(), 0, "planning checks no signature");
});

/// The NSEC and NSEC3 sets of the section, each with the signatures over it, by owner, class and
/// type. No cap: the readers give sixteen at most, and the planner meets more here.
fn groups(records: &[Record<'static>]) -> Vec<RecordSet> {
    let mut keys: Vec<(dns_proto::Name<'static>, dns_proto::Class, RecordType)> = Vec::new();
    for record in records {
        let key = (record.name.clone(), record.class, record.record_type());
        if matches!(key.2, RecordType::NSEC | RecordType::NSEC3) && !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys.into_iter()
        .filter_map(|(owner, class, rtype)| {
            let members: Vec<Record<'static>> = records
                .iter()
                .filter(|record| {
                    record.name == owner && record.class == class && record.record_type() == rtype
                })
                .cloned()
                .collect();
            let signatures: Vec<Record<'static>> = records
                .iter()
                .filter(|record| {
                    record.name == owner
                        && record.class == class
                        && matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == rtype)
                })
                .cloned()
                .collect();
            RecordSet::new(members)?.with_signatures(signatures)
        })
        .collect()
}
