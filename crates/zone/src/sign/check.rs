//! A check of each signature of a signed zone, for tests of this crate and of those that sign with a
//! real key. It takes the sets from what the zone serves and not from the list of the signer.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use dns_proto::{RData, Record, RecordType, Rrsig, Serial};

use super::{Covered, ZoneKey};
use crate::Zone;
use crate::digest::wire_form;

pub(super) fn rrsigs(zone: &Zone) -> impl Iterator<Item = (&Record<'static>, &Rrsig<'static>)> {
    zone.signed()
        .unwrap()
        .owners
        .values()
        .flatten()
        .filter_map(|record| match &record.rdata {
            RData::Rrsig(rrsig) => Some((record, rrsig)),
            _ => None,
        })
}

/// What `rrsig` covers over `records`, by RFC 4034 section 3.1.8.1, for a zone with no name under
/// a wildcard. The fields and the order are written here by hand. The canonical form of the data
/// comes from `dns-proto`, as in the signer, so this is no check of that form.
pub(super) fn octets(rrsig: &Rrsig<'_>, records: &[&Record<'static>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(rrsig.type_covered().value().to_be_bytes());
    out.extend([rrsig.algorithm().value(), rrsig.labels()]);
    out.extend(rrsig.original_ttl().to_be_bytes());
    out.extend(rrsig.signature_expiration().to_be_bytes());
    out.extend(rrsig.signature_inception().to_be_bytes());
    out.extend(rrsig.key_tag().to_be_bytes());
    out.extend(rrsig.signer_name().wire().to_ascii_lowercase());
    let data: BTreeSet<Vec<u8>> = records
        .iter()
        .map(|record| {
            let mut data = Vec::new();
            record.rdata.write_canonical(&mut data).unwrap();
            data
        })
        .collect();
    for data in data {
        out.extend(records[0].name.wire().to_ascii_lowercase());
        out.extend(rrsig.type_covered().value().to_be_bytes());
        out.extend([0, 1]);
        out.extend(rrsig.original_ttl().to_be_bytes());
        out.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend(data);
    }
    out
}

/// Every set that must have a signature has one good one by each key that signs it, whose fields
/// are right at `now`, and there is no other. The sets come from the records that the zone serves
/// and its cuts, and not from the list of the signer.
///
/// `made` says whether a signature is one of a key over some octets ([`ZoneKey::made`]).
///
/// # Panics
///
/// At the first set or signature that is not right.
pub fn signatures<K: ZoneKey>(
    zone: &Zone,
    keys: &[K],
    now: u64,
    made: impl Fn(&K, &[u8], &[u8]) -> bool,
) {
    let mut sets: std::collections::BTreeMap<(Vec<u8>, u16), Vec<&Record<'static>>> =
        std::collections::BTreeMap::new();
    for record in zone.served_records() {
        let rtype = record.record_type();
        let signed = match zone.cut_at_or_above(&record.name) {
            Some(cut) => {
                cut.ns()[0].name == record.name
                    && [RecordType::DS, RecordType::NSEC].contains(&rtype)
            }
            None => rtype != RecordType::RRSIG,
        };
        if signed {
            let key = (record.name.wire().to_ascii_lowercase(), rtype.value());
            sets.entry(key).or_default().push(record);
        }
    }
    let mut good = 0;
    for ((owner, rtype), records) in &sets {
        let covered = match *rtype {
            48 => Covered::Keys,
            _ => Covered::Rest,
        };
        let signers = keys.iter().filter(|key| key.signs(covered));
        for key in signers {
            let found = rrsigs(zone)
                .filter(|(record, rrsig)| {
                    record.name.wire().to_ascii_lowercase() == *owner
                        && rrsig.type_covered().value() == *rtype
                        && rrsig.key_tag() == key.dnskey().key_tag()
                        && made(key, &octets(rrsig, records), rrsig.signature())
                })
                .collect::<Vec<_>>();
            assert_eq!(found.len(), 1, "{} {rtype}", records[0].name);
            let (record, rrsig) = found[0];
            assert_eq!(record.name.wire(), records[0].name.wire());
            assert_eq!(record.ttl, records[0].ttl);
            assert_eq!(rrsig.original_ttl(), records[0].ttl.seconds());
            assert_eq!(rrsig.signer_name().wire(), zone.apex().wire());
            // A wildcard label counts, but for the first one of the owner (RFC 4034 section 3.1.3).
            let owner = records[0].name.to_string();
            let owner = owner.trim_end_matches('.');
            let labels = owner.strip_prefix("*.").unwrap_or(owner).split('.').count();
            assert_eq!(usize::from(rrsig.labels()), labels);
            assert!(u64::from(rrsig.signature_inception()) <= now);
            assert!(u64::from(rrsig.signature_expiration()) > now);
            good += 1;
        }
    }
    assert_eq!(rrsigs(zone).count(), good, "no other signature");
}

/// What a zone serves, with no time and no signature, and with no serial.
pub fn unsigned_form(zone: &Zone) -> Vec<Vec<u8>> {
    let mut forms: Vec<Vec<u8>> = zone
        .served_records()
        .cloned()
        .map(|mut record| {
            match &mut record.rdata {
                RData::Rrsig(rrsig) => {
                    *rrsig = Rrsig::new(
                        rrsig.type_covered(),
                        rrsig.algorithm(),
                        rrsig.labels(),
                        rrsig.original_ttl(),
                        0,
                        0,
                        rrsig.key_tag(),
                        rrsig.signer_name().clone(),
                        Vec::new(),
                    );
                }
                RData::Soa(soa) => soa.serial = Serial::new(0),
                _ => {}
            }
            wire_form(&record)
        })
        .collect();
    forms.sort();
    forms
}
