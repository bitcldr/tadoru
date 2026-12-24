//! The signed zone of RFC 4035 appendix A, through the whole check. Its signatures were made by
//! others, so they judge the octets that this server signs and checks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use dns_proto::text::{Word, name_of};
use dns_proto::{Class, Name, RData, Record, RecordType, Rrsig, Ttl};
use tadoru_core::RecordSet;

use super::{CryptoBudget, Expansion};
use crate::keys::{Sha1, Support, ZoneKeys};
use crate::serial_time::SerialTime;

/// 2004-05-01 00:00:00 UTC. The signatures run from 2004-04-09 to 2004-05-09.
const NOW: u32 = 1_083_369_600;

/// The zone as the RFC prints it, without the page breaks.
fn zone() -> Vec<Record<'static>> {
    let text = include_str!("../../testdata/dnssec/rfc4035-appendix-a.zone");
    let mut records: Vec<Record<'static>> = Vec::new();
    let mut words: Vec<Word> = Vec::new();
    let mut open = false;
    for line in text.lines() {
        if !open && line.starts_with(' ') {
            words.push(Word::new(records.last().unwrap().name.to_string(), false));
        }
        for word in line.split_whitespace() {
            let bare = word.trim_matches(['(', ')']);
            if !bare.is_empty() {
                words.push(Word::new(bare.trim_matches('"'), bare.starts_with('"')));
            }
            open = (open || word.starts_with('(')) && !word.ends_with(')');
        }
        if !open {
            records.push(record(&core::mem::take(&mut words)));
        }
    }
    records
}

/// One record from its words: the owner, the TTL, the class or none, the type and the data.
fn record(words: &[Word]) -> Record<'static> {
    let owner = name_of(&words[0], &Name::root()).unwrap();
    let ttl = Ttl::new(words[1].text().parse().unwrap()).unwrap();
    let at = 2 + usize::from(words[2].text() == "IN");
    let rtype = RecordType::parse(words[at].text()).unwrap();
    let rdata = RData::from_text(rtype, &words[at + 1..], &Name::root()).unwrap();
    Record::new(owner, Class::IN, ttl, rdata)
}

fn set(zone: &[Record<'static>], owner: &Name<'_>, rtype: RecordType) -> RecordSet {
    let records = zone
        .iter()
        .filter(|record| record.name == *owner && record.record_type() == rtype)
        .cloned()
        .collect();
    RecordSet::new(records).unwrap()
}

/// The keys of the zone. It signs with RSA/SHA-1, which only `Sha1::Validate` checks.
fn keys(zone: &[Record<'static>]) -> ZoneKeys {
    let apex = Name::from_text("example").unwrap();
    let keys = set(zone, &apex, RecordType::DNSKEY);
    ZoneKeys::from_secure(&keys, Support::new(Sha1::Validate)).unwrap()
}

fn signatures(zone: &[Record<'static>]) -> Vec<(Record<'static>, Rrsig<'static>)> {
    zone.iter()
        .filter_map(|record| match &record.rdata {
            RData::Rrsig(rrsig) => Some((record.clone(), rrsig.clone())),
            _ => None,
        })
        .collect()
}

/// Every signature of the zone verifies on its own. Among the sets are two of two records, one at
/// the wildcard `*.w.example`, and two HINFO sets in upper case, which stay so (RFC 6840 section
/// 5.1). The octets alone do not show a `*` that is counted as a label, because `*.` and the
/// labels to the right of it are the same owner again. So the count is held to the Labels field.
#[test]
fn every_signature_of_the_example_zone_verifies() {
    let zone = zone();
    assert_eq!(zone.len(), 63);
    let keys = keys(&zone);
    let signatures = signatures(&zone);
    assert_eq!(signatures.len(), 27);
    for (record, rrsig) in signatures {
        let what = format!("{} {}", record.name, rrsig.type_covered());
        let labels = usize::from(rrsig.labels());
        assert_eq!(record.name.rrsig_label_count(), labels, "{what}");
        let tag = rrsig.key_tag();
        let set = set(&zone, &record.name, rrsig.type_covered())
            .with_signatures(vec![record])
            .unwrap();
        let verified = keys
            .verify(&set, SerialTime::new(NOW), &mut CryptoBudget::default())
            .unwrap_or_else(|reason| panic!("{what}: {reason:?}"));
        assert_eq!(verified.key_tag, tag, "{what}");
        assert_eq!(verified.expansion, Expansion::None, "{what}");
    }
}

/// The answer of appendix B.6: the MX set of `*.w.example`, with its signature, at the name
/// `a.z.w.example`.
#[test]
fn the_wildcard_of_the_example_zone_verifies_at_another_name() {
    let zone = zone();
    let star = Name::from_text("*.w.example").unwrap();
    let asked = Name::from_text("a.z.w.example").unwrap();
    let moved = |record: &Record<'static>| Record {
        name: asked.clone(),
        ..record.clone()
    };
    let mail: Vec<_> = zone
        .iter()
        .filter(|record| record.name == star && record.record_type() == RecordType::MX)
        .map(moved)
        .collect();
    let signature: Vec<_> = signatures(&zone)
        .into_iter()
        .filter(|(record, rrsig)| record.name == star && rrsig.type_covered() == RecordType::MX)
        .map(|(record, _)| moved(&record))
        .collect();
    let set = RecordSet::new(mail)
        .unwrap()
        .with_signatures(signature)
        .unwrap();
    let verified = keys(&zone)
        .verify(&set, SerialTime::new(NOW), &mut CryptoBudget::default())
        .unwrap();
    assert_eq!(
        verified.expansion,
        Expansion::Wildcard {
            closest_encloser: Name::from_text("w.example").unwrap(),
        }
    );
}
