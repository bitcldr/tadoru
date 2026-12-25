//! Data that the tests of this crate and of other crates build a zone with.
//!
//! It only adds to the crate and changes no path of it, so it stands behind the feature
//! `test-support` alone and not behind the debug assertions of the test hooks: the unit tests of
//! another crate build it in release too. A crate turns the feature on in its `[dev-dependencies]`
//! alone.

use std::collections::BTreeMap;

use dns_proto::{Algorithm, Class, RData, Record, RecordType, Rrsig};

use crate::{Zone, key_of};

/// The NSEC chain of `zone` with one signature over each record, for a fixture of a signed form, which
/// [`Zone::with_signed`] takes with a whole chain alone. A signature has the key tag `key_tag`, the
/// algorithm ECDSAP256SHA256 and 64 octets of `octet`, so it verifies against nothing.
pub fn signed_chain(zone: &Zone, key_tag: u16, octet: u8) -> Vec<Record<'static>> {
    signed_records(zone, crate::sign::chain_of(zone), key_tag, octet)
}

/// [`signed_chain`] for the NSEC3 chain of `zone`, with its NSEC3PARAM record.
///
/// The bitmap of an NSEC3 record names RRSIG only where a set of its name is signed, so this has
/// one signature over each set of the source that a signer signs too, but the SOA set, which the
/// caller signs with the DNSKEY set.
pub fn signed_nsec3_chain(zone: &Zone, key_tag: u16, octet: u8) -> Vec<Record<'static>> {
    let mut records = signed_records(zone, crate::sign::nsec3_chain_of(zone), key_tag, octet);
    records.extend(source_signatures(zone, key_tag, octet));
    records
}

fn source_signatures(zone: &Zone, key_tag: u16, octet: u8) -> Vec<Record<'static>> {
    let mut sets = BTreeMap::new();
    let held = zone.names.values().flat_map(|held| &held.records);
    let delegated = zone.cuts.values().flat_map(|cut| &cut.ds);
    for record in held.chain(delegated) {
        if record.record_type() != RecordType::SOA {
            sets.insert((key_of(&record.name), record.record_type().value()), record);
        }
    }
    sets.into_values()
        .map(|record| signature(zone, record, key_tag, octet))
        .collect()
}

/// Each of `records` with a signature before it.
pub(crate) fn signed_records(
    zone: &Zone,
    records: Vec<Record<'static>>,
    key_tag: u16,
    octet: u8,
) -> Vec<Record<'static>> {
    records
        .into_iter()
        .flat_map(|record| [signature(zone, &record, key_tag, octet), record])
        .collect()
}

/// The signature over the set of `record`.
fn signature(zone: &Zone, record: &Record<'_>, key_tag: u16, octet: u8) -> Record<'static> {
    let labels = u8::try_from(record.name.rrsig_label_count()).unwrap_or(u8::MAX);
    let signature = Rrsig::new(
        record.record_type(),
        Algorithm::ECDSAP256SHA256,
        labels,
        record.ttl.seconds(),
        2_000_000_000,
        1_900_000_000,
        key_tag,
        zone.apex.clone(),
        vec![octet; 64],
    );
    let rdata = RData::Rrsig(signature);
    Record::new(
        record.name.clone().into_owned(),
        Class::IN,
        record.ttl,
        rdata,
    )
}
