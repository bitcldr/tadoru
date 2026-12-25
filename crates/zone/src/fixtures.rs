//! Data that the tests of this crate and of other crates build a zone with.
//!
//! It only adds to the crate and changes no path of it, so it stands behind the feature
//! `test-support` alone and not behind the debug assertions of the test hooks: the unit tests of
//! another crate build it in release too. A crate turns the feature on in its `[dev-dependencies]`
//! alone.

use dns_proto::{Algorithm, Class, RData, Record, RecordType, Rrsig};

use crate::Zone;

/// The NSEC chain of `zone` with one signature over each record, for a fixture of a signed form, which
/// [`Zone::with_signed`] takes with a whole chain alone. A signature has the key tag `key_tag`, the
/// algorithm ECDSAP256SHA256 and 64 octets of `octet`, so it verifies against nothing.
pub fn signed_chain(zone: &Zone, key_tag: u16, octet: u8) -> Vec<Record<'static>> {
    let signature = |record: &Record<'static>| {
        let labels = u8::try_from(record.name.rrsig_label_count()).unwrap_or(u8::MAX);
        let signature = Rrsig::new(
            RecordType::NSEC,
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
        Record::new(record.name.clone(), Class::IN, record.ttl, rdata)
    };
    crate::sign::chain_of(zone)
        .into_iter()
        .flat_map(|record| [signature(&record), record])
        .collect()
}
