//! Data that the tests of this crate and of other crates build a zone with.
//!
//! It only adds to the crate and changes no path of it, so it stands behind the feature
//! `test-support` alone and not behind the debug assertions of the test hooks: the unit tests of
//! another crate build it in release too. A crate turns the feature on in its `[dev-dependencies]`
//! alone.

use std::collections::BTreeMap;

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Name, Nsec, Nsec3, Nsec3Hash, Nsec3Param, RData, Record,
    RecordType, Rrsig, Ttl, TypeBitmap,
};

use crate::signed::name_of;
use crate::{Zone, key_of, record_key};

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

/// The records of `text`, one of the zones of other signers in `tests/data/signed`: a line for each
/// record in the generic form of RFC 3597, as `dig +unknownformat` writes it.
///
/// # Panics
///
/// Where a line is no such record.
#[allow(clippy::expect_used)]
pub fn generic_records(text: &str) -> Vec<Record<'static>> {
    let lines = text.lines().filter(|line| !line.starts_with(';'));
    lines
        .map(|line| {
            let mut words = line.split(' ');
            let mut next = || words.next().expect("a word");
            let owner = Name::from_text(next()).expect("an owner");
            let ttl = Ttl::new(next().parse().expect("a number")).expect("a lifetime");
            assert_eq!(next(), "CLASS1", "{line}");
            let rtype = next().strip_prefix("TYPE").expect("a type");
            let rtype = RecordType::new(rtype.parse().expect("a number"));
            assert_eq!(next(), "\\#", "{line}");
            let length: usize = next().parse().expect("a length");
            let hex: String = words.collect();
            let octets: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("two digits"))
                .collect();
            assert_eq!(octets.len(), length, "{line}");
            let rdata = RData::parse(&octets, rtype, 0..length).expect("the data");
            Record::new(owner, Class::IN, ttl, rdata.into_owned())
        })
        .collect()
}

/// A chain that the signer of a copy made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyChain {
    Nsec,
    Nsec3 {
        salt: Vec<u8>,
        iterations: u16,
        /// Whether the apex names the chain with an NSEC3PARAM record.
        named: bool,
    },
}

/// The records of a transfer of `source`, a zone that another server signs, with each of `chains`: the
/// source, a DNSKEY record, the chains, and one signature over each set that a signer signs. The
/// signatures hold 64 octets of `octet`, so they verify against nothing. The records come in a fixed order.
pub fn signed_copy(source: &Zone, chains: &[CopyChain], octet: u8) -> Vec<Record<'static>> {
    let mut made = vec![Record::new(
        source.apex.clone(),
        Class::IN,
        source.soa_ttl,
        RData::Dnskey(Dnskey::new(
            DnskeyFlags::new(257),
            Dnskey::PROTOCOL,
            Algorithm::ECDSAP256SHA256,
            vec![octet; 64],
        )),
    )];
    let has_param = |chain: &CopyChain| matches!(chain, CopyChain::Nsec3 { named: true, .. });
    let has_param = chains.iter().any(has_param);
    for chain in chains {
        match chain {
            CopyChain::Nsec => {
                made.extend(crate::sign::chain_of(source).into_iter().map(|mut record| {
                    if let RData::Nsec(nsec) = &record.rdata
                        && has_param
                        && record.name == source.apex
                    {
                        let mut types: Vec<_> = nsec.type_bit_maps.types().collect();
                        types.push(RecordType::NSEC3PARAM);
                        record.rdata = RData::Nsec(Nsec {
                            next_domain_name: nsec.next_domain_name.clone(),
                            type_bit_maps: TypeBitmap::from_types(&types),
                        });
                    }
                    record
                }))
            }
            CopyChain::Nsec3 {
                salt,
                iterations,
                named,
            } => made.extend(nsec3_of(source, salt, *iterations, *named, has_param)),
        }
    }
    let mut records: Vec<Record<'static>> = source.holds().cloned().collect();
    let soa = records
        .iter()
        .filter(|record| record.record_type() == RecordType::SOA);
    let mut sets = BTreeMap::new();
    for record in soa.chain(&made) {
        sets.insert((key_of(&record.name), record.record_type().value()), record);
    }
    let signatures: Vec<_> = sets
        .into_values()
        .map(|record| signature(source, record, 1, octet))
        .chain(source_signatures(source, 1, octet))
        .collect();
    records.extend(made);
    records.extend(signatures);
    // The zone gives its names in no order, and a seed of a test has to draw the same record each time.
    records.sort_by_cached_key(record_key);
    records
}

/// Give each signature of `records` the inception and the expiration that `times` says for it, and leave
/// one with no answer as it is.
pub fn set_times(
    records: &mut [Record<'static>],
    times: impl Fn(&Record<'static>) -> Option<(u32, u32)>,
) {
    for record in records {
        let Some((inception, expiration)) = times(record) else {
            continue;
        };
        if let RData::Rrsig(rrsig) = &record.rdata {
            record.rdata = RData::Rrsig(Rrsig::new(
                rrsig.type_covered(),
                rrsig.algorithm(),
                rrsig.labels(),
                rrsig.original_ttl(),
                expiration,
                inception,
                rrsig.key_tag(),
                rrsig.signer_name().clone(),
                rrsig.signature().to_vec(),
            ));
        }
    }
}

/// The NSEC3 chain of `source` by `salt` and `iterations`.
fn nsec3_of(
    source: &Zone,
    salt: &[u8],
    iterations: u16,
    named: bool,
    has_param: bool,
) -> Vec<Record<'static>> {
    let ttl = source.denial_ttl();
    let mut names = BTreeMap::new();
    let mut add = |key: &Vec<u8>, types: Vec<RecordType>| {
        let hash = crate::sign::nsec3::hash_by(&name_of(key), salt, iterations);
        names.insert(hash, types);
    };
    let types = |records: &[Record<'_>]| records.iter().map(Record::record_type).collect();
    let apex = key_of(&source.apex);
    for (key, held) in &source.names {
        let mut types: Vec<RecordType> = types(&held.records);
        types.push(RecordType::RRSIG);
        if *key == apex {
            types.push(RecordType::DNSKEY);
            types.extend(has_param.then_some(RecordType::NSEC3PARAM));
        }
        add(key, types);
    }
    for (key, cut) in &source.cuts {
        let mut types: Vec<RecordType> = types(&cut.ds);
        types.extend((!types.is_empty()).then_some(RecordType::RRSIG));
        types.push(RecordType::NS);
        add(key, types);
    }
    for key in &source.empty {
        add(key, Vec::new());
    }
    let hashes: Vec<_> = names.keys().copied().collect();
    let nexts = hashes.iter().cycle().skip(1);
    let mut records: Vec<Record<'static>> = Vec::new();
    for ((hash, types), next) in names.iter().zip(nexts) {
        let bitmap = TypeBitmap::from_types(types);
        let algorithm = Nsec3Hash::SHA1;
        let nsec3 = Nsec3::new(
            algorithm,
            0,
            iterations,
            salt.to_vec(),
            next.to_vec(),
            bitmap,
        );
        let owner = Nsec3::owner_of(hash, &source.apex);
        if let (Some(nsec3), Some(owner)) = (nsec3, owner) {
            records.push(Record::new(owner, Class::IN, ttl, RData::Nsec3(nsec3)));
        }
    }
    let param = Nsec3Param::new(Nsec3Hash::SHA1, 0, iterations, salt.to_vec());
    if let Some(param) = param.filter(|_| named) {
        let rdata = RData::Nsec3Param(param);
        records.push(Record::new(source.apex.clone(), Class::IN, ttl, rdata));
    }
    records
}
