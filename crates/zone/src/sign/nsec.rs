//! The NSEC chain of a zone (RFC 4034 section 4, RFC 4035 section 2.3).
//!
//! Each name that the zone has authority for and that holds a record has one NSEC record, and so
//! has each delegation. An empty non-terminal, glue and a name below a delegation have none. The
//! gate of a signed form, [`Zone::with_signed`], holds the chain against the source by itself, and
//! shares no code with this builder.

use dns_proto::{Class, Name, Nsec, RData, Record, RecordType, TypeBitmap};

use super::{DraftError, Limit, STRIDE, Work};
use crate::signed::name_of;
use crate::{Zone, key_of};

/// Each owner of an NSEC record, by its key, with the types that its record names, in no order.
pub(super) fn owners(
    zone: &Zone,
) -> impl Iterator<Item = (&Vec<u8>, &Name<'static>, TypeBitmap<'static>)> {
    let apex = key_of(&zone.apex);
    let names = zone.names.iter().map(move |(key, held)| {
        let mut types: Vec<RecordType> = held.records.iter().map(Record::record_type).collect();
        types.extend([RecordType::RRSIG, RecordType::NSEC]);
        if *key == apex {
            types.push(RecordType::DNSKEY);
        }
        (key, &held.name, TypeBitmap::from_types(&types))
    });
    // A cut that names itself as its server has an address too, and that is glue.
    let cuts = zone.cuts.iter().map(|(key, cut)| {
        let mut types = vec![RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
        if !cut.ds.is_empty() {
            types.push(RecordType::DS);
        }
        (key, &cut.name, TypeBitmap::from_types(&types))
    });
    names.chain(cuts)
}

/// The NSEC record of each owner, with the key of that owner, in canonical order. The last one
/// names the apex.
///
/// The owner and the next name are in lower case. A signature covers the next name in its case (RFC
/// 6840 section 5.1), so another spelling of a name in the source keeps the record and its
/// signature.
pub(super) fn chain(
    source: &Zone,
    limit: &Limit<'_>,
) -> Result<Vec<(Vec<u8>, Record<'static>)>, DraftError> {
    let ask = |at: usize| match at.is_multiple_of(STRIDE) && (limit.stop)() {
        true => Err(DraftError::Stopped(Work::default())),
        false => Ok(()),
    };
    let mut names = Vec::with_capacity(source.names.len() + source.cuts.len());
    for (at, (key, _, types)) in owners(source).enumerate() {
        ask(at)?;
        names.push((key, name_of(key), types));
    }
    names.sort_unstable_by(|(_, one, _), (_, other, _)| one.canonical_cmp(other));
    let ttl = source.denial_ttl();
    let mut chain = Vec::with_capacity(names.len());
    // From the last name to the first, so each record finds the name after it.
    let mut next = name_of(&key_of(&source.apex));
    for (at, (key, name, types)) in names.into_iter().rev().enumerate() {
        ask(at)?;
        let nsec = Nsec {
            next_domain_name: std::mem::replace(&mut next, name.clone()),
            type_bit_maps: types,
        };
        let record = Record::new(name, Class::IN, ttl, RData::Nsec(nsec));
        chain.push((key.clone(), record));
    }
    chain.reverse();
    Ok(chain)
}

/// The count of the records of the chain of `zone`, and their octets, where `sign` takes the
/// length of the owner of each.
pub(super) fn size(zone: &Zone, sign: &mut impl FnMut(usize)) -> (usize, usize) {
    owners(zone).fold((0, 0), |(records, octets), (_, owner, types)| {
        let owner = owner.wire_len();
        sign(owner);
        // Each owner is the next name of one record.
        let record = 2 * owner + super::size::HEAD + types.as_bytes().len();
        (records + 1, octets + record)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
