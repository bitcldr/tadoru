//! The NSEC3 chain of a zone (RFC 5155), with the parameters of RFC 9276 section 3.1: SHA-1, no
//! more iterations, no salt and no opt-out.
//!
//! Each name that the zone has authority for has one record, an empty non-terminal and each
//! delegation among them. Glue, a name below a delegation and a name whose records are all turned
//! off have none. The owner of a record is the hash of its name, so most owners have no record in
//! the source.

use std::convert::Infallible;

use dns_proto::{
    Class, HashedName, Name, Nsec3, Nsec3Hash, Nsec3Param, RData, Record, RecordType, TypeBitmap,
};
use sha1::{Digest, Sha1};

use super::{DraftError, Limit, STRIDE, Work};
use crate::signed::name_of;
use crate::{SignedError, Zone, key_of};

/// How a zone hashes its names.
struct Hashing<F> {
    iterations: u16,
    salt: &'static [u8],
    /// The hash of a name, by `iterations` and `salt`.
    hash: F,
}

/// The one way in which this server hashes.
const HASHING: Hashing<fn(&Name<'_>) -> HashedName> = Hashing {
    iterations: 0,
    salt: &[],
    hash: hash_of,
};

/// The salt and the iterations of the one way in which this server hashes.
pub(crate) const PARAMETERS: (&[u8], u16) = (HASHING.salt, HASHING.iterations);

/// The hash of `name` in a zone that this server signs.
pub(crate) fn hash_of(name: &Name<'_>) -> HashedName {
    hash_by(name, HASHING.salt, HASHING.iterations)
}

/// The hash of `name` by `salt` and `iterations`.
pub(crate) fn hash_by(name: &Name<'_>, salt: &[u8], iterations: u16) -> HashedName {
    let sha1 = |octets: &[u8]| Ok::<_, Infallible>(Sha1::digest(octets).into());
    let Ok(hash) = Nsec3::hash(name, salt, iterations, sha1);
    hash
}

/// Whether the parameters and the flags of `record` are the ones that this server signs with. Any
/// other record is no part of a chain here.
pub(crate) fn is_of_a_chain(record: &Record<'_>) -> bool {
    match &record.rdata {
        RData::Nsec3(nsec3) => {
            nsec3.hash_algorithm() == Nsec3Hash::SHA1
                && nsec3.flags() == 0
                && nsec3.iterations() == HASHING.iterations
                && nsec3.salt() == HASHING.salt
                && nsec3.next_hashed_owner_name().len() == Nsec3::SHA1_LEN
        }
        RData::Nsec3Param(param) => {
            param.hash_algorithm() == Nsec3Hash::SHA1
                && param.flags() == 0
                && param.iterations() == HASHING.iterations
                && param.salt() == HASHING.salt
        }
        _ => false,
    }
}

/// One name of a zone that has an NSEC3 record.
pub(crate) struct Hashed<'z> {
    pub(crate) hash: HashedName,
    /// The owner of the record.
    pub(crate) owner: Name<'static>,
    /// [`key_of`] the name.
    pub(crate) key: &'z [u8],
}

/// The keys of the names that have an NSEC3 record.
pub(crate) fn keys(zone: &Zone) -> impl Iterator<Item = &Vec<u8>> {
    zone.names.keys().chain(zone.cuts.keys()).chain(&zone.empty)
}

/// Each name of `zone` that has an NSEC3 record, in the order of the hashes. `ask` hears the count
/// of names before each one, and its error ends the run.
///
/// # Errors
///
/// [`SignedError::ApexTooLong`], [`SignedError::HashTwice`] and [`SignedError::HashAtCut`], where the
/// zone can have no NSEC3 chain.
pub(crate) fn hashed<E: From<SignedError>>(
    zone: &Zone,
    ask: impl Fn(usize) -> Result<(), E>,
) -> Result<Vec<Hashed<'_>>, E> {
    hashed_by(zone, HASHING.hash, ask)
}

fn hashed_by<E: From<SignedError>>(
    zone: &Zone,
    hash: impl Fn(&Name<'_>) -> HashedName,
    ask: impl Fn(usize) -> Result<(), E>,
) -> Result<Vec<Hashed<'_>>, E> {
    let mut hashed = Vec::with_capacity(zone.names.len() + zone.cuts.len() + zone.empty.len());
    for (at, key) in keys(zone).enumerate() {
        ask(at)?;
        let hash = hash(&name_of(key));
        let owner = Nsec3::owner_of(&hash, &zone.apex).ok_or(SignedError::ApexTooLong)?;
        hashed.push(Hashed { hash, owner, key });
    }
    hashed.sort_unstable_by(|one, other| (one.hash, one.key).cmp(&(other.hash, other.key)));
    for pair in hashed.windows(2) {
        if let [one, other] = pair
            && one.hash == other.hash
        {
            let (one, other) = (name_of(one.key), name_of(other.key));
            return Err(SignedError::HashTwice { one, other }.into());
        }
    }
    // The parent answers for a delegation alone, so no other set can stand at its owner.
    let cut = |hashed: &Hashed<'_>| zone.cuts.get(&key_of(&hashed.owner));
    if let Some(cut) = hashed.iter().find_map(cut) {
        let name = cut.name.clone();
        return Err(SignedError::HashAtCut { name }.into());
    }
    Ok(hashed)
}

/// The types that the NSEC3 record of `key` names (RFC 5155 section 7.1). An empty non-terminal has
/// none, and a delegation with no DS set has no signature.
fn types(zone: &Zone, key: &[u8]) -> TypeBitmap<'static> {
    let mut types = Vec::new();
    if let Some(cut) = zone.cuts.get(key) {
        types.push(RecordType::NS);
        if !cut.ds.is_empty() {
            types.extend([RecordType::DS, RecordType::RRSIG]);
        }
    } else if let Some(held) = zone.names.get(key) {
        types.extend(held.records.iter().map(Record::record_type));
        types.push(RecordType::RRSIG);
        // The apex alone has a SOA record.
        if types.contains(&RecordType::SOA) {
            types.extend([RecordType::DNSKEY, RecordType::NSEC3PARAM]);
        }
    }
    TypeBitmap::from_types(&types)
}

/// The NSEC3 record of each name in the order of the hashes, with the key of its owner, and the
/// NSEC3PARAM record of the apex before them.
pub(super) fn chain(
    source: &Zone,
    limit: &Limit<'_>,
) -> Result<Vec<(Vec<u8>, Record<'static>)>, DraftError> {
    chain_by(source, &HASHING, limit)
}

/// [`chain`] by another salt and other iterations.
#[cfg(test)]
pub(super) fn chain_by_parameters(
    source: &Zone,
    salt: &'static [u8],
    iterations: u16,
    limit: &Limit<'_>,
) -> Result<Vec<(Vec<u8>, Record<'static>)>, DraftError> {
    let hash = |name: &Name<'_>| hash_by(name, salt, iterations);
    let hashing = Hashing {
        iterations,
        salt,
        hash,
    };
    chain_by(source, &hashing, limit)
}

fn chain_by<F: Fn(&Name<'_>) -> HashedName>(
    source: &Zone,
    hashing: &Hashing<F>,
    limit: &Limit<'_>,
) -> Result<Vec<(Vec<u8>, Record<'static>)>, DraftError> {
    let &Hashing {
        iterations,
        salt,
        ref hash,
    } = hashing;
    let ask = |at: usize| match at.is_multiple_of(STRIDE) && (limit.stop)() {
        true => Err(DraftError::Stopped(Work::default())),
        false => Ok(()),
    };
    let hashed = hashed_by(source, hash, ask)?;
    let ttl = source.denial_ttl();
    let nexts: Vec<HashedName> = hashed.iter().map(|hashed| hashed.hash).collect();
    // The last hash names the first.
    let nexts = nexts.into_iter().cycle().skip(1);
    let mut chain = Vec::with_capacity(hashed.len() + 1);
    // A salt and a hash of these lengths fit their records.
    if let Some(param) = Nsec3Param::new(Nsec3Hash::SHA1, 0, iterations, salt) {
        let key = key_of(&source.apex);
        let record = Record::new(name_of(&key), Class::IN, ttl, RData::Nsec3Param(param));
        chain.push((key, record));
    }
    for (at, (of, next)) in hashed.into_iter().zip(nexts).enumerate() {
        ask(at)?;
        let types = types(source, of.key);
        let nsec3 = Nsec3::new(Nsec3Hash::SHA1, 0, iterations, salt, next.to_vec(), types);
        if let Some(nsec3) = nsec3 {
            let key = key_of(&of.owner);
            chain.push((
                key,
                Record::new(of.owner, Class::IN, ttl, RData::Nsec3(nsec3)),
            ));
        }
    }
    Ok(chain)
}

/// [`super::nsec::size`] for this chain, with its NSEC3PARAM record.
pub(super) fn size(zone: &Zone, sign: &mut impl FnMut(usize)) -> (usize, usize) {
    let apex = zone.apex.wire_len();
    // The length octet of a label and the 32 characters of a hash.
    let owner = 33 + apex;
    let param = apex + super::size::HEAD + 5;
    sign(apex);
    keys(zone).fold((1, param), |(records, octets), key| {
        sign(owner);
        // The parameters and the two length octets have 6 octets.
        let data = 6 + Nsec3::SHA1_LEN + types(zone, key).as_bytes().len();
        (records + 1, octets + owner + super::size::HEAD + data)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
