//! The signed form of a copy: the records that the signer of another server made, as they came.
//!
//! [`Zone::with_signed`] holds what a signer of this server makes, and a copy of another signer fails
//! there with nothing wrong in it. This gate asks one question: does each answer of the zone have the
//! records of its proof? It checks no signature, no key and no time, because the validator does.
//!
//! 1. Each record of the signer is at or below the apex, a DNSKEY and an NSEC3PARAM record at the
//!    apex alone.
//! 2. The SOA of the apex and each DS set of a delegation have a usable signature.
//! 3. One chain is whole: each name that needs a record has one, signed, that names the direct
//!    successor. The names come from the source and not from the chain, so a chain can skip none. The
//!    index of the proofs is built from these records alone.
//! 4. A bitmap that contradicts the zone, a set with no signature and a DNSKEY set with none give a
//!    warning. The primary has the same fault, and a validator fails closed there. What the zone
//!    answers comes from [`Zone::look_up`], which the query path asks too, and not from a second rule.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;

use dns_proto::{
    Algorithm, HashedName, Name, Nsec3, Nsec3Hash, RData, Record, RecordType, Ttl, TypeBitmap,
};

use super::proof::{Chain, Hashes, Names};
use super::{Owners, Signed, apex_any, covered, name_of, settle};
use crate::copy::{ChainFault, ChainReason, Copy, CopyError};
use crate::sign::nsec3::hash_by;
use crate::sign::times::{FirstEnd, SignatureEnd};
use crate::signed_file::Denial;
use crate::{Found, Zone, ZoneWarning, canonical_order, key_of};

/// A name that needs a record in the chain.
#[derive(Clone, Copy)]
struct Needed<'z> {
    key: &'z [u8],
    name: &'z Name<'static>,
}

/// The parameters of an NSEC3 chain: the algorithm, the iterations and the salt.
type Parameters<'r> = (Nsec3Hash, u16, &'r [u8]);

/// The NSEC3 records of one form of parameters, and what makes them no chain of this server.
#[derive(Default)]
struct Group {
    /// The owners with a usable signature.
    owners: usize,
    /// A flag other than opt-out, or a next hash of another length than SHA-1 gives.
    unsupported: bool,
    opt_out: bool,
    /// An owner has a record of another group too, so its set cannot go out whole with one form of
    /// parameters (RFC 5155 section 7.2).
    shared: bool,
}

impl Group {
    /// Why the records are no chain of `needed` names, by what one pass over them says.
    fn fault(&self, needed: usize) -> Option<ChainReason> {
        let faults = [
            (self.unsupported, ChainReason::Unsupported),
            (self.opt_out, ChainReason::OptOut),
            (self.shared, ChainReason::SharedOwner),
            (self.owners < needed, ChainReason::TooFew),
        ];
        faults
            .into_iter()
            .find_map(|(fails, fault)| fails.then_some(fault))
    }
}

/// Whether `record` is a signature that a validator can use: its signer is `apex`, it counts the
/// labels of its owner, and it holds octets.
fn usable(record: &Record<'_>, apex: &Name<'_>) -> bool {
    match &record.rdata {
        RData::Rrsig(rrsig) => {
            *rrsig.signer_name() == *apex
                && usize::from(rrsig.labels()) == record.name.rrsig_label_count()
                && !rrsig.signature().is_empty()
        }
        _ => false,
    }
}

/// The key of a name and the types that its record of the chain names.
type Named<'z> = (&'z [u8], &'z TypeBitmap<'static>);

#[cfg(test)]
thread_local! {
    /// How often this thread compared a bitmap with the zone.
    static COMPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Signed {
    /// Whether the set of `rtype` at the owner of `key` has a usable signature.
    fn signs(&self, key: &[u8], rtype: RecordType) -> bool {
        let apex = &self.soa.name;
        self.signatures_at(key, rtype)
            .iter()
            .any(|record| usable(record, apex))
    }
}

impl Zone {
    /// Whether this is the copy of a zone that a secondary took from its primary.
    pub fn is_copy(&self) -> bool {
        self.copied
    }

    /// Whether this is a copy whose primary signs the zone. A stopped copy counts too.
    pub fn is_signed_copy(&self) -> bool {
        self.copied && self.signed.is_some()
    }

    /// The form of the chain that the answers of a signed copy use, also of a stopped one. `None` for
    /// each other zone.
    pub fn copy_denial(&self) -> Option<Denial> {
        self.signed.as_ref().and_then(|signed| signed.kind)
    }

    /// The end of the first set of a signed copy whose last good signature ends, also of a stopped copy,
    /// seen at `now`. No signature is checked, and one that no validator can use does not count. `None`
    /// for each other zone, and where `now` is before 1970.
    pub fn copy_signatures_end(&self, now: SystemTime) -> Option<SignatureEnd> {
        self.signed.as_ref()?.first_end?.seen_at(now)
    }

    /// The lifetime in an answer of `set`, an NSEC or NSEC3 set of the zone, and of `signatures`, the
    /// signatures over it: the smallest of theirs and of the lifetime of a negative answer (RFC 9077
    /// section 3). A zone that this server signs has them equal.
    pub fn denial_set_ttl(&self, set: &[Record<'_>], signatures: &[Record<'_>]) -> Ttl {
        set.iter()
            .chain(signatures)
            .map(|record| record.ttl)
            .fold(self.denial_ttl(), Ttl::min)
    }

    /// Whether a validator can use `signature`, a record of [`Zone::signatures`]: its signer is the apex,
    /// it counts the labels of its owner, and it holds octets. Each signature that this server makes is.
    pub fn is_usable(&self, signature: &Record<'_>) -> bool {
        usable(signature, &self.apex)
    }

    /// This zone, the source of a copy, with `records`, at least one, the records that the signer of
    /// its primary made, each set at one lifetime. The warnings come with it.
    pub(crate) fn with_copied(
        mut self,
        records: Vec<Record<'static>>,
    ) -> Result<(Self, Vec<ZoneWarning>), CopyError> {
        self.places(&records)?;
        let apex_key = key_of(&self.apex);
        // A zone that compiled has its SOA record.
        let held = self.names.get(&apex_key);
        let soa = held.and_then(|held| held.of(RecordType::SOA).first());
        let (Some(held), Some(soa)) = (held, soa) else {
            let (id, apex) = (self.id.clone(), self.apex.clone());
            return Err(crate::ZoneError::NoSoa { id, apex }.into());
        };
        let soa = soa.clone();
        let count = records.len();
        let mut owners = Owners::new();
        for record in records {
            owners.entry(key_of(&record.name)).or_default().push(record);
        }
        settle(&mut owners);
        let signed = Arc::new(Signed {
            count,
            apex_any: apex_any(held, &soa, owners.get(&apex_key)),
            fields: self.soa.clone(),
            soa,
            owners,
            chain: Chain::default(),
            kind: None,
            first_end: None,
        });
        self.asks_signatures(&signed, &apex_key)?;
        // The zone answers from the overlay from here on, so the warnings can ask it.
        self.signed = Some(Arc::clone(&signed));
        let needed = self.needed();
        let (chain, named) = self.choose(&signed, &needed, hash_by)?;
        let warnings = self.copied_warnings(&signed, &needed, &named);
        drop((needed, named));
        let first_end = self.first_end_of(&signed, &apex_key);
        drop(signed);
        if let Some(signed) = &mut self.signed {
            let signed = Arc::make_mut(signed);
            signed.chain = chain;
            signed.kind = signed.denial();
            signed.first_end = first_end;
        }
        Ok((self, warnings))
    }

    /// The end of the first set whose last good signature ends, in the order from a signature over the
    /// SOA record, so the order of the records changes nothing. A signature that no validator can use
    /// does not count, and neither does one over a set that is not in the zone.
    ///
    /// The DNSKEY set counts once for each of its keys: a validator needs the signature of the key that
    /// the DS set of the parent names, and nothing here says which key that is.
    fn first_end_of(&self, signed: &Signed, apex_key: &[u8]) -> Option<FirstEnd> {
        type Key = (Algorithm, u16);
        let read = |record: &Record<'static>, key: Option<Key>| match &record.rdata {
            RData::Rrsig(rrsig)
                if usable(record, &self.apex)
                    && key.is_none_or(|key| key == (rrsig.algorithm(), rrsig.key_tag())) =>
            {
                Some((rrsig.signature_inception(), rrsig.signature_expiration()))
            }
            _ => None,
        };
        let soa = signed.signatures_at(apex_key, RecordType::SOA);
        let (_, from) = soa.iter().find_map(|record| read(record, None))?;
        let holds = |key: &[u8], rtype| {
            let held = self.names.get(key).map(|held| held.of(rtype));
            let ds = self.cuts.get(key).map(|cut| cut.ds.as_slice());
            !signed.set_at(key, rtype).is_empty()
                || held.is_some_and(|set| !set.is_empty())
                || rtype == RecordType::DS && ds.is_some_and(|set| !set.is_empty())
        };
        let sets = signed.owners.keys().flat_map(|key| {
            let signatures = signed.set_at(key, RecordType::RRSIG);
            let sets = signatures.chunk_by(|one, other| covered(one) == covered(other));
            sets.filter(|set| {
                let rtype = set.first().and_then(covered);
                rtype.is_some_and(|rtype| rtype != RecordType::DNSKEY && holds(key, rtype))
            })
        });
        let keys = signed.set_at(apex_key, RecordType::DNSKEY);
        let keys = keys.iter().filter_map(|record| match &record.rdata {
            RData::Dnskey(key) => Some((key.algorithm(), key.key_tag())),
            _ => None,
        });
        let by_key = signed.signatures_at(apex_key, RecordType::DNSKEY);
        let sets = sets.map(|set| (set, None));
        let sets = sets.chain(keys.map(|key| (by_key, Some(key))));
        FirstEnd::of(
            from,
            sets.map(|(set, key)| set.iter().filter_map(move |record| read(record, key))),
        )
    }

    /// Refuse the first of `records`, in canonical order, that stands where no signer puts it.
    fn places(&self, records: &[Record<'static>]) -> Result<(), CopyError> {
        let off = |record: &&Record<'static>| match record.record_type() {
            RecordType::DNSKEY | RecordType::NSEC3PARAM => record.name != self.apex,
            _ => !record.name.is_subdomain_of(&self.apex),
        };
        let first = records
            .iter()
            .filter(off)
            .min_by(|one, other| canonical_order(one, other));
        match first {
            Some(record) => Err(CopyError::OffApex {
                id: self.id.clone(),
                name: record.name.clone(),
                rtype: record.record_type(),
            }),
            None => Ok(()),
        }
    }

    /// Refuse a zone where the SOA record or the DS set of a delegation has no usable signature: each
    /// denial, or each referral to a signed zone, would fail.
    fn asks_signatures(&self, signed: &Signed, apex_key: &[u8]) -> Result<(), CopyError> {
        let unsigned = |name: &Name<'static>, rtype| CopyError::Unsigned {
            id: self.id.clone(),
            name: name.clone(),
            rtype,
        };
        if !signed.signs(apex_key, RecordType::SOA) {
            return Err(unsigned(&self.apex, RecordType::SOA));
        }
        let first = self
            .cuts
            .iter()
            .filter(|(key, cut)| !cut.ds.is_empty() && !signed.signs(key, RecordType::DS))
            .map(|(_, cut)| &cut.name)
            .min_by(|one, other| one.canonical_cmp(other));
        first.map_or(Ok(()), |name| Err(unsigned(name, RecordType::DS)))
    }

    /// The names with data and the delegations, in canonical order. NSEC has one record for each, and
    /// NSEC3 has one for each empty non-terminal too.
    fn needed(&self) -> Vec<Needed<'_>> {
        let names = self.names.iter().map(|(key, held)| (key, &held.name));
        let cuts = self.cuts.iter().map(|(key, cut)| (key, &cut.name));
        let mut needed: Vec<_> = names
            .chain(cuts)
            .map(|(key, name)| Needed { key, name })
            .collect();
        needed.sort_unstable_by(|one, other| one.name.canonical_cmp(other.name));
        needed
    }

    /// The chain that the proofs come from: the first whole NSEC3 chain in the order of the NSEC3PARAM
    /// records, and else the NSEC chain. NSEC3 records with no NSEC3PARAM record are not whole yet (RFC
    /// 5155 section 7.3).
    ///
    /// A chain is hashed only where it has as many signed owners as there are names, and no two chains
    /// share an owner. So all of them together hash one name at most for each signed owner.
    ///
    /// The types that each record of the chain names come with it. No bitmap is compared here: a copy can
    /// name thousands of chains that fail at their last name, and the names can hold many records.
    fn choose<'z>(
        &'z self,
        signed: &'z Signed,
        needed: &[Needed<'z>],
        hash: impl Fn(&Name<'_>, &[u8], u16) -> HashedName,
    ) -> Result<(Chain, Vec<Named<'z>>), CopyError> {
        let apex_key = key_of(&self.apex);
        let mut faults = Vec::new();
        let parameters = signed.set_at(&apex_key, RecordType::NSEC3PARAM);
        let groups = match parameters {
            [] => HashMap::new(),
            _ => groups(signed),
        };
        for record in parameters {
            let RData::Nsec3Param(param) = &record.rdata else {
                continue;
            };
            let of = (param.hash_algorithm(), param.iterations(), param.salt());
            let count = needed.len() + self.empty.len();
            let cheap = match groups.get(&of) {
                _ if !supports(of) || param.flags() != 0 => Some(ChainReason::Unsupported),
                Some(group) => group.fault(count),
                None => Some(ChainReason::TooFew),
            };
            let fault = if let Some(fault) = cheap {
                fault
            } else {
                let by = |name: &Name<'_>| hash(name, param.salt(), param.iterations());
                match self.whole_nsec3(signed, needed, of, by) {
                    Ok((list, named)) => {
                        let (salt, iterations) = (param.salt().to_vec(), param.iterations());
                        let hashes = Hashes {
                            salt,
                            iterations,
                            list,
                        };
                        return Ok((Chain::Nsec3(hashes), named));
                    }
                    Err(fault) => fault,
                }
            };
            faults.push(ChainFault {
                rtype: RecordType::NSEC3,
                reason: fault,
            });
        }
        let has_nsec = signed
            .records()
            .any(|record| record.record_type() == RecordType::NSEC);
        // A zone with NSEC3 alone has no NSEC chain that can fail.
        if has_nsec || parameters.is_empty() {
            match self.whole_nsec(signed, needed) {
                Ok((names, named)) => return Ok((Chain::Nsec(names), named)),
                Err(reason) => faults.push(ChainFault {
                    rtype: RecordType::NSEC,
                    reason,
                }),
            }
        }
        faults.truncate(ChainFault::KEPT);
        let id = self.id.clone();
        Err(CopyError::NoChain { id, faults })
    }

    /// The owners of the NSEC chain, where it is whole for `needed`.
    fn whole_nsec<'z>(
        &self,
        signed: &'z Signed,
        needed: &[Needed<'z>],
    ) -> Result<(Names, Vec<Named<'z>>), ChainReason> {
        if let Some(name) = self.empty_wildcard() {
            return Err(ChainReason::EmptyWildcard { name });
        }
        let mut names = Names::default();
        let mut named = Vec::with_capacity(needed.len());
        for (of, next) in needed.iter().zip(needed.iter().cycle().skip(1)) {
            let nsec = match signed.set_at(of.key, RecordType::NSEC) {
                [record] => match &record.rdata {
                    RData::Nsec(nsec) if nsec.next_domain_name == *next.name => Some(nsec),
                    _ => None,
                },
                _ => None,
            };
            let Some(nsec) = nsec.filter(|_| signed.signs(of.key, RecordType::NSEC)) else {
                let name = of.name.clone();
                return Err(ChainReason::Gap { name });
            };
            named.push((of.key, &nsec.type_bit_maps));
            names.push(of.key);
        }
        names.shrink_to_fit();
        Ok((names, named))
    }

    /// The hashes of the NSEC3 chain by the parameters `of` in their order, where it is whole for `needed`
    /// and the empty non-terminals. `hash` hashes by them.
    fn whole_nsec3<'z>(
        &'z self,
        signed: &'z Signed,
        needed: &[Needed<'z>],
        of: Parameters<'_>,
        hash: impl Fn(&Name<'_>) -> HashedName,
    ) -> Result<(Vec<HashedName>, Vec<Named<'z>>), ChainReason> {
        let full = needed.iter().map(|of| (hash(of.name), of.key));
        let empty = self.empty.iter().map(|key| (hash(&name_of(key)), &key[..]));
        let mut hashed: Vec<(HashedName, &'z [u8])> = full.chain(empty).collect();
        hashed.sort_unstable();
        let twice = hashed
            .windows(2)
            .any(|pair| matches!(pair, [one, other] if one.0 == other.0));
        if twice {
            return Err(ChainReason::SharedOwner);
        }
        let mut named = Vec::with_capacity(hashed.len());
        for ((hash, key), (next, _)) in hashed.iter().zip(hashed.iter().cycle().skip(1)) {
            let gap = || {
                let name = name_of(key);
                ChainReason::Gap { name }
            };
            let owner = Nsec3::owner_of(hash, &self.apex).ok_or_else(gap)?;
            let owner = key_of(&owner);
            let nsec3 = match signed.set_at(&owner, RecordType::NSEC3) {
                [record] => match &record.rdata {
                    // A record of another chain can stand here, with the same next hash.
                    RData::Nsec3(nsec3)
                        if parameters_of(nsec3) == of && nsec3.next_hashed_owner_name() == next =>
                    {
                        Some(nsec3)
                    }
                    _ => None,
                },
                _ => None,
            };
            let nsec3 = nsec3
                .filter(|_| signed.signs(&owner, RecordType::NSEC3))
                .ok_or_else(gap)?;
            named.push((*key, nsec3.type_bit_maps()));
        }
        let list = hashed.into_iter().map(|(hash, _)| hash).collect();
        Ok((list, named))
    }

    /// The warnings of a signed copy, each with a count and the first name in canonical order. `named` has
    /// the types that each record of the chain names.
    fn copied_warnings(
        &self,
        signed: &Signed,
        needed: &[Needed<'_>],
        named: &[Named<'_>],
    ) -> Vec<ZoneWarning> {
        let id = || self.id.clone();
        let is_unsigned = |set: &[Record<'static>], rtype| {
            let mut signatures = match set.first() {
                Some(first) => self.signatures(&first.name, rtype).iter(),
                None => return true,
            };
            !signatures.any(|record| self.is_usable(record))
        };
        let mut warnings = Vec::new();
        let keys = self.answered(&self.apex, RecordType::DNSKEY);
        if is_unsigned(keys, RecordType::DNSKEY) {
            warnings.push(ZoneWarning::KeysUnsigned { id: id() });
        }
        let mut first = None;
        let mut count = 0;
        // The NS set and the glue of a delegation have no signature, its DS set has one, and nothing asks
        // for its NSEC record.
        for of in needed.iter().filter(|of| self.names.contains_key(of.key)) {
            for (rtype, set) in self.sets_at(signed, of.key, of.name) {
                if rtype != RecordType::DNSKEY && is_unsigned(set, rtype) {
                    count += 1;
                    first.get_or_insert((of.name, rtype));
                }
            }
        }
        if let Some((name, rtype)) = first {
            warnings.push(ZoneWarning::SetUnsigned {
                id: id(),
                name: name.clone(),
                rtype,
                count,
            });
        }
        let differ: Vec<Name<'static>> = named
            .iter()
            .filter(|(key, types)| !self.agrees(signed, key, types))
            .map(|(key, _)| name_of(key))
            .collect();
        let count = differ.len();
        let first = differ
            .into_iter()
            .min_by(|one, other| one.canonical_cmp(other));
        if let Some(name) = first {
            warnings.push(ZoneWarning::BitmapDiffers {
                id: id(),
                name,
                count,
            });
        }
        warnings
    }

    /// The set of `rtype` that a question for it at `name`, a name of the zone, gets as its answer. Empty
    /// where the answer is another one. No name has a set of the type ANY.
    fn answered(&self, name: &Name<'_>, rtype: RecordType) -> &[Record<'static>] {
        match self.look_up(name, rtype) {
            Found::Data(set) if rtype != RecordType::ANY => set,
            _ => &[],
        }
    }

    /// The sets that questions at `name`, whose key is `key`, get, those of the signer among them, in the
    /// order of their types. The signatures are no set of their own here.
    fn sets_at<'z>(
        &'z self,
        signed: &Signed,
        key: &[u8],
        name: &Name<'_>,
    ) -> impl Iterator<Item = (RecordType, &'z [Record<'static>])> {
        let held = self.names.get(key).map(|held| held.records.as_slice());
        let mut types: Vec<RecordType> = held
            .into_iter()
            .chain([signed.at(key)])
            .flatten()
            .map(Record::record_type)
            .filter(|rtype| *rtype != RecordType::RRSIG)
            .collect();
        types.sort_unstable_by_key(|rtype| rtype.value());
        types.dedup();
        types
            .into_iter()
            .map(|rtype| (rtype, self.answered(name, rtype)))
            .filter(|(_, set)| !set.is_empty())
    }

    /// Whether `types`, the types that a record of the chain names for the name of `key`, are the ones
    /// that the zone answers there. A type that this build does not know counts too.
    ///
    /// RRSIG does not count at a name with data, because signers differ there and no denial rests on it. An
    /// NSEC record that the bitmap leaves out is no contradiction, because the question for it gets the
    /// record. At a delegation the types that a referral or a denial rests on count alone (RFC 6840
    /// section 4.4). An empty non-terminal has no type at all (RFC 5155 section 7.1).
    fn agrees(&self, signed: &Signed, key: &[u8], types: &TypeBitmap<'_>) -> bool {
        #[cfg(test)]
        COMPARED.with(|count| count.set(count.get() + 1));
        if let Some(cut) = self.cuts.get(key) {
            return types.contains(RecordType::NS)
                && types.contains(RecordType::DS) != cut.ds.is_empty()
                && !types.contains(RecordType::SOA)
                && !types.contains(RecordType::CNAME);
        }
        let Some(held) = self.names.get(key) else {
            return types.types().next().is_none();
        };
        // The first type that the zone does not answer ends the walk, so a long bitmap costs no more than
        // the sets of the name.
        types
            .types()
            .filter(|rtype| *rtype != RecordType::RRSIG)
            .all(|rtype| !self.answered(&held.name, rtype).is_empty())
            && self
                .sets_at(signed, key, &held.name)
                .all(|(rtype, _)| rtype == RecordType::NSEC || types.contains(rtype))
    }
}

/// Whether this server can hash by the parameters `of`.
fn supports((algorithm, iterations, _): Parameters<'_>) -> bool {
    algorithm == Nsec3Hash::SHA1 && iterations <= Copy::MAX_NSEC3_ITERATIONS
}

/// The NSEC3 records of the overlay by their parameters, in one pass.
fn groups(signed: &Signed) -> HashMap<Parameters<'_>, Group> {
    let mut groups: HashMap<Parameters<'_>, Group> = HashMap::new();
    for key in signed.owners.keys() {
        let mut found = signed
            .set_at(key, RecordType::NSEC3)
            .iter()
            .filter_map(|record| match &record.rdata {
                RData::Nsec3(nsec3) => Some(nsec3),
                _ => None,
            })
            .peekable();
        let Some(first) = found.peek().copied().map(parameters_of) else {
            continue;
        };
        let mut shared = false;
        for nsec3 in found {
            let of = parameters_of(nsec3);
            shared |= of != first;
            let group = groups.entry(of).or_default();
            group.unsupported |=
                nsec3.flags() > 1 || nsec3.next_hashed_owner_name().len() != Nsec3::SHA1_LEN;
            group.opt_out |= nsec3.opt_out();
            group.shared |= shared;
        }
        let group = groups.entry(first).or_default();
        group.shared |= shared;
        if signed.signs(key, RecordType::NSEC3) {
            group.owners += 1;
        }
    }
    groups
}

fn parameters_of<'r>(nsec3: &'r Nsec3<'static>) -> Parameters<'r> {
    (nsec3.hash_algorithm(), nsec3.iterations(), nsec3.salt())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
