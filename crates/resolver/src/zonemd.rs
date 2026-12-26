//! The DNSSEC part of the verification of a copy of a zone with ZONEMD (RFC 8976 section 4, steps
//! 1 to 3): the apex sets that it reads, and [`authenticate_apex`], which proves them from the
//! trust anchors.
//!
//! These steps run before steps 4 and 5, the digest, which `zone::zonemd::verify` holds. That is
//! the order of the RFC. So a copy whose ZONEMD set was taken out meets the proof of the apex NSEC
//! first, and is refused as [`ZonemdDistrust::Missing`] rather than loaded as a copy with no
//! ZONEMD.

use dns_proto::{Name, Nsec3, Nsec3Hash, RData, Record, RecordType};
use tadoru_core::{CryptoLimit, RecordSet};

use crate::anchors::TrustAnchors;
use crate::keys::{CandidateKeys, DsMatch, Support, Unmatched, ZoneKeys};
use crate::nsec3::{MAX_ITERATIONS, nsec3_hash};
use crate::serial_time::SerialTime;
use crate::signature::{CryptoBudget, Unverified};
use crate::wall::Wall;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The most NSEC3 chains of a copy whose record at the apex [`ApexSets::of`] looks for, each at the
/// cost of one hash. A zone that changes its salt has two.
const MOST_CHAINS: usize = 8;

/// The apex sets of a copy that steps 1 to 3 of RFC 8976 section 4 read, each with its RRSIG
/// records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApexSets<'c> {
    pub apex: &'c Name<'static>,
    pub dnskey: Option<RecordSet>,
    pub soa: RecordSet,
    pub zonemd: Option<RecordSet>,
    /// The NSEC record at the apex, for the proof that ZONEMD exists or not.
    pub nsec: Option<RecordSet>,
    /// The NSEC3 record at the hash of the apex, with the same use, where the zone has no NSEC.
    pub nsec3: Option<RecordSet>,
}

impl<'c> ApexSets<'c> {
    /// The sets of a zone with the apex `apex`, from `records`, all the records of a copy. `None`
    /// where they hold no SOA record. The NSEC3PARAM records of the apex name the chains, and the
    /// first chain with a record of the apex gives it, of [`MOST_CHAINS`] at most. So a chain that
    /// the zone still builds or takes down hides no other. A chain that takes more than
    /// [`MAX_ITERATIONS`] iterations or another hash proves nothing, and nor does a record with an
    /// unknown flag or with the parameters of another chain than its owner.
    pub fn of<'r>(
        apex: &'c Name<'static>,
        records: impl Iterator<Item = &'r Record<'static>>,
    ) -> Option<Self> {
        const AT_APEX: [RecordType; 4] = [
            RecordType::DNSKEY,
            RecordType::SOA,
            RecordType::ZONEMD,
            RecordType::NSEC,
        ];
        let mut apex_records = Vec::new();
        let (mut chains, mut nsec3s) = (Vec::new(), Vec::new());
        for record in records {
            let rtype = match &record.rdata {
                RData::Rrsig(rrsig) => rrsig.type_covered(),
                rdata => rdata.record_type(),
            };
            if rtype == RecordType::NSEC3 {
                nsec3s.push(record);
            } else if let RData::Nsec3Param(param) = &record.rdata {
                let supported = param.hash_algorithm() == Nsec3Hash::SHA1
                    && param.flags() == 0
                    && param.iterations() <= MAX_ITERATIONS;
                if supported && record.name == *apex {
                    chains.push(param);
                }
            } else if AT_APEX.contains(&rtype) && record.name == *apex {
                apex_records.push(record);
            }
        }
        let at_apex = |rtype| set_of(apex_records.iter().copied(), rtype);
        let nsec3 = chains.into_iter().take(MOST_CHAINS).find_map(|param| {
            let hash = nsec3_hash(apex, param.salt(), param.iterations())?;
            let owner = Nsec3::owner_of(&hash, apex)?;
            let at_owner = nsec3s.iter().copied().filter(|record| record.name == owner);
            let of_chain = |rdata: &RData<'_>| {
                matches!(rdata, RData::Nsec3(nsec3)
                    if nsec3.hash_algorithm() == param.hash_algorithm()
                        && nsec3.flags() <= 1
                        && nsec3.iterations() == param.iterations()
                        && nsec3.salt() == param.salt())
            };
            set_of(at_owner, RecordType::NSEC3).filter(|set| set.rdata().iter().all(of_chain))
        });
        Some(Self {
            apex,
            dnskey: at_apex(RecordType::DNSKEY),
            soa: at_apex(RecordType::SOA)?,
            zonemd: at_apex(RecordType::ZONEMD),
            nsec: at_apex(RecordType::NSEC),
            nsec3,
        })
    }
}

/// The set of `rtype` in `records`, which have one owner, with the signatures over it.
fn set_of<'r>(
    records: impl Iterator<Item = &'r Record<'static>>,
    rtype: RecordType,
) -> Option<RecordSet> {
    let (mut set, mut signatures) = (Vec::new(), Vec::new());
    for record in records {
        match &record.rdata {
            RData::Rrsig(rrsig) if rrsig.type_covered() == rtype => signatures.push(record.clone()),
            rdata if rdata.record_type() == rtype => set.push(record.clone()),
            _ => {}
        }
    }
    RecordSet::new(set)?.with_signatures(signatures)
}

/// What names the keys that sign the DNSKEY set of a copy.
#[derive(Debug, Clone, Copy)]
pub enum ApexTrust<'t> {
    /// The trust anchors of the root.
    Anchors(&'t TrustAnchors),
    /// The authenticated DS set of the parent.
    Ds(&'t RecordSet),
}

/// What steps 1 to 3 proved of a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZonemdTrust {
    /// The SOA set and the ZONEMD set are Secure. Steps 4 and 5 decide.
    Secure,
    /// The apex NSEC or NSEC3 is Secure and its bitmap does not name ZONEMD: the zone holds no
    /// ZONEMD, and DNSSEC proves it. No digest can be verified.
    ProvedAbsent,
}

/// Why steps 1 to 3 refused a copy. Each one ends the verification, and the digest is not
/// computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ZonemdDistrust {
    /// The copy holds no DNSKEY set at the apex, or no key of it matches a trust anchor
    /// or the DS set of the parent.
    #[error("{}", keys_words(*.0))]
    Keys(Unmatched),
    /// The DNSKEY set, the SOA set, the ZONEMD set or the apex NSEC did not verify.
    #[error("the {rtype} set of the apex does not verify: {}", unverified_words(*rtype, *why))]
    Signature { rtype: RecordType, why: Unverified },
    /// The apex NSEC names ZONEMD, and the copy holds no ZONEMD (step 2).
    #[error(
        "the signed record of denial of the apex names ZONEMD, and the copy holds no ZONEMD record"
    )]
    Missing,
    /// The copy holds no ZONEMD, and no Secure NSEC at the apex says whether it should.
    #[error(
        "the copy holds no ZONEMD record, and no signed NSEC or NSEC3 record of the apex proves \
         that the zone has none"
    )]
    Unproved,
    /// The clock gate gives no time to judge against, or a failure on the times alone while the
    /// clock is unconfirmed.
    #[error(
        "the clock of this server is not trusted, and the signatures of the copy cannot be judged \
         against it"
    )]
    Clock,
    /// The crypto budget ran out.
    #[error(
        "the check of the signatures of the copy stopped at the work limit of this server: {}",
        .0.label()
    )]
    Budget(CryptoLimit),
}

/// Steps 1 to 3 of RFC 8976 section 4 over the apex of a copy, whose signatures the trust anchors
/// prove, or the DS set of the parent does.
///
/// 1. The apex DNSKEY set is read into candidate keys, and matched against `trust`. The trust
///    decides, not the copy: a copy that brings its own keys proves nothing. The keys that an anchor
///    matched, and no others, must sign the set. A copy with no DNSKEY set, or whose set no anchor
///    matches, is [`ZonemdDistrust::Keys`]. So is every copy where each anchor was revoked: no key
///    is trusted, and the copy fails closed.
/// 2. The keys of that set verify the SOA set.
/// 3. Where the copy holds an apex ZONEMD set, the keys verify it, and the outcome is
///    [`ZonemdTrust::Secure`].
/// 4. Where it holds none, the keys verify the apex NSEC, or the NSEC3 record of the apex where it
///    has no NSEC, and the bitmap decides: ZONEMD named is [`ZonemdDistrust::Missing`], and not
///    named is [`ZonemdTrust::ProvedAbsent`]. A bitmap that names CNAME is of no apex, so it is
///    [`ZonemdDistrust::Unproved`]. So are no record of the two, and a set of more than one.
///
/// A set of `sets` that does not stand at `sets.apex`, or whose type is not that of its field, is a
/// fault of the caller, and fails closed: the DNSKEY set as `Keys`, any other as `Signature` with
/// `Unverified::Malformed`.
///
/// The time comes from `wall`. `Wall::Implausible` judges nothing, and is
/// [`ZonemdDistrust::Clock`] before any check. Under `Wall::Unconfirmed`, a failure on the times
/// alone is `Clock` too, because the clock is the likely cause. Under `Wall::Checked`, it is
/// `Signature`.
///
/// The work is bounded by `budget`. The caller passes
/// `CryptoBudget::uncounted(CryptoLimits::default())`, the bounds of one answer of the resolver:
/// the metric of the crypto limits counts the resolutions that a hostile zone stopped, and a copy is
/// no resolution. A bound reached is [`ZonemdDistrust::Budget`], never `Signature`. Four sets are
/// checked at most, and the bound that a hostile copy meets first is the one of a set: many RRSIG
/// records over one set spend it, where many keys in the DNSKEY set spend nothing, because only the
/// keys that an anchor matched sign that set.
pub fn authenticate_apex(
    sets: &ApexSets<'_>,
    trust: ApexTrust<'_>,
    wall: Wall,
    support: Support,
    budget: &mut CryptoBudget,
) -> Result<ZonemdTrust, ZonemdDistrust> {
    let now = match wall {
        Wall::Checked(now) | Wall::Unconfirmed(now) => now,
        Wall::Implausible => return Err(ZonemdDistrust::Clock),
    };
    placed(sets)?;
    let keys = zone_keys(sets, trust, now, wall, support, budget)?;
    secure(&keys, &sets.soa, now, wall, budget)?;
    if let Some(zonemd) = &sets.zonemd {
        secure(&keys, zonemd, now, wall, budget)?;
        return Ok(ZonemdTrust::Secure);
    }
    let Some(denial) = sets.nsec.as_ref().or(sets.nsec3.as_ref()) else {
        return Err(ZonemdDistrust::Unproved);
    };
    secure(&keys, denial, now, wall, budget)?;
    let types = match denial.rdata() {
        [RData::Nsec(nsec)] => &nsec.type_bit_maps,
        [RData::Nsec3(nsec3)] => nsec3.type_bit_maps(),
        _ => return Err(ZonemdDistrust::Unproved),
    };
    if types.contains(RecordType::CNAME) {
        return Err(ZonemdDistrust::Unproved);
    }
    match types.contains(RecordType::ZONEMD) {
        true => Err(ZonemdDistrust::Missing),
        false => Ok(ZonemdTrust::ProvedAbsent),
    }
}

/// Whether each set of `sets` stands at the apex with the type of its field.
fn placed(sets: &ApexSets<'_>) -> Result<(), ZonemdDistrust> {
    let apex = sets.apex;
    let wrong = |set: &RecordSet, rtype: RecordType| set.name() != apex || set.rtype() != rtype;
    if sets
        .dnskey
        .as_ref()
        .is_some_and(|set| wrong(set, RecordType::DNSKEY))
    {
        return Err(ZonemdDistrust::Keys(Unmatched::NoKey));
    }
    let others = [
        (Some(&sets.soa), RecordType::SOA),
        (sets.zonemd.as_ref(), RecordType::ZONEMD),
        (sets.nsec.as_ref(), RecordType::NSEC),
    ];
    for (set, rtype) in others {
        if set.is_some_and(|set| wrong(set, rtype)) {
            return Err(ZonemdDistrust::Signature {
                rtype,
                why: Unverified::Malformed,
            });
        }
    }
    Ok(())
}

/// The keys of the apex DNSKEY set, where a key that `trust` names signed it.
fn zone_keys(
    sets: &ApexSets<'_>,
    trust: ApexTrust<'_>,
    now: SerialTime,
    wall: Wall,
    support: Support,
    budget: &mut CryptoBudget,
) -> Result<ZoneKeys, ZonemdDistrust> {
    let candidates = sets
        .dnskey
        .as_ref()
        .and_then(|set| CandidateKeys::new(set, support))
        .ok_or(ZonemdDistrust::Keys(Unmatched::NoKey))?;
    let matched = match trust {
        ApexTrust::Anchors(anchors) => candidates.match_anchor(&anchors.dnskeys()),
        ApexTrust::Ds(ds) => candidates.match_ds(ds),
    };
    let entry = match matched {
        DsMatch::Matched(entry) => entry,
        DsMatch::Unmatched(miss) => return Err(ZonemdDistrust::Keys(miss)),
        // The parent of a copy is asked first whether this server supports its DS set, and an anchor
        // match never answers this. Where it came all the same, no key is trusted.
        DsMatch::Unsupported(_) => return Err(ZonemdDistrust::Keys(Unmatched::Algorithm)),
    };
    match entry.authenticate(now, budget) {
        Ok((keys, _)) => Ok(keys),
        Err(why) => Err(distrust(RecordType::DNSKEY, why, wall)),
    }
}

/// Whether `keys` verify `set` at `now`. A signature by the apex over a set at the apex cannot be
/// one that a wildcard made: its label count is the apex's, at the least and at the most.
fn secure(
    keys: &ZoneKeys,
    set: &RecordSet,
    now: SerialTime,
    wall: Wall,
    budget: &mut CryptoBudget,
) -> Result<(), ZonemdDistrust> {
    match keys.verify(set, now, budget) {
        Ok(_) => Ok(()),
        Err(why) => Err(distrust(set.rtype(), why, wall)),
    }
}

/// A failed check of the set of `rtype`, as a refusal. A bound reached is `Budget`, whatever the
/// clock. Under an unconfirmed clock, a failure on the times alone is the clock's, as the chase
/// judges a set. Each reason has its own arm, so a reason added to `Unverified` must be placed
/// here.
fn distrust(rtype: RecordType, why: Unverified, wall: Wall) -> ZonemdDistrust {
    let unconfirmed = matches!(wall, Wall::Unconfirmed(_));
    match why {
        Unverified::Spent(limit) => ZonemdDistrust::Budget(limit),
        Unverified::Expired | Unverified::NotYetValid if unconfirmed => ZonemdDistrust::Clock,
        Unverified::Expired
        | Unverified::NotYetValid
        | Unverified::NoSignature
        | Unverified::Malformed
        | Unverified::NoKey
        | Unverified::Invalid => ZonemdDistrust::Signature { rtype, why },
    }
}

/// The words of [`ZonemdDistrust::Keys`].
fn keys_words(miss: Unmatched) -> String {
    let named = "the key of the apex DNSKEY set that a trust anchor or the parent names";
    match miss {
        Unmatched::NoKey | Unmatched::DigestMismatch => {
            "no key of the apex DNSKEY set is one that a trust anchor or the parent names"
                .to_owned()
        }
        Unmatched::NotZoneKey => format!("{named} lacks the Zone Key flag"),
        Unmatched::Revoked => format!("{named} is revoked"),
        Unmatched::KeySize(bits) => format!("{named} has an RSA modulus of {bits} bits"),
        Unmatched::Malformed => format!("{named} does not read"),
        Unmatched::Algorithm => {
            format!("{named} has an algorithm that this server does not support")
        }
    }
}

/// The words of the reason of [`ZonemdDistrust::Signature`] over the set of `rtype`. Only a key
/// that an anchor names can sign the DNSKEY set, so its missing key is that one.
fn unverified_words(rtype: RecordType, why: Unverified) -> &'static str {
    match why {
        Unverified::NoSignature => "it holds no signature",
        Unverified::Malformed => "its signature or its records are malformed",
        Unverified::NoKey if rtype == RecordType::DNSKEY => {
            "no signature is by the key that a trust anchor or the parent names"
        }
        Unverified::NoKey => "no signature is by a key of the zone",
        Unverified::NotYetValid => "its signatures are not valid yet",
        Unverified::Expired => "its signatures expired",
        Unverified::Invalid => "its signature is false",
        Unverified::Spent(_) => "the check stopped at the work limit of this server",
    }
}
