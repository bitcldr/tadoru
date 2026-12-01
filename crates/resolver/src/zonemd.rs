//! The DNSSEC part of the verification of a copy of a zone with ZONEMD (RFC 8976 section 4, steps
//! 1 to 3): the apex sets that it reads, and [`authenticate_apex`], which proves them from the
//! trust anchors.
//!
//! These steps run before steps 4 and 5, the digest, which `zone::zonemd::verify` holds. That is
//! the order of the RFC. So a copy whose ZONEMD set was taken out meets the proof of the apex NSEC
//! first, and is refused as [`ZonemdDistrust::Missing`] rather than loaded as a copy with no
//! ZONEMD.

use dns_proto::{Name, RData, RecordType};
use tadoru_core::{CryptoLimit, RecordSet};

use crate::anchors::TrustAnchors;
use crate::keys::{CandidateKeys, DsMatch, Support, Unmatched, ZoneKeys};
use crate::serial_time::SerialTime;
use crate::signature::{CryptoBudget, Unverified};
use crate::wall::Wall;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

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
}

/// What steps 1 to 3 proved of a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZonemdTrust {
    /// The SOA set and the ZONEMD set are Secure. Steps 4 and 5 decide.
    Secure,
    /// The apex NSEC is Secure and its bitmap does not name ZONEMD: the zone holds no ZONEMD, and
    /// DNSSEC proves it. No digest can be verified.
    ProvedAbsent,
}

/// Why steps 1 to 3 refused a copy. Each one ends the verification, and the digest is not
/// computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ZonemdDistrust {
    /// The copy holds no DNSKEY set at the apex, or no key of it matches a trust anchor.
    #[error("{}", keys_words(*.0))]
    Keys(Unmatched),
    /// The DNSKEY set, the SOA set, the ZONEMD set or the apex NSEC did not verify.
    #[error("the {rtype} set of the apex does not verify: {}", unverified_words(*rtype, *why))]
    Signature { rtype: RecordType, why: Unverified },
    /// The apex NSEC names ZONEMD, and the copy holds no ZONEMD (step 2).
    #[error("the signed NSEC record of the apex names ZONEMD, and the copy holds no ZONEMD record")]
    Missing,
    /// The copy holds no ZONEMD, and no Secure NSEC at the apex says whether it should.
    #[error(
        "the copy holds no ZONEMD record, and no signed NSEC record of the apex proves that the \
         zone has none"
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
/// prove.
///
/// 1. The apex DNSKEY set is read into candidate keys, and matched against `anchors`. The anchors
///    decide, not the copy: a copy that brings its own keys proves nothing. The keys that an anchor
///    matched, and no others, must sign the set. A copy with no DNSKEY set, or whose set no anchor
///    matches, is [`ZonemdDistrust::Keys`]. So is every copy where each anchor was revoked: no key
///    is trusted, and the copy fails closed.
/// 2. The keys of that set verify the SOA set.
/// 3. Where the copy holds an apex ZONEMD set, the keys verify it, and the outcome is
///    [`ZonemdTrust::Secure`].
/// 4. Where it holds none, the keys verify the apex NSEC, and its bitmap decides: ZONEMD named is
///    [`ZonemdDistrust::Missing`], and not named is [`ZonemdTrust::ProvedAbsent`]. No apex NSEC, or
///    one that is not a single NSEC record, is [`ZonemdDistrust::Unproved`]. An apex that NSEC3
///    proves has no NSEC, so it is `Unproved` too, which fails closed.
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
    anchors: &TrustAnchors,
    wall: Wall,
    support: Support,
    budget: &mut CryptoBudget,
) -> Result<ZonemdTrust, ZonemdDistrust> {
    let now = match wall {
        Wall::Checked(now) | Wall::Unconfirmed(now) => now,
        Wall::Implausible => return Err(ZonemdDistrust::Clock),
    };
    placed(sets)?;
    let keys = zone_keys(sets, anchors, now, wall, support, budget)?;
    secure(&keys, &sets.soa, now, wall, budget)?;
    if let Some(zonemd) = &sets.zonemd {
        secure(&keys, zonemd, now, wall, budget)?;
        return Ok(ZonemdTrust::Secure);
    }
    let Some(nsec) = &sets.nsec else {
        return Err(ZonemdDistrust::Unproved);
    };
    secure(&keys, nsec, now, wall, budget)?;
    match nsec.rdata() {
        [RData::Nsec(nsec)] if nsec.type_bit_maps.contains(RecordType::ZONEMD) => {
            Err(ZonemdDistrust::Missing)
        }
        [RData::Nsec(_)] => Ok(ZonemdTrust::ProvedAbsent),
        _ => Err(ZonemdDistrust::Unproved),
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

/// The keys of the apex DNSKEY set, where a key that an anchor matched signed it.
fn zone_keys(
    sets: &ApexSets<'_>,
    anchors: &TrustAnchors,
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
    let entry = match candidates.match_anchor(&anchors.dnskeys()) {
        DsMatch::Matched(entry) => entry,
        DsMatch::Unmatched(miss) => return Err(ZonemdDistrust::Keys(miss)),
        // An anchor match never answers this. Where it did, no key is trusted.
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
    let named = "the key of the apex DNSKEY set that a trust anchor names";
    match miss {
        Unmatched::NoKey | Unmatched::DigestMismatch => {
            "no key of the apex DNSKEY set is a trust anchor".to_owned()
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
            "no signature is by the key that a trust anchor names"
        }
        Unverified::NoKey => "no signature is by a key of the zone",
        Unverified::NotYetValid => "its signatures are not valid yet",
        Unverified::Expired => "its signatures expired",
        Unverified::Invalid => "its signature is false",
        Unverified::Spent(_) => "the check stopped at the work limit of this server",
    }
}
