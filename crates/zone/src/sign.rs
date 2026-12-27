//! The signatures of a zone (RFC 4034 section 3, RFC 4035 section 2).
//!
//! [`Draft::of`] makes the NSEC or the NSEC3 chain, and signs it and each set of a source but the
//! SOA. [`Draft::judge`] says if the zone that is served would change. Where it would not, the
//! served SOA and its signature stay as they are. Where it would, [`Changed::finish`] signs the SOA
//! with a new serial. A signature of ECDSA is another one each time, so a second signature of one
//! SOA is other content under one serial. No call here makes one at a serial that [`Base`] names.
//!
//! All of it is pure and in memory. The private keys are behind [`ZoneKey`], which another crate
//! implements. A run ends in the middle where [`Limit::stop`] says so, and then gives nothing.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;

use dns_proto::{
    CanonicalSet, Class, Dnskey, Name, ProtoError, RData, Record, RecordType, Rrsig, Serial, Ttl,
};

use crate::difference::{Shown, same_records};
use crate::master::SIGNED;
use crate::signed::CHAIN;
use crate::signed_file::Denial;
use crate::{ContentDigest, RowState, SignedError, Witnessed, Zone, key_of};

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub mod check;
mod nsec;
pub(crate) mod nsec3;
mod room;
mod size;
pub(crate) mod times;

pub use room::SignedForm;
pub use size::{Holding, KeyShape, RunRoom, SignedSize};
pub use times::{SignatureDays, SignatureEnd, SignatureTimes};

/// The lifetime of the DNSKEY set.
pub const DNSKEY_TTL: Ttl = match Ttl::new(3_600) {
    Some(ttl) => ttl,
    None => Ttl::ZERO,
};

/// The types by which a child asks its parent for another DS set (RFC 7344): CDS and CDNSKEY.
const PARENT_SIGNALS: [RecordType; 2] = [RecordType::new(59), RecordType::new(60)];

/// The most keys of a zone.
const MAX_KEYS: usize = 8;

/// The longest lifetime of a record in a signed zone, 4 days. The wait after a change of keys counts on
/// it, because a cache can hold a record with an old signature for so long.
pub const LONGEST_TTL: Ttl = match Ttl::new(345_600) {
    Some(ttl) => ttl,
    None => Ttl::ZERO,
};

/// The most keys that sign one set: the old and the new key of a rollover.
const MAX_SIGNERS: usize = 2;

/// How many names a run takes between two questions of [`Limit::stop`].
const STRIDE: usize = 4_096;

/// How a zone is signed, beside its keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningRules {
    pub days: SignatureDays,
    pub denial: Denial,
}

/// Which sets a key signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Covered {
    /// The DNSKEY set.
    Keys,
    /// Every other set.
    Rest,
}

/// A private key of a zone. This crate holds none, so the crate that does implements this.
pub trait ZoneKey {
    /// The public part. Two keys can share a key tag, so this says whether two keys are the same.
    fn dnskey(&self) -> &Dnskey<'static>;
    fn signs(&self, covered: Covered) -> bool;
    /// The Signature field of an RRSIG over `octets`.
    fn sign(&self, octets: &[u8]) -> Result<Vec<u8>, NoSignature>;
    /// Whether `signature` is one of this key over `octets`. A run asks this only where another key
    /// of the zone has the same key tag.
    fn made(&self, octets: &[u8], signature: &[u8]) -> bool;
}

/// A key gave no signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the key gave no signature")]
pub struct NoSignature;

/// How far a run can go.
#[derive(Clone, Copy)]
pub struct Limit<'a> {
    /// The most signatures. A check of an old one counts too.
    pub signatures: usize,
    /// The most octets that the signatures cover, summed.
    pub octets: usize,
    /// Whether to stop now. A run asks before each set and each signature.
    pub stop: &'a dyn Fn() -> bool,
}

/// What a run did so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Work {
    /// The signatures made, and the old ones that a key checked.
    pub signatures: usize,
    /// The octets that those cover.
    pub octets: usize,
    /// The old signatures that stay.
    pub kept: usize,
}

/// Where a run takes old signatures from.
///
/// With [`Self::Signed`] and [`Self::Draft`] the caller promises that each signature there, and
/// each one of the [`Base::served`] that the draft is judged by, is a good one, by a key of the
/// DNSKEY set there. A run checks no old signature that it keeps, but for a shared key tag, so a bad
/// one stays bad. A version of this module and a draft hold the promise. [`Zone::with_signed`]
/// checks no signature, so a caller that reads a version from a file can promise it only where the
/// digest of that version is the one that was stored when it was made.
#[derive(Clone, Copy)]
pub enum Reuse<'a> {
    /// Nothing old stays, the signature of the served SOA included.
    Nothing,
    Signed(&'a Zone),
    Draft(&'a Draft),
}

/// What a new version stands on.
#[derive(Debug, Clone, Default)]
pub struct Base {
    /// The version that clients see.
    pub served: Option<Arc<Zone>>,
    /// What the witness holds of the last version that was served. It is not read from `served`: a
    /// zone that waits for its first signature shows the serial of its source.
    pub row: Option<Witnessed>,
}

/// Why a list of keys cannot sign a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeysProblem {
    #[error("a zone with no key takes no signature")]
    None,
    #[error("a zone has at most 8 keys")]
    TooMany,
    #[error("a key is there twice")]
    Twice,
    #[error("the keys of a zone have one algorithm")]
    MixedAlgorithm,
    #[error("no key signs {}", what(*.0))]
    NoneFor(Covered),
    #[error("more than 2 keys sign {}", what(*.0))]
    TooManyFor(Covered),
    #[error("the keys, or what they sign, changed during the run")]
    Changed,
}

fn what(covered: Covered) -> &'static str {
    match covered {
        Covered::Keys => "the DNSKEY set",
        Covered::Rest => "the sets of the zone",
    }
}

/// Why there is no signed version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DraftError {
    #[error(transparent)]
    Keys(#[from] KeysProblem),
    #[error("the clock is before 1970")]
    Time,
    #[error("the source holds a {rtype} record at {name}, which the signer makes")]
    SignerType {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("the source holds a {rtype} set at its apex, which can change the DS of the parent")]
    ParentSignal { rtype: RecordType },
    #[error(
        "the {rtype} record at {name} has a TTL of {ttl} seconds, and a signed zone takes at most \
         {LONGEST_TTL}"
    )]
    LongTtl {
        name: Name<'static>,
        rtype: RecordType,
        ttl: Ttl,
    },
    #[error("the {rtype} records at {name} have different lifetimes")]
    MixedTtl {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("the {rtype} set at {name} has no signed form: {error}")]
    Set {
        name: Name<'static>,
        rtype: RecordType,
        error: ProtoError,
    },
    #[error("a key gave no signature for the {rtype} set at {name}")]
    NoSignature {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("the run passed its limit")]
    AboveLimit(Work),
    #[error("the run was stopped")]
    Stopped(Work),
    #[error("the new serial {0} is not ahead of the version before")]
    SerialNotMoved(Serial),
    #[error("the zone stops, because its witness row came from an archive and nobody accepted it")]
    Fenced,
    #[error(transparent)]
    Signed(#[from] SignedError),
}

/// A key with all that a run takes from it but its signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyUse {
    dnskey: Dnskey<'static>,
    keys: bool,
    rest: bool,
}

impl KeyUse {
    fn signs(&self, covered: Covered) -> bool {
        match covered {
            Covered::Keys => self.keys,
            Covered::Rest => self.rest,
        }
    }
}

/// The uses of `keys`, or why they cannot sign a zone.
fn uses<K: ZoneKey>(keys: &[K]) -> Result<Vec<KeyUse>, KeysProblem> {
    let uses: Vec<KeyUse> = keys
        .iter()
        .map(|key| KeyUse {
            dnskey: key.dnskey().clone(),
            keys: key.signs(Covered::Keys),
            rest: key.signs(Covered::Rest),
        })
        .collect();
    let first = uses.first().ok_or(KeysProblem::None)?;
    if uses.len() > MAX_KEYS {
        return Err(KeysProblem::TooMany);
    }
    if uses
        .iter()
        .any(|key| key.dnskey.algorithm() != first.dnskey.algorithm())
    {
        return Err(KeysProblem::MixedAlgorithm);
    }
    let mut rest = uses.as_slice();
    while let Some((key, others)) = rest.split_first() {
        if others.iter().any(|other| other.dnskey == key.dnskey) {
            return Err(KeysProblem::Twice);
        }
        rest = others;
    }
    for covered in [Covered::Keys, Covered::Rest] {
        match uses.iter().filter(|key| key.signs(covered)).count() {
            0 => return Err(KeysProblem::NoneFor(covered)),
            1..=MAX_SIGNERS => {}
            _ => return Err(KeysProblem::TooManyFor(covered)),
        }
    }
    Ok(uses)
}

/// The records that a signed version adds to its source, by [`key_of`] their owner.
type Overlay = HashMap<Vec<u8>, Vec<Record<'static>>>;

/// One set of a zone that gets a signature.
#[derive(Clone, Copy)]
struct Set<'z> {
    /// [`key_of`] the owner.
    key: &'z [u8],
    owner: &'z Name<'static>,
    rtype: RecordType,
    ttl: Ttl,
    records: &'z [Record<'static>],
}

impl<'z> Set<'z> {
    /// `None` where there is no record.
    fn new(key: &'z [u8], records: &'z [Record<'static>]) -> Option<Self> {
        let first = records.first()?;
        Some(Self {
            key,
            owner: &first.name,
            rtype: first.record_type(),
            ttl: first.ttl,
            records,
        })
    }

    fn canonical(&self) -> Result<CanonicalSet<'z>, ProtoError> {
        let data = self.records.iter().map(|record| &record.rdata);
        CanonicalSet::new(self.owner, Class::IN, self.rtype, data)
    }

    fn covered(&self) -> Covered {
        match self.rtype {
            RecordType::DNSKEY => Covered::Keys,
            _ => Covered::Rest,
        }
    }
}

/// Each set of the source that gets a signature (RFC 4035 section 2.2), without the SOA: the sets
/// of each name that the zone has authority for, and the DS set of each delegation. The NS set of a
/// delegation and glue are not among them.
fn source_sets(zone: &Zone) -> impl Iterator<Item = Set<'_>> {
    let names = zone.names.iter().flat_map(|(key, held)| {
        held.records
            .chunk_by(|one, other| one.record_type() == other.record_type())
            .filter_map(|run| Set::new(key, run))
    });
    let cuts = zone
        .cuts
        .iter()
        .filter_map(|(key, cut)| Set::new(key, cut.ds()));
    names.filter(|set| set.rtype != RecordType::SOA).chain(cuts)
}

/// The records of an overlay at `key`.
fn overlay_at<'a>(overlay: Option<&'a Overlay>, key: &[u8]) -> &'a [Record<'static>] {
    overlay
        .and_then(|overlay| overlay.get(key))
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// The part that a run takes old signatures from.
#[derive(Clone, Default)]
struct Old<'a> {
    source: Option<&'a Zone>,
    overlay: Option<&'a Overlay>,
    /// The DNSKEY records of that version.
    keys: Vec<&'a Record<'static>>,
}

impl<'a> Old<'a> {
    fn of(reuse: Reuse<'a>) -> Self {
        let (source, overlay) = match reuse {
            Reuse::Nothing => return Self::default(),
            Reuse::Signed(zone) => (zone, zone.signed().map(|signed| &signed.owners)),
            Reuse::Draft(draft) => (&*draft.source, Some(&draft.overlay)),
        };
        let keys = overlay_at(overlay, &key_of(&source.apex))
            .iter()
            .filter(|record| record.record_type() == RecordType::DNSKEY)
            .collect();
        Self {
            source: Some(source),
            overlay,
            keys,
        }
    }

    /// The set of `rtype` at `key`, in its canonical form. `None` where there is none, or where it
    /// has no such form.
    fn canonical(&self, key: &[u8], rtype: RecordType) -> Option<CanonicalSet<'a>> {
        let zone = self.source?;
        if rtype == RecordType::DNSKEY {
            let owner = &self.keys.first()?.name;
            let data = self.keys.iter().map(|record| &record.rdata);
            return CanonicalSet::new(owner, Class::IN, rtype, data).ok();
        }
        // The signer makes it, so it is in the overlay, also at a cut and at an owner that the
        // source does not know. There is one at an owner.
        if CHAIN.contains(&rtype) {
            let made = overlay_at(self.overlay, key)
                .iter()
                .find(|record| record.record_type() == rtype)?;
            return Set::new(&[], std::slice::from_ref(made))?.canonical().ok();
        }
        let records = match (zone.cuts.get(key), zone.names.get(key)) {
            (Some(cut), _) if rtype == RecordType::DS => cut.ds(),
            (Some(_), _) | (None, None) => return None,
            // The signature of a served SOA covers the served serial.
            (None, Some(_)) if rtype == RecordType::SOA => std::slice::from_ref(zone.soa_record()?),
            (None, Some(held)) => held.of(rtype),
        };
        Set::new(&[], records)?.canonical().ok()
    }

    /// The signatures at `key` that cover `rtype`.
    fn signatures(
        &self,
        key: &[u8],
        rtype: RecordType,
    ) -> impl Iterator<Item = &'a Rrsig<'static>> {
        overlay_at(self.overlay, key)
            .iter()
            .filter_map(move |record| match &record.rdata {
                RData::Rrsig(rrsig) if rrsig.type_covered() == rtype => Some(rrsig),
                _ => None,
            })
    }

    /// Whether `key` was a key of that version, and whether another key of it has the same key tag
    /// and algorithm, so that a signature there does not say which of them made it.
    fn holds(&self, key: &Dnskey<'static>) -> Option<Shared> {
        let mut others = false;
        let mut there = false;
        for record in &self.keys {
            let RData::Dnskey(old) = &record.rdata else {
                continue;
            };
            match old == key {
                true => there = true,
                false => {
                    others |= old.key_tag() == key.key_tag() && old.algorithm() == key.algorithm();
                }
            }
        }
        there.then_some(Shared(others))
    }
}

/// Whether two keys share one key tag.
#[derive(Clone, Copy)]
struct Shared(bool);

/// The state of one run.
struct Run<'a> {
    apex: &'a Name<'static>,
    old: Old<'a>,
    days: SignatureDays,
    now: u32,
    limit: Limit<'a>,
    work: Work,
    /// What the signature of today covers, and what an old one covers.
    today: Vec<u8>,
    before: Vec<u8>,
}

impl Run<'_> {
    fn ask(&self) -> Result<(), DraftError> {
        match (self.limit.stop)() {
            true => Err(DraftError::Stopped(self.work)),
            false => Ok(()),
        }
    }

    /// Count one signature over `octets` octets, before it is made.
    fn spend(&mut self, octets: usize) -> Result<(), DraftError> {
        self.ask()?;
        let signatures = self.work.signatures.saturating_add(1);
        let octets = self.work.octets.saturating_add(octets);
        if signatures > self.limit.signatures || octets > self.limit.octets {
            return Err(DraftError::AboveLimit(self.work));
        }
        self.work.signatures = signatures;
        self.work.octets = octets;
        Ok(())
    }

    /// The signatures of `set` by each of `keys` that signs it.
    fn cover<K: ZoneKey>(
        &mut self,
        set: &Set<'_>,
        keys: &[K],
    ) -> Result<Vec<Record<'static>>, DraftError> {
        self.ask()?;
        let failed = |error| DraftError::Set {
            name: set.owner.clone(),
            rtype: set.rtype,
            error,
        };
        if set.records.iter().any(|record| record.ttl != set.ttl) {
            return Err(DraftError::MixedTtl {
                name: set.owner.clone(),
                rtype: set.rtype,
            });
        }
        let canonical = set.canonical().map_err(failed)?;
        let old = self.old.canonical(set.key, set.rtype);
        let mut signed = Vec::new();
        for key in keys.iter().filter(|key| key.signs(set.covered())) {
            let kept = match &old {
                Some(old) => self.kept(set, &canonical, old, key)?,
                None => None,
            };
            signed.push(match kept {
                Some(record) => record,
                None => self
                    .sign(set, &canonical, key)
                    .map_err(|error| match error {
                        Refused::Set(error) => failed(error),
                        Refused::Run(error) => error,
                    })?,
            });
        }
        Ok(signed)
    }

    /// The RRSIG of `set` by `key`. Each field that names the key comes from this one `key`.
    fn rrsig<K: ZoneKey>(
        &self,
        set: &Set<'_>,
        key: &K,
        (inception, expiration): (u32, u32),
        signature: Vec<u8>,
    ) -> Rrsig<'static> {
        let dnskey = key.dnskey();
        Rrsig::new(
            set.rtype,
            dnskey.algorithm(),
            // A name has 127 labels at most. The octets are refused for a count past the owner.
            u8::try_from(set.owner.rrsig_label_count()).unwrap_or(u8::MAX),
            set.ttl.seconds(),
            expiration,
            inception,
            dnskey.key_tag(),
            self.apex.clone(),
            signature,
        )
    }

    /// The old signature of `set` by `key`, where it covers the very octets that a signature of
    /// today with its times covers, and has enough time left. So a change of the records, of the
    /// lifetime or of the key drops it. Anything wrong with the old part is no error.
    fn kept<K: ZoneKey>(
        &mut self,
        set: &Set<'_>,
        canonical: &CanonicalSet<'_>,
        old: &CanonicalSet<'_>,
        key: &K,
    ) -> Result<Option<Record<'static>>, DraftError> {
        let dnskey = key.dnskey();
        let Some(Shared(shared)) = self.old.holds(dnskey) else {
            return Ok(None);
        };
        let candidates: Vec<&Rrsig<'static>> = self
            .old
            .signatures(set.key, set.rtype)
            .filter(|rrsig| {
                rrsig.key_tag() == dnskey.key_tag() && rrsig.algorithm() == dnskey.algorithm()
            })
            .filter(|rrsig| times::stays(rrsig, self.now, self.days))
            .collect();
        for rrsig in candidates {
            let times = (rrsig.signature_inception(), rrsig.signature_expiration());
            let mut today = self.rrsig(set, key, times, Vec::new());
            self.before.clear();
            self.today.clear();
            let written = old.write_signed_data(rrsig, &mut self.before).is_ok()
                && canonical.write_signed_data(&today, &mut self.today).is_ok();
            if !written || self.before != self.today {
                continue;
            }
            if shared {
                self.spend(self.today.len())?;
                if !key.made(&self.today, rrsig.signature()) {
                    continue;
                }
            }
            self.work.kept += 1;
            today = self.rrsig(set, key, times, rrsig.signature().to_vec());
            return Ok(Some(beside(set, today)));
        }
        Ok(None)
    }

    fn sign<K: ZoneKey>(
        &mut self,
        set: &Set<'_>,
        canonical: &CanonicalSet<'_>,
        key: &K,
    ) -> Result<Record<'static>, Refused> {
        let times = times::from(self.now, self.days);
        let unsigned = self.rrsig(set, key, times, Vec::new());
        self.today.clear();
        canonical
            .write_signed_data(&unsigned, &mut self.today)
            .map_err(Refused::Set)?;
        self.spend(self.today.len()).map_err(Refused::Run)?;
        let signature = key.sign(&self.today).map_err(|NoSignature| {
            Refused::Run(DraftError::NoSignature {
                name: set.owner.clone(),
                rtype: set.rtype,
            })
        })?;
        Ok(beside(set, self.rrsig(set, key, times, signature)))
    }
}

/// Why [`Run::sign`] made no signature.
enum Refused {
    Set(ProtoError),
    Run(DraftError),
}

/// The record of a signature of `set`: its owner in its case, and its lifetime.
fn beside(set: &Set<'_>, rrsig: Rrsig<'static>) -> Record<'static> {
    Record::new(set.owner.clone(), Class::IN, set.ttl, RData::Rrsig(rrsig))
}

/// The signatures of a source, but for the SOA.
#[derive(Debug)]
pub struct Draft {
    source: Arc<Zone>,
    overlay: Overlay,
    keys: Vec<KeyUse>,
    rules: SigningRules,
    /// The time of the run, in seconds since 1970 modulo 2^32.
    now: u32,
    work: Work,
    /// Whether old signatures can stay ([`Reuse`]).
    reuses: bool,
}

impl Draft {
    /// Makes the chain of `source` in the form of `rules`. Signs it, and each set of `source` that
    /// gets a signature but the SOA, with each of `keys` that signs it. A signature of `reuse` stays
    /// where it still covers its set and has more than half of the days of `rules` and one hour left.
    /// Every key of `keys` goes into the DNSKEY set.
    ///
    /// # Errors
    ///
    /// Where the keys or the source take no part in a signed zone, where a key gives no signature,
    /// and where `limit` ends the run. The run then gives nothing of what it did.
    pub fn of<K: ZoneKey>(
        source: Arc<Zone>,
        reuse: Reuse<'_>,
        rules: SigningRules,
        keys: &[K],
        now: SystemTime,
        limit: &Limit<'_>,
    ) -> Result<Self, DraftError> {
        let uses = uses(keys)?;
        let now = times::wire(now).ok_or(DraftError::Time)?;
        takes_records(&source)?;
        let apex_key = key_of(&source.apex);
        let dnskeys: Vec<Record<'static>> = uses
            .iter()
            .map(|key| {
                let data = RData::Dnskey(key.dnskey.clone());
                Record::new(source.apex.clone(), Class::IN, DNSKEY_TTL, data)
            })
            .collect();
        let chain = match rules.denial {
            Denial::Nsec => {
                takes_nsec(&source)?;
                nsec::chain(&source, limit)?
            }
            Denial::Nsec3 => nsec3::chain(&source, limit)?,
        };
        let reuses = !matches!(reuse, Reuse::Nothing);
        let mut run = Run {
            apex: &source.apex,
            old: Old::of(reuse),
            days: rules.days,
            now,
            limit: *limit,
            work: Work::default(),
            today: Vec::new(),
            before: Vec::new(),
        };
        let mut overlay = Overlay::new();
        let made = chain
            .iter()
            .filter_map(|(key, record)| Set::new(key, std::slice::from_ref(record)));
        let sets = source_sets(&source).chain(Set::new(&apex_key, &dnskeys));
        for set in sets.chain(made) {
            let signed = run.cover(&set, keys)?;
            match overlay.get_mut(set.key) {
                Some(held) => held.extend(signed),
                None => {
                    overlay.insert(set.key.to_vec(), signed);
                }
            }
        }
        let work = run.work;
        overlay.entry(apex_key).or_default().extend(dnskeys);
        for (key, record) in chain {
            overlay.entry(key).or_default().push(record);
        }
        Ok(Self {
            source,
            overlay,
            keys: uses,
            rules,
            now,
            work,
            reuses,
        })
    }

    pub fn work(&self) -> Work {
        self.work
    }

    /// Says if this draft changes what `base` serves, octet for octet.
    ///
    /// It does not where all of these hold. Then the served SOA and its signatures stay.
    ///
    /// - The draft can keep old signatures ([`Reuse`]).
    /// - `base.served` is what `base.row` names, by its serial and its digest.
    /// - Its SOA is that of the source but for the serial, and the signatures of that SOA can stay.
    /// - Each other record is the same.
    ///
    /// # Errors
    ///
    /// [`DraftError::Fenced`] where `base.row` is fenced: the zone stops until a person acts, so
    /// there is no old version to keep and no new one to sign. [`KeysProblem::Changed`] where `keys`
    /// are not those of the draft, or sign other sets. Else as [`Self::of`]: the work of `limit` goes
    /// on from the draft.
    pub fn judge<K: ZoneKey>(
        mut self,
        base: Base,
        keys: &[K],
        limit: &Limit<'_>,
    ) -> Result<Judged, DraftError> {
        self.ask(limit)?;
        self.takes(&base, keys)?;
        let before = self.work.kept;
        if let (Some(served), Some(row), true) = (&base.served, &base.row, self.reuses)
            && let Some((soa, signatures)) = self.kept_soa(served, row.serial(), keys, limit)?
        {
            let apex_key = key_of(&self.source.apex);
            let at_apex = self.overlay.entry(apex_key.clone()).or_default();
            let without = at_apex.len();
            at_apex.extend(signatures);
            let drafted = Shown::new(&self.source, Some(&self.overlay));
            let same = same_records(Shown::of(served), drafted, limit.stop)
                .ok_or(DraftError::Stopped(self.work))?;
            // The digest reads each record again, so it comes last.
            if same && names(row, served) {
                return self
                    .version(base, soa, limit)
                    .map(|version| Judged::Same(Box::new(version)));
            }
            if let Some(held) = self.overlay.get_mut(&apex_key) {
                held.truncate(without);
            }
        }
        self.work.kept = before;
        self.ask(limit)?;
        Ok(Judged::Changed(Changed { draft: self, base }))
    }

    /// This draft as one that needs a new serial, with no question whether it changes anything: for a
    /// zone whose served version has no file, which only a new version gets.
    ///
    /// # Errors
    ///
    /// Those of [`Self::judge`] for the row and the keys.
    pub fn changed<K: ZoneKey>(self, base: Base, keys: &[K]) -> Result<Changed, DraftError> {
        self.takes(&base, keys)?;
        Ok(Changed { draft: self, base })
    }

    fn takes<K: ZoneKey>(&self, base: &Base, keys: &[K]) -> Result<(), DraftError> {
        self.proves(keys)?;
        match base.row.is_some_and(|row| row.state() == RowState::Fenced) {
            true => Err(DraftError::Fenced),
            false => Ok(()),
        }
    }

    fn ask(&self, limit: &Limit<'_>) -> Result<(), DraftError> {
        match (limit.stop)() {
            true => Err(DraftError::Stopped(self.work)),
            false => Ok(()),
        }
    }

    /// Refuse `keys` where they are not those of the draft.
    fn proves<K: ZoneKey>(&self, keys: &[K]) -> Result<(), KeysProblem> {
        match uses(keys)? == self.keys {
            true => Ok(()),
            false => Err(KeysProblem::Changed),
        }
    }

    /// The SOA of the source with `serial`.
    fn soa(&self, serial: Serial) -> Result<Record<'static>, SignedError> {
        let held = self
            .source
            .names
            .get(&key_of(&self.source.apex))
            .and_then(|held| held.of(RecordType::SOA).first());
        let mut record = held.ok_or(SignedError::Soa)?.clone();
        if let RData::Soa(soa) = &mut record.rdata {
            soa.serial = serial;
        }
        Ok(record)
    }

    fn run<'a>(&'a self, reuse: Reuse<'a>, limit: &Limit<'a>) -> Run<'a> {
        Run {
            apex: &self.source.apex,
            old: Old::of(reuse),
            days: self.rules.days,
            now: self.now,
            limit: *limit,
            work: self.work,
            today: Vec::new(),
            before: Vec::new(),
        }
    }

    /// The served SOA with a signature of it by each key, where all of those can stay. `None`
    /// also where that SOA is not the SOA of the source with the serial `row`. A signature by
    /// another key is one that the walk over all records finds.
    fn kept_soa<K: ZoneKey>(
        &mut self,
        served: &Zone,
        row: Serial,
        keys: &[K],
        limit: &Limit<'_>,
    ) -> Result<Option<(Record<'static>, Vec<Record<'static>>)>, DraftError> {
        self.ask(limit)?;
        let soa = self.soa(row)?;
        let exact = served
            .soa_record()
            .is_some_and(|held| crate::digest::wire_form(held) == crate::digest::wire_form(&soa));
        if !exact {
            return Ok(None);
        }
        let apex_key = key_of(&self.source.apex);
        let mut run = self.run(Reuse::Signed(served), limit);
        let set = Set::new(&apex_key, std::slice::from_ref(&soa));
        let (Some(set), Some(old)) = (set, run.old.canonical(&apex_key, RecordType::SOA)) else {
            return Ok(None);
        };
        let canonical = set.canonical().map_err(|error| DraftError::Set {
            name: set.owner.clone(),
            rtype: set.rtype,
            error,
        })?;
        let mut signatures = Some(Vec::new());
        for key in keys.iter().filter(|key| key.signs(Covered::Rest)) {
            let kept = run.kept(&set, &canonical, &old, key)?;
            signatures = signatures.zip(kept).map(|(mut all, kept)| {
                all.push(kept);
                all
            });
        }
        self.work = run.work;
        Ok(signatures.map(|signatures| (soa, signatures)))
    }

    /// The signed version with `soa` as its served SOA, whose signatures the overlay holds.
    fn version(
        self,
        base: Base,
        soa: Record<'static>,
        limit: &Limit<'_>,
    ) -> Result<Version, DraftError> {
        self.ask(limit)?;
        let records = self.overlay.into_values().flatten().collect();
        Ok(Version {
            zone: Zone::clone(&self.source).with_signed(soa, records)?,
            work: self.work,
            source: self.source,
            base,
            keys: self.keys,
            rules: self.rules,
        })
    }
}

/// Whether the digest of `row` is that of `served`.
fn names(row: &Witnessed, served: &Zone) -> bool {
    row.digest_version() == ContentDigest::VERSION
        && row.digest().is_some_and(|digest| digest == served.digest())
}

/// What [`Draft::judge`] says.
#[derive(Debug)]
pub enum Judged {
    /// Each record that is served stays, the serial among them, so the digest is that of the row.
    /// The source can still be another one.
    Same(Box<Version>),
    Changed(Changed),
}

/// A draft that needs a new serial.
#[derive(Debug)]
pub struct Changed {
    draft: Draft,
    base: Base,
}

impl Changed {
    /// Signs the SOA with the serial `n`.
    ///
    /// The witness chooses `n` and admits it ([`Witnessed::judge`]). This holds only that no serial
    /// goes back or names two contents. It does not judge the bound from the first serial.
    ///
    /// # Errors
    ///
    /// [`DraftError::SerialNotMoved`] where `n` is not ahead of the serial of the row (RFC 1982), and
    /// half a circle away is not ahead. Also where `n` is the serial of a signed version that is
    /// served, because that serial has its content. A zone that is served with no signature is no such
    /// version, because its serial can be that of the source alone. Else as [`Draft::judge`].
    pub fn finish<K: ZoneKey>(
        self,
        n: Serial,
        keys: &[K],
        limit: &Limit<'_>,
    ) -> Result<Version, DraftError> {
        let Self { mut draft, base } = self;
        draft.proves(keys)?;
        let not_ahead = base.row.is_some_and(|row| !n.is_ahead_of(row.serial()));
        let of_served = base
            .served
            .as_ref()
            .is_some_and(|served| served.signed().is_some() && served.served_soa().serial == n);
        if not_ahead || of_served {
            return Err(DraftError::SerialNotMoved(n));
        }
        let soa = draft.soa(n)?;
        let apex_key = key_of(&draft.source.apex);
        let set = Set::new(&apex_key, std::slice::from_ref(&soa)).ok_or(SignedError::Soa)?;
        let mut run = draft.run(Reuse::Nothing, limit);
        let signed = run.cover(&set, keys)?;
        draft.work = run.work;
        draft.overlay.entry(apex_key).or_default().extend(signed);
        draft.version(base, soa, limit)
    }
}

/// A signed version, with what it was made from. Its zone cannot be replaced, so what
/// [`Self::rests_on`] says is always about the zone that was judged. A caller reads the zone, or
/// takes it and gives the proof up:
///
/// ```
/// fn read(version: zone::sign::Version) -> (dns_proto::Serial, zone::Zone) {
///     (version.zone().served_soa().serial, version.into_zone())
/// }
/// ```
///
/// ```compile_fail,E0616
/// fn replace(version: &mut zone::sign::Version, other: zone::Zone) {
///     version.zone = other;
/// }
/// ```
#[derive(Debug)]
pub struct Version {
    zone: Zone,
    work: Work,
    source: Arc<Zone>,
    base: Base,
    keys: Vec<KeyUse>,
    rules: SigningRules,
}

impl Version {
    pub fn zone(&self) -> &Zone {
        &self.zone
    }

    pub fn into_zone(self) -> Zone {
        self.zone
    }

    pub fn work(&self) -> Work {
        self.work
    }

    /// Whether this version was made from these. A caller that made it without a lock asks this
    /// under the lock. It reads no record: a source and a served version are the same where they are
    /// one value in memory, and a row where all that the witness holds is the same. It says nothing about the time ([`SignatureTimes::hold_at`]).
    pub fn rests_on<K: ZoneKey>(
        &self,
        source: &Arc<Zone>,
        base: &Base,
        keys: &[K],
        rules: SigningRules,
    ) -> bool {
        let served = match (&self.base.served, &base.served) {
            (Some(one), Some(other)) => Arc::ptr_eq(one, other),
            (None, None) => true,
            _ => false,
        };
        Arc::ptr_eq(&self.source, source)
            && served
            && self.base.row == base.row
            && self.rules == rules
            && uses(keys).is_ok_and(|keys| keys == self.keys)
    }
}

/// The NSEC records of `source`, in canonical order, for the fixtures of a signed form
/// ([`crate::fixtures::signed_chain`]).
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn chain_of(source: &Zone) -> Vec<Record<'static>> {
    let free = Limit {
        signatures: usize::MAX,
        octets: usize::MAX,
        stop: &|| false,
    };
    let chain = nsec::chain(source, &free).unwrap_or_default();
    chain.into_iter().map(|(_, record)| record).collect()
}

/// The NSEC3 records of `source` in the order of their hashes, with the NSEC3PARAM record, for the
/// fixtures of a signed form ([`crate::fixtures::signed_nsec3_chain`]).
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn nsec3_chain_of(source: &Zone) -> Vec<Record<'static>> {
    let free = Limit {
        signatures: usize::MAX,
        octets: usize::MAX,
        stop: &|| false,
    };
    let chain = nsec3::chain(source, &free).unwrap_or_default();
    chain.into_iter().map(|(_, record)| record).collect()
}

/// The NSEC3 records of `source` by `salt` and `iterations`, for the examples of an RFC.
#[cfg(test)]
pub(crate) fn nsec3_chain_by(
    source: &Zone,
    salt: &'static [u8],
    iterations: u16,
) -> Vec<Record<'static>> {
    let free = Limit {
        signatures: usize::MAX,
        octets: usize::MAX,
        stop: &|| false,
    };
    let chain = nsec3::chain_by_parameters(source, salt, iterations, &free).unwrap_or_default();
    chain.into_iter().map(|(_, record)| record).collect()
}

#[cfg(test)]
pub(crate) use nsec3::hash_of as nsec3_hash_of;

/// Refuse a source that a signer leaves alone, by what it is and what it holds, and one that can
/// have no chain of `denial`. It needs no key, so a caller can ask it before it makes one.
/// [`Draft::of`] asks the same. For NSEC3 it hashes each name.
///
/// # Errors
///
/// [`DraftError`] with the name that is in the way.
pub fn takes_signature(source: &Zone, denial: Denial) -> Result<(), DraftError> {
    takes_records(source)?;
    match denial {
        Denial::Nsec => takes_nsec(source),
        Denial::Nsec3 => nsec3::hashed(source, |_| Ok(())).map(|_| ()),
    }
}

fn takes_nsec(source: &Zone) -> Result<(), DraftError> {
    match source.empty_wildcard() {
        Some(name) => Err(SignedError::EmptyWildcard { name }.into()),
        None => Ok(()),
    }
}

/// [`takes_signature`] for either chain.
fn takes_records(source: &Zone) -> Result<(), DraftError> {
    source.takes_signature()?;
    if let Some(record) = source
        .holds()
        .find(|record| SIGNED.contains(&record.record_type()))
    {
        return Err(DraftError::SignerType {
            name: record.name.clone(),
            rtype: record.record_type(),
        });
    }
    if let Some(record) = source.holds().find(|record| record.ttl > LONGEST_TTL) {
        return Err(DraftError::LongTtl {
            name: record.name.clone(),
            rtype: record.record_type(),
            ttl: record.ttl,
        });
    }
    let apex = source.names.get(&key_of(&source.apex));
    let signal = PARENT_SIGNALS
        .into_iter()
        .find(|rtype| apex.is_some_and(|held| !held.of(*rtype).is_empty()));
    match signal {
        Some(rtype) => Err(DraftError::ParentSignal { rtype }),
        None => Ok(()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod property;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
