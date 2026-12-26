//! What the cache holds for one name.

use crate::hops::HopProofs;
use std::sync::Arc;

use dns_proto::{
    Class, ExtendedError, InfoCode, Name, RData, Rcode, Record, RecordType, Rrsig, Ttl,
};

use crate::clock::Clock;

/// The records at one name, of one type, in one class.
///
/// A set and not a list of records, because RFC 2181 section 5.1 makes the set
/// the unit: it is complete or the answer says it was truncated. Storing
/// records one at a time would let half a set expire and be served as though it
/// were whole, which is the state that section forbids.
///
/// The name, class, type and time to live (TTL) are held once rather than on
/// every element. RFC 2181 section 5.2 requires one TTL for the whole set, so a
/// TTL per record would be a field that can hold a value the specification does
/// not allow.
///
/// Every field is private. A public `rtype` could be assigned after the set was
/// built, and a set of addresses stored under the MX type would answer an MX
/// lookup with addresses. The constructor is the only way in, so what a set says
/// about itself is what its records are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSet {
    name: Name<'static>,
    class: Class,
    rtype: RecordType,
    /// The TTL of the whole set, as it arrived. What a client is told is
    /// computed at lookup, from what is left.
    ttl: Ttl,
    /// One payload per record. Empty is not a valid set, so the constructor
    /// refuses it.
    rdata: Vec<RData<'static>>,
    /// The RRSIG records over this set, each at its owner and class and covering its type.
    /// Empty for an unsigned set, and an empty box
    /// allocates nothing. A box rather than a `Vec`, because a set never grows its signatures after
    /// it is built, and the box is 8 bytes smaller on every set. The type is `Rrsig` rather than
    /// `RData`, so nothing but a signature can be here.
    signatures: Box<[Rrsig<'static>]>,
    /// The NSEC or NSEC3 sets that prove no closer name exists, where a wildcard made this set
    /// (RFC 4035 section 3.1.3.3). A validator behind this server needs them to judge the set.
    /// `None` for every other set. A box, so a set
    /// with no proof pays 8 bytes and nothing more. Equality counts the proof: the same records with
    /// and without one are two different sets.
    proof: Option<Box<Evidence>>,
}

/// `items` with each repeat dropped, and the first copy in its place.
///
/// A set of a few items compares each with those kept, and builds no hash set. A longer one uses a
/// hash set, because the comparison of each with each grows with the square of the count. A reply
/// of 64 KiB holds some thousands of addresses in one set. Found by review.
fn distinct<T: Eq + std::hash::Hash>(items: Vec<T>) -> Vec<T> {
    const FEW: usize = 16;
    if items.len() <= FEW {
        let mut kept: Vec<T> = Vec::with_capacity(items.len());
        for item in items {
            if !kept.contains(&item) {
                kept.push(item);
            }
        }
        return kept;
    }
    let mut seen = std::collections::HashSet::with_capacity(items.len());
    let first: Vec<bool> = items.iter().map(|item| seen.insert(item)).collect();
    drop(seen);
    items
        .into_iter()
        .zip(first)
        .filter_map(|(item, first)| first.then_some(item))
        .collect()
}

impl RecordSet {
    /// Build a set from records that share a name, class and type.
    ///
    /// Returns `None` for an empty list, or when the records disagree about
    /// what set they belong to. RFC 2181 section 5.2 says a receiver reduces a
    /// set with mixed TTLs to the smallest of them, and that is done here so no
    /// caller has to remember it.
    ///
    /// A record that repeats one already in the list is dropped, and the first
    /// copy keeps its place. RFC 2181 section 5 has a set hold each record
    /// once, and a sender that repeats one would otherwise inflate every count
    /// a set is held to.
    pub fn new(records: Vec<Record<'static>>) -> Option<Self> {
        let first = records.first()?;
        let name = first.name.clone();
        let class = first.class;
        let rtype = first.record_type();

        let mut ttl = first.ttl;
        for record in &records {
            if record.name != name || record.class != class || record.record_type() != rtype {
                return None;
            }
            ttl = ttl.min(record.ttl);
        }

        let rdata = distinct(records.into_iter().map(|record| record.rdata).collect());
        Some(Self {
            name,
            class,
            rtype,
            ttl,
            rdata,
            signatures: Box::default(),
            proof: None,
        })
    }

    /// The same set with these signatures, or `None` where one of them is not an RRSIG over this
    /// set: another owner, another class, or another type covered. A signature that repeats one
    /// already given is dropped, as `new` drops a repeated record.
    ///
    /// The TTL of the set falls to the smallest TTL of its signatures. A set and its signatures
    /// expire together, and RFC 4035 section 5.3.3 counts the TTL of the RRSIG in the lifetime of
    /// the set. The signatures replace any the set had. What each one proves is not asked here. The
    /// signature check asks that.
    pub fn with_signatures(self, signatures: Vec<Record<'static>>) -> Option<Self> {
        let mut ttl = self.ttl;
        let mut kept: Vec<Rrsig<'static>> = Vec::with_capacity(signatures.len());
        for record in signatures {
            if record.name != self.name || record.class != self.class {
                return None;
            }
            let RData::Rrsig(rrsig) = record.rdata else {
                return None;
            };
            if rrsig.type_covered() != self.rtype {
                return None;
            }
            ttl = ttl.min(record.ttl);
            kept.push(rrsig);
        }
        let kept = distinct(kept);
        Some(Self {
            ttl,
            signatures: kept.into_boxed_slice(),
            ..self
        })
    }

    /// The same set with this TTL, keeping its signatures. A rebuild from
    /// [`RecordSet::to_records`] drops them.
    #[must_use]
    pub fn with_ttl(self, ttl: Ttl) -> Self {
        Self { ttl, ..self }
    }

    /// The same set with the records that prove how a wildcard made it. An empty proof leaves the
    /// set with none.
    #[must_use]
    pub fn with_proof(self, proof: Evidence) -> Self {
        Self {
            proof: (!proof.is_empty()).then(|| Box::new(proof)),
            ..self
        }
    }

    /// The records that prove how a wildcard made this set, or `None` where nothing did.
    pub fn proof(&self) -> Option<&Evidence> {
        self.proof.as_deref()
    }

    /// The same set at its source of synthesis, with its signatures, where a wildcard made it.
    ///
    /// The Labels field of a signature counts the labels of the owner the zone signed, without the
    /// `*` (RFC 4034 section 3.1.3). A count below the owner's gives the source: `*` in front of
    /// that many labels of the owner. `None` for a set with no signature, for a set no wildcard
    /// made, and for signatures that give two counts. The proof is dropped, because it proves the
    /// name that was asked, and not the source.
    ///
    /// A signature covers the wildcard owner, not the expanded one (RFC 4035 section 5.3.2), so the
    /// set verifies at the source as it did at the name.
    pub fn into_source(self) -> Option<Self> {
        let labels = self.signatures.first()?.labels();
        if self.signatures.iter().any(|rrsig| rrsig.labels() != labels) {
            return None;
        }
        let labels = usize::from(labels);
        if labels >= self.name.rrsig_label_count() {
            return None;
        }
        Some(Self {
            name: self.name.rightmost(labels).wildcard_child()?,
            proof: None,
            ..self
        })
    }

    /// A set at a source of synthesis, expanded to `name`, with its signatures.
    ///
    /// `None` where this set is not at a wildcard owner, and where `name` is not below the closest
    /// encloser, the owner without its `*`. The source itself is not an expansion either: a query
    /// for the literal wildcard name gets the set as it is. The proof is dropped. The caller gives
    /// the expanded set the proof that no closer name exists.
    pub fn expanded(&self, name: Name<'static>) -> Option<Self> {
        if self.name.labels().next() != Some(b"*".as_slice()) {
            return None;
        }
        let encloser = self.name.parent()?;
        if name == self.name || name == encloser || !name.is_subdomain_of(&encloser) {
            return None;
        }
        Some(Self {
            name,
            proof: None,
            ..self.clone()
        })
    }

    /// The records of the proof, with the TTL a client must be told, as an authority section
    /// carries them. Empty where the set has no proof.
    pub fn proof_records(&self, ttl: Ttl) -> Vec<Record<'static>> {
        self.proof
            .iter()
            .flat_map(|proof| proof.to_records())
            .map(|record| Record { ttl, ..record })
            .collect()
    }

    /// The RRSIG records over this set, in the order they arrived. Empty for an unsigned set.
    pub fn signatures(&self) -> &[Rrsig<'static>] {
        &self.signatures
    }

    /// The signatures as records, with the TTL a client must be told, beside the records of
    /// [`RecordSet::to_records`].
    pub fn signature_records(&self, ttl: Ttl) -> Vec<Record<'static>> {
        self.signatures
            .iter()
            .map(|rrsig| {
                Record::new(
                    self.name.clone(),
                    self.class,
                    ttl,
                    RData::Rrsig(rrsig.clone()),
                )
            })
            .collect()
    }

    /// The name every record in the set is at.
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    pub fn class(&self) -> Class {
        self.class
    }

    pub fn rtype(&self) -> RecordType {
        self.rtype
    }

    /// The TTL as it arrived, before any clamp. What a client is told is the
    /// argument to [`RecordSet::to_records`], not this.
    pub fn ttl(&self) -> Ttl {
        self.ttl
    }

    /// The payload of each record, in the order they arrived.
    ///
    /// The iterative walk reads the targets out of an NS set, and `to_records` would copy the owner
    /// name once per record to get them.
    pub fn rdata(&self) -> &[RData<'static>] {
        &self.rdata
    }

    /// How many records the set holds. Never zero, because [`RecordSet::new`]
    /// refuses an empty list.
    ///
    /// Named `count` rather than `len`, because `len` invites the `is_empty`
    /// beside it, and an `is_empty` that always answers false is a question the
    /// caller should not have been able to ask.
    pub fn count(&self) -> usize {
        self.rdata.len()
    }

    /// The records as an answer section, with the TTL a client must be told.
    ///
    /// The TTL is an argument rather than the stored one, because a served
    /// answer carries what is left rather than what arrived (RFC 2181
    /// section 8). One place builds records from a set, so no caller can serve
    /// the wrong number.
    pub fn to_records(&self, ttl: Ttl) -> Vec<Record<'static>> {
        self.rdata
            .iter()
            .map(|rdata| Record::new(self.name.clone(), self.class, ttl, rdata.clone()))
            .collect()
    }

    /// Bytes this set owns, for the memory bound.
    ///
    /// The payload vector counts its capacity rather than its length, because
    /// the spare slots are allocated whether they hold anything or not. What
    /// each payload points at counts its length, which `RData::heap_size`
    /// explains.
    pub fn heap_size(&self) -> usize {
        self.name.wire_len()
            + self.rdata.capacity() * size_of::<RData<'static>>()
            + self
                .rdata
                .iter()
                .map(dns_proto::RData::heap_size)
                .sum::<usize>()
            + self.signatures.len() * size_of::<Rrsig<'static>>()
            + self.signatures.iter().map(Rrsig::heap_size).sum::<usize>()
            + self
                .proof
                .as_ref()
                .map_or(0, |proof| size_of::<Evidence>() + proof.heap_size())
    }

    /// Bytes this set occupies where an `Arc` holds it, as a cache entry does: what it owns, and
    /// the one block of the `Arc`, which holds the set and the strong and the weak count in front
    /// of it. A set is aligned to a count at most, so the block has no padding.
    pub fn shared_heap_size(&self) -> usize {
        size_of::<Self>() + 2 * size_of::<usize>() + self.heap_size()
    }
}

/// What a cache entry holds.
///
/// The negative variants are why this is an enum and not a list of records. A
/// name that does not exist and a name that holds nothing of one type are both
/// answers worth keeping, and neither is a record.
///
/// The denials are boxed. A `Denial` holds a whole SOA record, which is the
/// largest thing the DNS puts in one payload, and an enum is as large as its
/// largest variant. Inlining it made **every** cache entry that much larger,
/// which the memory bound then paid for in evictions: the flood test slowed by
/// a factor of eight and the cache held fewer names for the same budget.
/// Denials are the rarer half of the traffic, so they carry the indirection.
///
/// A set is shared, and not boxed. A hit takes a count of the set the cache holds, so a lookup copies
/// no record under the lock of its shard, and the records of the answer are built from the shared
/// set. Nothing writes through the `Arc`, so a set that a hit holds stays as it was read, whatever
/// the cache does to its entry after that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Records, with the set semantics above.
    Positive(Arc<RecordSet>),
    /// The name does not exist, for any type (RFC 2308 section 2.1). Stored
    /// beside the per-type entries rather than under a type, because it answers
    /// a question about any of them.
    NameDoesNotExist(Box<Denial>),
    /// The name exists and holds nothing of this type (RFC 2308 section 2.2).
    /// Stored under the type it denies, because it says nothing about the rest.
    NoRecordsOfThisType(Box<Denial>),
    /// Nobody answered. Not a denial and not an answer: the question is still
    /// open, and this records that asking it did not work (RFC 9520
    /// section 3.2). Served as SERVFAIL, which is what a resolver that could
    /// not resolve says.
    ///
    /// It carries nothing. There is no SOA, because no server was in a position
    /// to give one, and the lifetime lives on the entry like any other.
    Failed,
    /// An answer that failed validation, kept whole for a client with CD set (RFC 4035 section
    /// 3.2.2). A failure like `Failed` to every other client, which gets SERVFAIL. Only the
    /// failure list of a name holds one.
    Bogus(Box<BadAnswer>),
}

/// The whole answer that failed validation: its response code, its answer section and its
/// authority section, after the scrub of what nobody asked about.
///
/// One set is not enough to hold it. A Bogus answer can be an alias chain across zones, or a
/// denial with its SOA and its proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadAnswer {
    pub rcode: Rcode,
    pub answers: Vec<Record<'static>>,
    pub authorities: Vec<Record<'static>>,
    /// The proofs of the aliases of `answers` that a wildcard made, which the authority section
    /// of the reply can lack.
    pub proofs: Option<Box<HopProofs>>,
}

impl BadAnswer {
    /// Bytes it owns, for the memory bound.
    pub fn heap_size(&self) -> usize {
        let records = |records: &Vec<Record<'static>>| {
            records.capacity() * size_of::<Record<'static>>()
                + records
                    .iter()
                    .map(|record| record.name.wire_len() + record.rdata.heap_size())
                    .sum::<usize>()
        };
        let proofs = self
            .proofs
            .as_deref()
            .map_or(0, |proofs| size_of::<HopProofs>() + proofs.heap_size());
        records(&self.answers) + records(&self.authorities) + proofs
    }
}

impl Value {
    /// Bytes it owns, for the memory bound.
    ///
    /// A positive value counts the block of its `Arc` beside what the set owns, because the slot of
    /// the entry holds a pointer and not the set. The block is counted once per entry. Each entry
    /// holds a set of its own, so no allocation is counted twice. A hit that still holds a set
    /// after its entry went keeps the whole set alive outside the count, its block and all that
    /// it owns, until it drops it, which is for the length of one lookup. A snapshot that the
    /// cache writes does the same, for every set it holds, until the write ends.
    pub fn heap_size(&self) -> usize {
        match self {
            Self::Positive(set) => set.shared_heap_size(),
            Self::NameDoesNotExist(denial) | Self::NoRecordsOfThisType(denial) => {
                size_of::<Denial>() + denial.heap_size()
            }
            Self::Failed => 0,
            Self::Bogus(bad) => size_of::<BadAnswer>() + bad.heap_size(),
        }
    }
}

/// What a negative answer has to carry to be served again.
///
/// The SOA, where the reply carried one, and the records that prove the denial. RFC 2308 section 6
/// requires a cached negative reply to carry the SOA, and it is also where the lifetime came from. A
/// bare denial has no SOA. `Cache::deny`
/// refuses one, because only an SOA gives that call a lifetime, and the answer of one carries no
/// SOA.
///
/// The alias chain that reached this name is **not** here, although it was planned to be here. Two
/// aliases can reach one missing name, and a direct query for that name must receive neither of
/// their chains. The chain a query travelled is the one the lookup walked to arrive, so the lookup
/// already knows it and storing a second copy could only disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    /// The SOA from the authority section of the reply that denied the name, and `None` for a bare
    /// denial.
    pub soa: Option<Record<'static>>,
    /// The records that prove the denial, where the reply carried them. Empty for a denial nobody
    /// proved.
    evidence: Evidence,
}

impl Denial {
    pub fn new(soa: Record<'static>) -> Self {
        Self {
            soa: Some(soa),
            evidence: Evidence::default(),
        }
    }

    /// A bare denial: no SOA, and no proof yet.
    pub fn bare() -> Self {
        Self {
            soa: None,
            evidence: Evidence::default(),
        }
    }

    /// The same denial with the records that prove it, or `None` where a signature over the SOA is
    /// at another owner or in another class than the SOA it claims to cover. A bare denial has no
    /// SOA, so it takes no signature over one.
    pub fn with_evidence(self, evidence: Evidence) -> Option<Self> {
        let fits = evidence.soa_signatures.iter().all(|record| {
            self.soa
                .as_ref()
                .is_some_and(|soa| record.name == soa.name && record.class == soa.class)
        });
        fits.then_some(Self { evidence, ..self })
    }

    pub fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    pub fn heap_size(&self) -> usize {
        let soa = self
            .soa
            .as_ref()
            .map_or(0, |soa| soa.name.wire_len() + soa.rdata.heap_size());
        soa + self.evidence.heap_size()
    }
}

/// The records of one reply that prove a denial or an unsigned delegation.
///
/// Kept so the cache can give a client that set DO (DNSSEC OK) the proof of the answer it gets (RFC
/// 4035 section 3.1.3). Nothing in it is trusted until `resolver::denial` says what it proves.
///
/// A set carries its own signatures, in the box `RecordSet::with_signatures` fills, so a set and
/// its signatures cannot come apart. The SOA of a denial is a record in [`Denial`] rather than a set,
/// so its signatures sit here, as records that keep their owner.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Evidence {
    /// NSEC and NSEC3 sets, each with its RRSIG records inside it.
    sets: Vec<RecordSet>,
    /// The RRSIG records over the SOA of a denial. Empty for a delegation.
    soa_signatures: Box<[Record<'static>]>,
}

impl Evidence {
    /// The evidence of these sets and these signatures, or `None` where a set is not NSEC or NSEC3,
    /// or a signature over the SOA is not an RRSIG that covers type SOA. The owner of each SOA
    /// signature is held to the SOA by [`Denial::with_evidence`].
    pub fn new(sets: Vec<RecordSet>, soa_signatures: Vec<Record<'static>>) -> Option<Self> {
        let denials = sets
            .iter()
            .all(|set| matches!(set.rtype(), RecordType::NSEC | RecordType::NSEC3));
        let over_soa = soa_signatures.iter().all(|record| {
            matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::SOA)
        });
        (denials && over_soa).then(|| Self {
            sets,
            soa_signatures: soa_signatures.into_boxed_slice(),
        })
    }

    /// The NSEC and NSEC3 sets, each with its signatures.
    pub fn sets(&self) -> &[RecordSet] {
        &self.sets
    }

    /// The signatures over the SOA of the denial.
    pub fn soa_signatures(&self) -> &[Record<'static>] {
        &self.soa_signatures
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty() && self.soa_signatures.is_empty()
    }

    /// Every record, as the authority section of a reply carries them: each set and its signatures,
    /// at the set's own TTL, then the signatures over the SOA.
    pub fn to_records(&self) -> Vec<Record<'static>> {
        self.sets
            .iter()
            .flat_map(|set| {
                let mut records = set.to_records(set.ttl());
                records.extend(set.signature_records(set.ttl()));
                records
            })
            .chain(self.soa_signatures.iter().cloned())
            .collect()
    }

    /// The bytes it owns, the tables that hold the sets and the signatures included.
    pub fn heap_size(&self) -> usize {
        self.sets.capacity() * size_of::<RecordSet>()
            + self.sets.iter().map(RecordSet::heap_size).sum::<usize>()
            + self.soa_signatures.len() * size_of::<Record<'static>>()
            + self
                .soa_signatures
                .iter()
                .map(|record| record.name.wire_len() + record.rdata.heap_size())
                .sum::<usize>()
    }
}

/// A negative answer and where it belongs.
///
/// In `core` because both the resolver that recognizes one and the cache that
/// stores it need the same shape, and neither may depend on the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegativeAnswer {
    /// The **terminal** name of the alias chain, which is the name the reply
    /// actually denied. An upstream asked for `alias.example` can answer with a
    /// CNAME to `missing.example` and NXDOMAIN, and reading that as
    /// "`alias.example` does not exist" is wrong twice over: that name plainly
    /// exists, because it has an alias, and the name that does not is the one
    /// the alias points at.
    pub name: Name<'static>,
    pub class: Class,
    /// `None` for an NXDOMAIN, which denies every type at the name. `Some` for
    /// a NODATA, which denies one and says nothing about the rest.
    pub rtype: Option<RecordType>,
    pub denial: Denial,
    /// The lifetime from RFC 2308 section 5: the smaller of the SOA record's
    /// own time to live and the MINIMUM field inside it.
    pub ttl: Ttl,
}

/// Whether the records were proved genuine.
///
/// On the value and not on the key: it is a result, and a lookup cannot know it
/// before it finds the entry. Keying on it would mean asking for a validated
/// answer and missing the unvalidated one that is there.
///
/// The four states of RFC 4035 section 4.3, each with the reason where it has one, and `Unchecked`
/// for a server with validation off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Validation {
    /// Nobody looked, because `dnssec_validation` is off. Not Insecure: an Insecure set was looked
    /// at, and a proof says no chain covers it.
    #[default]
    Unchecked,
    /// A chain of signed keys runs from a trust anchor to these records.
    Secure,
    /// No chain can run to these records, and this is how that is known.
    Insecure(Unsigned),
    /// A chain has to run to these records, and it is broken here.
    Bogus(Fault),
    /// This server cannot decide now, for a reason of its own.
    Indeterminate(Undecided),
}

/// A state an ordinary cache write may store: any but Bogus, which only [`Validation::kept`]
/// answers.
///
/// With the lifetime the chase allows a Secure set, which caps its TTL after the clamp, so no
/// minimum lifts a set past its signatures (RFC 4035 section 5.3.3). And with a mark for the one
/// Secure set that carries no signature of its own: a CNAME that a DNAME made (RFC 4035 section
/// 3.2.3). The cache refuses every other Secure set with no signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    validation: Validation,
    ttl: Option<Ttl>,
    synthesized: bool,
}

impl Kept {
    /// What a server with validation off writes, and what an entry carries where nothing was
    /// checked.
    pub const UNCHECKED: Self = Self {
        validation: Validation::Unchecked,
        ttl: None,
        synthesized: false,
    };

    /// The same, living no longer than `ttl`.
    #[must_use]
    pub const fn with_ttl(self, ttl: Ttl) -> Self {
        Self {
            ttl: Some(ttl),
            ..self
        }
    }

    /// The same, marked as a set that a DNAME made, where `yes` says so.
    #[must_use]
    pub const fn with_synthesized(self, yes: bool) -> Self {
        Self {
            synthesized: yes,
            ..self
        }
    }

    pub const fn validation(&self) -> Validation {
        self.validation
    }

    /// The most a write of this state may live, where the chase gave one.
    pub const fn ttl(&self) -> Option<Ttl> {
        self.ttl
    }

    /// Whether the set is one a DNAME made, and so carries no signature of its own.
    pub const fn synthesized(&self) -> bool {
        self.synthesized
    }
}

/// How a set is known to be outside every chain of trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsigned {
    /// A signed parent proved that a cut above has no DS record (RFC 4035 section 5.2).
    Proved,
    /// Every DS record at a cut names an algorithm this build does not validate.
    Algorithm,
    /// Every DS record at a cut names a digest type this build does not compute.
    Digest,
    /// An NSEC3 opt-out span covers the name, so no proof says it is signed (RFC 5155 section 6).
    OptOut,
    /// An NSEC3 record uses more iterations than this build computes (RFC 9276).
    Iterations,
    /// An operator turned validation off for a suffix with a negative trust anchor. A
    /// `[[forward]]` with `dnssec = "insecure"` gives no state here: it has no validator, so its
    /// answers are `Unchecked`.
    Operator,
}

/// Where a chain of trust broke. One variant per failure a client is told about. The
/// signature and denial checks add their own variants with their files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Every signature over the set failed with a trusted key.
    Signature,
    /// The only signatures ended before now.
    Expired,
    /// The only signatures start after now.
    NotYetValid,
    /// A set in a Secure zone carries no signature.
    RrsigsMissing,
    /// No DNSKEY record matches a DS record the parent holds.
    DnskeyMissing,
    /// The only matching DNSKEY record has the Zone Key flag clear.
    NoZoneKey,
    /// A DNSKEY record has the key tag and the algorithm of a DS record, and not its digest.
    DsMismatch,
    /// The only DNSKEY record that matches a DS record is an RSA key outside 1024 to 4096 bits,
    /// and this is its size in bits. Bogus rather than Insecure, so an on-path attacker cannot make
    /// the zone accept any answer.
    KeySize(u32),
    /// The Signer's Name is not a zone that holds the set.
    SignerOutside,
    /// A denial whose NSEC or NSEC3 records do not prove it.
    NsecMissing,
    /// A bound on the crypto work was reached before the check ended, and this is the bound.
    Budget(CryptoLimit),
}

/// The extra text of code 9 for [`Fault::KeySize`], which names the size of the key.
fn key_size_text(bits: u32) -> String {
    format!("the key that matches the DS record is an RSA key of {bits} bits, outside 1024 to 4096")
}

/// A bound on the crypto work of one resolution.
///
/// In `core` because [`Fault::Budget`] names it, so the text of the Extended DNS Error can name it
/// too. A unit variant, so `Validation` stays `Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoLimit {
    PerSet,
    Calls,
    Failures,
    Hashes,
}

impl CryptoLimit {
    /// The name the counter and the Extended DNS Error text use.
    pub const fn label(self) -> &'static str {
        match self {
            Self::PerSet => "per_set",
            Self::Calls => "calls",
            Self::Failures => "failures",
            Self::Hashes => "hashes",
        }
    }

    /// The extra text of code 6 for a check this bound stopped. A literal for each bound, so the
    /// answer allocates nothing for it.
    const fn stopped_text(self) -> &'static str {
        match self {
            Self::PerSet => "validation stopped at the work limit of this server: per_set",
            Self::Calls => "validation stopped at the work limit of this server: calls",
            Self::Failures => "validation stopped at the work limit of this server: failures",
            Self::Hashes => "validation stopped at the work limit of this server: hashes",
        }
    }
}

impl Fault {
    /// The word a metric label and a log line write for this fault.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::RrsigsMissing => "rrsigs_missing",
            Self::DnskeyMissing => "dnskey_missing",
            Self::NoZoneKey => "no_zone_key",
            Self::DsMismatch => "ds_mismatch",
            Self::KeySize(_) => "key_size",
            Self::SignerOutside => "signer_outside",
            Self::NsecMissing => "nsec_missing",
            Self::Budget(_) => "budget",
        }
    }
}

/// Why this server cannot decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undecided {
    /// The clock gate does not let a signature time decide.
    Clock,
    /// The trust point above the name was deleted, because the zone revoked every anchor this
    /// server held (RFC 5011 section 5).
    Anchor,
}

impl Validation {
    /// The one word this state is written with: in the query log's `dnssec` column, in the API and
    /// in a metric label.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unchecked => "unchecked",
            Self::Secure => "secure",
            Self::Insecure(_) => "insecure",
            Self::Bogus(_) => "bogus",
            Self::Indeterminate(_) => "indeterminate",
        }
    }

    /// The state of an answer that holds both sets: the weaker of the two.
    ///
    /// Bogus is weakest, then Indeterminate, then Unchecked, then Insecure, then Secure. So an
    /// answer is Secure only where every set in it is, and one Bogus set makes the whole answer
    /// Bogus. Where both are of one state, the first reason stands. `Unchecked` meets another state
    /// only across a change of `dnssec_validation`, which moves the cache generation. It ranks below
    /// Insecure, because a set nobody looked at is not proved unsigned. Found by review.
    #[must_use]
    pub fn weakest(self, other: Self) -> Self {
        match self.rank() <= other.rank() {
            true => self,
            false => other,
        }
    }

    /// The state as an ordinary cache write may store it, or `None` for Bogus. A Bogus answer
    /// goes to a failure entry alone, so no ordinary write can store one.
    #[must_use]
    pub const fn kept(self) -> Option<Kept> {
        match self {
            Self::Bogus(_) => None,
            validation => Some(Kept {
                validation,
                ttl: None,
                synthesized: false,
            }),
        }
    }

    /// The Extended DNS Error that says why this state is not Secure, where there is one.
    ///
    /// A `match` with no wildcard arm, on the state and on each reason. A new reason then fails to
    /// compile until it names its code, or says it has none. `clock` picks the text of codes 5 and
    /// 14. `rcode` says which of the two the clock gate gave: SERVFAIL is its refusal, and an answer
    /// with its data is a grace answer. Each text but that of `KeySize` is a `&'static str`, so the
    /// answer allocates nothing for it. The text of `KeySize` names the size of the key, so the
    /// answer builds it.
    pub fn extended_error(self, clock: Clock, rcode: Rcode) -> Option<ExtendedError<'static>> {
        let (code, text) = match self {
            Self::Unchecked | Self::Secure => return None,
            Self::Insecure(reason) => match reason {
                // Insecure is the true state of this data, so there is nothing to explain. Code 33
                // comes from the negative trust anchor, and a private suffix has none.
                Unsigned::Proved | Unsigned::OptOut | Unsigned::Operator => return None,
                Unsigned::Algorithm => (InfoCode::UNSUPPORTED_DNSKEY_ALGORITHM, ""),
                Unsigned::Digest => (InfoCode::UNSUPPORTED_DS_DIGEST_TYPE, ""),
                Unsigned::Iterations => (InfoCode::UNSUPPORTED_NSEC3_ITERATIONS_VALUE, ""),
            },
            Self::Bogus(fault) => match fault {
                Fault::Expired => (InfoCode::SIGNATURE_EXPIRED, ""),
                Fault::NotYetValid => (InfoCode::SIGNATURE_NOT_YET_VALID, ""),
                // The key tag and the algorithm match and the digest does not, so no key matches
                // the DS set (RFC 8914 section 4.10).
                Fault::DnskeyMissing | Fault::DsMismatch => (InfoCode::DNSKEY_MISSING, ""),
                // No key this server can use matches the DS set, and the text says why.
                Fault::KeySize(bits) => {
                    let text = key_size_text(bits);
                    return Some(ExtendedError::new(InfoCode::DNSKEY_MISSING).with_text(text));
                }
                Fault::RrsigsMissing => (InfoCode::RRSIGS_MISSING, ""),
                Fault::NoZoneKey => (InfoCode::NO_ZONE_KEY_BIT_SET, ""),
                Fault::NsecMissing => (InfoCode::NSEC_MISSING, ""),
                // A limit and not a forgery. The code counts it with the other failures, and the
                // text says which it was.
                Fault::Budget(limit) => (InfoCode::DNSSEC_BOGUS, limit.stopped_text()),
                Fault::Signature | Fault::SignerOutside => (InfoCode::DNSSEC_BOGUS, ""),
            },
            Self::Indeterminate(reason) => match reason {
                Undecided::Anchor => (InfoCode::DNSSEC_INDETERMINATE, ""),
                Undecided::Clock if rcode == Rcode::SERVFAIL => {
                    (InfoCode::NOT_READY, clock.refusal_text())
                }
                Undecided::Clock => (InfoCode::DNSSEC_INDETERMINATE, clock.grace_text()),
            },
        };
        Some(ExtendedError::new(code).with_text(text))
    }

    /// Lower is weaker.
    const fn rank(self) -> u8 {
        match self {
            Self::Bogus(_) => 0,
            Self::Indeterminate(_) => 1,
            Self::Unchecked => 2,
            Self::Insecure(_) => 3,
            Self::Secure => 4,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// One RRSIG record over `covered` at `owner`, with a signature of `length` bytes.
    fn signature(
        owner: &str,
        class: Class,
        covered: RecordType,
        ttl: u32,
        length: usize,
    ) -> Record<'static> {
        let rrsig = Rrsig::new(
            covered,
            dns_proto::Algorithm::ED25519,
            2,
            300,
            9,
            1,
            u16::try_from(length).unwrap(),
            Name::from_text("example.com").unwrap(),
            vec![0xAB; length],
        );
        Record::new(
            Name::from_text(owner).unwrap(),
            class,
            Ttl::new(ttl).unwrap(),
            RData::Rrsig(rrsig),
        )
    }

    fn addresses() -> RecordSet {
        RecordSet::new(vec![Record::new(
            Name::from_text("www.example.com").unwrap(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )])
        .unwrap()
    }

    /// A set takes the signatures over it at any case of its owner, drops a repeat, and answers them
    /// as records with the TTL given. Its TTL falls to the smallest of theirs.
    #[test]
    fn a_set_holds_the_signatures_over_it() {
        let unsigned = addresses();
        assert!(unsigned.signatures().is_empty());
        let signed = unsigned
            .with_signatures(vec![
                signature("WWW.example.com", Class::IN, RecordType::A, 300, 64),
                signature("www.example.com", Class::IN, RecordType::A, 120, 32),
                signature("www.example.com", Class::IN, RecordType::A, 300, 64),
            ])
            .expect("signatures over the set");
        assert_eq!(signed.signatures().len(), 2, "the repeat is dropped");
        assert_eq!(signed.ttl().seconds(), 120, "the smallest signature TTL");
        let records = signed.signature_records(Ttl::new(42).unwrap());
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|record| record.ttl.seconds() == 42));
        assert!(
            records
                .iter()
                .all(|record| record.record_type() == RecordType::RRSIG)
        );
        assert_eq!(
            signed.to_records(Ttl::new(42).unwrap()).len(),
            1,
            "records alone"
        );
    }

    /// New signatures replace the old ones rather than join them.
    #[test]
    fn signatures_replace_the_ones_before() {
        let first = addresses()
            .with_signatures(vec![signature(
                "www.example.com",
                Class::IN,
                RecordType::A,
                300,
                64,
            )])
            .unwrap();
        let second = first
            .with_signatures(vec![signature(
                "www.example.com",
                Class::IN,
                RecordType::A,
                300,
                32,
            )])
            .unwrap();
        assert_eq!(second.signatures().len(), 1);
        assert_eq!(second.signatures()[0].signature().len(), 32);
    }

    /// A record that is not a signature over this set refuses the whole list: another owner, another
    /// class, another type covered, or no RRSIG at all.
    #[test]
    fn a_signature_over_another_set_is_refused() {
        let cases = [
            signature("mail.example.com", Class::IN, RecordType::A, 300, 64),
            signature("www.example.com", Class::CH, RecordType::A, 300, 64),
            signature("www.example.com", Class::IN, RecordType::AAAA, 300, 64),
            Record::new(
                Name::from_text("www.example.com").unwrap(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A(Ipv4Addr::new(192, 0, 2, 9)),
            ),
        ];
        for wrong in cases {
            let good = signature("www.example.com", Class::IN, RecordType::A, 300, 64);
            assert!(
                addresses()
                    .with_signatures(vec![good, wrong.clone()])
                    .is_none(),
                "{wrong:?}"
            );
        }
    }

    /// The heap count grows with the bytes a signature holds, not with the count alone.
    #[test]
    fn the_heap_counts_the_signature_bytes() {
        let with = |length| {
            addresses()
                .with_signatures(vec![signature(
                    "www.example.com",
                    Class::IN,
                    RecordType::A,
                    300,
                    length,
                )])
                .unwrap()
                .heap_size()
        };
        assert_eq!(with(256) - with(16), 240);
        assert!(with(16) > addresses().heap_size());
    }

    /// A positive value counts what its set owns and the block of its `Arc`, and the set counts
    /// what it owns alone. By hand, on a 64-bit target: the name `www.example.com` is 17 bytes on
    /// the wire, one payload slot is 104, and the block holds the set (80 bytes) and two counts
    /// (16).
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_positive_value_counts_its_set_and_the_block_that_shares_it() {
        assert_eq!(addresses().heap_size(), 17 + 104);
        assert_eq!(addresses().shared_heap_size(), 96 + 17 + 104);
        assert_eq!(
            Value::Positive(Arc::new(addresses())).heap_size(),
            96 + 17 + 104
        );
    }

    fn nsec_set(owner: &str) -> RecordSet {
        let nsec = dns_proto::Nsec {
            next_domain_name: Name::from_text("z.example.com").unwrap(),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
        };
        RecordSet::new(vec![Record::new(
            Name::from_text(owner).unwrap(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(nsec),
        )])
        .unwrap()
    }

    fn soa_signature(owner: &str, class: Class, covered: RecordType) -> Record<'static> {
        let rrsig = Rrsig::new(
            covered,
            dns_proto::Algorithm::ED25519,
            2,
            300,
            9,
            1,
            7,
            Name::from_text("example.com").unwrap(),
            vec![1; 64],
        );
        Record::new(
            Name::from_text(owner).unwrap(),
            class,
            Ttl::new(300).unwrap(),
            RData::Rrsig(rrsig),
        )
    }

    fn soa() -> Record<'static> {
        let soa = dns_proto::Soa {
            mname: Name::from_text("ns.example.com").unwrap(),
            rname: Name::from_text("admin.example.com").unwrap(),
            serial: dns_proto::Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        };
        Record::new(
            Name::from_text("example.com").unwrap(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Soa(soa),
        )
    }

    /// `www.example.com` with one signature for each Labels field in `labels`.
    fn signed_with_labels(labels: &[u8]) -> RecordSet {
        let signatures = labels
            .iter()
            .map(|&count| {
                let rrsig = Rrsig::new(
                    RecordType::A,
                    dns_proto::Algorithm::ED25519,
                    count,
                    300,
                    9,
                    1,
                    7,
                    Name::from_text("example.com").unwrap(),
                    vec![count; 64],
                );
                Record::new(
                    Name::from_text("www.example.com").unwrap(),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Rrsig(rrsig),
                )
            })
            .collect();
        addresses().with_signatures(signatures).unwrap()
    }

    /// A set that a wildcard made moves to its source with its signatures and without its proof.
    /// The Labels field gives the source, so a set no wildcard made has none, and neither has a
    /// set whose signatures disagree.
    #[test]
    fn a_wildcard_set_moves_to_its_source() {
        let proof = Evidence::new(vec![nsec_set("a.example.com")], vec![]).unwrap();
        let expanded = signed_with_labels(&[2]).with_proof(proof);
        let source = expanded.clone().into_source().unwrap();
        assert_eq!(source.name(), &Name::from_text("*.example.com").unwrap());
        assert_eq!(source.signatures(), expanded.signatures());
        assert_eq!(source.rdata(), expanded.rdata());
        assert_eq!(source.ttl(), expanded.ttl());
        assert!(source.proof().is_none(), "the proof is about www");

        let deeper = signed_with_labels(&[1]).into_source().unwrap();
        assert_eq!(deeper.name(), &Name::from_text("*.com").unwrap());

        assert!(addresses().into_source().is_none(), "no signature");
        assert!(
            signed_with_labels(&[3]).into_source().is_none(),
            "no wildcard"
        );
        assert!(
            signed_with_labels(&[2, 3]).into_source().is_none(),
            "two counts"
        );
        assert!(
            source.clone().into_source().is_none(),
            "the source is no expansion"
        );
    }

    /// A set at a wildcard expands to a name below its encloser, keeps its signatures, and drops
    /// its proof. The source itself, the encloser, and a name elsewhere are no expansion.
    #[test]
    fn a_source_set_expands_below_its_encloser() {
        let proof = Evidence::new(vec![nsec_set("a.example.com")], vec![]).unwrap();
        let source = signed_with_labels(&[2])
            .into_source()
            .unwrap()
            .with_proof(proof);
        let name = |text| Name::from_text(text).unwrap();
        for asked in ["mail.example.com", "a.b.example.com"] {
            let expanded = source.expanded(name(asked)).unwrap();
            assert_eq!(expanded.name(), &name(asked));
            assert_eq!(expanded.signatures(), source.signatures());
            assert!(expanded.proof().is_none());
        }
        for asked in ["*.example.com", "example.com", "www.example.org"] {
            assert!(source.expanded(name(asked)).is_none(), "{asked}");
        }
        assert!(
            signed_with_labels(&[2])
                .expanded(name("a.www.example.com"))
                .is_none(),
            "a set at no wildcard"
        );
    }

    /// A set keeps the proof of its wildcard through a new TTL, and gives it as records with the
    /// TTL asked for. An empty proof leaves it with none.
    #[test]
    fn a_set_keeps_the_proof_of_its_wildcard() {
        let proof = Evidence::new(vec![nsec_set("a.example.com")], vec![]).unwrap();
        let proved = addresses().with_proof(proof.clone());
        assert_eq!(proved.proof(), Some(&proof));
        assert!(proved.heap_size() > addresses().heap_size());
        let later = proved.with_ttl(Ttl::new(60).unwrap());
        assert_eq!(later.proof(), Some(&proof));
        let records = later.proof_records(Ttl::new(42).unwrap());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].record_type(), RecordType::NSEC);
        assert_eq!(records[0].ttl, Ttl::new(42).unwrap());

        let bare = addresses().with_proof(Evidence::default());
        assert!(bare.proof().is_none() && bare.proof_records(Ttl::ZERO).is_empty());
    }

    /// Evidence holds NSEC and NSEC3 sets alone, and signatures over the SOA alone.
    #[test]
    fn evidence_holds_denials_and_soa_signatures_alone() {
        let good = Evidence::new(
            vec![nsec_set("a.example.com")],
            vec![soa_signature("example.com", Class::IN, RecordType::SOA)],
        );
        assert!(good.is_some());
        assert!(
            Evidence::new(vec![addresses()], vec![]).is_none(),
            "an A set"
        );
        let over_a = soa_signature("example.com", Class::IN, RecordType::A);
        assert!(
            Evidence::new(vec![], vec![over_a]).is_none(),
            "a signature over another type"
        );
        assert!(Evidence::default().is_empty());
    }

    /// A denial takes signatures over its own SOA and no other, and counts their bytes.
    #[test]
    fn a_denial_takes_the_signatures_over_its_soa() {
        let evidence = |owner: &str, class| {
            Evidence::new(
                vec![nsec_set("a.example.com")],
                vec![soa_signature(owner, class, RecordType::SOA)],
            )
            .unwrap()
        };
        let unproved = Denial::new(soa());
        let proved = unproved
            .clone()
            .with_evidence(evidence("example.com", Class::IN))
            .unwrap();
        assert_eq!(proved.evidence().sets().len(), 1);
        assert!(
            proved.heap_size() > unproved.heap_size() + 64,
            "the proof is counted"
        );
        assert!(
            unproved
                .clone()
                .with_evidence(evidence("example.org", Class::IN))
                .is_none()
        );
        assert!(
            unproved
                .with_evidence(evidence("example.com", Class::CH))
                .is_none()
        );
    }

    /// A bare denial takes the sets that prove it, and no signature over an SOA, because it has
    /// none.
    #[test]
    fn a_bare_denial_takes_no_soa_signature() {
        let sets = || Evidence::new(vec![nsec_set("a.example.com")], Vec::new()).unwrap();
        let signed = || {
            Evidence::new(
                vec![nsec_set("a.example.com")],
                vec![soa_signature("example.com", Class::IN, RecordType::SOA)],
            )
            .unwrap()
        };
        let proved = Denial::bare().with_evidence(sets()).unwrap();
        assert_eq!(proved.soa, None);
        assert_eq!(proved.evidence().sets().len(), 1);
        assert!(Denial::bare().with_evidence(signed()).is_none());
        let with_soa = Denial::new(soa()).with_evidence(signed()).unwrap();
        assert_eq!(with_soa.soa, Some(soa()));
        assert_eq!(with_soa.evidence().soa_signatures().len(), 1);
    }

    /// A bare denial counts its proof and no SOA. A denial with an SOA counts the SOA.
    #[test]
    fn a_bare_denial_counts_no_soa() {
        let evidence = Evidence::new(vec![nsec_set("a.example.com")], Vec::new()).unwrap();
        let bare = Denial::bare().with_evidence(evidence.clone()).unwrap();
        assert_eq!(bare.heap_size(), evidence.heap_size());
        assert_eq!(Denial::bare().heap_size(), 0);
        let with_soa = Denial::new(soa()).with_evidence(evidence).unwrap();
        // The SOA of `soa()`, counted by hand: its owner `example.com.` is 13 bytes on the wire,
        // and its fields own MNAME `ns.example.com.` (16) and RNAME `admin.example.com.` (19).
        assert_eq!(with_soa.heap_size() - bare.heap_size(), 13 + 16 + 19);
    }

    /// Every state, with every reason.
    fn every_state() -> Vec<Validation> {
        let mut all = vec![Validation::Unchecked, Validation::Secure];
        for reason in [
            Unsigned::Proved,
            Unsigned::Algorithm,
            Unsigned::Digest,
            Unsigned::OptOut,
            Unsigned::Iterations,
            Unsigned::Operator,
        ] {
            all.push(Validation::Insecure(reason));
        }
        for fault in [
            Fault::Signature,
            Fault::Expired,
            Fault::NotYetValid,
            Fault::RrsigsMissing,
            Fault::DnskeyMissing,
            Fault::NoZoneKey,
            Fault::DsMismatch,
            Fault::KeySize(768),
            Fault::SignerOutside,
            Fault::NsecMissing,
            Fault::Budget(CryptoLimit::PerSet),
            Fault::Budget(CryptoLimit::Calls),
            Fault::Budget(CryptoLimit::Failures),
            Fault::Budget(CryptoLimit::Hashes),
        ] {
            all.push(Validation::Bogus(fault));
        }
        for undecided in [Undecided::Clock, Undecided::Anchor] {
            all.push(Validation::Indeterminate(undecided));
        }
        all
    }

    /// The order the fold keeps, written out rather than read from `rank`.
    fn class(state: Validation) -> u8 {
        match state {
            Validation::Bogus(_) => 0,
            Validation::Indeterminate(_) => 1,
            Validation::Unchecked => 2,
            Validation::Insecure(_) => 3,
            Validation::Secure => 4,
        }
    }

    /// The code and the text an answer in `state` carries, with `clock` and `rcode`.
    fn explained(state: Validation, clock: Clock, rcode: Rcode) -> Option<(InfoCode, String)> {
        state
            .extended_error(clock, rcode)
            .map(|error| (error.code(), error.text().to_owned()))
    }

    /// Each row of the mapping of states to extended DNS errors, apart from the clock rows. A new
    /// state fails here until it has a row.
    #[test]
    fn each_state_carries_the_code_of_its_row() {
        let limit = "validation stopped at the work limit of this server";
        let rows = [
            (Validation::Unchecked, None),
            (Validation::Secure, None),
            (Validation::Insecure(Unsigned::Proved), None),
            (Validation::Insecure(Unsigned::OptOut), None),
            (Validation::Insecure(Unsigned::Operator), None),
            (
                Validation::Insecure(Unsigned::Algorithm),
                Some((1, String::new())),
            ),
            (
                Validation::Insecure(Unsigned::Digest),
                Some((2, String::new())),
            ),
            (
                Validation::Insecure(Unsigned::Iterations),
                Some((27, String::new())),
            ),
            (Validation::Bogus(Fault::Expired), Some((7, String::new()))),
            (
                Validation::Bogus(Fault::NotYetValid),
                Some((8, String::new())),
            ),
            (
                Validation::Bogus(Fault::DnskeyMissing),
                Some((9, String::new())),
            ),
            (
                Validation::Bogus(Fault::DsMismatch),
                Some((9, String::new())),
            ),
            (
                Validation::Bogus(Fault::KeySize(768)),
                Some((
                    9,
                    "the key that matches the DS record is an RSA key of 768 bits, outside 1024 to \
                     4096"
                        .to_owned(),
                )),
            ),
            (
                Validation::Bogus(Fault::RrsigsMissing),
                Some((10, String::new())),
            ),
            (
                Validation::Bogus(Fault::NoZoneKey),
                Some((11, String::new())),
            ),
            (
                Validation::Bogus(Fault::NsecMissing),
                Some((12, String::new())),
            ),
            (
                Validation::Bogus(Fault::Signature),
                Some((6, String::new())),
            ),
            (
                Validation::Bogus(Fault::SignerOutside),
                Some((6, String::new())),
            ),
            (
                Validation::Bogus(Fault::Budget(CryptoLimit::PerSet)),
                Some((6, format!("{limit}: per_set"))),
            ),
            (
                Validation::Bogus(Fault::Budget(CryptoLimit::Calls)),
                Some((6, format!("{limit}: calls"))),
            ),
            (
                Validation::Bogus(Fault::Budget(CryptoLimit::Failures)),
                Some((6, format!("{limit}: failures"))),
            ),
            (
                Validation::Bogus(Fault::Budget(CryptoLimit::Hashes)),
                Some((6, format!("{limit}: hashes"))),
            ),
            (
                Validation::Indeterminate(Undecided::Anchor),
                Some((5, String::new())),
            ),
        ];
        for state in every_state() {
            if state == Validation::Indeterminate(Undecided::Clock) {
                continue;
            }
            let row = rows
                .iter()
                .find(|(of, _)| *of == state)
                .unwrap_or_else(|| panic!("{state:?} has no row"));
            let expected = row
                .1
                .clone()
                .map(|(code, text)| (InfoCode::new(code), text));
            // The code is a fact about the data, so no response code and no clock changes it. A
            // query with CD set gets a Bogus answer on NOERROR, with the same code.
            for clock in [
                Clock::Wrong,
                Clock::Unconfirmed,
                Clock::Synchronized,
                Clock::Assumed,
            ] {
                for rcode in [Rcode::NOERROR, Rcode::NXDOMAIN, Rcode::SERVFAIL] {
                    assert_eq!(
                        explained(state, clock, rcode),
                        expected,
                        "{state:?} {clock:?}"
                    );
                }
            }
        }
    }

    /// The clock rows: code 5 with the grace text on an answer with data, code 14 with the refusal
    /// text on SERVFAIL.
    #[test]
    fn a_clock_state_carries_the_text_of_the_gate() {
        let clock = Validation::Indeterminate(Undecided::Clock);
        let grace = |text: &str| Some((InfoCode::DNSSEC_INDETERMINATE, text.to_owned()));
        let refusal = |text: &str| Some((InfoCode::NOT_READY, text.to_owned()));
        for rcode in [Rcode::NOERROR, Rcode::NXDOMAIN] {
            assert_eq!(
                explained(clock, Clock::Wrong, rcode),
                grace("not validated: the clock reads earlier than this build")
            );
            assert_eq!(
                explained(clock, Clock::Unconfirmed, rcode),
                grace("not validated: no time client has set the clock yet")
            );
            assert_eq!(explained(clock, Clock::Synchronized, rcode), grace(""));
            assert_eq!(explained(clock, Clock::Assumed, rcode), grace(""));
        }
        assert_eq!(
            explained(clock, Clock::Wrong, Rcode::SERVFAIL),
            refusal("the clock reads earlier than this build, so no signature can be judged")
        );
        assert_eq!(
            explained(clock, Clock::Unconfirmed, Rcode::SERVFAIL),
            refusal("a signature time failed, and no time client has set the clock yet")
        );
        assert_eq!(
            explained(clock, Clock::Synchronized, Rcode::SERVFAIL),
            refusal("")
        );
    }

    /// Over every pair: the fold answers one of the two, the weaker class, the first where both are
    /// of one class, and Secure only where both are.
    #[test]
    fn the_weakest_of_every_pair() {
        for one in every_state() {
            for other in every_state() {
                let folded = one.weakest(other);
                assert!(folded == one || folded == other, "{one:?} {other:?}");
                assert_eq!(
                    class(folded),
                    class(one).min(class(other)),
                    "{one:?} {other:?}"
                );
                if class(one) == class(other) {
                    assert_eq!(folded, one, "{one:?} {other:?}");
                }
                assert_eq!(
                    folded == Validation::Secure,
                    one == Validation::Secure && other == Validation::Secure
                );
                assert_eq!(class(folded), class(other.weakest(one)));
            }
        }
    }
    use std::net::Ipv4Addr;

    fn name(wire: &[u8]) -> Name<'static> {
        Name::parse(wire, 0).unwrap().0.into_owned()
    }

    fn address(last: u8, ttl: u32) -> Record<'static> {
        Record::new(
            name(b"\x07example\x03com\x00"),
            Class::IN,
            Ttl::new(ttl).unwrap(),
            RData::A(Ipv4Addr::new(192, 0, 2, last)),
        )
    }

    #[test]
    fn a_set_keeps_every_record() {
        let set = RecordSet::new(vec![address(1, 300), address(2, 300)]).unwrap();
        assert_eq!(set.count(), 2);
        assert_eq!(set.rtype(), RecordType::A);
    }

    /// RFC 2181 section 5.2: every record in a set carries the same TTL, and a
    /// receiver reduces a mixed set to the smallest. Keeping the largest would
    /// serve a record past the point its owner allowed.
    #[test]
    fn mixed_ttls_become_the_smallest() {
        let set = RecordSet::new(vec![address(1, 300), address(2, 60), address(3, 900)]).unwrap();
        assert_eq!(set.ttl().seconds(), 60);
    }

    /// RFC 2181 section 5: a set holds each record once.
    #[test]
    fn a_repeated_record_is_held_once() {
        let set = RecordSet::new(vec![address(1, 300), address(2, 300), address(1, 60)]).unwrap();
        assert_eq!(set.count(), 2);
        assert_eq!(set.ttl().seconds(), 60, "the repeat still lowers the TTL");
    }

    /// A long set drops its repeats the same way, and keeps the first copy of each in its place.
    #[test]
    fn a_long_set_drops_its_repeats_in_order() {
        let records: Vec<Record<'static>> = (0..200u32)
            .map(|at| address(u8::try_from(at % 50).unwrap(), 300))
            .collect();
        let set = RecordSet::new(records).unwrap();
        assert_eq!(set.count(), 50);
        let expected: Vec<RData<'static>> =
            (0..50u8).map(|last| address(last, 300).rdata).collect();
        assert_eq!(set.rdata(), expected.as_slice());
    }

    #[test]
    fn records_from_two_names_are_not_a_set() {
        let mut other = address(1, 300);
        other.name = name(b"\x05other\x03com\x00");
        assert!(RecordSet::new(vec![address(1, 300), other]).is_none());
    }

    #[test]
    fn records_of_two_types_are_not_a_set() {
        let mut other = address(1, 300);
        other.rdata = RData::Cname(name(b"\x05other\x03com\x00"));
        assert!(RecordSet::new(vec![address(1, 300), other]).is_none());
    }

    #[test]
    fn an_empty_set_is_refused() {
        assert!(RecordSet::new(Vec::new()).is_none());
    }

    /// A served answer carries what is left, not what arrived. The set holds
    /// the arrival TTL, and this is the one place that decides what a client
    /// is told.
    #[test]
    fn served_records_carry_the_ttl_they_are_given() {
        let set = RecordSet::new(vec![address(1, 300), address(2, 300)]).unwrap();
        let records = set.to_records(Ttl::new(200).unwrap());

        assert_eq!(records.len(), 2);
        for record in &records {
            assert_eq!(record.ttl.seconds(), 200);
            assert_eq!(&record.name, set.name());
            assert_eq!(record.class, Class::IN);
        }
        assert_eq!(set.ttl().seconds(), 300, "the stored set was changed");
    }
}
