//! The signed form of a zone: the source records, unchanged, with an overlay beside them.
//!
//! A signed zone has two serials. The serial of the source is in [`Zone::soa`], and the served
//! serial is in [`Zone::served_soa`]. The overlay holds the served SOA, the DNSKEY set, the NSEC
//! chain and the signatures. Every other record that the zone serves is a record of the source. So
//! an overlay is right only for the source records that it was made for, and a change of them drops it
//! ([`Zone::carry_signed`]).
//!
//! [`Zone::soa`], [`Zone::holds`] and [`Zone::source_digest`] read the source. A transfer, a
//! difference, [`Zone::digest`], an answer at the apex and NOTIFY read the served form. For a zone
//! with no overlay the two are the same.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use dns_proto::{
    Class, MAX_MESSAGE_LEN, Name, RData, Record, RecordType, Rrsig, Soa, Ttl, TypeBitmap,
};

use crate::digest::wire_form;
use crate::signed_file::Denial;
use crate::{Found, MAX_SET_RECORDS, Origin, Zone, key_of, record_key};

/// The octets of a transfer message that a record of the overlay leaves free: for the header, the
/// question, the OPT record and the TSIG record of that message. A longer record would fit no
/// message, and the transfer of the zone would stop at it.
const MESSAGE_ROOM: usize = 1_024;

/// The longest record that an overlay holds, in wire form with every name in full.
const MAX_SIGNED_RECORD: usize = MAX_MESSAGE_LEN - MESSAGE_ROOM;

/// The overlay of a signed zone. [`Zone::with_signed`] makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The served SOA record: the source SOA with the served serial.
    pub(crate) soa: Record<'static>,
    /// The fields of `soa`.
    pub(crate) fields: Soa<'static>,
    /// The DNSKEY, the NSEC and the RRSIG records, by the key of their owner, sorted by type and
    /// data, so the order in which they came does not tell two equal overlays apart.
    pub(crate) owners: HashMap<Vec<u8>, Vec<Record<'static>>>,
    /// The answer to ANY at the apex: the source records there with the served SOA, and the DNSKEY
    /// records.
    pub(crate) apex_any: Vec<Record<'static>>,
}

impl Signed {
    /// The served SOA alone, which a stopped zone keeps: it serves no record, and its served serial
    /// is still the last one that it served.
    pub(crate) fn headed(&self) -> Self {
        Self {
            soa: self.soa.clone(),
            fields: self.fields.clone(),
            owners: HashMap::new(),
            apex_any: Vec::new(),
        }
    }

    /// The records at the owner of `key`.
    fn at(&self, key: &[u8]) -> &[Record<'static>] {
        self.owners.get(key).map(Vec::as_slice).unwrap_or_default()
    }

    /// The form of the chain that the overlay holds.
    pub(crate) fn denial(&self) -> Option<Denial> {
        self.at(&key_of(&self.soa.name))
            .iter()
            .any(|record| record.record_type() == RecordType::NSEC)
            .then_some(Denial::Nsec)
    }

    /// The records of the overlay, without the served SOA.
    pub(crate) fn records(&self) -> impl Iterator<Item = &Record<'static>> + Clone {
        self.owners.values().flatten()
    }
}

/// Why [`Zone::with_signed`] made no signed zone.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignedError {
    #[error("a zone that this server makes itself takes no signature")]
    BuiltIn,
    #[error("a stopped zone takes no signature")]
    Stopped,
    #[error("a zone with no copy takes no signature")]
    Unloaded,
    #[error("the copy of another server takes no signature")]
    Copied,
    #[error("a zone with an ANAME record takes no signature, and {name} holds one")]
    Aname { name: Name<'static> },
    #[error("a zone with a ZONEMD record takes no signature, and {name} holds one")]
    Zonemd { name: Name<'static> },
    #[error("the SOA record is not the SOA record of the zone with another serial")]
    Soa,
    #[error("a signed form of {records} records with its source is past the {limit} of a set")]
    TooMany { records: usize, limit: usize },
    #[error("a signed form holds a DNSKEY set at the apex of the zone, and this one holds none")]
    NoKeys,
    #[error(
        "the {rtype} record at {name} has another TTL than the set that it belongs to or covers"
    )]
    Ttl {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("the signature over {covered} at {name} names another signer than the zone")]
    Signer {
        name: Name<'static>,
        covered: RecordType,
    },
    #[error(
        "the signature over {covered} at {name} counts another number of labels than its owner has"
    )]
    Labels {
        name: Name<'static>,
        covered: RecordType,
    },
    #[error("the signature over {covered} at {name} is empty")]
    EmptySignature {
        name: Name<'static>,
        covered: RecordType,
    },
    #[error(
        "the {rtype} record at {name} belongs to the chain and holds a name in capital letters"
    )]
    Capitals {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("a {rtype} record at {name} is no record of a signed form")]
    Type {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("the {rtype} record at {name} is not of class IN")]
    Class {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("the {rtype} record at {name} is too long for a transfer")]
    TooLong {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("the zone holds nothing at {name} that a {rtype} record can stand beside")]
    Owner {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("the {rtype} record at {name} is there twice")]
    Twice {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("the zone serves no {covered} set at {name} that a signature can cover")]
    Covered {
        name: Name<'static>,
        covered: RecordType,
    },
    #[error("the signed form has another chain than the one that was asked for")]
    OtherDenial,
    #[error("the NSEC chain breaks at {name}")]
    Chain { name: Name<'static> },
    #[error("the NSEC record at {name} does not name the types that the zone has there")]
    ChainTypes { name: Name<'static> },
    #[error("the NSEC record at {name} has no signature")]
    ChainUnsigned { name: Name<'static> },
    #[error("a zone with NSEC takes no wildcard that only names below it make, such as {name}")]
    EmptyWildcard { name: Name<'static> },
}

/// Whether `record` is a signature over an NSEC set.
fn covers_nsec(record: &Record<'_>) -> bool {
    matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::NSEC)
}

/// The TTL of the DNSKEY set at `apex` in `records`, which hold one.
pub(crate) fn keys_ttl(records: &[Record<'static>], apex: &Name<'_>) -> Result<Ttl, SignedError> {
    records
        .iter()
        .find(|record| record.record_type() == RecordType::DNSKEY && record.name == *apex)
        .map(|record| record.ttl)
        .ok_or(SignedError::NoKeys)
}

/// The TTL and the Original TTL of an RRSIG record are `set_ttl`, the TTL of the set that it
/// covers.
pub(crate) fn check_set_ttl(
    record: &Record<'_>,
    signature: &Rrsig<'_>,
    set_ttl: Ttl,
) -> Result<(), SignedError> {
    if record.ttl == set_ttl && signature.original_ttl() == set_ttl.seconds() {
        return Ok(());
    }
    let (name, rtype) = (record.name.clone().into_owned(), record.record_type());
    Err(SignedError::Ttl { name, rtype })
}

/// Whether `name` has a capital letter. The length of a label is below the code of each letter.
fn has_capitals(name: &Name<'_>) -> bool {
    name.wire().iter().any(u8::is_ascii_uppercase)
}

/// What one record of an overlay must be, whatever the source holds: a DNSKEY record of the set
/// at `apex`, whose TTL is `keys_ttl`, an NSEC record, or an RRSIG record that holds a signature,
/// whose signer is `apex` and that counts the labels of its owner. Each is of class IN and short
/// enough for a transfer. A record of the chain and a signature of one have their names in lower
/// case, as the signer writes them, so the next run finds the same octets. The signature of an RRSIG
/// record is returned, for the checks against the set that it covers.
pub(crate) fn check_overlay_record<'r>(
    record: &'r Record<'static>,
    apex: &Name<'_>,
    keys_ttl: Ttl,
) -> Result<Option<&'r Rrsig<'static>>, SignedError> {
    let (name, rtype) = (record.name.clone(), record.record_type());
    let signature = match &record.rdata {
        RData::Rrsig(signature) => Some(signature),
        RData::Dnskey(_) | RData::Nsec(_) => None,
        _ => return Err(SignedError::Type { name, rtype }),
    };
    if record.class != Class::IN {
        return Err(SignedError::Class { name, rtype });
    }
    if record.wire_len() > MAX_SIGNED_RECORD {
        return Err(SignedError::TooLong { name, rtype });
    }
    let Some(signature) = signature else {
        if let RData::Nsec(nsec) = &record.rdata {
            return match has_capitals(&record.name) || has_capitals(&nsec.next_domain_name) {
                true => Err(SignedError::Capitals { name, rtype }),
                false => Ok(None),
            };
        }
        return match (record.name == *apex, record.ttl == keys_ttl) {
            (false, _) => Err(SignedError::Owner { name, rtype }),
            (true, false) => Err(SignedError::Ttl { name, rtype }),
            (true, true) => Ok(None),
        };
    };
    let covered = signature.type_covered();
    if *signature.signer_name() != *apex {
        return Err(SignedError::Signer { name, covered });
    }
    if usize::from(signature.labels()) != record.name.rrsig_label_count() {
        return Err(SignedError::Labels { name, covered });
    }
    if signature.signature().is_empty() {
        return Err(SignedError::EmptySignature { name, covered });
    }
    if covered == RecordType::NSEC && has_capitals(&record.name) {
        return Err(SignedError::Capitals { name, rtype });
    }
    Ok(Some(signature))
}

impl Zone {
    /// This zone with a signed form: `soa` as the served SOA, and `records`, the DNSKEY records of
    /// the apex, the NSEC records and the RRSIG records. It takes the place of a signed form that the
    /// zone has.
    ///
    /// The served SOA is the SOA of the zone, octet for octet, but for its serial, which can be
    /// the same serial. The apex holds a DNSKEY set of one TTL. A signature stands beside a set
    /// that the zone has authority for: a set of a name, the DNSKEY set of the apex, or the DS or
    /// the NSEC set of a delegation. Its TTL and its Original TTL are those of that set, its Signer's
    /// Name is the apex, its Labels field counts the labels of its owner, and its Signature field is
    /// not empty.
    ///
    /// The NSEC records are one whole chain, or there is none. A whole chain has one signed record at
    /// each name with a record and at each delegation. Each record names the next of these names in
    /// canonical order, and the types that the zone has at its owner. The names of these records are
    /// in lower case.
    ///
    /// Not checked: whether the signature is right, its two times, its algorithm and key tag against the
    /// DNSKEY set, and that each set has a signature. The caller that signs judges these. No
    /// serial is judged here: the serial witness judges the serial.
    ///
    /// # Errors
    ///
    /// [`SignedError`] where the zone takes no signature or a record is not one of a signed form.
    pub fn with_signed(
        self,
        soa: Record<'static>,
        records: Vec<Record<'static>>,
    ) -> Result<Self, SignedError> {
        self.with_signed_under(soa, records, None, MAX_SET_RECORDS)
    }

    /// [`Zone::with_signed`] for a version whose maker named the form of its chain. A chain of
    /// another form is refused.
    pub(crate) fn with_signed_by(
        self,
        soa: Record<'static>,
        records: Vec<Record<'static>>,
        denial: Denial,
    ) -> Result<Self, SignedError> {
        self.with_signed_under(soa, records, Some(denial), MAX_SET_RECORDS)
    }

    /// The limit of records of a set is a parameter, so a test holds the boundary without a million
    /// records.
    fn with_signed_under(
        mut self,
        soa: Record<'static>,
        records: Vec<Record<'static>>,
        denial: Option<Denial>,
        limit: usize,
    ) -> Result<Self, SignedError> {
        self.takes_signature()?;
        // Before any room is taken for the records. The count is what `Budget::add` charges for
        // the zone, so a signed form that passes here fits a set on its own.
        let count = self
            .records()
            .saturating_add(self.off.len())
            .saturating_add(records.len());
        if count > limit {
            return Err(SignedError::TooMany {
                records: count,
                limit,
            });
        }
        let apex_key = key_of(&self.apex);
        let held = self.names.get(&apex_key).ok_or(SignedError::Soa)?;
        let RData::Soa(fields) = &soa.rdata else {
            return Err(SignedError::Soa);
        };
        let fields = fields.clone();
        let mut expected = held
            .of(RecordType::SOA)
            .first()
            .ok_or(SignedError::Soa)?
            .clone();
        if let RData::Soa(source) = &mut expected.rdata {
            source.serial = fields.serial;
        }
        if wire_form(&soa) != wire_form(&expected) {
            return Err(SignedError::Soa);
        }
        let keys_ttl = keys_ttl(&records, &self.apex)?;
        let mut seen = HashSet::with_capacity(records.len());
        let mut owners: HashMap<Vec<u8>, Vec<Record<'static>>> = HashMap::new();
        for record in records {
            self.check_signed_record(&record, &apex_key, keys_ttl)?;
            if !seen.insert(record_key(&record)) {
                let (name, rtype) = (record.name.clone(), record.record_type());
                return Err(SignedError::Twice { name, rtype });
            }
            owners.entry(key_of(&record.name)).or_default().push(record);
        }
        for set in owners.values_mut() {
            set.sort_by_cached_key(|record| (record.record_type().value(), record_key(record).2));
            set.shrink_to_fit();
        }
        owners.shrink_to_fit();
        self.check_chain(&owners, denial)?;
        let keys = owners
            .get(&apex_key)
            .into_iter()
            .flatten()
            .filter(|record| record.record_type() == RecordType::DNSKEY);
        let apex_any: Vec<Record<'static>> = held
            .records
            .iter()
            .map(|record| match record.record_type() {
                RecordType::SOA => &soa,
                _ => record,
            })
            .chain(keys)
            .cloned()
            .collect();
        self.signed = Some(Arc::new(Signed {
            soa,
            fields,
            owners,
            apex_any,
        }));
        Ok(self)
    }

    /// Refuse a zone that takes no signature, by what it is and what its source holds.
    pub(crate) fn takes_signature(&self) -> Result<(), SignedError> {
        if self.origin != Origin::Operator {
            return Err(SignedError::BuiltIn);
        }
        // A zone with no copy is stopped too, so it is named first.
        if self.unloaded {
            return Err(SignedError::Unloaded);
        }
        if self.stopped.is_some() {
            return Err(SignedError::Stopped);
        }
        if self.copied {
            return Err(SignedError::Copied);
        }
        if let Some((_, owner)) = self.anames.iter().min_by_key(|(key, _)| *key) {
            return Err(SignedError::Aname {
                name: owner.name.clone(),
            });
        }
        match self
            .holds()
            .find(|record| record.record_type() == RecordType::ZONEMD)
        {
            Some(record) => Err(SignedError::Zonemd {
                name: record.name.clone(),
            }),
            None => Ok(()),
        }
    }

    fn check_signed_record(
        &self,
        record: &Record<'static>,
        apex_key: &[u8],
        keys_ttl: Ttl,
    ) -> Result<(), SignedError> {
        let signature = check_overlay_record(record, &self.apex, keys_ttl)?;
        let (name, rtype) = (record.name.clone(), record.record_type());
        let key = key_of(&record.name);
        let Some(signature) = signature else {
            // The apex and the lifetime of a DNSKEY record need no source.
            return match rtype {
                RecordType::NSEC if !self.has_nsec(&key) => Err(SignedError::Owner { name, rtype }),
                RecordType::NSEC if record.ttl != self.denial_ttl() => {
                    Err(SignedError::Ttl { name, rtype })
                }
                _ => Ok(()),
            };
        };
        let covered = signature.type_covered();
        // The NS set of a delegation and its glue get no signature, also where the delegation
        // names itself as its server.
        let set_ttl = match (self.cuts.get(&key), self.names.get(&key)) {
            (Some(_), _) | (_, Some(_)) if covered == RecordType::NSEC => Some(self.denial_ttl()),
            (Some(cut), _) if covered == RecordType::DS => cut.ds.first().map(|record| record.ttl),
            (Some(_), _) => None,
            (None, Some(_)) if covered == RecordType::DNSKEY && key == apex_key => Some(keys_ttl),
            (None, Some(held)) => held.of(covered).first().map(|record| record.ttl),
            (None, None) => return Err(SignedError::Owner { name, rtype }),
        };
        let Some(set_ttl) = set_ttl else {
            return Err(SignedError::Covered { name, covered });
        };
        check_set_ttl(record, signature, set_ttl)
    }

    /// Whether the name of `key` has an NSEC record in a zone with a chain.
    fn has_nsec(&self, key: &[u8]) -> bool {
        self.names.contains_key(key) || self.cuts.contains_key(key)
    }

    /// Refuse the NSEC records of `overlay` where they are not one whole chain of this source.
    ///
    /// The walk starts at the apex and each step goes ahead, so it ends. Where it visits as many
    /// names as need a record, it visits each of them, and each record names the direct successor.
    fn check_chain(
        &self,
        overlay: &HashMap<Vec<u8>, Vec<Record<'static>>>,
        denial: Option<Denial>,
    ) -> Result<(), SignedError> {
        let mut records = overlay.values().flatten();
        if !records
            .clone()
            .any(|record| record.record_type() == RecordType::NSEC)
        {
            return match records.find(|record| covers_nsec(record)) {
                Some(record) => Err(SignedError::Covered {
                    name: record.name.clone(),
                    covered: RecordType::NSEC,
                }),
                None => Ok(()),
            };
        }
        if denial.is_some_and(|denial| denial != Denial::Nsec) {
            return Err(SignedError::OtherDenial);
        }
        if let Some(name) = self.empty_wildcard() {
            return Err(SignedError::EmptyWildcard { name });
        }
        let mut at = &self.apex;
        let mut steps = 0;
        loop {
            let name = || at.clone();
            let key = key_of(at);
            let held = overlay.get(&key).map(Vec::as_slice).unwrap_or_default();
            let mut nsecs = held.iter().filter_map(|record| match &record.rdata {
                RData::Nsec(nsec) => Some(nsec),
                _ => None,
            });
            let (Some(nsec), None) = (nsecs.next(), nsecs.next()) else {
                return Err(SignedError::Chain { name: name() });
            };
            if !held.iter().any(covers_nsec) {
                return Err(SignedError::ChainUnsigned { name: name() });
            }
            if nsec.type_bit_maps != self.types_shown(&key, held) {
                return Err(SignedError::ChainTypes { name: name() });
            }
            steps += 1;
            let next = &nsec.next_domain_name;
            let last = *next == self.apex;
            if last && steps == self.names.len() + self.cuts.len() {
                return Ok(());
            }
            if last || next.canonical_cmp(at) != Ordering::Greater {
                return Err(SignedError::Chain { name: name() });
            }
            at = next;
        }
    }

    /// The types of the records that the zone shows at the owner of `key`, where `overlay` are those
    /// that the signed form adds there. Glue is no data of the zone, so a delegation shows its NS and
    /// DS sets alone.
    fn types_shown(&self, key: &[u8], overlay: &[Record<'static>]) -> TypeBitmap<'static> {
        let (one, other) = match (self.cuts.get(key), self.names.get(key)) {
            (Some(cut), _) => (cut.ns(), cut.ds()),
            (None, Some(held)) => (held.records.as_slice(), Default::default()),
            (None, None) => Default::default(),
        };
        let types: Vec<RecordType> = [one, other, overlay]
            .into_iter()
            .flatten()
            .map(Record::record_type)
            .collect();
        TypeBitmap::from_types(&types)
    }

    /// The first wildcard, in canonical order, that exists only because of a name below it. NSEC has
    /// no record at such a name, so a validator finds no proof for an answer that it gives.
    pub(crate) fn empty_wildcard(&self) -> Option<Name<'static>> {
        self.empty
            .iter()
            .filter(|key| key.starts_with(b"\x01*"))
            .filter_map(|key| {
                let wire = [key.as_slice(), &[0]].concat();
                Name::parse(&wire, 0)
                    .ok()
                    .map(|(name, _)| name.into_owned())
            })
            .min_by(Name::canonical_cmp)
    }

    /// The signed form, or `None` for a zone that is not signed. A stopped zone keeps one that
    /// holds its served SOA alone.
    pub fn signed(&self) -> Option<&Signed> {
        self.signed.as_deref()
    }

    /// The SOA that the zone serves: the SOA of the source, with the served serial where the zone
    /// is signed.
    pub fn served_soa(&self) -> &Soa<'static> {
        match &self.signed {
            None => &self.soa,
            Some(signed) => &signed.fields,
        }
    }

    /// The lifetime of what proves that something is not there: the smaller of the SOA record's own
    /// TTL and the SOA's minimum field. A negative answer has it (RFC 2308 section 5), and the NSEC
    /// records have it too (RFC 9077 section 3).
    pub(crate) fn denial_ttl(&self) -> Ttl {
        // The smaller of two lifetimes, one of which is already a lifetime, so this cannot be out
        // of range. The fallback keeps the promise without an `expect`.
        Ttl::new(self.soa_ttl.seconds().min(self.soa.minimum)).unwrap_or(self.soa_ttl)
    }

    /// The SOA record a negative answer carries in its authority section, with the lifetime that
    /// the resolver uses too for the negative answers it caches.
    pub fn negative_soa(&self) -> Record<'static> {
        Record::new(
            self.apex.clone(),
            Class::IN,
            self.denial_ttl(),
            RData::Soa(self.served_soa().clone()),
        )
    }

    /// The answer of the overlay to `rtype` at `name`, whose key is `key`, where `name` is the
    /// apex of a signed zone and the overlay has its own answer. `None` leaves the question to the source.
    #[cold]
    pub(crate) fn served_apex<'z>(
        &'z self,
        name: &Name<'_>,
        key: &[u8],
        rtype: RecordType,
    ) -> Option<Found<'z>> {
        let signed = self.signed.as_deref()?;
        if *name != self.apex {
            return None;
        }
        let records = match rtype {
            RecordType::SOA => std::slice::from_ref(&signed.soa),
            RecordType::ANY => &signed.apex_any,
            RecordType::DNSKEY => {
                let set = signed.at(key);
                let from =
                    set.partition_point(|record| record.record_type().value() < rtype.value());
                set.get(from..).unwrap_or_default()
            }
            _ => return None,
        };
        (!records.is_empty()).then_some(Found::Data(records))
    }

    /// Every record that the zone serves: those of [`Zone::holds`], with the served SOA in the
    /// place of the source SOA, then the records of the overlay.
    pub(crate) fn served_records(&self) -> impl Iterator<Item = &Record<'static>> + Clone {
        let signed = self.signed.as_deref();
        self.holds()
            .map(move |record| match signed {
                Some(signed) if record.record_type() == RecordType::SOA => &signed.soa,
                _ => record,
            })
            .chain(signed.into_iter().flat_map(Signed::records))
    }

    /// Whether a difference from this zone to `after` compares every owner: where either is
    /// signed. A renewal changes signatures, and a change of the source drops them, at owners
    /// that no caller names.
    pub(crate) fn compares_whole_with(&self, after: &Zone) -> bool {
        self.signed.is_some() || after.signed.is_some()
    }

    /// How many records the overlay adds to the source.
    pub(crate) fn signed_records(&self) -> usize {
        self.signed
            .as_deref()
            .map_or(0, |signed| signed.records().count())
    }

    /// Keep the signed form of `before`, the zone that this one was built from, where the source
    /// serves the same records: a change of times or notes alone. Any other change drops it, and
    /// the zone is not signed until a new one is put on it.
    pub(crate) fn carry_signed(&mut self, before: &Zone) {
        if before.signed.is_some() && before.source_digest() == self.source_digest() {
            self.signed = before.signed.clone();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
