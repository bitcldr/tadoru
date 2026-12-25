//! The signed form of a zone: the source records, unchanged, with an overlay beside them.
//!
//! A signed zone has two serials. The serial of the source is in [`Zone::soa`], and the served
//! serial is in [`Zone::served_soa`]. The overlay holds the served SOA, the DNSKEY set and the
//! signatures. Every other record that the zone serves is a record of the source. So an overlay is
//! right only for the source records that it was made for, and a change of them drops it
//! ([`Zone::carry_signed`]).
//!
//! [`Zone::soa`], [`Zone::holds`] and [`Zone::source_digest`] read the source. A transfer, a
//! difference, [`Zone::digest`], an answer at the apex and NOTIFY read the served form. For a zone
//! with no overlay the two are the same.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use dns_proto::{Class, MAX_MESSAGE_LEN, Name, RData, Record, RecordType, Rrsig, Soa, Ttl};

use crate::digest::wire_form;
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
    /// The DNSKEY records and the RRSIG records, by the key of their owner, sorted by type and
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

/// What one record of an overlay must be, whatever the source holds: a DNSKEY record of the set
/// at `apex`, whose TTL is `keys_ttl`, or an RRSIG record whose signer is `apex` and that counts
/// the labels of its owner. Each is of class IN and short enough for a transfer. The signature of
/// an RRSIG record is returned, for the checks against the set that it covers.
pub(crate) fn check_overlay_record<'r>(
    record: &'r Record<'static>,
    apex: &Name<'_>,
    keys_ttl: Ttl,
) -> Result<Option<&'r Rrsig<'static>>, SignedError> {
    let (name, rtype) = (record.name.clone(), record.record_type());
    let signature = match &record.rdata {
        RData::Rrsig(signature) => Some(signature),
        RData::Dnskey(_) => None,
        _ => return Err(SignedError::Type { name, rtype }),
    };
    if record.class != Class::IN {
        return Err(SignedError::Class { name, rtype });
    }
    if record.wire_len() > MAX_SIGNED_RECORD {
        return Err(SignedError::TooLong { name, rtype });
    }
    let Some(signature) = signature else {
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
    Ok(Some(signature))
}

impl Zone {
    /// This zone with a signed form: `soa` as the served SOA, and `records`, the DNSKEY records of
    /// the apex and the RRSIG records. It takes the place of a signed form that the zone has.
    ///
    /// The served SOA is the SOA of the zone, octet for octet, but for its serial, which can be
    /// the same serial. The apex holds a DNSKEY set of one TTL. A signature stands beside a set
    /// that the zone has authority for: a set of a name, the DNSKEY set of the apex, or the DS set
    /// of a delegation. Its TTL and its Original TTL are those of that set, its Signer's Name is
    /// the apex, and its Labels field counts the labels of its owner.
    ///
    /// Not checked: the signature itself, its two times, its algorithm and key tag against the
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
        self.with_signed_under(soa, records, MAX_SET_RECORDS)
    }

    /// [`Zone::with_signed`] with the limit of records of a set, so a test holds the boundary
    /// without a million records.
    fn with_signed_under(
        mut self,
        soa: Record<'static>,
        records: Vec<Record<'static>>,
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
        let Some(signature) = check_overlay_record(record, &self.apex, keys_ttl)? else {
            return Ok(());
        };
        let (name, rtype) = (record.name.clone(), record.record_type());
        let key = key_of(&record.name);
        let covered = signature.type_covered();
        // The NS set of a delegation and its glue get no signature, also where the delegation
        // names itself as its server.
        let set_ttl = match (self.cuts.get(&key), self.names.get(&key)) {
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

    /// The SOA record a negative answer carries in its authority section.
    ///
    /// Its lifetime is the smaller of the SOA record's own TTL and the SOA's minimum field
    /// (RFC 2308 section 5), which is the same rule the resolver uses for the negative answers
    /// it caches.
    pub fn negative_soa(&self) -> Record<'static> {
        let soa = self.served_soa();
        let seconds = self.soa_ttl.seconds().min(soa.minimum);
        Record::new(
            self.apex.clone(),
            Class::IN,
            // The smaller of two lifetimes, one of which is already a lifetime, so this cannot
            // be out of range. The fallback keeps the promise without an `expect`.
            Ttl::new(seconds).unwrap_or(self.soa_ttl),
            RData::Soa(soa.clone()),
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
