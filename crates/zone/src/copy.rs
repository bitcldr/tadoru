//! The copy of a zone that a secondary holds, built from the records of a transfer.
//!
//! The reader of a transfer in `dns-proto` holds no rule of a zone. [`Copy::whole`] holds the rest,
//! in this order:
//!
//! 1. A copy that holds a record of another class than IN, or of a type that holds no data of a
//!    zone, is refused. The reader of a transfer holds both rules, and the copy holds them for each
//!    other caller.
//! 2. A copy that holds a record that a signer makes (RRSIG, NSEC, NSEC3, DNSKEY or NSEC3PARAM) is
//!    refused whole by [`Copy::whole`]. [`Copy::whole_signed`] takes them: step 4 judges the other
//!    records alone, and the gate of `signed/copied.rs` then puts the ones of the signer beside
//!    them. The reader of a zone file refuses those types. The reader of a copy takes them in the
//!    generic form.
//! 3. Each record is held once by its identity: the owner in any case, the type and the data in
//!    canonical form (RFC 4034 section 6.2). The copy keeps each as the primary sent it, at its own
//!    lifetime ([`Copy::received`]), and in the zone that it serves each set, one owner and one
//!    type, takes the lowest lifetime of its records (RFC 2181 section 5.2). A lifetime is a
//!    number of 31 bits, and `dns_proto::Ttl` reads a lifetime with the top bit set as 0 (RFC 2181
//!    section 8), so no copy holds one.
//! 4. The rules of a zone file that decide what an answer holds refuse the copy, each with the
//!    first record that breaks it, as the compile of a zone file names it: no SOA or two, no NS at
//!    the apex, two CNAME records at a name or a CNAME beside other data, data at a cut other than
//!    its NS set, its DS set and the address of a server that a cut names, data below a cut other
//!    than such an address, data below the owner of a DNAME, a DNAME beside a CNAME, and the bounds
//!    of [`MAX_RECORDS`] and [`MAX_NAMES`](crate::MAX_NAMES). Every other
//!    refusal of the compile of a zone file stays one too, such as two DNAME records at a name, a
//!    chain of aliases past its bound, or an address under `localhost` that is not loopback.
//! 5. A rule that only helps a person who writes a file gives a warning of the zone in place of
//!    the refusal of a zone file: a cut that no resolver can follow, an NS, MX, SRV or PTR target
//!    that is an alias of the copy or below one of its DNAME owners, a null MX beside another MX,
//!    an SVCB or HTTPS record in AliasMode beside another of its type, and a DS digest of the
//!    wrong length. Every warning of a zone file about its records stays a warning. The copy keeps
//!    the first [`Copy::MAX_WARNINGS`] and counts the rest.
//!
//! Each step takes the records in canonical order, so a refusal names the same record, and the
//! warnings come in the same order, whatever the order of the transfer.
//!
//! [`Copy::apply`] applies the differences of an incremental transfer to a copy, strictly, and the
//! records after them meet the same steps. The strict apply of the tests, `testing::apply_strict`,
//! takes each difference through the same step, `Records::apply`, so the tests of the differences
//! that this server sends and the secondary that takes them hold one rule.
//!
//! [`RootRecords`] is the copy of the root zone that a local root holds for the walk of the
//! resolver. It keeps the records that a signer makes and builds no zone, and its sources by
//! default are [`ROOT_SOURCES`].

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::ControlFlow;
use std::sync::Arc;

use dns_proto::transfer::Difference;
use dns_proto::{Class, Name, Record, RecordType, Serial, Ttl};

use crate::digest::wire_form;
use crate::master::not_record_data;
use crate::warning::{mixed_lifetimes, set_of};
use crate::{
    MAX_RECORDS, RecordKey, Zone, ZoneError, ZoneId, ZoneWarning, alias_target_faults,
    canonical_data, canonical_order, key_of, made_by_a_signer, record_key,
};

mod file;
mod over;
mod root;
mod set;
mod stamp;
mod timers;
mod tries;

pub use file::{COPY_FILE, CopyField, CopyHeader, CopyHeaderError, CopyMark, CopyReadError};
pub use over::{CopyOver, StoredOver};
pub use root::RootRecords;
pub use stamp::CopyStamp;
pub use timers::{CopyBounds, CopyBoundsError, CopyDeadline, CopyTimers};
pub use tries::{
    CopyLastTry, CopyOutcome, CopyState, CopyTransferKind, CopyTries, CopyTry, CopyVerification,
    RootFollowed, VerificationOutcome,
};

/// The servers that offer the root zone by AXFR to anybody (RFC 8806 Appendix A), one IPv4 and one
/// IPv6 address for each, in the order B, C, D, F, G and K root, then `xfr.cjr.dns.icann.org` and
/// `xfr.lax.dns.icann.org`. Written on 2026-11-30 from RFC 8806 Appendix B, which checked them in
/// March 2020, with B root at the addresses of the root hints of 2026-09-24, because it moved
/// after the RFC. Not yet checked by an AXFR of each address. The manual test of a live copy of
/// the root does that, and then writes its date here. A local root that names no `primaries`
/// takes these.
pub const ROOT_SOURCES: [SocketAddr; 16] = [
    v4(170, 247, 170, 2),
    v6([0x2801, 0x1b8, 0x10, 0, 0, 0, 0, 0xb]),
    v4(192, 33, 4, 12),
    v6([0x2001, 0x500, 0x2, 0, 0, 0, 0, 0xc]),
    v4(199, 7, 91, 13),
    v6([0x2001, 0x500, 0x2d, 0, 0, 0, 0, 0xd]),
    v4(192, 5, 5, 241),
    v6([0x2001, 0x500, 0x2f, 0, 0, 0, 0, 0xf]),
    v4(192, 112, 36, 4),
    v6([0x2001, 0x500, 0x12, 0, 0, 0, 0, 0xd0d]),
    v4(193, 0, 14, 129),
    v6([0x2001, 0x7fd, 0, 0, 0, 0, 0, 0x1]),
    v4(192, 0, 47, 132),
    v6([0x2620, 0, 0x2830, 0x202, 0, 0, 0, 0x132]),
    v4(192, 0, 32, 132),
    v6([0x2620, 0, 0x2d0, 0x202, 0, 0, 0, 0x132]),
];

/// The address `a.b.c.d` at port 53.
const fn v4(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), 53)
}

/// The IPv6 address of `segments` at port 53.
const fn v6(segments: [u16; 8]) -> SocketAddr {
    let [a, b, c, d, e, f, g, h] = segments;
    SocketAddr::new(IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h)), 53)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod property;

/// The rules that the compile of a zone holds its records to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rules {
    /// The rules of a zone file, which a person writes.
    File,
    /// The rules of a copy of a transfer, which its primary decides: a rule that only helps a
    /// person who writes a file warns rather than refuses.
    Copy,
}

/// The copy of a zone that a secondary holds: the records of a transfer, built by the rules of a
/// copy (the module documentation). [`Copy::zone`] is the zone that it answers from, each set at
/// the lowest lifetime of its records. [`Copy::received`] is each record as the primary sent it,
/// once by its identity, at its own lifetime. A difference of the primary applies to those, so
/// the copy goes on matching its primary, and the zone is built from them again.
///
/// The zone and the records sit each behind an `Arc`, so a clone of a copy shares both, and a set
/// of zones takes the zone itself ([`Copy::shared_zone`]): a secondary that serves its copy holds
/// its zone once. The zone carries the values that `config` sets from `zone.toml`
/// ([`Copy::with_values_of`]), which the set serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    zone: Arc<Zone>,
    received: Arc<Records>,
}

/// Whether the copy of a zone can hold the records that a signer makes. The zone decides it, so a
/// reader of a copy has no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signer {
    /// The rules of [`Copy::whole`] and of [`Copy::apply`].
    Refused,
    /// The rules of [`Copy::whole_signed`] and of [`Copy::apply_signed`].
    Taken,
}

/// Why a signed copy has no chain that its denials can come from: a kind of chain, and what is wrong
/// with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainFault {
    /// NSEC or NSEC3.
    pub rtype: RecordType,
    pub reason: ChainReason,
}

impl ChainFault {
    /// The most faults that a refusal keeps. A copy can name many NSEC3 chains.
    pub const KEPT: usize = 5;
}

impl core::fmt::Display for ChainFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.rtype, self.reason)
    }
}

/// What is wrong with a chain of a signed copy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainReason {
    #[error("this server does not support its hash algorithm, flags or count of iterations")]
    Unsupported,
    #[error("it uses opt-out")]
    OptOut,
    #[error("two of its names, or two chains, have one owner")]
    SharedOwner,
    #[error("it has fewer signed records than the zone has names")]
    TooFew,
    #[error("no signed record of {name} names the next name of the zone")]
    Gap { name: Name<'static> },
    #[error("it has no record for the wildcard {name}, which only names below it make")]
    EmptyWildcard { name: Name<'static> },
}

/// The words of the faults in [`CopyError::NoChain`].
fn faults_text(faults: &[ChainFault]) -> String {
    let faults: Vec<String> = faults.iter().map(ChainFault::to_string).collect();
    faults.join("; ")
}

/// Why [`Copy::whole`] or [`Copy::whole_signed`] refused the records of a transfer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CopyError {
    /// A record that a signer makes, the first in canonical order, in the copy of a catalog zone,
    /// which takes none.
    #[error(
        "zone {id}: the copy holds a {rtype} record at {name}, which a signer makes, and a catalog \
         zone takes no signed copy"
    )]
    Signed {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A record of another class than IN, the first in canonical order. A zone of this server
    /// holds class IN alone.
    #[error(
        "zone {id}: the copy holds a {rtype} record at {name} of the class {class}, and a zone \
         holds class IN alone"
    )]
    Class {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
        class: Class,
    },
    /// A record of a type that holds no data of a zone, the first in canonical order: 0, 65535,
    /// OPT, or a meta type of 128 to 255.
    #[error(
        "zone {id}: the copy holds a record of the type {rtype} at {name}, which holds no data of \
         a zone"
    )]
    NotData {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A record of NSEC3 or NSEC3PARAM in a copy of the root, the first in canonical order. The
    /// replies of a copy of the root prove a denial with NSEC alone, and the root is signed with
    /// NSEC today. The try of a local root names it with the reason `root_nsec3`.
    #[error(
        "zone {id}: the copy of the root holds a {rtype} record at {name}, and a copy of the root \
         proves a denial with NSEC alone"
    )]
    RootNsec3 {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A record that a signer makes, the first in canonical order, at a place where it proves
    /// nothing: outside the zone, or a DNSKEY or NSEC3PARAM record below the apex.
    #[error("zone {id}: the copy holds a {rtype} record at {name}, where no signer puts one")]
    OffApex {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A signed copy whose SOA record, or whose DS set at a delegation, has no signature that a
    /// validator can use.
    #[error("zone {id}: the {rtype} set at {name} of the signed copy has no usable signature")]
    Unsigned {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A signed copy with no whole chain. Each denial of a zone rests on one.
    #[error(
        "zone {id}: the signed copy has no whole chain of denial ({})",
        faults_text(.faults)
    )]
    NoChain {
        id: ZoneId,
        /// At most [`ChainFault::KEPT`], in the order of the tries.
        faults: Vec<ChainFault>,
    },
    /// A signed copy past [`Copy::MAX_SIGNED_OCTETS`].
    #[error("zone {id}: the signed copy has {octets} octets, and the limit is {limit}")]
    TooLarge {
        id: ZoneId,
        octets: usize,
        limit: usize,
    },
    /// A rule of a zone that decides what an answer holds, or a bound of a zone.
    #[error(transparent)]
    Zone(#[from] ZoneError),
}

/// Why [`Copy::apply`] refused the differences of an incremental transfer. `at` is the place of the
/// difference in the list.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CopyApplyError {
    /// The first difference starts at another serial than the copy.
    #[error("the first difference starts at the serial {starts}, and the copy is at {serial}")]
    Start { serial: Serial, starts: Serial },
    /// A difference that starts at another serial than the one before it ended at.
    #[error(
        "difference {at} starts at the serial {starts}, and the difference before it ended at \
         {ended}"
    )]
    Gap {
        at: usize,
        ended: Serial,
        starts: Serial,
    },
    /// A deletion, the older SOA record included, of a record that the copy does not hold.
    #[error("difference {at} deletes {record}, which the copy does not hold")]
    Missing {
        at: usize,
        record: Box<Record<'static>>,
    },
    /// An addition of a record that the copy holds, where the difference did not delete it first.
    #[error("difference {at} adds {record}, which the copy holds")]
    Present {
        at: usize,
        record: Box<Record<'static>>,
    },
    /// The records after the differences break a rule of a copy.
    #[error(transparent)]
    Refused(#[from] CopyError),
}

impl Copy {
    /// The most warnings that a copy keeps. A primary can send a zone with a warning on each of its
    /// records, so the copy keeps the first ones and counts the rest in one more warning,
    /// [`ZoneWarning::More`].
    pub const MAX_WARNINGS: usize = 100;

    /// The most octets of a signed copy in wire form. No whole transfer that the reader takes meets
    /// it: 64 MiB of messages, and at most 765 octets that name compression left out of each of
    /// [`MAX_RECORDS`] records. A row of incremental transfers can.
    pub const MAX_SIGNED_OCTETS: usize = 144 << 20;

    /// The most iterations of an NSEC3 chain that a copy proves with. A validator takes no more (RFC
    /// 9276 section 3.2), and each denial costs this server four hashes.
    pub const MAX_NSEC3_ITERATIONS: u16 = 150;

    /// The copy of the zone `id` at `apex` that `records` hold, its SOA record among them, in any
    /// order, by the rules of the module documentation. The zone holds each warning of step 5, up
    /// to [`Copy::MAX_WARNINGS`]. The steps take the records in canonical order, so each refusal
    /// and each warning is the same whatever the order of the transfer.
    pub fn whole(
        id: ZoneId,
        apex: Name<'static>,
        records: Vec<Record<'static>>,
    ) -> Result<Self, CopyError> {
        Self::whole_by(id, apex, records, Signer::Refused)
    }

    /// [`Copy::whole`], but it takes the copy of a zone that another server signs. Its zone answers
    /// with the signatures and the proofs of its primary, whose records it makes no change to. A copy
    /// with no record of a signer is the one that [`Copy::whole`] gives.
    ///
    /// A signed copy has at most [`MAX_RECORDS`] records with the ones of the
    /// signer. Its SOA record and each DS set of a delegation have a usable signature, and one NSEC or
    /// NSEC3 chain is whole for each name of the zone. No signature is checked here: a validator does
    /// that. Another set with no signature, and a bitmap that contradicts the zone, give a warning.
    pub fn whole_signed(
        id: ZoneId,
        apex: Name<'static>,
        records: Vec<Record<'static>>,
    ) -> Result<Self, CopyError> {
        Self::whole_by(id, apex, records, Signer::Taken)
    }

    fn whole_by(
        id: ZoneId,
        apex: Name<'static>,
        records: Vec<Record<'static>>,
        signer: Signer,
    ) -> Result<Self, CopyError> {
        foreign(&id, &records)?;
        let signed = records
            .iter()
            .filter(|record| made_by_a_signer(record.record_type()))
            .min_by(|one, other| canonical_order(one, other));
        if let (Signer::Refused, Some(record)) = (signer, signed) {
            return Err(CopyError::Signed {
                id,
                name: record.name.clone(),
                rtype: record.record_type(),
            });
        }
        let is_signed = signed.is_some();
        let received = received(records);
        if received.len() > MAX_RECORDS {
            return Err(CopyError::Zone(ZoneError::TooManyRecords {
                id,
                records: received.len(),
                limit: MAX_RECORDS,
            }));
        }
        // Before the records are copied for the zone, so a copy that is too large costs no more.
        if is_signed {
            let octets = received.values().map(Record::wire_len).sum();
            let limit = Self::MAX_SIGNED_OCTETS;
            if octets > limit {
                return Err(CopyError::TooLarge { id, octets, limit });
            }
        }
        let (made, source): (Vec<_>, Vec<_>) = lowered(received.values())
            .into_iter()
            .partition(|record| made_by_a_signer(record.record_type()));
        let source = in_canonical_order(source);
        let mut zone = Zone::compile_by(id, apex, source, Vec::new(), Rules::Copy)?;
        // The warnings of the signed form come first, so the bound of the warnings leaves none out.
        if !made.is_empty() {
            let (signed, warnings) = zone.with_copied(made)?;
            zone = signed;
            zone.warnings.splice(0..0, warnings);
        }
        let holding = |target: &Name<'_>| target.is_subdomain_of(&zone.apex).then_some(&zone);
        // The warning is about what a secondary of this server does with a ZONEMD that comes with
        // the copy, so a copy with no apex ZONEMD record has none. The digest leaves the ZONEMD
        // records of the apex and the signatures over them out (RFC 8976 section 3.3.1.1).
        let mixed = match zone.holds_apex_zonemd() {
            true => mixed_lifetimes(received.values()),
            false => Vec::new(),
        };
        let mut warnings: Vec<ZoneWarning> = mixed
            .into_iter()
            .filter(|(name, rtype, _)| *rtype != RecordType::ZONEMD || *name != zone.apex)
            .map(|(name, rtype, signatures)| ZoneWarning::MixedLifetimes {
                id: zone.id.clone(),
                name,
                rtype,
                signatures,
            })
            .collect();
        alias_target_faults(&zone, holding, |fault| {
            warnings.extend(ZoneWarning::of_copy(fault).ok());
            ControlFlow::Continue(())
        });
        zone.warnings.extend(warnings);
        if zone.warnings.len() > Self::MAX_WARNINGS {
            let count = zone.warnings.len() - Self::MAX_WARNINGS;
            zone.warnings.truncate(Self::MAX_WARNINGS);
            zone.warnings.push(ZoneWarning::More {
                id: zone.id.clone(),
                count,
            });
            zone.warnings.shrink_to_fit();
        }
        let serial = zone.soa.serial;
        Ok(Self {
            zone: Arc::new(zone),
            received: Arc::new(Records {
                held: received,
                serial,
            }),
        })
    }

    /// The copy after `differences`, the differences of an IXFR answer, applied in order (RFC
    /// 1995 section 4), strictly as a secondary must. The first difference starts at the serial of
    /// the copy, and each next one where the one before it ended. Each difference deletes its
    /// older SOA record and its deleted records, then adds its newer SOA record and its added
    /// records. Each deleted record is in the copy, and each added record is not, by its identity:
    /// the owner in any case, the type and the data in canonical form (RFC 4034 section 6.2). The
    /// lifetime is no part of a record, so a deletion takes a record at any lifetime, and a record
    /// in both lists of one difference is a change of its lifetime or of its case. The first fault
    /// ends the apply, and the copy stays as it was.
    ///
    /// The differences apply to the records as the primary sent them ([`Copy::received`]), each at
    /// its own lifetime, and not to the zone, whose sets hold the lowest lifetime. Then the records
    /// meet the rules of [`Copy::whole`], so a copy after an apply is the copy that a whole
    /// transfer of its records gives, and applying two runs one after the other gives the copy
    /// that the two give in one apply, where the copy after the first apply is not refused.
    pub fn apply<'d>(
        &self,
        differences: impl IntoIterator<Item = &'d Difference>,
    ) -> Result<Self, CopyApplyError> {
        self.apply_by(differences, Signer::Refused)
    }

    /// [`Copy::apply`], whose end meets the rules of [`Copy::whole_signed`]. The records between two
    /// differences meet none, so a primary can break its chain in one and close it in the next.
    pub fn apply_signed<'d>(
        &self,
        differences: impl IntoIterator<Item = &'d Difference>,
    ) -> Result<Self, CopyApplyError> {
        self.apply_by(differences, Signer::Taken)
    }

    fn apply_by<'d>(
        &self,
        differences: impl IntoIterator<Item = &'d Difference>,
        signer: Signer,
    ) -> Result<Self, CopyApplyError> {
        let mut records = Records::clone(&self.received);
        for (at, difference) in differences.into_iter().enumerate() {
            records.apply(at, difference)?;
        }
        Ok(Self::whole_by(
            self.zone.id.clone(),
            self.zone.apex.clone(),
            records.into_records(),
            signer,
        )?)
    }

    /// Each record of the copy as the primary sent it, once by its identity, at its own lifetime,
    /// in the order of the identities. The SOA record is among them.
    pub fn received(&self) -> impl Iterator<Item = &Record<'static>> {
        self.received.held.values()
    }

    /// The zone that the copy answers from.
    pub fn zone(&self) -> &Zone {
        &self.zone
    }

    /// The zone that the copy answers from, as a value of its own: moved out where nothing else
    /// holds it, and cloned where a set or another copy shares it.
    pub fn into_zone(self) -> Zone {
        Arc::unwrap_or_clone(self.zone)
    }
}

/// The records of a copy by their identity, each in the form in which it came, and the serial of
/// its SOA record: what the strict apply of differences works on. [`Copy::apply`] and the strict
/// apply of the tests share it, so both hold one rule. Two are equal where they hold the same
/// records in the same exact forms, the case of each name and the lifetime included.
#[derive(Debug, Clone)]
pub(crate) struct Records {
    held: BTreeMap<RecordKey, Record<'static>>,
    serial: Serial,
}

impl PartialEq for Records {
    fn eq(&self, other: &Self) -> bool {
        self.serial == other.serial
            && self.held.len() == other.held.len()
            && self
                .held
                .iter()
                .zip(&other.held)
                .all(|((key, one), (other_key, other))| {
                    key == other_key && wire_form(one) == wire_form(other)
                })
    }
}

impl Eq for Records {}

impl Records {
    /// The records that `zone` serves, its SOA record among them.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn of(zone: &Zone) -> Self {
        Self {
            held: zone
                .served_records()
                .map(|record| (record_key(record), record.clone()))
                .collect(),
            serial: zone.served_soa().serial,
        }
    }

    /// The record of `key`, in the form in which it came.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn get(&self, key: &RecordKey) -> Option<&Record<'static>> {
        self.held.get(key)
    }

    /// Each record, in the order of the identities.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Record<'static>> {
        self.held.values()
    }

    pub(crate) fn into_records(self) -> Vec<Record<'static>> {
        self.held.into_values().collect()
    }

    /// Apply `difference`, at the place `at` of its list, by the rules of [`Copy::apply`]. On a
    /// fault the records are left part way, and the caller drops them.
    pub(crate) fn apply(
        &mut self,
        at: usize,
        difference: &Difference,
    ) -> Result<(), CopyApplyError> {
        let starts = difference.older_serial();
        if starts != self.serial {
            return Err(match at {
                0 => CopyApplyError::Start {
                    serial: self.serial,
                    starts,
                },
                _ => CopyApplyError::Gap {
                    at,
                    ended: self.serial,
                    starts,
                },
            });
        }
        for record in std::iter::once(difference.older()).chain(difference.deleted()) {
            if self.held.remove(&record_key(record)).is_none() {
                return Err(CopyApplyError::Missing {
                    at,
                    record: Box::new(record.clone()),
                });
            }
        }
        for record in std::iter::once(difference.newer()).chain(difference.added()) {
            match self.held.entry(record_key(record)) {
                Entry::Vacant(place) => {
                    place.insert(record.clone());
                }
                Entry::Occupied(_) => {
                    return Err(CopyApplyError::Present {
                        at,
                        record: Box::new(record.clone()),
                    });
                }
            }
        }
        self.serial = difference.newer_serial();
        Ok(())
    }
}

/// Step 1 of a copy: the first record of `records` in canonical order of another class than IN,
/// or of a type that holds no data of a zone, refuses them.
fn foreign(id: &ZoneId, records: &[Record<'static>]) -> Result<(), CopyError> {
    let foreign = records
        .iter()
        .filter(|record| record.class != Class::IN || not_record_data(record.record_type()))
        .min_by(|one, other| canonical_order(one, other));
    let Some(record) = foreign else {
        return Ok(());
    };
    let (id, name, rtype) = (id.clone(), record.name.clone(), record.record_type());
    Err(match record.class == Class::IN {
        true => CopyError::NotData { id, name, rtype },
        false => CopyError::Class {
            id,
            name,
            rtype,
            class: record.class,
        },
    })
}

/// `records` in canonical order (RFC 4034 section 6.3): by owner, then type, then data.
fn in_canonical_order(records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    let mut keyed: Vec<(Vec<u8>, Record<'static>)> = records
        .into_iter()
        .map(|record| (canonical_data(&record.rdata), record))
        .collect();
    keyed.sort_by(|(one_data, one), (other_data, other)| {
        one.name
            .canonical_cmp(&other.name)
            .then_with(|| one.record_type().value().cmp(&other.record_type().value()))
            .then_with(|| one_data.cmp(other_data))
    });
    keyed.into_iter().map(|(_, record)| record).collect()
}

/// `records` once by their identity, each in the case and the place of its first copy, at the
/// lowest lifetime of its copies, as the reader of a transfer merges two copies of one record.
fn received(records: Vec<Record<'static>>) -> BTreeMap<RecordKey, Record<'static>> {
    let mut held: BTreeMap<RecordKey, Record<'static>> = BTreeMap::new();
    for record in records {
        match held.entry(record_key(&record)) {
            Entry::Vacant(place) => {
                place.insert(record);
            }
            Entry::Occupied(mut place) => {
                let kept = place.get_mut();
                kept.ttl = kept.ttl.min(record.ttl);
            }
        }
    }
    held
}

/// The key of the set of `record`: its owner, and its type by [`set_of`].
fn set_key(record: &Record<'static>) -> (Vec<u8>, RecordType, bool) {
    let (rtype, signatures) = set_of(record);
    (key_of(&record.name), rtype, signatures)
}

/// `records` with each set, one owner and one type, at the lowest lifetime of its records.
pub(crate) fn lowered<'r>(
    records: impl Iterator<Item = &'r Record<'static>> + Clone,
) -> Vec<Record<'static>> {
    let mut lowest: HashMap<(Vec<u8>, RecordType, bool), Ttl> = HashMap::new();
    for record in records.clone() {
        lowest
            .entry(set_key(record))
            .and_modify(|ttl| *ttl = (*ttl).min(record.ttl))
            .or_insert(record.ttl);
    }
    records
        .map(|record| {
            let mut record = record.clone();
            if let Some(ttl) = lowest.get(&set_key(&record)) {
                record.ttl = *ttl;
            }
            record
        })
        .collect()
}
