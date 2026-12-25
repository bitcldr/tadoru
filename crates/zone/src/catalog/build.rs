//! The catalog zone that this server builds from the zones that name it (RFC 9432).
//!
//! [`build`] makes the whole zone in memory, each record at lifetime 0, as in the example of the
//! RFC:
//!
//! - an SOA that names `invalid.` as its server and its mailbox, with the refresh and the retry of
//!   [`Timers`], an expire of the larger of 28 days and the refresh plus the retry, and a minimum
//!   of 0. So a consumer keeps the catalog zone through a long outage of this server, and the
//!   expire is never below the refresh plus the retry;
//! - an NS set of the one name `invalid.` (section 4), and the TXT record `"2"` at `version`;
//! - for each member, a PTR at its label below `zones`, a TXT at `group` for each of its groups,
//!   and a PTR at `coo` where it leaves for another catalog zone.
//!
//! [`label_of`] gives the label of a member node: the first 40 bits of a BLAKE3 hash of a fixed
//! context, the name of the member in lower case wire form, its [`Epoch`] as two octets, and a
//! salt of one octet, written as 8 characters of the base32 alphabet of RFC 4648 section 6 in lower
//! case. The label depends on the name and the epoch alone, but for the salt of a meeting, so a
//! member keeps it after a restart, a restore and a move to another catalog zone of this server,
//! and a new epoch is the reset of a member at every consumer (RFC 9432 sections 5.4 and 5.6). The
//! salt is 0 unless two labels of one catalog zone meet. Then the member whose name comes later in
//! canonical order takes the salt 1, then 2, until its label differs from the label of every
//! member before it. The salt never touches the epoch, so an epoch of 65,535 builds too.

use std::collections::HashMap;

use dns_proto::{Class, Name, RData, Record, Serial, Soa, Ttl, TxtData};

use super::{COO, GROUP, GroupValue, Label, MAX_GROUPS, VERSION, ZONES};
use crate::{MAX_ZONES, Overrides, Zone, ZoneError, ZoneId, canonical_order};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod property;

/// The context of the hash of a label. A new context gives every member a new label, which resets
/// every member at every consumer, so it never changes.
const CONTEXT: &str = "tadoru 2026-11-30 catalog zone member label version 1";

/// The least expire of the SOA of a catalog zone: 28 days, in seconds.
const LEAST_EXPIRE: u32 = 2_419_200;

/// The characters of a label: 40 bits, 5 to a character.
const LABEL_CHARACTERS: usize = 8;

/// The alphabet of base32 of RFC 4648 section 6, in lower case.
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// The octets that the deepest owner of a catalog zone, `group.<label>.zones.$CATZ`, adds to its
/// apex: three labels, each with its length octet.
const DEEPEST: usize = 3 + GROUP.len() + LABEL_CHARACTERS + ZONES.len();

/// The most octets of a name (RFC 1035 section 2.3.4).
const MAX_NAME: usize = 255;

/// The epoch of a member of a catalog zone of this server, `catalog_epoch` of its `zone.toml`. The
/// label of the member takes it, so a new epoch gives the member a new label, and each consumer
/// removes the member with its state and adds it again (RFC 9432 sections 5.4 and 5.6). 0 by
/// default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Epoch(u16);

/// The refresh and the retry of the SOA of a catalog zone of this server, in seconds:
/// `zones.refresh` and `zones.retry` of `server.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timers {
    refresh: u32,
    retry: u32,
}

/// One zone that a catalog zone of this server lists, as [`build`] takes it: its name, its epoch,
/// its `group` values and the catalog zone that it leaves for, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    zone: Name<'static>,
    epoch: Epoch,
    groups: Vec<GroupValue>,
    coo: Option<Name<'static>>,
}

/// A member to which a build of a catalog zone gave a salt above 0: its label at each lesser salt
/// met the label of a member before it in canonical order. The operator learns of it, because a new
/// member that comes before it can move its label, and each consumer then resets it (RFC 9432
/// section 5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Salted {
    zone: Name<'static>,
    salt: u8,
    meets: Name<'static>,
}

impl Salted {
    /// The member, in lower case.
    pub fn zone(&self) -> &Name<'static> {
        &self.zone
    }

    /// The salt that gave it a label of its own.
    pub fn salt(&self) -> u8 {
        self.salt
    }

    /// The member before it whose label meets its label at the salt 0, in lower case.
    pub fn meets(&self) -> &Name<'static> {
        &self.meets
    }
}

/// Why [`build`] makes no catalog zone of the members that it takes. The checks of a revision
/// refuse each case but [`BuildError::Labels`] first, with the place of the key, so for those
/// cases this is the last guard. `Labels` has no check in front of it: a revision whose build
/// gives it is refused with these words. The build never writes a catalog zone that a consumer
/// reads as broken. Each name in it is in lower case, as the build writes it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    #[error(
        "the catalog name {apex} is too long: the name of a group property below it passes 255 octets"
    )]
    Apex { apex: Name<'static> },
    #[error("the catalog {apex} lists {count} zones, and it lists at most {MAX_ZONES}")]
    Members { apex: Name<'static>, count: usize },
    #[error("the catalog {apex} lists {zone} twice, and it lists a zone once")]
    SameZone {
        apex: Name<'static>,
        zone: Name<'static>,
    },
    #[error("the catalog {apex} cannot list {zone}, which is at or below its own name")]
    Inside {
        apex: Name<'static>,
        zone: Name<'static>,
    },
    #[error(
        "the coo property of {zone} in the catalog {apex} names the catalog itself, and it must name another catalog"
    )]
    OwnSelf {
        apex: Name<'static>,
        zone: Name<'static>,
    },
    #[error(
        "{zone} has {count} groups in the catalog {apex}, and a member has at most {MAX_GROUPS}"
    )]
    Groups {
        apex: Name<'static>,
        zone: Name<'static>,
        count: usize,
    },
    #[error("no salt gives {zone} a label of its own in the catalog {apex}")]
    Labels {
        apex: Name<'static>,
        zone: Name<'static>,
    },
    /// The rules of a zone refuse the records. A wildcard apex, such as `*.invalid`, is one such
    /// case: its NS set is a cut at a wildcard (`ZoneError::WildcardCut`). The checks of a revision
    /// refuse such a name for a catalog zone first.
    #[error(transparent)]
    Zone(#[from] ZoneError),
}

impl Epoch {
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u16 {
        self.0
    }
}

impl Timers {
    pub const fn new(refresh: u32, retry: u32) -> Self {
        Self { refresh, retry }
    }

    pub const fn refresh(self) -> u32 {
        self.refresh
    }

    pub const fn retry(self) -> u32 {
        self.retry
    }

    /// The expire of the SOA: the larger of 28 days and the refresh plus the retry. Each of the two
    /// is a `u32`, so the sum saturates rather than wraps.
    pub const fn expire(self) -> u32 {
        let sum = self.refresh.saturating_add(self.retry);
        if sum > LEAST_EXPIRE {
            sum
        } else {
            LEAST_EXPIRE
        }
    }
}

impl Listing {
    /// The member `zone` at `epoch`, with no group and no `coo`.
    pub fn new(zone: Name<'static>, epoch: Epoch) -> Self {
        Self {
            zone,
            epoch,
            groups: Vec::new(),
            coo: None,
        }
    }

    /// The listing with `groups` as its `group` values. A value given twice is one value, as a
    /// TXT set holds each record once.
    pub fn with_groups(self, groups: Vec<GroupValue>) -> Self {
        Self { groups, ..self }
    }

    /// The listing that leaves for the catalog zone `coo`, or stays where `coo` is `None`.
    pub fn with_coo(self, coo: Option<Name<'static>>) -> Self {
        Self { coo, ..self }
    }

    pub fn zone(&self) -> &Name<'static> {
        &self.zone
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub fn groups(&self) -> &[GroupValue] {
        &self.groups
    }

    pub fn coo(&self) -> Option<&Name<'static>> {
        self.coo.as_ref()
    }
}

/// The label of the member `zone` at `epoch` with `salt`, by the rule of the module documentation.
/// The case of `zone` changes nothing.
pub fn label_of(zone: &Name<'_>, epoch: Epoch, salt: u8) -> Label {
    let mut wire = Vec::with_capacity(zone.wire_len());
    zone.write_canonical(&mut wire);
    let mut hasher = blake3::Hasher::new_derive_key(CONTEXT);
    hasher.update(&wire);
    hasher.update(&epoch.0.to_be_bytes());
    hasher.update(&[salt]);
    Label(base32_of(hasher.finalize().as_bytes()))
}

/// The first 40 bits of `hash` as 8 characters of the base32 alphabet of RFC 4648 section 6, in
/// lower case: the hash part of a label, and of the id of a member of a secondary catalog zone.
pub(super) fn base32_of(hash: &[u8]) -> Vec<u8> {
    let mut bits = [0u8; 8];
    // The first 40 bits, as the low 40 bits of a number in network order.
    if let (Some(to), Some(from)) = (bits.get_mut(3..), hash.get(..5)) {
        to.copy_from_slice(from);
    }
    let bits = u64::from_be_bytes(bits);
    (0..LABEL_CHARACTERS)
        .rev()
        .map(|at| {
            let index = usize::try_from((bits >> (at * 5)) & 0x1F).unwrap_or_default();
            BASE32.get(index).copied().unwrap_or(b'a')
        })
        .collect()
}

/// The catalog zone `id` at `apex` that lists `members`, in any order, at `serial`, with the SOA of
/// `timers`, by the rules of the module documentation. The same set of members in any order gives
/// the same zone. The apex, the name of each member and of each `coo` are written in lower case,
/// so a change of the case of a name in `zone.toml` changes no record and no digest.
pub fn build(
    id: ZoneId,
    apex: Name<'static>,
    members: &[Listing],
    serial: Serial,
    timers: Timers,
) -> Result<Zone, BuildError> {
    build_salted(id, apex, members, serial, timers).map(|(zone, _)| zone)
}

/// [`build`], with each member that took a salt above 0, in the canonical order of the names.
pub fn build_salted(
    id: ZoneId,
    apex: Name<'static>,
    members: &[Listing],
    serial: Serial,
    timers: Timers,
) -> Result<(Zone, Vec<Salted>), BuildError> {
    build_by(id, apex, members, serial, timers, label_of)
}

/// [`build_salted`] with the labels of `label`, so a test can make two labels meet.
fn build_by(
    id: ZoneId,
    apex: Name<'static>,
    members: &[Listing],
    serial: Serial,
    timers: Timers,
    label: impl Fn(&Name<'_>, Epoch, u8) -> Label,
) -> Result<(Zone, Vec<Salted>), BuildError> {
    let apex = lowered(&apex);
    if apex.wire_len() + DEEPEST > MAX_NAME {
        return Err(BuildError::Apex { apex });
    }
    if members.len() > MAX_ZONES {
        return Err(BuildError::Members {
            apex,
            count: members.len(),
        });
    }
    let mut sorted: Vec<&Listing> = members.iter().collect();
    sorted.sort_by(|one, other| one.zone.canonical_cmp(&other.zone));
    for pair in sorted.windows(2) {
        if let [one, other] = pair
            && one.zone == other.zone
        {
            return Err(BuildError::SameZone {
                apex,
                zone: lowered(&other.zone),
            });
        }
    }
    let invalid = Name::from_text("invalid.").unwrap_or_else(Name::root);
    let mut records = vec![
        record(
            apex.clone(),
            RData::Soa(Soa {
                mname: invalid.clone(),
                rname: invalid.clone(),
                serial,
                refresh: timers.refresh,
                retry: timers.retry,
                expire: timers.expire(),
                minimum: 0,
            }),
        ),
        record(apex.clone(), RData::Ns(invalid)),
    ];
    let version = owner(&[VERSION], &apex)?;
    records.extend(text(b"2").map(|data| record(version, data)));
    // Each label taken, with the member that took it.
    let mut taken: HashMap<Label, Name<'static>> = HashMap::with_capacity(sorted.len());
    let mut salted = Vec::new();
    for member in sorted {
        let zone = lowered(&member.zone);
        if zone.is_subdomain_of(&apex) {
            return Err(BuildError::Inside { apex, zone });
        }
        let coo = member.coo.as_ref().map(lowered);
        if coo.as_ref().is_some_and(|coo| *coo == apex) {
            return Err(BuildError::OwnSelf { apex, zone });
        }
        let mut values: Vec<&GroupValue> = member.groups.iter().collect();
        // The canonical order of TXT data: the length octet first, then the octets.
        values.sort_by(|one, other| {
            let (one, other) = (one.as_str(), other.as_str());
            one.len().cmp(&other.len()).then_with(|| one.cmp(other))
        });
        values.dedup();
        if values.len() > MAX_GROUPS {
            return Err(BuildError::Groups {
                apex,
                zone,
                count: values.len(),
            });
        }
        let Some((salt, node)) = (0..=u8::MAX)
            .map(|salt| (salt, label(&zone, member.epoch, salt)))
            .find(|(_, node)| !taken.contains_key(node))
        else {
            return Err(BuildError::Labels { apex, zone });
        };
        if salt > 0
            && let Some(meets) = taken.get(&label(&zone, member.epoch, 0))
        {
            salted.push(Salted {
                zone: zone.clone(),
                salt,
                meets: meets.clone(),
            });
        }
        if let Some(coo) = coo {
            let at = owner(&[COO, node.as_bytes(), ZONES], &apex)?;
            records.push(record(at, RData::Ptr(coo)));
        }
        let at = owner(&[GROUP, node.as_bytes(), ZONES], &apex)?;
        // A value of a group holds 1 to 255 octets, so each gives one TXT record.
        records.extend(
            values
                .into_iter()
                .filter_map(|value| text(value.as_str().as_bytes()))
                .map(|data| record(at.clone(), data)),
        );
        records.push(record(
            owner(&[node.as_bytes(), ZONES], &apex)?,
            RData::Ptr(zone.clone()),
        ));
        taken.insert(node, zone);
    }
    records.sort_by(canonical_order);
    let zone = Zone::compile(id, apex, records, Vec::new())?;
    Ok((
        zone.with_overrides(Overrides::default().of_catalog()),
        salted,
    ))
}

/// A record of a catalog zone: class IN, lifetime 0.
fn record(name: Name<'static>, rdata: RData<'static>) -> Record<'static> {
    Record {
        name,
        class: Class::IN,
        ttl: Ttl::ZERO,
        rdata,
    }
}

/// TXT data of the one string `value`, or `None` past 255 octets.
fn text(value: &[u8]) -> Option<RData<'static>> {
    let length = u8::try_from(value.len()).ok()?;
    let bytes = [&[length][..], value].concat();
    Some(RData::Txt(TxtData::new(&bytes)?.into_owned()))
}

/// `name` in lower case. A name in lower case is a name, so the parse of its octets holds.
fn lowered(name: &Name<'_>) -> Name<'static> {
    let mut wire = Vec::with_capacity(name.wire_len());
    name.write_canonical(&mut wire);
    Name::parse(&wire, 0).map_or_else(|_| name.clone().into_owned(), |(name, _)| name.into_owned())
}

/// The name of `labels`, the outermost first, below `apex`. The check of [`DEEPEST`] holds every
/// name of a catalog zone inside 255 octets, so the parse holds.
fn owner(labels: &[&[u8]], apex: &Name<'static>) -> Result<Name<'static>, BuildError> {
    let mut wire = Vec::with_capacity(MAX_NAME);
    for label in labels {
        wire.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
        wire.extend_from_slice(label);
    }
    wire.extend_from_slice(apex.wire());
    match Name::parse(&wire, 0) {
        Ok((name, _)) => Ok(name.into_owned()),
        Err(_) => Err(BuildError::Apex { apex: apex.clone() }),
    }
}
