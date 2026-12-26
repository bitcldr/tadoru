//! A catalog zone: a zone that lists other zones, read by the rules of RFC 9432.
//!
//! [`Catalog::read`] takes the zone that a copy serves, after the rules of a copy passed. So every
//! rule of a zone already holds: one SOA, an NS set at the apex, class IN, and
//! the bounds of a zone. The reader adds the rules of a catalog zone, in this order, and gives the
//! first that breaks as a [`Broken`]:
//!
//! 0. A copy whose primary signs it is broken.
//! 1. The version (section 4.2.1). The TXT set at `version.$CATZ` holds exactly one record, whose
//!    data is exactly one character string, `2`. Every other value, `1` included, is broken.
//! 2. The member nodes (section 4.1). A member node is a name exactly one label below
//!    `zones.$CATZ` that holds a PTR set. A set of two or more records is broken. Then two nodes
//!    whose targets are one name, in any case, are broken.
//! 3. `coo` (section 4.3.1). A PTR set at `coo.<label>.zones.$CATZ` of two or more records is
//!    broken, and so is a `coo` that names the catalog zone itself. A `coo` below a name that is no
//!    member node is ignored.
//! 4. `group` (section 4.3.2). Each TXT record at `group.<label>.zones.$CATZ` whose data is one
//!    character string of 1 to 255 octets of printable ASCII is a value. Any other record there is
//!    a value that this server does not understand, and is ignored. A member keeps its first
//!    [`MAX_GROUPS`] values in canonical order.
//! 5. Everything else is ignored (section 3): `ext` and each name below it, a PTR set deeper than
//!    one label below `zones` that is no `coo`, a record of another type at a known name, and each
//!    other name.
//!
//! Each step takes the member nodes in the canonical order of their labels, so a catalog zone that
//! breaks two rules gives the same reason whatever the order of its transfer. The reader keeps the
//! target of each member whatever name it is. Whether this server takes a member is for the caller
//! to decide, so one member that it refuses does not stop the rest.
//!
//! [`build`] is the other side: the catalog zone that this server makes from the zones that name
//! it, each member node at the label of [`label_of`]. A build reads back through [`Catalog::read`]
//! with the same members, labels, groups and `coo`.
//!
//! The word "catalog" names other things of this server too, such as the catalog of known lists.
//! Here it is always a catalog zone.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use dns_proto::{Name, RData, Record, RecordType, Serial};

use crate::{Zone, canonical_data};

mod build;
mod digest;
mod plan;
mod report;

pub use build::{BuildError, Epoch, Listing, Salted, Timers, build, build_salted, label_of};
pub use digest::{Changed, Listed, MembersDigest, PlanDigest, member_id};
pub use plan::{
    Arrived, Bound, Budget, CatalogPlan, Held, HoldReason, InForce, Inputs, MemberChange, Moving,
    NEW_APEXES, NewMember, Other, Over, Planned, Profile, Reason, Refused, Role, Scope, Standing,
    WITNESS_RESERVE,
};
pub use report::{
    CatalogReport, CatalogReports, CatalogState, LastSync, REFUSED_REPORT, SyncOutcome,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod property;

/// The `group` values of one member of a catalog zone that the reader keeps. A profile of a
/// consumer matches one value, and RFC 9432 section 4.3.2 lets a consumer process some of them.
pub const MAX_GROUPS: usize = 8;

/// The longest version value that a [`Broken::Version`] shows, in characters of its text form. A
/// TXT record holds up to 65,535 octets, and the reason goes into a log line and an answer of the
/// API.
const SHOWN: usize = 64;

/// The labels that RFC 9432 gives a meaning, in a catalog zone.
const VERSION: &[u8] = b"version";
const ZONES: &[u8] = b"zones";
const COO: &[u8] = b"coo";
const GROUP: &[u8] = b"group";

/// A catalog zone, read by the rules of RFC 9432 (the module documentation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    apex: Name<'static>,
    serial: Serial,
    /// In the canonical order of their labels, each label once.
    members: Vec<Member>,
}

/// One member zone of a catalog zone: its member node and its properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The label below `zones`, in lower case.
    label: Label,
    /// The target of the PTR record of the member node, in the case of the copy that holds it.
    zone: Name<'static>,
    /// The `coo` target, where the member leaves for another catalog zone.
    coo: Option<Name<'static>>,
    /// The `group` values that this server understands, in canonical order, at most
    /// [`MAX_GROUPS`].
    groups: Vec<GroupValue>,
}

/// The label of a member node of a catalog zone: one label of a name, 1 to 63 octets, in ASCII lower
/// case. A name means the same in any case, so two forms of one label are one label.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(Vec<u8>);

/// One `group` value of a member of a catalog zone that this server understands: 1 to 255 octets
/// of printable ASCII, 0x20 to 0x7E, the whole data of one TXT record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GroupValue(String);

/// Why a zone is not a catalog zone that this server processes. RFC 9432 calls such a zone broken
/// (section 5.1): the consumer keeps every member that it made before, and tells the operator why.
/// Each variant names the place by the apex of the catalog zone and the labels below it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Broken {
    /// The copy of a catalog zone that its producer signs, which no transfer and no start takes. A
    /// secondary with such a copy that turned into a catalog zone has one.
    #[error("the copy of the catalog zone {apex} has signatures, and a catalog zone takes none")]
    Signed { apex: Name<'static> },
    #[error(
        "the catalog has no TXT record at {}, and it must have one",
        below(&[VERSION], .apex)
    )]
    NoVersion { apex: Name<'static> },
    #[error(
        "the catalog has {count} TXT records at {}, and it must have one",
        below(&[VERSION], .apex)
    )]
    Versions { apex: Name<'static>, count: usize },
    /// `value` is the text form of the data, cut at 64 characters.
    #[error(
        "the catalog has the version {value} at {}, and this server reads the version \"2\" alone",
        below(&[VERSION], .apex)
    )]
    Version { apex: Name<'static>, value: String },
    #[error(
        "the catalog has {count} PTR records at {}, and a member node has one",
        below(&[.label.as_bytes(), ZONES], .apex)
    )]
    Targets {
        apex: Name<'static>,
        label: Label,
        count: usize,
    },
    /// `first` comes before `second` in canonical order, and `zone` is the target of `second`.
    #[error(
        "the catalog lists {zone} at {} and at {}, and it lists a zone once",
        below(&[.first.as_bytes(), ZONES], .apex),
        below(&[.second.as_bytes(), ZONES], .apex)
    )]
    SameZone {
        apex: Name<'static>,
        zone: Name<'static>,
        first: Label,
        second: Label,
    },
    #[error(
        "the catalog has {count} PTR records at {}, and a coo property has one",
        below(&[COO, .label.as_bytes(), ZONES], .apex)
    )]
    Owners {
        apex: Name<'static>,
        label: Label,
        count: usize,
    },
    #[error(
        "the coo property at {} names the catalog itself, and it must name another catalog",
        below(&[COO, .label.as_bytes(), ZONES], .apex)
    )]
    OwnSelf { apex: Name<'static>, label: Label },
    /// A secondary copy past [`CATALOG_RECORDS`], which no sync plans, however it came: a
    /// transfer, the copy of a disk, or a zone that turned into a catalog zone.
    #[error(
        "the catalog holds {records} records, and a catalog zone holds at most {}",
        CATALOG_RECORDS
    )]
    Records { apex: Name<'static>, records: usize },
}

/// The records of a copy of a secondary catalog zone: 200 members with a PTR, a `coo` and 8 groups
/// each is 2,000, and the rest leaves room for `ext`.
pub const CATALOG_RECORDS: usize = 20_000;

/// The records of one member node and of its properties, as the walk of the zone finds them.
#[derive(Default)]
struct Node<'z> {
    targets: &'z [Record<'static>],
    owners: &'z [Record<'static>],
    groups: &'z [Record<'static>],
}

/// Which set of a [`Node`] a name holds.
enum Set {
    Targets,
    Owners,
    Groups,
}

/// Where a name of a catalog zone sits, by its labels below the apex.
enum Place<'n> {
    Version,
    Node(&'n [u8]),
    Coo(&'n [u8]),
    Group(&'n [u8]),
    Other,
}

impl Catalog {
    /// The catalog that `zone` holds, or the first reason that it is broken, by the rules and in the
    /// order of the module documentation.
    pub fn read(zone: &Zone) -> Result<Catalog, Broken> {
        let apex = &zone.apex;
        if zone.is_signed_copy() {
            return Err(Broken::Signed { apex: apex.clone() });
        }
        let depth = apex.label_count();
        let mut versions: &[Record<'static>] = &[];
        let mut nodes: BTreeMap<Label, Node<'_>> = BTreeMap::new();
        // A PTR or a TXT record is never at a cut, nor glue, so the names of the zone hold every
        // record that the rules read.
        for held in zone.names.values() {
            if !held.name.is_subdomain_of(apex) {
                continue;
            }
            let labels: Vec<&[u8]> = held.name.labels().collect();
            let Some(relative) = labels.len().checked_sub(depth) else {
                continue;
            };
            let (label, set) = match place(labels.get(..relative).unwrap_or_default()) {
                Place::Version => {
                    versions = held.of(RecordType::TXT);
                    continue;
                }
                Place::Node(label) => (label, Set::Targets),
                Place::Coo(label) => (label, Set::Owners),
                Place::Group(label) => (label, Set::Groups),
                Place::Other => continue,
            };
            let node = nodes.entry(Label::of(label)).or_default();
            match set {
                Set::Targets => node.targets = held.of(RecordType::PTR),
                Set::Owners => node.owners = held.of(RecordType::PTR),
                Set::Groups => node.groups = held.of(RecordType::TXT),
            }
        }
        version(apex, versions)?;
        // A name below `zones` with a property and no PTR set is no member node.
        nodes.retain(|_, node| !node.targets.is_empty());
        let mut members = Vec::with_capacity(nodes.len());
        for (label, node) in &nodes {
            if node.targets.len() > 1 {
                return Err(Broken::Targets {
                    apex: apex.clone(),
                    label: label.clone(),
                    count: node.targets.len(),
                });
            }
        }
        let mut seen: HashMap<&Name<'static>, &Label> = HashMap::with_capacity(nodes.len());
        for (label, node) in &nodes {
            let Some(target) = node.targets.first().and_then(pointed) else {
                continue;
            };
            if let Some(first) = seen.insert(target, label) {
                return Err(Broken::SameZone {
                    apex: apex.clone(),
                    zone: target.clone(),
                    first: first.clone(),
                    second: label.clone(),
                });
            }
        }
        for (label, node) in nodes {
            let Some(zone) = node.targets.first().and_then(pointed) else {
                continue;
            };
            let coo = match node.owners {
                [] => None,
                [owner] => pointed(owner),
                more => {
                    return Err(Broken::Owners {
                        apex: apex.clone(),
                        label,
                        count: more.len(),
                    });
                }
            };
            if coo.is_some_and(|coo| coo == apex) {
                return Err(Broken::OwnSelf {
                    apex: apex.clone(),
                    label,
                });
            }
            members.push(Member {
                label,
                zone: zone.clone(),
                coo: coo.cloned(),
                groups: groups(node.groups),
            });
        }
        Ok(Catalog {
            apex: apex.clone(),
            serial: zone.soa.serial,
            members,
        })
    }

    /// The apex of the catalog zone, `$CATZ`.
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// The serial of the SOA record of the catalog zone that was read.
    pub fn serial(&self) -> Serial {
        self.serial
    }

    /// The members, in the canonical order of their labels.
    pub fn members(&self) -> &[Member] {
        &self.members
    }
}

impl Member {
    pub fn label(&self) -> &Label {
        &self.label
    }

    /// The name of the member zone, as the PTR record of its member node writes it. A copy keeps
    /// the first form of a record that a transfer sends in two cases, so the case can differ from
    /// one transfer to the next: a caller compares the name in any case, as `==` on a name does,
    /// and never by its octets. The same holds for [`Member::coo`] and the zone of
    /// [`Broken::SameZone`].
    pub fn zone(&self) -> &Name<'static> {
        &self.zone
    }

    /// The catalog zone that the member leaves for, where its `coo` names one.
    pub fn coo(&self) -> Option<&Name<'static>> {
        self.coo.as_ref()
    }

    pub fn groups(&self) -> &[GroupValue] {
        &self.groups
    }
}

impl Label {
    /// The most octets of a label of a name (RFC 1035 section 2.3.4).
    pub const MAX: usize = 63;

    /// The label in lower case. A label of a name holds 1 to 63 octets, so this one does too.
    fn of(label: &[u8]) -> Self {
        Self(label.to_ascii_lowercase())
    }

    /// The label of the octets `label`, in lower case, where it is one label of a name: 1 to 63
    /// octets. `None` for any other length. A label read from `zone.toml` takes this.
    pub fn new(label: &[u8]) -> Option<Self> {
        (1..=Self::MAX)
            .contains(&label.len())
            .then(|| Self::of(label))
    }

    /// The octets of the label, in lower case.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The label as a name writes it, with the escapes of a master file.
impl fmt::Display for Label {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        Name::fmt_label(out, &self.0)
    }
}

impl GroupValue {
    /// `value` where it is a `group` value that this server understands: 1 to 255 octets of
    /// printable ASCII, 0x20 to 0x7E. `None` for any other octets.
    pub fn new(value: &[u8]) -> Option<Self> {
        let printable = value.iter().all(|byte| (0x20..=0x7E).contains(byte));
        if value.is_empty() || value.len() > RData::MAX_STRING || !printable {
            return None;
        }
        String::from_utf8(value.to_vec()).ok().map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GroupValue {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

/// Where the name of `relative`, its labels below the apex with the outermost first, sits in a
/// catalog zone. A known label matches in any case.
fn place<'n>(relative: &[&'n [u8]]) -> Place<'n> {
    let is = |label: &[u8], word: &[u8]| label.eq_ignore_ascii_case(word);
    match relative {
        [version] if is(version, VERSION) => Place::Version,
        [label, zones] if is(zones, ZONES) => Place::Node(label),
        [property, label, zones] if is(zones, ZONES) && is(property, COO) => Place::Coo(label),
        [property, label, zones] if is(zones, ZONES) && is(property, GROUP) => Place::Group(label),
        _ => Place::Other,
    }
}

/// Step 1: the TXT set at `version.$CATZ` holds one record, whose data is the one string `2`.
fn version(apex: &Name<'static>, versions: &[Record<'static>]) -> Result<(), Broken> {
    let apex = apex.clone();
    match versions {
        [] => Err(Broken::NoVersion { apex }),
        [record] => match &record.rdata {
            RData::Txt(text) if text.as_bytes() == b"\x012" => Ok(()),
            other => Err(Broken::Version {
                apex,
                value: shown(other),
            }),
        },
        more => Err(Broken::Versions {
            apex,
            count: more.len(),
        }),
    }
}

/// The text form of `rdata`, the TXT data at `version`, with `...` where it passes [`SHOWN`]
/// characters. The form is that of a master file: each string in quotes, a space between two, and
/// `\DDD` for an octet outside printable ASCII. It is written piece by piece, so the cut never
/// splits an escape, and a value of 65,535 octets writes at most [`SHOWN`] characters.
fn shown(rdata: &RData<'_>) -> String {
    let RData::Txt(text) = rdata else {
        // A record of type TXT always holds TXT data.
        return String::from("...");
    };
    let mut out = String::new();
    let mut piece = String::new();
    for (at, string) in text.strings().enumerate() {
        let opening = if at == 0 { "\"" } else { " \"" };
        let pieces = std::iter::once(Piece::Text(opening))
            .chain(string.iter().map(|&byte| Piece::Octet(byte)))
            .chain(std::iter::once(Piece::Text("\"")));
        for next in pieces {
            piece.clear();
            match next {
                Piece::Text(text) => piece.push_str(text),
                Piece::Octet(b'"') => piece.push_str("\\\""),
                Piece::Octet(b'\\') => piece.push_str("\\\\"),
                Piece::Octet(byte @ 0x20..=0x7E) => piece.push(char::from(byte)),
                Piece::Octet(byte) => piece.push_str(&format!("\\{byte:03}")),
            }
            if out.len() + piece.len() > SHOWN {
                out.push_str("...");
                return out;
            }
            out.push_str(&piece);
        }
    }
    out
}

/// One piece of the text form of TXT data that [`shown`] writes whole or not at all.
enum Piece {
    Text(&'static str),
    Octet(u8),
}

/// The target of a PTR record. A record of type PTR always holds one name.
fn pointed<'r>(record: &'r Record<'static>) -> Option<&'r Name<'static>> {
    match &record.rdata {
        RData::Ptr(name) => Some(name),
        _ => None,
    }
}

/// Step 4: the values of `records`, the TXT set at `group.<label>`, that this server understands,
/// the first [`MAX_GROUPS`] in canonical order. A record holds each value once, as a set holds
/// each record once.
fn groups(records: &[Record<'static>]) -> Vec<GroupValue> {
    let mut sorted: Vec<(Vec<u8>, &Record<'static>)> = records
        .iter()
        .map(|record| (canonical_data(&record.rdata), record))
        .collect();
    sorted.sort_unstable_by(|one, other| one.0.cmp(&other.0));
    sorted
        .into_iter()
        .filter_map(|(_, record)| match &record.rdata {
            RData::Txt(text) => match text.strings().collect::<Vec<_>>().as_slice() {
                [value] => GroupValue::new(value),
                _ => None,
            },
            _ => None,
        })
        .take(MAX_GROUPS)
        .collect()
}

/// The text of the name of `labels`, the outermost first, below `apex`.
fn below(labels: &[&[u8]], apex: &Name<'_>) -> String {
    let mut text = String::new();
    for label in labels {
        // A write to a `String` does not fail.
        let _ = Name::fmt_label(&mut text, label);
        text.push('.');
    }
    if !apex.is_root() {
        text.push_str(&apex.to_string());
    }
    text
}
