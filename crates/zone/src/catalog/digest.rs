//! The id of a member of a secondary catalog zone, and the two digests of its sync: the members of
//! a catalog zone in force, and the plan that a release names.
//!
//! [`member_id`] makes the id of the directory of a member from its name and its label alone, so
//! no record of a catalog chooses a path, two spellings of one name give one id, and a new label
//! gives a new id, but where two labels meet on one id of 40 bits: the plan then makes a reset at
//! that id. The id is three parts: the labels of the name in lower case joined by `-`, each
//! octet outside `a-z`, `0-9` and `-` written as `-`, cut to 30 bytes; one `-`; and the first 40
//! bits of a BLAKE3 hash in its mode with a context, as 8 characters of base32. The hash takes the
//! length of the label as one octet, the label in lower case, and the name in lower case wire form,
//! so two pairs of a label and a name never give the same octets. That is at most 39 bytes, inside
//! [`ZoneId::MAX`].
//!
//! [`MembersDigest`] and [`PlanDigest`] are BLAKE3 hashes of 32 octets in its mode with a context.
//! Each item goes in the order of its id, and each field with its length, so the order of the
//! records of a copy and the case of its names change neither.

use std::fmt;

use dns_proto::Name;

use super::build::base32_of;
use super::{GroupValue, Label};
use crate::ZoneId;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The context of the hash of the id of a member. A new context gives every member a new id,
/// which deletes every member with its copy and makes it again, so it never changes.
const ID_CONTEXT: &str = "tadoru 2026-12-10 catalog zone member id version 1";

/// The context of [`MembersDigest`].
const MEMBERS_CONTEXT: &str = "tadoru 2026-12-10 catalog zone members version 1";

/// The context of [`PlanDigest`].
const PLAN_CONTEXT: &str = "tadoru 2026-12-10 catalog zone plan version 1";

/// The most bytes of the part of the id that the name gives.
const NAME_PART: usize = 30;

/// The id of the member `zone` at `label` of a secondary catalog zone, by the rule of the module
/// documentation. The case of `zone` changes nothing.
pub fn member_id(zone: &Name<'_>, label: &Label) -> ZoneId {
    let mut part: Vec<u8> = Vec::with_capacity(ZoneId::MAX);
    for (at, octets) in zone.labels().enumerate() {
        if at > 0 {
            part.push(b'-');
        }
        part.extend(octets.iter().map(|octet| match octet.to_ascii_lowercase() {
            kept @ (b'a'..=b'z' | b'0'..=b'9' | b'-') => kept,
            _ => b'-',
        }));
    }
    part.truncate(NAME_PART);
    part.push(b'-');
    let mut hasher = blake3::Hasher::new_derive_key(ID_CONTEXT);
    hasher.update(&[length_of(label.as_bytes())]);
    hasher.update(label.as_bytes());
    hasher.update(&canonical(zone));
    part.extend(base32_of(hasher.finalize().as_bytes()));
    // Every octet is a lower case letter, a digit or `-`, so the text is ASCII.
    ZoneId(part.into_iter().map(char::from).collect())
}

/// The digest of the members of one catalog zone: each id with its name and its `member_label`.
/// The sync records it, and the next plan compares it with the members in force, so a change of
/// the members by another way than the sync makes the plan wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MembersDigest([u8; 32]);

impl MembersDigest {
    /// The digest of `members`, each an id, a name and a label, in any order.
    pub fn of<'a>(
        members: impl IntoIterator<Item = (&'a ZoneId, &'a Name<'a>, &'a Label)>,
    ) -> Self {
        let mut members: Vec<_> = members.into_iter().collect();
        members.sort_by(|left, right| left.0.cmp(right.0));
        let mut hasher = blake3::Hasher::new_derive_key(MEMBERS_CONTEXT);
        hasher.update(&count_of(members.len()));
        for (id, name, label) in members {
            id_into(&mut hasher, id);
            hasher.update(&canonical(name));
            label_into(&mut hasher, label);
        }
        Self(*hasher.finalize().as_bytes())
    }

    /// The digest that [`MembersDigest::as_bytes`] gave, as a record holds it.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The digest of the changes of one plan of a secondary catalog zone: its adds, its removals and
/// its changes. A release of a plan that waits names it, so a release passes that plan alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlanDigest([u8; 32]);

impl PlanDigest {
    /// The digest of the plan of the catalog zone `catalog`, each part in any order.
    pub fn of<'a>(
        catalog: &ZoneId,
        adds: impl IntoIterator<Item = Listed<'a>>,
        removes: impl IntoIterator<Item = &'a ZoneId>,
        changes: impl IntoIterator<Item = Changed<'a>>,
    ) -> Self {
        let mut adds: Vec<Listed<'a>> = adds.into_iter().collect();
        adds.sort_by(|left, right| left.id.cmp(right.id));
        let mut removes: Vec<&ZoneId> = removes.into_iter().collect();
        removes.sort();
        let mut changes: Vec<Changed<'a>> = changes.into_iter().collect();
        changes.sort_by(|left, right| left.id.cmp(right.id));
        let mut hasher = blake3::Hasher::new_derive_key(PLAN_CONTEXT);
        id_into(&mut hasher, catalog);
        hasher.update(&count_of(adds.len()));
        for add in adds {
            id_into(&mut hasher, add.id);
            hasher.update(&canonical(add.name));
            label_into(&mut hasher, add.label);
            groups_into(&mut hasher, add.groups);
        }
        hasher.update(&count_of(removes.len()));
        for id in removes {
            id_into(&mut hasher, id);
        }
        hasher.update(&count_of(changes.len()));
        for change in changes {
            id_into(&mut hasher, change.id);
            match change.catalog {
                Some(catalog) => {
                    hasher.update(&[1]);
                    id_into(&mut hasher, catalog);
                }
                None => {
                    hasher.update(&[0]);
                }
            }
            match change.label {
                Some(label) => {
                    hasher.update(&[1]);
                    label_into(&mut hasher, label);
                }
                None => {
                    hasher.update(&[0]);
                }
            }
            groups_into(&mut hasher, change.groups);
        }
        Self(*hasher.finalize().as_bytes())
    }

    /// The digest that [`PlanDigest::as_bytes`] gave, as a record or a release holds it.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// One add of a plan, as its digest reads it: the id, the name, the label and the stored groups.
#[derive(Debug, Clone, Copy)]
pub struct Listed<'a> {
    id: &'a ZoneId,
    name: &'a Name<'a>,
    label: &'a Label,
    groups: &'a [GroupValue],
}

impl<'a> Listed<'a> {
    pub fn new(
        id: &'a ZoneId,
        name: &'a Name<'a>,
        label: &'a Label,
        groups: &'a [GroupValue],
    ) -> Self {
        Self {
            id,
            name,
            label,
            groups,
        }
    }
}

/// One change of a plan, as its digest reads it: the id, the catalog zone that a `coo` moves the
/// member to, the label that the change writes back, and the stored groups.
#[derive(Debug, Clone, Copy)]
pub struct Changed<'a> {
    id: &'a ZoneId,
    catalog: Option<&'a ZoneId>,
    label: Option<&'a Label>,
    groups: &'a [GroupValue],
}

impl<'a> Changed<'a> {
    pub fn new(
        id: &'a ZoneId,
        catalog: Option<&'a ZoneId>,
        label: Option<&'a Label>,
        groups: &'a [GroupValue],
    ) -> Self {
        Self {
            id,
            catalog,
            label,
            groups,
        }
    }
}

/// Each digest is the hash of the octets alone, so it shows as 64 hex digits.
fn hex(bytes: &[u8; 32], out: &mut fmt::Formatter<'_>) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(out, "{byte:02x}"))
}

impl fmt::Display for MembersDigest {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(&self.0, out)
    }
}

impl fmt::Display for PlanDigest {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(&self.0, out)
    }
}

/// The name in lower case wire form, which ends at its root octet, so it needs no length.
fn canonical(name: &Name<'_>) -> Vec<u8> {
    let mut wire = Vec::with_capacity(name.wire_len());
    name.write_canonical(&mut wire);
    wire
}

/// The length of a field of at most 255 octets, as one octet. An id, a label and a group value
/// each hold fewer.
fn length_of(octets: &[u8]) -> u8 {
    u8::try_from(octets.len()).unwrap_or(u8::MAX)
}

/// A count of items, as four octets in network order.
fn count_of(count: usize) -> [u8; 4] {
    u32::try_from(count).unwrap_or(u32::MAX).to_be_bytes()
}

fn id_into(hasher: &mut blake3::Hasher, id: &ZoneId) {
    hasher.update(&[length_of(id.as_str().as_bytes())]);
    hasher.update(id.as_str().as_bytes());
}

fn label_into(hasher: &mut blake3::Hasher, label: &Label) {
    hasher.update(&[length_of(label.as_bytes())]);
    hasher.update(label.as_bytes());
}

fn groups_into(hasher: &mut blake3::Hasher, groups: &[GroupValue]) {
    hasher.update(&count_of(groups.len()));
    for group in groups {
        hasher.update(&[length_of(group.as_str().as_bytes())]);
        hasher.update(group.as_str().as_bytes());
    }
}
