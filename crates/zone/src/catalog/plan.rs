//! The plan of a secondary catalog zone: which members its sync adds, removes and changes, which
//! it refuses and why, and whether the plan applies, waits for the operator, or is past a bound.
//!
//! [`CatalogPlan::of`] is a pure function of its [`Inputs`]: the scope that the operator wrote,
//! the catalog zone as [`Catalog::read`] gives it, the zones of the revision in force, the other
//! secondary catalog zones, and what the serial witness still takes. It reads no clock, no file
//! and no store, so a property test can hold it.
//!
//! For each member of the catalog, in the order of its labels, the first row that matches decides:
//!
//! 1. The root, a name that [`crate::reserved_apex`] refuses, or a name at or below the apex of
//!    the catalog: `reserved`.
//! 2. A name at or below no entry of `member_names`: `out-of-scope`.
//! 3. A name at or below a zone that this build serves itself, where no entry of `member_names`
//!    covers the name at or below the apex of that zone, and a name above such a zone:
//!    `out-of-scope`. A zone of the operator answers wherever it covers a name, so a member there
//!    takes over names that the operator never gave the catalog.
//! 4. The first profile of the file whose name is a group of the member says `take = false`:
//!    `not-taken`.
//!
//!    These four rows are the scope of the operator. Where they refuse a name that a member of
//!    the catalog holds, that member is a removal: the scope wins.
//! 5. A member of the catalog at the name with the same `member_label`: it stays, with a change
//!    where its stored groups moved. Where the catalog gives it a `coo`, it is also moving.
//! 6. A member of the catalog at the name with another label: a replacement (RFC 9432 section
//!    5.4), unless the new label gives the id that the member already has and its stored label
//!    does not. That is a hand edit of `member_label`, and the plan writes the label back.
//! 7. A member of another secondary catalog zone X that is valid, fresh and on, where X lists the
//!    name with a `coo` to this catalog, and this catalog gives it no `coo` of its own: where the
//!    member, X and this catalog have one label, a change of its `member_of`, and the member keeps
//!    its id and its copy. Else a replacement (section 4.3.1). A catalog that gives the member a
//!    `coo` takes no move of it, so a ring of `coo` between catalogs moves nothing at all.
//! 8. A member of another catalog zone C, where this catalog lists the name with a `coo` to the
//!    apex of C: nothing, because the move to C is done. Any other zone at the name: `clash`
//!    (section 5.2).
//! 9. A name below a zone of the operator that is no member of a catalog: `below-zone`.
//! 10. A name at or below the suffix of a forward: `below-forward`.
//! 11. A name above the suffix of a forward or the apex of a stub: `above-forward`,
//!     `above-stub`. A zone of the operator comes ahead of a forward or a stub, so the member
//!     takes their names.
//! 12. A name at or below a DNAME owner of another zone: `below-dname`.
//! 13. An id that another zone, or another add of the plan, holds: `id-taken`.
//! 14. A name that is new to the set and has no row in the serial witness, past the budget:
//!     `witness-budget`.
//! 15. Else the member is added.
//!
//! A replacement runs rows 9 to 15 for the new form, but for the budget: its apex is in force
//! already. Where the new form is refused, a member of this catalog still goes, because the
//! catalog no longer lists it by its label, and a member of X stays in X. Two labels of one name
//! can give one id. Where the new form has the id of the member that it replaces, the plan removes
//! that id, adds it again, and lists it in `reset`. The order of the removals and the adds does not
//! make the member fresh: the sync of a reset must drop the held copy, its files and its timers,
//! and give the id a new generation, in the same revision. That is the reset of sections 4.3.1 and
//! 5.4.
//!
//! Each member that this catalog keeps or adds, and that it lists with a `coo`, is moving: row 5,
//! the hand edit of row 6, a replacement of row 6 and an add of row 15. The moves of row 7 that the
//! plan takes are in [`Planned::arrived`], which the digest of the plan leaves out.
//!
//! Then the removals: each member of the catalog in force that it does not list by its name and
//! label. Then the bounds on the revision that the plan gives, `max_members` and
//! [`crate::MAX_ZONES`], which leave every member as it is where a plan grows past them. Then the
//! hold: a plan whose members in force changed by another way than the sync, or that removes at
//! least 3 members and more than half of them, waits whole for a release of its digest.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use dns_proto::{Name, Serial};

use super::{
    Catalog, Changed, GroupValue, Label, Listed, Member, MembersDigest, PlanDigest, member_id,
};
use crate::{MAX_ZONES, Zone, ZoneId, reserved_apex, served};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod fixture;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod property;

/// The names with no row in the serial witness that every secondary catalog zone of the server
/// adds in a rolling 24 hours.
pub const NEW_APEXES: usize = 200;

/// The rows of the serial witness that the sync of a secondary catalog zone leaves free for the
/// zones of the operator.
pub const WITNESS_RESERVE: usize = 10_000;

/// The plan of a secondary catalog zone, by the rules of the module documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogPlan {
    /// The plan applies. It can be empty.
    Ready(Planned),
    /// The whole plan waits for a release of its digest.
    Held(Planned, Held),
    /// The plan passes a bound: the catalog is not processed at all, as a broken one, and every
    /// member stays.
    Over(Over),
}

/// What the operator wrote for one secondary catalog zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    id: ZoneId,
    apex: Name<'static>,
    member_names: Vec<Name<'static>>,
    max_members: usize,
    profiles: Vec<Profile>,
}

/// One `[[group]]` of a secondary catalog zone, as the plan reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    name: GroupValue,
    take: bool,
}

/// The zones of the revision in force, the suffixes of its forwards, and the DNAME owners of its
/// zones.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Standing {
    zones: Vec<InForce>,
    forwards: Vec<Name<'static>>,
    /// Each owner with the id of the zone that holds it.
    dnames: Vec<(ZoneId, Name<'static>)>,
}

/// One zone of the revision in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InForce {
    id: ZoneId,
    apex: Name<'static>,
    role: Role,
}

/// What a zone of the revision in force is, as the plan reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// A primary, a secondary that no catalog made, a catalog zone, or a secondary catalog zone.
    Zone,
    /// A stub. It holds its name, and the bound of [`MAX_ZONES`] does not count it.
    Stub,
    /// The local root. It counts toward [`MAX_ZONES`], and holds no name of the set.
    LocalRoot,
    /// A member that a secondary catalog zone made: `member_of`, `member_label` and
    /// `member_groups`.
    Member {
        catalog: ZoneId,
        label: Label,
        groups: Vec<GroupValue>,
    },
}

/// Another secondary catalog zone of the revision. `read` is `None` where it is broken, expired,
/// unloaded or off, so a `coo` of it is not checked. `last_sync` is the digest of the members
/// that its last sync wrote.
#[derive(Debug, Clone, Copy)]
pub struct Other<'a> {
    id: &'a ZoneId,
    read: Option<&'a Catalog>,
    last_sync: Option<MembersDigest>,
}

/// What the serial witness still takes: whether an apex has a row, the new names that the window
/// of [`NEW_APEXES`] still takes, and the free rows of the witness. The two sides stay apart, so
/// the rows that the members in force still take come off the free rows alone.
#[derive(Clone, Copy)]
pub struct Budget<'a> {
    witnessed: &'a dyn Fn(&Name<'_>) -> bool,
    window: usize,
    free_rows: usize,
}

/// The inputs of a plan.
#[derive(Debug, Clone, Copy)]
pub struct Inputs<'a> {
    pub scope: &'a Scope,
    /// The catalog zone, as [`Catalog::read`] gives the copy that the secondary catalog serves.
    pub catalog: &'a Catalog,
    pub standing: &'a Standing,
    pub others: &'a [Other<'a>],
    pub budget: Budget<'a>,
    /// The digest of the members that the last sync of this catalog wrote, or `None` where no sync
    /// wrote any yet.
    pub last_sync: Option<MembersDigest>,
}

/// A plan that applies or waits: its adds, removals and changes, what it refuses, and the members
/// that leave by a `coo`. An id can be both a removal and an add, and [`Planned::reset`] lists each
/// such id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    add: Vec<NewMember>,
    remove: Vec<ZoneId>,
    reset: Vec<ZoneId>,
    change: Vec<MemberChange>,
    refused: Vec<Refused>,
    moving: Vec<Moving>,
    arrived: Vec<Arrived>,
    new_names: usize,
    /// The window of [`NEW_APEXES`] is the side of the budget that limits the plan, not the free
    /// rows of the witness.
    by_window: bool,
    digest: PlanDigest,
    after: Vec<(ZoneId, MembersDigest)>,
}

/// A member that the plan adds: its id, its name in lower case, its label and its stored groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewMember {
    id: ZoneId,
    name: Name<'static>,
    label: Label,
    groups: Vec<GroupValue>,
}

/// A member whose keys the plan changes: `member_of` where a `coo` moves it here, `member_label`
/// where a hand edit changed it, and its stored groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberChange {
    id: ZoneId,
    catalog: Option<ZoneId>,
    label: Option<Label>,
    groups: Vec<GroupValue>,
}

/// A member of the catalog that the plan refuses, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    name: Name<'static>,
    label: Label,
    reason: Reason,
}

/// A member of this catalog that its catalog gives a `coo`: it stays until the target takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moving {
    id: ZoneId,
    name: Name<'static>,
    to: Name<'static>,
}

/// A member of another catalog zone that a `coo` of row 7 brings to this catalog: its name, the
/// catalog that it leaves, its id there, and its id here. `kept` says whether it keeps its id and
/// its copy. A replacement keeps neither, and a reset at one id has `was` and `id` equal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arrived {
    name: Name<'static>,
    from: ZoneId,
    was: ZoneId,
    id: ZoneId,
    kept: bool,
}

/// Why a plan waits for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    reason: HoldReason,
    serial: Serial,
    adds: usize,
    removes: usize,
    changes: usize,
    members: usize,
    digest: PlanDigest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldReason {
    /// The plan removes at least 3 members, and more than half of the members in force.
    Removals,
    /// The members in force differ from those that the last sync wrote.
    ChangedElsewhere,
}

/// The bound that a plan passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Over {
    bound: Bound,
    count: usize,
    limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// `max_members` of the catalog: `count` is its members after the plan.
    MaxMembers,
    /// [`MAX_ZONES`]: `count` is the zones of the revision after the plan.
    MaxZones,
}

/// Why the plan refuses a member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    Reserved,
    OutOfScope,
    NotTaken { profile: GroupValue },
    Clash { zone: ZoneId },
    BelowZone { zone: ZoneId },
    BelowForward { suffix: Name<'static> },
    AboveForward { suffix: Name<'static> },
    AboveStub { zone: ZoneId },
    BelowDname { owner: Name<'static> },
    IdTaken { zone: ZoneId },
    WitnessBudget,
}

impl Scope {
    /// The scope of the secondary catalog zone `id` at `apex`. `profiles` are in the order of the
    /// file, which decides the profile of a member.
    pub fn new(
        id: ZoneId,
        apex: Name<'static>,
        member_names: Vec<Name<'static>>,
        max_members: usize,
        profiles: Vec<Profile>,
    ) -> Self {
        Self {
            id,
            apex,
            member_names,
            max_members,
            profiles,
        }
    }

    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    pub fn member_names(&self) -> &[Name<'static>] {
        &self.member_names
    }

    pub fn max_members(&self) -> usize {
        self.max_members
    }

    pub fn profiles(&self) -> &[Profile] {
        &self.profiles
    }
}

impl Profile {
    pub fn new(name: GroupValue, take: bool) -> Self {
        Self { name, take }
    }

    pub fn name(&self) -> &GroupValue {
        &self.name
    }

    pub fn take(&self) -> bool {
        self.take
    }
}

impl Standing {
    /// The zones of the revision in force and the suffixes of its forwards, with no DNAME owner
    /// yet.
    pub fn new(zones: Vec<InForce>, forwards: Vec<Name<'static>>) -> Self {
        Self {
            zones,
            forwards,
            dnames: Vec::new(),
        }
    }

    /// Add the DNAME owners of each zone of `zones`, on or off, a copy of a secondary included.
    pub fn add_dnames_of<'z>(&mut self, zones: impl IntoIterator<Item = &'z Zone>) {
        for zone in zones {
            self.dnames.extend(
                zone.dnames
                    .values()
                    .map(|dname| (zone.id.clone(), dname.name.clone())),
            );
        }
    }

    pub fn zones(&self) -> &[InForce] {
        &self.zones
    }

    pub fn forwards(&self) -> &[Name<'static>] {
        &self.forwards
    }

    /// The DNAME owners, each with the id of its zone.
    pub fn dnames(&self) -> &[(ZoneId, Name<'static>)] {
        &self.dnames
    }
}

impl InForce {
    pub fn new(id: ZoneId, apex: Name<'static>, role: Role) -> Self {
        Self { id, apex, role }
    }

    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    pub fn role(&self) -> &Role {
        &self.role
    }

    /// The catalog zone that made this zone and its label there, where it is a member.
    fn member(&self) -> Option<(&ZoneId, &Label)> {
        match &self.role {
            Role::Member { catalog, label, .. } => Some((catalog, label)),
            Role::Zone | Role::Stub | Role::LocalRoot => None,
        }
    }
}

impl<'a> Other<'a> {
    pub fn new(
        id: &'a ZoneId,
        read: Option<&'a Catalog>,
        last_sync: Option<MembersDigest>,
    ) -> Self {
        Self {
            id,
            read,
            last_sync,
        }
    }
}

impl<'a> Budget<'a> {
    /// The budget where `witnessed` says whether an apex has a row, the window of [`NEW_APEXES`]
    /// holds `added_in_window` new names, and the witness has `free_rows` free rows.
    pub fn new(
        witnessed: &'a dyn Fn(&Name<'_>) -> bool,
        added_in_window: usize,
        free_rows: usize,
    ) -> Self {
        Self {
            witnessed,
            window: NEW_APEXES.saturating_sub(added_in_window),
            free_rows,
        }
    }

    /// The new names that a plan can add, where `outstanding` zones in force have no row yet and
    /// take one when they load: the smaller of the window and the free rows less those and
    /// [`WITNESS_RESERVE`].
    fn left(&self, outstanding: usize) -> usize {
        self.window.min(self.rows(outstanding))
    }

    /// Whether the window is the smaller side of [`Budget::left`].
    fn by_window(&self, outstanding: usize) -> bool {
        self.window <= self.rows(outstanding)
    }

    /// The free rows of the witness less `outstanding` and [`WITNESS_RESERVE`].
    fn rows(&self, outstanding: usize) -> usize {
        self.free_rows
            .saturating_sub(outstanding)
            .saturating_sub(WITNESS_RESERVE)
    }
}

impl fmt::Debug for Budget<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Budget")
            .field("window", &self.window)
            .field("free_rows", &self.free_rows)
            .finish_non_exhaustive()
    }
}

impl CatalogPlan {
    /// The plan of `inputs`, by the rules of the module documentation.
    pub fn of(inputs: &Inputs<'_>) -> Self {
        Planner::new(inputs, member_id).run()
    }

    /// The plan of `inputs` where `id_of` makes the id of a member, so a test can make two ids
    /// meet.
    #[cfg(test)]
    fn plan_by(inputs: &Inputs<'_>, id_of: IdOf) -> Self {
        Planner::new(inputs, id_of).run()
    }

    /// The plan, where it applies or waits.
    pub fn planned(&self) -> Option<&Planned> {
        match self {
            Self::Ready(planned) | Self::Held(planned, _) => Some(planned),
            Self::Over(_) => None,
        }
    }
}

impl Planned {
    pub fn add(&self) -> &[NewMember] {
        &self.add
    }

    /// The ids that the plan removes, sorted. [`Self::reset`] lists those that [`Self::add`] holds
    /// too.
    pub fn remove(&self) -> &[ZoneId] {
        &self.remove
    }

    /// The ids that the plan removes and adds again, sorted: a member whose new label gives the id
    /// that it has. The same id at the same name keeps its generation, so the removal and the add
    /// alone keep the held copy and its timers. The sync of a reset must drop the copy, its files
    /// and its timers, and give the id a new generation, in the same revision, so the new member
    /// takes a whole transfer.
    pub fn reset(&self) -> &[ZoneId] {
        &self.reset
    }

    pub fn change(&self) -> &[MemberChange] {
        &self.change
    }

    /// The refused members, in the order of their labels.
    pub fn refused(&self) -> &[Refused] {
        &self.refused
    }

    pub fn moving(&self) -> &[Moving] {
        &self.moving
    }

    /// The members of other catalogs that the `coo` of row 7 brings here, in the order of their
    /// labels. The digest of the plan leaves them out: its adds, removals and changes hold them.
    pub fn arrived(&self) -> &[Arrived] {
        &self.arrived
    }

    /// The adds of names that are new to the set and have no row, which the budget paid.
    pub fn new_names(&self) -> usize {
        self.new_names
    }

    /// Whether the window of [`NEW_APEXES`] limits the plan, so a refusal `witness-budget` waits
    /// for the window to move. Where it is `false`, the free rows of the witness limit it.
    pub fn by_window(&self) -> bool {
        self.by_window
    }

    pub fn digest(&self) -> &PlanDigest {
        &self.digest
    }

    /// The digest of the members after the plan, for this catalog and for each other catalog that
    /// a `coo` takes a member from, where its members in force are those of its last sync.
    pub fn after(&self) -> &[(ZoneId, MembersDigest)] {
        &self.after
    }

    /// Whether the plan adds, removes and changes nothing.
    pub fn is_empty(&self) -> bool {
        self.add.is_empty() && self.remove.is_empty() && self.change.is_empty()
    }
}

impl NewMember {
    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    /// The name, in lower case.
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    pub fn label(&self) -> &Label {
        &self.label
    }

    /// The groups of the member that name a profile, in the order of the profiles.
    pub fn groups(&self) -> &[GroupValue] {
        &self.groups
    }
}

impl MemberChange {
    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    /// The catalog that the member now names in `member_of`, where a `coo` moves it.
    pub fn catalog(&self) -> Option<&ZoneId> {
        self.catalog.as_ref()
    }

    /// The `member_label` that the change writes back, where a hand edit changed it.
    pub fn label(&self) -> Option<&Label> {
        self.label.as_ref()
    }

    pub fn groups(&self) -> &[GroupValue] {
        &self.groups
    }
}

impl Refused {
    /// The refusal of the member at `label` whose name is `name`, for `reason`.
    pub fn new(name: Name<'static>, label: Label, reason: Reason) -> Self {
        Self {
            name,
            label,
            reason,
        }
    }

    /// The name, as the catalog writes it.
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    pub fn label(&self) -> &Label {
        &self.label
    }

    pub fn reason(&self) -> &Reason {
        &self.reason
    }
}

impl Moving {
    /// The member `id` at `name`, which its catalog gives a `coo` to the catalog zone at `to`. A
    /// plan makes each one, and a test of a reader of a report, such as one of the API, makes one
    /// too.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn new(id: ZoneId, name: Name<'static>, to: Name<'static>) -> Self {
        Self { id, name, to }
    }

    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    /// The apex of the catalog zone that the `coo` names.
    pub fn to(&self) -> &Name<'static> {
        &self.to
    }
}

impl Arrived {
    /// The name, in the case of the zone in force.
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    /// The catalog zone that the member leaves.
    pub fn from(&self) -> &ZoneId {
        &self.from
    }

    /// The id of the member in the catalog zone that it leaves.
    pub fn was(&self) -> &ZoneId {
        &self.was
    }

    /// The id of the member in this catalog zone.
    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    /// Whether the member keeps its id, its copy and its timers.
    pub fn kept(&self) -> bool {
        self.kept
    }
}

impl Held {
    /// A plan that waits for `reason`, read at `serial`, with its `digest`, the counts of what it
    /// adds, removes and changes, and the members in force. A plan makes each one, and a test of a
    /// reader of a report, such as one of the API, makes one too.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn new(
        (reason, serial, digest): (HoldReason, Serial, PlanDigest),
        (adds, removes, changes, members): (usize, usize, usize, usize),
    ) -> Self {
        Self {
            reason,
            serial,
            adds,
            removes,
            changes,
            members,
            digest,
        }
    }

    pub fn reason(&self) -> HoldReason {
        self.reason
    }

    /// The serial of the catalog zone that the plan read.
    pub fn serial(&self) -> Serial {
        self.serial
    }

    pub fn adds(&self) -> usize {
        self.adds
    }

    pub fn removes(&self) -> usize {
        self.removes
    }

    pub fn changes(&self) -> usize {
        self.changes
    }

    /// The members of the catalog in force.
    pub fn members(&self) -> usize {
        self.members
    }

    pub fn digest(&self) -> &PlanDigest {
        &self.digest
    }
}

impl HoldReason {
    /// The word of the report and of the log.
    pub fn word(self) -> &'static str {
        match self {
            Self::Removals => "removals",
            Self::ChangedElsewhere => "changed-elsewhere",
        }
    }
}

impl Over {
    pub fn bound(&self) -> Bound {
        self.bound
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn limit(&self) -> usize {
        self.limit
    }
}

impl Reason {
    /// The word of the report, the log and the API.
    pub fn word(&self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::OutOfScope => "out-of-scope",
            Self::NotTaken { .. } => "not-taken",
            Self::Clash { .. } => "clash",
            Self::BelowZone { .. } => "below-zone",
            Self::BelowForward { .. } => "below-forward",
            Self::AboveForward { .. } => "above-forward",
            Self::AboveStub { .. } => "above-stub",
            Self::BelowDname { .. } => "below-dname",
            Self::IdTaken { .. } => "id-taken",
            Self::WitnessBudget => "witness-budget",
        }
    }
}

/// A name as a key: its wire form in lower case.
fn key_of(name: &Name<'_>) -> Vec<u8> {
    let mut key = Vec::with_capacity(name.wire_len());
    name.write_canonical(&mut key);
    key
}

/// The key of `key` and of each name above it, the root included, the name first.
fn suffixes(key: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut at = Some(key);
    std::iter::from_fn(move || {
        let here = at?;
        at = match here.first() {
            Some(&length) if length > 0 => here.get(usize::from(length) + 1..),
            _ => None,
        };
        Some(here)
    })
}

/// The keys of the names strictly above `key`, the nearest first.
fn above(key: &[u8]) -> impl Iterator<Item = &[u8]> {
    suffixes(key).skip(1)
}

/// The name in lower case.
fn lowered(name: &Name<'_>) -> Name<'static> {
    let key = key_of(name);
    Name::parse(&key, 0)
        .map(|(lower, _)| lower.into_owned())
        .unwrap_or_else(|_| name.clone().into_owned())
}

/// The function that makes the id of a member from its name and its label.
type IdOf = fn(&Name<'_>, &Label) -> ZoneId;

/// The lookups of a plan, each by the key of a name.
struct Index<'a> {
    /// The zones that hold their names: every zone but the local root, which answers no client.
    by_apex: HashMap<Vec<u8>, &'a InForce>,
    by_id: HashMap<&'a ZoneId, &'a InForce>,
    forwards: HashMap<Vec<u8>, &'a Name<'static>>,
    /// Each owner of a DNAME, with each zone that holds a DNAME there.
    dnames: HashMap<Vec<u8>, Vec<(&'a ZoneId, &'a Name<'static>)>>,
    /// Each name above a forward suffix, with the first suffix below it in canonical order.
    above_forward: HashMap<Vec<u8>, &'a Name<'static>>,
    /// Each name above the apex of a stub, with the first stub below it in canonical order.
    above_stub: HashMap<Vec<u8>, &'a InForce>,
    /// The apexes of the zones that this build serves itself, and each name above one.
    built_in: HashMap<Vec<u8>, Name<'static>>,
    above_built_in: HashSet<Vec<u8>>,
}

impl<'a> Index<'a> {
    fn of(standing: &'a Standing) -> Self {
        let mut by_apex = HashMap::new();
        let mut by_id = HashMap::new();
        let mut dnames: HashMap<Vec<u8>, Vec<_>> = HashMap::new();
        for zone in &standing.zones {
            if zone.role != Role::LocalRoot {
                by_apex.entry(key_of(&zone.apex)).or_insert(zone);
            }
            by_id.entry(&zone.id).or_insert(zone);
        }
        for (id, owner) in &standing.dnames {
            dnames.entry(key_of(owner)).or_default().push((id, owner));
        }
        let mut forwards: Vec<&Name<'static>> = standing.forwards.iter().collect();
        forwards.sort_by(|left, right| left.canonical_cmp(right));
        let mut above_forward = HashMap::new();
        for suffix in &forwards {
            for name in above(&key_of(suffix)) {
                above_forward.entry(name.to_vec()).or_insert(*suffix);
            }
        }
        let mut stubs: Vec<&InForce> = standing
            .zones
            .iter()
            .filter(|zone| zone.role == Role::Stub)
            .collect();
        stubs.sort_by(|left, right| left.apex.canonical_cmp(&right.apex));
        let mut above_stub = HashMap::new();
        for stub in stubs {
            for name in above(&key_of(&stub.apex)) {
                above_stub.entry(name.to_vec()).or_insert(stub);
            }
        }
        let mut built_in = HashMap::new();
        let mut above_built_in = HashSet::new();
        for apex in served::apexes() {
            let key = key_of(&apex);
            above_built_in.extend(above(&key).map(<[u8]>::to_vec));
            built_in.insert(key, apex);
        }
        Self {
            by_apex,
            by_id,
            forwards: forwards
                .into_iter()
                .map(|suffix| (key_of(suffix), suffix))
                .collect(),
            dnames,
            above_forward,
            above_stub,
            built_in,
            above_built_in,
        }
    }
}

/// The state of one plan while its rows run.
struct Planner<'a> {
    inputs: &'a Inputs<'a>,
    index: Index<'a>,
    add: Vec<NewMember>,
    change: Vec<MemberChange>,
    refused: Vec<Refused>,
    moving: Vec<Moving>,
    arrived: Vec<Arrived>,
    /// The members of this catalog that stay.
    kept: HashSet<&'a ZoneId>,
    /// The members of other catalogs that leave them by a `coo` of row 7, by their catalog.
    leaving: BTreeMap<&'a ZoneId, Vec<&'a ZoneId>>,
    /// The members of other catalogs that a replacement of row 7 removes.
    replaced: Vec<&'a ZoneId>,
    /// The members of other catalogs that a `coo` of row 7 brings with their label.
    coming: usize,
    /// The ids of the adds of the plan.
    planned: HashSet<ZoneId>,
    id_of: IdOf,
    left: usize,
    by_window: bool,
    new_names: usize,
}

impl<'a> Planner<'a> {
    fn new(inputs: &'a Inputs<'a>, id_of: IdOf) -> Self {
        let budget = &inputs.budget;
        let outstanding = inputs
            .standing
            .zones
            .iter()
            .filter(|zone| matches!(zone.role, Role::Zone | Role::Member { .. }))
            .filter(|zone| !(budget.witnessed)(&zone.apex))
            .count();
        Self {
            inputs,
            index: Index::of(inputs.standing),
            add: Vec::new(),
            change: Vec::new(),
            refused: Vec::new(),
            moving: Vec::new(),
            arrived: Vec::new(),
            kept: HashSet::new(),
            leaving: BTreeMap::new(),
            replaced: Vec::new(),
            coming: 0,
            planned: HashSet::new(),
            id_of,
            left: budget.left(outstanding),
            by_window: budget.by_window(outstanding),
            new_names: 0,
        }
    }

    fn run(mut self) -> CatalogPlan {
        for member in self.inputs.catalog.members() {
            self.row(member);
        }
        self.finish()
    }

    /// The rows of one member of the catalog.
    fn row(&mut self, member: &'a Member) {
        let scope = self.inputs.scope;
        let key = key_of(member.zone());
        if let Some(reason) = self.scope_refusal(member, &key) {
            self.refuse(member, reason);
            return;
        }
        let groups = stored(scope, member);
        let Some(&held) = self.index.by_apex.get(&key) else {
            if self.try_add(member, groups, None) {
                self.moving_of_add(member);
            }
            return;
        };
        match held.member() {
            Some((catalog, label)) if catalog == &scope.id => {
                self.kept.insert(&held.id);
                if label == member.label() {
                    if let Role::Member { groups: was, .. } = &held.role
                        && *was != groups
                    {
                        self.change.push(MemberChange {
                            id: held.id.clone(),
                            catalog: None,
                            label: None,
                            groups,
                        });
                    }
                    self.moving_of(&held.id, &held.apex, member);
                    return;
                }
                // A hand edit of `member_label`: the label of the catalog gives the id of the
                // directory, and the stored label does not. Where the stored label gives that id
                // too, two labels meet on one id, and the relabel is a replacement like any other.
                if (self.id_of)(member.zone(), member.label()) == held.id
                    && (self.id_of)(member.zone(), label) != held.id
                {
                    self.change.push(MemberChange {
                        id: held.id.clone(),
                        catalog: None,
                        label: Some(member.label().clone()),
                        groups,
                    });
                    self.moving_of(&held.id, &held.apex, member);
                    return;
                }
                // A replacement. The member goes whether or not its new form is taken.
                self.kept.remove(&held.id);
                if self.try_add(member, groups, Some(held)) {
                    self.moving_of_add(member);
                }
            }
            // A catalog that gives the member a `coo` of its own takes no move of it, so a ring of
            // `coo` moves nothing.
            Some((catalog, label))
                if member.coo().is_none()
                    && let Some(listed) = self.listed_with_coo(catalog, member) =>
            {
                // The state of the member comes over only where X, the member and this catalog
                // agree on its label. Else the move is a replacement, which resets it.
                if label == member.label() && listed.label() == member.label() {
                    self.change.push(MemberChange {
                        id: held.id.clone(),
                        catalog: Some(scope.id.clone()),
                        label: None,
                        groups,
                    });
                    self.coming += 1;
                    self.leaving.entry(catalog).or_default().push(&held.id);
                    self.arrived.push(Arrived {
                        name: held.apex.clone(),
                        from: catalog.clone(),
                        was: held.id.clone(),
                        id: held.id.clone(),
                        kept: true,
                    });
                } else if self.try_add(member, groups, Some(held)) {
                    self.leaving.entry(catalog).or_default().push(&held.id);
                    self.replaced.push(&held.id);
                    self.arrived.push(Arrived {
                        name: held.apex.clone(),
                        from: catalog.clone(),
                        was: held.id.clone(),
                        id: (self.id_of)(member.zone(), member.label()),
                        kept: false,
                    });
                }
            }
            // The move to the catalog that the `coo` of this catalog names is done.
            Some((catalog, _)) if self.moved_to(catalog, member) => {}
            Some(_) | None => {
                let zone = held.id.clone();
                self.refuse(member, Reason::Clash { zone });
            }
        }
    }

    /// Whether this catalog lists `member` with a `coo` to the apex of `catalog`, the catalog
    /// zone that holds the member now.
    fn moved_to(&self, catalog: &ZoneId, member: &Member) -> bool {
        member.coo().is_some_and(|to| {
            self.index
                .by_id
                .get(catalog)
                .is_some_and(|owner| owner.apex == *to)
        })
    }

    /// `member` of this catalog in force at `id` and `apex` is moving where its listing has a
    /// `coo`.
    fn moving_of(&mut self, id: &ZoneId, apex: &Name<'static>, member: &Member) {
        if let Some(to) = member.coo() {
            self.moving.push(Moving {
                id: id.clone(),
                name: apex.clone(),
                to: to.clone(),
            });
        }
    }

    /// The add of `member` that the plan just took is moving where its listing has a `coo`.
    fn moving_of_add(&mut self, member: &Member) {
        let id = (self.id_of)(member.zone(), member.label());
        self.moving_of(&id, &lowered(member.zone()), member);
    }

    /// Rows 1 to 4: the scope of the operator.
    fn scope_refusal(&self, member: &Member, key: &[u8]) -> Option<Reason> {
        let scope = self.inputs.scope;
        let name = member.zone();
        if name.is_root() || reserved_apex(name).is_some() || name.is_subdomain_of(&scope.apex) {
            return Some(Reason::Reserved);
        }
        if !scope
            .member_names
            .iter()
            .any(|entry| name.is_subdomain_of(entry))
        {
            return Some(Reason::OutOfScope);
        }
        if self.index.above_built_in.contains(key) {
            return Some(Reason::OutOfScope);
        }
        for suffix in suffixes(key) {
            if let Some(apex) = self.index.built_in.get(suffix) {
                let named = scope
                    .member_names
                    .iter()
                    .any(|entry| name.is_subdomain_of(entry) && entry.is_subdomain_of(apex));
                if !named {
                    return Some(Reason::OutOfScope);
                }
            }
        }
        let profile = scope
            .profiles
            .iter()
            .find(|profile| member.groups().contains(&profile.name));
        match profile {
            Some(profile) if !profile.take => Some(Reason::NotTaken {
                profile: profile.name.clone(),
            }),
            Some(_) | None => None,
        }
    }

    /// The member of the other secondary catalog zone `catalog`, where it is valid, fresh and on,
    /// and lists the name of `member` with a `coo` to this catalog.
    fn listed_with_coo(&self, catalog: &ZoneId, member: &Member) -> Option<&'a Member> {
        let apex = &self.inputs.scope.apex;
        self.inputs
            .others
            .iter()
            .filter(|other| other.id == catalog)
            .filter_map(|other| other.read)
            .find_map(|read| {
                read.members()
                    .iter()
                    .find(|listed| listed.zone() == member.zone() && listed.coo() == Some(apex))
            })
    }

    /// Rows 9 to 15 for `member`, a replacement of `replaced` where it is one. The member is
    /// added, or refused.
    fn try_add(
        &mut self,
        member: &Member,
        groups: Vec<GroupValue>,
        replaced: Option<&InForce>,
    ) -> bool {
        match self.refusal_of_an_add(member, replaced) {
            Some(reason) => {
                self.refuse(member, reason);
                false
            }
            None => {
                let id = (self.id_of)(member.zone(), member.label());
                self.planned.insert(id.clone());
                self.add.push(NewMember {
                    id,
                    name: lowered(member.zone()),
                    label: member.label().clone(),
                    groups,
                });
                true
            }
        }
    }

    fn refusal_of_an_add(&mut self, member: &Member, replaced: Option<&InForce>) -> Option<Reason> {
        let index = &self.index;
        let key = key_of(member.zone());
        let replaced_id = replaced.map(|zone| &zone.id);
        for name in above(&key) {
            if let Some(zone) = index.by_apex.get(name)
                && matches!(zone.role, Role::Zone | Role::Stub)
            {
                return Some(Reason::BelowZone {
                    zone: zone.id.clone(),
                });
            }
        }
        for name in suffixes(&key) {
            if let Some(suffix) = index.forwards.get(name) {
                return Some(Reason::BelowForward {
                    suffix: (*suffix).clone(),
                });
            }
        }
        if let Some(suffix) = index.above_forward.get(&key) {
            return Some(Reason::AboveForward {
                suffix: (*suffix).clone(),
            });
        }
        if let Some(stub) = index.above_stub.get(&key) {
            return Some(Reason::AboveStub {
                zone: stub.id.clone(),
            });
        }
        for name in suffixes(&key) {
            let mut held = index.dnames.get(name).into_iter().flatten();
            if let Some((_, owner)) = held.find(|(zone, _)| Some(*zone) != replaced_id) {
                return Some(Reason::BelowDname {
                    owner: (*owner).clone(),
                });
            }
        }
        // The id of the zone that the add replaces is free. Where the new form has it, the plan
        // removes that id and adds it again: a reset, which `Planned::reset` lists.
        let id = (self.id_of)(member.zone(), member.label());
        if let Some(zone) = index.by_id.get(&id)
            && Some(&zone.id) != replaced_id
        {
            return Some(Reason::IdTaken {
                zone: zone.id.clone(),
            });
        }
        if self.planned.contains(&id) {
            return Some(Reason::IdTaken { zone: id });
        }
        // A replacement keeps an apex in force, so it costs the witness nothing new.
        if replaced.is_none() && !(self.inputs.budget.witnessed)(member.zone()) {
            if self.left == 0 {
                return Some(Reason::WitnessBudget);
            }
            self.left -= 1;
            self.new_names += 1;
        }
        None
    }

    fn refuse(&mut self, member: &Member, reason: Reason) {
        self.refused.push(Refused {
            name: member.zone().clone(),
            label: member.label().clone(),
            reason,
        });
    }

    /// The removals, the bounds and the hold.
    fn finish(self) -> CatalogPlan {
        let inputs = self.inputs;
        let scope = inputs.scope;
        let members_of = |catalog: &ZoneId| -> Vec<&'a InForce> {
            inputs
                .standing
                .zones
                .iter()
                .filter(|zone| zone.member().is_some_and(|(of, _)| of == catalog))
                .collect()
        };
        let in_force = members_of(&scope.id);
        let mut remove: Vec<ZoneId> = in_force
            .iter()
            .filter(|zone| !self.kept.contains(&zone.id))
            .map(|zone| zone.id.clone())
            .collect();
        let removes_here = remove.len();
        remove.extend(self.replaced.iter().map(|id| (*id).clone()));
        remove.sort();
        remove.dedup();
        let count = (in_force.len() - removes_here) + self.add.len() + self.coming;
        if count > scope.max_members && count > in_force.len() {
            return CatalogPlan::Over(Over {
                bound: Bound::MaxMembers,
                count,
                limit: scope.max_members,
            });
        }
        let counted = inputs
            .standing
            .zones
            .iter()
            .filter(|zone| zone.role != Role::Stub)
            .count();
        let zones = counted.saturating_sub(remove.len()) + self.add.len();
        if zones > MAX_ZONES && zones > counted {
            return CatalogPlan::Over(Over {
                bound: Bound::MaxZones,
                count: zones,
                limit: MAX_ZONES,
            });
        }
        let digest = PlanDigest::of(
            &scope.id,
            self.add
                .iter()
                .map(|add| Listed::new(&add.id, &add.name, &add.label, &add.groups)),
            &remove,
            self.change.iter().map(|change| {
                Changed::new(
                    &change.id,
                    change.catalog.as_ref(),
                    change.label.as_ref(),
                    &change.groups,
                )
            }),
        );
        let after = self.after(&in_force, &members_of);
        let present = MembersDigest::of(in_force.iter().filter_map(|zone| {
            zone.member()
                .map(|(_, label)| (&zone.id, &zone.apex, label))
        }));
        let added: HashSet<&ZoneId> = self.add.iter().map(|add| &add.id).collect();
        let reset = remove
            .iter()
            .filter(|id| added.contains(id))
            .cloned()
            .collect();
        let planned = Planned {
            add: self.add,
            remove,
            reset,
            change: self.change,
            refused: self.refused,
            moving: self.moving,
            arrived: self.arrived,
            new_names: self.new_names,
            by_window: self.by_window,
            digest,
            after,
        };
        if planned.is_empty() {
            return CatalogPlan::Ready(planned);
        }
        let reason = if inputs.last_sync.is_some_and(|last| last != present) {
            Some(HoldReason::ChangedElsewhere)
        } else if removes_here >= 3 && removes_here * 2 > in_force.len() {
            Some(HoldReason::Removals)
        } else {
            None
        };
        match reason {
            Some(reason) => {
                let held = Held {
                    reason,
                    serial: inputs.catalog.serial(),
                    adds: planned.add.len(),
                    removes: planned.remove.len(),
                    changes: planned.change.len(),
                    members: in_force.len(),
                    digest,
                };
                CatalogPlan::Held(planned, held)
            }
            None => CatalogPlan::Ready(planned),
        }
    }

    /// The digests of the members after the plan: this catalog, and each other catalog that a
    /// `coo` takes a member from, where its members in force are those of its last sync.
    fn after(
        &self,
        in_force: &[&'a InForce],
        members_of: &impl Fn(&ZoneId) -> Vec<&'a InForce>,
    ) -> Vec<(ZoneId, MembersDigest)> {
        let scope = self.inputs.scope;
        let written: HashMap<&ZoneId, &Label> = self
            .change
            .iter()
            .filter_map(|change| change.label.as_ref().map(|label| (&change.id, label)))
            .collect();
        let coming: HashSet<&ZoneId> = self
            .change
            .iter()
            .filter(|change| change.catalog.is_some())
            .map(|change| &change.id)
            .collect();
        let stays: Vec<&InForce> = in_force
            .iter()
            .copied()
            .filter(|zone| self.kept.contains(&zone.id))
            .chain(
                self.inputs
                    .standing
                    .zones
                    .iter()
                    .filter(|zone| coming.contains(&zone.id)),
            )
            .collect();
        let here = stays
            .iter()
            .filter_map(|zone| {
                zone.member().map(|(_, label)| {
                    let label = written.get(&zone.id).copied().unwrap_or(label);
                    (&zone.id, &zone.apex, label)
                })
            })
            .chain(self.add.iter().map(|add| (&add.id, &add.name, &add.label)));
        let mut after = vec![(scope.id.clone(), MembersDigest::of(here))];
        for (catalog, leaving) in &self.leaving {
            let Some(other) = self.inputs.others.iter().find(|other| other.id == *catalog) else {
                continue;
            };
            let members = members_of(catalog);
            let digest_of = |zones: &mut dyn Iterator<Item = &&'a InForce>| {
                MembersDigest::of(zones.filter_map(|zone| {
                    zone.member()
                        .map(|(_, label)| (&zone.id, &zone.apex, label))
                }))
            };
            let now = digest_of(&mut members.iter());
            if other.last_sync != Some(now) {
                continue;
            }
            let rest = digest_of(&mut members.iter().filter(|zone| !leaving.contains(&&zone.id)));
            after.push(((*catalog).clone(), rest));
        }
        after
    }
}

/// The groups of `member` that name a profile of the scope, in the order of the profiles.
fn stored(scope: &Scope, member: &Member) -> Vec<GroupValue> {
    scope
        .profiles
        .iter()
        .filter(|profile| member.groups().contains(&profile.name))
        .map(|profile| profile.name.clone())
        .collect()
}
