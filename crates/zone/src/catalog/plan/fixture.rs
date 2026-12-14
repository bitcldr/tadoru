//! The world of a plan in the tests: a scope at catalog.invalid, the zones in force, the forwards,
//! the copies that hold DNAME records, the other catalogs and the witness.

use std::collections::HashSet;

use super::*;
use crate::copy::Copy;

/// The SOA, the NS set and the version of a catalog zone, before its members.
const HEAD: &str = "$TTL 0\n@ IN SOA invalid. invalid. 7 3600 600 2419200 0\n@ IN NS invalid.\n\
                    version IN TXT \"2\"\n";

pub(super) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

pub(super) fn label(text: &str) -> Label {
    Label::new(text.as_bytes()).unwrap()
}

pub(super) fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

pub(super) fn group(text: &str) -> GroupValue {
    GroupValue::new(text.as_bytes()).unwrap()
}

/// The id of the catalog that the tests plan.
pub(super) const C: &str = "catalog";

/// The id of the other secondary catalog of the tests, at x.invalid.
pub(super) const X: &str = "x";

/// The member at the name `text` and the label `octets`, with its id.
pub(super) fn id_of(text: &str, octets: &str) -> ZoneId {
    member_id(&name(text), &label(octets))
}

/// The catalog zone at `apex` that lists `members`, each a label and a name, with the lines
/// `extra` beside them.
pub(super) fn read_at(apex: &str, members: &[(&str, &str)], extra: &str) -> Catalog {
    let mut text = String::from(HEAD);
    for (octets, zone) in members {
        let target = if *zone == "." {
            String::from(".")
        } else {
            format!("{zone}.")
        };
        text.push_str(&format!("{octets}.zones IN PTR {target}\n"));
    }
    text.push_str(extra);
    let zone = Zone::read(id("read"), name(apex), &text).unwrap();
    Catalog::read(&zone).unwrap()
}

/// The catalog zone at catalog.invalid that lists `members`, with the lines `extra`.
pub(super) fn read(members: &[(&str, &str)], extra: &str) -> Catalog {
    read_at("catalog.invalid", members, extra)
}

/// Everything that a plan reads but the catalog.
pub(super) struct World {
    pub(super) scope: Scope,
    pub(super) zones: Vec<InForce>,
    pub(super) forwards: Vec<Name<'static>>,
    pub(super) copies: Vec<Copy>,
    /// DNAME owners beside those of `copies`, each with the id of its zone.
    pub(super) dnames: Vec<(ZoneId, Name<'static>)>,
    pub(super) others: Vec<(ZoneId, Option<Catalog>, Option<MembersDigest>)>,
    /// The keys of the apexes that have a row in the witness.
    pub(super) rows: HashSet<Vec<u8>>,
    pub(super) added: usize,
    pub(super) free: usize,
    pub(super) last_sync: Option<MembersDigest>,
}

impl World {
    /// A scope of `member_names` with no profile and `max_members` 200, no zone, and a witness of
    /// 50,000 free rows.
    pub(super) fn new(member_names: &[&str]) -> Self {
        let names = member_names.iter().map(|text| name(text)).collect();
        Self {
            scope: Scope::new(id(C), name("catalog.invalid"), names, 200, Vec::new()),
            zones: Vec::new(),
            forwards: Vec::new(),
            copies: Vec::new(),
            dnames: Vec::new(),
            others: Vec::new(),
            rows: HashSet::new(),
            added: 0,
            free: 50_000,
            last_sync: None,
        }
    }

    /// The profiles of the scope, each a group and its `take`.
    pub(super) fn profiles(mut self, profiles: &[(&str, bool)]) -> Self {
        let profiles = profiles
            .iter()
            .map(|(text, take)| Profile::new(group(text), *take))
            .collect();
        let scope = &self.scope;
        self.scope = Scope::new(
            scope.id.clone(),
            scope.apex.clone(),
            scope.member_names.clone(),
            scope.max_members,
            profiles,
        );
        self
    }

    pub(super) fn max_members(mut self, max_members: usize) -> Self {
        self.scope.max_members = max_members;
        self
    }

    /// A member of `catalog` in force at `text`, with `octets` and the stored `groups`.
    pub(super) fn member_in(
        mut self,
        catalog: &str,
        text: &str,
        octets: &str,
        groups: &[&str],
    ) -> Self {
        let role = Role::Member {
            catalog: id(catalog),
            label: label(octets),
            groups: groups.iter().map(|value| group(value)).collect(),
        };
        self.zones
            .push(InForce::new(id_of(text, octets), name(text), role));
        self
    }

    /// A member of the catalog of the tests in force at `text`, at `octets`, with no group.
    pub(super) fn member(self, text: &str, octets: &str) -> Self {
        self.member_in(C, text, octets, &[])
    }

    pub(super) fn zone(mut self, zone: &str, apex: &str, role: Role) -> Self {
        self.zones.push(InForce::new(id(zone), name(apex), role));
        self
    }

    pub(super) fn forward(mut self, suffix: &str) -> Self {
        self.forwards.push(name(suffix));
        self
    }

    /// The other catalog X, its catalog as read where it is `Some`, and its last sync.
    pub(super) fn other(mut self, read: Option<Catalog>, last_sync: Option<MembersDigest>) -> Self {
        self.others.push((id(X), read, last_sync));
        self
    }

    /// The digest of the members of `catalog` in force.
    pub(super) fn digest_of(&self, catalog: &str) -> MembersDigest {
        let catalog = id(catalog);
        MembersDigest::of(self.zones.iter().filter_map(|zone| match &zone.role {
            Role::Member {
                catalog: of, label, ..
            } if *of == catalog => Some((&zone.id, &zone.apex, label)),
            Role::Member { .. } | Role::Zone | Role::Stub | Role::LocalRoot => None,
        }))
    }

    pub(super) fn plan(&self, catalog: &Catalog) -> CatalogPlan {
        self.plan_by(catalog, member_id)
    }

    pub(super) fn plan_by(&self, catalog: &Catalog, id_of: IdOf) -> CatalogPlan {
        let mut standing = Standing::new(self.zones.clone(), self.forwards.clone());
        standing.add_dnames_of(self.copies.iter().map(Copy::zone));
        standing.dnames.extend(self.dnames.iter().cloned());
        let others: Vec<Other<'_>> = self
            .others
            .iter()
            .map(|(id, read, last_sync)| Other::new(id, read.as_ref(), *last_sync))
            .collect();
        let rows = &self.rows;
        let witnessed = |apex: &Name<'_>| rows.contains(&key_of(apex));
        let inputs = Inputs {
            scope: &self.scope,
            catalog,
            standing: &standing,
            others: &others,
            budget: Budget::new(&witnessed, self.added, self.free),
            last_sync: self.last_sync,
        };
        CatalogPlan::plan_by(&inputs, id_of)
    }
}

/// The third secondary catalog of the tests, at z.invalid.
pub(super) const Z: &str = "z";

/// The three secondary catalogs of the tests of a `coo` between catalogs, each id with its apex.
pub(super) const CATALOGS: [(&str, &str); 3] =
    [(C, "catalog.invalid"), (X, "x.invalid"), (Z, "z.invalid")];

/// The apex of the catalog `catalog` of [`CATALOGS`].
pub(super) fn apex_of(catalog: &str) -> &'static str {
    CATALOGS
        .iter()
        .find(|(id, _)| *id == catalog)
        .map(|(_, apex)| *apex)
        .unwrap()
}

/// The world of the catalogs of [`CATALOGS`]: each in force as a zone, a scope of `"."` and
/// `max_members` 200, and no member yet.
pub(super) fn catalogs_world() -> World {
    let mut world = World::new(&["."]);
    for (catalog, apex) in CATALOGS {
        world = world.zone(catalog, apex, Role::Zone);
    }
    world
}

/// The plan of `catalog` of [`CATALOGS`] in `world`, where each catalog reads as `reads` gives it
/// and each `syncs` entry is the last sync of a catalog. The scope and the zones of `world` hold
/// for each catalog.
pub(super) fn plan_in(
    world: &World,
    catalog: &str,
    reads: &[(&str, Catalog)],
    syncs: &[(&str, MembersDigest)],
) -> CatalogPlan {
    let last = |of: &str| {
        syncs
            .iter()
            .find(|(id, _)| *id == of)
            .map(|(_, digest)| *digest)
    };
    let mut planner = World::new(&["."]);
    planner.scope = Scope::new(
        id(catalog),
        name(apex_of(catalog)),
        world.scope.member_names.clone(),
        world.scope.max_members,
        world.scope.profiles.clone(),
    );
    planner.zones = world.zones.clone();
    planner.rows = world.rows.clone();
    planner.free = world.free;
    planner.last_sync = last(catalog);
    planner.others = reads
        .iter()
        .filter(|(of, _)| *of != catalog)
        .map(|(of, read)| (id(of), Some(read.clone()), last(of)))
        .collect();
    let read = &reads.iter().find(|(of, _)| *of == catalog).unwrap().1;
    planner.plan(read)
}

/// The plan, where it applies or waits.
pub(super) fn planned(plan: &CatalogPlan) -> &Planned {
    plan.planned()
        .unwrap_or_else(|| panic!("{plan:?} applies or waits"))
}

/// The names that the plan adds, as text.
pub(super) fn added(plan: &CatalogPlan) -> Vec<String> {
    planned(plan)
        .add()
        .iter()
        .map(|add| add.name().to_string())
        .collect()
}

/// The names that the plan refuses, as text, with the word of each reason.
pub(super) fn refused(plan: &CatalogPlan) -> Vec<(String, &'static str)> {
    planned(plan)
        .refused()
        .iter()
        .map(|refused| (refused.name().to_string(), refused.reason().word()))
        .collect()
}

/// The ids that the plan removes.
pub(super) fn removed(plan: &CatalogPlan) -> Vec<ZoneId> {
    planned(plan).remove().to_vec()
}
