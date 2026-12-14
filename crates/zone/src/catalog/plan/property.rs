//! Property tests of [`CatalogPlan::of`] over seeded drawn worlds: a plan applied by a model of the
//! sync leaves nothing to do, no add breaks a rule of the set, the members never pass
//! `max_members`, and the witness keeps its window and its reserve.

use std::collections::{BTreeMap, HashSet};

use super::fixture::*;
use super::*;
use crate::testing::Draw;

/// The names that the drawn worlds share: zones of the operator, stubs and forwards among
/// them, names of the scope and not, names below and above each, and the names around the zones
/// that this build serves.
const POOL: [&str; 26] = [
    "example",
    "a.example",
    "b.a.example",
    "corp.example",
    "x.corp.example",
    "net",
    "b.net",
    "c.b.net",
    "arpa",
    "in-addr.arpa",
    "10.in-addr.arpa",
    "5.10.in-addr.arpa",
    "home.arpa",
    "h.home.arpa",
    "x.localhost",
    "catalog.invalid",
    "m.catalog.invalid",
    "x.test",
    "org",
    "d.org",
    "e.d.org",
    "f.org",
    "stub.org",
    "s.stub.org",
    "q.f.org",
    "com",
];

/// The suffixes of the drawn forwards, each a name of the pool with names below it.
const FORWARDS: [&str; 3] = ["corp.example", "b.net", "f.org"];

/// The entries of the drawn scopes.
const SCOPES: [&str; 7] = [
    ".",
    "example",
    "org",
    "arpa",
    "home.arpa",
    "10.in-addr.arpa",
    "net",
];

/// The groups of the drawn catalogs. The drawn profiles name the first three.
const GROUPS: [&str; 4] = ["g0", "g1", "g2", "g3"];

/// The label of the name at `index` of the pool in its form `form`: one name has two labels, so a
/// relabel comes up, and two names never share one.
fn label_at(index: usize, form: usize) -> String {
    format!("l{index}v{form}")
}

/// A world of the pool: each name holds nothing, a zone, a stub, a member of the catalog of the
/// tests or a member of X. Some forwards, some DNAME owners, a drawn scope with drawn profiles, and
/// X read or not, with a `coo` to the catalog of the tests on some of its members.
fn drawn_world(draw: &mut Draw) -> World {
    let mut entries: Vec<&str> = SCOPES
        .iter()
        .copied()
        .filter(|_| draw.below(3) == 0)
        .collect();
    if entries.is_empty() {
        entries.push(".");
    }
    let mut profiles: Vec<(&str, bool)> = Vec::new();
    for value in &GROUPS[..3] {
        if draw.below(2) == 0 {
            profiles.push((value, draw.below(3) != 0));
        }
    }
    if draw.below(2) == 0 {
        profiles.reverse();
    }
    let mut world = World::new(&entries).profiles(&profiles);
    let mut x_members = Vec::new();
    let mut x_lines = String::new();
    for (index, text) in POOL.iter().enumerate() {
        let octets = label_at(index, draw.below(2));
        let groups: Vec<&str> = GROUPS
            .iter()
            .copied()
            .filter(|_| draw.below(3) == 0)
            .collect();
        world = match draw.below(9) {
            0 => world.zone(&format!("z{index}"), text, Role::Zone),
            1 => world.zone(&format!("s{index}"), text, Role::Stub),
            2 | 3 => world.member_in(C, text, &octets, &groups),
            4 => {
                let listed = label_at(index, draw.below(2));
                if draw.below(2) == 0 {
                    x_lines.push_str(&format!("coo.{listed}.zones IN PTR catalog.invalid.\n"));
                }
                x_members.push((listed, String::from(*text)));
                world.member_in(X, text, &octets, &[])
            }
            _ => world,
        };
    }
    for suffix in FORWARDS {
        if draw.below(3) == 0 && !world.zones.iter().any(|zone| zone.apex == name(suffix)) {
            world.forwards.push(name(suffix));
        }
    }
    for _ in 0..draw.below(3) {
        let owner = name(POOL[draw.below(POOL.len())]);
        let zone = world
            .zones
            .get(draw.below(world.zones.len().max(1)))
            .map_or_else(|| id("nobody"), |zone| zone.id.clone());
        world.dnames.push((zone, owner));
    }
    let listed: Vec<(&str, &str)> = x_members
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let x_read = (draw.below(4) != 0).then(|| read_at("x.invalid", &listed, &x_lines));
    let x_sync = (draw.below(4) != 0).then(|| world.digest_of(X));
    world = world.other(x_read, x_sync);
    if draw.below(4) != 0 {
        world.last_sync = Some(world.digest_of(C));
    }
    world
}

/// A catalog of the pool: each name at one of its two labels, in either case, with groups and a
/// `coo` now and then.
fn drawn_catalog(draw: &mut Draw) -> Catalog {
    let mut members = Vec::new();
    let mut lines = String::new();
    for (index, text) in POOL.iter().enumerate() {
        if draw.below(3) == 0 {
            continue;
        }
        let octets = label_at(index, draw.below(2));
        for value in GROUPS {
            if draw.below(3) == 0 {
                lines.push_str(&format!("group.{octets}.zones IN TXT \"{value}\"\n"));
            }
        }
        if draw.below(8) == 0 {
            lines.push_str(&format!("coo.{octets}.zones IN PTR other.invalid.\n"));
        }
        let written = if draw.below(2) == 0 {
            text.to_uppercase()
        } else {
            String::from(*text)
        };
        members.push((octets, written));
    }
    let listed: Vec<(&str, &str)> = members
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    read(&listed, &lines)
}

/// The model of the sync: the removals go, the changes move `member_of`, `member_label` and the
/// groups, the adds become members of the catalog of the tests, and each `after` becomes the last
/// sync of its catalog. Each new name takes its row at once where `rows_at_once`.
fn apply(world: &mut World, planned: &Planned, rows_at_once: bool) {
    let removed: HashSet<&ZoneId> = planned.remove().iter().collect();
    world.zones.retain(|zone| !removed.contains(&zone.id));
    for change in planned.change() {
        let zone = world
            .zones
            .iter_mut()
            .find(|zone| &zone.id == change.id())
            .unwrap();
        let Role::Member {
            catalog,
            label,
            groups,
        } = &mut zone.role
        else {
            panic!("{change:?} changes a member");
        };
        if let Some(to) = change.catalog() {
            *catalog = to.clone();
        }
        if let Some(back) = change.label() {
            *label = back.clone();
        }
        *groups = change.groups().to_vec();
    }
    for add in planned.add() {
        if rows_at_once && !world.rows.contains(&key_of(add.name())) {
            world.rows.insert(key_of(add.name()));
        }
        let role = Role::Member {
            catalog: id(C),
            label: add.label().clone(),
            groups: add.groups().to_vec(),
        };
        world
            .zones
            .push(InForce::new(add.id().clone(), add.name().clone(), role));
    }
    for (catalog, digest) in planned.after() {
        assert_eq!(
            world.digest_of(catalog.as_str()),
            *digest,
            "the after of {catalog}"
        );
        if *catalog == id(C) {
            world.last_sync = Some(*digest);
        } else if let Some(other) = world.others.iter_mut().find(|other| other.0 == *catalog) {
            other.2 = Some(*digest);
        }
    }
}

/// A plan that applies or waits, applied by the model, leaves the next plan of the
/// same catalog nothing to add, remove or change, and leaves no member that rows 1 to 4 refuse.
/// Breaks: leave the stored groups out of an add, and skip the removal of rows 1 to 4.
#[test]
fn a_plan_applied_leaves_nothing_to_do() {
    let mut reached = BTreeMap::new();
    for seed in 1..=1500u64 {
        let mut draw = Draw(seed);
        let mut world = drawn_world(&mut draw);
        let catalog = drawn_catalog(&mut draw);
        let plan = world.plan(&catalog);
        let Some(planned) = plan.planned() else {
            *reached.entry("over").or_insert(0) += 1;
            continue;
        };
        let held = matches!(plan, CatalogPlan::Held(..));
        *reached
            .entry(if held { "held" } else { "ready" })
            .or_insert(0) += 1;
        if !planned.change().is_empty() {
            *reached.entry("change").or_insert(0) += 1;
        }
        if !planned.after().is_empty() && planned.after().len() > 1 {
            *reached.entry("after of x").or_insert(0) += 1;
        }
        for refusal in planned.refused() {
            *reached.entry(refusal.reason().word()).or_insert(0) += 1;
        }
        apply(&mut world, planned, false);
        let next = world.plan(&catalog);
        let again = planned_of(&next, seed);
        assert!(again.is_empty(), "seed {seed}: {next:?}");
        let members: HashSet<Vec<u8>> = world
            .zones
            .iter()
            .filter(|zone| zone.member().is_some_and(|(of, _)| *of == id(C)))
            .map(|zone| key_of(&zone.apex))
            .collect();
        for refusal in again.refused() {
            let scope = matches!(
                refusal.reason(),
                Reason::Reserved | Reason::OutOfScope | Reason::NotTaken { .. }
            );
            assert!(
                !scope || !members.contains(&key_of(refusal.name())),
                "seed {seed}: {refusal:?} stays in force"
            );
        }
    }
    let kinds = [
        "ready",
        "held",
        "change",
        "after of x",
        "reserved",
        "out-of-scope",
        "not-taken",
        "clash",
        "below-zone",
        "below-forward",
        "above-forward",
        "above-stub",
        "below-dname",
    ];
    for kind in kinds {
        assert!(
            reached.get(kind).is_some_and(|count| *count > 50),
            "{kind}: {reached:?}"
        );
    }
}

fn planned_of(plan: &CatalogPlan, seed: u64) -> &Planned {
    plan.planned()
        .unwrap_or_else(|| panic!("seed {seed}: {plan:?}"))
}

/// The name as lower case text with no root dot, for the oracle of the rules of the set.
fn text_of(name: &Name<'_>) -> String {
    name.to_string()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_owned()
}

/// Whether `name` is `suffix` or below it, by the text of the two.
fn at_or_below(name: &str, suffix: &str) -> bool {
    suffix.is_empty() || name == suffix || name.ends_with(&format!(".{suffix}"))
}

/// The texts of the zones that this build serves.
fn built_in() -> Vec<String> {
    served::apexes().iter().map(text_of).collect()
}

/// No add of a drawn plan breaks a rule of the set, by an oracle on the text of the names.
/// Break: skip row 9, or skip row 11.
#[test]
fn no_add_breaks_a_rule_of_the_set() {
    let served = built_in();
    let mut adds = 0;
    for seed in 1..=1500u64 {
        let mut draw = Draw(seed);
        let world = drawn_world(&mut draw);
        let plan = world.plan(&drawn_catalog(&mut draw));
        let Some(planned) = plan.planned() else {
            continue;
        };
        let entries: Vec<String> = world.scope.member_names.iter().map(text_of).collect();
        let gone: HashSet<&ZoneId> = planned.remove().iter().collect();
        let mut ids = HashSet::new();
        for add in planned.add() {
            adds += 1;
            let at = text_of(add.name());
            let why = |rule: &str| format!("seed {seed}: {at} {rule}");
            assert!(!at.is_empty(), "{}", why("is the root"));
            assert!(
                entries.iter().any(|entry| at_or_below(&at, entry)),
                "{}",
                why("is out of the scope")
            );
            for reserved in ["localhost", "onion", "resolver.arpa", "catalog.invalid"] {
                assert!(!at_or_below(&at, reserved), "{}", why("is reserved"));
            }
            for zone in &world.zones {
                let apex = text_of(&zone.apex);
                if apex == at {
                    assert!(
                        gone.contains(&zone.id),
                        "{}",
                        why("is at a zone that stays")
                    );
                }
                let deeper = at != apex && at_or_below(&at, &apex);
                let operator = matches!(zone.role, Role::Zone | Role::Stub);
                assert!(
                    !(deeper && operator),
                    "{}",
                    why("is below a zone of the operator")
                );
                if zone.role == Role::Stub {
                    assert!(!at_or_below(&apex, &at), "{}", why("is above a stub"));
                }
                if zone.id == *add.id() {
                    assert!(gone.contains(&zone.id), "{}", why("takes an id that stays"));
                }
            }
            for suffix in world.forwards.iter().map(text_of) {
                assert!(
                    !at_or_below(&at, &suffix),
                    "{}",
                    why("is at or below a forward")
                );
                assert!(!at_or_below(&suffix, &at), "{}", why("is above a forward"));
            }
            for (zone, owner) in &world.dnames {
                let owner = text_of(owner);
                let hit = at_or_below(&at, &owner) && !gone.contains(zone);
                assert!(!hit, "{}", why("is at or below a DNAME owner"));
            }
            for apex in &served {
                assert!(
                    at == *apex || !at_or_below(apex, &at),
                    "{}",
                    why("is above a zone of this build")
                );
                if at_or_below(&at, apex) {
                    let named = entries
                        .iter()
                        .any(|entry| at_or_below(&at, entry) && at_or_below(entry, apex));
                    assert!(
                        named,
                        "{}",
                        why("is in a zone of this build that the scope leaves out")
                    );
                }
            }
            assert!(ids.insert(add.id().clone()), "{}", why("takes an id twice"));
        }
    }
    assert!(adds > 1000, "{adds} adds");
}

/// Over a sequence of 20 drawn catalogs, each plan that applies applied, a plan that waits
/// released at random, and members of X brought by a `coo`: the members of the catalog of the
/// tests never pass `max_members`.
/// Break: leave the `coo` changes of row 7 and the replacements out of the count after.
#[test]
fn the_members_never_pass_max_members() {
    let mut over = 0;
    for seed in 1..=400u64 {
        let mut draw = Draw(seed);
        let mut world = drawn_world(&mut draw);
        world
            .zones
            .retain(|zone| zone.member().is_none_or(|(of, _)| *of != id(C)));
        world.last_sync = None;
        world.scope.max_members = 1 + draw.below(8);
        for step in 0..20 {
            let catalog = drawn_catalog(&mut draw);
            let plan = world.plan(&catalog);
            match &plan {
                CatalogPlan::Ready(planned) => apply(&mut world, planned, false),
                CatalogPlan::Held(planned, _) if draw.below(2) == 0 => {
                    apply(&mut world, planned, false)
                }
                CatalogPlan::Held(..) => {}
                CatalogPlan::Over(_) => over += 1,
            }
            let members = world
                .zones
                .iter()
                .filter(|zone| zone.member().is_some_and(|(of, _)| *of == id(C)))
                .count();
            assert!(
                members <= world.scope.max_members,
                "seed {seed} step {step}: {members} members over {}",
                world.scope.max_members
            );
        }
    }
    assert!(over > 100, "{over} plans over the bound");
}

/// The catalog of the tests that lists the names `n{at}.example` of `range`, each at `n{at}`.
fn listing(range: std::ops::Range<usize>) -> Catalog {
    let names: Vec<(String, String)> = range
        .map(|at| (format!("n{at}"), format!("n{at}.example")))
        .collect();
    let members: Vec<(&str, &str)> = names
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    read(&members, "")
}

/// The window. 400 new names, 60 to a plan, 6 plans to a window of 24 hours, 50,000 free rows,
/// every plan released, each new name given its row at once: no window adds more than
/// `NEW_APEXES` names, and a plan meets the window while the free rows are far above the reserve.
/// Break: ignore `added_in_window` in `Budget::new`.
#[test]
fn a_window_adds_at_most_new_apexes_names() {
    let mut world = World::new(&["."]).max_members(200);
    let start = 50_000;
    let mut met = false;
    for window in 0..3 {
        world.added = 0;
        for step in 0..6 {
            let from = ((window * 6 + step) * 60) % 400;
            let catalog = listing(from..(from + 60).min(400));
            world.free = start - world.rows.len();
            let plan = world.plan(&catalog);
            let planned = planned_of(&plan, 0);
            let budget = planned
                .refused()
                .iter()
                .any(|refusal| *refusal.reason() == Reason::WitnessBudget);
            met |= budget && world.free > WITNESS_RESERVE + 30_000;
            world.added += planned.new_names();
            apply(&mut world, planned, true);
            assert!(
                world.added <= NEW_APEXES,
                "window {window} step {step}: {}",
                world.added
            );
        }
    }
    assert!(met, "no plan met the window");
}

/// The reserve. 10,050 free rows, 20 new names to a plan, windows of 5 plans, every plan
/// released, and each added member takes its row at a drawn later plan, or never where a plan
/// removes it first: the rows in use and the members with no row never leave fewer than
/// `WITNESS_RESERVE` free rows.
/// Breaks: skip the decrement of `left`, and leave out the outstanding rows.
#[test]
fn the_rows_in_use_and_the_loads_to_come_keep_the_reserve() {
    let start = WITNESS_RESERVE + 50;
    let mut met = 0;
    for seed in 1..=50u64 {
        let mut draw = Draw(seed);
        let mut world = World::new(&["."]);
        let mut loads: BTreeMap<usize, Vec<Name<'static>>> = BTreeMap::new();
        let mut next: usize = 0;
        for step in 0..30 {
            if step % 5 == 0 {
                world.added = 0;
            }
            for apex in loads.remove(&step).unwrap_or_default() {
                if world.zones.iter().any(|zone| zone.apex == apex) {
                    world.rows.insert(key_of(&apex));
                }
            }
            let kept = draw.below(20);
            let catalog = listing(next.saturating_sub(kept)..next + 20);
            next += 20;
            world.free = start - world.rows.len();
            let plan = world.plan(&catalog);
            let planned = planned_of(&plan, seed);
            met += planned.refused().len();
            world.added += planned.new_names();
            apply(&mut world, planned, false);
            for add in planned.add() {
                loads
                    .entry(step + 1 + draw.below(4))
                    .or_default()
                    .push(add.name().clone());
            }
            let waiting = world
                .zones
                .iter()
                .filter(|zone| !world.rows.contains(&key_of(&zone.apex)))
                .count();
            let used = world.rows.len() + waiting;
            assert!(
                used + WITNESS_RESERVE <= start,
                "seed {seed} step {step}: {used} rows in use or to come"
            );
        }
    }
    assert!(met > 100, "{met} names met the reserve");
}

/// The names of the worlds of three catalogs.
const MOVERS: [&str; 6] = [
    "n0.example",
    "n1.example",
    "n2.example",
    "n3.example",
    "n4.example",
    "n5.example",
];

/// The model of the sync of the catalog `catalog` of [`CATALOGS`]: as [`apply`], with the adds as
/// members of `catalog`, and each `after` the last sync of its catalog in `syncs`.
fn apply_in(
    world: &mut World,
    catalog: &str,
    planned: &Planned,
    syncs: &mut Vec<(&'static str, MembersDigest)>,
) {
    let removed: HashSet<&ZoneId> = planned.remove().iter().collect();
    world.zones.retain(|zone| !removed.contains(&zone.id));
    for change in planned.change() {
        let zone = world
            .zones
            .iter_mut()
            .find(|zone| &zone.id == change.id())
            .unwrap();
        let Role::Member {
            catalog: of,
            label,
            groups,
        } = &mut zone.role
        else {
            panic!("{change:?} changes a member");
        };
        if let Some(to) = change.catalog() {
            *of = to.clone();
        }
        if let Some(back) = change.label() {
            *label = back.clone();
        }
        *groups = change.groups().to_vec();
    }
    for add in planned.add() {
        let role = Role::Member {
            catalog: id(catalog),
            label: add.label().clone(),
            groups: add.groups().to_vec(),
        };
        world
            .zones
            .push(InForce::new(add.id().clone(), add.name().clone(), role));
    }
    for (of, digest) in planned.after() {
        assert_eq!(world.digest_of(of.as_str()), *digest, "the after of {of}");
        let (at, _) = CATALOGS.iter().find(|(id, _)| *id == of.as_str()).unwrap();
        syncs.retain(|(id, _)| id != at);
        syncs.push((at, *digest));
    }
}

/// The listing of one catalog of [`CATALOGS`]: each name of `names` at its label, with its target
/// where it has a `coo`.
fn listing_of(catalog: &str, names: &[(&str, String, Option<&str>)]) -> Catalog {
    let mut lines = String::new();
    for (_, octets, to) in names {
        if let Some(to) = to {
            lines.push_str(&format!("coo.{octets}.zones IN PTR {to}.\n"));
        }
    }
    let members: Vec<(&str, &str)> = names
        .iter()
        .map(|(zone, octets, _)| (octets.as_str(), *zone))
        .collect();
    read_at(apex_of(catalog), &members, &lines)
}

/// The order of the plans of each round: a drawn order of the three catalogs.
fn drawn_order(draw: &mut Draw) -> [&'static str; 3] {
    let mut order = [C, X, Z];
    for at in (1..order.len()).rev() {
        order.swap(at, draw.below(at + 1));
    }
    order
}

/// What a plan reached, for the counts of the property.
fn count_reached(
    reached: &mut BTreeMap<&'static str, usize>,
    world: &World,
    catalog: &str,
    reads: &[(&str, Catalog)],
    planned: &Planned,
) {
    let mut bump = |kind| *reached.entry(kind).or_insert(0) += 1;
    for arrived in planned.arrived() {
        bump(if arrived.kept() {
            "row 7 change"
        } else {
            "row 7 replacement"
        });
    }
    let added: HashSet<&ZoneId> = planned.add().iter().map(NewMember::id).collect();
    if planned
        .moving()
        .iter()
        .any(|moving| added.contains(moving.id()))
    {
        bump("add in moving");
    }
    let read = &reads.iter().find(|(of, _)| *of == catalog).unwrap().1;
    for member in read.members() {
        let Some(to) = member.coo() else { continue };
        let Some(held) = world.zones.iter().find(|zone| zone.apex == *member.zone()) else {
            continue;
        };
        let Some((owner, _)) = held.member() else {
            continue;
        };
        if owner.as_str() == catalog {
            continue;
        }
        if name(apex_of(owner.as_str())) == *to {
            bump("p2 silence");
            assert!(
                planned
                    .refused()
                    .iter()
                    .all(|refused| refused.name() != member.zone()),
                "{catalog} refuses {held:?}, which moved to the target of its coo"
            );
        }
        let listed_back = reads
            .iter()
            .filter(|(of, _)| *of == owner.as_str())
            .flat_map(|(_, read)| read.members())
            .any(|listed| {
                listed.zone() == member.zone() && listed.coo() == Some(&name(apex_of(catalog)))
            });
        if listed_back {
            bump("p1 stop");
            assert!(
                planned
                    .change()
                    .iter()
                    .all(|change| change.id() != &held.id)
                    && planned
                        .arrived()
                        .iter()
                        .all(|arrived| arrived.was() != &held.id)
                    && !planned.remove().contains(&held.id),
                "{catalog} takes {held:?} with a coo of its own"
            );
        }
    }
}

/// Over worlds of three catalogs that list the same names, each at a drawn label, with a drawn
/// `coo` to another catalog: each round plans the three in a drawn order, and the model applies
/// each plan before the next, a plan that waits as if released. After three rounds, a fourth round
/// plans nothing for any catalog. No plan is past a bound. Beside it, a fixed ring of three, a
/// fixed loop of two and a fixed loop of two at two labels settle in all six orders, with no move
/// at all. Break: leave the loop guard out
/// of row 7, so the fixed ring and the loop never settle.
#[test]
fn the_plans_of_three_catalogs_settle() {
    let settle = |mut world: World,
                  reads: &[(&str, Catalog)],
                  order: &mut dyn FnMut() -> [&'static str; 3],
                  reached: &mut BTreeMap<&'static str, usize>,
                  context: &str| {
        let mut syncs: Vec<(&'static str, MembersDigest)> = Vec::new();
        for round in 0..4 {
            for catalog in order() {
                // A catalog that lists nothing in the case plans nothing.
                if reads.iter().all(|(of, _)| *of != catalog) {
                    continue;
                }
                let plan = plan_in(&world, catalog, reads, &syncs);
                let Some(planned) = plan.planned() else {
                    panic!("{context}: {catalog} is past a bound: {plan:?}");
                };
                if round == 3 {
                    assert!(
                        planned.is_empty(),
                        "{context}: round 4 of {catalog}: {plan:?}"
                    );
                    continue;
                }
                count_reached(reached, &world, catalog, reads, planned);
                apply_in(&mut world, catalog, planned, &mut syncs);
            }
        }
    };
    let mut reached = BTreeMap::new();
    for seed in 1..=800u64 {
        let mut draw = Draw(seed);
        let mut world = catalogs_world();
        let mut names: Vec<Vec<(&str, String, Option<&str>)>> = vec![Vec::new(); 3];
        for (index, zone) in MOVERS.iter().enumerate() {
            for listed in &mut names {
                if draw.below(3) == 0 {
                    continue;
                }
                let to = match draw.below(4) {
                    0 => Some(apex_of(CATALOGS[draw.below(3)].0)),
                    1 => Some("other.invalid"),
                    _ => None,
                };
                listed.push((zone, format!("l{index}v{}", draw.below(2)), to));
            }
            match draw.below(5) {
                0 => world = world.zone(&format!("z{index}"), zone, Role::Zone),
                1 | 2 => {
                    let (catalog, _) = CATALOGS[draw.below(3)];
                    let octets = format!("l{index}v{}", draw.below(2));
                    world = world.member_in(catalog, zone, &octets, &[]);
                }
                _ => {}
            }
        }
        let reads: Vec<(&str, Catalog)> = CATALOGS
            .iter()
            .zip(&names)
            .map(|((catalog, apex), listed)| {
                // A catalog never names itself in a `coo`: the reader refuses it.
                let listed: Vec<_> = listed
                    .iter()
                    .map(|(zone, octets, to)| (*zone, octets.clone(), to.filter(|to| to != apex)))
                    .collect();
                (*catalog, listing_of(catalog, &listed))
            })
            .collect();
        let mut order = || drawn_order(&mut draw);
        settle(
            world,
            &reads,
            &mut order,
            &mut reached,
            &format!("seed {seed}"),
        );
    }
    for kind in [
        "row 7 change",
        "row 7 replacement",
        "p1 stop",
        "p2 silence",
        "add in moving",
    ] {
        assert!(
            reached.get(kind).is_some_and(|count| *count > 50),
            "{kind}: {reached:?}"
        );
    }
    // The fixed ring C to X to Z to C, and the loop of two C and X, with the member in C.
    let m = |to: &str| vec![("n0.example", String::from("m"), Some(apex_of(to)))];
    let ring = [
        (C, listing_of(C, &m(X))),
        (X, listing_of(X, &m(Z))),
        (Z, listing_of(Z, &m(C))),
    ];
    let pair = [(C, listing_of(C, &m(X))), (X, listing_of(X, &m(C)))];
    // A loop of two where X lists the member at another label, so each move would be a
    // replacement.
    let other_label = vec![("n0.example", String::from("k"), Some(apex_of(C)))];
    let relabeled = [(C, listing_of(C, &m(X))), (X, listing_of(X, &other_label))];
    let orders = [
        [C, X, Z],
        [C, Z, X],
        [X, C, Z],
        [X, Z, C],
        [Z, C, X],
        [Z, X, C],
    ];
    for reads in [&ring[..], &pair[..], &relabeled[..]] {
        for fixed in orders {
            let world = catalogs_world().member_in(C, "n0.example", "m", &[]);
            let mut order = || fixed;
            let mut none = BTreeMap::new();
            settle(world, reads, &mut order, &mut none, &format!("{fixed:?}"));
            assert!(
                !none.contains_key("row 7 change") && !none.contains_key("row 7 replacement"),
                "{fixed:?}: {none:?}"
            );
        }
    }
}
