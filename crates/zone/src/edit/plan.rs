//! The planner of a record change: which lines act, and with which lifetime, judged against the
//! zone before the request (ADR-095 Decision 3), and `Zone::edit`, which plans and then applies.

use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

use dns_proto::{Name, Record, RecordType, Ttl};

use super::engine::{Act, Step, Steps};
use super::{Edit, EditError, EditLine, EditList, EditRefusal, Item};
use crate::update::Applied;
use crate::{RecordKey, SerialScheme, Zone, key_of, record_key};

/// Whether a line acted, or was in effect already (ADR-095 Decision 2, "applied" and "in_effect").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Acted,
    InEffect,
}

/// The outcome of each line of a request, in the order of the fingerprint: every add in the order
/// sent, then every removal, and so on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcomes(Vec<(EditList, Outcome)>);

impl Outcomes {
    pub fn lines(&self) -> &[(EditList, Outcome)] {
        &self.0
    }

    /// Whether every line was in effect already.
    pub fn unchanged(&self) -> bool {
        self.0
            .iter()
            .all(|(_, outcome)| *outcome == Outcome::InEffect)
    }
}

/// What a record change did to a zone.
#[derive(Debug)]
pub enum Edited {
    /// Every line was in effect already: nothing to journal, and the serial stays.
    Unchanged { outcomes: Outcomes, serial: u32 },
    /// One line at least acted: the zone after, and the change for the journal, which moves the
    /// serial once. Boxed, because a zone is large beside the outcomes alone.
    Applied {
        applied: Box<Applied>,
        outcomes: Outcomes,
    },
}

/// The lines that act, and the outcome of each line.
#[derive(Debug)]
pub(crate) struct Plan {
    pub(crate) outcomes: Outcomes,
    pub(crate) steps: Vec<Step>,
}

/// One set: the key of its owner and its type.
type SetKey = (Vec<u8>, RecordType);

/// What the zone holds at the names of a request, before it.
struct Before<'z> {
    served: HashSet<RecordKey>,
    /// The records of each set served, and its lifetime (one per set, as a zone holds it).
    sets: HashMap<SetKey, (usize, Ttl)>,
    off: HashMap<RecordKey, &'z Record<'static>>,
}

impl<'z> Before<'z> {
    /// The records at each owner of `edit` and at the apex, served and turned off. The work is the
    /// records at those names and one pass over the list of records turned off.
    fn of(zone: &'z Zone, edit: &Edit) -> Self {
        let mut owners: HashMap<Vec<u8>, Name<'static>> = HashMap::new();
        owners.insert(key_of(zone.apex()), zone.apex().clone());
        for line in edit.each() {
            let owner = owner_of(edit, line);
            owners.entry(key_of(owner)).or_insert_with(|| owner.clone());
        }
        let mut served = HashSet::new();
        let mut sets: HashMap<SetKey, (usize, Ttl)> = HashMap::new();
        for owner in owners.values() {
            for record in zone.held_at(owner) {
                served.insert(record_key(record));
                sets.entry((key_of(&record.name), record.record_type()))
                    .or_insert((0, record.ttl))
                    .0 += 1;
            }
        }
        let off = zone
            .turned_off()
            .iter()
            .filter(|record| owners.contains_key(&key_of(&record.name)))
            .map(|record| (record_key(record), record))
            .collect();
        Self { served, sets, off }
    }
}

/// The owner that `line` names.
fn owner_of(edit: &Edit, line: EditLine) -> &Name<'static> {
    match edit.item(line) {
        Some(item) => item.owner(),
        None => &edit.lists().set_ttl[line.index()].owner,
    }
}

/// The set that `line` names.
fn set_of(edit: &Edit, line: EditLine) -> SetKey {
    match edit.item(line) {
        Some(item) => (key_of(item.owner()), item.record_type()),
        None => {
            let item = &edit.lists().set_ttl[line.index()];
            (key_of(&item.owner), item.rtype)
        }
    }
}

/// Plan `edit` against `zone`, with `default_ttl` for a new set that no line gives a lifetime.
///
/// Each line is judged against the zone before the request, never against a part of it applied.
/// The rules run in this order, and among the lines that break one, the line of the lowest rank
/// answers: a name outside the zone; the table of each list (`turned-off`, `absent`); a `set_ttl`
/// item whose set ends empty; two lifetimes of a new set, and an add at another lifetime than its
/// set; and the NS set of the apex that the request leaves empty.
pub(crate) fn plan(zone: &Zone, edit: &Edit, default_ttl: Ttl) -> Result<Plan, EditRefusal> {
    let ranked = edit.ranked();
    if let Some(line) = ranked
        .iter()
        .find(|line| !owner_of(edit, **line).is_subdomain_of(zone.apex()))
    {
        return Err(EditRefusal::OutsideZone { line: *line });
    }
    let before = Before::of(zone, edit);
    let key = |line: EditLine| edit.item(line).map(Item::key);

    // The table of each list (ADR-095 Decision 3).
    let mut acts: HashMap<EditLine, bool> = HashMap::new();
    for line in &ranked {
        let line = *line;
        let acting = match (line.list(), key(line)) {
            (EditList::SetTtl, _) | (_, None) => continue,
            (list, Some(key)) => {
                let served = before.served.contains(&key);
                let off = before.off.contains_key(&key);
                match list {
                    EditList::Add if off => return Err(EditRefusal::TurnedOff { line }),
                    EditList::Add => !served,
                    EditList::Remove => served || off,
                    EditList::TurnOff if off => false,
                    EditList::TurnOn if served => false,
                    EditList::TurnOff | EditList::TurnOn if !served && !off => {
                        return Err(EditRefusal::Absent { line });
                    }
                    EditList::TurnOff | EditList::TurnOn | EditList::SetTtl => true,
                }
            }
        };
        acts.insert(line, acting);
    }

    // How many records each named set holds after the request.
    let mut ends: HashMap<SetKey, usize> = before
        .sets
        .iter()
        .map(|(set, (count, _))| (set.clone(), *count))
        .collect();
    for (line, acting) in &acts {
        if !acting {
            continue;
        }
        let count = ends.entry(set_of(edit, *line)).or_insert(0);
        match line.list() {
            EditList::Add | EditList::TurnOn => *count += 1,
            EditList::TurnOff => *count = count.saturating_sub(1),
            EditList::Remove if key(*line).is_some_and(|key| before.served.contains(&key)) => {
                *count = count.saturating_sub(1);
            }
            _ => {}
        }
    }
    let set_ttl: HashMap<SetKey, Ttl> = edit
        .lists()
        .set_ttl
        .iter()
        .map(|item| ((key_of(&item.owner), item.rtype), item.ttl))
        .collect();
    for line in ranked.iter().filter(|line| line.list() == EditList::SetTtl) {
        let set = set_of(edit, *line);
        if ends.get(&set).copied().unwrap_or(0) == 0 {
            return Err(EditRefusal::Absent { line: *line });
        }
        let ttl = set_ttl[&set];
        let same = before
            .sets
            .get(&set)
            .is_some_and(|(_, served)| *served == ttl);
        acts.insert(*line, !same);
    }

    // The lifetime of each set that an add or a turn on names, as the request leaves it: a set_ttl
    // item, else the lifetime that the zone served the set with, else the lifetimes of its adds
    // and turns on, which must agree, else the default (ADR-095 Decision 3, rules 1 to 4).
    let given = |line: EditLine| -> Option<Ttl> {
        match line.list() {
            EditList::Add => edit.lists().add[line.index()].item.lifetime,
            EditList::TurnOn if acts.get(&line) == Some(&true) => key(line)
                .and_then(|key| before.off.get(&key))
                .map(|record| record.ttl),
            _ => None,
        }
    };
    let mut stated: HashMap<SetKey, Ttl> = HashMap::new();
    for line in ranked
        .iter()
        .filter(|line| matches!(line.list(), EditList::Add | EditList::TurnOn))
    {
        let set = set_of(edit, *line);
        if set_ttl.contains_key(&set) || before.sets.contains_key(&set) {
            continue;
        }
        let Some(ttl) = given(*line) else {
            continue;
        };
        if *stated.entry(set).or_insert(ttl) != ttl {
            return Err(EditRefusal::TwoLifetimes { line: *line });
        }
    }
    let lifetime = |set: &SetKey| -> Ttl {
        set_ttl
            .get(set)
            .or_else(|| before.sets.get(set).map(|(_, ttl)| ttl))
            .or_else(|| stated.get(set))
            .copied()
            .unwrap_or(default_ttl)
    };
    for line in ranked.iter().filter(|line| line.list() == EditList::Add) {
        if let Some(ttl) = given(*line)
            && ttl != lifetime(&set_of(edit, *line))
        {
            return Err(EditRefusal::LifetimeDiffers { line: *line });
        }
    }

    // The NS set of the apex, as the request leaves it.
    let apex_ns = (key_of(zone.apex()), RecordType::NS);
    if ends.get(&apex_ns).copied().unwrap_or(0) == 0 {
        return Err(EditRefusal::LastApexNs);
    }

    let mut steps = Vec::new();
    for line in edit.each() {
        if acts.get(&line) != Some(&true) {
            continue;
        }
        let act = match (line.list(), edit.item(line)) {
            (EditList::Add, Some(item)) => Act::Add(item.record(lifetime(&set_of(edit, line)))),
            (EditList::TurnOn, Some(item)) => {
                Act::TurnOn(item.clone(), lifetime(&set_of(edit, line)))
            }
            (EditList::Remove, Some(item)) => Act::Remove(item.clone()),
            (EditList::TurnOff, Some(item)) => Act::TurnOff(item.clone()),
            _ => {
                let item = &edit.lists().set_ttl[line.index()];
                Act::SetTtl(item.owner.clone(), item.rtype, item.ttl)
            }
        };
        steps.push(Step {
            line,
            octets: edit.octets(line.list())[line.index()].clone(),
            act,
        });
    }
    let outcomes = Outcomes(
        edit.each()
            .map(|line| {
                let outcome = match acts.get(&line) {
                    Some(true) => Outcome::Acted,
                    _ => Outcome::InEffect,
                };
                (line.list(), outcome)
            })
            .collect(),
    );
    Ok(Plan { outcomes, steps })
}

impl Zone {
    /// Apply a record change of the API to this zone (ADR-095).
    ///
    /// Each line acts where the zone is not yet as it says, and is in effect where it already
    /// is. Where every line is in effect, the result is [`Edited::Unchanged`], and the serial
    /// stays. Otherwise the lines that act apply together, in the six steps of the engine, and the
    /// serial moves once by `scheme` at `now`. An add with no lifetime and a turn on take the
    /// lifetime of their set as the request leaves it, and a new set that no line gives one takes
    /// `default_ttl`, the lifetime of an add of the API in `zone.toml` or `[zones]`.
    ///
    /// The refusal `replaces-record` lands with task 4b. Until then an add or a turn on that
    /// replaces a served CNAME, DNAME or WKS record meets the guard of the engine, a change that
    /// does not replay, and no caller in `config` reaches this before 4b.
    pub fn edit(
        &self,
        edit: &Edit,
        scheme: SerialScheme,
        default_ttl: Ttl,
        now: SystemTime,
    ) -> Result<Edited, EditError> {
        self.editable()?;
        let plan = plan(self, edit, default_ttl).map_err(EditError::Refused)?;
        if plan.outcomes.unchanged() {
            return Ok(Edited::Unchanged {
                outcomes: plan.outcomes,
                serial: self.soa().serial,
            });
        }
        let steps = Steps::new(plan.steps, &self.apex);
        let applied = self.apply_steps(&steps, scheme, now)?;
        Ok(Edited::Applied {
            applied: Box::new(applied),
            outcomes: plan.outcomes,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
