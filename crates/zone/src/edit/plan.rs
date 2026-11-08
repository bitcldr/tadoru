//! The planner of a record change: which lines act, and with which lifetime, judged against the
//! zone before the request (ADR-095 Decision 3), and `Zone::edit`, which plans and then applies.

use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

use dns_proto::{Name, Record, RecordType, Ttl};

use super::engine::{Act, Step, Steps};
use super::{
    AddLifetimes, Edit, EditError, EditLine, EditList, EditRefusal, Item, MAX_CHANGE_OCTETS,
    MAX_CHANGE_RECORDS,
};
use crate::journal::{JournalError, Transaction};
use crate::update::{Applied, WKS, wks_head};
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
    /// The records served of each set of a CNAME, a DNAME or a WKS record, which an add can
    /// replace.
    replaceable: HashMap<SetKey, Vec<&'z Record<'static>>>,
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
        let mut replaceable: HashMap<SetKey, Vec<&'z Record<'static>>> = HashMap::new();
        for owner in owners.values() {
            for record in zone.held_at(owner) {
                served.insert(record_key(record));
                let set = (key_of(&record.name), record.record_type());
                if replaces_at_its_name(record.record_type()) {
                    replaceable.entry(set.clone()).or_default().push(record);
                }
                sets.entry(set).or_insert((0, record.ttl)).0 += 1;
            }
        }
        let off = zone
            .turned_off()
            .iter()
            .filter(|record| owners.contains_key(&key_of(&record.name)))
            .map(|record| (record_key(record), record))
            .collect();
        Self {
            served,
            sets,
            replaceable,
            off,
        }
    }
}

/// Whether the NS records that the apex serves as the request leaves them, by their identity,
/// hold one with no expiry time (ADR-334 point 5): those served before, less the removals and the
/// turns off that act, with the adds and the turns on that act. An add is of an identity that the
/// zone does not hold, so it has no notes, and a turn on keeps the notes of its record turned off.
/// A zone with no note has no expiry time, and the rule of the last NS of the apex holds there.
fn keeps_untimed_apex_ns(
    zone: &Zone,
    edit: &Edit,
    before: &Before<'_>,
    acts: &HashMap<EditLine, bool>,
) -> bool {
    if zone.notes.is_empty() {
        return true;
    }
    let apex = key_of(zone.apex());
    let apex_ns = |key: &RecordKey| key.0 == apex && key.1 == RecordType::NS;
    let mut left: HashSet<RecordKey> = before
        .served
        .iter()
        .filter(|key| apex_ns(key))
        .cloned()
        .collect();
    for (line, acting) in acts {
        let Some(key) = edit
            .item(*line)
            .map(Item::key)
            .filter(|key| *acting && apex_ns(key))
        else {
            continue;
        };
        match line.list() {
            EditList::Add | EditList::TurnOn => {
                left.insert(key);
            }
            EditList::Remove | EditList::TurnOff => {
                left.remove(&key);
            }
            EditList::SetTtl => {}
        }
    }
    left.iter().any(|key| zone.expiry_of_key(key).is_none())
}

/// Whether a record of `rtype` replaces another one of its set at its name: a CNAME and a WKS
/// record of the same address and protocol under RFC 2136 (sections 1.1.5 and 3.4.2.2), and a
/// DNAME under RFC 6672 (section 5.2).
fn replaces_at_its_name(rtype: RecordType) -> bool {
    matches!(rtype, RecordType::CNAME | RecordType::DNAME) || rtype == WKS
}

/// Whether `record`, added to its set, replaces `held`, a record of the same set, by the same rule
/// as the working sets of the engine (`wks_head`).
fn replaces(record: &Record<'_>, held: &Record<'_>) -> bool {
    let data = crate::canonical_data(&record.rdata);
    if crate::canonical_data(&held.rdata) == data {
        return false;
    }
    if record.record_type() != WKS {
        return true;
    }
    wks_head(record).is_some() && wks_head(record) == wks_head(held)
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

/// Plan `edit` against `zone`, with `lifetimes` for a new set that no line gives a lifetime.
///
/// Each line is judged against the zone before the request, never against a part of it applied.
/// The rules run in this order, and among the lines that break one, the line of the lowest rank
/// answers: a name outside the zone; the table of each list (`turned-off`, `absent`); a `set_ttl`
/// item whose set ends empty; two lifetimes of a new set, and an add at another lifetime than its
/// set; the NS set of the apex that the request leaves empty (`last-apex-ns`); and the NS set of
/// the apex that it leaves with no record without an expiry time (`apex-ns-expiry`, ADR-334 point
/// 5). The rules of the engine, a CNAME beside data, the zone after and the size of the change,
/// come after them.
pub(crate) fn plan(zone: &Zone, edit: &Edit, lifetimes: AddLifetimes) -> Result<Plan, EditRefusal> {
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
    // and turns on, which must agree, else the default of its type (ADR-095 Decision 3, rules 1
    // to 4, and ADR-334 point 9 for the type NS).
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
            .unwrap_or_else(|| lifetimes.of(set.1))
    };
    for line in ranked.iter().filter(|line| line.list() == EditList::Add) {
        if let Some(ttl) = given(*line)
            && ttl != lifetime(&set_of(edit, *line))
        {
            return Err(EditRefusal::LifetimeDiffers { line: *line });
        }
    }

    // An add or a turn on of a CNAME, a DNAME or a WKS record that replaces a record that the zone
    // serves and that the request does not remove or turn off (ADR-095 Decision 3). Two lines of
    // the request that replace each other are refused alone (ADR-158).
    let gone: HashSet<RecordKey> = acts
        .iter()
        .filter(|(line, acting)| {
            **acting && matches!(line.list(), EditList::Remove | EditList::TurnOff)
        })
        .filter_map(|(line, _)| key(*line))
        .collect();
    for line in ranked.iter().filter(|line| {
        matches!(line.list(), EditList::Add | EditList::TurnOn) && acts.get(*line) == Some(&true)
    }) {
        let Some(item) = edit.item(*line) else {
            continue;
        };
        let record = item.record(Ttl::ZERO);
        let Some(held) = before.replaceable.get(&set_of(edit, *line)) else {
            continue;
        };
        if held
            .iter()
            .any(|held| !gone.contains(&record_key(held)) && replaces(&record, held))
        {
            return Err(EditRefusal::ReplacesRecord { line: *line });
        }
    }

    // The NS set of the apex, as the request leaves it.
    let apex_ns = (key_of(zone.apex()), RecordType::NS);
    if ends.get(&apex_ns).copied().unwrap_or(0) == 0 {
        return Err(EditRefusal::LastApexNs);
    }
    if !keeps_untimed_apex_ns(zone, edit, &before, &acts) {
        return Err(EditRefusal::ApexNsExpiry);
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
    /// the lifetime of its type in `lifetimes`, from `zone.toml` or `[zones]`.
    pub fn edit(
        &self,
        edit: &Edit,
        scheme: SerialScheme,
        lifetimes: AddLifetimes,
        now: SystemTime,
    ) -> Result<Edited, EditError> {
        self.editable()?;
        let plan = plan(self, edit, lifetimes).map_err(EditError::Refused)?;
        if plan.outcomes.unchanged() {
            return Ok(Edited::Unchanged {
                outcomes: plan.outcomes,
                serial: self.soa().serial,
            });
        }
        let steps = Steps::new(plan.steps, &self.apex);
        let applied = self.apply_steps(&steps, scheme, now)?;
        self.capped(&applied)?;
        Ok(Edited::Applied {
            applied: Box::new(applied),
            outcomes: plan.outcomes,
        })
    }
}

impl Zone {
    /// The cap of the change of a record change, after the zone after is built, in the order of
    /// ADR-095 Decision 5 (steps 8 and 9): [`MAX_CHANGE_RECORDS`] records in its four lists, and
    /// [`MAX_CHANGE_OCTETS`] octets in its frame of the journal. One `set_ttl` item retimes a whole
    /// set, so the change is capped on its own.
    fn capped(&self, applied: &Applied) -> Result<(), EditError> {
        let change = &applied.change;
        let records = change.removed.len()
            + change.added.len()
            + change.off_removed.len()
            + change.off_added.len();
        if records > MAX_CHANGE_RECORDS {
            return Err(EditError::Refused(EditRefusal::ChangeTooLarge {
                records,
                octets: None,
            }));
        }
        let serials = (self.soa().serial, applied.zone.soa().serial);
        let mut frame = Vec::new();
        match Transaction::change(0, serials, 0, [0; 16], change)
            .and_then(|transaction| transaction.write(&mut frame))
        {
            Ok(_) if frame.len() <= MAX_CHANGE_OCTETS => Ok(()),
            Ok(_) => Err(EditError::Refused(EditRefusal::ChangeTooLarge {
                records,
                octets: Some(frame.len()),
            })),
            Err(JournalError::TooLong { octets }) => {
                Err(EditError::Refused(EditRefusal::ChangeTooLarge {
                    records,
                    octets: Some(octets),
                }))
            }
            Err(JournalError::TooManyRecords { .. }) => {
                Err(EditError::Refused(EditRefusal::ChangeTooLarge {
                    records,
                    octets: None,
                }))
            }
            // A record with no wire form, which the checks of the request keep out: a defect of
            // this build, at the record that does not write.
            Err(
                JournalError::Record { name, rtype, .. }
                | JournalError::TimeUnwritten { name, rtype },
            ) => Err(EditError::Unreplayable { name, rtype }),
            // A mark, which a change is not: a defect of this build.
            Err(JournalError::MarkHoldsRecords { .. } | JournalError::FreezeMovesSerial { .. }) => {
                Err(EditError::Unreplayable {
                    name: self.apex.clone(),
                    rtype: RecordType::SOA,
                })
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
