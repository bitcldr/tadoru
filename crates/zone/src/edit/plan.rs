//! The planner of a record change: which lines act, and with which lifetime, judged against the
//! zone before the request, and `Zone::edit`, which plans and then applies.

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use dns_proto::Serial;
use dns_proto::{Name, Record, RecordType, Ttl};

use super::engine::{Act, Step, Steps};
use super::{
    AddLifetimes, Edit, EditError, EditLine, EditList, EditRefusal, Item, MAX_CHANGE_OCTETS,
    MAX_CHANGE_RECORDS, NoteField, record_octets,
};
use crate::journal::{JournalError, Noted, Transaction};
use crate::update::{Applied, WKS, wks_head};
use crate::{Expiry, Notes, RecordKey, SerialScheme, Zone, key_of, record_key};

/// Whether a line acted, or was in effect already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Acted,
    InEffect,
}

/// The outcome of each line of a request, in the order of the fingerprint: every add in the order
/// sent, then every removal, and so on, and how many served records the replace items take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcomes {
    lines: Vec<(EditList, Outcome)>,
    taken: usize,
}

impl Outcomes {
    pub fn lines(&self) -> &[(EditList, Outcome)] {
        &self.lines
    }

    /// Whether every line was in effect already.
    pub fn unchanged(&self) -> bool {
        self.lines
            .iter()
            .all(|(_, outcome)| *outcome == Outcome::InEffect)
    }

    /// How many served records the replace items take, which no line of the request names.
    /// The count `removed` of the merge of a file. A retime takes none, and
    /// neither does the SOA that the serial moves, so the removals of the change are no count of
    /// it.
    pub fn taken(&self) -> usize {
        self.taken
    }
}

/// What a record change did to a zone.
#[derive(Debug)]
pub enum Edited {
    /// Every line was in effect already: nothing to journal, and the serial stays.
    Unchanged { outcomes: Outcomes, serial: Serial },
    /// One line at least acted: the zone after, and the change for the journal, which moves the
    /// serial once. A change of notes alone keeps the serial, as a frame of notes alone does.
    /// Boxed, because a zone is large beside the outcomes alone.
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
    /// The notes that act, each with the record as the zone after holds it and its notes after,
    /// in the order of their octets, so two orders of one request make one frame.
    pub(crate) noted: Vec<Noted>,
}

/// One set: the key of its owner and its type.
type SetKey = (Vec<u8>, RecordType);

/// What the zone holds at the names of a request, before it.
struct Before<'z> {
    served: HashSet<RecordKey>,
    /// The records of each set served, and its lifetime (one per set, as a zone holds it).
    sets: HashMap<SetKey, (usize, Ttl)>,
    /// The records served of each set: those that a replace takes, and those of a CNAME, a DNAME
    /// or a WKS record that an add can replace.
    records: HashMap<SetKey, Vec<&'z Record<'static>>>,
    off: HashMap<RecordKey, &'z Record<'static>>,
}

impl<'z> Before<'z> {
    /// The records at each owner of `edit` and at the apex, served and turned off. The work is the
    /// records at those names and one pass over the list of records turned off.
    fn of(zone: &'z Zone, edit: &Edit) -> Self {
        let mut owners: HashMap<Vec<u8>, Name<'static>> = HashMap::new();
        owners.insert(key_of(zone.apex()), zone.apex().clone());
        for (owner, _) in edit.each().filter_map(|line| named(edit, line)) {
            owners.entry(key_of(owner)).or_insert_with(|| owner.clone());
        }
        let mut served = HashSet::new();
        let mut sets: HashMap<SetKey, (usize, Ttl)> = HashMap::new();
        let mut records: HashMap<SetKey, Vec<&'z Record<'static>>> = HashMap::new();
        for owner in owners.values() {
            for record in zone.held_at(owner) {
                served.insert(record_key(record));
                let set = (key_of(&record.name), record.record_type());
                records.entry(set.clone()).or_default().push(record);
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
            records,
            off,
        }
    }
}

/// Whether the NS records that the apex serves as the request leaves them, by their identity,
/// hold one with no expiry time: those served before, less the removals and the
/// turns off that act and the records that a replace takes (`taken`), with the adds and the turns
/// on that act. Each is judged with its expiry time after the request: that of its note in
/// `expiry`, else its own. An add is of an identity that the zone does not hold, so it has no
/// notes, and a turn on keeps the notes of its record turned off. A zone with no note, and a
/// request that sets no time, keep the rule of the last NS of the apex alone. The answer is the
/// apex NS records left, or `None` where one of them has no expiry time.
fn untimed_apex_ns(
    zone: &Zone,
    edit: &Edit,
    (before, acts): (&Before<'_>, &HashMap<EditLine, bool>),
    taken: &HashSet<RecordKey>,
    expiry: &HashMap<RecordKey, Option<Expiry>>,
) -> Option<HashSet<RecordKey>> {
    let timed = expiry.values().any(Option::is_some);
    if zone.notes.is_empty() && !timed {
        return None;
    }
    let apex = key_of(zone.apex());
    let apex_ns = |key: &RecordKey| key.0 == apex && key.1 == RecordType::NS;
    let mut left: HashSet<RecordKey> = before
        .served
        .iter()
        .filter(|key| apex_ns(key) && !taken.contains(*key))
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
            EditList::SetTtl | EditList::Replace | EditList::Notes => {}
        }
    }
    let after = |key: &RecordKey| match expiry.get(key) {
        Some(noted) => *noted,
        None => zone.expiry_of_key(key),
    };
    match left.iter().any(|key| after(key).is_none()) {
        true => None,
        false => Some(left),
    }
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

/// The owner and the type that `line` names, or `None` past its list.
fn named(edit: &Edit, line: EditLine) -> Option<(&Name<'static>, RecordType)> {
    edit.lists().named(line)
}

/// The set that `line` names, or `None` past its list.
fn set_of(edit: &Edit, line: EditLine) -> Option<SetKey> {
    named(edit, line).map(|(owner, rtype)| (key_of(owner), rtype))
}

/// Whether `line` is of one of the four lists of records, which name a record of a replaced set
/// so that the replace keeps it.
fn names_a_record(line: EditLine) -> bool {
    matches!(
        line.list(),
        EditList::Add | EditList::Remove | EditList::TurnOff | EditList::TurnOn
    )
}

/// Plan `edit` against `zone`, with `lifetimes` for a new set that no line gives a lifetime.
///
/// Each line is judged against the zone before the request, never against a part of it applied. The
/// rules run in this order, and among the lines that break one, the line of the lowest rank
/// answers: a name outside the zone; the table of each list (`turned-off`, `absent`); a `set_ttl`
/// item whose set ends empty, the records that a replace takes counted; two lifetimes of a new set,
/// and an add at another lifetime than its set; an add that replaces a served record that stays
/// (`replaces-record`); the NS set of the apex that the request leaves empty (`last-apex-ns`); and
/// the NS set of the apex that it leaves with no record without an expiry time (`apex-ns-expiry`).
/// The rules of the engine, a CNAME beside data, the zone after and the size of the change, come
/// after them.
///
/// A replace takes each served record of its set that no line of `add`,
/// `remove`, `turn_off` or `turn_on` names, with the other removals. Its records turned off stay
/// off. The lifetime of a replaced set is its `set_ttl` item, else the lifetime that its adds
/// state, else the lifetime that the zone served it with, else the default of its type: a turn on
/// states none there. Where a served record of a replaced set stays and the set takes another
/// lifetime than the zone served it with, and no `set_ttl` item names it, the replace retimes it.
/// A replace acts where it takes a record or retimes its set, and is in effect
/// otherwise.
pub(crate) fn plan(
    zone: &Zone,
    edit: &Edit,
    lifetimes: AddLifetimes,
    now: SystemTime,
) -> Result<Plan, EditRefusal> {
    let ranked = edit.ranked();
    outside_zone(zone, edit, &ranked)?;
    let before = Before::of(zone, edit);

    // The table of each list.
    let mut acts = table(edit, &ranked, &before)?;
    let Taken {
        replaced,
        taken,
        taken_keys,
        taken_by,
    } = taken_by_replaces(edit, &ranked, &before);
    let ends = ends_of(edit, &before, &acts, &taken);
    let set_ttl = set_ttls(edit, &ranked, &before, &ends, &mut acts)?;

    // The lifetime of each set that an add or a turn on names, as the request leaves it. A set that
    // no replace names takes a set_ttl item, else the lifetime that the zone served the set with,
    // else the lifetimes of its adds and turns on, which must agree, else the default of its type.
    // A replaced set takes a set_ttl item, else the lifetime of its adds that state one, which the
    // request alone made agree, else the lifetime served, else the default.
    let Stated {
        stated,
        stated_in_replaced,
    } = stated_lifetimes(edit, &ranked, &before, &acts, &replaced, &set_ttl)?;
    let lifetime = |set: &SetKey| -> Ttl {
        set_ttl
            .get(set)
            .or_else(|| stated_in_replaced.get(set))
            .or_else(|| before.sets.get(set).map(|(_, ttl)| ttl))
            .or_else(|| stated.get(set))
            .copied()
            .unwrap_or_else(|| lifetimes.of(set.1))
    };
    adds_at_lifetime(edit, &ranked, &before, &acts, &lifetime)?;
    let gone = gone_of(edit, &acts, &taken_keys);
    let retimed = retimed_of(&before, &replaced, &set_ttl, &gone, &lifetime);
    replace_outcomes(&ranked, &taken_by, &retimed, &mut acts);
    replaces_record(edit, &ranked, &before, &acts, &gone)?;
    let notes = notes_left(zone, edit, &ranked, &before, &acts, &taken_keys)?;
    let NotesAfter {
        after_notes,
        expiry_after,
        first_timed,
    } = judged_notes(zone, edit, &notes, &mut acts, now)?;

    // The NS set of the apex, as the request leaves it.
    let apex_ns = (key_of(zone.apex()), RecordType::NS);
    if ends.get(&apex_ns).copied().unwrap_or(0) == 0 {
        return Err(EditRefusal::LastApexNs);
    }
    if let Some(left) = untimed_apex_ns(zone, edit, (&before, &acts), &taken_keys, &expiry_after) {
        // The note of the lowest rank that gives a time to an NS that the apex serves after the
        // request and that had none, where one does. A note that
        // keeps or moves a time takes no NS without a time away.
        let line = notes.iter().copied().find(|line| {
            first_timed.contains(line)
                && line_key(edit, *line).is_some_and(|key| left.contains(&key))
        });
        return Err(EditRefusal::ApexNsExpiry { line });
    }

    let steps = steps_of(edit, &acts, &taken_by, &retimed, &lifetime);
    let noted = noted_of(
        edit,
        &ranked,
        &before,
        &acts,
        &notes,
        &after_notes,
        &lifetime,
    );
    let outcomes = outcomes_of(edit, &acts, taken.len());
    Ok(Plan {
        outcomes,
        steps,
        noted: noted.into_iter().map(|(_, noted)| noted).collect(),
    })
}

/// The identity of the record that `line` names, or `None` past its list or for a line that names
/// no record.
fn line_key(edit: &Edit, line: EditLine) -> Option<RecordKey> {
    edit.item(line).map(Item::key)
}

/// `outside-zone` for the line of the lowest rank that names a record outside the zone.
fn outside_zone(zone: &Zone, edit: &Edit, ranked: &[EditLine]) -> Result<(), EditRefusal> {
    if let Some(line) = ranked.iter().find(|line| {
        named(edit, **line).is_some_and(|(owner, _)| !owner.is_subdomain_of(zone.apex()))
    }) {
        return Err(EditRefusal::OutsideZone { line: *line });
    }
    Ok(())
}

/// The table of each list: whether each line of a record acts, judged against the zone before
/// the request, or `turned-off` and `absent`.
fn table(
    edit: &Edit,
    ranked: &[EditLine],
    before: &Before<'_>,
) -> Result<HashMap<EditLine, bool>, EditRefusal> {
    let mut acts: HashMap<EditLine, bool> = HashMap::new();
    for line in ranked {
        let line = *line;
        let acting = match (line.list(), line_key(edit, line)) {
            (EditList::SetTtl | EditList::Replace | EditList::Notes, _) | (_, None) => continue,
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
                    EditList::TurnOff
                    | EditList::TurnOn
                    | EditList::SetTtl
                    | EditList::Replace
                    | EditList::Notes => true,
                }
            }
        };
        acts.insert(line, acting);
    }
    Ok(acts)
}

/// What the replaces of a request take: the set of each replace, the served records that each
/// takes, their identities, and the records grouped by the replace that takes them.
struct Taken<'z> {
    replaced: HashMap<SetKey, EditLine>,
    taken: Vec<(EditLine, &'z Record<'static>)>,
    taken_keys: HashSet<RecordKey>,
    taken_by: HashMap<EditLine, Vec<&'z Record<'static>>>,
}

fn taken_by_replaces<'z>(edit: &Edit, ranked: &[EditLine], before: &Before<'z>) -> Taken<'z> {
    // The served records that each replace takes: those of its set that no record line names,
    // whether that line acts or not.
    let named_records: HashSet<RecordKey> = edit
        .each()
        .filter(|line| names_a_record(*line))
        .filter_map(|line| line_key(edit, line))
        .collect();
    let mut replaced: HashMap<SetKey, EditLine> = HashMap::new();
    let mut taken: Vec<(EditLine, &Record<'static>)> = Vec::new();
    for line in ranked
        .iter()
        .filter(|line| line.list() == EditList::Replace)
    {
        let Some(set) = set_of(edit, *line) else {
            continue;
        };
        let held = before.records.get(&set).into_iter().flatten();
        taken.extend(
            held.filter(|record| !named_records.contains(&record_key(record)))
                .map(|record| (*line, *record)),
        );
        replaced.insert(set, *line);
    }
    let taken_keys: HashSet<RecordKey> =
        taken.iter().map(|(_, record)| record_key(record)).collect();
    // The records that each replace takes, grouped once, so the outcome and the steps of a replace
    // read its own records and not every record taken.
    let mut taken_by: HashMap<EditLine, Vec<&Record<'static>>> = HashMap::new();
    for (line, record) in &taken {
        taken_by.entry(*line).or_default().push(*record);
    }
    Taken {
        replaced,
        taken,
        taken_keys,
        taken_by,
    }
}

/// How many records each named set holds after the request.
fn ends_of(
    edit: &Edit,
    before: &Before<'_>,
    acts: &HashMap<EditLine, bool>,
    taken: &[(EditLine, &Record<'static>)],
) -> HashMap<SetKey, usize> {
    let mut ends: HashMap<SetKey, usize> = before
        .sets
        .iter()
        .map(|(set, (count, _))| (set.clone(), *count))
        .collect();
    for (line, acting) in acts {
        let Some(set) = set_of(edit, *line).filter(|_| *acting) else {
            continue;
        };
        let count = ends.entry(set).or_insert(0);
        match line.list() {
            EditList::Add | EditList::TurnOn => *count += 1,
            EditList::TurnOff => *count = count.saturating_sub(1),
            EditList::Remove
                if line_key(edit, *line).is_some_and(|key| before.served.contains(&key)) =>
            {
                *count = count.saturating_sub(1);
            }
            _ => {}
        }
    }
    for (_, record) in taken {
        let count = ends
            .entry((key_of(&record.name), record.record_type()))
            .or_insert(0);
        *count = count.saturating_sub(1);
    }
    ends
}

/// The lifetime of each `set_ttl` item by its set, `absent` for one whose set ends empty, and the
/// outcome of each in `acts`.
fn set_ttls(
    edit: &Edit,
    ranked: &[EditLine],
    before: &Before<'_>,
    ends: &HashMap<SetKey, usize>,
    acts: &mut HashMap<EditLine, bool>,
) -> Result<HashMap<SetKey, Ttl>, EditRefusal> {
    let set_ttl: HashMap<SetKey, Ttl> = edit
        .lists()
        .set_ttl
        .iter()
        .map(|item| ((key_of(&item.owner), item.rtype), item.ttl))
        .collect();
    for line in ranked.iter().filter(|line| line.list() == EditList::SetTtl) {
        let Some((set, ttl)) =
            set_of(edit, *line).and_then(|set| set_ttl.get(&set).map(|ttl| (set, *ttl)))
        else {
            continue;
        };
        if ends.get(&set).copied().unwrap_or(0) == 0 {
            return Err(EditRefusal::Absent { line: *line });
        }
        let same = before
            .sets
            .get(&set)
            .is_some_and(|(_, served)| *served == ttl);
        acts.insert(*line, !same);
    }
    Ok(set_ttl)
}

/// The lifetime that `line` states for its set: that of an add, or that of the record turned off
/// that a turn on that acts brings back.
fn given(
    edit: &Edit,
    before: &Before<'_>,
    acts: &HashMap<EditLine, bool>,
    line: EditLine,
) -> Option<Ttl> {
    match line.list() {
        EditList::Add => edit
            .lists()
            .add
            .get(line.index())
            .and_then(|sent| sent.item.lifetime),
        EditList::TurnOn if acts.get(&line) == Some(&true) => line_key(edit, line)
            .and_then(|key| before.off.get(&key))
            .map(|record| record.ttl),
        _ => None,
    }
}

/// The lifetimes that the adds and the turns on of a request state for their sets: of a set that
/// no replace names and that no `set_ttl` item or served set gives one, and the first that an add
/// states of each replaced set.
struct Stated {
    stated: HashMap<SetKey, Ttl>,
    stated_in_replaced: HashMap<SetKey, Ttl>,
}

/// The lifetimes that the request states, or `two-lifetimes` where the adds and the turns on of
/// a new set disagree.
fn stated_lifetimes(
    edit: &Edit,
    ranked: &[EditLine],
    before: &Before<'_>,
    acts: &HashMap<EditLine, bool>,
    replaced: &HashMap<SetKey, EditLine>,
    set_ttl: &HashMap<SetKey, Ttl>,
) -> Result<Stated, EditRefusal> {
    let mut stated: HashMap<SetKey, Ttl> = HashMap::new();
    let mut stated_in_replaced: HashMap<SetKey, Ttl> = HashMap::new();
    for line in ranked
        .iter()
        .filter(|line| matches!(line.list(), EditList::Add | EditList::TurnOn))
    {
        let Some(set) = set_of(edit, *line) else {
            continue;
        };
        if replaced.contains_key(&set) {
            if let Some(ttl) =
                given(edit, before, acts, *line).filter(|_| line.list() == EditList::Add)
            {
                stated_in_replaced.entry(set).or_insert(ttl);
            }
            continue;
        }
        if set_ttl.contains_key(&set) || before.sets.contains_key(&set) {
            continue;
        }
        let Some(ttl) = given(edit, before, acts, *line) else {
            continue;
        };
        if *stated.entry(set).or_insert(ttl) != ttl {
            return Err(EditRefusal::TwoLifetimes { line: *line });
        }
    }
    Ok(Stated {
        stated,
        stated_in_replaced,
    })
}

/// `lifetime-differs` for an add whose lifetime is not that of its set as the request leaves it.
fn adds_at_lifetime(
    edit: &Edit,
    ranked: &[EditLine],
    before: &Before<'_>,
    acts: &HashMap<EditLine, bool>,
    lifetime: &impl Fn(&SetKey) -> Ttl,
) -> Result<(), EditRefusal> {
    for line in ranked.iter().filter(|line| line.list() == EditList::Add) {
        if let (Some(ttl), Some(set)) = (given(edit, before, acts, *line), set_of(edit, *line))
            && ttl != lifetime(&set)
        {
            return Err(EditRefusal::LifetimeDiffers { line: *line });
        }
    }
    Ok(())
}

fn gone_of(
    edit: &Edit,
    acts: &HashMap<EditLine, bool>,
    taken_keys: &HashSet<RecordKey>,
) -> HashSet<RecordKey> {
    // What leaves the zone or goes off: the removals and the turns off that act, and the records
    // that a replace takes.
    let gone: HashSet<RecordKey> = acts
        .iter()
        .filter(|(line, acting)| {
            **acting && matches!(line.list(), EditList::Remove | EditList::TurnOff)
        })
        .filter_map(|(line, _)| line_key(edit, *line))
        .chain(taken_keys.iter().cloned())
        .collect();
    gone
}

fn retimed_of(
    before: &Before<'_>,
    replaced: &HashMap<SetKey, EditLine>,
    set_ttl: &HashMap<SetKey, Ttl>,
    gone: &HashSet<RecordKey>,
    lifetime: &impl Fn(&SetKey) -> Ttl,
) -> HashSet<EditLine> {
    // The retime of a replaced set whose served record stays, at another lifetime than the zone
    // served it with, where no set_ttl item names it. Then each outcome of a
    // replace: it acts where it takes a record or retimes its set.
    let mut retimed: HashSet<EditLine> = HashSet::new();
    for (set, line) in replaced {
        let Some((_, served)) = before.sets.get(set) else {
            continue;
        };
        let stays = || {
            before
                .records
                .get(set)
                .into_iter()
                .flatten()
                .any(|record| !gone.contains(&record_key(record)))
        };
        if !set_ttl.contains_key(set) && lifetime(set) != *served && stays() {
            retimed.insert(*line);
        }
    }
    retimed
}

/// The outcome of each replace: it acts where it takes a record or retimes its set.
fn replace_outcomes(
    ranked: &[EditLine],
    taken_by: &HashMap<EditLine, Vec<&Record<'static>>>,
    retimed: &HashSet<EditLine>,
    acts: &mut HashMap<EditLine, bool>,
) {
    for line in ranked
        .iter()
        .filter(|line| line.list() == EditList::Replace)
    {
        let takes = taken_by.contains_key(line);
        acts.insert(*line, takes || retimed.contains(line));
    }
}

fn replaces_record(
    edit: &Edit,
    ranked: &[EditLine],
    before: &Before<'_>,
    acts: &HashMap<EditLine, bool>,
    gone: &HashSet<RecordKey>,
) -> Result<(), EditRefusal> {
    // An add or a turn on of a CNAME, a DNAME or a WKS record that replaces a record that the zone
    // serves and that the request does not remove, turn off or take by a replace. Two lines of the
    // request that replace each other are refused alone.
    let replacing = |line: &&EditLine| {
        matches!(line.list(), EditList::Add | EditList::TurnOn) && acts.get(*line) == Some(&true)
    };
    // The data of the WKS records that stay in each set that such a line names, by the address and
    // protocol of each, read once for the plan. A set holds one CNAME and one DNAME at most, but a
    // set of WKS records can hold many, and a walk of the set for each add of it was quadratic.
    let wks_sets: HashSet<SetKey> = ranked
        .iter()
        .filter(replacing)
        .filter(|line| {
            edit.item(**line)
                .is_some_and(|item| item.record_type() == WKS)
        })
        .filter_map(|line| set_of(edit, *line))
        .collect();
    let mut wks_kept: HashMap<(SetKey, Vec<u8>), HashSet<Vec<u8>>> = HashMap::new();
    for set in &wks_sets {
        for held in before.records.get(set).into_iter().flatten() {
            let Some(head) = wks_head(held) else {
                continue;
            };
            if !gone.contains(&record_key(held)) {
                wks_kept
                    .entry((set.clone(), head))
                    .or_default()
                    .insert(crate::canonical_data(&held.rdata));
            }
        }
    }
    for line in ranked.iter().filter(replacing) {
        let Some(item) = edit
            .item(*line)
            .filter(|item| replaces_at_its_name(item.record_type()))
        else {
            continue;
        };
        let record = item.record(Ttl::ZERO);
        let Some(set) = set_of(edit, *line) else {
            continue;
        };
        let replaced = match record.record_type() == WKS {
            // Another record of its address and protocol stays: one with other data.
            true => {
                let data = crate::canonical_data(&record.rdata);
                wks_head(&record)
                    .and_then(|head| wks_kept.get(&(set, head)))
                    .is_some_and(|kept| kept.len() > usize::from(kept.contains(&data)))
            }
            false => before.records.get(&set).is_some_and(|held| {
                held.iter()
                    .any(|held| !gone.contains(&record_key(held)) && replaces(&record, held))
            }),
        };
        if replaced {
            return Err(EditRefusal::ReplacesRecord { line: *line });
        }
    }
    Ok(())
}

/// The notes of the request in rank order, or `absent` for a note of a record that the request
/// does not leave, and `expiry-off` for a time in a zone without `record_expiry`.
fn notes_left(
    zone: &Zone,
    edit: &Edit,
    ranked: &[EditLine],
    before: &Before<'_>,
    acts: &HashMap<EditLine, bool>,
    taken_keys: &HashSet<RecordKey>,
) -> Result<Vec<EditLine>, EditRefusal> {
    // The notes, each rule over every note in rank order: a record that the
    // request does not leave, served or off; a time in a zone without `record_expiry`; and a time
    // that the note changes to one at or before `now`.
    let added: HashSet<RecordKey> = ranked
        .iter()
        .filter(|line| line.list() == EditList::Add)
        .filter_map(|line| line_key(edit, *line))
        .collect();
    let removed: HashSet<RecordKey> = acts
        .iter()
        .filter(|(line, acting)| **acting && line.list() == EditList::Remove)
        .filter_map(|(line, _)| line_key(edit, *line))
        .chain(taken_keys.iter().cloned())
        .collect();
    let left = |key: &RecordKey| {
        let held = before.served.contains(key) || before.off.contains_key(key);
        (held && !removed.contains(key)) || added.contains(key)
    };
    let notes: Vec<EditLine> = ranked
        .iter()
        .copied()
        .filter(|line| line.list() == EditList::Notes)
        .collect();
    let checked = |line: EditLine| edit.noted(line.index()).map(|noted| (line, noted));
    if let Some(line) = notes
        .iter()
        .find(|line| line_key(edit, **line).is_none_or(|key| !left(&key)))
    {
        return Err(EditRefusal::Absent { line: *line });
    }
    if !zone.record_expiry()
        && let Some(line) = notes.iter().find(|line| {
            checked(**line).is_some_and(|(_, (_, expiry))| matches!(expiry, NoteField::Set(_)))
        })
    {
        return Err(EditRefusal::ExpiryOff { line: *line });
    }
    Ok(notes)
}

/// The notes as the request leaves them: the notes after of each note, the expiry time after of
/// each noted record, and the notes that give a record a time where it had none, which
/// `apex-ns-expiry` can name.
struct NotesAfter {
    after_notes: HashMap<EditLine, Option<Notes>>,
    expiry_after: HashMap<RecordKey, Option<Expiry>>,
    first_timed: HashSet<EditLine>,
}

/// Each note judged against the notes of its record, with its outcome in `acts`, or
/// `expiry-time` for a time that the note changes to one at or before `now`.
fn judged_notes(
    zone: &Zone,
    edit: &Edit,
    notes: &[EditLine],
    acts: &mut HashMap<EditLine, bool>,
    now: SystemTime,
) -> Result<NotesAfter, EditRefusal> {
    let checked = |line: EditLine| edit.noted(line.index()).map(|noted| (line, noted));
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut after_notes: HashMap<EditLine, Option<Notes>> = HashMap::new();
    let mut expiry_after: HashMap<RecordKey, Option<Expiry>> = HashMap::new();
    // The notes that give a record a time where it had none, which `apex-ns-expiry` can name.
    let mut first_timed: HashSet<EditLine> = HashSet::new();
    for (line, (comment, expiry)) in notes.iter().filter_map(|line| checked(*line)) {
        let Some(key) = line_key(edit, line) else {
            continue;
        };
        let had = zone.notes.get(&key);
        let had_expiry = had.and_then(Notes::expiry);
        let comment = comment.comment_after(had.and_then(Notes::comment));
        let time = expiry.expiry_after(had_expiry);
        let changed = time != had_expiry;
        let notes_after = Notes::new(comment, time);
        let acting = notes_after.as_ref() != had;
        if acting && changed && time.is_some_and(|time| time.get() <= seconds) {
            return Err(EditRefusal::ExpiryTime { line });
        }
        if had_expiry.is_none() && time.is_some() {
            first_timed.insert(line);
        }
        expiry_after.insert(key, time);
        acts.insert(line, acting);
        after_notes.insert(line, notes_after);
    }
    Ok(NotesAfter {
        after_notes,
        expiry_after,
        first_timed,
    })
}

/// The steps of the engine, one for each line that acts, in the order of the fingerprint, and a
/// removal for each record that a replace takes.
fn steps_of(
    edit: &Edit,
    acts: &HashMap<EditLine, bool>,
    taken_by: &HashMap<EditLine, Vec<&Record<'static>>>,
    retimed: &HashSet<EditLine>,
    lifetime: &impl Fn(&SetKey) -> Ttl,
) -> Vec<Step> {
    let mut steps = Vec::new();
    for line in edit.each() {
        if acts.get(&line) != Some(&true) {
            continue;
        }
        let octets = || {
            edit.octets(line.list())
                .get(line.index())
                .cloned()
                .unwrap_or_default()
        };
        let set = set_of(edit, line);
        match (line.list(), edit.item(line), set) {
            (EditList::Add, Some(item), Some(set)) => steps.push(Step {
                line,
                octets: octets(),
                act: Act::Add(item.record(lifetime(&set))),
            }),
            (EditList::TurnOn, Some(item), Some(set)) => steps.push(Step {
                line,
                octets: octets(),
                act: Act::TurnOn(item.clone(), lifetime(&set)),
            }),
            (EditList::Remove, Some(item), _) => steps.push(Step {
                line,
                octets: octets(),
                act: Act::Remove(item.clone()),
            }),
            (EditList::TurnOff, Some(item), _) => steps.push(Step {
                line,
                octets: octets(),
                act: Act::TurnOff(item.clone()),
            }),
            (EditList::SetTtl | EditList::Replace, _, Some(set)) => {
                let Some((owner, rtype)) = named(edit, line) else {
                    continue;
                };
                // Each record that a replace takes is a removal of step 2, its octets those of the
                // record as a removal writes it, which no line names, so the order stays total.
                for record in taken_by.get(&line).into_iter().flatten() {
                    let item = Item::new(record.name.clone(), record.rdata.clone());
                    steps.push(Step {
                        line,
                        octets: record_octets(&item, None),
                        act: Act::Remove(item),
                    });
                }
                if line.list() == EditList::SetTtl || retimed.contains(&line) {
                    steps.push(Step {
                        line,
                        octets: octets(),
                        act: Act::SetTtl(owner.clone(), rtype, lifetime(&set)),
                    });
                }
            }
            _ => {}
        }
    }
    steps
}

fn noted_of<'e>(
    edit: &'e Edit,
    ranked: &[EditLine],
    before: &Before<'_>,
    acts: &HashMap<EditLine, bool>,
    notes: &[EditLine],
    after_notes: &HashMap<EditLine, Option<Notes>>,
    lifetime: &impl Fn(&SetKey) -> Ttl,
) -> Vec<(&'e [u8], Noted)> {
    // Each note that acts, with its record as the zone after holds it: a served record at the
    // lifetime of its set as the request leaves it, and a record off as the list holds it. In the
    // order of the octets of the notes.
    let turned_on: HashSet<RecordKey> = acting_keys(acts, edit, EditList::TurnOn);
    let added_items: HashMap<RecordKey, &Item> = ranked
        .iter()
        .filter(|line| line.list() == EditList::Add)
        .filter_map(|line| edit.item(*line))
        .map(|item| (item.key(), item))
        .collect();
    let turned_off: HashSet<RecordKey> = acting_keys(acts, edit, EditList::TurnOff);
    // Each served record at the names of the request by its identity, built once, so a note finds
    // its record without a walk of its set.
    let served_by_key: HashMap<RecordKey, &Record<'static>> = before
        .records
        .values()
        .flatten()
        .map(|record| (record_key(record), *record))
        .collect();
    let mut noted: Vec<(&[u8], Noted)> = Vec::new();
    for line in notes.iter().filter(|line| acts.get(*line) == Some(&true)) {
        let (Some(item), Some(set), Some(stated)) = (
            edit.item(*line),
            set_of(edit, *line),
            after_notes.get(line).cloned(),
        ) else {
            continue;
        };
        let key = item.key();
        let served = served_by_key.get(&key);
        let off = before.off.get(&key);
        let record = match (served, off) {
            (Some(record), _) if turned_off.contains(&key) => (*record).clone(),
            (Some(record), _) => Record {
                ttl: lifetime(&set),
                ..(*record).clone()
            },
            (None, Some(record)) if turned_on.contains(&key) => Record {
                ttl: lifetime(&set),
                ..(*record).clone()
            },
            (None, Some(record)) => (*record).clone(),
            // A record that an add of the request brings: the record of the add, in its case, as
            // the zone after holds it.
            (None, None) => added_items
                .get(&key)
                .copied()
                .unwrap_or(item)
                .record(lifetime(&set)),
        };
        let octets = edit
            .octets(EditList::Notes)
            .get(line.index())
            .map_or(&[][..], Vec::as_slice);
        noted.push((
            octets,
            Noted {
                record,
                notes: stated,
            },
        ));
    }
    noted.sort_by(|left, right| left.0.cmp(right.0));
    noted
}

/// The outcome of each line, in the order of the fingerprint, and how many served records the
/// replace items take.
fn outcomes_of(edit: &Edit, acts: &HashMap<EditLine, bool>, taken: usize) -> Outcomes {
    Outcomes {
        lines: edit
            .each()
            .map(|line| {
                let outcome = match acts.get(&line) {
                    Some(true) => Outcome::Acted,
                    _ => Outcome::InEffect,
                };
                (line.list(), outcome)
            })
            .collect(),
        taken,
    }
}

/// The identities of the lines of `list` that act.
fn acting_keys(acts: &HashMap<EditLine, bool>, edit: &Edit, list: EditList) -> HashSet<RecordKey> {
    acts.iter()
        .filter(|(line, acting)| **acting && line.list() == list)
        .filter_map(|(line, _)| edit.item(*line).map(Item::key))
        .collect()
}

impl Zone {
    /// Apply a record change of the API to this zone.
    ///
    /// Each line acts where the zone is not yet as it says, and is in effect where it already
    /// is. Where every line is in effect, the result is [`Edited::Unchanged`], and the serial
    /// stays. Otherwise the lines that act apply together, in the six steps of the engine, and the
    /// serial moves once by `scheme` at `now`. A change whose only lines that act are notes keeps
    /// the serial, as a frame of notes alone does. `now` is also the time that
    /// an expiry time of a note must pass. An add with no lifetime and a turn on take the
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
        let plan = plan(self, edit, lifetimes, now).map_err(EditError::Refused)?;
        if plan.outcomes.unchanged() {
            return Ok(Edited::Unchanged {
                outcomes: plan.outcomes,
                serial: self.soa().serial,
            });
        }
        let steps = Steps::new(plan.steps, &self.apex);
        let applied = self.apply_steps(&steps, plan.noted, scheme, now)?;
        self.capped(&applied)?;
        Ok(Edited::Applied {
            applied: Box::new(applied),
            outcomes: plan.outcomes,
        })
    }
}

impl Zone {
    /// The cap of the change of a record change, after the zone after is built, after the planner
    /// and the engine, as the route caps a change: [`MAX_CHANGE_RECORDS`] records in its four lists
    /// and its notes, and [`MAX_CHANGE_OCTETS`] octets in its frame of the journal, its notes
    /// included. One `set_ttl` item retimes a whole set, so the change is capped on its own.
    fn capped(&self, applied: &Applied) -> Result<(), EditError> {
        let change = &applied.change;
        // Each note writes its record again in the section of notes, so it counts as a record.
        let records = change.removed.len()
            + change.added.len()
            + change.off_removed.len()
            + change.off_added.len()
            + change.notes().len();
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
