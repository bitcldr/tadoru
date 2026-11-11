//! The engine of a record change: the lines that act, in the six steps of ADR-095 Decision 3, on
//! the working sets of an update, and the zone after built by the replay of its change.
//!
//! The planner decides which lines act and with which lifetime. The engine applies them, and
//! keeps the guards of the working sets as invariants: a line that would replace a record, or
//! take the last NS record of the apex, never reaches it from the planner, so it is a defect of
//! this build where one does.

use std::time::SystemTime;

use dns_proto::{Name, Record, RecordType, Ttl, UpdateRecord};

use super::{EditError, EditLine, EditRefusal, Item, NotEditable};
use crate::journal::{Noted, Transaction};
use crate::replay::Off;
use crate::update::{Applied, Change, Ignored, Replaying, Working};
use crate::{Origin, SerialScheme, Zone, canonical_data};

/// What one line that acts does, with what the planner resolved for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Act {
    /// An add of `record`, at the lifetime of its set as the request leaves it.
    Add(Record<'static>),
    /// A turn on of the record of `item` that the zone holds off, served at `ttl`.
    TurnOn(Item, Ttl),
    Remove(Item),
    TurnOff(Item),
    SetTtl(Name<'static>, RecordType, Ttl),
}

/// One line that acts: its line, its octets, and what it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Step {
    pub(crate) line: EditLine,
    pub(crate) octets: Vec<u8>,
    pub(crate) act: Act,
}

/// The lines that act, in the six steps of the engine, each step in the order of the octets of
/// Decision 4, as ADR-095 says, so two orders of one request make one change. Review found the
/// first step, which holds adds and turns on, ordered by its list first (RZ1-001). Equal octets
/// name one identity, which the checks of the request refuse, and then the list and the place
/// sent decide, so the order is total:
/// 1. the adds and turns on of NS records at the apex
/// 2. every removal, each record that a replace takes included
/// 3. every turn off
/// 4. every other turn on
/// 5. every `set_ttl` item, and the retime of a replaced set (ADR-334 point 8)
/// 6. every other add
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Steps([Vec<Step>; 6]);

impl Steps {
    /// `steps` placed in their steps for a zone at `apex`, and ordered by rank.
    pub(crate) fn new(steps: Vec<Step>, apex: &Name<'_>) -> Self {
        let mut placed: [Vec<Step>; 6] = Default::default();
        for step in steps {
            let apex_ns =
                |owner: &Name<'_>, rtype: RecordType| rtype == RecordType::NS && owner == apex;
            let at = match &step.act {
                Act::Add(record) if apex_ns(&record.name, record.record_type()) => 0,
                Act::TurnOn(item, _) if apex_ns(item.owner(), item.record_type()) => 0,
                Act::Remove(_) => 1,
                Act::TurnOff(_) => 2,
                Act::TurnOn(..) => 3,
                Act::SetTtl(..) => 4,
                Act::Add(_) => 5,
            };
            placed[at].push(step);
        }
        for step in &mut placed {
            step.sort_by(|left, right| {
                (&left.octets, left.line.list(), left.line.index()).cmp(&(
                    &right.octets,
                    right.line.list(),
                    right.line.index(),
                ))
            });
        }
        Self(placed)
    }

    fn each(&self) -> impl Iterator<Item = &Step> {
        self.0.iter().flatten()
    }
}

impl Zone {
    /// Whether a record change can edit this zone: a zone of an operator that answers, in one
    /// file. Config refuses a zone of this build and a stopped zone before it reads one, so those
    /// two are guards ([`EditError::NotEditable`]). A zone that `$INCLUDE` splits takes hand edits
    /// alone (`07-zone-types.md`), and its `kind` comes before the stop, as ADR-095 Decision 5
    /// answers `kind` in step 5 and a stopped zone in step 6 (RZN1-004).
    pub(crate) fn editable(&self) -> Result<(), EditError> {
        if self.origin != Origin::Operator {
            return Err(EditError::NotEditable(NotEditable::BuiltIn));
        }
        if self.split() {
            return Err(EditError::Refused(EditRefusal::Kind));
        }
        if self.stopped().is_some() {
            return Err(EditError::NotEditable(NotEditable::Stopped));
        }
        Ok(())
    }

    /// The zone after the lines of `steps` and the notes `noted`, and the change for the journal.
    ///
    /// Each step runs on the working sets of an update. An add and a turn on go through
    /// `Working::apply`, so every rule of a zone that an update has, the edit has: a CNAME beside
    /// data, or data at a CNAME, is refused with the line that brings it. A removal of a record
    /// that the zone holds off deletes it from the list, and a turn off moves the record as the
    /// zone wrote it, in its case and with its lifetime, to the list. A turn on takes the record of
    /// the list as its `;off` line wrote it, and serves it at the lifetime given. The serial moves
    /// once by `scheme` at `now`, also for a change of the list alone. Where no step acts, the
    /// change holds `noted` alone and keeps the serial, as a frame of notes alone does (ADR-334
    /// point 3). The zone after is the change replayed onto this zone, by the replay of the
    /// journal, so a start that replays the journal serves the same zone.
    pub(crate) fn apply_steps(
        &self,
        steps: &Steps,
        noted: Vec<Noted>,
        scheme: SerialScheme,
        now: SystemTime,
    ) -> Result<Applied, EditError> {
        self.editable()?;
        let apex = &self.apex;
        let mut working = Working::of(
            self.holds(),
            self.anames.keys().cloned().collect(),
            self.soa().serial,
        );
        let mut off = Off::of(self.turned_off());
        let (mut off_removed, mut off_added) = (Vec::new(), Vec::new());
        for step in steps.each() {
            match &step.act {
                Act::Add(record) => bring(&mut working, record.clone(), step.line, apex)?,
                Act::TurnOn(item, ttl) => {
                    let mut record = off.take_held(&item.key()).ok_or_else(|| defect(item))?;
                    off_removed.push(record.clone());
                    record.ttl = *ttl;
                    bring(&mut working, record, step.line, apex)?;
                }
                Act::Remove(item) => {
                    let delete = UpdateRecord::DeleteRecord(item.record(Ttl::ZERO));
                    match working.apply(&delete, apex) {
                        None => {}
                        Some(Ignored::NoEffect) => {
                            let held = off.take_held(&item.key()).ok_or_else(|| defect(item))?;
                            off_removed.push(held);
                        }
                        Some(_) => return Err(defect(item)),
                    }
                }
                Act::TurnOff(item) => {
                    let data = canonical_data(item.rdata());
                    let held = working
                        .held(item.owner(), item.record_type(), &data)
                        .ok_or_else(|| defect(item))?;
                    let delete = UpdateRecord::DeleteRecord(held.clone());
                    if working.apply(&delete, apex).is_some() {
                        return Err(defect(item));
                    }
                    off_added.push(held);
                }
                Act::SetTtl(owner, rtype, ttl) => working.set_lifetime(owner, *rtype, *ttl),
            }
        }
        let listed = !off_removed.is_empty() || !off_added.is_empty();
        // Where no step acts, nothing changed and the serial stays: a change of notes alone.
        working.move_serial(apex, scheme, now, listed);
        let mut change = Change {
            off_removed,
            off_added,
            ..working.change()
        };
        change.carry_times(self);
        // The planner gives each identity once and no SOA, so this is a guard.
        let change = change.with_notes(noted).map_err(|error| match error {
            crate::NotesError::Twice { name, rtype } => EditError::Unreplayable { name, rtype },
            crate::NotesError::Soa => EditError::Unreplayable {
                name: apex.clone(),
                rtype: RecordType::SOA,
            },
        })?;
        if change.is_empty() {
            return Ok(Applied {
                zone: self.clone(),
                change,
            });
        }
        let zone = self.replayed(
            &change,
            working.into_replaying().with_times(self.times.clone()),
        )?;
        Ok(Applied { zone, change })
    }

    /// The zone after `change`: the change replayed onto this zone through the replay of the
    /// journal, after the checks of one transaction that a start runs (`Zone::alone`), so the
    /// zone after is the zone that a start serves. `replaying` holds the sets of this zone. A
    /// change that holds a record moves the serial, or it is a defect (RZN1-003). A change of notes
    /// alone keeps it (ADR-334 point 3).
    pub(crate) fn replayed(
        &self,
        change: &Change,
        mut replaying: Replaying,
    ) -> Result<Zone, EditError> {
        let apex = &self.apex;
        let serial_before = self.soa().serial;
        let serial_after = change
            .added
            .iter()
            .find_map(|record| match &record.rdata {
                dns_proto::RData::Soa(soa) if record.name == *apex => Some(soa.serial),
                _ => None,
            })
            .unwrap_or(serial_before);
        let unmoved = EditError::Unreplayable {
            name: apex.clone(),
            rtype: RecordType::SOA,
        };
        let notes_alone = change.removed.is_empty()
            && change.added.is_empty()
            && change.off_removed.is_empty()
            && change.off_added.is_empty()
            && !change.notes().is_empty();
        if (serial_after == serial_before) != notes_alone {
            return Err(unmoved);
        }
        // A time that the frame would drop is a defect of this build, at its record.
        let transaction = Transaction::change(0, (serial_before, serial_after), 0, [0; 16], change)
            .map_err(|error| match error {
                crate::journal::JournalError::TimeUnwritten { name, rtype }
                | crate::journal::JournalError::Record { name, rtype, .. } => {
                    EditError::Unreplayable { name, rtype }
                }
                _ => unmoved.clone(),
            })?;
        let unreplayable = |error: crate::ReplayError| {
            let (name, rtype) = replay_place(&error);
            EditError::Unreplayable { name, rtype }
        };
        Zone::alone(&transaction, serial_before).map_err(unreplayable)?;
        let mut listed = Off::of(self.turned_off());
        Zone::onto(&transaction, &mut replaying, &mut listed).map_err(unreplayable)?;
        let (records, times) = replaying.into_parts();
        // The planner refuses a change that leaves no NS of the apex without an expiry time, so
        // the refusal of the builder for it is a guard with the same rule (ADR-334 point 5).
        let notes = crate::notes::NotesAfter::Frame(&transaction.noted);
        let zone = self
            .with_records_off_and_notes(records, listed.into_records(), times, notes)
            .map_err(|error| match error {
                crate::ZoneError::ApexNsExpiry { .. } => {
                    EditError::Refused(EditRefusal::ApexNsExpiry { line: None })
                }
                error => EditError::Refused(EditRefusal::Broken(error)),
            })?;
        if zone.soa().serial != serial_after {
            return Err(unmoved);
        }
        Ok(zone)
    }
}

/// An add or a turn on of `record`, from `line`. A strict rule of an update is a refusal with the
/// line. A replacement, and any other rule, is a guard that the planner keeps unreachable.
fn bring(
    working: &mut Working,
    record: Record<'static>,
    line: EditLine,
    apex: &Name<'static>,
) -> Result<(), EditError> {
    let unreplayable = EditError::Unreplayable {
        name: record.name.clone(),
        rtype: record.record_type(),
    };
    if working.replaces(&record) {
        return Err(unreplayable);
    }
    match working.apply(&UpdateRecord::Add(record), apex) {
        None | Some(Ignored::NoEffect) => Ok(()),
        Some(Ignored::CnameBesideData) => {
            Err(EditError::Refused(EditRefusal::CnameBesideData { line }))
        }
        Some(Ignored::DataAtCname) => Err(EditError::Refused(EditRefusal::DataAtCname { line })),
        Some(_) => Err(unreplayable),
    }
}

/// The guard of a line of `item` that the planner keeps unreachable.
fn defect(item: &Item) -> EditError {
    EditError::Unreplayable {
        name: item.owner().clone(),
        rtype: item.record_type(),
    }
}

/// The name and the type of a record at which a replay refused a change.
fn replay_place(error: &crate::ReplayError) -> (Name<'static>, RecordType) {
    use crate::ReplayError as E;
    match error {
        E::NotHeld { name, rtype, .. }
        | E::NotOff { name, rtype, .. }
        | E::Held { name, rtype, .. }
        | E::Class { name, rtype, .. }
        | E::NotZoneData { name, rtype, .. }
        | E::NotedNotHeld { name, rtype, .. } => (name.clone(), *rtype),
        _ => (Name::root(), RecordType::SOA),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
