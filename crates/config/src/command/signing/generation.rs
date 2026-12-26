//! A save that changes signed zones: its new versions, its decision, and the publication of its end.
//!
//! The versions are made and judged in memory first. Their files, the revision and the row of the
//! ledger come before the decision, and each error up to there drops the change whole. From the
//! decision on, the change goes forward: the walk moves the pointer and the rows, and then the set
//! of the clients follows. A step with no known end keeps the change with its owner, and the next
//! writer or the next pass of the watcher tries it again. A stop of the server loses only what is
//! here, because the next start reads the same decision and the same files.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use settings::Snapshot;
use settings::error::ConfigError;
use signer::KeyFile;
use state::{
    BaseRow, DecisionKind, DecisionResult, Frames, FramesOf, NewDecision, NewRow, SignedFact,
    SigningDecision, SigningTarget, StoreError, StoredTarget, TargetRow, TargetState, WitnessRow,
};
use tadoru_core::{CommandId, CommandState, Revision, UnixSeconds};
use zone::sign::{SignedForm, SignedSize};
use zone::signed_file::{Change, Header};
use zone::{Origin, SerialScheme, Zone, ZoneId, Zones};
use zone_store::zone_clock::{SharedClock, SigningTime};

use super::guard::{Candidate, Changed, meta_of};
use super::renew::{End, Filed, NotRenewed, Read, not_made, refused, shared, waits};
use super::transition::{self, Side, Transition};
use super::unsettled::Open;
use super::version::{NewVersion, NotMade, Sources, VersionRun};
use super::walk::{Waits, is_settled};
use crate::command::applying::owner::State;
use crate::command::copies::STOP_EXPIRED;
use crate::command::witness::{CatalogMove, GenerationGate, apex_key, system_time};
use crate::command::{
    Carried, CommandError, ConfigManager, Flipped, Locked, MovedSerial, Overwrite, Payload,
    UnmovedLines, ZonesHandle, hooks,
};
use crate::generation::{ConfigGeneration, Marks};

/// The zones with a policy that a generation signs again, or whose policy it changes.
#[derive(Debug, Default)]
pub(in crate::command) struct Changing(Vec<(ZoneId, Transition)>);

impl Changing {
    pub(in crate::command) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(in crate::command) fn has(&self, id: &ZoneId) -> bool {
        self.0.iter().any(|(own, _)| own == id)
    }

    /// Each zone that gets a new signed version.
    fn signed(&self) -> impl Iterator<Item = &ZoneId> {
        let signs = |(_, transition): &&(ZoneId, Transition)| *transition == Transition::Signs;
        self.0.iter().filter(signs).map(|(id, _)| id)
    }
}

/// A zone that gets a version, with its keys and the size of that version.
struct Sized {
    read: Read,
    keys: KeyFile,
    size: SignedSize,
    /// The zone at this name that serves a signed version now.
    served: Option<Arc<Zone>>,
    scheme: SerialScheme,
}

fn sources_of<'a>(
    read: &'a Read,
    served: Option<&'a Arc<Zone>>,
    keys: &'a KeyFile,
    (scheme, is_filed): (SerialScheme, bool),
) -> Sources<'a> {
    Sources {
        zone: &read.zone,
        served,
        row: read.row.as_ref(),
        keys,
        policy: &read.policy,
        scheme,
        is_filed,
    }
}

/// A version of this change that no file has yet.
struct Made {
    new: Box<NewVersion>,
    source: Arc<Zone>,
    served: Option<Arc<Zone>>,
}

/// When the versions were made.
struct Time {
    clock: Arc<SharedClock>,
    newest_inception: Option<SystemTime>,
    at: SigningTime,
}

/// What a decision of a save says, with the versions that it names.
pub(in crate::command) struct Plan {
    made: Vec<Made>,
    targets: Vec<SigningTarget>,
    /// `None` where no zone is signed, and then no clock is asked.
    time: Option<Time>,
}

impl Plan {
    /// The plan with the frame of each thaw of `marks` in the target of its zone.
    pub(in crate::command) fn with_thaws(mut self, marks: &Marks) -> Self {
        for target in &mut self.targets {
            let is_own = |zone: &String| *zone == target.zone_id;
            if !marks.thaws.iter().any(|thaw| is_own(&thaw.zone)) {
                continue;
            }
            // The marks of a zone that thaws are the frame of its thaw.
            let marked = marks.zones.iter().find(|marks| is_own(&marks.zone));
            target.frames = marked.map(|marks| Frames {
                journal: marks.head.journal,
                first_sequence: marks.head.sequence,
                what: FramesOf::Checksum(marks.head.checksum),
            });
        }
        self
    }
}

/// A version of this change whose file is there.
struct Filled {
    version: Arc<Zone>,
    header: Header,
    /// The zone with the same records and no signature.
    source: Arc<Zone>,
    served: Option<Arc<Zone>>,
}

/// A change that is decided, or whose decision has no known end, with what the clients get at its
/// end.
struct Pending {
    command: CommandId,
    /// The apex of one target, for the proof of the decision.
    apex: Vec<u8>,
    flipped: Flipped,
    lines: UnmovedLines,
    filled: Vec<Arc<Filled>>,
    /// Why the write of the decision has no known end.
    problem: String,
}

/// A change with no decision whose files or row still go.
struct Dropped {
    command: CommandId,
    zones: Vec<ZoneId>,
    why: String,
}

/// The change of this process that is not at its end, behind the gate of the applier.
#[derive(Default)]
pub(in crate::command) struct ChangeBook {
    pending: Mutex<Option<Pending>>,
    dropped: Mutex<Option<Dropped>>,
    /// The last change that this process decided or dropped. A change that a start found is not here.
    own: Mutex<Option<CommandId>>,
    /// Each zone whose prepared version this process deletes, with the command that made it, until
    /// the directory of the zone is synced. A restart loses the list, and it loses nothing with it:
    /// where a power cut then brings a file back, its command says `failed` and no decision names it,
    /// so the look of the next start deletes it with a proof.
    unsynced: Mutex<Vec<(ZoneId, CommandId)>>,
}

impl ChangeBook {
    fn pending(&self) -> std::sync::MutexGuard<'_, Option<Pending>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn has(&self, command: &CommandId) -> bool {
        let pending = self.pending();
        pending
            .as_ref()
            .is_some_and(|pending| pending.command == *command)
    }

    fn is_own(&self, command: &CommandId) -> bool {
        let own = self.own.lock().unwrap_or_else(PoisonError::into_inner);
        own.as_ref() == Some(command)
    }

    /// The zones whose prepared version goes with the dropped change `command`, and why it was
    /// dropped. `None` for a change of an earlier run.
    pub(super) fn dropped(&self, command: &CommandId) -> Option<(Vec<ZoneId>, String)> {
        let dropped = self.dropped.lock().unwrap_or_else(PoisonError::into_inner);
        let own = dropped.as_ref().filter(|own| own.command == *command)?;
        Some((own.zones.clone(), own.why.clone()))
    }

    fn unsynced(&self) -> std::sync::MutexGuard<'_, Vec<(ZoneId, CommandId)>> {
        self.unsynced.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The zones whose prepared version of `command` this process deleted, and whose directory did
    /// not sync after it.
    pub(super) fn unsynced_of(&self, command: &CommandId) -> Vec<ZoneId> {
        let all = self.unsynced();
        let own = all.iter().filter(|(_, made)| made == command);
        own.map(|(id, _)| id.clone()).collect()
    }

    /// Note that the prepared version of `command` in the zone `id` goes next.
    pub(super) fn unlinks(&self, id: &ZoneId, command: &CommandId) {
        let mut all = self.unsynced();
        if !all.iter().any(|(own, made)| own == id && made == command) {
            all.push((id.clone(), command.clone()));
        }
    }

    /// Note that no power cut brings the prepared version of `command` in the zone `id` back.
    pub(super) fn is_synced(&self, id: &ZoneId, command: &CommandId) {
        self.unsynced()
            .retain(|(own, made)| own != id || made != command);
    }

    fn drop_it(&self, dropped: Dropped) {
        *self.dropped.lock().unwrap_or_else(PoisonError::into_inner) = Some(dropped);
    }
}

/// What a change that ended left for its caller.
pub(in crate::command) struct Ended {
    pub(in crate::command) generation: ConfigGeneration,
    pub(in crate::command) moved_serials: Vec<MovedSerial>,
    /// Whether the ledger says so. Until then no client hears of a success.
    pub(in crate::command) is_told: bool,
}

impl ZonesHandle<'_> {
    /// Sign the zones that a save changes by `clock`. Before this call no save signs a zone, so the
    /// start calls it once its set is published. A second call changes nothing.
    pub fn sign_by(self, clock: Arc<SharedClock>) {
        // A second clock of one process would be another record of the same steps.
        let _ = self.manager.signing_clock.set(clock);
    }
}

impl ConfigManager {
    /// Why no zone can be signed now, or `None`. It signs nothing.
    ///
    /// `zones` are the zones to sign. A clock that nobody set must not read earlier than the
    /// signatures that they serve, as it must not at the save.
    pub(crate) fn no_signing_now<'z>(
        &self,
        zones: impl IntoIterator<Item = &'z ZoneId>,
    ) -> Option<String> {
        let Some(clock) = self.signing_clock.get() else {
            return Some(String::from("the clock of the zones did not start yet"));
        };
        let ask = zone_store::zone_clock::Ask {
            newest_inception: self.newest_inception(zones),
            since: &[],
        };
        match clock.with_signing_time(ask, |moment| moment.signing) {
            Ok(Ok(_)) => None,
            Ok(Err(why)) => Some(why.to_string()),
            Err(_) => Some(NotRenewed::ClockStopped.to_string()),
        }
    }

    /// The newest inception of the signatures that `zones` serve.
    fn newest_inception<'z>(
        &self,
        zones: impl IntoIterator<Item = &'z ZoneId>,
    ) -> Option<SystemTime> {
        let live = self.live.as_ref()?.snapshot();
        let wall = system_time(self.wall_now());
        let served = zones.into_iter().filter_map(|id| shared(&live, id));
        served
            .filter_map(|served| Some(served.signature_times(wall)?.newest_inception))
            .max()
    }

    /// The text of the file `path` of revision `revision`, or `None` where it is not there or does not
    /// read.
    pub(crate) fn running_text(
        &self,
        revision: Revision,
        path: &std::path::Path,
    ) -> Option<String> {
        let directory = self.generations.directory(revision);
        let read = crate::walk::read_below(&directory, path, settings::max_bytes_of(path));
        String::from_utf8(read.ok()?).ok()
    }

    /// Whether the zone at `name` is held, so a change of it needs no signature.
    pub(crate) fn is_held_at(&self, name: &dns_proto::Name<'_>) -> bool {
        self.protected().is_held(name)
    }

    /// The refusal of a version of the zone `id`.
    fn unsigned(&self, id: &ZoneId, end: End) -> CommandError {
        match end {
            End::Refused(why) => CommandError::Invalid(ConfigError::invalid(
                &self.roots.config.path.join(meta_of(id)),
                "signing",
                format!("belongs to zone {id}, which gets no new signed version: {why}"),
            )),
            End::Waits(why) => CommandError::Storage(StoreError::Failed {
                operation: "making the signed version of a zone",
                problem: format!("zone {id}: {why}"),
            }),
        }
    }
}

impl Locked<'_> {
    /// What the generation of `snapshot` does with each zone of `changed`, by the source that it has
    /// after the replay of its journal. A zone whose signed version stays takes it over, with the
    /// settings that it has now.
    ///
    /// # Errors
    ///
    /// The first change of a signed zone that this build does not make, and each refusal of a set.
    pub(in crate::command) fn transitions(
        &self,
        snapshot: &mut Snapshot,
        changed: Vec<Changed>,
    ) -> Result<Changing, CommandError> {
        if changed.is_empty() {
            return Ok(Changing::default());
        }
        let live = self.live.as_ref().map(|live| live.snapshot());
        let mut changing = Changing::default();
        let mut kept = Vec::new();
        for Changed {
            id,
            before,
            cause,
            thaws,
        } in changed
        {
            let Some(zone) = operator(&snapshot.zones, &id) else {
                continue;
            };
            let served = live
                .as_ref()
                .and_then(|live| shared(live, &id))
                .filter(|served| served.explicit_stop().is_none() && served.apex() == zone.apex());
            let was = before.as_ref().map(|(policy, is_on)| Side {
                id: &id,
                policy: policy.as_ref(),
                enabled: *is_on,
                source: served.map(|served| served.source_digest().octets()),
            });
            let now = Side {
                id: &id,
                policy: zone.overrides().signing(),
                enabled: zone.enabled(),
                source: Some(zone.source_digest().octets()),
            };
            let transition = match transition::judge(was, Some(now), cause, thaws) {
                None => continue,
                Some(Ok(transition)) => transition,
                Some(Err(refusal)) => {
                    return Err(refusal.error(&self.roots.config.path, &id, zone.apex()));
                }
            };
            if transition == Transition::Off {
                continue;
            }
            if transition != Transition::Signs
                && let Some(served) = served
            {
                kept.push(Arc::new(Zone::clone(zone).with_form_of(served)));
            }
            if transition != Transition::Carried {
                changing.0.push((id, transition));
            }
        }
        if !kept.is_empty() {
            let zones = snapshot.zones.with_shared_zones(kept);
            snapshot.zones = Arc::new(zones.map_err(|error| self.no_set(error.to_string()))?);
        }
        Ok(changing)
    }

    /// Refuse a sync that changes a signed zone, and a thaw that changes a signed zone beside its own.
    /// A sync writes the zones of its members, and no decision here takes one of them.
    ///
    /// # Errors
    ///
    /// The refusal, for each such change.
    pub(in crate::command) fn refuse_kind(
        &self,
        payload: &Payload,
        changing: &Changing,
    ) -> Result<(), CommandError> {
        let words = match payload {
            _ if changing.is_empty() => return Ok(()),
            Payload::CatalogSync { .. } => {
                "belongs to a zone that a sync of a catalog zone changes, and no sync changes a \
                 signed zone"
            }
            Payload::Thaw { zone, .. } if changing.0.iter().any(|(id, _)| id != zone) => {
                "belongs to another zone than the one that thaws, and a thaw changes no other zone"
            }
            _ => return Ok(()),
        };
        Err(CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path.join(crate::ZONES_DIR),
            "signing",
            words,
        )))
    }

    fn no_set(&self, problem: String) -> CommandError {
        CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path.join(crate::ZONES_DIR),
            "zones",
            problem,
        ))
    }

    /// The zones that a save of this set signs, for a dry run: each has a key file, and the signed
    /// set fits. No signature is made, and no clock is asked.
    ///
    /// # Errors
    ///
    /// The refusal that the save gives before its first signature.
    pub(in crate::command) fn would_sign(
        &self,
        changing: &Changing,
        snapshot: &Snapshot,
        current: Option<Revision>,
    ) -> Result<Vec<ZoneId>, CommandError> {
        self.needs_a_server(changing)?;
        self.sized(changing, snapshot, current)?;
        Ok(changing.signed().cloned().collect())
    }

    /// Refuse a change of a signed zone by a command that has no store of the serial witness, such as
    /// one with the server stopped. It can write no decision.
    fn needs_a_server(&self, changing: &Changing) -> Result<(), CommandError> {
        let can_decide = self.live.is_some() && self.witness_lock().is_some();
        match changing.0.first() {
            Some((id, _)) if !can_decide => {
                let why =
                    String::from("no server runs on this configuration. Start the server first");
                Err(self.unsigned(id, End::Waits(why)))
            }
            _ => Ok(()),
        }
    }

    /// Each zone of `changing` that gets a version, with its keys, where the whole set fits with all
    /// of the versions. Each key file is read once, so the keys that give the size are the ones that
    /// sign.
    fn sized(
        &self,
        changing: &Changing,
        snapshot: &Snapshot,
        current: Option<Revision>,
    ) -> Result<Vec<Sized>, CommandError> {
        let mut sized = Vec::new();
        for id in changing.signed() {
            let one = self.sized_one(id, snapshot, current);
            sized.push(one.map_err(|end| self.unsigned(id, end))?);
        }
        if sized.is_empty() {
            return Ok(sized);
        }
        let form = |zone: &Zone| {
            let own = sized.iter().find(|one| one.read.zone.id() == zone.id());
            own.map_or(SignedForm::Held, |one| {
                SignedForm::Made(one.keys.shape(), one.read.policy.denial())
            })
        };
        let room = snapshot.zones.room_signed(form);
        room.map_err(|error| {
            self.no_set(format!(
                "have no room for the signed zones of this change: {error}"
            ))
        })?;
        Ok(sized)
    }

    fn sized_one(
        &self,
        id: &ZoneId,
        snapshot: &Snapshot,
        current: Option<Revision>,
    ) -> Result<Sized, End> {
        let Some(live) = &self.live else {
            return waits("no server runs on this configuration");
        };
        let published = live.snapshot();
        if current != Some(published.revision) {
            return waits("another revision serves than the one that the pointer names");
        }
        let zone = shared(snapshot, id).filter(|zone| Candidate::Zone(zone).is_signed());
        let policy = zone.and_then(|zone| zone.overrides().signing().cloned());
        let (Some(zone), Some(policy)) = (zone, policy) else {
            return refused(NotRenewed::NotSigned);
        };
        if let Some(reason) = zone.explicit_stop() {
            return refused(NotRenewed::Stopped(Arc::from(reason)));
        }
        let row = {
            let held = self.witness_lock();
            let Some(held) = held.as_ref().filter(|held| !held.is_behind()) else {
                return waits("the rows of the serial witness are not known");
            };
            if !held.protected().knows_each_name() {
                return refused(NotRenewed::NotSettled);
            }
            held.row_at(&apex_key(zone.apex())).cloned()
        };
        let served = shared(&published, id).filter(|served| {
            served.signed().is_some()
                && served.explicit_stop().is_none()
                && served.apex() == zone.apex()
        });
        let served = served.cloned();
        let read = Read {
            zone: Arc::clone(zone),
            policy,
            row,
            active: current,
            published: Arc::clone(&published),
        };
        let keys = self.keys_of(&read)?;
        let own = zone.overrides().serial();
        let scheme = own.unwrap_or_else(|| snapshot.server.zone_defaults().serial());
        let sources = sources_of(&read, served.as_ref(), &keys, (scheme, false));
        let size = sources.size().map_err(not_made)?;
        Ok(Sized {
            read,
            keys,
            size,
            served,
            scheme,
        })
    }

    /// Make each version of `changing` for `command` and put it into `snapshot`, where the set then
    /// keeps each rule. Nothing of the change is on the disk after it. Of an earlier renewal it
    /// finishes or deletes what stands at the name of a new version.
    ///
    /// # Errors
    ///
    /// Each refusal of the change.
    pub(in crate::command) fn plan_versions(
        &self,
        command: &CommandId,
        changing: &Changing,
        (snapshot, gate): (&mut Snapshot, &GenerationGate),
        current: Option<Revision>,
    ) -> Result<Plan, CommandError> {
        self.needs_a_server(changing)?;
        let sized = self.sized(changing, snapshot, current)?;
        let (made, time) = match sized.first() {
            None => (Vec::new(), None),
            Some(first) => {
                let id = first.read.zone.id();
                let time = self.time_of(&sized).map_err(|end| self.unsigned(id, end))?;
                let mut made = Vec::new();
                for one in sized {
                    let id = one.read.zone.id().clone();
                    let version = self.version_of(command, one, &time.at);
                    made.push(version.map_err(|end| self.unsigned(&id, end))?);
                }
                (made, Some(time))
            }
        };
        if !made.is_empty() {
            let versions = made.iter().map(|one| Arc::clone(&one.new.zone)).collect();
            let set = self.checked(snapshot, &snapshot.zones, versions);
            snapshot.zones = Arc::new(set.map_err(|problem| self.no_set(problem))?);
        }
        let targets = self.targets(changing, &made, (snapshot, gate))?;
        Ok(Plan {
            made,
            targets,
            time,
        })
    }

    fn time_of(&self, sized: &[Sized]) -> Result<Time, End> {
        let Some(clock) = self.signing_clock.get() else {
            return refused(NotRenewed::ClockStopped);
        };
        let wall = system_time(self.wall_now());
        let served = sized.iter().filter_map(|one| one.served.as_ref());
        let newest_inception = served
            .filter_map(|served| Some(served.signature_times(wall)?.newest_inception))
            .max();
        Ok(Time {
            at: self.signing_time(clock, newest_inception, &[], Ok)?,
            clock: Arc::clone(clock),
            newest_inception,
        })
    }

    fn version_of(&self, command: &CommandId, one: Sized, at: &SigningTime) -> Result<Made, End> {
        let is_filed = self.settle_next(&one.read)?;
        let change = Change::Decision {
            command: String::from(command.as_str()),
        };
        let stops = || self.closing.load(Ordering::SeqCst);
        let served = one.served.as_ref();
        let sources = sources_of(&one.read, served, &one.keys, (one.scheme, is_filed));
        let run = sources.make(change, at, &one.size, &stops);
        match run.map_err(not_made)? {
            VersionRun::New(new) => Ok(Made {
                new,
                source: one.read.zone,
                served: one.served,
            }),
            VersionRun::Same => waits("the zone has this version already"),
        }
    }

    /// The target of each zone of the change, and of each zone with no signature whose row moves with
    /// the same generation.
    fn targets(
        &self,
        changing: &Changing,
        made: &[Made],
        (snapshot, gate): (&Snapshot, &GenerationGate),
    ) -> Result<Vec<SigningTarget>, CommandError> {
        let held = self.witness_lock();
        let base = |apex: &[u8]| {
            let row = held.as_ref().and_then(|held| held.row_at(apex));
            row.map(base_of)
        };
        let target = |zone: &Zone, row: TargetRow, fact: SignedFact, key: Option<[u8; 32]>| {
            let apex = apex_key(zone.apex());
            SigningTarget {
                base: base(&apex),
                apex,
                zone_id: String::from(zone.id().as_str()),
                row,
                fact,
                ends_hold: None,
                source: Some(zone.source_digest().octets()),
                key_before: key,
                key_after: key,
                frames: None,
                permission: None,
                retired_name: None,
            }
        };
        let mut targets = Vec::new();
        for Made { new, source, .. } in made {
            let row = new.serve(None, None).row;
            let key = Some(new.made.key);
            targets.push(target(source, TargetRow::Signed(row), SignedFact::Set, key));
        }
        for (id, transition) in &changing.0 {
            if matches!(transition, Transition::LaterDays | Transition::Thaws)
                && let Some(zone) = operator(&snapshot.zones, id)
            {
                targets.push(target(zone, TargetRow::Stays, SignedFact::Keep, None));
            }
        }
        for row in &gate.writes {
            let id = row.zone_id.as_deref().and_then(|id| ZoneId::new(id).ok());
            let zone = id.and_then(|id| operator(&snapshot.zones, &id));
            let (Some(zone), Some(digest)) = (zone, row.digest) else {
                return Err(self.no_set(String::from(
                    "have a row in the serial witness that names no zone of this change",
                )));
            };
            let row = NewRow {
                serial: row.serial,
                digest,
                digest_version: row.digest_version,
                expire: zone.soa().expire,
            };
            targets.push(target(
                zone,
                TargetRow::Unsigned(row),
                SignedFact::Keep,
                None,
            ));
        }
        Ok(targets)
    }

    /// Decide the staged change `command` by `plan`, and take it to its end. `flipped` is what the
    /// clients get then.
    ///
    /// # Errors
    ///
    /// Before the decision, the refusal of the change, which is dropped. After it,
    /// [`CommandError::NotSettled`] with `command` where a step has no known end, and else why the
    /// decided change failed. The row of the ledger is written here in each case.
    pub(in crate::command) fn decide_change(
        &self,
        command: &CommandId,
        plan: Plan,
        (flipped, lines): (Flipped, UnmovedLines),
        now: UnixSeconds,
    ) -> Result<Ended, CommandError> {
        let book = self.change_book();
        *book.own.lock().unwrap_or_else(PoisonError::into_inner) = Some(command.clone());
        let zones = plan.made.iter().map(|one| one.source.id().clone());
        let zones: Vec<ZoneId> = zones.collect();
        let dropped = |error: CommandError| {
            self.drop_change(command, &zones, self.recorded_words(&error), now);
            Err(error)
        };
        let before = flipped.generation.parent_revision;
        let filled = match self.fill(&plan.made) {
            Ok(filled) => filled,
            Err(error) => return dropped(error),
        };
        hooks::crash_before_in_tests(hooks::CrashBefore::Mark);
        if let Err(error) = self.stage_row(command, &flipped.generation) {
            return dropped(error);
        }
        hooks::crash_before_in_tests(hooks::CrashBefore::Rows);
        let decision = NewDecision {
            command: command.clone(),
            kind: DecisionKind::Generation {
                revision: flipped.generation.revision.value(),
                before: before.map(Revision::value),
            },
            targets: plan.targets,
        };
        let Some(apex) = decision.targets.first().map(|target| target.apex.clone()) else {
            return dropped(self.no_set(String::from("have no change of a signed zone")));
        };
        *book.pending() = Some(Pending {
            command: command.clone(),
            apex,
            flipped,
            lines,
            filled,
            problem: String::new(),
        });
        self.owner().put(command, Some(State::Deciding));
        match self.write_decision(&decision, (&plan.made, plan.time.as_ref()), before, now) {
            Ok(Ok(())) => {}
            // The store says for certain whether it took the decision.
            Ok(Err(error)) => match self.is_decided(command, now) {
                Ok(true) => {}
                Ok(false) => {
                    *book.pending() = None;
                    return dropped(CommandError::Storage(error));
                }
                Err(Waits(problem)) => {
                    tracing::error!(
                        command = command.as_str(),
                        error = error.to_string(),
                        problem,
                        "it is not known whether a change of signed zones is decided, so no other \
                         change is taken until the serial witness says it"
                    );
                    if let Some(pending) = book.pending().as_mut() {
                        pending.problem = error.to_string();
                    }
                    return Err(CommandError::NotSettled {
                        command: command.clone(),
                    });
                }
            },
            Err(end) => {
                *book.pending() = None;
                let first = zones.first();
                return dropped(match first {
                    Some(id) => self.unsigned(id, end),
                    None => self.no_set(String::from("have no change of a signed zone")),
                });
            }
        }
        self.go_on(command, now)
    }

    /// Write each version as `signed.next`.
    fn fill(&self, made: &[Made]) -> Result<Vec<Arc<Filled>>, CommandError> {
        let fill = |one: &Made| {
            let header = self.write_next(&one.new);
            Ok(Arc::new(Filled {
                version: Arc::clone(&one.new.zone),
                header: header.map_err(|end| self.unsigned(one.source.id(), end))?,
                source: Arc::clone(&one.source),
                served: one.served.clone(),
            }))
        };
        made.iter().map(fill).collect()
    }

    /// Say in the ledger that the change is staged, and make the pointer durable that its decision
    /// starts from.
    fn stage_row(
        &self,
        command: &CommandId,
        generation: &ConfigGeneration,
    ) -> Result<(), CommandError> {
        self.control.stage(command, &generation.to_bytes()?)?;
        self.generations.sync_pointer()?;
        Ok(())
    }

    /// Write `decision`. Where a zone is signed, it goes in under one more look at the clock, at
    /// which each version still holds. The outer error says that nothing was written.
    fn write_decision(
        &self,
        decision: &NewDecision,
        (made, time): (&[Made], Option<&Time>),
        before: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Result<(), StoreError>, End> {
        let write = || self.on_store(before, |store, basis| store.decide(decision, basis, now));
        let Some(time) = time else {
            return Ok(write());
        };
        let since = [time.at];
        self.signing_time(&time.clock, time.newest_inception, &since, |last| {
            if made.iter().any(|one| !one.new.times.hold_at(last.wall())) {
                return refused(NotRenewed::NotMade(NotMade::Times));
            }
            Ok(write())
        })
    }

    /// Whether the store has the decision of `command`, after a write that makes each earlier one
    /// durable.
    fn is_decided(&self, command: &CommandId, now: UnixSeconds) -> Result<bool, Waits> {
        let apex = self
            .change_book()
            .pending()
            .as_ref()
            .map(|pending| pending.apex.clone());
        let apexes: Vec<Vec<u8>> = apex.into_iter().collect();
        let active = self.generations.current()?;
        self.on_store(active, |store, basis| store.prove_rows(&apexes, basis, now))?;
        Ok(self.decision_of(command)?.is_some())
    }

    /// Drop the change `command`, which has no decision, for `why`: its files, its revision and then
    /// its row. The owner keeps it until all three went.
    fn drop_change(&self, command: &CommandId, zones: &[ZoneId], why: String, now: UnixSeconds) {
        self.change_book().drop_it(Dropped {
            command: command.clone(),
            zones: zones.to_vec(),
            why,
        });
        self.owner().put(command, Some(State::Dropping));
        self.write_off(command, now);
    }

    /// Walk the decided change `command` and publish its end.
    fn go_on(&self, command: &CommandId, now: UnixSeconds) -> Result<Ended, CommandError> {
        self.owner().put(command, Some(State::Walking));
        self.walk(command, now)
            .map_err(|waits| still_open(command, waits))?;
        self.owner().put(command, Some(State::Publishing));
        self.publish_end(command, now)
    }

    /// Publish what the ended change `command` left, once its end is proven, and then finish it. The
    /// bar of the owner stays until the publication is done.
    fn publish_end(&self, command: &CommandId, now: UnixSeconds) -> Result<Ended, CommandError> {
        let open = |waits| still_open(command, waits);
        let (decision, runs) = self.end_of(command, now).map_err(open)?;
        let Some(revision) = runs else {
            *self.change_book().pending() = None;
            self.owner().put(command, Some(State::Result));
            self.signing_ended(command, now);
            if !self.is_told(command) {
                return Err(CommandError::NotSettled {
                    command: command.clone(),
                });
            }
            let end = decision.head.end.and_then(|end| end.problem);
            return Err(self.no_set(format!(
                "keep their signed versions, because the change failed: {}",
                end.unwrap_or_else(|| String::from("a restore ended it"))
            )));
        };
        let unproven = self.unproven(&decision, revision).map_err(open)?;
        // The book keeps the set until the publication returned, so a panic in it leaves the set to
        // the next try.
        let set = self.change_book().pending().as_ref().map(|pending| {
            let filled = pending.filled.iter().map(Arc::clone).collect();
            (pending.flipped.clone(), filled)
        });
        let Some((flipped, filled)) = set else {
            return Err(open(Waits(String::from(
                "this process does not hold the set of the change. Restart the server",
            ))));
        };
        let (generation, moved_serials) =
            (flipped.generation.clone(), flipped.moved_serials.clone());
        let catalogs = flipped.gate.catalogs.clone();
        self.publish_change((flipped, filled), &decision, unproven, now);
        let done = self.change_book().pending().take();
        // The clients have the set, so only the last writes are left.
        self.owner().put(command, Some(State::Result));
        if let Some(done) = done {
            done.lines.log();
        }
        catalogs.iter().for_each(CatalogMove::log);
        self.signing_ended(command, now);
        let ended = Ended {
            generation,
            moved_serials,
            is_told: self.is_told(command),
        };
        tracing::info!(
            command = command.as_str(),
            revision = ended.generation.revision.value(),
            zones = decision.targets.len(),
            "a change of signed zones is served"
        );
        Ok(ended)
    }

    /// Whether the ledger has the last state of `command`, so a client can hear it. A ledger with no
    /// row has nothing to say later.
    fn is_told(&self, command: &CommandId) -> bool {
        self.control.get(command).is_ok_and(|row| {
            row.is_none_or(|row| {
                !matches!(row.state, CommandState::Received | CommandState::Staged)
            })
        })
    }

    /// The decision of `command` with its proven end, and the revision that runs by it, or `None`
    /// where the change failed.
    fn end_of(
        &self,
        command: &CommandId,
        now: UnixSeconds,
    ) -> Result<(SigningDecision, Option<Revision>), Waits> {
        let current = self.generations.current()?;
        let gone = || Waits(String::from("the store holds no such decision"));
        let decision = self.decision_of(command)?.ok_or_else(gone)?;
        let decision = self.proven(&decision, current, now)?.ok_or_else(gone)?;
        if !is_settled(&decision) {
            self.owner().put(command, Some(State::Walking));
            return Err(Waits(String::from("its end is not proven")));
        }
        let DecisionKind::Generation { revision, .. } = decision.head.kind else {
            return Err(Waits(String::from("the decision names no revision")));
        };
        let revision = Revision::new(revision);
        let result = decision.head.end.as_ref().map(|end| end.result);
        let runs = match result {
            None | Some(DecisionResult::Applied) => true,
            Some(DecisionResult::Failed) => false,
            Some(DecisionResult::Void) => current == Some(revision),
        };
        Ok((decision, runs.then_some(revision)))
    }

    /// Give the clients the set of the change, with each stop that came after its judgment. A zone
    /// whose version failed serves its old one where that has the same source, and else it waits for
    /// a signature. A zone of `unproven` stops.
    fn publish_change(
        &self,
        (mut flipped, filled): (Flipped, Vec<Arc<Filled>>),
        decision: &SigningDecision,
        unproven: Vec<(ZoneId, String)>,
        now: UnixSeconds,
    ) {
        let snapshot = &mut flipped.snapshot;
        let mut back = Vec::new();
        let mut moved = Vec::new();
        for one in &filled {
            let id = one.source.id();
            if state_of(&decision.targets, id) == Some(TargetState::Failed) {
                let source = Zone::clone(&one.source);
                back.push(Arc::new(match &one.served {
                    Some(served) => source.with_form_of(served),
                    None => source,
                }));
                continue;
            }
            // The version serves in each case, because its row names it. A file that is lost or waits
            // for its name is open work, which the next renewal ends.
            let is_named = matches!(
                self.rename_next(&one.version, &one.header),
                Ok(Filed::Named)
            );
            let open = (!is_named).then(|| Open::Rename(Arc::new(one.header.clone())));
            self.owe(id, open);
            if !flipped.replay.serves_files_of(id) {
                moved.push((id.clone(), one.source.source_digest()));
            }
        }
        if !back.is_empty() {
            let ids: Vec<ZoneId> = back.iter().map(|zone| zone.id().clone()).collect();
            snapshot.zones = Arc::new(match snapshot.zones.with_shared_zones(back) {
                Ok(zones) => zones,
                Err(error) => {
                    let reason: Arc<str> = Arc::from(format!(
                        "its new signed version failed, and the set has no place for the zone with \
                         no signature: {error}. Change the zone again"
                    ));
                    let stops: Vec<_> = ids
                        .into_iter()
                        .map(|id| (id, Arc::clone(&reason)))
                        .collect();
                    snapshot.zones.with_stopped(&stops)
                }
            });
        }
        // The judgment of the files passes a zone that has a policy and no signature yet. The row now
        // names what the zone serves, so nothing is left to wait for. A zone that failed keeps its
        // wait.
        let done = decision
            .targets
            .iter()
            .filter(|stored| stored.state == TargetState::Done)
            .filter_map(|stored| ZoneId::new(&stored.target.zone_id).ok())
            .filter(|id| !unproven.iter().any(|(other, _)| other == id));
        self.end_waits(&done.collect::<Vec<_>>());
        for (id, problem) in unproven {
            self.zone_book().stop(
                &id,
                Arc::from(format!(
                    "its records are not the ones that its signed change was made from: {problem}. \
                     Restart the server, and restore an archive if the zone stays stopped"
                )),
            );
        }
        self.keep_expired(snapshot);
        self.serve_generation(flipped, None, now.value());
        if let Some(live) = &self.live {
            self.unsettled().serves_from(&moved);
            self.end_what_serves(live);
        }
    }

    /// Stop in `snapshot` each copy of a secondary that passed its deadline after `snapshot` was
    /// made.
    fn keep_expired(&self, snapshot: &mut Snapshot) {
        let Some(live) = &self.live else {
            return;
        };
        let served = live.snapshot();
        let expired = |zone: &&Zone| {
            zone.explicit_stop() == Some(STOP_EXPIRED) && snapshot.secondaries.contains(zone.id())
        };
        let stops: Vec<(ZoneId, Arc<str>)> = served
            .zones
            .iter()
            .filter(expired)
            .map(|zone| (zone.id().clone(), Arc::from(STOP_EXPIRED)))
            .collect();
        if !stops.is_empty() {
            snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
        }
    }

    /// Stop each zone that a walk held and that still serves. A start does nothing here, because it
    /// has published nothing, and its set takes each hold from the store.
    pub(super) fn stop_held(&self) {
        let Some(live) = self.live.as_ref().filter(|_| self.serves_a_set()) else {
            return;
        };
        let Some(protected) = self.witness_lock().as_ref().map(|held| held.protected()) else {
            return;
        };
        let published = live.snapshot();
        let held = |zone: &&Zone| {
            zone.origin() == Origin::Operator
                && zone.explicit_stop().is_none()
                && protected.is_held(zone.apex())
        };
        let stops: Vec<(ZoneId, Arc<str>)> = published
            .zones
            .iter()
            .filter(held)
            .filter_map(|zone| {
                let reason = protected.stop(zone.apex(), Candidate::Zone(zone))?;
                Some((zone.id().clone(), Arc::from(reason)))
            })
            .collect();
        if stops.is_empty() {
            return;
        }
        for (id, reason) in &stops {
            tracing::error!(
                zone = id.as_str(),
                reason = &**reason,
                "the zone is stopped"
            );
        }
        live.publish_zones(Arc::new(published.zones.with_stopped(&stops)), |zones| {
            if let Some(commit) = &self.zones_commit {
                commit.commit_zones(zones);
            }
        });
    }

    /// Try once each step that a change of this process left, for a writer that took the lock. A
    /// change that a start left waits for the next start.
    pub(in crate::command) fn retry_own(&self) {
        let now = UnixSeconds::new(self.wall_now());
        for (command, state) in self.owner().held() {
            if self.change_book().is_own(&command) {
                self.retry_one(&command, state, now);
            }
        }
    }

    /// Whether the change `command` of this process is still to be decided, walked or published. It is
    /// tried once more then.
    pub(super) fn retry_change(&self, command: &CommandId, state: State, now: UnixSeconds) -> bool {
        if !self.change_book().has(command) {
            // Only a change of a start is published with no set here. For one of this process nothing
            // says that the clients have its set, so the bar stays.
            let is_lost = state == State::Publishing && self.change_book().is_own(command);
            if is_lost {
                tracing::error!(
                    command = command.as_str(),
                    "the publication of a change of signed zones did not end, and its set is gone, \
                     so no other change is taken. Restart the server"
                );
            }
            return is_lost;
        }
        let ended = match state {
            State::Deciding => match self.is_decided(command, now) {
                Ok(true) => self.go_on(command, now),
                Ok(false) => {
                    let taken = self.change_book().pending().take();
                    if let Some(pending) = taken {
                        let ids = pending.filled.iter().map(|one| one.source.id().clone());
                        let ids: Vec<ZoneId> = ids.collect();
                        let why = format!("the change was not decided: {}", pending.problem);
                        self.drop_change(command, &ids, why, now);
                    }
                    return true;
                }
                Err(waits) => Err(still_open(command, waits)),
            },
            State::Walking => self.go_on(command, now),
            State::Publishing => self.publish_end(command, now),
            State::OtherKind | State::Result | State::Dropping => return false,
        };
        match ended {
            // The root can hold an edit that came while the change waited, and the next pass takes it.
            Ok(ended) => {
                self.follow_generation(&ended.generation, Carried::NONE, Overwrite::NotEdits);
            }
            Err(CommandError::NotSettled { .. }) => {}
            Err(error) => tracing::error!(
                command = command.as_str(),
                error = error.logged().to_string(),
                "a change of signed zones that waited failed"
            ),
        }
        true
    }

    fn change_book(&self) -> &ChangeBook {
        self.changes()
    }
}

/// Say why the change `command` waits, for a caller that then gives no end of it.
fn still_open(command: &CommandId, Waits(problem): Waits) -> CommandError {
    tracing::error!(
        command = command.as_str(),
        problem,
        "a change of signed zones is not at its end, so no other change is taken. The next change, \
         or a pass over the configuration root, tries it again"
    );
    CommandError::NotSettled {
        command: command.clone(),
    }
}

fn state_of(targets: &[StoredTarget], id: &ZoneId) -> Option<TargetState> {
    let own = |stored: &&StoredTarget| stored.target.zone_id == id.as_str();
    targets.iter().find(own).map(|stored| stored.state)
}

fn operator<'z>(zones: &'z Zones, id: &ZoneId) -> Option<&'z Zone> {
    zones
        .iter()
        .find(|zone| zone.origin() == Origin::Operator && zone.id() == id)
}

fn base_of(row: &WitnessRow) -> BaseRow {
    BaseRow {
        serial: row.serial,
        digest: row.digest,
        digest_version: row.digest_version,
    }
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
