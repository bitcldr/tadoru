//! A save that changes signed zones: its new versions, its decision, and the publication of its end.
//!
//! The versions are made and judged in memory first. Their files, the revision and the row of the
//! ledger come before the decision, and each error up to there drops the change whole. From the
//! decision on, the change goes forward: the walk moves the pointer and the rows, and then the set
//! of the clients follows. A step with no known end keeps the change with its owner, and the next
//! writer or the next pass of the watcher tries it again. A stop of the server loses only what is
//! here, because the next start reads the same decision and the same files.

use std::cell::Cell;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use settings::Snapshot;
use settings::error::ConfigError;
use signer::KeyFile;
use state::{
    BaseRow, DecisionKind, Frames, FramesOf, KeysRow, NewDecision, NewRow, SignedFact,
    SigningDecision, SigningTarget, SigningWait, StoreError, StoredTarget, TargetRow, TargetState,
    WitnessRow,
};
use tadoru_core::{CommandId, CommandState, Revision, UnixSeconds};
use zone::sign::{KeyShape, SignedForm};
use zone::signed_file::{self, Change, Denial};
use zone::{
    Compared, ContentDigest, Origin, SerialScheme, SigningPolicy, Zone, ZoneError, ZoneId, Zones,
};
use zone_store::zone_clock::{Ask, SharedClock, SigningTime, WaitLook};

use super::admission::{NoPass, Room};
use super::ds_gone::{Judged, NotStanding, NotYet};
use super::rollover::is_fresh;

use super::guard::{Candidate, Cause, Changed, Kind, Policied, kind_of, meta_of};
use super::key_read::KeyRead;
use super::keys::Brought;
use super::leave::{Leaving, Unsigned};
use super::owed::was_made;
use super::pairs::Quiet;
use super::renew::{End, Filed, NotRenewed, Read, not_made, refused, shared, waits};
use super::run::{MadeRun, RunInput, Same, SizeKey, Sizes, SourceKey};
use super::serial_room::Signs;
use super::source::Again;
use super::transition::{self, Pair, Side, Transition};
use super::turn::{OldDsGone, Turn, source_key};
use super::unsettled::Open;
use super::version::{NamedFile, NewVersion, NotMade, Sources};
use super::walk::{OwnProof, Waits, is_settled, zone_of};
use crate::command::applying::owner::State;
use crate::command::copies::STOP_EXPIRED;
use crate::command::journal::updates::GenerationReplay;
use crate::command::witness::{CatalogMove, GenerationGate, apex_key, system_time};
use crate::command::{
    Carried, CommandError, ConfigManager, Flipped, Locked, MovedSerial, Overwrite, Payload,
    UnmovedLines, ZonesHandle, hooks,
};
use crate::generation::{ConfigGeneration, FileSet, Marks};

/// The zones with a policy that a generation signs again, or whose policy it changes. Then each
/// signed or protected name that it changes in another way. Then each name that leaves the signed
/// state.
#[derive(Debug, Default)]
pub(in crate::command) struct Changing<'a>(Vec<ChangingZone>, Vec<Quiet>, Vec<Leaving<'a>>);

/// One of the first ones.
#[derive(Debug)]
struct ChangingZone {
    id: ZoneId,
    transition: Transition,
    /// What its new source was made from, the same in each turn.
    source: SourceKey,
    /// The digest of that source.
    digest: ContentDigest,
}

impl Changing<'_> {
    pub(in crate::command) fn has(&self, id: &ZoneId) -> bool {
        self.0.iter().any(|one| one.id == *id)
    }

    /// Each zone whose signing ends and that serves on with no signature.
    pub(in crate::command) fn unsigned_zones(&self) -> Vec<ZoneId> {
        self.2
            .iter()
            .filter_map(Leaving::goes_on)
            .cloned()
            .collect()
    }

    /// Whether the zone `id` gets a new signed version.
    pub(super) fn signs(&self, id: &ZoneId) -> bool {
        self.signed().any(|one| one.id == *id)
    }

    /// Each zone that gets a new signed version.
    fn signed(&self) -> impl Iterator<Item = &ChangingZone> {
        let signs = |one: &&ChangingZone| one.transition == Transition::Signs;
        self.0.iter().filter(signs)
    }
}

/// A zone that gets a version, with its keys and the size of that version.
struct Sized {
    read: Read,
    key: SourceKey,
    keys: Arc<KeyFile>,
    /// The same file, where the change brings it.
    brought: Option<Brought>,
    sizes: Sizes,
    /// The zone at this name that serves a signed version now.
    served: Option<Arc<Zone>>,
    scheme: SerialScheme,
}

/// The run of a version of this change, with what its zone has.
struct Found {
    run: MadeRun,
    header: signed_file::Made,
    source: Arc<Zone>,
    digest: ContentDigest,
    served: Option<Arc<Zone>>,
    brought: Option<Brought>,
}

/// A version of this change.
struct Made {
    new: Box<NewVersion>,
    source: Arc<Zone>,
    /// The digest of the source.
    digest: ContentDigest,
    served: Option<Arc<Zone>>,
    /// Its new key file, where the change brings one.
    brought: Option<Brought>,
}

/// Why a turn has no version for each zone.
enum Short {
    /// It asks for work outside the lock.
    Asks,
    /// The clock allows no signature, or the server stops, so nothing of the change can go on.
    Ends(CommandError),
    /// The refusal of the change.
    Refused(CommandError),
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
    /// The waits of the looks that the end of a signing in `targets` rests on, each with its zone.
    waited: Vec<(ZoneId, SigningWait)>,
    /// The word of the person who asked for a first signature, where its name needs one.
    old_ds: Option<OldDsGone>,
}

impl Plan {
    /// The plan with the frame of each thaw of `marks` in the target of its zone.
    pub(in crate::command) fn with_thaws(mut self, marks: &Marks) -> Self {
        for target in &mut self.targets {
            let is_own = |zone: &String| *zone == target.zone_or_empty();
            // A name that the zone left has a target of its own, and it says no source.
            if target.source.is_none() || !marks.thaws.iter().any(|thaw| is_own(&thaw.zone)) {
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
    file: Arc<NamedFile>,
    /// The zone with the same records and no signature.
    source: Arc<Zone>,
    digest: ContentDigest,
    served: Option<Arc<Zone>>,
    compared: Option<Compared>,
    before: Option<(Arc<Zone>, usize)>,
    /// Its share of the memory of the runs goes back with it.
    _room: Option<Room>,
}

/// A change that is decided, or whose decision has no known end, with what the clients get at its
/// end.
struct Pending {
    command: CommandId,
    /// The hold of the lock that judged the set and put its files in place.
    hold: u64,
    /// The apex of one target, for the proof of the decision.
    apex: Vec<u8>,
    flipped: Flipped,
    lines: UnmovedLines,
    /// The targets of the decision, as the set that was judged gave them.
    targets: Vec<SigningTarget>,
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

    pub(super) fn is_own(&self, command: &CommandId) -> bool {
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
    pub(super) fn unsigned(&self, id: &ZoneId, end: End) -> CommandError {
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

/// The zone `id` of the set served now, where it answers at the name of `zone`.
fn served_by<'s>(live: Option<&'s Snapshot>, id: &ZoneId, zone: &Zone) -> Option<&'s Arc<Zone>> {
    let served = shared(live?, id)?;
    (served.explicit_stop().is_none() && served.apex() == zone.apex()).then_some(served)
}

/// A zone of a change, with what its records said.
struct Looked<'z> {
    one: Changed,
    zone: &'z Arc<Zone>,
    served: Option<&'z Arc<Zone>>,
    source: SourceKey,
    said: Said,
}

/// The digests of the source of a zone.
#[derive(Clone, Copy)]
struct Said {
    /// Of the version that is served, where the change compares the two.
    before: Option<ContentDigest>,
    after: ContentDigest,
}

/// The keys of a zone that has none to read. The records and the digest of a source do not depend on
/// its keys, and a version asks for its size with the keys that sign.
pub(super) const NO_KEYS: KeyShape = KeyShape {
    keys: 1,
    sign_keys: 1,
    sign_rest: 1,
    signature: 64,
    public_key: 64,
};

/// The name of `one` before and after the change, where `zone` is there after it. `served` is the zone
/// of the set served now.
fn pair_of<'z>(
    one: &'z Changed,
    zone: &'z Zone,
    served: Option<&Arc<Zone>>,
    said: Said,
) -> Pair<'z> {
    let before = one.before.as_ref().map(|before| Side {
        id: &before.id,
        kind: Kind::Primary,
        policy: before.policy.as_ref(),
        enabled: before.enabled,
        source: said.before.map(|digest| digest.octets()),
        served_denial: served.and_then(|served| served.signed()?.denial()),
    });
    let after = Side {
        id: &one.id,
        kind: kind_of(zone),
        policy: zone.overrides().signing(),
        enabled: zone.enabled(),
        source: Some(said.after.octets()),
        served_denial: None,
    };
    Pair {
        before,
        after: Some(after),
        cause: one.cause,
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
    /// [`CommandError::Busy`] where the turn asks for a look at a large source.
    pub(in crate::command) fn transitions<'s>(
        &'s self,
        snapshot: &mut Snapshot,
        Policied {
            changed,
            quiet,
            leaves,
            ..
        }: Policied<'s>,
        (files, replay): (&FileSet, &GenerationReplay),
        turn: &Turn<'_>,
    ) -> Result<Changing<'s>, CommandError> {
        let mut changing = Changing(Vec::new(), quiet, leaves);
        if changed.is_empty() {
            return Ok(changing);
        }
        let live = self.live.as_ref().map(|live| live.snapshot());
        // What the records refuse comes before the first read of a key file, because no key file mends
        // it. The key file of one zone then hides the records of no other one.
        let mut looked = Vec::new();
        for one in changed {
            let Some(zone) = snapshot.zones.operator_zone(&one.id) else {
                continue;
            };
            let served = served_by(live.as_deref(), &one.id, zone);
            let source = source_key(files, replay, zone);
            let Some(said) = self.look_at(&one, (zone, &source), served, turn)? else {
                continue;
            };
            looked.push(Looked {
                one,
                zone,
                served,
                source,
                said,
            });
        }
        if turn.asks() {
            return Err(CommandError::Busy);
        }
        let mut kept = Vec::new();
        for Looked {
            one,
            zone,
            served,
            source,
            said,
        } in looked
        {
            let pair = pair_of(&one, zone, served, said);
            let key = || self.key_read(&one.id, zone.apex());
            let transition = transition::judge(&pair, one.thaws, one.served_key, key)
                .map_err(|refusal| refusal.error(&self.roots.config.path, &one.id, zone.apex()))?;
            let id = one.id;
            if matches!(transition, Transition::Off | Transition::InHold) {
                let apex = zone.apex().clone();
                changing.1.push(Quiet { apex, id });
                continue;
            }
            // Other keys need a version of their own, whatever else the change leaves as it was.
            let brings = turn.brings().is_some_and(|brings| *brings.zone() == id);
            let transition = match transition {
                Transition::Carried | Transition::LaterDays if brings => Transition::Signs,
                transition => transition,
            };
            if transition != Transition::Signs
                && let Some(served) = served
            {
                kept.push(Arc::new(Zone::clone(zone).with_form_of(served)));
            }
            if transition != Transition::Carried {
                changing.0.push(ChangingZone {
                    id,
                    transition,
                    source,
                    digest: said.after,
                });
            }
        }
        if !kept.is_empty() {
            let zones = snapshot.zones.with_shared_zones(kept);
            snapshot.zones = Arc::new(zones.map_err(|error| self.no_set(error.to_string()))?);
        }
        Ok(changing)
    }

    /// Refuse the records of `zone`, whose policy asks for a signature, where no version of them can be
    /// signed, and give the digests of its source. It judges no key, so a held zone and one that is
    /// turned off meet it too. `None` where the turn asks for a look at one of the sources.
    fn look_at(
        &self,
        one: &Changed,
        (zone, source): (&Arc<Zone>, &SourceKey),
        served: Option<&Arc<Zone>>,
        turn: &Turn<'_>,
    ) -> Result<Option<Said>, CommandError> {
        // A held zone with no policy can thaw. Its digest depends on no denial and no key.
        let policy = zone.overrides().signing();
        let denial = policy.map_or(Denial::Nsec, SigningPolicy::denial);
        // A held zone and one that is off get no version, so nobody asks for their size.
        let signs = policy.is_some() && zone.enabled() && one.cause != Some(Cause::Held);
        let shape = signs.then(|| self.key_shape(zone)).flatten();
        let sizes = |zone: &Arc<Zone>, source: SourceKey| {
            let key = SizeKey {
                source,
                shape: shape.unwrap_or(NO_KEYS),
                denial,
            };
            turn.sizes(key, zone)
        };
        // A first signature compares no source.
        let was_signed =
            (one.before.as_ref()).is_some_and(|before| before.policy.is_some() && before.enabled);
        let served = served.filter(|_| was_signed && policy.is_some() && zone.enabled());
        let before = served.map(|served| sizes(served, SourceKey::Served(Same::of(served))));
        // The turn asks for both of them at once.
        let (after, before) = match (sizes(zone, source.clone()), before) {
            (Some(after), None) => (after, None),
            (Some(after), Some(Some(before))) => (after, Some(before.digest)),
            (None, _) | (_, Some(None)) => return Ok(None),
        };
        let said = Said {
            before,
            after: after.digest,
        };
        let pair = pair_of(one, zone, served, said);
        // A zone that keeps its version asks for no key.
        let judged = transition::judge(&pair, one.thaws, one.served_key, || KeyRead::NotOpen);
        // A zone that is stopped has not all of its records, and a step that signs it refuses it for
        // its stop.
        if judged == Ok(Transition::Carried) || zone.explicit_stop().is_some() || policy.is_none() {
            return Ok(Some(said));
        }
        after.takes.map_err(|problem| {
            CommandError::Invalid(ConfigError::invalid(
                &self.roots.config.path.join(meta_of(&one.id)),
                "signing",
                format!(
                    "belongs to zone {} at {}, whose records cannot be signed: {problem}",
                    one.id,
                    zone.apex()
                ),
            ))
        })?;
        Ok(Some(said))
    }

    /// The shape of the keys that sign `zone`, or `None` where it has no key file that reads. The step
    /// that signs says why.
    fn key_shape(&self, zone: &Zone) -> Option<KeyShape> {
        let files = self.key_files.as_ref()?().ok()?;
        let keys = files.read(zone.id(), zone.apex()).ok()??;
        Some(keys.shape())
    }

    /// Whether a save of `changing` needs a decision. A start drops a staged change of a signed name
    /// that has none. So a save that also moves rows of zones with no signature needs one: rows that
    /// moved before the pointer would stop the zones that go back.
    pub(in crate::command) fn decides(
        &self,
        changing: &Changing<'_>,
        gate: &GenerationGate,
    ) -> bool {
        // With no store of the witness here, nothing writes the rows of the gate.
        let writes_rows = || !gate.writes.is_empty() && self.witness_lock().is_some();
        !changing.0.is_empty()
            || !changing.2.is_empty()
            || (!changing.1.is_empty() && writes_rows())
    }

    /// Refuse a decision of a sync, and a thaw that changes a signed zone beside its own.
    /// A sync writes the zones of its members, and no decision here takes one of them.
    ///
    /// # Errors
    ///
    /// The refusal, for each such change.
    pub(in crate::command) fn refuse_kind(
        &self,
        payload: &Payload,
        (changing, zones, gate): (&Changing<'_>, &Zones, &GenerationGate),
    ) -> Result<(), CommandError> {
        let words = match payload {
            _ if !self.decides(changing, gate) => return Ok(()),
            Payload::CatalogSync { .. } => return Err(self.no_sync(changing, zones, gate)),
            Payload::Thaw { zone, .. } if changing.0.iter().any(|one| one.id != *zone) => {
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

    /// The refusal of a sync that needs a decision.
    fn no_sync(
        &self,
        changing: &Changing<'_>,
        zones: &Zones,
        gate: &GenerationGate,
    ) -> CommandError {
        let refused = |id: &ZoneId, words: String| {
            let file = self.roots.config.path.join(meta_of(id));
            CommandError::Invalid(ConfigError::invalid(&file, "signing", words))
        };
        if let Some(ChangingZone { id, .. }) = changing.0.first() {
            let name = zones
                .operator_zone(id)
                .map_or_else(String::new, |zone| format!(" at {}", zone.apex()));
            return refused(
                id,
                format!(
                    "belongs to zone {id}{name}, which a sync of a catalog zone changes, and no sync \
                     changes a signed zone"
                ),
            );
        }
        if let Some(leaving) = changing.2.first() {
            return refused(
                leaving.id(),
                format!(
                    "belongs to zone {} at {}, whose signing a sync of a catalog zone would end, and no \
                     sync does that",
                    leaving.id(),
                    leaving.apex()
                ),
            );
        }
        // The members of a sync have no row that the gate judges. A catalog zone of this server has
        // one, and it moves where a zone that it lists comes or goes.
        let catalog = gate.writes.iter().find_map(|row| row.zone_id.as_deref());
        let catalog = catalog.map_or_else(String::new, |id| format!(" {id}"));
        match changing.1.first() {
            Some(Quiet { apex, id }) => refused(
                id,
                format!(
                    "belongs to zone {id} at {apex}, which is held or was served signed. The sync \
                     changes it together with the catalog zone{catalog} of this server, which lists \
                     another member of the sync. Take the key catalog out of the zone.toml of the \
                     member that leaves, and the next try passes"
                ),
            ),
            None => self.no_set(String::from("have no change of a signed zone")),
        }
    }

    /// The refusal of a command that has its row and then needs work outside the lock. The turn looked
    /// for all of it before the row, on the same state and under the same lock, so this is a fault of
    /// the server. The row says so, and nothing is asked for again.
    pub(in crate::command) fn asked_with_a_row(&self) -> CommandError {
        self.no_set(String::from(
            "were judged twice for this change, and the second time a signed version did not fit any \
             more. Nothing of the change runs. Send it again",
        ))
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
    /// The refusal that the save gives before its first signature, and [`CommandError::Busy`] where the
    /// turn asks for a size.
    pub(in crate::command) fn would_sign(
        &self,
        changing: &Changing<'_>,
        snapshot: &Snapshot,
        current: Option<Revision>,
        turn: &Turn<'_>,
    ) -> Result<Vec<ZoneId>, CommandError> {
        self.needs_a_server(changing)?;
        self.first_ones(changing, snapshot, None, |_, _| Ok(()))?;
        for leaving in &changing.2 {
            self.key_end(leaving.id(), leaving.apex())?;
        }
        match self.sized(changing, snapshot, current, turn) {
            Ok(_) => Ok(changing.signed().map(|one| one.id.clone()).collect()),
            Err(Short::Ends(error) | Short::Refused(error)) => Err(error),
            Err(Short::Asks) => Err(CommandError::Busy),
        }
    }

    /// Refuse the zones of `changing` that must not get a first signature now, and ask `place` for each
    /// one that gets a version.
    fn first_ones(
        &self,
        changing: &Changing,
        snapshot: &Snapshot,
        gone: Option<&OldDsGone>,
        place: impl Fn(&ZoneId, &dns_proto::Name<'_>) -> Result<(), End>,
    ) -> Result<(), CommandError> {
        for one in changing.signed() {
            let Some(zone) = shared(snapshot, &one.id) else {
                continue;
            };
            let first = self.may_sign_first(zone, Signs::Change, gone);
            first
                .and_then(|()| place(&one.id, zone.apex()))
                .map_err(|end| self.unsigned(&one.id, end))?;
        }
        Ok(())
    }

    /// Refuse a change of a signed zone by a command that has no store of the serial witness, such as
    /// one with the server stopped. It can write no decision.
    fn needs_a_server(&self, changing: &Changing) -> Result<(), CommandError> {
        let can_decide = self.live.is_some() && self.witness_lock().is_some();
        let zones = changing.0.iter().map(|one| &one.id);
        match zones.chain(changing.2.iter().map(Leaving::id)).next() {
            Some(id) if !can_decide => {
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
        changing: &Changing<'_>,
        snapshot: &Snapshot,
        current: Option<Revision>,
        turn: &Turn<'_>,
    ) -> Result<Vec<Sized>, Short> {
        let mut sized = Vec::new();
        for one in changing.signed() {
            let zone = shared(snapshot, &one.id);
            let brought = zone.map(|zone| self.brought(zone, turn)).transpose();
            let brought = brought.map_err(Short::Refused)?.flatten();
            let read = self.sized_one(one, brought, (snapshot, current), turn);
            let read = read.map_err(|end| Short::Refused(self.unsigned(&one.id, end)))?;
            // Each question of the turn goes out at once.
            sized.extend(read);
        }
        if turn.asks() {
            return Err(Short::Asks);
        }
        if sized.is_empty() {
            return Ok(sized);
        }
        // None of these zones has a signed form in this set, so each version adds its records alone.
        let adds = |one: &Sized| (one.sizes.size.records).saturating_sub(one.read.zone.records());
        let added = sized.iter().map(adds).fold(0, usize::saturating_add);
        let room = snapshot.zones.room_signed(|_| SignedForm::Held);
        let room = room.and_then(|records| match records.saturating_add(added) {
            records if records > zone::MAX_SET_RECORDS => Err(ZoneError::TooManySetRecords {
                records,
                limit: zone::MAX_SET_RECORDS,
            }),
            _ => Ok(()),
        });
        match room {
            Ok(()) => Ok(sized),
            Err(error) => Err(Short::Refused(self.no_set(format!(
                "have no room for the signed zones of this change: {error}"
            )))),
        }
    }

    /// `None` where the turn asks for the size of its source.
    fn sized_one(
        &self,
        ChangingZone { id, source, .. }: &ChangingZone,
        brought: Option<Brought>,
        (snapshot, current): (&Snapshot, Option<Revision>),
        turn: &Turn<'_>,
    ) -> Result<Option<Sized>, End> {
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
        let keys = match &brought {
            Some(brought) => Arc::clone(brought.file()),
            None => {
                let keys = self.keys_of(&read);
                Arc::new(keys.map_err(|end| self.names_the_command(&read.zone, end))?)
            }
        };
        let own = zone.overrides().serial();
        let scheme = own.unwrap_or_else(|| snapshot.server.zone_defaults().serial());
        let size = SizeKey {
            source: source.clone(),
            shape: keys.shape(),
            denial: read.policy.denial(),
        };
        let Some(sizes) = turn.sizes(size, &read.zone) else {
            return Ok(None);
        };
        let now = served.as_ref().map_or(0, |served| served.served_count());
        Sources::takes(&keys, &read.policy, &sizes.size, now)
            .map_err(|error| self.names_the_command(&read.zone, not_made(error)))?;
        sizes
            .takes
            .clone()
            .map_err(|error| not_made(error.into()))?;
        Ok(Some(Sized {
            read,
            key: source.clone(),
            keys,
            brought,
            sizes,
            served,
            scheme,
        }))
    }

    /// Whether this turn has each version of `changing` for `command`, before the change has its row.
    /// It writes the repairs of an earlier renewal, and nothing of the change. What it found stays
    /// with `turn`.
    ///
    /// # Errors
    ///
    /// [`CommandError::Busy`] where the turn asks for work, and what ends the change with no row. A
    /// refusal of the change is no error here, because the save gives it with its row.
    pub(in crate::command) fn look_for_versions(
        &self,
        command: &CommandId,
        changing: &Changing<'_>,
        snapshot: &Snapshot,
        current: Option<Revision>,
        turn: &Turn<'_>,
    ) -> Result<(), CommandError> {
        if self.needs_a_server(changing).is_err() {
            return Ok(());
        }
        match self.found(command, changing, snapshot, current, turn) {
            Ok((found, _)) => {
                found.into_iter().for_each(|one| turn.keep(one.run));
                Ok(())
            }
            Err(Short::Refused(_)) => Ok(()),
            Err(Short::Asks) => Err(CommandError::Busy),
            Err(Short::Ends(error)) => Err(error),
        }
    }

    /// The run of each version of `changing` for `command`, each one good at one time of the clock.
    fn found(
        &self,
        command: &CommandId,
        changing: &Changing<'_>,
        snapshot: &Snapshot,
        current: Option<Revision>,
        turn: &Turn<'_>,
    ) -> Result<(Vec<Found>, Option<Time>), Short> {
        let unused = self.refuse_unused_keys(changing, turn);
        unused.map_err(Short::Refused)?;
        // Before the change makes a key. The version asks the clock again.
        if let Some(brings) = turn.brings() {
            let ends = |end| Short::Ends(self.unsigned(brings.zone(), end));
            self.may_sign_now().map_err(ends)?;
        }
        let place = |id: &ZoneId, apex: &dns_proto::Name<'_>| self.prove_the_place(id, apex, turn);
        let firsts = self.first_ones(
            changing,
            snapshot,
            turn.old_ds_gone(command).as_ref(),
            place,
        );
        firsts.map_err(Short::Refused)?;
        let sized = self.sized(changing, snapshot, current, turn)?;
        let Some(first) = sized.first() else {
            return Ok((Vec::new(), None));
        };
        let id = first.read.zone.id();
        let time = self.time_of(&sized);
        let time = time.map_err(|end| Short::Ends(self.unsigned(id, end)))?;
        let mut found = Vec::new();
        for one in sized {
            let id = one.read.zone.id().clone();
            let run = self.version_of(command, one, &time.at, turn);
            let run = run.map_err(|end| Short::Refused(self.unsigned(&id, end)))?;
            found.extend(run.map_err(|why| Short::Ends(why.into()))?);
        }
        if turn.asks() {
            // The next turn finds them.
            found.into_iter().for_each(|one| turn.keep(one.run));
            return Err(Short::Asks);
        }
        Ok((found, Some(time)))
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
        changing: &mut Changing<'_>,
        (snapshot, gate): (&mut Snapshot, &GenerationGate),
        current: Option<Revision>,
        turn: &Turn<'_>,
    ) -> Result<Plan, CommandError> {
        self.needs_a_server(changing)?;
        self.has_no_debt(changing, (&*snapshot, gate))?;
        // The key files first, because a version takes long to make.
        let (mut leaves, mut waited) = (Vec::new(), Vec::new());
        for leaving in std::mem::take(&mut changing.2) {
            if let Some(wait) = leaving.judged().and_then(Judged::wait) {
                waited.push((leaving.id().clone(), wait.clone()));
            }
            let unsigned = leaving.goes_on().and_then(|id| {
                let own = |one: &&Unsigned| one.zone == *id;
                gate.unsigned.iter().find(own)
            });
            let base = self.row_of(leaving.apex());
            leaves.push(self.leaving_target(leaving, (command, current), base, unsigned)?);
        }
        let changing = &*changing;
        let (found, time) = match self.found(command, changing, snapshot, current, turn) {
            Ok(found) => found,
            Err(Short::Ends(error) | Short::Refused(error)) => return Err(error),
            Err(Short::Asks) => return Err(self.asked_with_a_row()),
        };
        let made = |one: Found| {
            let id = one.source.id().clone();
            let (outcome, at, room) = one.run.into_parts();
            let new = NewVersion::of(outcome, at, one.header, room);
            let new = new.map_err(|end| self.unsigned(&id, end))?;
            Ok::<_, CommandError>(Made {
                new,
                source: one.source,
                digest: one.digest,
                served: one.served,
                brought: one.brought,
            })
        };
        let made: Vec<Made> = found.into_iter().map(made).collect::<Result<_, _>>()?;
        if !made.is_empty() {
            let versions = made.iter().map(|one| Arc::clone(&one.new.zone)).collect();
            let set = self.checked(snapshot, &snapshot.zones, versions);
            snapshot.zones = Arc::new(set.map_err(|problem| self.no_set(problem))?);
        }
        let mut targets = self.targets(changing, &made, (snapshot, gate))?;
        targets.extend(leaves);
        Ok(Plan {
            made,
            targets,
            time,
            waited,
            old_ds: turn.old_ds_gone(command),
        })
    }

    /// The value of the row at `apex`.
    fn row_of(&self, apex: &dns_proto::Name<'_>) -> Option<BaseRow> {
        let held = self.witness_lock();
        held.as_ref()?.row_at(&apex_key(apex)).map(base_of)
    }

    /// Refuse a change with a target at a name, or for a zone, whose old files of an ended signing are
    /// still there,
    /// and one that ends the signing of a zone with a version that is not at its end. It first tries to
    /// take these files away. A change of such a zone that needs no target goes on.
    fn has_no_debt(
        &self,
        changing: &Changing<'_>,
        (snapshot, gate): (&Snapshot, &GenerationGate),
    ) -> Result<(), CommandError> {
        for leaving in &changing.2 {
            let open = self.unsettled().of(leaving.id());
            if open.is_some_and(|open| !matches!(open, Open::Rename(_))) {
                let why = "the last write of the zone is not at its end. Try again";
                return Err(self.unsigned(leaving.id(), End::Waits(String::from(why))));
            }
        }
        let owes = |apex: &[u8], id: &str| {
            let facts = self.protected_names();
            facts.is_some_and(|facts| facts.owed().has_files(apex, id))
        };
        let named = (changing.0.iter())
            .filter_map(|one| {
                Some((
                    apex_key(&crate::apex_in(snapshot, &one.id)?),
                    one.id.as_str(),
                ))
            })
            .chain(
                changing
                    .1
                    .iter()
                    .map(|one| (apex_key(&one.apex), one.id.as_str())),
            )
            .chain(
                changing
                    .2
                    .iter()
                    .map(|one| (apex_key(one.apex()), one.id().as_str())),
            );
        let named = named.map(|(apex, id)| (apex, id.to_owned()));
        let rows = gate.writes.iter();
        let rows = rows.map(|row| (row.apex.clone(), row.zone_id.clone().unwrap_or_default()));
        for (apex, id) in named.chain(rows) {
            if owes(&apex, &id) {
                self.pay_debts(UnixSeconds::new(self.wall_now()));
            }
            if owes(&apex, &id) {
                return Err(CommandError::Storage(StoreError::Failed {
                    operation: "changing a zone whose signing ended",
                    problem: format!(
                        "zone {id}: the old signed files and the key file of the zone or of its name \
                         are not away yet, and the log says why. The server tries it again each \
                         minute. Then send the change again"
                    ),
                }));
            }
        }
        Ok(())
    }

    /// What the row of the command says of the keys that the change brings, with the zone that gets
    /// them.
    ///
    /// # Errors
    ///
    /// Where a DS record can name no key of the new key file.
    pub(in crate::command) fn keys_row(
        &self,
        plan: &Plan,
        turn: &Turn<'_>,
    ) -> Result<Option<KeysRow>, CommandError> {
        for one in &plan.made {
            if let Some(brought) = &one.brought {
                let serial = one.new.zone.served_soa().serial.value();
                return self.row_of_brought(&one.source, brought, serial, turn);
            }
        }
        Ok(None)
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

    /// Refuse a change that makes a key where the clock allows no signature now.
    pub(super) fn may_sign_now(&self) -> Result<(), End> {
        match self.signing_clock.get() {
            Some(clock) => self.signing_time(clock, None, &[], |_| Ok(())),
            None => refused(NotRenewed::ClockStopped),
        }
    }

    /// The outer error refuses the change. The inner one is the stop, and `None` says that the turn
    /// asks for the run.
    fn version_of(
        &self,
        command: &CommandId,
        one: Sized,
        at: &SigningTime,
        turn: &Turn<'_>,
    ) -> Result<Result<Option<Found>, NoPass>, End> {
        let is_filed = self.settle_next(&one.read)?;
        let before = shared(&one.read.published, one.read.zone.id()).cloned();
        let input = RunInput {
            key: one.key,
            source: Arc::clone(&one.read.zone),
            served: one.served.clone(),
            before,
            old: None,
            row: one.read.row,
            keys: one.keys,
            policy: one.read.policy,
            scheme: one.scheme,
            is_filed,
            asked: None,
            change: Change::Decision {
                command: String::from(command.as_str()),
            },
            size: one.sizes.size,
        };
        let header = input.header();
        let stops = || self.closing.load(Ordering::SeqCst) || self.admission.is_stopping();
        let run = match turn.version(input, at, &stops) {
            Ok(run) => run,
            Err(why) => return Ok(Err(why)),
        };
        Ok(Ok(run.map(|run| Found {
            run,
            header,
            source: one.read.zone,
            digest: one.sizes.digest,
            served: one.served,
            brought: one.brought,
        })))
    }

    /// The target of each zone of the change, and of each zone with no signature whose row moves with
    /// the same generation.
    fn targets(
        &self,
        changing: &Changing<'_>,
        made: &[Made],
        (snapshot, gate): (&Snapshot, &GenerationGate),
    ) -> Result<Vec<SigningTarget>, CommandError> {
        let held = self.witness_lock();
        let base = |apex: &[u8]| {
            let row = held.as_ref().and_then(|held| held.row_at(apex));
            row.map(base_of)
        };
        let target = |zone: &Zone, source: ContentDigest, row: TargetRow, fact, key| {
            let apex = apex_key(zone.apex());
            SigningTarget {
                base: base(&apex),
                apex,
                zone_id: Some(String::from(zone.id().as_str())),
                row,
                fact,
                ends_hold: None,
                source: Some(source.octets()),
                key_before: key,
                key_after: key,
                frames: None,
                permission: None,
                end: None,
                key_note: None,
                rollover: None,
                retired_name: None,
            }
        };
        let mut targets = Vec::new();
        for one in made {
            let row = TargetRow::Signed(one.new.serve(None, None).row);
            let key = Some(one.new.made.key);
            let target = target(&one.source, one.digest, row, SignedFact::Set, key);
            targets.push(match one.brought.as_ref().map(Brought::before) {
                None => target,
                Some((from, retired_name)) => SigningTarget {
                    key_before: from.map(|from| *from.octets()),
                    retired_name,
                    ..target
                },
            });
        }
        for ChangingZone {
            id,
            transition,
            digest,
            ..
        } in &changing.0
        {
            if matches!(transition, Transition::LaterDays | Transition::Thaws)
                && let Some(zone) = snapshot.zones.operator_zone(id)
            {
                targets.push(target(
                    zone,
                    *digest,
                    TargetRow::Stays,
                    SignedFact::Keep,
                    None,
                ));
            }
        }
        for Quiet { apex, id } in &changing.1 {
            let apex = apex_key(apex);
            targets.push(SigningTarget {
                base: base(&apex),
                apex,
                zone_id: Some(String::from(id.as_str())),
                row: TargetRow::Stays,
                fact: SignedFact::Keep,
                ends_hold: None,
                // The zone can be gone or have no records, and nothing is made from them.
                source: None,
                key_before: None,
                key_after: None,
                frames: None,
                permission: None,
                end: None,
                key_note: None,
                rollover: None,
                retired_name: None,
            });
        }
        for row in &gate.writes {
            let id = row.zone_id.as_deref().and_then(|id| ZoneId::new(id).ok());
            let zone = id.and_then(|id| snapshot.zones.operator_zone(&id));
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
                zone.source_digest(),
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
        mut plan: Plan,
        (flipped, lines): (Flipped, UnmovedLines),
        now: UnixSeconds,
    ) -> Result<Ended, CommandError> {
        let book = self.change_book();
        *book.own.lock().unwrap_or_else(PoisonError::into_inner) = Some(command.clone());
        let zones = plan.made.iter().map(|one| one.source.id().clone());
        let zones: Vec<ZoneId> = zones.collect();
        let dropped = |error: CommandError| {
            if self.drop_change(command, &zones, self.recorded_words(&error), now) {
                self.end_answer(command, now);
            }
            Err(error)
        };
        let before = flipped.generation.parent_revision;
        let filled = match self.fill(&mut plan.made) {
            Ok(filled) => filled,
            Err(error) => return dropped(error),
        };
        hooks::crash_before_in_tests(hooks::CrashBefore::Mark);
        if let Err(error) = self.stage_row(command, &flipped.generation) {
            return dropped(error);
        }
        hooks::crash_before_in_tests(hooks::CrashBefore::Rows);
        // Right before the decision, so each failure from here on ends this row with the command.
        if let Some(gone) = &plan.old_ds
            && let Err(error) = self.keep_answer(gone, now)
        {
            return dropped(error.into());
        }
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
            hold: self.hold_number(),
            apex,
            flipped,
            lines,
            targets: decision.targets.clone(),
            filled,
            problem: String::new(),
        });
        self.owner().put(command, Some(State::Deciding));
        let grounds = (&plan.made[..], plan.time.as_ref(), &plan.waited[..]);
        match self.write_decision(&decision, grounds, before, now) {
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
            Err((ended, end)) => {
                *book.pending() = None;
                let first = ended.as_ref().or(zones.first());
                return dropped(match first {
                    Some(id) => self.unsigned(id, end),
                    None => self.no_set(String::from("have no change of a signed zone")),
                });
            }
        }
        self.go_on(command, now)
    }

    /// Write each version as `signed.next`.
    fn fill(&self, made: &mut [Made]) -> Result<Vec<Arc<Filled>>, CommandError> {
        let fill = |one: &mut Made| {
            let file = self.write_next(&mut one.new).and_then(|file| {
                if let Some(brought) = &one.brought {
                    self.prepare_brought(&one.source, brought)?;
                }
                Ok(file)
            });
            Ok(Arc::new(Filled {
                version: Arc::clone(&one.new.zone),
                file: Arc::new(file.map_err(|end| self.unsigned(one.source.id(), end))?),
                source: Arc::clone(&one.source),
                digest: one.digest,
                served: one.served.clone(),
                compared: one.new.compared.take(),
                before: one.new.before.take(),
                _room: one.new.room.take(),
            }))
        };
        made.iter_mut().map(fill).collect()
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
    /// which each version still holds. Where the end of a signing rests on `waited`, the looks are
    /// judged again there, and the marks are held until the decision is written or refused. The outer
    /// error says that nothing was written, with the zone whose end of signing it is about.
    fn write_decision(
        &self,
        decision: &NewDecision,
        (made, time, waited): (&[Made], Option<&Time>, &[(ZoneId, SigningWait)]),
        before: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Result<(), StoreError>, (Option<ZoneId>, End)> {
        let waits: Vec<(&ZoneId, &SigningWait)> =
            waited.iter().map(|(id, wait)| (id, wait)).collect();
        let ended = Cell::new(None);
        let changed = |id: ZoneId| {
            self.renewal_marks.asked.ask(&id);
            ended.set(Some(id));
            let why = "what permits the end of its signing is not for what stands now. Send the \
                       change again";
            Err(End::Waits(String::from(why)))
        };
        // The clock of the zones is there where a wait was judged.
        let write = |at: Option<(&SharedClock, &WaitLook)>| {
            let Some((clock, look)) = at.filter(|_| !waits.is_empty()) else {
                return Ok(self.on_store(before, |store, basis| store.decide(decision, basis, now)));
            };
            let marks = match self.still_gone(&waits, look) {
                Ok(marks) => marks,
                Err(NotStanding::Wait(id)) => return changed(id),
                // Another look does not help, so none is asked for.
                Err(NotStanding::Clock(id)) => {
                    ended.set(Some(id));
                    return Err(End::Waits(NotYet::Clock.says()));
                }
            };
            // Asked in the transaction, so no wait for the turn of this write comes after it.
            let gone = Cell::new(None);
            let is_good = || {
                super::rollover::hooks::in_write();
                let taken = waits.iter().find(|(_, wait)| {
                    self.is_taken_back(&marks, wait)
                        || !is_fresh(clock.age_of_row(wait.boot_id, wait.boot_ms))
                });
                gone.set(taken.map(|&(id, _)| id.clone()));
                taken.is_none()
            };
            let written = self.on_store(before, |store, basis| {
                store.decide_while(decision, &is_good, basis, now)
            });
            drop(marks);
            match gone.take() {
                Some(id) => changed(id),
                None => Ok(written),
            }
        };
        let done = match time {
            Some(time) => {
                let since: Vec<SigningTime> = made.iter().map(|one| one.new.at).collect();
                self.signing_moment(
                    &time.clock,
                    time.newest_inception,
                    &since,
                    |last, moment| {
                        if made.iter().any(|one| !one.new.times.hold_at(last.wall())) {
                            return refused(NotRenewed::NotMade(NotMade::Times));
                        }
                        write(Some((&time.clock, &moment.wait)))
                    },
                )
            }
            None if waits.is_empty() => write(None),
            None => match self.signing_clock.get() {
                Some(clock) => clock
                    .with_signing_time(Ask::default(), |moment| write(Some((clock, &moment.wait))))
                    .unwrap_or_else(|_| refused(NotRenewed::ClockStopped)),
                None => refused(NotRenewed::ClockStopped),
            },
        };
        done.map_err(|end| (ended.take(), end))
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
    ///
    /// Whether its row has that end.
    fn drop_change(
        &self,
        command: &CommandId,
        zones: &[ZoneId],
        why: String,
        now: UnixSeconds,
    ) -> bool {
        self.change_book().drop_it(Dropped {
            command: command.clone(),
            zones: zones.to_vec(),
            why,
        });
        self.owner().put(command, Some(State::Dropping));
        self.write_off(command, now)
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
        let runs = was_made(&decision, current);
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
            if state_of(&decision.targets, &one.source) == Some(TargetState::Failed) {
                let source = Zone::clone(&one.source);
                back.push(Arc::new(match &one.served {
                    Some(served) => source.with_form_of(served),
                    None => source,
                }));
                continue;
            }
            // The version serves in each case, because its row names it. A file that is lost or waits
            // for its name is open work, which the next renewal ends.
            let is_named = matches!(self.rename_next(&one.version, &one.file), Ok(Filed::Named));
            let open = (!is_named).then(|| Open::Rename(Arc::clone(&one.file)));
            self.owe(id, open);
            flipped
                .compared
                .get_or_insert_default()
                .extend(one.compared.clone().map(|compared| (id.clone(), compared)));
            if !flipped.replay.serves_files_of(id) {
                moved.push((id.clone(), one.digest));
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
            .filter(|stored| stored.state == TargetState::Done && stored.target.source.is_some())
            .filter_map(|stored| ZoneId::new(stored.target.zone_or_empty()).ok())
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
        self.serve_unsigned(&mut flipped, decision, now);
        self.keep_expired(&mut flipped.snapshot);
        self.serve_generation(flipped, None, now.value());
        let before = filled.iter().filter_map(|one| one.before.clone());
        before.for_each(|before| self.retire(before));
        if let Some(live) = &self.live {
            self.unsettled().serves_from(&moved);
            self.end_what_serves(live);
        }
    }

    /// Bring each name whose signing `decision` ended into the set of `flipped`: the end of the journal
    /// that its zone serves, an empty list of differences, and the serve gate of another zone that has
    /// the name now.
    fn serve_unsigned(&self, flipped: &mut Flipped, decision: &SigningDecision, now: UnixSeconds) {
        let ended = |stored: &&StoredTarget| {
            stored.state == TargetState::Done && stored.target.fact == SignedFact::End
        };
        let mut taken = Vec::new();
        let mut moved = Vec::new();
        for StoredTarget { target, .. } in decision.targets.iter().filter(ended) {
            let Ok((id, apex)) = zone_of(target) else {
                continue;
            };
            // The renewal of a version that nobody serves any more has nothing left to do. Each other
            // entry has an end of its own, such as the frame of an update or of a freeze, and only that
            // end clears it. A freeze never comes to a zone here: it is refused while a change of signed
            // zones is open, and an open freeze refuses the end of the signing.
            let open = self.unsettled().of(&id);
            if matches!(open, Some(Open::Row(_) | Open::Rename(_))) {
                self.owe(&id, None);
            }
            if target.source.is_some() {
                if target.end.is_some()
                    && let Some(head) = self.head(&id)
                {
                    flipped.replay.ends_at(&id, head);
                }
                if !self.is_of_the_save(target) {
                    moved.push((id.clone(), target));
                }
                flipped.fresh.push(id);
                continue;
            }
            let zones = flipped.snapshot.zones.iter();
            let mut there = zones.filter(|zone| zone.origin() == Origin::Operator);
            if let Some(zone) = there.find(|zone| *zone.apex() == apex) {
                flipped.fresh.push(zone.id().clone());
                taken.push(zone.id().clone());
            }
        }
        self.takes_the_sources(flipped, moved);
        if taken.is_empty() {
            return;
        }
        let command = &decision.head.command;
        let gate = self
            .judge_taken(
                &flipped.snapshot,
                &flipped.replay,
                (command, &taken),
                now.value(),
            )
            .and_then(|gate| self.write_generation_rows(&gate).map(|()| gate));
        match gate {
            Ok(gate) => {
                let zones = flipped.snapshot.zones.with_stopped(&gate.held());
                flipped.snapshot.zones = Arc::new(zones);
                self.hold_generation_gate(gate);
            }
            Err(error) => {
                let reason = format!(
                    "the serial witness did not take the serial of this zone, which has the name of a \
                     zone whose signing ended. Restart the server: {}",
                    error.logged()
                );
                for id in &taken {
                    self.zone_book().stop_first(id, &Arc::from(reason.as_str()));
                }
            }
        }
    }

    /// Whether the save that this process holds made `target` as it is now. Its set then has the zone.
    fn is_of_the_save(&self, target: &SigningTarget) -> bool {
        let pending = self.change_book().pending();
        pending
            .as_ref()
            .is_some_and(|own| own.targets.contains(target))
    }

    /// Put each zone of `moved` into the set of `flipped` as its journal gives it now, where the walk
    /// went on after the transactions of another writer. The set of the save does not have them. The
    /// records, the end of the journal and the freeze come from one read.
    fn takes_the_sources(&self, flipped: &mut Flipped, moved: Vec<(ZoneId, &SigningTarget)>) {
        let stops = |flipped: &mut Flipped, id: &ZoneId, problem: String| {
            let reason: Arc<str> = Arc::from(format!(
                "its journal took the transactions of another writer, and its records do not read: \
                 {problem}. Restart the server"
            ));
            self.zone_book().stop_first(id, &reason);
            let stop = [(id.clone(), reason)];
            flipped.snapshot.zones = Arc::new(flipped.snapshot.zones.with_stopped(&stop));
        };
        let mut read = Vec::new();
        for (id, target) in moved {
            super::run::hooks::read("again");
            match self.source_of(&id, target) {
                Ok(again) => read.push(again),
                Err(problem) => stops(flipped, &id, problem),
            }
        }
        if read.is_empty() {
            return;
        }
        // Together, because a record of one can need the new records of another one.
        let all = read.iter().map(|again| Arc::clone(&again.zone)).collect();
        let together = match flipped.snapshot.zones.with_shared_zones(all) {
            Ok(zones) => {
                flipped.snapshot.zones = Arc::new(zones);
                true
            }
            Err(_) => false,
        };
        for Again { zone, head } in read {
            let id = zone.id().clone();
            let frozen = zone.frozen();
            if !together {
                match flipped.snapshot.zones.with_shared_zones(vec![zone]) {
                    Ok(zones) => flipped.snapshot.zones = Arc::new(zones),
                    Err(error) => {
                        stops(flipped, &id, error.to_string());
                        continue;
                    }
                }
            }
            flipped.replay.read_again(&id, head, frozen);
        }
    }

    /// The zone `id` as its files and its journal give it now, where they are still the ones that
    /// `target` was proven with.
    fn source_of(&self, id: &ZoneId, target: &SigningTarget) -> Result<Again, String> {
        let (again, end) = self.source_with_end(id).map_err(|why| Waits::from(why).0)?;
        let end = end.filter(|_| again.head.is_some());
        let is_at_end = target.end.is_none() || target.end == end;
        if !is_at_end || target.source != Some(again.zone.source_digest().octets()) {
            return Err(String::from("its journal changed after its proof"));
        }
        Ok(again)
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
    /// change that a start left waits for a pass of the watcher or the next start, but for one whose
    /// names that start withholds: a writer tries the proof of its end too, once a set is published.
    pub(in crate::command) fn retry_own(&self) {
        let now = UnixSeconds::new(self.wall_now());
        for (command, state) in self.owner().held() {
            let is_own = self.change_book().is_own(&command);
            if is_own || (self.serves_a_set() && !self.withheld_for(&command).is_empty()) {
                self.retry_one(&command, state, now);
            }
        }
        self.retry_leaves(now);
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
                        if self.drop_change(command, &ids, why, now) {
                            self.end_undecided_override(command, now);
                        }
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

    /// The set of the change `command` with what this process proved of it, where this same hold of
    /// the lock made exactly `generation` for it. `None` in each later hold and for a change that a
    /// start found: between two holds a file can change, also one that keeps its identity and its
    /// length, and nothing here looks at its octets.
    pub(super) fn own_proof(
        &self,
        command: &CommandId,
        generation: &ConfigGeneration,
    ) -> Option<(Snapshot, OwnProof)> {
        let pending = self.change_book().pending();
        let own = pending.as_ref()?;
        if own.hold != self.hold_number()
            || own.command != *command
            || own.flipped.generation != *generation
        {
            return None;
        }
        let file = |one: &Arc<Filled>| (one.source.id().clone(), Arc::clone(&one.file));
        let end = |target: &SigningTarget| {
            let id = ZoneId::new(target.zone_id.as_deref()?).ok()?;
            let (place, history) = own.flipped.replay.replayed_to(&id)??;
            Some((id, place, history))
        };
        let proof = OwnProof {
            targets: own.targets.clone(),
            ends: own.targets.iter().filter_map(end).collect(),
            files: own.filled.iter().map(file).collect(),
        };
        Some((own.flipped.snapshot.clone(), proof))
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

/// How the target of `zone` ended. A zone that takes another name can have a target at each of the two
/// names, so the apex counts beside the id.
fn state_of(targets: &[StoredTarget], zone: &Zone) -> Option<TargetState> {
    let apex = apex_key(zone.apex());
    let own = |stored: &&StoredTarget| {
        stored.target.apex == apex && stored.target.zone_or_empty() == zone.id().as_str()
    };
    targets.iter().find(own).map(|stored| stored.state)
}

pub(super) fn base_of(row: &WitnessRow) -> BaseRow {
    BaseRow {
        serial: row.serial,
        digest: row.digest,
        digest_version: row.digest_version,
    }
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
